package catalog

import (
	"cmp"
	"encoding/json/v2"
	"maps"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/policy"
)

type PublicModelsResponse struct {
	Object string        `json:"object"`
	Data   []PublicModel `json:"data"`
}

// PublicModel describes a name that the model field takes by the model that it names, with the fields
// that OpenRouter gave a list of models and coding agents read. A name of several models has the facts
// of the newest (compareNewest), because policies, not the list, decide which model serves a request.
type PublicModel struct {
	ID     string `json:"id"`
	Object string `json:"object"`
	// Created is the day of the model's release as a Unix time, and 0 for a model without a date, for
	// which OpenAI's format has no other value.
	Created int64  `json:"created"`
	OwnedBy string `json:"owned_by"`
	// The limits are the smallest among the model's deployments that a request with nothing but the
	// name can reach, so an agent that counts with them never sends too much.
	ContextLength   int `json:"context_length"`
	MaxOutputTokens int `json:"max_output_tokens"`
	// Architecture holds what one of these deployments takes, because a request goes to one that takes
	// what it holds.
	Architecture PublicModalities `json:"architecture"`
	// Reasoning is nil for a model that does not reason.
	Reasoning *PublicReasoning `json:"reasoning,omitempty"`
}

type PublicModalities struct {
	// InputModalities has file for documents.
	InputModalities  []string `json:"input_modalities"`
	OutputModalities []string `json:"output_modalities"`
}

type PublicReasoning struct {
	// SupportedEfforts are the efforts that the model tells apart, with none where it can answer
	// without reasoning. A request can ask for any other, which runs as the nearest of these.
	SupportedEfforts []string `json:"supported_efforts"`
}

// ActiveCatalog is the active release's root as readers fetch it: the release's digest and
// sequence, then the root's members. ActiveFile serves the files that it names.
func ActiveCatalog() (Document, bool) {
	snap := active.Load()
	if snap == nil || snap.served.size == 0 {
		return Document{}, false
	}
	return snap.served, true
}

func ActiveIdentity() (Identity, bool) {
	snap := active.Load()
	if snap == nil || snap.identity.Digest == "" {
		return Identity{}, false
	}
	return snap.identity, true
}

// modelList is the list of models that a catalog state serves. It changes only as a day ends,
// which can retire deployments, so every request of a day gets one document.
type modelList struct {
	sync.Mutex
	day      string
	document Document
}

// PublicModels is the list of models that the active catalog serves now.
func PublicModels() (Document, bool) {
	now := time.Now()
	state := stateAt(now)
	if state == nil {
		return Document{}, false
	}
	list, day := &state.modelList, endedDay(now)
	list.Lock()
	defer list.Unlock()
	if list.day != day {
		text, err := json.Marshal(state.publicModels(now))
		if err != nil {
			return Document{}, false
		}
		list.day, list.document = day, newDocument(text)
	}
	return list.document, true
}

// publicModels lists the names that reach a deployment now: models by ID and alias, groups and
// deployments as terms such as group:claude, and auto, because many clients offer only what is listed.
func (s *snapshot) publicModels(now time.Time) PublicModelsResponse {
	names := map[string]policy.Selection{policy.AutoModel: {}}
	for name, modelID := range s.modelSelectors {
		names[name] = policy.Selection{policy.ModelKind: modelID}
		for _, groupID := range s.graph.Models[modelID].GroupIDs {
			names[recordKey("group", groupID)] = policy.Selection{policy.GroupKind: groupID}
		}
	}
	for deploymentID := range s.graph.Deployments {
		names[recordKey("deployment", deploymentID)] = policy.Selection{policy.DeploymentKind: deploymentID}
	}
	models := make([]PublicModel, 0, len(names))
	for _, name := range slices.Sorted(maps.Keys(names)) {
		if model, ok := s.publicModel(name, names[name], now); ok {
			models = append(models, model)
		}
	}
	return PublicModelsResponse{Object: "list", Data: models}
}

// DescribeModel describes any name that the model field takes, those that PublicModels lists included. A
// name that reaches nothing is not found, as on OpenAI, for the reason that a request would hear.
func DescribeModel(name string) (PublicModel, error) {
	now := time.Now()
	state := stateAt(now)
	selection, err := state.parseModelSelection(name)
	if err == nil {
		if model, ok := state.publicModel(name, selection, now); ok {
			return model, nil
		}
		err = cmp.Or(state.unservedSelection(selection, now), error(modelUnsupported()))
	}
	missing := PublicError(err)
	if missing.StatusCode == http.StatusBadRequest {
		missing.StatusCode = http.StatusNotFound
	}
	if missing.Code == ErrModelUnavailable.Code {
		missing.Code = "model_not_found"
	}
	return PublicModel{}, missing
}

// publicModel describes a name that stands for a selection, and reports whether a request with nothing
// but the name reaches a deployment. A deployment that needs a provider's approval, which few accounts
// have, counts only for a name that has no other.
func (s *snapshot) publicModel(name string, selection policy.Selection, now time.Time) (PublicModel, bool) {
	var (
		deployments []*compiledDeployment
		approval    int
	)
	for path := range (routingQuery{state: s, selection: selection, now: now}).candidates(s.models(selection)) {
		deployment := s.graph.Deployments[path.Selection[policy.DeploymentKind]]
		needed, order := min(len(deployment.RequiredAccountOptions), 1), -1
		if len(deployments) > 0 {
			order = cmp.Or(cmp.Compare(needed, approval), s.compareNewest(deployment.ModelID, deployments[0].ModelID))
		}
		if order < 0 {
			deployments, approval = nil, needed
		}
		if order <= 0 {
			deployments = append(deployments, deployment)
		}
	}
	if len(deployments) == 0 {
		return PublicModel{}, false
	}
	model := s.graph.Models[deployments[0].ModelID]
	described := PublicModel{
		ID: name, Object: "model", Created: model.created(), OwnedBy: model.AuthorID,
		ContextLength: deployments[0].ContextWindowTokens, MaxOutputTokens: deployments[0].MaxOutputTokens,
	}
	if selection == (policy.Selection{}) {
		described.OwnedBy = "stogas"
	}
	input, output := map[string]bool{}, map[string]bool{}
	for _, deployment := range deployments {
		described.ContextLength = min(described.ContextLength, deployment.ContextWindowTokens)
		described.MaxOutputTokens = min(described.MaxOutputTokens, deployment.MaxOutputTokens)
		for _, modality := range deployment.OutputModalities {
			output[modality] = true
		}
		for _, route := range deployment.Routes {
			for _, modality := range route.InputModalities {
				input[modality] = true
			}
			if len(route.DocumentFormats.MediaTypes) > 0 {
				input["file"] = true
			}
		}
	}
	described.Architecture = PublicModalities{InputModalities: slices.Sorted(maps.Keys(input)), OutputModalities: slices.Sorted(maps.Keys(output))}
	if model.Reasoning != "unsupported" {
		efforts := model.ReasoningEfforts
		if len(efforts) == 0 && model.ReasoningMaxTokens != nil {
			efforts = policy.ReasoningEfforts // Each is another share of the budget (reasoningBudget).
		}
		if model.Reasoning == "optional" {
			efforts = append([]string{"none"}, efforts...)
		}
		described.Reasoning = &PublicReasoning{SupportedEfforts: efforts}
	}
	return described, true
}

// compareNewest orders two models as the default order of a new organization's policy does. One that was
// made from no other comes first, because authors publish special versions of a model after it, then the
// newest, then the first by ID.
func (s *snapshot) compareNewest(a, b string) int {
	left, right := s.graph.Models[a], s.graph.Models[b]
	return cmp.Or(
		cmp.Compare(min(len(left.BaseModelIDs), 1), min(len(right.BaseModelIDs), 1)),
		cmp.Compare(right.created(), left.created()),
		cmp.Compare(a, b),
	)
}

// created is the Unix time of the model's release date, or 0 without one.
func (m compiledModel) created() int64 {
	if m.ReleaseDate == nil {
		return 0
	}
	// The loader accepts only valid dates.
	released, _ := time.Parse(time.DateOnly, *m.ReleaseDate)
	return released.Unix()
}
