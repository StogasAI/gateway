package catalog

import (
	"encoding/json/v2"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/policy"
)

type PublicModelsResponse struct {
	Object string        `json:"object"`
	Data   []PublicModel `json:"data"`
}

type PublicModel struct {
	ID      string `json:"id"`
	Object  string `json:"object"`
	Created int64  `json:"created"`
	OwnedBy string `json:"owned_by"`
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

// publicModels lists the model fields that reach an available deployment: models by ID and alias,
// groups and deployments as terms such as group:claude, and auto, because many clients offer only
// what is listed. Each entry shows the release date and author of the model it names, and 0 for a
// model without a date, which OpenAI's format has no other value for. A group and auto show their
// newest model's date, because policies, not the list, decide which model serves a request.
func (s *snapshot) publicModels(now time.Time) PublicModelsResponse {
	modelIDsBySelector := make(map[string]string)
	available := make(map[string]bool)
	// newest maps auto and the term of each group to their newest model, the first by ID on a tie.
	newest := make(map[string]string)
	for deploymentID, deployment := range s.graph.Deployments {
		if !deploymentAvailableAt(deployment, now) {
			continue
		}
		modelIDsBySelector[recordKey("deployment", deploymentID)] = deployment.ModelID
		available[deployment.ModelID] = true
		model := s.graph.Models[deployment.ModelID]
		released := model.created()
		selectors := []string{policy.AutoModel}
		for _, groupID := range model.GroupIDs {
			selectors = append(selectors, recordKey("group", groupID))
		}
		for _, selector := range selectors {
			other, listed := newest[selector]
			if before := s.graph.Models[other].created(); !listed || before < released || before == released && deployment.ModelID < other {
				newest[selector] = deployment.ModelID
			}
		}
	}
	for selector, modelID := range s.modelSelectors {
		if available[modelID] {
			modelIDsBySelector[selector] = modelID
		}
	}
	maps.Copy(modelIDsBySelector, newest)
	models := make([]PublicModel, 0, len(modelIDsBySelector))
	for _, id := range slices.Sorted(maps.Keys(modelIDsBySelector)) {
		model := s.graph.Models[modelIDsBySelector[id]]
		owner := model.AuthorID
		if id == policy.AutoModel {
			owner = "stogas"
		}
		models = append(models, PublicModel{ID: id, Object: "model", Created: model.created(), OwnedBy: owner})
	}
	return PublicModelsResponse{Object: "list", Data: models}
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
