package catalog

import (
	"encoding/json/v2"
	"maps"
	"slices"
	"sync"
	"time"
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

// publicModels lists the selectors that reach an available deployment: model IDs, aliases and
// deployment IDs, and groups as group:<id>, the form that selects them. Each entry shows the
// release date and author of the model it names; a group shows its newest model's, because
// policies, not the list, decide which of its models serves a request.
func (s *snapshot) publicModels(now time.Time) PublicModelsResponse {
	modelIDsBySelector := make(map[string]string)
	available := make(map[string]bool)
	// groups maps each group's selector to its newest model, the first by ID on a tie.
	groups := make(map[string]string)
	for deploymentID, deployment := range s.graph.Deployments {
		if !deploymentAvailableAt(deployment, now) {
			continue
		}
		modelIDsBySelector[deploymentID] = deployment.ModelID
		available[deployment.ModelID] = true
		released := s.graph.Models[deployment.ModelID].ReleaseDate
		for _, groupID := range s.graph.Models[deployment.ModelID].GroupIDs {
			selector := groupSelector(groupID)
			newest, listed := groups[selector]
			if !listed || s.graph.Models[newest].ReleaseDate < released || s.graph.Models[newest].ReleaseDate == released && deployment.ModelID < newest {
				groups[selector] = deployment.ModelID
			}
		}
	}
	for selector, modelID := range s.modelSelectors {
		if available[modelID] {
			modelIDsBySelector[selector] = modelID
		}
	}
	maps.Copy(modelIDsBySelector, groups)
	models := make([]PublicModel, 0, len(modelIDsBySelector))
	for _, id := range slices.Sorted(maps.Keys(modelIDsBySelector)) {
		model := s.graph.Models[modelIDsBySelector[id]]
		// The loader accepts only valid release dates.
		released, _ := time.Parse(time.DateOnly, model.ReleaseDate)
		models = append(models, PublicModel{
			ID:      id,
			Object:  "model",
			Created: released.Unix(),
			OwnedBy: model.AuthorID,
		})
	}
	return PublicModelsResponse{Object: "list", Data: models}
}
