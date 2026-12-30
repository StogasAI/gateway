package catalog

import (
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// modelLists are the names of the list of models that a request tries after the one in its model field: OpenRouter's,
// and that of LiteLLM and Bifrost, whose entries can be objects that name the model.
var modelLists = []string{"models", "fallbacks"}

// requestedModel is one of the models that a request names.
type requestedModel struct {
	// place is where the request names it, such as model or models[1].
	place     string
	selection policy.Selection
	// gone is the refusal of a name that stands only for what has retired or what Stogas does not serve.
	gone error
}

// at returns a refusal about the request's model as one about the place that names this one.
func (m requestedModel) at(err error) error {
	refusal := PublicError(err)
	if refusal.Param != "model" || m.place == "model" {
		return err
	}
	refusal.Param = m.place
	return clientRefusal{err, refusal}
}

// requestedModels reads the models that a request names, each once and in the order to try them. A request that names
// none selects among all.
func (s *snapshot) requestedModels(rawData map[string]json.RawMessage, messages bool) ([]requestedModel, error) {
	var models []requestedModel
	add := func(place string, name json.RawMessage) error {
		text := rawStringValue(name)
		if strings.TrimSpace(text) == "" {
			return invalidRequest(place, "Name a model in "+place+".")
		}
		model := requestedModel{place: place}
		var err error
		switch model.selection, err = s.parseModelSelection(text); {
		case errors.As(err, new(unserved)):
			model.gone = err
		case err != nil:
			return model.at(err)
		case slices.ContainsFunc(models, func(other requestedModel) bool { return other.gone == nil && other.selection == model.selection }):
			return nil
		}
		models = append(models, model)
		return nil
	}
	if name, sent := rawData["model"]; sent {
		if err := add("model", name); err != nil {
			return nil, err
		}
	}
	field := modelLists[0]
	switch other := modelLists[1]; {
	case rawJSONEmpty(rawData[field]):
		field = other
	case !rawJSONEmpty(rawData[other]) && contradict(rawData[field], rawData[other]):
		return nil, invalidRequest(other, other+" conflicts with "+field)
	}
	for index, entry := range rawjson.Items(rawData[field]) {
		if index == maxRoutingItems {
			return nil, invalidRequest(field, field+" can name at most "+strconv.Itoa(maxRoutingItems)+" models")
		}
		place, member := elementPlace(field, index, messages), ""
		if object, _ := rawObjectValue(entry); object != nil {
			entry, member = object["model"], ".model"
		}
		if err := add(place+member, entry); err != nil {
			return nil, err
		}
	}
	if len(models) == 0 {
		return []requestedModel{{place: "model"}}, nil
	}
	return models, nil
}

// planModels plans the request for its models, each as if the request named it alone, so a list never reaches a pair
// that one of its names would not reach. A model that nothing can serve is passed over while another one can, and the
// refusal of the first stands otherwise, unless no credential reaches that one and one reaches a later model.
func (p *groupPlanner) planModels(models []requestedModel, query routingQuery) (*requestPlan, error) {
	var (
		planned []*planner
		refusal error
		slots   int
		order   string
	)
	for i, model := range models {
		if i > 0 {
			if err := p.variants.step(); err != nil {
				return nil, err
			}
			p.input.policyBudget.ForgetResults() // Policies read the model.
		}
		candidates, err := p.planModel(model, query)
		switch {
		case errors.As(err, new(unserved)):
			if refusal == nil || reachesNothing(refusal) && !reachesNothing(err) {
				refusal = model.at(err)
			}
			continue
		case err != nil:
			return nil, model.at(err)
		}
		if planned = append(planned, candidates); len(planned) == 1 {
			slots, order = candidates.calls(len(models) > 1 || p.preference.Fallbacks)
		}
		// Each model gets a call (pairQueue.next), so the request reaches no model beyond.
		if len(planned) == slots && p.input.trace == nil {
			break
		}
	}
	if len(planned) == 0 {
		return nil, refusal
	}
	return newPlan(planned, slots, order)
}

// planModel plans the request for one of its models.
func (p *groupPlanner) planModel(model requestedModel, query routingQuery) (*planner, error) {
	if model.gone != nil {
		return nil, model.gone
	}
	p.model, query.selection = model.selection.Terms(), model.selection
	p.variants.routedOut = query.routedOut
	selections, err := query.selections()
	if err != nil {
		return nil, err
	}
	if p.reached += len(selections); p.reached > maxSelections {
		return nil, tooManyDeployments()
	}
	if len(selections) == 0 {
		// The variant, a credential or the key's allowed nodes left no deployment. Try the model's
		// other variants to find which field to name, then name the policies whose lists removed the
		// deployments.
		err, routedOut := query.variant.unavailable(tierField(p.input.messages), query.tiers), query.routedOut()
		switch {
		case !errors.Is(err, ErrModelUnavailable):
			err = refusalBy(err, together(routedOut))
		case len(routedOut) > 0:
			err = routingRefusal(routedOut)
		}
		return nil, unserved{err}
	}
	if selections, err = filterProviderSelections(selections, p.preference, query.trace); err != nil {
		return nil, err
	}
	return p.planGroups(selections)
}
