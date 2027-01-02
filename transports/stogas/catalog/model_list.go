package catalog

import (
	"encoding/json"
	"errors"
	"iter"
	"slices"
	"strconv"
	"strings"

	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// modelLists are the names of the list of models that a request tries after the one in its model field: OpenRouter's,
// and that of LiteLLM and Bifrost, whose entries can be objects that name the model.
var modelLists = []string{"models", "fallbacks"}

// listedModels is the list of models that a request names, with the name that the request gives it.
func listedModels(rawData map[string]json.RawMessage) (field string, list json.RawMessage) {
	for _, field = range modelLists {
		if list = rawData[field]; !rawJSONEmpty(list) {
			break
		}
	}
	return field, list
}

// namedModel is the model's name in an entry of the list, and the member of the entry that holds it.
func namedModel(entry json.RawMessage) (name json.RawMessage, member string) {
	if object, _ := rawObjectValue(entry); object != nil {
		return object["model"], ".model"
	}
	return entry, ""
}

// RequestedModels yields the models that a request names, as the JSON that names each: that of its model field, then
// those of its list. It judges none of them, so that a record can hold what a refused request asked for.
func RequestedModels(rawData map[string]json.RawMessage) iter.Seq[json.RawMessage] {
	return func(yield func(json.RawMessage) bool) {
		if name, sent := rawData["model"]; sent && !yield(name) {
			return
		}
		_, list := listedModels(rawData)
		for index, entry := range rawjson.Items(list) {
			if name, _ := namedModel(entry); index == maxRoutingItems || !yield(name) {
				return
			}
		}
	}
}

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
			return invalidRequest(place, "'"+place+"' is empty. Name a model.")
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
	field, list := listedModels(rawData)
	if other := modelLists[1]; !rawJSONEmpty(rawData[other]) && contradict(list, rawData[other]) {
		return nil, invalidRequest(other, "'"+field+"' and '"+other+"' have different values. Send only one of them.")
	}
	for index, entry := range rawjson.Items(list) {
		if index == maxRoutingItems {
			return nil, invalidRequest(field, "'"+field+"' has too many models. Use at most "+strconv.Itoa(maxRoutingItems)+".")
		}
		name, member := namedModel(entry)
		if err := add(elementPlace(field, index, messages)+member, name); err != nil {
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
func (p *groupPlanner) planModels() (*requestPlan, error) {
	var (
		planned []*planner
		refusal error
		slots   int
		order   string
	)
	for i, model := range p.models {
		if i > 0 {
			if err := p.variants.step(); err != nil {
				return nil, err
			}
			p.input.policyBudget.ForgetResults() // Policies read the model.
		}
		candidates, err := p.planModel(model)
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
			slots, order = candidates.calls(len(p.models) > 1 || p.preference.Fallbacks)
		}
		// Each model gets a call (pairQueue.next), so the request reaches no model beyond.
		if len(planned) == slots {
			break
		}
	}
	if len(planned) == 0 {
		return nil, refusal
	}
	return newPlan(planned, slots, order)
}

// planModel plans the request for one of its models.
func (p *groupPlanner) planModel(model requestedModel) (*planner, error) {
	if model.gone != nil {
		return nil, model.gone
	}
	query := p.query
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
	if selections, err = filterProviderSelections(selections, p.preference); err != nil {
		return nil, err
	}
	return p.planGroups(selections)
}
