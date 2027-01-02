package catalog

import (
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// RoutingPreference is what a request asks of routing: its provider field and the service tier that
// it prefers.
type RoutingPreference struct {
	// Only and Order hold the IDs of providers.
	Only  []string
	Order []string
	// Fallbacks asks for the fallbacks that a policy would otherwise have to allow (planner.calls), as an order of
	// several providers and OpenRouter's allow_fallbacks do. Where allow_fallbacks is false, OrderOnly keeps the request
	// at the providers of its order, and OneProvider, without an order, each of its models at the provider that comes
	// first for it.
	Fallbacks, OrderOnly, OneProvider bool
	// RequireParameters leaves out the deployments that would serve the request without one of its
	// parameters, as OpenRouter's require_parameters does. A field that no deployment knows removes none.
	RequireParameters bool
	// Tier is a requested tier above Standard, which ranks the deployments that run at it first.
	Tier string
}

// providerPreference reads a request's provider field: a provider, or OpenRouter's object with the members that need no
// permission of a policy. Another member is refused, because most of them say where a request may run.
func (s *snapshot) providerPreference(rawData map[string]json.RawMessage, messages bool) (preference RoutingPreference, err error) {
	const field = "provider"
	raw := rawData[field]
	switch rawjson.Kind(raw) {
	case 0, 'n':
		return preference, nil
	case '"':
		provider, err := s.providerNamed(field, raw)
		preference.Only = []string{provider}
		return preference, err
	case '{':
	default:
		return preference, invalidField(field, raw, "a string", "an object")
	}
	var allowed *bool
	for member, value := range rawjson.Fields(raw) {
		place := field + "." + shortened(member)
		switch member {
		case "only":
			preference.Only, err = s.providersNamed(place, value, messages)
		case "order":
			preference.Order, err = s.providersNamed(place, value, messages)
		case "allow_fallbacks":
			if sonic.Unmarshal(value, &allowed) != nil {
				err = invalidField(place, value, "a boolean")
			}
		case "require_parameters":
			if sonic.Unmarshal(value, &preference.RequireParameters) != nil {
				err = invalidField(place, value, "a boolean")
			}
		default:
			err = invalidRequest(place, "Unsupported parameter: '"+place+"'. Supported parameters are: 'allow_fallbacks', 'only', 'order', and 'require_parameters'. For other rules, use a routing policy.")
		}
		if err != nil {
			return RoutingPreference{}, err
		}
	}
	preference.Fallbacks = len(preference.Order) > 1 || allowed != nil && *allowed
	if allowed != nil && !*allowed {
		preference.OrderOnly = len(preference.Order) > 0
		preference.OneProvider = !preference.OrderOnly
	}
	return preference, nil
}

// providersNamed reads a list of providers, each once. An empty one could mean every provider as well as none.
func (s *snapshot) providersNamed(place string, raw json.RawMessage, messages bool) (providers []string, err error) {
	switch rawjson.Kind(raw) {
	case 'n':
		return nil, nil
	case '[':
	default:
		return nil, invalidField(place, raw, "an array")
	}
	for index, name := range rawjson.Items(raw) {
		if index == maxRoutingItems {
			return nil, invalidRequest(place, "'"+place+"' has too many providers. Use at most "+strconv.Itoa(maxRoutingItems)+".")
		}
		provider, err := s.providerNamed(elementPlace(place, index, messages), name)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(providers, provider) {
			providers = append(providers, provider)
		}
	}
	if len(providers) == 0 {
		return nil, invalidRequest(place, "'"+place+"' is empty. Name a provider.")
	}
	return providers, nil
}

// providerNamed returns the ID of the provider that a name at a place stands for, as the model field finds it.
func (s *snapshot) providerNamed(place string, raw json.RawMessage) (string, error) {
	name, text := rawjson.String(raw)
	if !text {
		return "", invalidField(place, raw, "a string")
	}
	if name = strings.TrimSpace(name); name == "" {
		return "", invalidRequest(place, "'"+place+"' is empty. Name a provider.")
	}
	if len(name) <= maxProviderNameBytes {
		if id, found := s.index.recordID("provider", name); found {
			return id, nil
		}
	}
	return "", invalidRequest(place, "Unknown provider: '"+shortened(name)+"'. Supported values are: "+
		supportedValues(slices.Sorted(maps.Keys(s.graph.Providers)))+".")
}

// elementPlace is the path of an element of a list, in the form of the interface that the client calls.
func elementPlace(list string, index int, messages bool) string {
	if messages {
		return list + "." + strconv.Itoa(index)
	}
	return list + "[" + strconv.Itoa(index) + "]"
}
