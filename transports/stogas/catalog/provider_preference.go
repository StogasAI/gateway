package catalog

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/bytedance/sonic"
)

// RoutingPreference is what a request asks of routing: its provider field and the service tier that
// it prefers.
type RoutingPreference struct {
	Only  []string
	Order []string
	// RequireParameters leaves out the deployments that would serve the request without one of its
	// parameters, as OpenRouter's require_parameters does. A field that no deployment knows removes none.
	RequireParameters bool
	// Tier is a requested tier above Standard, which ranks the deployments that run at it first.
	Tier string
}

func requestProviderPreference(rawData map[string]json.RawMessage) (RoutingPreference, error) {
	raw, ok := rawData["provider"]
	if !ok {
		return RoutingPreference{}, nil
	}
	var provider string
	if err := sonic.Unmarshal(raw, &provider); err == nil {
		provider = strings.TrimSpace(provider)
		if provider == "" {
			return RoutingPreference{}, errProviderPreferenceShape
		}
		return RoutingPreference{Only: []string{provider}}, nil
	}
	var object map[string]json.RawMessage
	if err := sonic.Unmarshal(raw, &object); err != nil || object == nil {
		return RoutingPreference{}, errProviderPreferenceShape
	}
	var preference RoutingPreference
	required := object["require_parameters"]
	for key := range object {
		switch key {
		case "only", "order":
		case "require_parameters":
			if err := sonic.Unmarshal(required, &preference.RequireParameters); err != nil {
				return RoutingPreference{}, errProviderPreferenceShape
			}
		default:
			return RoutingPreference{}, errProviderPreferenceShape
		}
	}
	only, err := providerStringList(object["only"])
	if err != nil {
		return RoutingPreference{}, err
	}
	order, err := providerStringList(object["order"])
	if err != nil {
		return RoutingPreference{}, err
	}
	if len(only) == 0 && len(order) == 0 && required == nil {
		return RoutingPreference{}, errProviderPreferenceShape
	}
	preference.Only, preference.Order = only, order
	return preference, nil
}

func providerStringList(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var values []string
	if err := sonic.Unmarshal(raw, &values); err != nil || len(values) == 0 || len(values) > maxProviderRoutingItems {
		return nil, errProviderPreferenceShape
	}
	out := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, value := range values {
		normalized := strings.TrimSpace(value)
		if normalized == "" || len(normalized) > maxProviderNameBytes {
			return nil, errProviderPreferenceShape
		}
		key := strings.ToLower(normalized)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, normalized)
	}
	return out, nil
}

var errProviderPreferenceShape = APIError{StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: "provider must be a non-empty string or an object with provider only/order lists and require_parameters"}
