package catalog

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// TestAProviderFieldNamesProvidersOrItsMistake reads every form of the provider field: a provider, and OpenRouter's
// object with the members that the gateway has.
func TestAProviderFieldNamesProvidersOrItsMistake(t *testing.T) {
	loadTestCatalog(t)
	unknown := func(name string) string {
		return "Unknown provider: '" + name + "'. Supported values are: 'anthropic', 'aws', 'azure', 'chutes', 'google-cloud', and 'openai'."
	}
	list := func(length int) string {
		return `["` + strings.Join(slices.Repeat([]string{"openai"}, length), `","`) + `"]`
	}
	for raw, want := range map[string]RoutingPreference{
		`null`:                         {},
		`{}`:                           {},
		`"azure"`:                      {Only: []string{"azure"}},
		`" Azure_OpenAI "`:             {Only: []string{"azure"}},
		`{"only":null,"order":null}`:   {},
		`{"only":["openai","azure"]}`:  {Only: []string{"openai", "azure"}},
		`{"only":["OpenAI","openai"]}`: {Only: []string{"openai"}},
		`{"only":` + list(32) + `}`:    {Only: []string{"openai"}},
		`{"require_parameters":true}`:  {RequireParameters: true},
		`{"require_parameters":null}`:  {},
		`{"allow_fallbacks":null}`:     {},
		`{"allow_fallbacks":true}`:     {Fallbacks: true},
		`{"allow_fallbacks":false}`:    {OneProvider: true},
		`{"order":["azure"]}`:          {Order: []string{"azure"}},
		`{"order":["azure","azure"]}`:  {Order: []string{"azure"}},
		`{"order":["azure","openai"]}`: {Order: []string{"azure", "openai"}, Fallbacks: true},
		`{"order":["azure"],"only":["azure","openai"],"allow_fallbacks":true}`: {Order: []string{"azure"}, Only: []string{"azure", "openai"}, Fallbacks: true},
		`{"order":["azure","openai"],"allow_fallbacks":false}`:                 {Order: []string{"azure", "openai"}, Fallbacks: true, OrderOnly: true},
		`{"allow_fallbacks":false,"order":["azure"]}`:                          {Order: []string{"azure"}, OrderOnly: true},
	} {
		if got, err := activeState().providerPreference(map[string]json.RawMessage{"provider": json.RawMessage(raw)}, false); err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, %v, want %+v", raw, got, err, want)
		}
	}
	unsupported := func(name string) string {
		return "Unsupported parameter: '" + name + "'. Supported parameters are: 'allow_fallbacks', 'only', 'order', and 'require_parameters'. For other rules, use a routing policy."
	}
	for raw, want := range map[string]struct{ param, message string }{
		`""`:                                 {"provider", "'provider' is empty. Name a provider."},
		`"fireworks"`:                        {"provider", unknown("fireworks")},
		`"` + strings.Repeat("o", 200) + `"`: {"provider", unknown(shortened(strings.Repeat("o", 200)))},
		`["openai"]`:                         {"provider", "Invalid type for 'provider': expected a string or an object, but got an array instead."},
		`3`:                                  {"provider", "Invalid type for 'provider': expected a string or an object, but got an integer instead."},
		`{"only":"openai"}`:                  {"provider.only", "Invalid type for 'provider.only': expected an array, but got a string instead."},
		`{"only":[]}`:                        {"provider.only", "'provider.only' is empty. Name a provider."},
		`{"order":[]}`:                       {"provider.order", "'provider.order' is empty. Name a provider."},
		`{"only":["openai",7]}`:              {"provider.only[1]", "Invalid type for 'provider.only[1]': expected a string, but got an integer instead."},
		`{"only":["openai",null]}`:           {"provider.only[1]", "Invalid type for 'provider.only[1]': expected a string, but got null instead."},
		`{"only":["openai"," "]}`:            {"provider.only[1]", "'provider.only[1]' is empty. Name a provider."},
		`{"order":["openai","groq"]}`:        {"provider.order[1]", unknown("groq")},
		`{"order":` + list(33) + `}`:         {"provider.order", "'provider.order' has too many providers. Use at most 32."},
		`{"require_parameters":"yes"}`:       {"provider.require_parameters", "Invalid type for 'provider.require_parameters': expected a boolean, but got a string instead."},
		`{"allow_fallbacks":1}`:              {"provider.allow_fallbacks", "Invalid type for 'provider.allow_fallbacks': expected a boolean, but got an integer instead."},
		`{"sort":"price"}`:                   {"provider.sort", unsupported("provider.sort")},
		`{"requireParameters":true}`:         {"provider.requireParameters", unsupported("provider.requireParameters")},
	} {
		_, err := activeState().providerPreference(map[string]json.RawMessage{"provider": json.RawMessage(raw)}, false)
		if got := PublicError(err); err == nil || got.StatusCode != 400 || got.Code != "invalid_request" || got.Param != want.param || got.Message != want.message {
			t.Errorf("%s: %+v, want %+v", raw, got, want)
		}
	}
	if _, err := activeState().providerPreference(map[string]json.RawMessage{"provider": json.RawMessage(`{"order":["openai",7]}`)}, true); PublicError(err).Param != "provider.order.1" {
		t.Errorf("a Messages request reads %+v", PublicError(err))
	}
}

// TestAllowFallbacksKeepsARequestAtItsProviders covers OpenRouter's allow_fallbacks: false allows the providers of the
// order alone, or without an order only the provider that comes first, whatever policies allow, and true asks for the
// fallbacks that a policy would otherwise have to allow.
func TestAllowFallbacksKeepsARequestAtItsProviders(t *testing.T) {
	loadTestCatalog(t)
	const sorted = `{"routing":{"nodes":{"allow":["deployment:azure-gpt-5.6-sol","deployment:openai-gpt-5.6-sol"]}%s},"rules":{"defaults":{"mode":"default","routing":{"sort":[{"by":"deployment.id"}]%s}}}}`
	allowed := composedPolicy(t, fmt.Sprintf(sorted, `,"fallbacks":2`, ""))
	byDeployment := composedPolicy(t, fmt.Sprintf(sorted, "", ""))
	none := composedPolicy(t, fmt.Sprintf(sorted, `,"fallbacks":0`, ""))
	noneByDefault := composedPolicy(t, fmt.Sprintf(sorted, "", `,"fallbacks":0`))
	const azure, openai = "azure-gpt-5.6-sol#0", "openai-gpt-5.6-sol#"
	for _, test := range []struct {
		name, provider string
		config         *policy.Config
		want           []string
	}{
		{"a policy's fallbacks", `{}`, allowed, []string{azure, openai + "0", openai + "1"}},
		{"nothing", `{}`, byDeployment, []string{azure}},
		{"true", `{"allow_fallbacks":true}`, byDeployment, []string{azure, openai + "0", openai + "1"}},
		{"true where a policy allows none", `{"allow_fallbacks":true}`, none, []string{azure}},
		{"true where a default allows none", `{"allow_fallbacks":true}`, noneByDefault, []string{azure}},
		{"false", `{"allow_fallbacks":false}`, allowed, []string{azure}},
		{"false with an order", `{"allow_fallbacks":false,"order":["openai"]}`, allowed, []string{openai + "0", openai + "1"}},
		{"false with an order and no policy", `{"allow_fallbacks":false,"order":["openai"]}`, byDeployment, []string{openai + "0"}},
		{"false with an order of two", `{"allow_fallbacks":false,"order":["openai","azure"]}`, byDeployment, []string{openai + "0", openai + "1", azure}},
		{"an order of one", `{"order":["openai"]}`, byDeployment, []string{openai + "0"}},
		{"an order of two", `{"order":["openai","azure"]}`, byDeployment, []string{openai + "0", openai + "1", azure}},
		{"an order that only narrows", `{"allow_fallbacks":false,"order":["openai","azure"],"only":["azure"]}`, allowed, []string{azure}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := callsAfterFailures(t, RequestInput{Path: "/v1/chat/completions", Policy: test.config,
				Body:                 requestBody("gpt-5.6-sol", `"provider":`+test.provider+`,"messages":[{"role":"user","content":"hi"}]`),
				AvailableCredentials: map[string][]int{"azure": {0}, "openai": {0, 1}}}, AccountFailure)
			if !slices.Equal(got, test.want) {
				t.Fatalf("calls %v, want %v", got, test.want)
			}
		})
	}
	_, err := ResolveRequest(RequestInput{Path: "/v1/chat/completions", Policy: allowed,
		Body:                 requestBody("gpt-5.6-sol", `"provider":{"allow_fallbacks":false,"order":["openai"],"only":["azure"]},"messages":[{"role":"user","content":"hi"}]`),
		AvailableCredentials: map[string][]int{"azure": {0}, "openai": {0, 1}}})
	if got := PublicError(err); got.Code != ErrProviderSelection.Code {
		t.Errorf("an order outside only: %+v", got)
	}
}

// callsAfterFailures lists the pairs that a request calls while each call fails with the same cause.
func callsAfterFailures(t *testing.T, input RequestInput, cause FailureCause) (calls []string) {
	t.Helper()
	resolved, err := ResolveRequest(input)
	if err != nil {
		t.Fatal(err)
	}
	for ; err == nil; resolved, err = resolved.NextPair(nil, cause) {
		calls = append(calls, fmt.Sprintf("%s#%d", resolved.Deployment.ID, resolved.CredentialIndex))
	}
	return calls
}
