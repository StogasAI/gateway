package catalog

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// Each case names every pair that some run of failures lets the request call, or the error that it gets. A request
// with its prompt behaves the same, and SimulateRouting lists the calls that server errors lead to.
func TestRoutingReachesTheSamePairsWithAndWithoutAPrompt(t *testing.T) {
	loadTestCatalog(t)
	compose := func(documents ...string) *policy.Config {
		t.Helper()
		sources := make([]policy.ScopedSource, len(documents))
		for index, document := range documents {
			source, err := policy.CompileSource([]byte(document))
			if err != nil {
				t.Fatal(err)
			}
			sources[index] = policy.ScopedSource{Scope: []policy.Scope{policy.OrganizationScope, policy.KeyScope}[index], Value: source}
		}
		// The cases are about requests with fallbacks, which a policy must set.
		counts, err := policy.CompileSource([]byte(`{"routing":{"fallbacks":2}}`))
		if err != nil {
			t.Fatal(err)
		}
		config, err := policy.ComposeSources(append(sources, policy.ScopedSource{Scope: policy.FolderScope, Value: counts}))
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	week := `[{"days":["mon","tue","wed","thu","fri","sat","sun"],"start":"00:00","end":"24:00","timeZone":"UTC"}]`
	shared := compose(`{"routing":{"filter":"provider.id == 'azure'"}}`)
	// unsorted orders nothing, so candidates of several deployments tie.
	unsorted := compose(`{}`)
	expired := APIError{StatusCode: 403, Type: ErrorTypeInvalidRequest, Code: "credential_expired", Message: "credential expired"}
	for _, test := range []struct {
		name string
		// route is the interface of a case that is about one. The others run on Chat Completions and on Responses.
		route Route
		// settings are what the request sets beside its model, as members of its body.
		model, settings string
		credentials     map[string][]int
		base            *policy.Config
		credential      func(index int) (RequestPolicy, error)
		eligible        func(index int, deployment string) bool
		// pairs are those that the request can reach, in routing order.
		pairs []string
		code  string
		// client sends the request that the simulation is compared with.
		client string
		// managed lists Stogas's own credentials by provider. The others are the customer's.
		managed map[string][]int
		// held lists the account options that every credential holds. Nil leaves the options
		// that a deployment requires unchecked.
		held []string
		// access is what the owner of a credential says that its account can call.
		access  map[int]*policy.NodeLists
		message string
	}{
		{name: "every pair beyond the fallbacks", model: "gpt-5.6-sol", credentials: map[string][]int{"azure": {0}, "openai": {0}}, pairs: []string{"azure-gpt-5.6-sol#0", "azure-gpt-5.6-sol-instant#0", "openai-gpt-5.6-sol#0"}},
		// Deployments without Responses take Responses requests through Chat Completions.
		{name: "Chat Completions for Responses", route: RouteResponses, model: "gpt-oss-120b", credentials: map[string][]int{"azure": {0}},
			pairs: []string{"azure-gpt-oss-120b-v1#0", "azure-gpt-oss-120b-v2#0", "azure-gpt-oss-120b-v3#0"}},
		{name: "the Chat Completions route that the model field names", route: RouteResponses, model: "route:azure-chat-completions gpt-5.6-sol",
			credentials: map[string][]int{"azure": {0}}, pairs: []string{"azure-gpt-5.6-sol#0", "azure-gpt-5.6-sol-instant#0", "azure-gpt-5.6-sol-apac#0"}},
		// A policy removes a deployment from its Responses route. It does not send the request
		// through the deployment's Chat Completions route.
		{name: "a routes list without the Responses route", route: RouteResponses, model: "deployment:azure-gpt-5.6-sol", credentials: map[string][]int{"azure": {0}},
			base:    compose(`{}`, `{"routing":{"nodes":{"allow":["route:azure-chat-completions"]}}}`),
			code:    "model_unavailable",
			message: "The routing settings of the key policy allow no deployment for this request. Change the request or the policy."},
		{name: "a provider without a credential", model: "gpt-5.6-sol", credentials: map[string][]int{"openai": {0}},
			pairs: []string{"openai-gpt-5.6-sol#0"}},
		{name: "exact deployment without a credential", model: "deployment:azure-gpt-5.6-sol-us", credentials: map[string][]int{"openai": {0}},
			code:    "model_unavailable",
			message: "No deployment is available for this request. Check the model, provider credentials and routing policies."},
		// Fast ranks the deployments at Fast first, and a route without Fast serves at Standard.
		{name: "service tier", model: "gpt-5.6-luna", settings: `"service_tier":"fast"`, credentials: map[string][]int{"azure": {0}, "openai": {0}},
			pairs: []string{"openai-gpt-5.6-luna-fast#0", "azure-gpt-5.6-luna#0", "azure-gpt-5.6-luna-instant#0"}},
		// Flex reaches only deployments at Flex.
		{name: "Flex", model: "gpt-5.6-luna", settings: `"service_tier":"flex"`, credentials: map[string][]int{"azure": {0}, "openai": {0}},
			pairs: []string{"azure-gpt-5.6-luna-flex#0", "openai-gpt-5.6-luna-flex#0"}},
		{name: "reasoning mode", route: RouteResponses, model: "gpt-5.5-2026-04-23", settings: `"reasoning":{"mode":"pro"}`, credentials: map[string][]int{"azure": {0}, "openai": {0}},
			code:    "reasoning_mode_unavailable",
			message: "This API key can use the model only with reasoning.mode standard."},
		{name: "service tier in a reasoning mode", route: RouteResponses, model: "gpt-5.6-luna", settings: `"service_tier":"fast","reasoning":{"mode":"pro"}`, credentials: map[string][]int{"azure": {0}, "openai": {0}},
			pairs: []string{"openai-gpt-5.6-luna-pro-fast#0", "azure-gpt-5.6-luna-pro#0", "azure-gpt-5.6-luna-pro-instant#0"}},
		{name: "reasoning mode in every data zone", route: RouteResponses, model: "gpt-6-astra", settings: `"reasoning":{"mode":"pro"}`, credentials: map[string][]int{"azure": {0}},
			pairs: []string{"azure-gpt-6-astra-pro#0", "azure-gpt-6-astra-pro-instant#0", "azure-gpt-6-astra-pro-us#0"}},
		{name: "any model in a reasoning mode", route: RouteResponses, settings: `"reasoning":{"mode":"pro"}`, credentials: map[string][]int{"openai": {0}}, base: unsorted,
			code:    "model_ambiguous",
			message: "The request matches several models: gpt-5.6-luna, gpt-5.6-sol, gpt-5.6-terra and 4 more. Name one, or set routing.sort in a policy to choose between them."},
		// A group holds a deployment that requires an account option for the credentials that hold it.
		{name: "a group without a required account option", route: RouteResponses, model: "group:gpt-5.6", credentials: map[string][]int{"openai": {0}}, base: unsorted,
			held:    []string{"zero-data-retention"},
			code:    "model_ambiguous",
			message: "The request matches several models: gpt-5.6-luna, gpt-5.6-sol, gpt-5.6-terra. Name one, or set routing.sort in a policy to choose between them."},
		{name: "a group with a required account option", route: RouteResponses, model: "group:gpt-5.6", credentials: map[string][]int{"openai": {0}}, base: unsorted,
			held:    []string{"daybreak-cyber-access"},
			code:    "model_ambiguous",
			message: "The request matches several models: gpt-5.6-cyber, gpt-5.6-luna, gpt-5.6-sol and 1 more. Name one, or set routing.sort in a policy to choose between them."},
		{name: "an exact deployment without its required account option", route: RouteResponses, model: "deployment:openai-gpt-5.6-cyber", credentials: map[string][]int{"openai": {0, 1}},
			held: []string{}, code: "byok_target_unavailable",
			message: "This model needs a provider account with Daybreak cyber access. If the account has it, turn it on in the credential's account options."},
		{name: "an exact deployment with its required account option", route: RouteResponses, model: "deployment:openai-gpt-5.6-cyber", credentials: map[string][]int{"openai": {0}},
			held: []string{"daybreak-cyber-access"}, pairs: []string{"openai-gpt-5.6-cyber#0"}},
		{name: "deployments of one model tie", model: "gpt-5.6-sol", credentials: map[string][]int{"azure": {0}}, base: unsorted,
			code:    "deployment_ambiguous",
			message: `The request matches several deployments: azure-gpt-5.6-sol, azure-gpt-5.6-sol-apac, azure-gpt-5.6-sol-eu and 2 more. Set routing.sort in a policy to choose between them, such as [{"by": "random()"}].`},
		// By the test's default, the newest model of a group leads, the older ones follow, and one
		// that was made from another comes last.
		{name: "every model of a group", model: "group:gpt-6", credentials: map[string][]int{"openai": {0}},
			pairs: []string{"openai-gpt-6.1-sol#0", "openai-gpt-6-luna#0", "openai-gpt-6-sol#0"}},
		{name: "a deployments list of the key", model: "gpt-5.6-sol", credentials: map[string][]int{"azure": {0}, "openai": {0}},
			base:  compose(`{}`, `{"routing":{"nodes":{"allow":["deployment:azure-gpt-5.6-sol-eu"]}}}`),
			pairs: []string{"azure-gpt-5.6-sol-eu#0"}},
		{name: "a providers deny list of the key", model: "gpt-5.6-sol", credentials: map[string][]int{"azure": {0}, "openai": {0}},
			base:  compose(`{}`, `{"routing":{"nodes":{"deny":["provider:azure"]}}}`),
			pairs: []string{"openai-gpt-5.6-sol#0"}},
		{name: "credential targets", model: "gpt-5.6-sol", credentials: map[string][]int{"azure": {0, 1}},
			eligible: func(index int, deployment string) bool { return index == 1 || deployment == "azure-gpt-5.6-sol-us" },
			pairs:    []string{"azure-gpt-5.6-sol#1", "azure-gpt-5.6-sol-instant#1", "azure-gpt-5.6-sol-apac#1", "azure-gpt-5.6-sol-us#0"}},
		{name: "model access of one credential", model: "deployment:openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0, 1}},
			access: map[int]*policy.NodeLists{0: {Deny: selectors("gpt-5.6-sol")}, 1: {Allow: selectors("group:gpt")}},
			pairs:  []string{"openai-gpt-5.6-sol#1"}},
		{name: "model access of every credential", model: "deployment:openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0, 1}},
			access:  map[int]*policy.NodeLists{0: {Deny: selectors("gpt-5.6-sol")}, 1: {Allow: selectors("group:claude")}},
			code:    "byok_target_unavailable",
			message: "This API key's provider credentials do not have access to this model. If the provider account can call it, add it to a credential's model access."},
		// A credential whose target misses the model may serve it after another change, so the error
		// names everything that can keep a credential from a model.
		{name: "a target and model access", model: "deployment:azure-gpt-5.6-sol-us", credentials: map[string][]int{"azure": {0, 1}},
			eligible: func(index int, _ string) bool { return index == 1 },
			access:   map[int]*policy.NodeLists{1: {Deny: selectors("gpt-5.6-sol")}},
			code:     "byok_target_unavailable",
			message:  "None of this API key's provider credentials can serve this model. Check their Regions, hostings, model access and Azure deployments."},
		// Stogas serves OpenAI only with your own credentials, and this Chutes deployment too.
		{name: "Stogas's account beside your own", model: "gpt-5.6-sol", credentials: map[string][]int{"azure": {0}, "openai": {0, 1}},
			managed: map[string][]int{"openai": {0}}, pairs: []string{"azure-gpt-5.6-sol#0", "azure-gpt-5.6-sol-instant#0", "openai-gpt-5.6-sol#1"}},
		{name: "only Stogas's account", model: "deployment:openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0}},
			managed: map[string][]int{"openai": {0}}, code: "model_unavailable",
			message: "No deployment is available for this request. Check the model, provider credentials and routing policies."},
		{name: "a deployment that Stogas serves both ways", model: "deployment:chutes-kimi-k3", credentials: map[string][]int{"chutes": {0, 1}},
			managed: map[string][]int{"chutes": {0}}, pairs: []string{"chutes-kimi-k3#0", "chutes-kimi-k3#1"}},
		{name: "a deployment that withdraws Stogas's account", model: "deployment:chutes-glm-5.1", credentials: map[string][]int{"chutes": {0, 1}},
			managed: map[string][]int{"chutes": {0}}, pairs: []string{"chutes-glm-5.1#1"}},
		{name: "unusable credential", model: "deployment:openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0, 1}},
			credential: func(index int) (RequestPolicy, error) {
				if index == 0 {
					return RequestPolicy{}, expired
				}
				return RequestPolicy{Config: policyConfig(3)}, nil
			},
			pairs: []string{"openai-gpt-5.6-sol#1"}},
		{name: "undecided condition", model: "gpt-5.6-sol", credentials: map[string][]int{"azure": {0}, "openai": {0}},
			base:  compose(`{"routing":{"sort":[{"by":"blendedPrice(3, 1)"},{"by":"deployment.id"}]},"rules":{"typed":{"when":"deployment.upstream.deploymentType == 'global_standard'","input":{"asciiOnly":true}}}}`),
			pairs: []string{"azure-gpt-5.6-sol#0", "azure-gpt-5.6-sol-instant#0", "azure-gpt-5.6-sol-apac#0"}},
		// A deny period removes only a pair that the filters keep, so a client that waits for the
		// period to end is not refused for another reason then.
		{name: "deny period of a rule", model: "gpt-5.6-sol", credentials: map[string][]int{"azure": {0}, "openai": {0}},
			base:  compose(`{"routing":{"filter":"deployment.id != 'azure-gpt-5.6-sol-eu'"}}`, `{"rules":{"closed":{"when":"provider.id == 'azure'","access":{"schedule":{"deny":`+week+`}}}}}`),
			pairs: []string{"openai-gpt-5.6-sol#0"}},
		{name: "deny period of the key", model: "deployment:openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0}},
			base:    compose(`{}`, `{"access":{"schedule":{"deny":`+week+`}}}`),
			code:    "schedule_denied",
			message: "Requests are not allowed at this time."},
		// The simulation has no client address, which no network holds, yet it
		// routes as a request from inside every network does.
		{name: "networks", model: "deployment:openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0}}, client: "198.51.100.9",
			base:  compose(`{"access":{"networks":{"allow":["198.51.100.0/24"]}}}`, `{"rules":{"office":{"when":"provider.id == 'openai'","access":{"networks":{"allow":["198.51.100.0/28"]}}}}}`),
			pairs: []string{"openai-gpt-5.6-sol#0"}},
		{name: "false and undecided filters", model: "gpt-5.6-sol", credentials: map[string][]int{"azure": {0}, "openai": {0}},
			base:  compose(`{"routing":{"filter":"deployment.upstream.deploymentType == 'global_standard'"}}`),
			pairs: []string{"azure-gpt-5.6-sol#0"}},
		// A provider can have several routes. AWS has Amazon Bedrock's and that of Claude Platform on AWS.
		{name: "every route of a provider", model: "provider:aws claude-fable-5-1", credentials: map[string][]int{"aws": {0}}, pairs: []string{"aws-claude-fable-5-1#0", "aws-claude-fable-5-1-anthropic-hosted#0", "aws-claude-fable-5-1-us#0"}},
		{name: "a provider's routes by the start of their IDs", model: "provider:aws claude-fable-5-1", credentials: map[string][]int{"aws": {0}},
			base:  compose(`{"routing":{"filter":"route.id.startsWith('aws-bedrock-')","sort":[{"by":"deployment.id"}]}}`),
			pairs: []string{"aws-claude-fable-5-1#0", "aws-claude-fable-5-1-us#0"}},
		{name: "a provider's routes by a list of the key", route: RouteResponses, model: "provider:aws gpt-6.1-sol", credentials: map[string][]int{"aws": {0}},
			base:  compose(`{}`, `{"routing":{"nodes":{"allow":["route:aws-bedrock-mantle-openai-responses"]}}}`),
			pairs: []string{"aws-gpt-6.1-sol-us-east-1#0"}},
		{name: "credentials beyond one policy's pairs", model: "deployment:openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0, 1, 2, 3}},
			pairs: []string{"openai-gpt-5.6-sol#0", "openai-gpt-5.6-sol#1", "openai-gpt-5.6-sol#2"}},
		{name: "credentials beyond a deployment's pairs", model: "deployment:openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0, 1, 2, 3, 4}},
			credential: func(int) (RequestPolicy, error) { return RequestPolicy{Config: policyConfig(3)}, nil },
			pairs:      []string{"openai-gpt-5.6-sol#0", "openai-gpt-5.6-sol#1", "openai-gpt-5.6-sol#2"}},
		{name: "credentials share their policy's removal", model: "deployment:openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0, 1}},
			credential: func(int) (RequestPolicy, error) { return RequestPolicy{Config: shared}, nil },
			code:       "model_unavailable",
			message:    "The routing settings of the organization policy allow no deployment for this request. Change the request or the policy."},
		// The request's own fields rule deployments out, each with the reason that a request gets.
		{name: "the request's providers", model: "gpt-5.6-sol", settings: `"provider":{"only":["openai"]}`, credentials: map[string][]int{"azure": {0}, "openai": {0}},
			pairs: []string{"openai-gpt-5.6-sol#0"}},
		{name: "a setting that only some deployments apply", route: RouteChat, model: "group:gpt-5.6", settings: `"logit_bias":{"50256":-91}`, credentials: map[string][]int{"openai": {0}},
			pairs: []string{"openai-gpt-5.6-luna#0", "openai-gpt-5.6-terra#0", "openai-gpt-5.6-sol#0"}},
		{name: "a setting that no deployment applies", route: RouteChat, model: "claude-opus-4-8", settings: `"logit_bias":{"50256":-91}`, credentials: map[string][]int{"anthropic": {0}},
			message: "'logit_bias' is not supported on deployment anthropic-claude-opus-4-8. Remove it, or choose another deployment."},
		{name: "a conversation that one of several accounts holds", route: RouteResponses, model: "gpt-5.6-sol", settings: `"conversation":"conv_1"`,
			credentials: map[string][]int{"azure": {0}, "openai": {0}}, code: "provider_state_unsupported",
			message: "'conversation' refers to content in one provider account, but this request can use 2 credentials. Name the provider in 'model', such as provider:azure, or use an API key with one credential for this model."},
		{name: "the request's own policy", model: "gpt-5.6-sol", settings: `"policy":{"routing":{"filter":"provider.id == 'openai'"}}`, credentials: map[string][]int{"azure": {0}, "openai": {0}},
			base:  compose(`{"delegation":{"requests":{"allow":["routing"]}},"routing":{"sort":[{"by":"deployment.id"}]}}`),
			pairs: []string{"openai-gpt-5.6-sol#0"}},
		{name: "a request policy without its permission", model: "gpt-5.6-sol", settings: `"policy":{"routing":{"filter":"provider.id == 'openai'"}}`, credentials: map[string][]int{"azure": {0}, "openai": {0}},
			message: "The policies of this API key do not allow request policies."},
		{name: "any model", credentials: map[string][]int{"openai": {0}}, base: unsorted,
			code:    "model_ambiguous",
			message: "The request matches several models: gpt-5-search-api-2025-10-14, gpt-5.5-2026-04-23, gpt-5.6-cyber and 8 more. Name one, or set routing.sort in a policy to choose between them."},
	} {
		run := func(t *testing.T, route Route) {
			input := RequestInput{Policy: test.base, AvailableCredentials: test.credentials}
			if input.Policy == nil {
				input.Policy = policyConfig(3)
			}
			if test.credential != nil {
				input.CredentialPolicy = func(_ schemas.ModelProvider, index int) (RequestPolicy, error) { return test.credential(index) }
			}
			if test.managed != nil {
				input.CredentialKind = func(provider schemas.ModelProvider, index int) string {
					if slices.Contains(test.managed[string(provider)], index) {
						return CredentialManaged
					}
					return CredentialStored
				}
			}
			if test.held != nil {
				input.CredentialOptions = func(schemas.ModelProvider, int, Deployment) []string { return test.held }
			}
			if test.access != nil {
				input.CredentialAccess = func(_ schemas.ModelProvider, index int) *policy.NodeLists { return test.access[index] }
			}
			if test.eligible != nil {
				input.CredentialTarget = func(_ schemas.ModelProvider, index int, deployment Deployment) (string, bool) {
					return "", test.eligible(index, deployment.ID)
				}
			}
			if test.client != "" {
				input.Arrival.Client = policy.Client{Address: netip.MustParseAddr(test.client)}
			}
			plan := planPairs(input, route, test.model, test.settings)
			if got := describePairs(plan.Pairs); !slices.Equal(got, test.pairs) {
				t.Errorf("pairs %q", got)
			}
			if refusal := PublicError(plan.Err); plan.Err != nil && (refusal.Code != test.code || refusal.Message != test.message) || plan.Err == nil && test.message != "" {
				t.Fatalf("error %s %q, want %s", refusal.Code, refusal.Message, test.code)
			}
			checkRequestPaths(t, plan, input, route, test.model, test.settings)
		}
		for _, route := range []Route{RouteChat, RouteResponses} {
			if test.route == "" || test.route == route {
				t.Run(test.name+" on "+string(route), func(t *testing.T) { run(t, route) })
			}
		}
	}
}

// Credentials that share a policy share what it decides, and each still leaves for the reason of its own kind.
func TestCredentialsOfEachKindLeaveForTheirOwnReasons(t *testing.T) {
	loadTestCatalog(t).graph.Deployments["openai-gpt-5.6-sol"].StogasManaged = true
	for _, test := range []struct {
		name, policy, settings string
		pairs                  []string
		error                  string
	}{
		{name: "what a provider account keeps", policy: `{"routing":{"fallbacks":2}}`, settings: `"store":true`, pairs: []string{"openai-gpt-5.6-sol#1", "openai-gpt-5.6-sol#2"}},
		{name: "a rule that reads what the gateway does not know", policy: `{"rules":{"read":{"when":"provider.id == 'openai'","redaction":{"customPattern":"secret"}}}}`,
			settings: `"tools":[{"type":"new_tool"}]`, error: "'tools[0].type' has the unknown value 'new_tool', which redaction cannot check."},
		{name: "a rule for one kind of credential", policy: `{"routing":{"filter":"credential.kind == 'managed'"},"rules":{"ours":{"when":"credential.kind == 'managed'","routing":{"nodes":{"deny":["provider:openai"]}}}}}`,
			error: "The routing settings of the organization policy allow no deployment for this request. Change the request or the policy."},
	} {
		t.Run(test.name, func(t *testing.T) {
			source, err := policy.CompileSource([]byte(test.policy))
			if err != nil {
				t.Fatal(err)
			}
			config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
			if err != nil {
				t.Fatal(err)
			}
			plan := planPairs(RequestInput{
				Policy: config, AvailableCredentials: map[string][]int{"openai": {1, 0, 2}},
				CredentialKind: func(_ schemas.ModelProvider, index int) string {
					return map[bool]string{true: CredentialManaged, false: CredentialStored}[index == 0]
				},
			}, RouteResponses, "deployment:openai-gpt-5.6-sol", test.settings)
			if got := describePairs(plan.Pairs); !slices.Equal(got, test.pairs) {
				t.Errorf("pairs %v, want %v", got, test.pairs)
			}
			if message := PublicError(plan.Err).Message; (plan.Err != nil) != (test.error != "") || message != test.error && test.error != "" {
				t.Errorf("error %v, want %q", plan.Err, test.error)
			}
		})
	}
}

// The simulation lists the calls that a server error leads to under each fallback order.
func TestSimulatedCallsFollowTheFallbackOrder(t *testing.T) {
	loadTestCatalog(t)
	for order, want := range map[string]struct{ reached, calls []string }{
		// The next credential of a deployment waits after a server error, unless the policy says that the
		// credentials have capacity of their own. Another deployment follows, with the other credential after a
		// refused key.
		"": {
			[]string{"azure-gpt-5.6-sol-us#0", "azure-gpt-5.6-sol-us#1", "azure-gpt-5.6-sol-instant#0"},
			[]string{"azure-gpt-5.6-sol-us#0", "azure-gpt-5.6-sol-instant#0"},
		},
		policy.FallbackOrderFailure: {
			[]string{"azure-gpt-5.6-sol-us#0", "azure-gpt-5.6-sol-us#1", "azure-gpt-5.6-sol-instant#0"},
			[]string{"azure-gpt-5.6-sol-us#0", "azure-gpt-5.6-sol-instant#0"},
		},
		policy.FallbackOrderCredentials: {
			[]string{"azure-gpt-5.6-sol-us#0", "azure-gpt-5.6-sol-us#1", "azure-gpt-5.6-sol-instant#0"},
			[]string{"azure-gpt-5.6-sol-us#0", "azure-gpt-5.6-sol-us#1"},
		},
		policy.FallbackOrderDeployments: {
			[]string{"azure-gpt-5.6-sol-us#0", "azure-gpt-5.6-sol-instant#0", "azure-gpt-5.6-sol-instant#1"},
			[]string{"azure-gpt-5.6-sol-us#0", "azure-gpt-5.6-sol-instant#0"},
		},
	} {
		routing := `{"routing":{"fallbacks":1,"sort":[{"by":"deployment.id","direction":"desc"}]`
		if order != "" {
			routing += `,"fallbackOrder":"` + order + `"`
		}
		input := RequestInput{Policy: composedPolicy(t, routing+"}}"), AvailableCredentials: map[string][]int{"azure": {0, 1}}}
		plan := planPairs(input, RouteResponses, "gpt-5.6-sol", "")
		if got := describePairs(plan.Pairs); plan.Err != nil || !slices.Equal(got, want.reached) {
			t.Fatalf("%q: reached %v, error %v", order, got, plan.Err)
		}
		calls, err := simulateCalls(t, input, "gpt-5.6-sol", "")
		if got := describePairs(calls); err != nil || !slices.Equal(got, want.calls) {
			t.Fatalf("%q: calls %v, error %v", order, got, err)
		}
		checkRequestPaths(t, plan, input, RouteResponses, "gpt-5.6-sol", "")
	}
}

func TestEachSimulatedCallHasTheRetriesOfItsPolicy(t *testing.T) {
	loadTestCatalog(t)
	source, err := policy.CompileSource([]byte(`{"routing":{"fallbacks":2,"fallbackOrder":"providers","sort":[{"by":"blendedPrice(3, 1)"},{"by":"deployment.id"}]},"rules":{"openai":{"when":"provider.id == 'openai'","routing":{"retries":2}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
	if err != nil {
		t.Fatal(err)
	}
	want := map[schemas.ModelProvider]int{"azure": 0, "openai": 2}
	calls, err := simulateCalls(t, RequestInput{Policy: config, AvailableCredentials: map[string][]int{"azure": {0}, "openai": {0}}}, "gpt-5.6-sol", "")
	seen := map[schemas.ModelProvider]bool{}
	for _, pair := range calls {
		seen[pair.Provider] = true
		if pair.Retries != want[pair.Provider] {
			t.Errorf("%s#%d has %d retries, want %d", pair.Deployment.ID, pair.Credential, pair.Retries, want[pair.Provider])
		}
	}
	if err != nil || !seen["azure"] || !seen["openai"] {
		t.Fatalf("calls %v, error %v", describePairs(calls), err)
	}
	// A request that uses a provider's pair takes the retries that the
	// simulation shows for it.
	for provider, retries := range want {
		input := RequestInput{Policy: config, AvailableCredentials: map[string][]int{string(provider): {0}}, Path: "/v1/responses"}
		input.Body = []byte(`{"model":"gpt-5.6-sol","input":"hello"}`)
		input.CheckCandidate = func(schemas.ModelProvider, int, Deployment) error { return nil }
		resolved, err := ResolveRequest(input)
		if err != nil {
			t.Fatalf("%s request: %v", provider, err)
		}
		if resolved.retries != retries {
			t.Fatalf("%s request takes %d retries, want %d", provider, resolved.retries, retries)
		}
	}
}

// requestBody is the body of a request for model, where it names one, with settings, the members of a JSON object.
func requestBody(model, settings string) []byte {
	members := []string{}
	if model != "" {
		members = append(members, `"model":`+strconv.Quote(model))
	}
	if settings != "" {
		members = append(members, settings)
	}
	return []byte("{" + strings.Join(members, ",") + "}")
}

// toolsOf are the tools of a Responses request by their types, or "" for none.
func toolsOf(types ...string) string {
	if len(types) == 0 {
		return ""
	}
	tools := []string{}
	for _, kind := range types {
		if kind == "function" {
			kind += `","name":"look`
		}
		tools = append(tools, `{"type":"`+kind+`"}`)
	}
	return `"tools":[` + strings.Join(tools, ",") + "]"
}

// planned plans, at now, a request for model on route, with settings beside it and an empty text as its prompt.
func planned(input RequestInput, route Route, model, settings string, now time.Time) (*requestPlan, error) {
	input.now, input.state, input.policyBudget = now, stateAt(now), policy.NewCELBudget()
	var err error
	if input.Fields, err = DecodeRequestBody(requestBody(model, settings), nil); err != nil {
		return nil, err
	}
	input.Fields[promptFields[route][0]] = json.RawMessage(`[{"role":"user","content":""}]`)
	if route == RouteMessages {
		if input, err = input.inResponsesForm(); err != nil {
			return nil, err
		}
		route = RouteResponses
	}
	return planInputRoutes(input, route)
}

// plannedPairs are the pairs that a request can reach, in routing order, or the error that it gets.
type plannedPairs struct {
	Pairs []SimulatedCall
	order string
	Err   error
}

func planPairs(input RequestInput, route Route, model, settings string) plannedPairs {
	plan, err := planned(input, route, model, settings, time.Now())
	if err != nil {
		return plannedPairs{Err: err}
	}
	result := plannedPairs{order: plan.order}
	for _, pair := range plan.choices {
		result.Pairs = append(result.Pairs, SimulatedCall{Provider: pair.candidate.Provider, Deployment: pair.candidate.Deployment, Credential: pair.index})
	}
	return result
}

// simulateCalls simulates a request for model with settings beside it. No client sends it.
func simulateCalls(t *testing.T, input RequestInput, model, settings string) ([]SimulatedCall, error) {
	t.Helper()
	var err error
	if input.Fields, err = DecodeRequestBody(requestBody(model, settings), nil); err != nil {
		t.Fatal(err)
	}
	input.Arrival.Client.Address = netip.Addr{}
	return SimulateRouting(input)
}

func describePairs(pairs []SimulatedCall) []string {
	var described []string
	for _, pair := range pairs {
		described = append(described, fmt.Sprintf("%s#%d", pair.Deployment.ID, pair.Credential))
	}
	return described
}

// checkRequestPaths sends a planned request with a text once for each run of failures, and fails
// each pair that it calls with the run's next one. Together the runs call every planned pair and
// no other, failures that say nothing about other pairs call the pairs in routing order, and
// server errors make the calls that a simulation of a Responses request lists. A plan that fails,
// fails every request and the simulation with the same error.
func checkRequestPaths(t *testing.T, plan plannedPairs, input RequestInput, route Route, model, settings string) {
	t.Helper()
	var calls []string
	if route == RouteResponses {
		simulated, err := simulateCalls(t, input, model, settings)
		if PublicError(err).Message != PublicError(plan.Err).Message {
			t.Fatalf("a simulation gets %v, and a request %v", err, plan.Err)
		}
		calls = describePairs(simulated)
	}
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(requestBody(model, settings), &fields); err != nil {
		t.Fatal(err)
	}
	fields[promptFields[route][0]] = json.RawMessage(`[{"role":"user","content":"hello"}]`)
	input.Body, _ = json.Marshal(fields)
	input.Path = map[Route]string{RouteChat: "/v1/chat/completions", RouteResponses: "/v1/responses", RouteMessages: "/v1/messages"}[route]
	ordered, called := describePairs(plan.Pairs), map[string]bool{}
	byFailure := plan.order == "" || plan.order == policy.FallbackOrderFailure || plan.order == policy.FallbackOrderCredentials
	var walk func(run []failure)
	walk = func(run []failure) {
		var path []string
		input.CheckCandidate = func(_ schemas.ModelProvider, index int, deployment Deployment) error {
			path = append(path, fmt.Sprintf("%s#%d", deployment.ID, index))
			return nil
		}
		next, err := ResolveRequest(input)
		if plan.Err != nil {
			if PublicError(err).Message != PublicError(plan.Err).Message || len(path) != 0 {
				t.Fatalf("request paths %v, error %v, want %v", path, err, plan.Err)
			}
			return
		}
		for _, failed := range run {
			if err == nil {
				next, err = next.NextPair(APIError{RefusedBy: failed.by}, failed.cause)
			}
		}
		if err != nil || len(path) != 1+len(run) {
			t.Fatalf("run %v: path %v, error %v", run, path, err)
		}
		if byFailure && !slices.ContainsFunc(run, func(failed failure) bool { return failed.cause != PairFailure }) && !slices.Equal(path, ordered[:len(path)]) {
			t.Fatalf("failures of single pairs call %v, routing order %v", path, ordered)
		}
		if route == RouteResponses && !slices.ContainsFunc(run, func(failed failure) bool { return failed.cause != DeploymentFailure }) &&
			(!slices.Equal(path, calls[:min(len(path), len(calls))]) || !next.HasNextPair() && len(path) != len(calls)) {
			t.Fatalf("server errors call %v, simulated %v", path, calls)
		}
		for _, pair := range path {
			called[pair] = true
		}
		if next.HasNextPair() {
			for _, way := range waysToFail(next.plan.last.choice.policy().refusers()) {
				walk(append(slices.Clone(run), way))
			}
		}
	}
	walk(nil)
	if plan.Err != nil {
		return
	}
	if len(called) != len(ordered) || slices.ContainsFunc(ordered, func(pair string) bool { return !called[pair] }) {
		t.Fatalf("requests called %v, planned %v", slices.Sorted(maps.Keys(called)), ordered)
	}
}
