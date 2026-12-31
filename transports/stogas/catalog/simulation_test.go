package catalog

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

func TestRoutingSimulationNamesWhatRemovedEachCandidate(t *testing.T) {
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
		name  string
		route Route
		// settings are what the request sets beside its model, as members of its body.
		model, settings string
		credentials     map[string][]int
		base            *policy.Config
		credential      func(index int) (RequestPolicy, error)
		eligible        func(index int, deployment string) bool
		pairs, reached  int
		// first is the pair that a request tries first, when the case is about it.
		first              string
		removed, ambiguous []string
		code               string
		// client sends the request that the simulation is compared with.
		client string
		// managed lists Stogas's own credentials by provider. The others are the customer's.
		managed map[string][]int
		// held lists the account options that every credential holds. Nil leaves the options
		// that a deployment requires unchecked.
		held []string
		// access is what the owner of a credential says that its account can call.
		access map[int]*policy.NodeLists
		// message is the whole error, when the case is about its words.
		message string
	}{
		{name: "every pair beyond the fallbacks", model: "gpt-5.6-sol", credentials: map[string][]int{"azure": {0}, "openai": {0}}, pairs: 6, reached: 3},
		// Deployments without Responses take Responses requests through Chat Completions.
		{name: "Chat Completions for Responses", route: RouteResponses, model: "gpt-oss-120b", credentials: map[string][]int{"azure": {0}},
			pairs: 8, reached: 3},
		{name: "the Chat Completions route that the model field names", route: RouteResponses, model: "route:azure-chat-completions gpt-5.6-sol",
			credentials: map[string][]int{"azure": {0}}, pairs: 5, reached: 3},
		// A policy removes a deployment from its Responses route. It does not send the request
		// through the deployment's Chat Completions route.
		{name: "a routes list without the Responses route", route: RouteResponses, model: "deployment:azure-gpt-5.6-sol", credentials: map[string][]int{"azure": {0}},
			base:    compose(`{}`, `{"routing":{"nodes":{"allow":["route:azure-chat-completions"]}}}`),
			removed: []string{"lists azure/azure-gpt-5.6-sol @1"}, code: "model_unavailable"},
		{name: "a provider without a credential", model: "gpt-5.6-sol", credentials: map[string][]int{"openai": {0}},
			removed: []string{"no_credential azure"}, pairs: 1, reached: 1},
		{name: "exact deployment without a credential", model: "deployment:azure-gpt-5.6-sol-us", credentials: map[string][]int{"openai": {0}},
			removed: []string{"no_credential azure"}, code: "model_unavailable"},
		// Fast ranks the deployments at Fast first, and a route without Fast serves at Standard.
		{name: "service tier", model: "gpt-5.6-luna", settings: `"service_tier":"fast"`, credentials: map[string][]int{"azure": {0}, "openai": {0}},
			pairs: 5, reached: 3, first: "openai-gpt-5.6-luna-fast#0"},
		// Flex reaches only deployments at Flex.
		{name: "Flex", model: "gpt-5.6-luna", settings: `"service_tier":"flex"`, credentials: map[string][]int{"azure": {0}, "openai": {0}},
			pairs: 2, reached: 2, first: "azure-gpt-5.6-luna-flex#0"},
		{name: "reasoning mode", route: RouteResponses, model: "gpt-5.5-2026-04-23", settings: `"reasoning":{"mode":"pro"}`, credentials: map[string][]int{"azure": {0}, "openai": {0}},
			removed: []string{"reasoning_mode azure", "reasoning_mode openai"}, code: "reasoning_mode_unavailable"},
		{name: "service tier in a reasoning mode", route: RouteResponses, model: "gpt-5.6-luna", settings: `"service_tier":"fast","reasoning":{"mode":"pro"}`, credentials: map[string][]int{"azure": {0}, "openai": {0}},
			pairs: 5, reached: 3, first: "openai-gpt-5.6-luna-pro-fast#0"},
		{name: "reasoning mode in every data zone", route: RouteResponses, model: "gpt-6-astra", settings: `"reasoning":{"mode":"pro"}`, credentials: map[string][]int{"azure": {0}},
			removed: []string{"no_credential openai"}, pairs: 4, reached: 3},
		{name: "any model in a reasoning mode", route: RouteResponses, settings: `"reasoning":{"mode":"pro"}`, credentials: map[string][]int{"openai": {0}}, base: unsorted,
			removed: []string{"no_credential azure"}, code: "model_ambiguous"},
		// A group holds a deployment that requires an account option for the credentials that hold it.
		{name: "a group without a required account option", route: RouteResponses, model: "group:gpt-5.6", credentials: map[string][]int{"openai": {0}}, base: unsorted,
			held: []string{"zero-data-retention"}, removed: []string{"account_option openai/openai-gpt-5.6-cyber#0 daybreak-cyber-access", "no_credential azure"},
			code: "model_ambiguous", ambiguous: []string{"gpt-5.6-luna", "gpt-5.6-sol", "gpt-5.6-terra"}},
		{name: "a group with a required account option", route: RouteResponses, model: "group:gpt-5.6", credentials: map[string][]int{"openai": {0}}, base: unsorted,
			held: []string{"daybreak-cyber-access"}, removed: []string{"no_credential azure"},
			code: "model_ambiguous", ambiguous: []string{"gpt-5.6-cyber", "gpt-5.6-luna", "gpt-5.6-sol", "gpt-5.6-terra"}},
		{name: "an exact deployment without its required account option", route: RouteResponses, model: "deployment:openai-gpt-5.6-cyber", credentials: map[string][]int{"openai": {0, 1}},
			held: []string{}, removed: []string{
				"account_option openai/openai-gpt-5.6-cyber#0 daybreak-cyber-access", "account_option openai/openai-gpt-5.6-cyber#1 daybreak-cyber-access",
			}, code: "byok_target_unavailable"},
		{name: "an exact deployment with its required account option", route: RouteResponses, model: "deployment:openai-gpt-5.6-cyber", credentials: map[string][]int{"openai": {0}},
			held: []string{"daybreak-cyber-access"}, pairs: 1, reached: 1},
		{name: "deployments of one model tie", model: "gpt-5.6-sol", credentials: map[string][]int{"azure": {0}}, base: unsorted,
			removed: []string{"no_credential openai"}, code: "deployment_ambiguous",
			ambiguous: []string{"azure-gpt-5.6-sol", "azure-gpt-5.6-sol-apac", "azure-gpt-5.6-sol-eu", "azure-gpt-5.6-sol-instant", "azure-gpt-5.6-sol-us"}},
		// By the test's default, the newest model of a group leads, the older ones follow, and one
		// that was made from another comes last.
		{name: "every model of a group", model: "group:gpt-6", credentials: map[string][]int{"openai": {0}},
			removed: []string{"no_credential aws", "no_credential azure"}, pairs: 5, reached: 3},
		{name: "a deployments list of the key", model: "gpt-5.6-sol", credentials: map[string][]int{"azure": {0}, "openai": {0}},
			base: compose(`{}`, `{"routing":{"nodes":{"allow":["deployment:azure-gpt-5.6-sol-eu"]}}}`),
			removed: []string{
				"lists azure/azure-gpt-5.6-sol @1", "lists azure/azure-gpt-5.6-sol-apac @1", "lists azure/azure-gpt-5.6-sol-instant @1",
				"lists azure/azure-gpt-5.6-sol-us @1", "lists openai/openai-gpt-5.6-sol @1",
			}, pairs: 1, reached: 1},
		{name: "a providers deny list of the key", model: "gpt-5.6-sol", credentials: map[string][]int{"azure": {0}, "openai": {0}},
			base: compose(`{}`, `{"routing":{"nodes":{"deny":["provider:azure"]}}}`),
			removed: []string{
				"lists azure/azure-gpt-5.6-sol @1", "lists azure/azure-gpt-5.6-sol-apac @1", "lists azure/azure-gpt-5.6-sol-eu @1",
				"lists azure/azure-gpt-5.6-sol-instant @1", "lists azure/azure-gpt-5.6-sol-us @1",
			}, pairs: 1, reached: 1},
		{name: "credential targets", model: "gpt-5.6-sol", credentials: map[string][]int{"azure": {0, 1}},
			eligible: func(index int, deployment string) bool { return index == 1 || deployment == "azure-gpt-5.6-sol-us" },
			removed: []string{
				"credential_target azure/azure-gpt-5.6-sol#0", "credential_target azure/azure-gpt-5.6-sol-apac#0",
				"credential_target azure/azure-gpt-5.6-sol-eu#0", "credential_target azure/azure-gpt-5.6-sol-instant#0", "no_credential openai",
			}, pairs: 6, reached: 4},
		{name: "model access of one credential", model: "deployment:openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0, 1}},
			access:  map[int]*policy.NodeLists{0: {Deny: selectors("gpt-5.6-sol")}, 1: {Allow: selectors("group:gpt")}},
			removed: []string{"model_access openai/openai-gpt-5.6-sol#0"}, pairs: 1, reached: 1},
		{name: "model access of every credential", model: "deployment:openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0, 1}},
			access:  map[int]*policy.NodeLists{0: {Deny: selectors("gpt-5.6-sol")}, 1: {Allow: selectors("group:claude")}},
			removed: []string{"model_access openai/openai-gpt-5.6-sol#0", "model_access openai/openai-gpt-5.6-sol#1"},
			code:    "byok_target_unavailable",
			message: "The model access of this key's BYOK credentials leaves this model out. Add the model there if the provider account can call it."},
		// A credential whose target misses the model may serve it after another change, so the error
		// names everything that can keep a credential from a model.
		{name: "a target and model access", model: "deployment:azure-gpt-5.6-sol-us", credentials: map[string][]int{"azure": {0, 1}},
			eligible: func(index int, _ string) bool { return index == 1 },
			access:   map[int]*policy.NodeLists{1: {Deny: selectors("gpt-5.6-sol")}},
			removed:  []string{"credential_target azure/azure-gpt-5.6-sol-us#0", "model_access azure/azure-gpt-5.6-sol-us#1"},
			code:     "byok_target_unavailable",
			message:  "No assigned BYOK credential provides a deployment of this model. Check each credential's Regions, hostings, model access and Azure deployments."},
		// Stogas serves OpenAI only with your own credentials, and this Chutes deployment too.
		{name: "Stogas's account beside your own", model: "gpt-5.6-sol", credentials: map[string][]int{"azure": {0}, "openai": {0, 1}},
			managed: map[string][]int{"openai": {0}}, removed: []string{"credential_kind openai/openai-gpt-5.6-sol#0"}, pairs: 6, reached: 3},
		{name: "only Stogas's account", model: "deployment:openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0}},
			managed: map[string][]int{"openai": {0}}, removed: []string{"credential_kind openai/openai-gpt-5.6-sol#0"}, code: "model_unavailable"},
		{name: "a deployment that Stogas serves both ways", model: "deployment:chutes-kimi-k3", credentials: map[string][]int{"chutes": {0, 1}},
			managed: map[string][]int{"chutes": {0}}, pairs: 2, reached: 2},
		{name: "a deployment that withdraws Stogas's account", model: "deployment:chutes-glm-5.1", credentials: map[string][]int{"chutes": {0, 1}},
			managed: map[string][]int{"chutes": {0}}, removed: []string{"credential_kind chutes/chutes-glm-5.1#0"}, pairs: 1, reached: 1},
		{name: "unusable credential", model: "deployment:openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0, 1}},
			credential: func(index int) (RequestPolicy, error) {
				if index == 0 {
					return RequestPolicy{}, expired
				}
				return RequestPolicy{Config: policyConfig(3)}, nil
			},
			removed: []string{"credential openai/openai-gpt-5.6-sol#0 credential_expired"}, pairs: 1, reached: 1},
		{name: "undecided condition", model: "gpt-5.6-sol", credentials: map[string][]int{"azure": {0}, "openai": {0}},
			base:    compose(`{"routing":{"sort":[{"by":"blendedPrice(3, 1)"},{"by":"deployment.id"}]},"rules":{"typed":{"when":"deployment.upstream.deploymentType == 'global_standard'","input":{"asciiOnly":true}}}}`),
			removed: []string{"condition openai/openai-gpt-5.6-sol#0 @0typed deployment.upstream.deploymentType == 'global_standard'"}, pairs: 5, reached: 3},
		// A deny period removes only a pair that the filters keep, so a client that waits for the
		// period to end is not refused for another reason then.
		{name: "deny period of a rule", model: "gpt-5.6-sol", credentials: map[string][]int{"azure": {0}, "openai": {0}},
			base: compose(`{"routing":{"filter":"deployment.id != 'azure-gpt-5.6-sol-eu'"}}`, `{"rules":{"closed":{"when":"provider.id == 'azure'","access":{"schedule":{"deny":`+week+`}}}}}`),
			removed: []string{
				"filter azure/azure-gpt-5.6-sol-eu#0 @0 deployment.id != 'azure-gpt-5.6-sol-eu'",
				"schedule azure/azure-gpt-5.6-sol#0 @1closed", "schedule azure/azure-gpt-5.6-sol-apac#0 @1closed",
				"schedule azure/azure-gpt-5.6-sol-instant#0 @1closed", "schedule azure/azure-gpt-5.6-sol-us#0 @1closed",
			}, pairs: 1, reached: 1},
		{name: "deny period of the key", model: "deployment:openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0}},
			base:    compose(`{}`, `{"access":{"schedule":{"deny":`+week+`}}}`),
			removed: []string{"schedule openai/openai-gpt-5.6-sol#0 @1"}, code: "schedule_denied"},
		// The simulation has no client address, which no network holds, yet it
		// routes as a request from inside every network does.
		{name: "networks", model: "deployment:openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0}}, client: "198.51.100.9",
			base:  compose(`{"access":{"networks":{"allow":["198.51.100.0/24"]}}}`, `{"rules":{"office":{"when":"provider.id == 'openai'","access":{"networks":{"allow":["198.51.100.0/28"]}}}}}`),
			pairs: 1, reached: 1},
		{name: "false and undecided filters", model: "gpt-5.6-sol", credentials: map[string][]int{"azure": {0}, "openai": {0}},
			base: compose(`{"routing":{"filter":"deployment.upstream.deploymentType == 'global_standard'"}}`),
			removed: []string{
				"filter azure/azure-gpt-5.6-sol-apac#0 @0 deployment.upstream.deploymentType == 'global_standard'",
				"filter azure/azure-gpt-5.6-sol-eu#0 @0 deployment.upstream.deploymentType == 'global_standard'",
				"filter azure/azure-gpt-5.6-sol-instant#0 @0 deployment.upstream.deploymentType == 'global_standard'",
				"filter azure/azure-gpt-5.6-sol-us#0 @0 deployment.upstream.deploymentType == 'global_standard'",
				"filter openai/openai-gpt-5.6-sol#0 @0 deployment.upstream.deploymentType == 'global_standard' unknown",
			}, pairs: 1, reached: 1},
		// A provider can have several routes. AWS has Amazon Bedrock's and that of Claude Platform on AWS.
		{name: "every route of a provider", model: "provider:aws claude-fable-5-1", credentials: map[string][]int{"aws": {0}}, pairs: 3, reached: 3},
		{name: "a provider's routes by the start of their IDs", model: "provider:aws claude-fable-5-1", credentials: map[string][]int{"aws": {0}},
			base:    compose(`{"routing":{"filter":"route.id.startsWith('aws-bedrock-')","sort":[{"by":"deployment.id"}]}}`),
			removed: []string{"filter aws/aws-claude-fable-5-1-anthropic-hosted#0 @0 route.id.startsWith('aws-bedrock-')"}, pairs: 2, reached: 2},
		{name: "a provider's routes by a list of the key", route: RouteResponses, model: "provider:aws gpt-6.1-sol", credentials: map[string][]int{"aws": {0}},
			base:    compose(`{}`, `{"routing":{"nodes":{"allow":["route:aws-bedrock-mantle-openai-responses"]}}}`),
			removed: []string{"lists aws/aws-gpt-6.1-sol @1", "lists aws/aws-gpt-6.1-sol-us @1"}, pairs: 1, reached: 1},
		{name: "credentials beyond one policy's pairs", model: "deployment:openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0, 1, 2, 3}},
			removed: []string{"pair_limit openai/openai-gpt-5.6-sol#3"}, pairs: 3, reached: 3},
		{name: "credentials beyond a deployment's pairs", model: "deployment:openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0, 1, 2, 3, 4}},
			credential: func(int) (RequestPolicy, error) { return RequestPolicy{Config: policyConfig(3)}, nil },
			removed:    []string{"pair_limit openai/openai-gpt-5.6-sol#3", "pair_limit openai/openai-gpt-5.6-sol#4"}, pairs: 3, reached: 3},
		{name: "credentials share their policy's removal", model: "deployment:openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0, 1}},
			credential: func(int) (RequestPolicy, error) { return RequestPolicy{Config: shared}, nil },
			removed: []string{
				"filter openai/openai-gpt-5.6-sol#0 @0 provider.id == 'azure'",
				"filter openai/openai-gpt-5.6-sol#1 @0 provider.id == 'azure'",
			}, code: "model_unavailable"},
		// The request's own fields rule deployments out, each with the reason that a request gets.
		{name: "the request's providers", model: "gpt-5.6-sol", settings: `"provider":{"only":["openai"]}`, credentials: map[string][]int{"azure": {0}, "openai": {0}},
			removed: []string{
				"request azure/azure-gpt-5.6-sol The request's provider field does not list this provider",
				"request azure/azure-gpt-5.6-sol-apac The request's provider field does not list this provider",
				"request azure/azure-gpt-5.6-sol-eu The request's provider field does not list this provider",
				"request azure/azure-gpt-5.6-sol-instant The request's provider field does not list this provider",
				"request azure/azure-gpt-5.6-sol-us The request's provider field does not list this provider",
			}, pairs: 1, reached: 1},
		{name: "a setting that only some deployments apply", model: "group:gpt-5.6", settings: `"logit_bias":{"50256":-91}`, credentials: map[string][]int{"openai": {0}},
			removed: []string{"no_credential azure",
				"request openai/openai-gpt-5.6-cyber logit_bias is not supported on deployment openai-gpt-5.6-cyber. Remove it or choose another deployment.",
			}, pairs: 3, reached: 3},
		{name: "a setting that no deployment applies", model: "claude-opus-4-8", settings: `"logit_bias":{"50256":-91}`, credentials: map[string][]int{"anthropic": {0}},
			removed: []string{"no_credential azure",
				"request anthropic/anthropic-claude-opus-4-8 logit_bias is not supported on deployment anthropic-claude-opus-4-8. Remove it or choose another deployment.",
				"request anthropic/anthropic-claude-opus-4-8-us logit_bias is not supported on deployment anthropic-claude-opus-4-8-us. Remove it or choose another deployment.",
			}, message: "logit_bias is not supported on deployment anthropic-claude-opus-4-8. Remove it or choose another deployment."},
		{name: "a conversation that one of several accounts holds", route: RouteResponses, model: "gpt-5.6-sol", settings: `"conversation":"conv_1"`,
			credentials: map[string][]int{"azure": {0}, "openai": {0}}, code: "provider_state_unsupported"},
		{name: "a Messages request", route: RouteMessages, model: "claude-opus-4-8", settings: `"max_tokens":100,"output_config":{"effort":"low"}`, credentials: map[string][]int{"anthropic": {0}},
			removed: []string{"no_credential azure"}, pairs: 2, reached: 2},
		{name: "a Messages request without its output limit", route: RouteMessages, model: "claude-opus-4-8", credentials: map[string][]int{"anthropic": {0}}, message: "max_tokens: Field required"},
		{name: "the request's own policy", model: "gpt-5.6-sol", settings: `"policy":{"routing":{"filter":"provider.id == 'openai'"}}`, credentials: map[string][]int{"azure": {0}, "openai": {0}},
			base: compose(`{"delegation":{"requests":{"allow":["routing"]}},"routing":{"sort":[{"by":"deployment.id"}]}}`),
			removed: []string{
				"filter azure/azure-gpt-5.6-sol#0 @2 provider.id == 'openai'",
				"filter azure/azure-gpt-5.6-sol-apac#0 @2 provider.id == 'openai'",
				"filter azure/azure-gpt-5.6-sol-eu#0 @2 provider.id == 'openai'",
				"filter azure/azure-gpt-5.6-sol-instant#0 @2 provider.id == 'openai'",
				"filter azure/azure-gpt-5.6-sol-us#0 @2 provider.id == 'openai'",
			}, pairs: 1, reached: 1},
		{name: "a request policy without its permission", model: "gpt-5.6-sol", settings: `"policy":{"routing":{"filter":"provider.id == 'openai'"}}`, credentials: map[string][]int{"azure": {0}, "openai": {0}},
			message: "The policies of this API key do not allow request policies."},
		{name: "any model", credentials: map[string][]int{"openai": {0}}, base: unsorted,
			removed: []string{"no_credential anthropic", "no_credential aws", "no_credential azure", "no_credential chutes", "no_credential google-cloud"}, code: "model_ambiguous"},
	} {
		t.Run(test.name, func(t *testing.T) {
			route := RouteChat
			if test.route != "" {
				route = test.route
			}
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
			simulation := simulate(input, route, test.model, test.settings)
			got := describeRemovals(simulation.Removed)
			if !reflect.DeepEqual(got, test.removed) && (len(got) > 0 || len(test.removed) > 0) {
				t.Errorf("removed:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(test.removed, "\n"))
			}
			if code := PublicError(simulation.Err).Code; simulation.Err != nil && code != test.code || (simulation.Err != nil) != (test.code != "" || test.message != "") {
				t.Fatalf("error %s %v, want %s", code, simulation.Err, test.code)
			}
			if test.message != "" && PublicError(simulation.Err).Message != test.message {
				t.Errorf("error %v, want %q", simulation.Err, test.message)
			}
			if test.ambiguous != nil && !reflect.DeepEqual(simulation.Ambiguous, test.ambiguous) || strings.HasSuffix(test.code, "_ambiguous") && len(simulation.Ambiguous) < 2 {
				t.Errorf("ambiguous %v", simulation.Ambiguous)
			}
			// The simulation lists every tie; the error names three and counts the rest.
			if tied := simulation.Ambiguous; len(tied) > 0 {
				named := strings.Join(tied[:min(3, len(tied))], ", ")
				if more := len(tied) - 3; more > 0 {
					named += fmt.Sprintf(" and %d more", more)
				}
				if message := PublicError(simulation.Err).Message; !strings.Contains(message, " "+named+" tie in the routing order.") {
					t.Errorf("ambiguity error %q, want %q", message, named)
				}
			}
			if len(simulation.Pairs) != test.pairs || len(reachedPairs(simulation)) != test.reached || test.first != "" && describePairs(simulation.Pairs)[0] != test.first {
				t.Errorf("pairs %v, reached %v", describePairs(simulation.Pairs), reachedPairs(simulation))
			}
			// Requests reach the simulated pairs, or fail as simulated.
			if test.client != "" {
				input.Arrival.Client = policy.Client{Address: netip.MustParseAddr(test.client)}
			}
			checkRequestPaths(t, simulation, input, route, test.model, test.settings, test.code)
		})
	}
}

// Credentials that share a policy share what it decides, and each still leaves with the reason of its own kind.
func TestRoutingSimulationNamesWhyEachCredentialLeft(t *testing.T) {
	loadTestCatalog(t).graph.Deployments["openai-gpt-5.6-sol"].StogasManaged = true
	unknown := "tools[0].type has the unknown value 'new_tool', which redaction cannot check"
	for _, test := range []struct {
		name, policy, settings string
		removed                []string
		error                  string
	}{
		{name: "what a provider account keeps", policy: `{}`, settings: `"store":true`, removed: []string{
			"request openai/openai-gpt-5.6-sol#0 store needs your own provider credential, because Stogas's provider accounts keep nothing for a request. Omit store or set it to false.",
		}},
		{name: "a rule that reads what the gateway does not know", policy: `{"rules":{"read":{"when":"provider.id == 'openai'","redaction":{"customPattern":"secret"}}}}`,
			settings: `"tools":[{"type":"new_tool"}]`, removed: []string{
				"hosted_tool openai/openai-gpt-5.6-sol#0", "request openai/openai-gpt-5.6-sol#1 " + unknown, "request openai/openai-gpt-5.6-sol#2 " + unknown,
			}, error: unknown},
		{name: "a rule for one kind of credential", policy: `{"routing":{"filter":"credential.kind == 'managed'"},"rules":{"ours":{"when":"credential.kind == 'managed'","routing":{"nodes":{"deny":["provider:openai"]}}}}}`,
			removed: []string{
				"filter openai/openai-gpt-5.6-sol#1 @0 credential.kind == 'managed'", "filter openai/openai-gpt-5.6-sol#2 @0 credential.kind == 'managed'",
				"lists openai/openai-gpt-5.6-sol#0 @0ours",
			}, error: "The routing lists and filters of the organization policy leave no deployment for this request. Change the request or the policy."},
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
			simulation := simulate(RequestInput{
				Policy: config, AvailableCredentials: map[string][]int{"openai": {1, 0, 2}},
				CredentialKind: func(_ schemas.ModelProvider, index int) string {
					return map[bool]string{true: CredentialManaged, false: CredentialStored}[index == 0]
				},
			}, RouteResponses, "deployment:openai-gpt-5.6-sol", test.settings)
			if got := describeRemovals(simulation.Removed); !slices.Equal(got, test.removed) {
				t.Errorf("removed:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(test.removed, "\n"))
			}
			if message := PublicError(simulation.Err).Message; (simulation.Err != nil) != (test.error != "") || message != test.error && test.error != "" {
				t.Errorf("error %v, want %q", simulation.Err, test.error)
			}
		})
	}
}

func TestRoutingSimulationLocatesOrderAndFallbacks(t *testing.T) {
	loadTestCatalog(t)
	org, err := policy.CompileSource([]byte(`{"routing":{"fallbacks":1},"rules":{"newest":{"mode":"default","routing":{"sort":[{"by":"deployment.id","direction":"desc"}]}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: org}})
	if err != nil {
		t.Fatal(err)
	}
	input := RequestInput{Policy: config, AvailableCredentials: map[string][]int{"azure": {0}}}
	simulation := simulate(input, RouteChat, "gpt-5.6-sol", "")
	if simulation.Err != nil || len(reachedPairs(simulation)) != 2 || simulation.Fallbacks != 1 ||
		simulation.Order == nil || *simulation.Order != (policy.Origin{Rule: "newest"}) ||
		len(simulation.Sort) != 1 || simulation.Sort[0].Sort.By != "deployment.id" || simulation.Sort[0].Origin != (policy.Origin{Rule: "newest"}) ||
		simulation.FallbacksOrigin == nil || *simulation.FallbacksOrigin != (policy.Origin{}) {
		t.Fatalf("simulation %+v", simulation)
	}
	want := []string{"azure-gpt-5.6-sol-us#0", "azure-gpt-5.6-sol-instant#0", "azure-gpt-5.6-sol-eu#0", "azure-gpt-5.6-sol-apac#0", "azure-gpt-5.6-sol#0"}
	if got := describePairs(simulation.Pairs); !reflect.DeepEqual(got, want) {
		t.Fatalf("pairs %v", got)
	}
	checkRequestPaths(t, simulation, input, RouteChat, "gpt-5.6-sol", "", "")
	if simulation.FallbackOrder != policy.FallbackOrderFailure || simulation.FallbackOrderOrigin != nil {
		t.Fatalf("no policy sets a fallback order, and the simulation gives %q from %+v", simulation.FallbackOrder, simulation.FallbackOrderOrigin)
	}
	// The next credential of a deployment follows also after a server error, but not where the balance does not cover
	// the deployment. Another deployment always follows, with the other credential after a refused key.
	for order, want := range map[string][]string{
		policy.FallbackOrderCredentials: {"azure-gpt-5.6-sol-us#0", "azure-gpt-5.6-sol-us#1", "azure-gpt-5.6-sol-instant#0"},
		policy.FallbackOrderDeployments: {"azure-gpt-5.6-sol-us#0", "azure-gpt-5.6-sol-instant#0", "azure-gpt-5.6-sol-instant#1"},
	} {
		key, err := policy.CompileSource([]byte(`{"routing":{"fallbackOrder":"` + order + `"}}`))
		if err != nil {
			t.Fatal(err)
		}
		config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: org}, {Scope: policy.KeyScope, Value: key}})
		if err != nil {
			t.Fatal(err)
		}
		input := RequestInput{Policy: config, AvailableCredentials: map[string][]int{"azure": {0, 1}}}
		simulation := simulate(input, RouteChat, "gpt-5.6-sol", "")
		if got := reachedPairs(simulation); simulation.Err != nil || !reflect.DeepEqual(got, want) ||
			simulation.FallbackOrder != order || simulation.FallbackOrderOrigin == nil || *simulation.FallbackOrderOrigin != (policy.Origin{Source: 1}) {
			t.Fatalf("%s: reached %v, order %q from %+v, error %v", order, got, simulation.FallbackOrder, simulation.FallbackOrderOrigin, simulation.Err)
		}
		checkRequestPaths(t, simulation, input, RouteChat, "gpt-5.6-sol", "", "")
	}
	if simulation := simulate(RequestInput{Policy: policyConfig(3), AvailableCredentials: input.AvailableCredentials}, RouteChat, "gpt-5.6-sol", ""); simulation.Order != nil || simulation.FallbacksOrigin != nil {
		t.Fatalf("default settings have origins: %+v", simulation)
	}
}

func TestRoutingSimulationGivesEachPairTheRetriesOfItsPolicy(t *testing.T) {
	loadTestCatalog(t)
	source, err := policy.CompileSource([]byte(`{"routing":{"sort":[{"by":"blendedPrice(3, 1)"},{"by":"deployment.id"}]},"rules":{"openai":{"when":"provider.id == 'openai'","routing":{"retries":2}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
	if err != nil {
		t.Fatal(err)
	}
	want := map[schemas.ModelProvider]int{"azure": 0, "openai": 2}
	simulation := simulate(RequestInput{Policy: config, AvailableCredentials: map[string][]int{"azure": {0}, "openai": {0}}}, RouteChat, "gpt-5.6-sol", "")
	seen := map[schemas.ModelProvider]bool{}
	for _, pair := range simulation.Pairs {
		seen[pair.Provider] = true
		if pair.Retries != want[pair.Provider] {
			t.Errorf("%s#%d has %d retries, want %d", pair.Deployment.ID, pair.Credential, pair.Retries, want[pair.Provider])
		}
	}
	if simulation.Err != nil || !seen["azure"] || !seen["openai"] {
		t.Fatalf("pairs %v, error %v", describePairs(simulation.Pairs), simulation.Err)
	}
	// A request that uses a provider's pair takes the retries that the
	// simulation shows for it.
	for provider, retries := range want {
		input := RequestInput{Policy: config, AvailableCredentials: map[string][]int{string(provider): {0}}, Path: "/v1/chat/completions", Method: "POST"}
		input.Body, _ = json.Marshal(map[string]any{"model": "gpt-5.6-sol", "messages": []map[string]string{{"role": "user", "content": "hello"}}})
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

// Each pair that a request reaches lists the defaults that a requirement replaces on it, from
// the rules that match its deployment. The pairs that no request reaches list nothing.
func TestRoutingSimulationNamesTheDefaultsThatEachReachedPairReplaces(t *testing.T) {
	loadTestCatalog(t)
	source, err := policy.CompileSource([]byte(`{"routing":{"fallbacks":1,"sort":[{"by":"provider.id","direction":"desc"},{"by":"deployment.id"}]},"rules":{` +
		`"base":{"mode":"default","redaction":{"presets":["email_address"]}},` +
		`"azure_redaction":{"when":"provider.id == 'azure'","redaction":{}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
	if err != nil {
		t.Fatal(err)
	}
	simulation := simulate(RequestInput{Policy: config, AvailableCredentials: map[string][]int{"azure": {0}, "openai": {0}}}, RouteChat, "gpt-5.6-sol", "")
	if reached := reachedPairs(simulation); simulation.Err != nil || len(reached) != 2 || len(simulation.Pairs) <= len(reached) {
		t.Fatalf("pairs %v reached %v: %v", describePairs(simulation.Pairs), reached, simulation.Err)
	}
	replaced := []policy.ReplacedDefault{{Setting: "redaction", Default: policy.Origin{Rule: "base"}, By: policy.Origin{Rule: "azure_redaction"}}}
	providers := map[schemas.ModelProvider]bool{}
	for _, pair := range simulation.Pairs {
		var want []policy.ReplacedDefault
		if pair.Reached {
			providers[pair.Provider] = true
			if pair.Provider == "azure" {
				want = replaced
			}
		}
		if !reflect.DeepEqual(pair.ReplacedDefaults, want) {
			t.Errorf("%s#%d replaced %+v, want %+v", pair.Deployment.ID, pair.Credential, pair.ReplacedDefaults, want)
		}
	}
	if !providers["azure"] || !providers["openai"] {
		t.Fatalf("reached %v", reachedPairs(simulation))
	}
}

func TestRoutingSimulationBoundsItsRemovals(t *testing.T) {
	loadTestCatalog(t)
	source, err := policy.CompileSource([]byte(`{"routing":{"filter":"provider.id == 'none'"}}`))
	if err != nil {
		t.Fatal(err)
	}
	config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
	if err != nil {
		t.Fatal(err)
	}
	indexes := make([]int, 40)
	for index := range indexes {
		indexes[index] = index
	}
	credentials := map[string][]int{"anthropic": indexes, "azure": indexes, "chutes": indexes, "openai": indexes}
	simulation := simulate(RequestInput{Policy: config, AvailableCredentials: credentials}, RouteChat, "", "")
	if len(simulation.Removed) != maxRemovedCandidates || simulation.Truncated == 0 || PublicError(simulation.Err).Code != "model_unavailable" {
		t.Fatalf("removed %d, truncated %d, error %v", len(simulation.Removed), simulation.Truncated, simulation.Err)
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

func simulate(input RequestInput, route Route, model, settings string) *RoutingSimulation {
	input.Body = requestBody(model, settings)
	return SimulateRouting(input, route)
}

func describeRemovals(removed []RemovedCandidate) []string {
	var described []string
	for _, entry := range removed {
		text := entry.Reason + " " + string(entry.Provider)
		if entry.Deployment != "" {
			text += "/" + entry.Deployment
		}
		if entry.Credential != nil {
			text += fmt.Sprintf("#%d", *entry.Credential)
		}
		if entry.Origin != nil {
			text += fmt.Sprintf(" @%d%s", entry.Origin.Source, entry.Origin.Rule)
		}
		for _, detail := range []string{entry.Expression, map[bool]string{true: "unknown"}[entry.Unknown], entry.Code, entry.Message, strings.Join(entry.Options, ",")} {
			if detail != "" {
				text += " " + detail
			}
		}
		described = append(described, text)
	}
	slices.Sort(described)
	return described
}

func describePairs(pairs []SimulatedPair) []string {
	described := make([]string, len(pairs))
	for index, pair := range pairs {
		described[index] = fmt.Sprintf("%s#%d", pair.Deployment.ID, pair.Credential)
	}
	return described
}

// reachedPairs describes the simulated pairs that a request reaches, in routing order.
func reachedPairs(simulation *RoutingSimulation) []string {
	var reached []string
	for _, pair := range simulation.Pairs {
		if pair.Reached {
			reached = append(reached, fmt.Sprintf("%s#%d", pair.Deployment.ID, pair.Credential))
		}
	}
	return reached
}

// checkRequestPaths sends a text request with the simulation's inputs once for each run of
// failures, and fails each pair that it calls with the run's next one. Together the runs
// call every reached pair and no other, and failures that say nothing about other pairs call
// the pairs in routing order. A simulation that fails, fails every request with code.
func checkRequestPaths(t *testing.T, simulation *RoutingSimulation, input RequestInput, route Route, model, settings, code string) {
	t.Helper()
	prompts := map[Route]string{RouteChat: "messages", RouteResponses: "input", RouteMessages: "messages"}
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(requestBody(model, settings), &fields); err != nil {
		t.Fatal(err)
	}
	fields[prompts[route]] = json.RawMessage(`[{"role":"user","content":"hello"}]`)
	input.Body, _ = json.Marshal(fields)
	input.Method, input.Path = "POST", map[Route]string{RouteChat: "/v1/chat/completions", RouteResponses: "/v1/responses", RouteMessages: "/v1/messages"}[route]
	ordered, called := describePairs(simulation.Pairs), map[string]bool{}
	byFailure := simulation.FallbackOrder == policy.FallbackOrderFailure || simulation.FallbackOrder == policy.FallbackOrderCredentials
	var walk func(run []failure)
	walk = func(run []failure) {
		var path []string
		input.CheckCandidate = func(_ schemas.ModelProvider, index int, deployment Deployment) error {
			path = append(path, fmt.Sprintf("%s#%d", deployment.ID, index))
			return nil
		}
		next, err := ResolveRequest(input)
		if simulation.Err != nil {
			if PublicError(err).Code != code || len(path) != 0 {
				t.Fatalf("request paths %v, error %v", path, err)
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
	if simulation.Err != nil {
		return
	}
	reached := reachedPairs(simulation)
	if len(called) != len(reached) || slices.ContainsFunc(reached, func(pair string) bool { return !called[pair] }) {
		t.Fatalf("requests called %v, simulated %v", slices.Sorted(maps.Keys(called)), reached)
	}
}
