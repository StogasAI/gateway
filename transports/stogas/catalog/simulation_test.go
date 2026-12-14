package catalog

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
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
		name              string
		route             Route
		model, tier, mode string
		credentials       map[string][]int
		base              *policy.Config
		credential        func(index int) (RequestPolicy, error)
		eligible          func(index int, deployment string) bool
		pairs, reached    int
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
	}{
		{name: "every pair beyond the fallbacks", model: "gpt-5.6-sol", credentials: map[string][]int{"azure": {0}, "openai": {0}}, pairs: 6, reached: 3},
		{name: "another interface", route: RouteResponses, model: "openai-gpt-5-search-api-2025-10-14", credentials: map[string][]int{"openai": {0}},
			removed: []string{"interface openai"}, code: "model_unavailable"},
		// Deployments without Responses take Responses requests through Chat Completions.
		{name: "Chat Completions for Responses", route: RouteResponses, model: "gpt-oss-120b", credentials: map[string][]int{"azure": {0}},
			pairs: 2, reached: 2},
		{name: "the Chat Completions route that the model field names", route: RouteResponses, model: "route:azure-chat-completions gpt-5.6-sol",
			credentials: map[string][]int{"azure": {0}}, pairs: 5, reached: 3},
		// A policy removes a deployment from its Responses route. It does not send the request
		// through the deployment's Chat Completions route.
		{name: "a routes list without the Responses route", route: RouteResponses, model: "azure-gpt-5.6-sol", credentials: map[string][]int{"azure": {0}},
			base:    compose(`{}`, `{"routing":{"routes":{"allow":["azure-chat-completions"]}}}`),
			removed: []string{"lists azure/azure-gpt-5.6-sol @1"}, code: "model_unavailable"},
		{name: "a missing credential outranks another interface", model: "gpt-5.6-sol", credentials: map[string][]int{"openai": {0}},
			removed: []string{"no_credential azure"}, pairs: 1, reached: 1},
		{name: "exact deployment without a credential", model: "azure-gpt-5.6-sol-us", credentials: map[string][]int{"openai": {0}},
			removed: []string{"no_credential azure"}, code: "model_unavailable"},
		// Fast ranks the deployments at Fast first, and a route without Fast serves at Standard.
		{name: "service tier", model: "gpt-5.6-luna", tier: "fast", credentials: map[string][]int{"azure": {0}, "openai": {0}},
			pairs: 5, reached: 3, first: "openai-gpt-5.6-luna-fast#0"},
		// Flex reaches only deployments at Flex.
		{name: "Flex", model: "gpt-5.6-luna", tier: "flex", credentials: map[string][]int{"azure": {0}, "openai": {0}},
			pairs: 2, reached: 2, first: "azure-gpt-5.6-luna-flex#0"},
		{name: "reasoning mode", route: RouteResponses, model: "gpt-5.5-2026-04-23", mode: "pro", credentials: map[string][]int{"azure": {0}, "openai": {0}},
			removed: []string{"reasoning_mode azure", "reasoning_mode openai"}, code: "reasoning_mode_unavailable"},
		{name: "service tier in a reasoning mode", route: RouteResponses, model: "gpt-5.6-luna", tier: "fast", mode: "pro", credentials: map[string][]int{"azure": {0}, "openai": {0}},
			pairs: 5, reached: 3, first: "openai-gpt-5.6-luna-pro-fast#0"},
		{name: "reasoning mode in every data zone", route: RouteResponses, model: "gpt-6-astra", mode: "pro", credentials: map[string][]int{"azure": {0}},
			removed: []string{"no_credential openai"}, pairs: 4, reached: 3},
		{name: "any model in a reasoning mode", route: RouteResponses, mode: "pro", credentials: map[string][]int{"openai": {0}}, base: unsorted,
			removed: []string{"no_credential azure"}, code: "model_ambiguous"},
		// A group holds a deployment that requires an account option for the credentials that hold it.
		{name: "a group without a required account option", route: RouteResponses, model: "group:gpt-5.6", credentials: map[string][]int{"openai": {0}}, base: unsorted,
			held: []string{"zero-data-retention"}, removed: []string{"account_option openai/openai-gpt-5.6-cyber#0 daybreak-cyber-access", "no_credential azure"},
			code: "model_ambiguous", ambiguous: []string{"gpt-5.6-luna", "gpt-5.6-sol", "gpt-5.6-terra"}},
		{name: "a group with a required account option", route: RouteResponses, model: "group:gpt-5.6", credentials: map[string][]int{"openai": {0}}, base: unsorted,
			held: []string{"daybreak-cyber-access"}, removed: []string{"no_credential azure"},
			code: "model_ambiguous", ambiguous: []string{"gpt-5.6-cyber", "gpt-5.6-luna", "gpt-5.6-sol", "gpt-5.6-terra"}},
		{name: "an exact deployment without its required account option", route: RouteResponses, model: "openai-gpt-5.6-cyber", credentials: map[string][]int{"openai": {0, 1}},
			held: []string{}, removed: []string{
				"account_option openai/openai-gpt-5.6-cyber#0 daybreak-cyber-access", "account_option openai/openai-gpt-5.6-cyber#1 daybreak-cyber-access",
			}, code: "byok_target_unavailable"},
		{name: "an exact deployment with its required account option", route: RouteResponses, model: "openai-gpt-5.6-cyber", credentials: map[string][]int{"openai": {0}},
			held: []string{"daybreak-cyber-access"}, pairs: 1, reached: 1},
		{name: "deployments of one model tie", model: "gpt-5.6-sol", credentials: map[string][]int{"azure": {0}}, base: unsorted,
			removed: []string{"no_credential openai"}, code: "deployment_ambiguous",
			ambiguous: []string{"azure-gpt-5.6-sol", "azure-gpt-5.6-sol-apac", "azure-gpt-5.6-sol-eu", "azure-gpt-5.6-sol-instant", "azure-gpt-5.6-sol-us"}},
		// The test default sorts by release date, so the newest model of a
		// group leads and the older ones follow.
		{name: "every model of a group", model: "group:gpt-6", credentials: map[string][]int{"openai": {0}},
			removed: []string{"no_credential azure"}, pairs: 4, reached: 3},
		{name: "a deployments list of the key", model: "gpt-5.6-sol", credentials: map[string][]int{"azure": {0}, "openai": {0}},
			base: compose(`{}`, `{"routing":{"deployments":{"allow":["azure-gpt-5.6-sol-eu"]}}}`),
			removed: []string{
				"lists azure/azure-gpt-5.6-sol @1", "lists azure/azure-gpt-5.6-sol-apac @1", "lists azure/azure-gpt-5.6-sol-instant @1",
				"lists azure/azure-gpt-5.6-sol-us @1", "lists openai/openai-gpt-5.6-sol @1",
			}, pairs: 1, reached: 1},
		{name: "a providers deny list of the key", model: "gpt-5.6-sol", credentials: map[string][]int{"azure": {0}, "openai": {0}},
			base: compose(`{}`, `{"routing":{"providers":{"deny":["azure"]}}}`),
			removed: []string{
				"lists azure/azure-gpt-5.6-sol @1", "lists azure/azure-gpt-5.6-sol-apac @1", "lists azure/azure-gpt-5.6-sol-eu @1",
				"lists azure/azure-gpt-5.6-sol-instant @1", "lists azure/azure-gpt-5.6-sol-us @1",
			}, pairs: 1, reached: 1},
		{name: "credential targets", model: "gpt-5.6-sol", credentials: map[string][]int{"azure": {0, 1}},
			eligible: func(index int, deployment string) bool { return index == 1 || deployment == "azure-gpt-5.6-sol-us" },
			removed: []string{
				"credential_target azure/azure-gpt-5.6-sol#0", "credential_target azure/azure-gpt-5.6-sol-apac#0",
				"credential_target azure/azure-gpt-5.6-sol-eu#0", "credential_target azure/azure-gpt-5.6-sol-instant#0", "no_credential openai",
			}, pairs: 6, reached: 3},
		// Stogas serves OpenAI only with your own credentials, and this Chutes deployment too.
		{name: "Stogas's account beside your own", model: "gpt-5.6-sol", credentials: map[string][]int{"azure": {0}, "openai": {0, 1}},
			managed: map[string][]int{"openai": {0}}, removed: []string{"credential_kind openai/openai-gpt-5.6-sol#0"}, pairs: 6, reached: 3},
		{name: "only Stogas's account", model: "openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0}},
			managed: map[string][]int{"openai": {0}}, removed: []string{"credential_kind openai/openai-gpt-5.6-sol#0"}, code: "model_unavailable"},
		{name: "a deployment that Stogas serves both ways", model: "chutes-kimi-k3", credentials: map[string][]int{"chutes": {0, 1}},
			managed: map[string][]int{"chutes": {0}}, pairs: 2, reached: 2},
		{name: "a deployment that withdraws Stogas's account", model: "chutes-glm-5.1", credentials: map[string][]int{"chutes": {0, 1}},
			managed: map[string][]int{"chutes": {0}}, removed: []string{"credential_kind chutes/chutes-glm-5.1#0"}, pairs: 1, reached: 1},
		{name: "unusable credential", model: "openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0, 1}},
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
		{name: "deny period of the key", model: "openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0}},
			base:    compose(`{}`, `{"access":{"schedule":{"deny":`+week+`}}}`),
			removed: []string{"schedule openai/openai-gpt-5.6-sol#0 @1"}, code: "schedule_denied"},
		// The simulation has no client address, which no network holds, yet it
		// routes as a request from inside every network does.
		{name: "networks", model: "openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0}}, client: "198.51.100.9",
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
		{name: "credentials beyond one policy's pairs", model: "openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0, 1, 2, 3}},
			removed: []string{"pair_limit openai/openai-gpt-5.6-sol#3"}, pairs: 3, reached: 3},
		{name: "credentials beyond a deployment's pairs", model: "openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0, 1, 2, 3, 4}},
			credential: func(int) (RequestPolicy, error) { return RequestPolicy{Config: policyConfig(3)}, nil },
			removed:    []string{"pair_limit openai/openai-gpt-5.6-sol#3", "pair_limit openai/openai-gpt-5.6-sol#4"}, pairs: 3, reached: 3},
		{name: "credentials share their policy's removal", model: "openai-gpt-5.6-sol", credentials: map[string][]int{"openai": {0, 1}},
			credential: func(int) (RequestPolicy, error) { return RequestPolicy{Config: shared}, nil },
			removed: []string{
				"filter openai/openai-gpt-5.6-sol#0 @0 provider.id == 'azure'",
				"filter openai/openai-gpt-5.6-sol#1 @0 provider.id == 'azure'",
			}, code: "model_unavailable"},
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
			if test.eligible != nil {
				input.CredentialTarget = func(_ schemas.ModelProvider, index int, _ Route, deployment Deployment) (string, bool) {
					return "", test.eligible(index, deployment.ID)
				}
			}
			simulation := SimulateRouting(input, route, test.model, test.tier, test.mode, nil, nil)
			got := describeRemovals(simulation.Removed)
			if !reflect.DeepEqual(got, test.removed) && (len(got) > 0 || len(test.removed) > 0) {
				t.Errorf("removed:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(test.removed, "\n"))
			}
			if code := PublicError(simulation.Err).Code; simulation.Err != nil && code != test.code || simulation.Err == nil && test.code != "" {
				t.Fatalf("error %v, want %s", simulation.Err, test.code)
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
				input.Client = policy.Client{Address: netip.MustParseAddr(test.client)}
			}
			checkRequestPaths(t, simulation, input, route, test.model, test.tier, test.mode, test.code)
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
	simulation := SimulateRouting(input, RouteChat, "gpt-5.6-sol", "", "", nil, nil)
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
	checkRequestPaths(t, simulation, input, RouteChat, "gpt-5.6-sol", "", "", "")
	if simulation.FallbackOrder != policy.FallbackOrderFailure || simulation.FallbackOrderOrigin != nil {
		t.Fatalf("no policy sets a fallback order, and the simulation gives %q from %+v", simulation.FallbackOrder, simulation.FallbackOrderOrigin)
	}
	// A fixed order reaches one path: the first deployment's two credentials, or the first
	// credential of the first two deployments.
	for order, want := range map[string][]string{
		policy.FallbackOrderCredentials: {"azure-gpt-5.6-sol-us#0", "azure-gpt-5.6-sol-us#1"},
		policy.FallbackOrderDeployments: {"azure-gpt-5.6-sol-us#0", "azure-gpt-5.6-sol-instant#0"},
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
		simulation := SimulateRouting(input, RouteChat, "gpt-5.6-sol", "", "", nil, nil)
		if got := reachedPairs(simulation); simulation.Err != nil || !reflect.DeepEqual(got, want) ||
			simulation.FallbackOrder != order || simulation.FallbackOrderOrigin == nil || *simulation.FallbackOrderOrigin != (policy.Origin{Source: 1}) {
			t.Fatalf("%s: reached %v, order %q from %+v, error %v", order, got, simulation.FallbackOrder, simulation.FallbackOrderOrigin, simulation.Err)
		}
		checkRequestPaths(t, simulation, input, RouteChat, "gpt-5.6-sol", "", "", "")
	}
	if simulation := SimulateRouting(RequestInput{Policy: policyConfig(3), AvailableCredentials: input.AvailableCredentials}, RouteChat, "gpt-5.6-sol", "", "", nil, nil); simulation.Order != nil || simulation.FallbacksOrigin != nil {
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
	simulation := SimulateRouting(RequestInput{Policy: config, AvailableCredentials: map[string][]int{"azure": {0}, "openai": {0}}}, RouteChat, "gpt-5.6-sol", "", "", nil, nil)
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
		`"base":{"mode":"default","plugins":{"redaction":{"presets":["email_address"]}}},` +
		`"azure_redaction":{"when":"provider.id == 'azure'","plugins":{"redaction":{}}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
	if err != nil {
		t.Fatal(err)
	}
	simulation := SimulateRouting(RequestInput{Policy: config, AvailableCredentials: map[string][]int{"azure": {0}, "openai": {0}}}, RouteChat, "gpt-5.6-sol", "", "", nil, nil)
	if reached := reachedPairs(simulation); simulation.Err != nil || len(reached) != 2 || len(simulation.Pairs) <= len(reached) {
		t.Fatalf("pairs %v reached %v: %v", describePairs(simulation.Pairs), reached, simulation.Err)
	}
	replaced := []policy.ReplacedDefault{{Setting: "plugins.redaction", Default: policy.Origin{Rule: "base"}, By: policy.Origin{Rule: "azure_redaction"}}}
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
	simulation := SimulateRouting(RequestInput{Policy: config, AvailableCredentials: credentials}, RouteChat, "", "", "", nil, nil)
	if len(simulation.Removed) != maxRemovedCandidates || simulation.Truncated == 0 || PublicError(simulation.Err).Code != "model_unavailable" {
		t.Fatalf("removed %d, truncated %d, error %v", len(simulation.Removed), simulation.Truncated, simulation.Err)
	}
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
		for _, detail := range []string{entry.Expression, map[bool]string{true: "unknown"}[entry.Unknown], entry.Code, strings.Join(entry.Options, ",")} {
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
// failure causes, and fails each pair that it calls with the run's next cause. Together the runs
// call every reached pair and no other, and the run whose every failure is the account's calls
// the pairs in routing order. A simulation that fails, fails every request with code.
func checkRequestPaths(t *testing.T, simulation *RoutingSimulation, input RequestInput, route Route, model, tier, mode, code string) {
	t.Helper()
	body := map[string]any{"messages": []map[string]string{{"role": "user", "content": "hello"}}}
	input.Path = "/v1/chat/completions"
	if route == RouteResponses {
		body, input.Path = map[string]any{"input": "hello"}, "/v1/responses"
	}
	if model != "" {
		body["model"] = model
	}
	if tier != "" {
		body["service_tier"] = tier
	}
	if mode != "" {
		body["reasoning"] = map[string]string{"mode": mode}
	}
	input.Body, _ = json.Marshal(body)
	input.Method = "POST"
	called := map[string]bool{}
	for run := range 1 << simulation.Fallbacks {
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
		for step := 0; err == nil && next != nil; step++ {
			next, err = next.NextPair(nil, FailureCause(run>>step&1))
		}
		if !errors.Is(err, ErrModelUnavailable) || len(path) > 1+simulation.Fallbacks {
			t.Fatalf("run %b: path %v, error %v", run, path, err)
		}
		// Failures of the account follow the routing order, unless the policies fix deployments first.
		if ordered := describePairs(simulation.Pairs); run == 0 && simulation.FallbackOrder != policy.FallbackOrderDeployments &&
			!slices.Equal(path, ordered[:min(len(ordered), 1+simulation.Fallbacks)]) {
			t.Fatalf("failures of the account call %v, routing order %v", path, ordered)
		}
		for _, pair := range path {
			called[pair] = true
		}
	}
	reached := reachedPairs(simulation)
	if len(called) != len(reached) || slices.ContainsFunc(reached, func(pair string) bool { return !called[pair] }) {
		t.Fatalf("requests called %v, simulated %v", slices.Sorted(maps.Keys(called)), reached)
	}
}

// A listing simulates a request for every deployment under one lock. Its requests share the
// expression work of one request, so policies that cost much on each of them end the listing with
// an error and never list a part of what the key reaches.
func TestAReachListingStopsAtOneRequestsExpressionWork(t *testing.T) {
	loadTestCatalog(t)
	numbers := make([]string, 100)
	for index := range numbers {
		numbers[index] = strconv.Itoa(index)
	}
	list := "[" + strings.Join(numbers, ",") + "]"
	sources := make([]policy.ScopedSource, 0, 9)
	for index, scope := range []policy.Scope{policy.OrganizationScope, policy.FolderScope, policy.FolderScope, policy.FolderScope, policy.FolderScope, policy.RoleScope, policy.RoleScope, policy.RoleScope, policy.KeyScope} {
		// Each policy's filter differs, so each has an allowance of its own.
		source, err := policy.CompileSource([]byte(`{"routing":{"filter":"` + list + `.all(a, ` + list + `.all(b, a + b != ` + strconv.Itoa(-1-index) + ` || provider.id == 'none'))"}}`))
		if err != nil {
			t.Fatal(err)
		}
		sources = append(sources, policy.ScopedSource{Scope: scope, ID: strconv.Itoa(index), Value: source})
	}
	config, err := policy.ComposeSources(sources)
	if err != nil {
		t.Fatal(err)
	}
	input := RequestInput{Policy: config, AvailableCredentials: map[string][]int{"anthropic": {0}, "azure": {0}, "openai": {0}}}
	if simulation := SimulateRouting(input, RouteResponses, "openai-gpt-5.6-sol", "", "", nil, nil); simulation.Err != nil {
		t.Fatalf("one request of the key fails: %v", simulation.Err)
	}
	start := time.Now()
	reached, _, err := ReachableDeployments(input, []Route{RouteResponses, RouteChat})
	if err == nil || PublicError(err).Code != "policy_work_limit_exceeded" || reached != nil {
		t.Fatalf("listed %v: %v", reached, err)
	}
	// One request's total is under a second of work.
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("the listing ran for %v", elapsed)
	}
}

func TestReachableDeploymentsListWhatEachInterfaceReaches(t *testing.T) {
	loadTestCatalog(t)
	compose := func(document string) *policy.Config {
		t.Helper()
		sources := make([]policy.ScopedSource, 2)
		for index, text := range []string{`{}`, document} {
			source, err := policy.CompileSource([]byte(text))
			if err != nil {
				t.Fatal(err)
			}
			sources[index] = policy.ScopedSource{Scope: []policy.Scope{policy.OrganizationScope, policy.KeyScope}[index], Value: source}
		}
		config, err := policy.ComposeSources(sources)
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	byok := func(schemas.ModelProvider, int) string { return CredentialStored }
	managed := func(schemas.ModelProvider, int) string { return CredentialManaged }
	week := `[{"days":["mon","tue","wed","thu","fri","sat","sun"],"start":"00:00","end":"24:00","timeZone":"UTC"}]`
	for _, test := range []struct {
		name        string
		credentials map[string][]int
		policy      string
		kind        func(schemas.ModelProvider, int) string
		// held lists the account options that every credential holds.
		held []string
		// listed and absent name deployments that each interface lists or leaves out.
		listed, absent map[Route][]string
		// lacks names the keys that each credential needs, as provider/index, and the request does
		// not send. labels are the keys that would reach more.
		lacks  map[string][]string
		labels []string
	}{
		{name: "the providers that the key holds a credential for", credentials: map[string][]int{"openai": {0}},
			listed: map[Route][]string{RouteResponses: {"openai-gpt-5.6-sol"}, RouteChat: {"openai-gpt-5.6-sol", "openai-gpt-5-search-api-2025-10-14"}},
			// The Search API takes only Chat Completions, and Azure holds no credential.
			absent: map[Route][]string{RouteResponses: {"openai-gpt-5-search-api-2025-10-14", "azure-gpt-5.6-sol"}, RouteChat: {"azure-gpt-5.6-sol"}}},
		{name: "deployments that only some accounts reach", credentials: map[string][]int{"anthropic": {0}}, held: []string{},
			absent: map[Route][]string{RouteResponses: {"anthropic-claude-mythos-5"}}},
		{name: "an account that holds the option", credentials: map[string][]int{"anthropic": {0}}, held: []string{"claude-mythos-access"},
			listed: map[Route][]string{RouteResponses: {"anthropic-claude-mythos-5"}}},
		{name: "a deployment that Stogas serves only with the customer's credential", credentials: map[string][]int{"chutes": {0}}, kind: managed,
			absent: map[Route][]string{RouteChat: {"chutes-glm-5.1"}}},
		{name: "the customer's credential", credentials: map[string][]int{"chutes": {0}}, kind: byok,
			listed: map[Route][]string{RouteChat: {"chutes-glm-5.1"}}},
		{name: "a policy's lists", credentials: map[string][]int{"azure": {0}, "openai": {0}}, policy: `{"routing":{"providers":{"deny":["openai"]}}}`,
			listed: map[Route][]string{RouteResponses: {"azure-gpt-5.6-sol"}}, absent: map[Route][]string{RouteResponses: {"openai-gpt-5.6-sol"}}},
		{name: "a deny period of a rule", credentials: map[string][]int{"azure": {0}, "openai": {0}},
			policy: `{"rules":{"closed":{"when":"provider.id == 'azure'","access":{"schedule":{"deny":` + week + `}}}}}`,
			listed: map[Route][]string{RouteResponses: {"openai-gpt-5.6-sol"}}, absent: map[Route][]string{RouteResponses: {"azure-gpt-5.6-sol"}}},
		// A request skips a pair whose key it does not send, so only the keys that it lacks for
		// every pair of a deployment are named.
		{name: "keys that a request does not send", credentials: map[string][]int{"azure": {0}, "openai": {0, 1}},
			lacks:  map[string][]string{"azure/0": {"eu"}, "openai/0": {"us"}},
			listed: map[Route][]string{RouteResponses: {"openai-gpt-5.6-sol"}}, absent: map[Route][]string{RouteResponses: {"azure-gpt-5.6-sol"}},
			labels: []string{"eu"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := RequestInput{Policy: policyConfig(1), AvailableCredentials: test.credentials, CredentialKind: test.kind}
			if test.policy != "" {
				input.Policy = compose(test.policy)
			}
			if test.held != nil {
				input.CredentialOptions = func(schemas.ModelProvider, int, Deployment) []string { return test.held }
			}
			if test.lacks != nil {
				input.CheckRoots = func(pairs []PlannedPair, _ bool) error {
					var labels []string
					for _, pair := range pairs {
						labels = append(labels, test.lacks[fmt.Sprintf("%s/%d", pair.Provider, pair.Credential)]...)
					}
					if len(labels) == 0 {
						return nil
					}
					return &customerkey.MissingError{Labels: labels, IDs: labels}
				}
			}
			reached, labels, err := ReachableDeployments(input, []Route{RouteResponses, RouteChat})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(labels, test.labels) {
				t.Errorf("labels %v, want %v", labels, test.labels)
			}
			for route, list := range reached {
				if !slices.IsSorted(list) {
					t.Errorf("%s lists %v out of order", route, list)
				}
				// Each listed deployment is one that a request naming it reaches.
				for _, id := range list {
					if simulation := SimulateRouting(input, route, id, "", "", nil, nil); simulation.Err != nil {
						t.Errorf("%s lists %s, which a request does not reach: %v", route, id, simulation.Err)
					}
				}
			}
			for route, ids := range test.listed {
				for _, id := range ids {
					if !slices.Contains(reached[route], id) {
						t.Errorf("%s leaves out %s", route, id)
					}
				}
			}
			for route, ids := range test.absent {
				for _, id := range ids {
					if slices.Contains(reached[route], id) {
						t.Errorf("%s lists %s", route, id)
					}
				}
			}
		})
	}
}
