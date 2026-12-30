package catalog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

func TestRequestPoliciesAreConsumedForChatAndResponses(t *testing.T) {
	loadTestCatalog(t)
	for _, path := range []string{"/v1/chat/completions", "/v1/responses"} {
		t.Run(path, func(t *testing.T) {
			source, err := policy.CompileSource([]byte(`{"delegation":{"requests":{"allow":["routing.filter"]}},"routing":{"fallbacks":1}}`))
			if err != nil {
				t.Fatal(err)
			}
			config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
			if err != nil {
				t.Fatal(err)
			}
			content := `"messages":[{"role":"user","content":"hello"}]`
			if path == "/v1/responses" {
				content = `"input":"hello"`
			}
			body := []byte(`{"model":"gpt-5.6-sol",` + content + `,"policy":{"routing":{"filter": "deployment.id == \"azure-gpt-5.6-sol\""}}}`)
			resolved, err := ResolveRequest(RequestInput{Body: body, Method: "POST", Path: path, Policy: config})
			if err != nil {
				t.Fatal(err)
			}
			for _, candidate := range []*ResolvedRequest{resolved} {
				if candidate.Provider != schemas.Azure {
					t.Fatal("request filter was not applied")
				}
				if _, found := candidate.RawBody()["policy"]; found {
					t.Fatal("request policy reached the provider body")
				}
				upstream, err := candidate.ToBifrost(schemas.NewBifrostContext(t.Context(), schemas.NoDeadline))
				if err != nil {
					t.Fatal(err)
				}
				raw, err := json.Marshal(upstream)
				if err != nil || bytes.Contains(raw, []byte("provider.id")) {
					t.Fatalf("request policy reached upstream: %v", err)
				}
			}
			permission := config.RequestPermission
			config.RequestPermission = 0
			if _, err := ResolveRequest(RequestInput{Body: body, Method: "POST", Path: path, Policy: config}); err == nil {
				t.Fatal("denied request policy was accepted")
			}
			config.RequestPermission = permission
			for _, invalid := range []string{
				`{"version":1,"version":1,"routing":{"filter": "has(provider.id)"}}`,
				`{"routing":{"filter": "\"�\" in request.model"}}`,
			} {
				body := []byte(`{"model":"gpt-5.6-sol",` + content + `,"policy":` + invalid + `}`)
				if _, err := ResolveRequest(RequestInput{Body: body, Method: "POST", Path: path, Policy: config}); err == nil {
					t.Fatal("malformed raw policy was accepted")
				}
			}
		})
	}
}

func policyChatBody(extra string) []byte {
	return []byte(`{"model":"gpt-5.6-sol","messages":[{"role":"user","content":"hello"}]` + extra + `}`)
}

// testDefaultSort orders like the default that new organizations get, with
// deployment ID in place of random() so that tests repeat.
func testDefaultSort() []policy.Sort {
	return []policy.Sort{{By: "model.baseModelIds != []"}, {By: "model.releaseDate", Direction: "desc"}, {By: "blendedPrice(3, 1)"}, {By: "deployment.id"}}
}

// compileQuery compiles the routing of a policy that sets a filter, an order or both.
func compileQuery(filter string, order ...policy.Sort) (*policy.Query, error) {
	routing := map[string]any{}
	if filter != "" {
		routing["filter"] = filter
	}
	if order != nil {
		routing["sort"] = order
	}
	raw, err := json.Marshal(map[string]any{"routing": routing})
	if err != nil {
		return nil, err
	}
	source, err := policy.CompileSource(raw)
	if err != nil {
		return nil, err
	}
	return source.Config.Routing.Query, nil
}

// policyConfig allows a request this many deployment and credential pairs.
func policyConfig(pairs int) *policy.Config {
	query, err := compileQuery("", testDefaultSort()...)
	if err != nil {
		panic(err)
	}
	return &policy.Config{
		Routing: policy.Routing{Fallbacks: pairs - 1, Query: query},
	}
}

// composedPolicy composes one organization policy.
func composedPolicy(t *testing.T, raw string) *policy.Config {
	t.Helper()
	source, err := policy.CompileSource([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
	if err != nil {
		t.Fatal(err)
	}
	return config
}

// selectors reads a list as a policy holds it.
func selectors(entries ...string) *policy.Selectors {
	raw, _ := json.Marshal(entries)
	list := &policy.Selectors{}
	if err := json.Unmarshal(raw, list); err != nil {
		panic(err)
	}
	return list
}

// deployments is a list of deployments by their IDs. An entry that states a kind stays as it is.
func deployments(ids ...string) *policy.Selectors {
	entries := slices.Clone(ids)
	for i, id := range ids {
		if !strings.Contains(id, ":") {
			entries[i] = "deployment:" + id
		}
	}
	return selectors(entries...)
}

// allowDeployments is the routing.nodes of one policy that allows these alone.
func allowDeployments(ids ...string) []*policy.NodeLists {
	return []*policy.NodeLists{{Allow: deployments(ids...)}}
}

// orderedQuery lists deployments first, then applies the test default.
func orderedQuery(t *testing.T, filter string, ids ...string) *policy.Query {
	t.Helper()
	return mustRouting(t, filter, append([]policy.Sort{{Order: deployments(ids...)}}, testDefaultSort()...))
}

func resolvePolicyChat(t *testing.T, config *policy.Config, extra string) (*ResolvedRequest, error) {
	t.Helper()
	return ResolveRequest(RequestInput{
		Body:   policyChatBody(extra),
		Method: "POST",
		Path:   "/v1/chat/completions",
		Policy: config,
	})
}

func TestRoutingFallbacksFollowCandidateOrderWithinTheirSlots(t *testing.T) {
	loadTestCatalog(t)
	unavailable := errors.New("local credential unavailable")
	for _, test := range []struct {
		name        string
		config      *policy.Config
		extra       string
		want        []schemas.ModelProvider
		failFirst   bool
		wantFailure bool
	}{
		// Equal prices: the test default's last criterion, deployment ID, puts
		// azure-gpt-5.6-sol first.
		{"policy order", policyConfig(3), "", []schemas.ModelProvider{schemas.Azure}, false, false},
		{"policy order falls back by default", policyConfig(3), "", []schemas.ModelProvider{schemas.Azure, schemas.OpenAI}, true, false},
		{"policy order with fallback", policyConfig(2), "", []schemas.ModelProvider{schemas.Azure, schemas.OpenAI}, true, false},
		{"explicit order without fallback", policyConfig(3), `,"provider":{"order":["openai","azure"]}`, []schemas.ModelProvider{schemas.OpenAI}, false, false},
		{"explicit order falls back by default", policyConfig(3), `,"provider":{"order":["openai","azure"]}`, []schemas.ModelProvider{schemas.OpenAI, schemas.Azure}, true, false},
		{"one pair never falls back", policyConfig(1), `,"provider":{"order":["openai"]}`, []schemas.ModelProvider{schemas.OpenAI}, true, true},
		{"explicit fallback", policyConfig(2), `,"provider":{"order":["openai","azure"]}`, []schemas.ModelProvider{schemas.OpenAI, schemas.Azure}, true, false},
		{"client order", policyConfig(2), `,"provider":{"order":["azure","openai"]}`, []schemas.ModelProvider{schemas.Azure, schemas.OpenAI}, true, false},
		// Provider names match as model field IDs do.
		{"client order by alias in another case", policyConfig(2), `,"provider":{"order":["Azure_OpenAI","OpenAI"]}`, []schemas.ModelProvider{schemas.Azure, schemas.OpenAI}, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			var attempts []schemas.ModelProvider
			resolved, err := ResolveRequest(RequestInput{
				Body: policyChatBody(test.extra), Method: "POST", Path: "/v1/chat/completions", Policy: test.config,
				CredentialTarget: func(_ schemas.ModelProvider, _ int, deployment Deployment) (string, bool) {
					return "", deployment.ID == "openai-gpt-5.6-sol" || deployment.ID == "azure-gpt-5.6-sol"
				},
				CheckCandidate: func(provider schemas.ModelProvider, _ int, _ Deployment) error {
					attempts = append(attempts, provider)
					if test.failFirst && len(attempts) == 1 {
						return unavailable
					}
					return nil
				},
			})
			if !reflect.DeepEqual(attempts, test.want) {
				t.Fatalf("attempts=%v want=%v", attempts, test.want)
			}
			if test.wantFailure {
				if !errors.Is(err, unavailable) || resolved != nil {
					t.Fatalf("failure=%v result=%v", err, resolved)
				}
			} else if err != nil || resolved == nil || resolved.Provider != test.want[len(test.want)-1] {
				t.Fatalf("resolution=%v error=%v", resolved, err)
			}
		})
	}
}

func TestRoutingPolicyIntersectsClientAndEveryCatalogNodeRestriction(t *testing.T) {
	loadTestCatalog(t)
	base, err := ResolveRequest(RequestInput{
		Body:                 policyChatBody(""),
		AvailableCredentials: map[string][]int{"openai": {0}},
		Method:               "POST",
		Path:                 "/v1/chat/completions",
	})
	if err != nil {
		t.Fatal(err)
	}
	for kind, id := range map[string]func(*Deployment) string{
		"author": func(d *Deployment) string { return d.AuthorID }, "model": func(d *Deployment) string { return d.ModelID }, "deployment": func(d *Deployment) string { return d.ID },
		"route": func(d *Deployment) string { return d.RouteID }, "provider": (*Deployment).providerID,
		"group": func(d *Deployment) string { return activeState().graph.Models[d.ModelID].GroupIDs[0] },
	} {
		t.Run(kind, func(t *testing.T) {
			value := id(&base.Deployment)
			if value == "" {
				t.Fatal("the deployment names no such record")
			}
			config := policyConfig(2)
			config.Routing.Query = mustRouting(t, "", []policy.Sort{{By: "deployment.id", Direction: "asc"}})
			named, unknown := selectors(kind+":"+value), selectors(kind+":not-a-real-node")
			for _, lists := range []*policy.NodeLists{{Allow: named}, {Deny: unknown}} {
				config.Routing.Nodes = []*policy.NodeLists{lists}
				resolved, err := resolvePolicyChat(t, config, "")
				if err != nil {
					t.Fatal(err)
				}
				if actual := id(&resolved.Deployment); lists.Allow != nil && actual != value {
					t.Fatalf("matching restriction retained %q, want %q", actual, value)
				}
			}
			for _, lists := range []*policy.NodeLists{{Allow: unknown}, {Deny: named}} {
				config.Routing.Nodes = []*policy.NodeLists{lists}
				resolved, err := resolvePolicyChat(t, config, "")
				if err == nil && id(&resolved.Deployment) == value {
					t.Fatalf("%s kept %q", lists.Key(), value)
				}
				if err != nil && !errors.Is(err, ErrModelUnavailable) {
					t.Fatalf("%s error = %v, want ErrModelUnavailable", lists.Key(), err)
				}
			}
		})
	}

	config := policyConfig(2)
	config.Routing.Nodes = allowDeployments("provider:openai")
	if _, err := resolvePolicyChat(t, config, `,"provider":"azure"`); !errors.Is(err, ErrProviderSelection) {
		t.Fatalf("client/policy intersection error = %v, want ErrProviderSelection", err)
	}
}

func TestRoutingListsPrecedeServiceTierCompatibility(t *testing.T) {
	loadTestCatalog(t)
	config := policyConfig(2)
	config.Routing.Nodes = allowDeployments("provider:azure")
	if _, err := ResolveRequest(RequestInput{
		Body:   []byte(`{"model":"gpt-5.5","messages":[{"role":"user","content":"hello"}],"service_tier":"flex"}`),
		Method: "POST",
		Path:   "/v1/chat/completions",
		Policy: config,
	}); !errors.Is(err, onlyAtTier("standard or fast")) {
		t.Fatalf("Azure-only Flex error = %v", err)
	}
	if _, err := resolvePolicyChat(t, config, `,"service_tier":"unknown"`); !errors.Is(err, unsupportedValue("service_tier", "unknown", tierWords)) {
		t.Fatalf("unknown tier error = %v", err)
	}

	config.Routing.Nodes = allowDeployments("openai-gpt-5.6-sol")
	if _, err := resolvePolicyChat(t, config, `,"service_tier":"flex"`); !errors.Is(err, onlyAtTier("standard")) {
		t.Fatalf("default-only deployment Flex error = %v", err)
	}
	config.Routing.Nodes = allowDeployments("openai-gpt-5.6-sol-flex")
	resolved, err := resolvePolicyChat(t, config, `,"service_tier":"flex"`)
	if err != nil || resolved == nil || resolved.Deployment.ID != "openai-gpt-5.6-sol-flex" {
		t.Fatalf("Flex-only deployment resolution = %#v, err = %v", resolved, err)
	}

	config.Routing.Nodes = append(config.Routing.Nodes, allowDeployments("provider:not-a-real-provider")...)
	if _, err := resolvePolicyChat(t, config, `,"service_tier":"flex"`); !errors.Is(err, ErrModelUnavailable) {
		t.Fatalf("fully denied policy error = %v, want ErrModelUnavailable", err)
	}
}

// A request names the tier only when the key could use the model at another tier. A group that no
// credential or allowed node lets the key use is unavailable whatever the tier.
func TestServiceTierErrorNeedsAnotherTierThatServes(t *testing.T) {
	loadTestCatalog(t)
	allowing := func(deployments ...string) *policy.Config {
		config := policyConfig(2)
		config.Routing.Nodes = allowDeployments(deployments...)
		return config
	}
	openAI, anthropic := map[string][]int{"openai": {0}}, map[string][]int{"anthropic": {0}}
	for _, test := range []struct {
		model, tier string
		config      *policy.Config
		credentials map[string][]int
		deployment  string
		err         error
	}{
		{model: "group:claude", tier: "standard", credentials: openAI, err: ErrModelUnavailable},
		{model: "group:claude", tier: "fast", credentials: openAI, err: ErrModelUnavailable},
		{model: "group:claude", tier: "flex", credentials: anthropic, err: onlyAtTier("standard or fast")},
		{model: "group:claude", tier: "standard", config: allowing("deployment:openai-gpt-5.6-sol"), err: ErrModelUnavailable},
		{model: "group:claude", tier: "standard", config: allowing("deployment:anthropic-claude-opus-5-5-fast"), err: onlyAtTier("fast")},
		{model: "group:claude-opus", tier: "fast", config: allowing("deployment:anthropic-claude-opus-5-5-fast"), deployment: "anthropic-claude-opus-5-5-fast"},
		{model: "provider:anthropic claude-opus-5-5", tier: "fast", credentials: openAI, err: ErrModelUnavailable},
		{model: "claude-opus-5-5", tier: "flex", credentials: anthropic, err: onlyAtTier("standard or fast")},
		{model: "claude-opus-5-5", tier: "flex", config: allowing("deployment:openai-gpt-5.6-sol"), err: ErrModelUnavailable},
	} {
		resolved, err := ResolveRequest(RequestInput{
			Body:                 []byte(`{"model":"` + test.model + `","messages":[{"role":"user","content":"hello"}],"service_tier":"` + test.tier + `"}`),
			Method:               "POST",
			Path:                 "/v1/chat/completions",
			Policy:               test.config,
			AvailableCredentials: test.credentials,
		})
		if test.err != nil {
			if !errors.Is(err, test.err) {
				t.Fatalf("%s at %s error = %v, want %v", test.model, test.tier, err, test.err)
			}
			continue
		}
		if err != nil || resolved.Deployment.ID != test.deployment {
			t.Fatalf("%s at %s resolved %#v, err = %v, want %s", test.model, test.tier, resolved, err, test.deployment)
		}
	}
}

func TestRoutingQueryFiltersAndDeterministicallySortsCandidates(t *testing.T) {
	loadTestCatalog(t)
	stable := policy.Sort{Direction: "asc", By: "deployment.id"}
	filter := policyConfig(2)
	filter.Routing.Query = mustRouting(t, `deployment.id == 'azure-gpt-5.6-sol'`, nil)
	resolved, err := resolvePolicyChat(t, filter, "")
	if err != nil {
		t.Fatal(err)
	}
	if resolved == nil || resolved.Provider != schemas.Azure {
		t.Fatalf("filtered candidates = %#v", resolved)
	}

	preserveClientOrder := policyConfig(2)
	preserveClientOrder.Routing.Query = mustRouting(t, `deployment.id in ['azure-gpt-5.6-sol', 'openai-gpt-5.6-sol']`, nil)
	resolved, err = resolvePolicyChat(t, preserveClientOrder, `,"provider":{"order":["azure","openai"]}`)
	if err != nil {
		t.Fatal(err)
	}
	if resolved == nil || resolved.Provider != schemas.Azure {
		t.Fatalf("filter-only policy changed client order: %#v", resolved)
	}

	// A required sort outranks the request's provider order, which outranks a
	// default sort.
	for raw, want := range map[string]schemas.ModelProvider{
		`{"routing":{"fallbacks":1,"sort":[{"by":"provider.id","direction":"desc"},{"by":"deployment.id"}]}}`:                                  schemas.OpenAI,
		`{"rules":{"d":{"mode":"default","routing":{"fallbacks":1,"sort":[{"by":"provider.id","direction":"desc"},{"by":"deployment.id"}]}}}}`: schemas.Azure,
	} {
		resolved, err = resolvePolicyChat(t, composedPolicy(t, raw), `,"provider":{"order":["azure","openai"]}`)
		if err != nil {
			t.Fatal(err)
		}
		if resolved == nil || resolved.Provider != want {
			t.Fatalf("%s: policy-sorted candidates = %#v", raw, resolved)
		}
	}

	missing := policyConfig(2)
	missing.Routing.Query = mustRouting(t, `deployment.upstream.chuteId != '00000000-0000-4000-8000-000000000000'`, []policy.Sort{stable})
	if _, err := resolvePolicyChat(t, missing, ""); !errors.Is(err, ErrModelUnavailable) {
		t.Fatalf("missing-value comparison error = %v, want ErrModelUnavailable", err)
	}
}

// A policy names a record by any name that the model field takes for it: its ID, an alias or
// another spelling, in lists, sort lists and expressions alike. Without a policy's names, OpenAI
// sorts after Azure by deployment ID, and before it in descending order.
func TestPoliciesNameRecordsAsTheModelFieldDoes(t *testing.T) {
	loadTestCatalog(t)
	for raw, want := range map[string]schemas.ModelProvider{
		`{"routing":{"sort":[{"order":["provider:open-ai"]},{"by":"deployment.id"}]}}`:                                                                 schemas.OpenAI,
		`{"routing":{"nodes":{"allow":["provider:open-ai"]}}}`:                                                                                         schemas.OpenAI,
		`{"routing":{"nodes":{"deny":["Sol_GPT5.6 provider:open-ai"]},"sort":[{"by":"deployment.id","direction":"desc"}]}}`:                            schemas.Azure,
		`{"routing":{"nodes":{"allow":["Open_AI/gpt-5-6-sol"]},"filter":"provider.id == 'open-ai'"}}`:                                                  schemas.OpenAI,
		`{"routing":{"filter":"'model:gpt-5-6-sol' in request.model && provider.id != 'open-ai'","sort":[{"by":"deployment.id","direction":"desc"}]}}`: schemas.Azure,
		`{"routing":{"nodes":{"allow":["Group:gpt_5.6"]},"sort":[{"order":["provider:open-ai"]},{"by":"deployment.id"}]}}`:                             schemas.OpenAI,
	} {
		resolved, err := resolvePolicyChat(t, composedPolicy(t, raw), "")
		if err != nil || resolved.Provider != want {
			t.Errorf("%s: resolved=%v error=%v, want %s", raw, resolved, err, want)
		}
	}
}

// A filter can read the request and the model together. It decides the same whether the model field
// names one model or leaves the choice among many to the policies.
func TestAFilterOfTheRequestAndTheModelServesEveryModelField(t *testing.T) {
	loadTestCatalog(t)
	for _, field := range []string{``, `"model":"provider:anthropic",`, `"model":"author:anthropic",`, `"model":"group:claude",`, `"model":"claude-opus-4-6",`} {
		for filter, served := range map[string]bool{
			`request.interface == 'chat_completions' && 'claude' in model.groupIds`:                       true,
			`author.id == 'anthropic' && request.bodyBytes < 1000000`:                                     true,
			`request.interface == 'responses' || size(request.clientTools) == 0 && model.id != 'gpt-5.5'`: true,
			`!('provider:openai' in request.model) && 'claude' in model.groupIds`:                         true,
			`request.interface == 'responses' && 'claude' in model.groupIds`:                              false,
			`'provider:openai' in request.model && 'claude' in model.groupIds`:                            false,
		} {
			config := composedPolicy(t, `{"routing":{"filter":`+strconv.Quote(filter)+`,"sort":[{"by":"deployment.id"}]}}`)
			resolved, err := ResolveRequest(RequestInput{Body: []byte(`{` + field + `"messages":[{"role":"user","content":"hello"}]}`), Method: "POST", Path: "/v1/chat/completions", Policy: config})
			if served && err != nil || !served && !errors.Is(err, ErrModelUnavailable) && PublicError(err).Code != ErrModelUnavailable.Code {
				t.Errorf("{%s} with %s: %v %v", field, filter, resolved, err)
			}
		}
	}
}

func TestRoutingPolicyCanSelectACompatibleDeploymentVariant(t *testing.T) {
	loadTestCatalog(t)
	config := policyConfig(1)
	config.Routing.Query = mustRouting(t, `deployment.id == 'azure-gpt-5.6-sol-us'`, nil)
	resolved, err := resolvePolicyChat(t, config, "")
	if err != nil {
		t.Fatal(err)
	}
	if resolved == nil || resolved.Deployment.ID != "azure-gpt-5.6-sol-us" {
		t.Fatalf("selected deployment variant = %#v", resolved)
	}

	config.Routing.Query = mustRouting(t, `deployment.id == 'azure-gpt-5.6-sol-fast'`, nil)
	if _, err := resolvePolicyChat(t, config, ""); !errors.Is(err, ErrModelUnavailable) {
		t.Fatalf("default tier selected a priority deployment: %v", err)
	}
	priority, err := resolvePolicyChat(t, config, `,"service_tier":"priority"`)
	if err != nil {
		t.Fatal(err)
	}
	if priority == nil || priority.Deployment.ID != "azure-gpt-5.6-sol-fast" {
		t.Fatalf("priority deployment variant = %#v", priority)
	}

	pinned, err := ResolveRequest(RequestInput{
		Body:   []byte(`{"model":"deployment:azure-gpt-5.6-sol-us","messages":[{"role":"user","content":"hello"}]}`),
		Method: "POST",
		Path:   "/v1/chat/completions",
		Policy: policyConfig(3),
	})
	if err != nil {
		t.Fatal(err)
	}
	if pinned == nil || pinned.Deployment.ID != "azure-gpt-5.6-sol-us" {
		t.Fatalf("pinned deployment expanded to %#v", pinned)
	}
}

// Every route serves every interface, so a policy that wants the provider to take the client's
// interface itself compares it with the route's own.
func TestRoutingPolicyCanRefuseConvertedInterfaces(t *testing.T) {
	loadTestCatalog(t)
	resolve := func(query string) (*ResolvedRequest, error) {
		config := policyConfig(1)
		config.Routing.Query = mustRouting(t, query, nil)
		return ResolveRequest(RequestInput{
			Body:   []byte(`{"model":"deployment:chutes-glm-5.2","input":"hello"}`),
			Method: "POST",
			Path:   "/v1/responses",
			Policy: config,
		})
	}
	converted, err := resolve(`request.interface == 'responses'`)
	if err != nil || !converted.Bridged() {
		t.Fatalf("a Chat Completions route did not serve Responses by conversion: %v", err)
	}
	if _, err := resolve(`request.interface == route.interface`); !errors.Is(err, ErrModelUnavailable) {
		t.Fatalf("a policy that requires the provider's own API reached a route that converts: %v", err)
	}
}

// A field without a value excludes the candidate, so a registered name that matches no catalog
// fact would make every condition on it fail quietly. Each catalog field reads a value from some
// deployment of the test catalog, except the limits and the meter that none of them states.
// Request fields come from the request.
func TestEveryCatalogFieldThatPoliciesNameReadsAValue(t *testing.T) {
	snap := loadTestCatalog(t)
	unread := map[string]bool{}
	for _, path := range policy.FieldPaths() {
		if !strings.HasPrefix(path, "request.") {
			unread[path] = true
		}
	}
	for _, deploymentID := range slices.Sorted(maps.Keys(snap.graph.Deployments)) {
		for _, routeID := range sortedRouteIDs(snap.graph.Deployments[deploymentID]) {
			deployment, _ := snap.deploymentFromCompiledAt(deploymentID, snap.graph.Routes[routeID], time.Time{})
			values := newResolvedPolicyValues(&ResolvedRequest{Deployment: deployment, credentialKind: CredentialStored}, CredentialStored)
			for path := range unread {
				if _, ok := values.PolicyValue(path); ok {
					delete(unread, path)
				}
			}
		}
	}
	if got, want := slices.Sorted(maps.Keys(unread)), []string{
		"deployment.inputLimits.audio.totalBytes", "deployment.inputLimits.documents.pages", "deployment.inputLimits.images.pixels",
		"deployment.inputLimits.video.totalBytes", "deployment.pricing.reasoning_tokens.per_1m_tokens",
	}; !slices.Equal(got, want) {
		t.Fatalf("fields without a value %q, want %q", got, want)
	}
}

func TestResolvedPolicyValuesExposeTypedRegisteredCatalogAndRequestData(t *testing.T) {
	loadTestCatalog(t)
	resolution, err := ResolveRequest(RequestInput{
		Body:                 policyChatBody(`,"max_completion_tokens":4096`),
		AvailableCredentials: map[string][]int{"openai": {0}},
		Method:               "POST",
		Path:                 "/v1/chat/completions",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Planning gives each candidate the terms that the model field names.
	resolution.policyModel = []string{"model:gpt-5.6-sol"}
	values := newResolvedPolicyValues(resolution, CredentialStored)

	tests := []struct {
		path      string
		fieldType string
		value     string
	}{
		{path: "author.id", fieldType: "string", value: "openai"},
		{path: "author.name", fieldType: "string", value: "OpenAI"},
		{path: "author.headquarteredCountry", fieldType: "string", value: "US"},
		{path: "author.companyId", fieldType: "string", value: "openai"},
		{path: "provider.companyId", fieldType: "string", value: "openai"},
		{path: "model.id", fieldType: "string", value: "gpt-5.6-sol"},
		{path: "model.name", fieldType: "string", value: "GPT-5.6 Sol"},
		{path: "deployment.id", fieldType: "string", value: "openai-gpt-5.6-sol"},
		{path: "deployment.hosting", fieldType: "string", value: "openai"},
		{path: "provider.id", fieldType: "string", value: "openai"},
		{path: "provider.name", fieldType: "string", value: "OpenAI"},
		{path: "provider.headquarteredCountry", fieldType: "string", value: "US"},
		{path: "route.id", fieldType: "string", value: "openai-chat-completions"},
		{path: "route.postQuantumTls", fieldType: "boolean", value: "true"},
		{path: "request.model", fieldType: "string_list", value: "model:gpt-5.6-sol"},
		{path: "request.interface", fieldType: "string", value: "chat_completions"},
		{path: "deployment.capabilities.streaming", fieldType: "boolean", value: "true"},
		{path: "model.openWeights", fieldType: "boolean", value: "false"},
		{path: "model.baseModelIds", fieldType: "string_list", value: ""},
		{path: "model.originAuthorIds", fieldType: "string_list", value: "openai"},
		{path: "model.originCountries", fieldType: "string_list", value: "US"},
		{path: "model.reasonsPastOutputLimit", fieldType: "boolean", value: "false"},
		{path: "model.refusalsRemoved", fieldType: "boolean", value: "false"},
		{path: "deployment.sampling.temperature", fieldType: "boolean", value: "true"},
		{path: "deployment.sampling.topK", fieldType: "boolean", value: "false"},
		{path: "deployment.reasoningDefault", fieldType: "string", value: "medium"},
		{path: "deployment.promptCacheMinimumTokens", fieldType: "integer", value: "1024"},
		{path: "deployment.inputLimits.images.count", fieldType: "integer", value: "1500"},
		{path: "deployment.inputLimits.documents.totalBytes", fieldType: "integer", value: "50000000"},
	}
	for _, test := range tests {
		value, exists := values.PolicyValue(test.path)
		if !exists || value.Type != test.fieldType {
			t.Errorf("PolicyValue(%q) = %#v, %t", test.path, value, exists)
			continue
		}
		var actual string
		switch value.Type {
		case "string":
			actual = value.String
		case "integer":
			actual = value.Integer.String()
		case "boolean":
			actual = strconv.FormatBool(value.Boolean)
		case "string_list":
			actual = strings.Join(value.Strings, " ")
		}
		if test.fieldType == "boolean" {
			if value.Boolean != (test.value == "true") {
				t.Errorf("PolicyValue(%q).Boolean = %t", test.path, value.Boolean)
			}
		} else if actual != test.value {
			t.Errorf("PolicyValue(%q) = %q, want %q", test.path, actual, test.value)
		}
	}

	// A limit that the provider does not state has no value, so a condition on it excludes the
	// candidate instead of passing.
	if value, exists := values.PolicyValue("deployment.inputLimits.requestBytes"); exists {
		t.Fatalf("an unstated limit reads as %#v", value)
	}
	if query, err := compileQuery("deployment.inputLimits.requestBytes >= 1"); err != nil {
		t.Fatal(err)
	} else if failed, known, err := query.FirstFailure(values); err != nil || known || failed != 0 {
		t.Fatalf("a condition on an unstated limit: failed=%d known=%v err=%v", failed, known, err)
	}

	groups, exists := values.PolicyValue("model.groupIds")
	if !exists || groups.Type != "string_list" || !slices.Equal(groups.Strings, []string{"gpt", "gpt-5", "gpt-5.6", "gpt-sol"}) {
		t.Fatalf("model groups = %#v, %t", groups, exists)
	}
	price, exists := values.PolicyValue("deployment.pricing.input_tokens.per_1m_tokens")
	if !exists || price.Type != "decimal" || price.Decimal == nil || price.Decimal.Sign() <= 0 {
		t.Fatalf("input price = %#v, %t", price, exists)
	}
	for _, source := range []string{
		`blendedPrice(1, 0, 272000) == deployment.pricing.input_tokens.per_1m_tokens`,
		`blendedPrice(1, 0, 272001) > deployment.pricing.input_tokens.per_1m_tokens`,
		`blendedPrice(3, 1, 272001) > blendedPrice(3, 1)`,
	} {
		query, err := compileQuery(source)
		if err != nil {
			t.Fatal(err)
		}
		if failed, _, err := query.FirstFailure(values); err != nil || failed >= 0 {
			t.Fatalf("%s: failed=%d err=%v", source, failed, err)
		}
	}
	for _, path := range []string{"request.estimatedInputTokens", "request.maximumOutputTokens"} {
		if _, exists := values.PolicyValue(path); exists {
			t.Fatalf("post-selection fact is available to routing: %s", path)
		}
	}
	precisionResolution, err := ResolveRequest(RequestInput{
		Body:   []byte(`{"model":"deployment:chutes-glm-5.2","messages":[{"role":"user","content":"hello"}]}`),
		Method: "POST",
		Path:   "/v1/chat/completions",
	})
	if err != nil {
		t.Fatal(err)
	}
	precisionValues := newResolvedPolicyValues(precisionResolution, CredentialStored)
	precision, exists := precisionValues.PolicyValue("deployment.weightPrecision")
	if !exists || precision.Type != "string" || precision.String != "nvfp4" {
		t.Fatalf("deployment precision = %#v, %t", precision, exists)
	}
	if value, exists := precisionValues.PolicyValue("provider.headquarteredCountry"); !exists || value.String != "US" {
		t.Fatalf("provider headquarters = %#v, %t", value, exists)
	}
	for _, path := range []string{"", "provider.__proto__", "deployment.pricing.unknown.per_1m_tokens"} {
		if value, exists := values.PolicyValue(path); exists {
			t.Errorf("unknown PolicyValue(%q) = %#v", path, value)
		}
	}
}

// Policies read every company that receives a request: the provider's, the hosting, and each one
// that the deployment or a hosted tool that the request enables shares it with. They read the
// certifications that cover the whole request, so a tool outside an agreement removes it.
func TestPoliciesReadTheCompaniesThatReceiveARequest(t *testing.T) {
	loadTestCatalog(t)
	for _, test := range []struct {
		name, deployment, tools string
		hosting                 string
		sharedWith, receive     []string
		certifications          []string
	}{
		{"a provider that runs the model", "anthropic-claude-opus-5", "", "anthropic", []string{}, []string{"anthropic"},
			[]string{"soc2-type2", "iso-27001", "iso-42001", "hipaa-eligible"}},
		{"a tool that sends content to website publishers", "anthropic-claude-opus-5", `,"tools":[{"type":"web_fetch"}]`,
			"anthropic", []string{"unknown"}, []string{"anthropic", "unknown"}, []string{"soc2-type2", "iso-27001", "iso-42001"}},
		{"a model that its developer monitors", "google-cloud-claude-fable-5-1-eu", "", "google", []string{"anthropic"}, []string{"google", "anthropic"}, []string{}},
		{"a provider that sells its own service", "aws-claude-fable-5-1", "", "amazon", []string{}, []string{"amazon"}, []string{}},
		{"a provider that sells another company's service", "aws-claude-fable-5-1-anthropic-hosted", "", "anthropic", []string{}, []string{"amazon", "anthropic"}, []string{}},
	} {
		t.Run(test.name, func(t *testing.T) {
			provider, _, _ := strings.Cut(test.deployment, "-claude")
			resolution, err := ResolveRequest(RequestInput{
				Body:                 []byte(`{"model":"deployment:` + test.deployment + `","input":"hello"` + test.tools + `}`),
				AvailableCredentials: map[string][]int{provider: {0}}, Method: "POST", Path: "/v1/responses",
			})
			if err != nil {
				t.Fatal(err)
			}
			values := newResolvedPolicyValues(resolution, CredentialStored)
			hosting, _ := values.PolicyValue("deployment.hosting")
			shared, _ := values.PolicyValue("deployment.dataHandling.sharedWith")
			companies, _ := values.PolicyValue("deployment.companies")
			if hosting.String != test.hosting || !slices.Equal(shared.Strings, test.sharedWith) || !slices.Equal(companies.Strings, test.receive) {
				t.Fatalf("hosting %q, shared with %v, received by %v", hosting.String, shared.Strings, companies.Strings)
			}
			if certifications, _ := values.PolicyValue("deployment.dataHandling.certifications"); !slices.Equal(certifications.Strings, test.certifications) {
				t.Fatalf("certifications %v, want %v", certifications.Strings, test.certifications)
			}
		})
	}
}

func TestOmittedModelUsesRestrictedAndSortedCandidates(t *testing.T) {
	loadTestCatalog(t)
	for path, content := range map[string]string{
		"/v1/chat/completions": `"messages":[{"role":"user","content":"hello"}]`, "/v1/responses": `"input":"hello"`,
		"/v1/messages": `"max_tokens":100,"messages":[{"role":"user","content":"hello"}]`,
	} {
		t.Run(path, func(t *testing.T) {
			resolve := func(config *policy.Config, extra string) (*ResolvedRequest, error) {
				return ResolveRequest(RequestInput{Body: []byte(`{` + content + extra + `}`), Method: "POST", Path: path, Policy: config})
			}
			config := policyConfig(3)
			config.RequestPermission = 0
			config.Routing.Nodes = allowDeployments("provider:openai")
			config.Routing.Query = mustRouting(t, "", []policy.Sort{{Direction: "desc", By: "deployment.id"}})
			candidates, err := resolve(config, "")
			if err != nil {
				t.Fatal(err)
			}
			if candidates.Provider != schemas.OpenAI || candidates.Deployment.ModelID == "" {
				t.Fatalf("unauthorized or unresolved selection: %#v", candidates.Deployment)
			}
			if err := candidates.Translate(); err != nil {
				t.Fatal(err)
			}
			upstream, err := candidates.ToBifrost(schemas.NewBifrostContext(t.Context(), schemas.NoDeadline))
			if err != nil || upstream == nil {
				t.Fatalf("selected request cannot be sent upstream: %v", err)
			}
			selected := candidates.Deployment.ID
			config.Routing.Query = nil
			config.Routing.Nodes = append(config.Routing.Nodes, allowDeployments(selected)...)
			single, err := resolve(config, "")
			if err != nil || single == nil || single.Deployment.ID != selected {
				t.Fatalf("single permitted deployment was not selected: %v", err)
			}
			for _, invalid := range []string{`null`, `""`, `" "`, `42`} {
				if _, err := resolve(config, `,"model":`+invalid); err == nil {
					t.Fatalf("invalid explicit model %s accepted", invalid)
				}
			}
			if _, err := resolve(config, `,"model":"missing-deployment"`); err == nil {
				t.Fatal("explicit selector was ignored")
			}
			config.Routing.Nodes = allowDeployments()
			if _, err := resolve(config, ""); !errors.Is(err, ErrModelUnavailable) {
				t.Fatalf("empty allowed set: %v", err)
			}
			config.Routing.Nodes = allowDeployments("provider:openai")
			if _, err := resolve(config, ""); PublicError(err).Code != ErrModelAmbiguous.Code {
				t.Fatalf("multiple models without sorting: %v", err)
			}
		})
	}
}

func mustRouting(t *testing.T, filter string, order []policy.Sort) *policy.Query {
	t.Helper()
	query, err := compileQuery(filter, order...)
	if err != nil {
		t.Fatal(err)
	}
	return query
}

// A policy meets its limit by what its expressions cost for one candidate. A request that reaches
// many candidates can meet the total of all its policies instead, and names the policy that used
// the most, unless that is the policy of a credential that the candidate at hand does not use.
func TestWorkLimitRefusalsNameThePolicyToSimplify(t *testing.T) {
	if policy.MaxPolicyCELCost != 100_000 || policy.MaxRequestCELCost != 3_900_000 {
		t.Fatal("policyEvaluationError and the Docs state other limits than the gateway enforces")
	}
	snap := testSnapshot(t)
	previous := active.Swap(snap)
	t.Cleanup(func() { active.Store(previous) })
	base, err := ResolveRequest(RequestInput{Body: []byte(`{"model":"deployment:openai-gpt-5.6-sol","messages":[{"role":"user","content":"hi"}]}`), Method: "POST", Path: "/v1/chat/completions"})
	if err != nil {
		t.Fatal(err)
	}
	// One evaluation of this filter costs about 1,500 units, and more follows the comparisons.
	heavy := func(name, more string) string {
		excluded := make([]string, 480)
		for index := range excluded {
			excluded[index] = fmt.Sprintf("deployment.id != '%s-%d'", name, index)
		}
		return `{"routing":{"filter":"` + strings.Join(excluded, " && ") + more + `"}}`
	}
	compose := func(organization, credential string) *policy.Config {
		sources := make([]policy.ScopedSource, 3)
		for i, raw := range []string{organization, credential, `{"routing":{"sort":[{"by":"deployment.id"}]}}`} {
			source, err := policy.CompileSource([]byte(raw))
			if err != nil {
				t.Fatal(err)
			}
			sources[i] = policy.ScopedSource{Scope: []policy.Scope{policy.OrganizationScope, policy.CredentialScope, policy.KeyScope}[i], Value: source}
		}
		config, err := policy.ComposeSources(sources)
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	const together = " exceeded their limit of 3,900,000 work units together. "
	for _, test := range []struct {
		name                     string
		deployments, credentials int
		config                   func(credential int) *policy.Config
		want                     string
	}{
		{"fewer deployments than the total allows", 2_000, 1, func(int) *policy.Config { return compose(heavy("heavy", ""), `{}`) }, ""},
		{"more deployments than the total allows", 4_000, 1, func(int) *policy.Config { return compose(heavy("heavy", ""), `{}`) },
			"The policies of this request" + together + "Simplify the organization policy, which used the most."},
		{"one credential's policy", 4_000, 1, func(int) *policy.Config { return compose(`{}`, heavy("own", "")) },
			"The policies of this request" + together + "Simplify the credential policy, which used the most."},
		// No credential serves a deployment, so the request tries every one on each.
		{"the policies of many credentials", 40, 100, func(credential int) *policy.Config {
			return compose(`{}`, heavy(fmt.Sprint("c", credential), " && deployment.id == 'x'"))
		},
			"The policies of this key and its credentials" + together + "Simplify the credential policies, or assign fewer credentials that have their own."},
	} {
		t.Run(test.name, func(t *testing.T) {
			selections := make([]routingSelection, test.deployments)
			for index := range selections {
				deployment := base.Deployment
				deployment.ID = fmt.Sprintf("work-limit-%05d", index)
				snap.graph.Deployments[deployment.ID] = snap.graph.Deployments[base.Deployment.ID]
				selections[index] = routingSelection{provider: schemas.OpenAI, deployment: &deployment}
			}
			configs, indexes := make([]*policy.Config, test.credentials), make([]int, test.credentials)
			for credential := range configs {
				configs[credential], indexes[credential] = test.config(credential), credential
			}
			variants := &requestVariants{selections: selections, params: &requestParams{}, load: func(_ schemas.ModelProvider, credential int) (RequestPolicy, error) {
				return RequestPolicy{Config: configs[credential]}, nil
			}}
			input := RequestInput{now: time.Now(), policyBudget: policy.NewCELBudget(), AvailableCredentials: map[string][]int{"openai": indexes}}
			err := planFirstPair(input, base.policyModel, variants)
			if test.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if public := PublicError(err); public.Code != "policy_work_limit_exceeded" || public.Message != test.want {
				t.Fatalf("refusal = %v", err)
			}
		})
	}
}
