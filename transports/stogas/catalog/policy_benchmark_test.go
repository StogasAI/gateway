package catalog

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

func BenchmarkRoutingCredentialAlternatives(b *testing.B) {
	snap := testSnapshot(b)
	previous := active.Swap(snap)
	b.Cleanup(func() { active.Store(previous) })
	base, err := ResolveRequest(RequestInput{Body: []byte(`{"model":"deployment:openai-gpt-5.6-sol","messages":[{"role":"user","content":"hi"}]}`), Method: "POST", Path: "/v1/chat/completions"})
	if err != nil {
		b.Fatal(err)
	}
	for _, deployments := range []int{1, 64} {
		selections := make([]routingSelection, deployments)
		for index := range selections {
			deployment := base.Deployment
			deployment.ID = fmt.Sprintf("benchmark-%03d", index)
			snap.graph.Deployments[deployment.ID] = snap.graph.Deployments[base.Deployment.ID]
			selections[index] = routingSelection{provider: schemas.OpenAI, deployment: &deployment}
		}
		// A key's credentials share one class, or each has a policy of its own.
		for _, key := range []struct{ count, classes int }{{1, 1}, {64, 1}, {1000, 1}, {1000, 1000}} {
			b.Run(fmt.Sprintf("deployments_%d/credentials_%d/classes_%d", deployments, key.count, key.classes), func(b *testing.B) {
				indexes := make([]int, key.count)
				for index := range indexes {
					indexes[index] = index
				}
				config := policyConfig(1)
				b.ReportAllocs()
				for b.Loop() {
					variants := &requestVariants{base: RequestPolicy{Config: config}, selections: selections}
					input := RequestInput{now: time.Now(), policyBudget: policy.NewCELBudget(), Policy: config, AvailableCredentials: map[string][]int{"openai": indexes},
						CredentialClass: func(_ schemas.ModelProvider, index int) int { return index % key.classes }}
					if err := planFirstPair(input, base.policyModel, variants); err != nil {
						b.Fatalf("unexpected routing result: %v", err)
					}
				}
			})
		}
	}
}

// One model with many deployments, as an organization's own records could add: the plan filters
// and orders every deployment of the requested model before the first call.
func BenchmarkRoutingManyDeployments(b *testing.B) {
	snap := testSnapshot(b)
	previous := active.Swap(snap)
	b.Cleanup(func() { active.Store(previous) })
	base, err := ResolveRequest(RequestInput{Body: []byte(`{"model":"deployment:openai-gpt-5.6-sol","messages":[{"role":"user","content":"hi"}]}`), Method: "POST", Path: "/v1/chat/completions"})
	if err != nil {
		b.Fatal(err)
	}
	query, err := policy.CompileRouting("provider.id == 'openai' && deployment.contextWindowTokens >= 100000", testDefaultSort())
	if err != nil {
		b.Fatal(err)
	}
	withFilter := policyConfig(1)
	withFilter.Routing.Query = query
	for _, deployments := range []int{100, 1000, 10000} {
		selections := make([]routingSelection, deployments)
		for index := range selections {
			deployment := base.Deployment
			deployment.ID = fmt.Sprintf("benchmark-many-%05d", index)
			snap.graph.Deployments[deployment.ID] = snap.graph.Deployments[base.Deployment.ID]
			selections[index] = routingSelection{provider: schemas.OpenAI, deployment: &deployment}
		}
		for name, config := range map[string]*policy.Config{"sort": policyConfig(1), "filter_and_sort": withFilter} {
			b.Run(fmt.Sprintf("deployments_%d/%s", deployments, name), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					variants := &requestVariants{base: RequestPolicy{Config: config}, selections: selections}
					input := RequestInput{now: time.Now(), policyBudget: policy.NewCELBudget(), Policy: config, AvailableCredentials: map[string][]int{"openai": {0}}}
					if err := planFirstPair(input, base.policyModel, variants); err != nil {
						b.Fatalf("unexpected routing result: %v", err)
					}
				}
			})
		}
	}
}

func BenchmarkRoutingDistinctCredentialPolicies(b *testing.B) {
	snap := testSnapshot(b)
	previous := active.Swap(snap)
	b.Cleanup(func() { active.Store(previous) })
	base, err := ResolveRequest(RequestInput{Body: []byte(`{"model":"deployment:openai-gpt-5.6-sol","messages":[{"role":"user","content":"hi"}]}`), Method: "POST", Path: "/v1/chat/completions"})
	if err != nil {
		b.Fatal(err)
	}
	empty, err := policy.CompileSource([]byte(`{}`))
	if err != nil {
		b.Fatal(err)
	}
	// The sort that new organizations get orders the equal deployments below.
	organization, err := policy.CompileSource([]byte(`{"routing":{"sort":[{"by":"model.releaseDate","direction":"desc"},{"by":"blendedPrice(3, 1)"},{"by":"random()"}]}}`))
	if err != nil {
		b.Fatal(err)
	}
	configs := make([]*policy.Config, 1000)
	indexes := make([]int, len(configs))
	for index := range configs {
		indexes[index] = index
		source, err := policy.CompileSource([]byte(fmt.Sprintf(`{"limits":{"spend":{"usd":"%d"}},"routing":{"filter":"true"}}`, index+1)))
		if err != nil {
			b.Fatal(err)
		}
		configs[index], err = policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: organization}, {Scope: policy.CredentialScope, Value: source}, {Scope: policy.KeyScope, Value: empty}})
		if err != nil {
			b.Fatal(err)
		}
	}
	selections := make([]routingSelection, 64)
	for index := range selections {
		deployment := base.Deployment
		deployment.ID = fmt.Sprintf("benchmark-distinct-%03d", index)
		snap.graph.Deployments[deployment.ID] = snap.graph.Deployments[base.Deployment.ID]
		selections[index] = routingSelection{provider: schemas.OpenAI, deployment: &deployment}
	}
	b.ReportAllocs()
	for b.Loop() {
		variants := &requestVariants{selections: selections, load: func(_ schemas.ModelProvider, index int) (RequestPolicy, error) {
			return RequestPolicy{Config: configs[index]}, nil
		}}
		input := RequestInput{now: time.Now(), policyBudget: policy.NewCELBudget(), AvailableCredentials: map[string][]int{"openai": indexes}}
		if err := planFirstPair(input, base.policyModel, variants); err != nil {
			b.Fatalf("unexpected routing result: %v", err)
		}
	}
}

// A normal one-blend filter and ordering, including production catalog lookup.
// The larger benchmark below intentionally repeats many distinct predicates.
func BenchmarkRoutingSingleBlend(b *testing.B) {
	snap := testSnapshot(b)
	previous := active.Swap(snap)
	b.Cleanup(func() { active.Store(previous) })
	base, err := ResolveRequest(RequestInput{AvailableCredentials: map[string][]int{"openai": {0}}, Body: policyChatBody(""), Method: "POST", Path: "/v1/chat/completions"})
	if err != nil {
		b.Fatal(err)
	}
	source, err := policy.CompileSource([]byte(`{"routing":{"filter": "blendedPrice(1, 3) < decimal(\"100\")", "sort": [{"by":"blendedPrice(1, 3)","direction":"asc"}]}}`))
	if err != nil {
		b.Fatal(err)
	}
	empty, err := policy.CompileSource([]byte(`{}`))
	if err != nil {
		b.Fatal(err)
	}
	config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: empty}, {Scope: policy.KeyScope, Value: source}})
	if err != nil {
		b.Fatal(err)
	}
	for _, count := range []int{1, 64} {
		b.Run(fmt.Sprintf("candidates_%d", count), func(b *testing.B) {
			candidates := make([]*ResolvedRequest, count)
			for i := range candidates {
				candidate := *base
				candidate.Deployment.ID = fmt.Sprintf("single-blend-%03d", i)
				snap.graph.Deployments[candidate.Deployment.ID] = snap.graph.Deployments[base.Deployment.ID]
				candidate.Deployment.Pricing = Pricing{"input_tokens": {"per_1m_tokens": "1.25"}, "output_tokens": {"per_1m_tokens": fmt.Sprintf("%d.50", i+2)}}
				candidates[i] = &candidate
			}
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				budget := policy.NewCELBudget()
				for _, candidate := range candidates {
					candidate.policyBudget = budget
				}
				resolved, err := finalizeRoutingCandidates(append([]*ResolvedRequest{}, candidates...), config, RoutingPreference{})
				if err != nil || len(resolved) != len(candidates) {
					b.Fatalf("routing result: %d candidates, %v", len(resolved), err)
				}
			}
		})
	}
}

// Includes the production catalog field resolver, exact price parsing, query
// intersection, and filter/sort value reuse. Candidate construction, source
// compilation and tokenization are outside the measured routing pass.
func BenchmarkRoutingBlendedPrices(b *testing.B) {
	snap := testSnapshot(b)
	previous := active.Swap(snap)
	b.Cleanup(func() { active.Store(previous) })
	base, err := ResolveRequest(RequestInput{AvailableCredentials: map[string][]int{"openai": {0}}, Body: policyChatBody(""), Method: "POST", Path: "/v1/chat/completions"})
	if err != nil {
		b.Fatal(err)
	}
	for _, prices := range []string{"equal", "unequal", "large"} {
		for _, unique := range []bool{false, true} {
			b.Run(fmt.Sprintf("%s/unique_weights_%t", prices, unique), func(b *testing.B) {
				sources := make([]policy.ScopedSource, 3)
				for scope := range sources {
					predicates := make([]string, 40)
					for i := range predicates {
						weight := 9007199254740991
						if unique {
							weight -= scope*len(predicates) + i
						}
						predicates[i] = fmt.Sprintf("blendedPrice(%d, 9007199254740990) < decimal('1000000000000')", weight)
					}
					filter := strings.Join(predicates, " && ")
					raw, err := json.Marshal(map[string]any{"routing": map[string]any{"filter": filter, "sort": []policy.Sort{{By: "blendedPrice(1, 3)", Direction: "asc"}}, "fallbacks": 2}})
					if err != nil {
						b.Fatal(err)
					}
					sources[scope].Scope = []policy.Scope{policy.OrganizationScope, policy.FolderScope, policy.KeyScope}[scope]
					sources[scope].Value, err = policy.CompileSource(raw)
					if err != nil {
						b.Fatal(err)
					}
				}
				config, err := policy.ComposeSources(sources)
				if err != nil {
					b.Fatal(err)
				}
				candidates := make([]*ResolvedRequest, 64)
				for i := range candidates {
					candidate := *base
					candidate.Deployment.ID = fmt.Sprintf("multiple-blends-%03d", i)
					snap.graph.Deployments[candidate.Deployment.ID] = snap.graph.Deployments[base.Deployment.ID]
					input := "1.000000000000000000000000000000000001"
					output := input
					if prices == "unequal" {
						output = fmt.Sprintf("%d.000000000000000000000000000000000007", i+2)
					} else if prices == "large" {
						input = "999999999997.999999999999999999999999999999999997"
						output = "999999999999.999999999999999999999999999999999991"
					}
					candidate.Deployment.Pricing = Pricing{"input_tokens": {"per_1m_tokens": input}, "output_tokens": {"per_1m_tokens": output}}
					candidates[i] = &candidate
				}
				b.ReportAllocs()
				b.ResetTimer()
				for b.Loop() {
					budget := policy.NewCELBudget()
					for _, candidate := range candidates {
						candidate.policyBudget = budget
					}
					resolved, err := finalizeRoutingCandidates(append([]*ResolvedRequest{}, candidates...), config, RoutingPreference{})
					if err != nil || len(resolved) != len(candidates) {
						b.Fatalf("routing result: %d candidates, %v", len(resolved), err)
					}
				}
			})
		}
	}
}

// planFirstPair plans routing and takes the first pair without preparing a body.
func planFirstPair(input RequestInput, model []string, variants *requestVariants) error {
	variants.policies, variants.applied, variants.params = map[credentialCandidate]requestPolicyResult{}, map[*policy.Config]requestPolicyResult{}, &requestParams{}
	candidates, err := planRequest(input, RouteChat, model, RoutingPreference{}, variants)
	if err != nil {
		return err
	}
	slots, order := candidates.calls(false)
	plan, err := newPlan([]*planner{candidates}, slots, order)
	if err == nil {
		plan.resolve = func(*requestVariants, routingSelection, RequestPolicy) (*ResolvedRequest, error) {
			return &ResolvedRequest{}, nil
		}
		_, err = plan.take(nil, AccountFailure)
	}
	return err
}

// Filters and orders candidates that share one activated configuration, as
// planRequest does after credential policies are applied.
func finalizeRoutingCandidates(resolved []*ResolvedRequest, config *policy.Config, preference RoutingPreference) ([][]*ResolvedRequest, error) {
	var result routingCandidates
	for _, candidate := range resolved {
		values := newResolvedPolicyValues(candidate, CredentialStored)
		value := RequestPolicy{Config: config}
		failed, _, err := policyFilterFailure(value, values, nil)
		if err != nil {
			return nil, err
		}
		if failed < 0 {
			candidate.policy = value
			result.add(candidate, values)
		}
	}
	groups, _, err := result.finish(preference)
	return groups, err
}
