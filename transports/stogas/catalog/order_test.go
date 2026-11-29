package catalog

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

func TestRoutingOrderPutsListedDeploymentsFirstWithinThePairSlots(t *testing.T) {
	loadTestCatalog(t)
	for _, path := range []string{"/v1/chat/completions", "/v1/responses"} {
		for _, limit := range []int{1, 2, 3} {
			config := policyConfig(limit)
			config.Routing.Query = orderedQuery(t, "", "openai-gpt-5.6-sol", "anthropic-claude-sonnet-4-6")
			body := []byte(`{"messages":[{"role":"user","content":"hello"}]}`)
			if path == "/v1/responses" {
				body = []byte(`{"input":"hello"}`)
			}
			var checked []credentialCandidate
			resolved, err := ResolveRequest(RequestInput{
				Body: body, Method: "POST", Path: path, Policy: config,
				AvailableCredentials: map[string][]int{"openai": {4, 2}, "anthropic": {3}},
				CheckCandidate: func(provider schemas.ModelProvider, index int, _ Deployment) error {
					checked = append(checked, credentialCandidate{provider, index})
					if provider == schemas.OpenAI {
						return errors.New("credential unavailable")
					}
					return nil
				},
			})
			want := []credentialCandidate{{schemas.OpenAI, 4}, {schemas.OpenAI, 2}, {schemas.Anthropic, 3}}
			if !reflect.DeepEqual(checked, want[:limit]) || (err == nil) != (limit == 3) {
				t.Fatalf("%s limit=%d: checked=%v error=%v", path, limit, checked, err)
			}
			if resolved != nil && (resolved.Deployment.ID != "anthropic-claude-sonnet-4-6" || resolved.CredentialIndex != 3) {
				t.Fatalf("order is wrong: %+v", resolved)
			}
			if resolved != nil {
				if next, _ := resolved.NextPair(nil); next != nil {
					t.Fatalf("the last pair left a slot: %+v", next)
				}
			}
		}
	}
}

// The plan hands each pair that it refuses to the caller in plan order, and
// when it refuses every pair it keeps the error that the caller prefers.
func TestPlanHandsOverEachRefusedPairAndKeepsThePreferredError(t *testing.T) {
	loadTestCatalog(t)
	config := policyConfig(2)
	config.Routing.Query = orderedQuery(t, "", "openai-gpt-5.6-sol", "anthropic-claude-sonnet-4-6")
	refusals := map[schemas.ModelProvider]error{schemas.OpenAI: errors.New("openai"), schemas.Anthropic: errors.New("anthropic")}
	for _, prefersLater := range []bool{false, true} {
		var skipped []error
		_, err := ResolveRequest(RequestInput{
			Body: []byte(`{"input":"hello"}`), Method: "POST", Path: "/v1/responses", Policy: config,
			AvailableCredentials: map[string][]int{"openai": {0}, "anthropic": {0}},
			CheckCandidate: func(provider schemas.ModelProvider, _ int, _ Deployment) error {
				return refusals[provider]
			},
			PairSkipped: func(err error) { skipped = append(skipped, err) },
			Prefers:     func(error, error) bool { return prefersLater },
		})
		want := refusals[schemas.OpenAI]
		if prefersLater {
			want = refusals[schemas.Anthropic]
		}
		if !reflect.DeepEqual(skipped, []error{refusals[schemas.OpenAI], refusals[schemas.Anthropic]}) || err != want {
			t.Fatalf("prefers later %v: skipped=%v error=%v", prefersLater, skipped, err)
		}
	}
}

// A pair that waits is passed over only while another remains, and uses its
// place; the request's last pair gets its call whatever it waits.
func TestPlanPassesOverAWaitingPairWhileAnotherRemains(t *testing.T) {
	loadTestCatalog(t)
	waiting := errors.New("waiting")
	for _, test := range []struct {
		pairs   int
		waits   []schemas.ModelProvider
		checked []schemas.ModelProvider // the pairs that reach preparation, in order
		skipped int
	}{
		{2, []schemas.ModelProvider{schemas.OpenAI}, []schemas.ModelProvider{schemas.Anthropic}, 1},
		{1, []schemas.ModelProvider{schemas.OpenAI}, []schemas.ModelProvider{schemas.OpenAI}, 0},
		{2, []schemas.ModelProvider{schemas.OpenAI, schemas.Anthropic}, []schemas.ModelProvider{schemas.Anthropic}, 1},
		{2, []schemas.ModelProvider{schemas.Anthropic}, []schemas.ModelProvider{schemas.OpenAI, schemas.Anthropic}, 0},
	} {
		config := policyConfig(test.pairs)
		config.Routing.Query = orderedQuery(t, "", "openai-gpt-5.6-sol", "anthropic-claude-sonnet-4-6")
		var checked []schemas.ModelProvider
		var skipped []error
		resolved, err := ResolveRequest(RequestInput{
			Body: []byte(`{"input":"hello"}`), Method: "POST", Path: "/v1/responses", Policy: config,
			AvailableCredentials: map[string][]int{"openai": {0}, "anthropic": {0}},
			PairWaits: func(provider schemas.ModelProvider, _ int, _ Deployment) error {
				if slices.Contains(test.waits, provider) {
					return waiting
				}
				return nil
			},
			CheckCandidate: func(provider schemas.ModelProvider, _ int, _ Deployment) error {
				checked = append(checked, provider)
				return nil
			},
			PairSkipped: func(err error) { skipped = append(skipped, err) },
		})
		for next := resolved; err == nil && next != nil; {
			next, err = next.NextPair(nil)
		}
		if !errors.Is(err, ErrModelUnavailable) && !errors.Is(err, waiting) || !reflect.DeepEqual(checked, test.checked) || len(skipped) != test.skipped {
			t.Fatalf("%d pairs waiting %v: checked=%v skipped=%v error=%v", test.pairs, test.waits, checked, skipped, err)
		}
	}
}

func TestRoutingOrderNeverWidensCatalogAuthorizationOrPinnedSelectors(t *testing.T) {
	loadTestCatalog(t)
	for _, model := range []string{"", "gpt-5.6-sol", "provider:openai gpt-5.6-sol", "openai-gpt-5.6-sol"} {
		config := policyConfig(3)
		config.Routing.Providers = &policy.Lists{Allow: []string{"anthropic"}}
		config.Routing.Query = orderedQuery(t, "", "openai-gpt-5.6-sol", "anthropic-claude-sonnet-4-6")
		body := map[string]any{"input": "hello"}
		if model != "" {
			body["model"] = model
		}
		raw, _ := json.Marshal(body)
		checks := 0
		resolved, err := ResolveRequest(RequestInput{Body: raw, Method: "POST", Path: "/v1/responses", Policy: config,
			CheckCandidate: func(provider schemas.ModelProvider, _ int, _ Deployment) error {
				checks++
				if provider != schemas.Anthropic {
					t.Fatal("blocked provider reached credential preparation")
				}
				return nil
			},
		})
		if model == "" {
			if err != nil || resolved.Deployment.ID != "anthropic-claude-sonnet-4-6" || checks != 1 {
				t.Fatalf("eligible listed deployment was not first: resolved=%v error=%v", resolved, err)
			}
		} else if err == nil || resolved != nil || checks != 0 {
			t.Fatalf("%s widened a selector: checks=%d error=%v", model, checks, err)
		}
	}
}

func TestRandomSortTriesEachDeploymentOnceAndStopsOnTerminalCredentialErrors(t *testing.T) {
	loadTestCatalog(t)
	for _, terminal := range []bool{false, true} {
		config := policyConfig(3)
		config.Routing.Deployments = &policy.Lists{Allow: []string{"openai-gpt-5.6-sol", "anthropic-claude-sonnet-4-6", "azure-gpt-5.6-sol"}}
		config.Routing.Query = mustRouting(t, "", []policy.Sort{{By: "random()"}})
		seen := map[string]bool{}
		_, err := ResolveRequest(RequestInput{Body: []byte(`{"input":"hello"}`), Method: "POST", Path: "/v1/responses", Policy: config,
			CheckCandidate: func(_ schemas.ModelProvider, _ int, deployment Deployment) error {
				if seen[deployment.ID] {
					t.Fatal("random order returned to a deployment before trying the others")
				}
				seen[deployment.ID] = true
				if terminal {
					return customerkey.ErrEnvelope
				}
				return errors.New("credential unavailable")
			},
		})
		want := 3
		if terminal {
			want = 1
		}
		if err == nil || len(seen) != want || terminal && !errors.Is(err, customerkey.ErrEnvelope) {
			t.Fatalf("wrong random attempt boundary: seen=%v error=%v", seen, err)
		}
	}
}

// Weights decide which deployment comes first, in proportion. Credentials of
// one deployment stay together whatever the draw.
func TestWeightedRandomSortSplitsFirstAttemptsByWeight(t *testing.T) {
	loadTestCatalog(t)
	config := policyConfig(3)
	config.Routing.Deployments = &policy.Lists{Allow: []string{"openai-gpt-5.6-sol", "azure-gpt-5.6-sol"}}
	config.Routing.Query = mustRouting(t, "", []policy.Sort{{By: `random(provider.id == "openai" ? 3 : 1)`}})
	const runs = 4000
	first := map[string]int{}
	for range runs {
		var checked []string
		_, err := ResolveRequest(RequestInput{Body: []byte(`{"model":"gpt-5.6-sol","input":"hello"}`), Method: "POST", Path: "/v1/responses", Policy: config,
			AvailableCredentials: map[string][]int{"openai": {0, 1}, "azure": {0}},
			CheckCandidate: func(_ schemas.ModelProvider, _ int, deployment Deployment) error {
				checked = append(checked, deployment.ID)
				return errors.New("credential unavailable")
			},
		})
		if err == nil || len(checked) != 3 {
			t.Fatalf("checked=%v error=%v", checked, err)
		}
		if checked[0] == "openai-gpt-5.6-sol" && checked[1] != checked[0] || checked[0] == "azure-gpt-5.6-sol" && checked[1] != "openai-gpt-5.6-sol" {
			t.Fatalf("credentials of one deployment were split: %v", checked)
		}
		first[checked[0]]++
	}
	// Expect 3000 of 4000; the band is about six standard deviations.
	if got := first["openai-gpt-5.6-sol"]; got < 2830 || got > 3170 {
		t.Fatalf("weight 3 of 4 came first %d of %d times", got, runs)
	}
}

// Only policy criteria order candidates. A tie that reaches the tried pairs
// fails the request and names the tied models or deployments.
func TestPolicyCriteriaDecideEveryTriedTie(t *testing.T) {
	loadTestCatalog(t)
	anthropic := map[string][]int{"anthropic": {0}}
	tiebreak := `{"by":"blendedPrice(3, 1)"},{"by":"deployment.id"}`
	for _, test := range []struct {
		name, body, policy, deployment, code string
		credentials                          map[string][]int
	}{
		{
			name:        "latest model from an author",
			body:        `{"input":"hello"}`,
			credentials: map[string][]int{"openai": {0}},
			policy:      `{"routing":{"filter":"author.id == 'openai'","sort":[{"by":"model.releaseDate","direction":"desc"},` + tiebreak + `]}}`,
			deployment:  "openai-gpt-6.1-sol",
		},
		{
			// GPT-6 Luna and Sol share a release date behind GPT-6.1 Sol, so the
			// first fallback is a tie.
			name:        "a tie among fallbacks fails",
			body:        `{"input":"hello"}`,
			credentials: map[string][]int{"openai": {0}},
			policy:      `{"routing":{"filter":"author.id == 'openai'","sort":[{"by":"model.releaseDate","direction":"desc"}]}}`,
			code:        ErrModelAmbiguous.Code,
		},
		{
			name:        "a tie beyond the fallbacks changes nothing",
			body:        `{"input":"hello"}`,
			credentials: map[string][]int{"openai": {0}},
			policy:      `{"routing":{"fallbacks":0,"filter":"author.id == 'openai'","sort":[{"by":"model.releaseDate","direction":"desc"}]}}`,
			deployment:  "openai-gpt-6.1-sol",
		},
		{
			name:        "cheapest model in a group",
			body:        `{"input":"hello"}`,
			credentials: anthropic,
			policy:      `{"routing":{"filter":"'claude' in model.groupIds","sort":[{"by":"blendedPrice(3, 1)"}]}}`,
			deployment:  "anthropic-claude-haiku-5-5",
		},
		{
			// Claude Sonnet 5 and 5.5 cost the same.
			name:        "equal prices tie",
			body:        `{"input":"hello"}`,
			credentials: anthropic,
			policy:      `{"routing":{"filter":"'claude-sonnet' in model.groupIds","sort":[{"by":"blendedPrice(3, 1)"}]}}`,
			code:        ErrModelAmbiguous.Code,
		},
		{
			name:        "a later criterion breaks a price tie",
			body:        `{"input":"hello"}`,
			credentials: anthropic,
			policy:      `{"routing":{"filter":"'claude-sonnet' in model.groupIds","sort":[{"by":"blendedPrice(3, 1)"},{"by":"model.releaseDate","direction":"desc"},{"by":"deployment.id"}]}}`,
			deployment:  "anthropic-claude-sonnet-5-5",
		},
		{
			name:        "a group follows the sort to its oldest model",
			body:        `{"model":"group:claude-sonnet","input":"hello"}`,
			credentials: anthropic,
			policy:      `{"routing":{"sort":[{"by":"model.releaseDate"},` + tiebreak + `]}}`,
			deployment:  "anthropic-claude-sonnet-4-6",
		},
		{
			name:        "an order lists a model the request did not name",
			body:        `{"input":"hello"}`,
			credentials: anthropic,
			policy:      `{"routing":{"sort":[{"deployments":["anthropic-claude-opus-4-8"]},` + tiebreak + `]}}`,
			deployment:  "anthropic-claude-opus-4-8",
		},
		{
			name:        "an order picks any model of a group",
			body:        `{"model":"group:claude-opus","input":"hello"}`,
			credentials: anthropic,
			policy:      `{"routing":{"sort":[{"deployments":["anthropic-claude-opus-4-8"]},` + tiebreak + `]}}`,
			deployment:  "anthropic-claude-opus-4-8",
		},
		{
			name:        "the order outranks the sort",
			body:        `{"input":"hello"}`,
			credentials: anthropic,
			policy:      `{"routing":{"sort":[{"deployments":["anthropic-claude-opus-5-5-us"]},{"by":"blendedPrice(3, 1)"}]}}`,
			deployment:  "anthropic-claude-opus-5-5-us",
		},
		{
			name:        "several models without a sort",
			body:        `{"input":"hello"}`,
			credentials: anthropic,
			policy:      `{"routing":{"filter":"'claude-sonnet' in model.groupIds"}}`,
			code:        ErrModelAmbiguous.Code,
		},
		{
			// Claude Sonnet 4.6 runs worldwide and in the US.
			name:        "deployments of one model tie",
			body:        `{"model":"claude-sonnet-4-6","input":"hello"}`,
			credentials: anthropic,
			policy:      `{"routing":{"sort":[{"by":"model.releaseDate"}]}}`,
			code:        ErrDeploymentAmbiguous.Code,
		},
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
			resolved, err := ResolveRequest(RequestInput{
				AvailableCredentials: test.credentials,
				Body:                 []byte(test.body),
				Method:               "POST",
				Path:                 "/v1/responses",
				Policy:               config,
			})
			if test.code != "" {
				if err == nil || PublicError(err).Code != test.code {
					t.Fatalf("want %s, got %#v, %v", test.code, resolved, err)
				}
				return
			}
			if err != nil || resolved.Deployment.ID != test.deployment {
				t.Fatalf("want %s, got %#v, %v", test.deployment, resolved, err)
			}
		})
	}
}

// A refusal that later pairs share moves them behind the others, each part in
// its order, and takes one slot like any failure.
func TestARefusalDefersThePairsThatShareItsCause(t *testing.T) {
	loadTestCatalog(t)
	const first, second, third, other = "openai-gpt-5.6-sol", "openai-gpt-5.5-2026-04-23", "openai-gpt-6.1-sol", "anthropic-claude-sonnet-4-6"
	type pair struct {
		deployment string
		credential int
	}
	// Each refusal has a status of its own unless the test names one.
	type refusal struct {
		reach  FailureReach
		status string
	}
	walk := func(t *testing.T, deployments []string, accounts int, refusals ...refusal) []pair {
		t.Helper()
		config := policyConfig(3)
		filter := ""
		if len(deployments) == 1 {
			filter = "deployment.id == '" + deployments[0] + "'"
		}
		config.Routing.Query = orderedQuery(t, filter, deployments...)
		openai := make([]int, accounts)
		for i := range openai {
			openai[i] = i
		}
		resolved, err := ResolveRequest(RequestInput{
			Body: []byte(`{"input":"hello"}`), Method: "POST", Path: "/v1/responses", Policy: config,
			AvailableCredentials: map[string][]int{"openai": openai, "anthropic": {0}},
		})
		var got []pair
		for i := 0; err == nil && resolved != nil; i++ {
			got = append(got, pair{resolved.Deployment.ID, resolved.CredentialIndex})
			if i < len(refusals) {
				status := refusals[i].status
				if status == "" {
					status = strconv.Itoa(i)
				}
				resolved.DeferShared(refusals[i].reach, status)
			}
			resolved, err = resolved.NextPair(nil)
		}
		return got
	}
	all := []string{first, second, other}
	for _, test := range []struct {
		name        string
		deployments []string
		accounts    int
		refusals    []refusal
		want        []pair
	}{
		{"a failure of the pair alone keeps the order", all, 2, []refusal{{reach: PairFailed}, {reach: PairFailed}},
			[]pair{{first, 0}, {first, 1}, {second, 0}}},
		{"a request that does not fit a deployment goes to the next deployment", all, 2, []refusal{{reach: DeploymentFailed}, {reach: PairFailed}},
			[]pair{{first, 0}, {second, 0}, {second, 1}}},
		{"two deployments that the request does not fit leave the third", all, 2, []refusal{{reach: DeploymentFailed}, {reach: DeploymentFailed}},
			[]pair{{first, 0}, {second, 0}, {other, 0}}},
		{"a refused account goes to the next account on every deployment", all, 2, []refusal{{reach: CredentialFailed}, {reach: PairFailed}},
			[]pair{{first, 0}, {first, 1}, {second, 1}}},
		{"another provider's credential with the same place is another account", all, 2, []refusal{{reach: CredentialFailed}, {reach: CredentialFailed}},
			[]pair{{first, 0}, {first, 1}, {other, 0}}},
		{"a deferred pair is tried when no other remains", []string{first}, 2, []refusal{{reach: DeploymentFailed}},
			[]pair{{first, 0}, {first, 1}}},
		{"two accounts that a deployment refuses differently leave its third account", all, 3, []refusal{{reach: PairFailed}, {reach: PairFailed}},
			[]pair{{first, 0}, {first, 1}, {first, 2}}},
		{"two accounts that a deployment refuses the same way go to the next deployment", all, 3, []refusal{{PairFailed, "rate_limited"}, {PairFailed, "rate_limited"}},
			[]pair{{first, 0}, {first, 1}, {second, 0}}},
		{"an account that two deployments refuse the same way goes to the next account", []string{first, second, third, other}, 1,
			[]refusal{{PairFailed, "rate_limited"}, {PairFailed, "rate_limited"}}, []pair{{first, 0}, {second, 0}, {other, 0}}},
		{"an account that two deployments refuse differently stays", []string{first, second, third, other}, 1,
			[]refusal{{reach: PairFailed}, {reach: PairFailed}}, []pair{{first, 0}, {second, 0}, {third, 0}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := walk(t, test.deployments, test.accounts, test.refusals...); !reflect.DeepEqual(got, test.want) {
				t.Fatalf("got %v, want %v", got, test.want)
			}
		})
	}

	// A simulation marks every pair that some run of failures reaches, and
	// checks apply to exactly those.
	config := policyConfig(3)
	config.Routing.Query = orderedQuery(t, "", all...)
	credentials := map[string][]int{"openai": {0, 1}, "anthropic": {0}}
	simulation := SimulateRouting(RequestInput{Policy: config, AvailableCredentials: credentials}, RouteResponses, "", "", "", nil, nil)
	if simulation.Err != nil {
		t.Fatal(simulation.Err)
	}
	var reached []pair
	for i, simulated := range simulation.Pairs {
		if simulated.Reached {
			reached = append(reached, pair{simulated.Deployment.ID, simulated.Credential})
		} else if i < simulation.Tried {
			t.Fatalf("pair %d of the first %d is not reached", i, simulation.Tried)
		}
	}
	want := []pair{{first, 0}, {first, 1}, {second, 0}, {second, 1}, {other, 0}}
	if !reflect.DeepEqual(reached, want) || simulation.Tried != 3 {
		t.Fatalf("reached %v with %d tried, want %v", reached, simulation.Tried, want)
	}
	var roots []PlannedPair
	_, err := ResolveRequest(RequestInput{
		Body: []byte(`{"input":"hello"}`), Method: "POST", Path: "/v1/responses", Policy: config, AvailableCredentials: credentials,
		CheckRoots: func(pairs []PlannedPair, plan bool) error {
			if plan {
				roots = pairs
			}
			return nil
		},
	})
	if err != nil || len(roots) != len(want) {
		t.Fatalf("the plan checked the roots of %d pairs, want %d: %v", len(roots), len(want), err)
	}

	// A tie fails the request only when it holds a pair that the request can
	// reach. Sorted by provider alone, the two OpenAI deployments tie at the
	// start, while one fallback never reaches the tie of the deployments after
	// the listed providers.
	tied := func(fallbacks int, sort ...policy.Sort) error {
		config := policyConfig(1 + fallbacks)
		config.Routing.Query = mustRouting(t, "", sort)
		return SimulateRouting(RequestInput{Policy: config, AvailableCredentials: map[string][]int{"openai": {0}, "anthropic": {0}}},
			RouteResponses, "", "", "", nil, nil).Err
	}
	if err := tied(1, policy.Sort{Providers: []string{"openai"}}); PublicError(err).Code != "model_ambiguous" {
		t.Fatalf("a tie at the start passed: %v", err)
	}
	if err := tied(0, policy.Sort{Deployments: []string{first}}); err != nil {
		t.Fatalf("a tie that the request cannot reach failed it: %v", err)
	}
	if err := tied(1, policy.Sort{Deployments: []string{first}}); PublicError(err).Code != "model_ambiguous" {
		t.Fatalf("a tie that the first fallback reaches passed: %v", err)
	}
}
