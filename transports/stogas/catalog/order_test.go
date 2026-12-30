package catalog

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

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
				if next, _ := resolved.NextPair(nil, AccountFailure); next != nil {
					t.Fatalf("the last pair left a slot: %+v", next)
				}
			}
		}
	}
}

// A failure of the account passes to the next pair in routing order, which is the deployment's
// next credential when the sort leaves its credentials together. Any other failure sets the
// deployment's other credentials back until no other deployment is left.
func TestTheFailureDecidesWhetherTheNextPairSharesTheDeployment(t *testing.T) {
	loadTestCatalog(t)
	type pair = credentialCandidate
	openai, azure := schemas.OpenAI, schemas.Azure
	account, deployment := AccountFailure, DeploymentFailure
	both := map[string][]int{"openai": {4, 2, 7}, "azure": {3, 5}}
	for _, test := range []struct {
		name        string
		credentials map[string][]int
		// encrypted lists the OpenAI credentials that the customer encrypted, which a sort ranks
		// after the others.
		encrypted []int
		// order is the routing.fallbackOrder, which leaves the causes no say when it is fixed.
		order  string
		causes []FailureCause
		want   []pair
	}{
		{"accounts: the deployment's credentials in turn", both, nil, "", []FailureCause{account, account}, []pair{{openai, 4}, {openai, 2}, {openai, 7}}},
		{"an account, then the deployment", both, nil, "", []FailureCause{account, deployment}, []pair{{openai, 4}, {openai, 2}, {azure, 3}}},
		{"the deployment, then an account", both, nil, policy.FallbackOrderFailure, []FailureCause{deployment, account}, []pair{{openai, 4}, {azure, 3}, {azure, 5}}},
		{"deployments: each deployment, then the first again", both, nil, "", []FailureCause{deployment, deployment}, []pair{{openai, 4}, {azure, 3}, {openai, 2}}},
		{"no other deployment: its credentials in turn", map[string][]int{"openai": {4, 2, 7}}, nil, "", []FailureCause{deployment, deployment}, []pair{{openai, 4}, {openai, 2}, {openai, 7}}},
		{"credentials first: a deployment failure still calls its next credential", both, nil, policy.FallbackOrderCredentials, []FailureCause{deployment, deployment},
			[]pair{{openai, 4}, {openai, 2}, {openai, 7}}},
		{"deployments first: an account failure still calls another deployment", both, nil, policy.FallbackOrderDeployments, []FailureCause{account, account},
			[]pair{{openai, 4}, {azure, 3}, {openai, 2}}},
		{"deployments first with one deployment: its credentials in turn", map[string][]int{"openai": {4, 2, 7}}, nil, policy.FallbackOrderDeployments, []FailureCause{account, account},
			[]pair{{openai, 4}, {openai, 2}, {openai, 7}}},
		{"a sort that ranks credentials apart keeps its order", map[string][]int{"openai": {4, 2}, "azure": {3}}, []int{2}, "", []FailureCause{account, account},
			[]pair{{openai, 4}, {azure, 3}, {openai, 2}}},
	} {
		config := policyConfig(3)
		config.Routing.FallbackOrder = test.order
		config.Routing.Nodes = allowDeployments("openai-gpt-5.6-sol", "azure-gpt-5.6-sol")
		sorts := []policy.Sort{{Order: selectors("deployment:openai-gpt-5.6-sol", "deployment:azure-gpt-5.6-sol")}}
		if test.encrypted != nil {
			sorts = append([]policy.Sort{{By: "credential.kind == 'encrypted' ? 1 : 0"}}, sorts...)
		}
		config.Routing.Query = mustRouting(t, "", sorts)
		var called []pair
		next, err := ResolveRequest(RequestInput{Body: []byte(`{"model":"gpt-5.6-sol","input":"hello"}`), Method: "POST", Path: "/v1/responses", Policy: config,
			AvailableCredentials: test.credentials,
			CredentialKind: func(provider schemas.ModelProvider, index int) string {
				if provider == openai && slices.Contains(test.encrypted, index) {
					return "encrypted"
				}
				return CredentialStored
			},
			CheckCandidate: func(provider schemas.ModelProvider, index int, _ Deployment) error {
				called = append(called, pair{provider, index})
				return nil
			},
		})
		for _, cause := range test.causes {
			if err != nil || next == nil {
				break
			}
			next, err = next.NextPair(nil, cause)
		}
		if err != nil || !reflect.DeepEqual(called, test.want) {
			t.Fatalf("%s: called=%v error=%v", test.name, called, err)
		}
		if last, _ := next.NextPair(nil, AccountFailure); last != nil {
			t.Fatalf("%s: a fourth pair %+v", test.name, last)
		}
	}
}

// A fixed order makes the other pairs of the failed pair's deployment, route, provider, model or
// author wait until no pair of another one is left, and then calls them in routing order.
func TestAFixedOrderSetsBackThePairsOfTheFailedNodeAtItsLevel(t *testing.T) {
	loadTestCatalog(t)
	// Three models of two authors, in this routing order: Claude Haiku 5.5 at Anthropic and AWS,
	// GPT-5.6 Sol at OpenAI and Claude Opus 4.6 at Anthropic.
	mixed := []string{"anthropic-claude-haiku-5-5", "aws-claude-haiku-5-5", "openai-gpt-5.6-sol", "anthropic-claude-opus-4-6"}
	// One model over two routes of AWS and one of Anthropic.
	fable := []string{"aws-claude-fable-5-1", "aws-claude-fable-5-1-us", "aws-claude-fable-5-1-anthropic-hosted", "anthropic-claude-fable-5-1"}
	for _, test := range []struct {
		order       string
		deployments []string
		want        []string
	}{
		{policy.FallbackOrderCredentials, mixed, mixed[:3]},
		{policy.FallbackOrderDeployments, mixed, mixed[:3]},
		{policy.FallbackOrderProviders, mixed, mixed[:3]},
		{policy.FallbackOrderModels, mixed, []string{mixed[0], mixed[2], mixed[3]}},
		// Once every author has failed, the rest follow in routing order.
		{policy.FallbackOrderAuthors, mixed, []string{mixed[0], mixed[2], mixed[1]}},
		{policy.FallbackOrderDeployments, fable, fable[:3]},
		{policy.FallbackOrderRoutes, fable, []string{fable[0], fable[2], fable[3]}},
		{policy.FallbackOrderProviders, fable, []string{fable[0], fable[3], fable[1]}},
		{policy.FallbackOrderModels, fable, fable[:3]},
	} {
		config := policyConfig(3)
		config.Routing.FallbackOrder = test.order
		config.Routing.Nodes = allowDeployments(test.deployments...)
		config.Routing.Query = mustRouting(t, "", []policy.Sort{{Order: deployments(test.deployments...)}})
		var called []string
		next, err := ResolveRequest(RequestInput{Body: []byte(`{"input":"hello"}`), Method: "POST", Path: "/v1/responses", Policy: config,
			AvailableCredentials: map[string][]int{"anthropic": {0}, "aws": {0}, "openai": {0}},
			CheckCandidate: func(_ schemas.ModelProvider, _ int, deployment Deployment) error {
				called = append(called, deployment.ID)
				return nil
			},
		})
		// Each failure is the account's, which the order leaves no say.
		for range 2 {
			if err != nil || next == nil {
				break
			}
			next, err = next.NextPair(nil, AccountFailure)
		}
		if err != nil || !reflect.DeepEqual(called, test.want) {
			t.Fatalf("%s over %v: called=%v error=%v", test.order, test.deployments, called, err)
		}
	}
}

// A model that declined the request declines it on its other pairs too, so they leave the plan, whatever order the
// policies fix. The pairs of other models that the request reaches keep their order.
func TestAModelThatDeclinedTheRequestGetsNoOtherCall(t *testing.T) {
	loadTestCatalog(t)
	const haiku, haikuAWS, sol, opus = "anthropic-claude-haiku-5-5", "aws-claude-haiku-5-5", "openai-gpt-5.6-sol", "anthropic-claude-opus-4-6"
	account, model := AccountFailure, ModelFailure
	for _, test := range []struct {
		name, order string
		pairs       int
		models      string
		causes      []FailureCause
		want        []string
	}{
		{"the next model", "", 3, "", []FailureCause{model}, []string{haiku, sol}},
		{"after an account failure", "", 3, "", []FailureCause{account, model}, []string{haiku, haikuAWS, sol}},
		{"credentials in turn", policy.FallbackOrderCredentials, 3, "", []FailureCause{model}, []string{haiku, sol}},
		{"another provider", policy.FallbackOrderProviders, 3, "", []FailureCause{model}, []string{haiku, sol}},
		{"another model each time", policy.FallbackOrderModels, 3, "", []FailureCause{model, model}, []string{haiku, sol, opus}},
		{"no other model within the request's calls", "", 2, "", nil, []string{haiku}},
		{"a list of models", "", 2, `,"models":["deployment:` + opus + `"]`, []FailureCause{model}, []string{haiku, opus}},
	} {
		config := policyConfig(test.pairs)
		config.Routing.FallbackOrder = test.order
		config.Routing.Nodes = allowDeployments(haiku, haikuAWS, sol, opus)
		config.Routing.Query = mustRouting(t, "", []policy.Sort{{Order: deployments(haiku, haikuAWS, sol, opus)}})
		body := `{"input":"hello"}`
		if test.models != "" {
			body = `{"input":"hello","model":"claude-haiku-5-5"` + test.models + `}`
		}
		var called []string
		next, err := ResolveRequest(RequestInput{Body: []byte(body), Method: "POST", Path: "/v1/responses", Policy: config,
			AvailableCredentials: map[string][]int{"anthropic": {0}, "aws": {0}, "openai": {0}},
			CheckCandidate: func(_ schemas.ModelProvider, _ int, deployment Deployment) error {
				called = append(called, deployment.ID)
				return nil
			},
		})
		for _, cause := range test.causes {
			if err != nil || cause == model && !next.HasNextModel() {
				t.Fatalf("%s: no other model after %v, error %v", test.name, called, err)
			}
			next, err = next.NextPair(nil, cause)
		}
		if err != nil || !reflect.DeepEqual(called, test.want) {
			t.Fatalf("%s: called=%v error=%v", test.name, called, err)
		}
		if last := next; last.HasNextModel() {
			t.Fatalf("%s: another model after %v", test.name, called)
		} else if last, _ = last.NextPair(nil, model); last != nil {
			t.Fatalf("%s: another call of %s after %v", test.name, last.Deployment.ID, called)
		}
	}
}

// A tie fails a request only when some run of failures reaches a tied deployment.
func TestATieCountsWhereAFailureReachesIt(t *testing.T) {
	loadTestCatalog(t)
	for _, test := range []struct {
		pairs, listed int
		ambiguous     bool
	}{
		{1, 1, false},
		// A failure of the first deployment reaches the tie, although a failure of its account does not.
		{2, 1, true},
		{2, 2, false},
		{3, 2, true},
	} {
		config := policyConfig(test.pairs)
		config.Routing.Nodes = allowDeployments("openai-gpt-5.6-sol", "azure-gpt-5.6-sol", "azure-gpt-5.6-sol-eu", "anthropic-claude-sonnet-4-6")
		// The listed deployments come first, and nothing orders the others.
		config.Routing.Query = mustRouting(t, "", []policy.Sort{{Order: deployments([]string{"deployment:openai-gpt-5.6-sol", "deployment:azure-gpt-5.6-sol"}[:test.listed]...)}})
		_, err := ResolveRequest(RequestInput{Body: []byte(`{"input":"hello"}`), Method: "POST", Path: "/v1/responses", Policy: config,
			AvailableCredentials: map[string][]int{"openai": {0, 1}, "azure": {0}, "anthropic": {0}},
		})
		var public APIError
		if got := errors.As(err, &public) && (public.Code == ErrDeploymentAmbiguous.Code || public.Code == ErrModelAmbiguous.Code); got != test.ambiguous {
			t.Fatalf("pairs=%d listed=%d: error=%v", test.pairs, test.listed, err)
		}
	}
}

// callsOf returns the pairs that a request calls when its failures have the causes of a run, whose bits give them.
func callsOf(queue pairQueue, run int) (calls []pairChoice) {
	queue.choices = slices.Clone(queue.choices)
	for queue.slots > 0 && len(queue.choices) > 0 {
		choice := queue.call(queue.next())
		if setsBack(queue.order, FailureCause(run>>len(calls)&1)) && !slices.Contains(queue.failed, queue.taken) {
			queue.failed = append(slices.Clip(queue.failed), queue.taken)
		}
		calls = append(calls, choice)
	}
	return calls
}

// reachable marks every pair that some run of failure causes takes, and no other, under every
// fallback order and for requests that list several models, also where planning stops at the first
// pairs of a model that hold as many nodes of the order's level as the request has calls.
func TestReachablePairsAreThoseThatSomeRunOfFailuresTakes(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	// Three models of two authors, served over three routes of two providers.
	graph := compiledGraph{
		Models: map[string]compiledModel{"m0": {AuthorID: "a0"}, "m1": {AuthorID: "a0"}, "m2": {AuthorID: "a1"}},
		Routes: map[string]compiledRoute{"r0": {ProviderID: "openai"}, "r1": {ProviderID: "openai"}, "r2": {ProviderID: "azure"}},
	}
	snap := &snapshot{graph: graph}
	orders := []string{"", policy.FallbackOrderFailure, policy.FallbackOrderCredentials, policy.FallbackOrderDeployments,
		policy.FallbackOrderRoutes, policy.FallbackOrderProviders, policy.FallbackOrderModels, policy.FallbackOrderAuthors}
	for trial := range 8000 {
		// Up to five deployments with up to three credentials each.
		type served struct {
			deployment  Deployment
			credentials int
		}
		var deployments []served
		for d := range 1 + random.IntN(5) {
			deployments = append(deployments, served{Deployment{ID: fmt.Sprintf("d%d", d), ModelID: fmt.Sprintf("m%d", random.IntN(3)), RouteID: fmt.Sprintf("r%d", random.IntN(3)), snapshot: snap},
				1 + random.IntN(3)})
		}
		order, slots := orders[trial%len(orders)], 1+random.IntN(3)
		// What the request names selects some of them, in a random routing order, and two names can select the same.
		queue, first := pairQueue{slots: slots, order: order}, pairQueue{slots: slots, order: order}
		names := 1
		if trial%2 == 1 {
			names = 1 + random.IntN(4)
		}
		for range names {
			name := &requestVariants{}
			var choices []pairChoice
			for _, one := range deployments {
				if names > 1 && random.IntN(2) == 0 {
					continue
				}
				candidate := &ResolvedRequest{Provider: schemas.ModelProvider(graph.Routes[one.deployment.RouteID].ProviderID), Deployment: one.deployment}
				for credential := range one.credentials {
					choices = append(choices, pairChoice{candidate, credential, name})
				}
			}
			random.Shuffle(len(choices), func(i, j int) { choices[i], choices[j] = choices[j], choices[i] })
			queue.choices = append(queue.choices, choices...)
			var nodes []nodeKey
			for _, choice := range choices {
				if len(nodes) < slots {
					first.choices = append(first.choices, choice)
				}
				if node := choice.node(order); !slices.Contains(nodes, node) {
					nodes = append(nodes, node)
				}
			}
		}
		if len(queue.choices) == 0 {
			continue
		}
		where := fmt.Sprintf("trial %d, order %q, %d calls of %v", trial, order, slots, queue.choices)
		reached := queue.reachable()
		only := queue
		only.choices = slices.DeleteFunc(slices.Clone(queue.choices), func(choice pairChoice) bool { return !reached[choice] })
		taken := map[pairChoice]bool{}
		for run := range 1 << (slots - 1) {
			calls := callsOf(queue, run)
			checkCalls(t, where, queue, run, calls)
			for _, choice := range calls {
				taken[choice] = true
			}
			// A plan keeps the pairs that the request reaches.
			kept := callsOf(only, run)
			if checkCalls(t, where+" kept", only, run, kept); names == 1 && !slices.Equal(kept, calls) {
				t.Fatalf("%s: the pairs that it reaches alone give %v, all give %v", where, kept, calls)
			}
		}
		if !maps.Equal(reached, taken) {
			t.Fatalf("%s: reached %v, runs took %v", where, reached, taken)
		}
		if !maps.Equal(first.reachable(), reached) {
			t.Fatalf("%s: the first pairs reach %v, all reach %v", where, first.reachable(), reached)
		}
	}
}

// checkCalls holds the calls of a run to their rules: no pair is called twice, each name of a request gets a call while
// there are calls for all of them, and otherwise the next call goes to the first pair of a node that has not failed.
func checkCalls(t *testing.T, where string, queue pairQueue, run int, calls []pairChoice) {
	t.Helper()
	pair := func(choice pairChoice) string {
		return fmt.Sprint(choice.candidate.Provider, choice.candidate.Deployment.ID, choice.index)
	}
	var called []string
	var served []*requestVariants
	var failed []nodeKey
	left := func() (choices []pairChoice, waiting int) {
		var names []*requestVariants
		for _, choice := range queue.choices {
			if slices.Contains(called, pair(choice)) {
				continue
			}
			choices = append(choices, choice)
			if !slices.Contains(served, choice.variants) && !slices.Contains(names, choice.variants) {
				names = append(names, choice.variants)
			}
		}
		return choices, len(names)
	}
	for i, call := range calls {
		choices, waiting := left()
		if waiting >= queue.slots-i {
			choices = slices.DeleteFunc(choices, func(choice pairChoice) bool { return slices.Contains(served, choice.variants) })
		}
		want := choices[max(0, slices.IndexFunc(choices, func(choice pairChoice) bool { return !slices.Contains(failed, choice.node(queue.order)) }))]
		if call != want {
			t.Fatalf("%s: call %d of run %b goes to %v, want %v", where, i, run, call, want)
		}
		called, served = append(called, pair(call)), append(served, call.variants)
		if setsBack(queue.order, FailureCause(run>>i&1)) {
			failed = append(failed, call.node(queue.order))
		}
	}
	if rest, waiting := left(); len(calls) < queue.slots && len(rest) > 0 || waiting > 0 && len(calls) > len(slices.Compact(slices.Clone(served))) {
		t.Fatalf("%s: run %b called %v and left %v", where, run, calls, rest)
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
			PairSkipped: func(_ schemas.ModelProvider, _ int, _ Deployment, err error) { skipped = append(skipped, err) },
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
			PairWaits: func(provider schemas.ModelProvider, _ int, _ Deployment, _ CallWaits) (FailureCause, error) {
				if slices.Contains(test.waits, provider) {
					return AccountFailure, waiting
				}
				return AccountFailure, nil
			},
			CheckCandidate: func(provider schemas.ModelProvider, _ int, _ Deployment) error {
				checked = append(checked, provider)
				return nil
			},
			PairSkipped: func(_ schemas.ModelProvider, _ int, _ Deployment, err error) { skipped = append(skipped, err) },
		})
		for next := resolved; err == nil && next != nil; {
			next, err = next.NextPair(nil, AccountFailure)
		}
		if !errors.Is(err, ErrModelUnavailable) && !errors.Is(err, waiting) || !reflect.DeepEqual(checked, test.checked) || len(skipped) != test.skipped {
			t.Fatalf("%d pairs waiting %v: checked=%v skipped=%v error=%v", test.pairs, test.waits, checked, skipped, err)
		}
	}
}

// A pair passed over for its wait sets its deployment back when the failure that started the
// wait was the deployment's.
func TestAWaitingPairPassesOnTheCauseOfItsWait(t *testing.T) {
	loadTestCatalog(t)
	for _, test := range []struct {
		cause FailureCause
		want  []credentialCandidate
	}{
		{AccountFailure, []credentialCandidate{{schemas.OpenAI, 1}}},
		{DeploymentFailure, []credentialCandidate{{schemas.Anthropic, 0}}},
	} {
		config := policyConfig(2)
		config.Routing.Query = orderedQuery(t, "", "openai-gpt-5.6-sol", "anthropic-claude-sonnet-4-6")
		var checked []credentialCandidate
		_, err := ResolveRequest(RequestInput{
			Body: []byte(`{"input":"hello"}`), Method: "POST", Path: "/v1/responses", Policy: config,
			AvailableCredentials: map[string][]int{"openai": {0, 1}, "anthropic": {0}},
			PairWaits: func(provider schemas.ModelProvider, index int, _ Deployment, _ CallWaits) (FailureCause, error) {
				if provider == schemas.OpenAI && index == 0 {
					return test.cause, errors.New("waiting")
				}
				return AccountFailure, nil
			},
			CheckCandidate: func(provider schemas.ModelProvider, index int, _ Deployment) error {
				checked = append(checked, credentialCandidate{provider, index})
				return nil
			},
		})
		if err != nil || !reflect.DeepEqual(checked, test.want) {
			t.Fatalf("cause %d: checked=%v error=%v", test.cause, checked, err)
		}
	}
}

// Each pair waits for its call as its own policies say, and the memory of failed calls is asked with
// that. Only a stream has a start to wait for, and only one that must start before its output is due.
func TestEachPairWaitsAsItsOwnPoliciesSay(t *testing.T) {
	loadTestCatalog(t)
	policies := []struct {
		timeouts      *policy.Timeouts
		fallbackAfter *int
	}{
		{&policy.Timeouts{OutputIdleSeconds: new(10)}, new(5)},
		{&policy.Timeouts{TotalSeconds: new(30)}, new(30)},
		{nil, new(3599)},
	}
	for stream, want := range map[bool][]CallWaits{
		false: {{Output: 10 * time.Second}, {Output: 30 * time.Second}, {Output: time.Hour}},
		true:  {{Output: 10 * time.Second, Start: 5 * time.Second}, {Output: 30 * time.Second}, {Output: time.Hour, Start: 3599 * time.Second}},
	} {
		var asked []CallWaits
		resolved, err := ResolveRequest(RequestInput{
			Body:   fmt.Appendf(nil, `{"input":"hello","model":"deployment:openai-gpt-5.6-sol","stream":%t}`, stream),
			Method: "POST", Path: "/v1/responses", Policy: policyConfig(3),
			AvailableCredentials: map[string][]int{"openai": {0, 1, 2}},
			CredentialPolicy: func(_ schemas.ModelProvider, index int) (RequestPolicy, error) {
				config := policyConfig(3)
				config.Timeouts, config.Routing.FallbackAfterSeconds = policies[index].timeouts, policies[index].fallbackAfter
				return RequestPolicy{Config: config}, nil
			},
			PairWaits: func(_ schemas.ModelProvider, _ int, _ Deployment, waits CallWaits) (FailureCause, error) {
				asked = append(asked, waits)
				return AccountFailure, errors.New("waiting")
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		// The last pair gets its call whatever its earlier calls did.
		if got := append(asked, resolved.CallWaits()); resolved.Streams() != stream || !reflect.DeepEqual(got, want) {
			t.Errorf("stream %t: the pairs wait %v, want %v", stream, got, want)
		}
	}
}

func TestRoutingOrderNeverWidensCatalogAuthorizationOrPinnedSelectors(t *testing.T) {
	loadTestCatalog(t)
	for _, model := range []string{"", "gpt-5.6-sol", "provider:openai gpt-5.6-sol", "openai-gpt-5.6-sol"} {
		config := policyConfig(3)
		config.Routing.Nodes = allowDeployments("provider:anthropic")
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
		config.Routing.Nodes = allowDeployments("openai-gpt-5.6-sol", "anthropic-claude-sonnet-4-6", "azure-gpt-5.6-sol")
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
	config.Routing.Nodes = allowDeployments("openai-gpt-5.6-sol", "azure-gpt-5.6-sol")
	config.Routing.Query = mustRouting(t, "", []policy.Sort{{By: `random(provider.id == "openai" ? 3 : 1)`}})
	const runs = 4000
	first := map[string]int{}
	for run := range runs {
		var checked []string
		_, err := ResolveRequest(RequestInput{Body: []byte(`{"model":"gpt-5.6-sol","input":"hello"}`), Method: "POST", Path: "/v1/responses", Policy: config,
			AvailableCredentials: map[string][]int{"openai": {0, 1}, "azure": {0}},
			OrderSeed:            func(bool) uint64 { return uint64(run) },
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

// The policy's routing.affinity decides which value a request draws from, once, for random() and
// for every provider's balanced credential list alike.
func TestTheAffinityChoosesTheSeedOfEveryDraw(t *testing.T) {
	loadTestCatalog(t)
	for _, affinity := range []string{"", policy.AffinityConversation, policy.AffinityNone} {
		config := policyConfig(3)
		config.Routing.Affinity = affinity
		config.Routing.Nodes = allowDeployments("openai-gpt-5.6-sol", "azure-gpt-5.6-sol")
		config.Routing.Query = mustRouting(t, "", []policy.Sort{{By: "random()"}})
		var asked []bool
		var drawn []uint64
		_, err := ResolveRequest(RequestInput{Body: []byte(`{"model":"gpt-5.6-sol","input":"hello"}`), Method: "POST", Path: "/v1/responses", Policy: config,
			AvailableCredentials: map[string][]int{"openai": {0, 1}, "azure": {0, 1}},
			OrderSeed: func(conversation bool) uint64 {
				asked = append(asked, conversation)
				return 7
			},
			OrderCredentials: func(_ schemas.ModelProvider, indexes []int, seed func() uint64) []int {
				drawn = append(drawn, seed())
				return indexes
			},
			CheckCandidate: func(schemas.ModelProvider, int, Deployment) error { return errors.New("credential unavailable") },
		})
		if err == nil || !slices.Equal(asked, []bool{affinity != policy.AffinityNone}) || !slices.Equal(drawn, []uint64{7, 7}) {
			t.Fatalf("affinity %q asked %v and drew %v: %v", affinity, asked, drawn, err)
		}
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
			deployment:  "openai-gpt-6.1-sol-healthcare",
		},
		{
			name:        "latest model from an author that was made from no other",
			body:        `{"input":"hello"}`,
			credentials: map[string][]int{"openai": {0}},
			policy:      `{"routing":{"filter":"author.id == 'openai'","sort":[{"by":"model.baseModelIds != []"},{"by":"model.releaseDate","direction":"desc"},` + tiebreak + `]}}`,
			deployment:  "openai-gpt-6.1-sol",
		},
		{
			// GPT-6 Luna and Sol share a release date behind GPT-6.1 Sol and its version for
			// healthcare, so the second fallback is a tie.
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
			deployment:  "openai-gpt-6.1-sol-healthcare",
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
			policy:      `{"routing":{"sort":[{"order":["deployment:anthropic-claude-opus-4-8"]},` + tiebreak + `]}}`,
			deployment:  "anthropic-claude-opus-4-8",
		},
		{
			name:        "an order picks any model of a group",
			body:        `{"model":"group:claude-opus","input":"hello"}`,
			credentials: anthropic,
			policy:      `{"routing":{"sort":[{"order":["deployment:anthropic-claude-opus-4-8"]},` + tiebreak + `]}}`,
			deployment:  "anthropic-claude-opus-4-8",
		},
		{
			name:        "the order outranks the sort",
			body:        `{"input":"hello"}`,
			credentials: anthropic,
			policy:      `{"routing":{"sort":[{"order":["deployment:anthropic-claude-opus-5-5-us"]},{"by":"blendedPrice(3, 1)"}]}}`,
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
			// The cases are about the pairs that a request with fallbacks tries.
			source := test.policy
			if !strings.Contains(source, `"fallbacks"`) {
				source = strings.Replace(source, `{"routing":{`, `{"routing":{"fallbacks":2,`, 1)
			}
			compiled, err := policy.CompileSource([]byte(source))
			if err != nil {
				t.Fatal(err)
			}
			config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: compiled}})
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

// An author can leave a model without a release date. The model is listed and served, and dates never prefer it: a sort
// puts it last in either direction, a filter on dates leaves it out, and only a filter that asks for the missing date
// finds it. The list of models has no other value for it than 0, so it stands as the oldest model there.
func TestDatesNeverPreferAModelWithoutOne(t *testing.T) {
	snap := loadTestCatalog(t)
	const undated, dated = "gpt-6.1-sol", "gpt-6-sol"
	created := func() map[string]int64 {
		models := map[string]int64{}
		for _, model := range snap.publicModels(time.Now()).Data {
			models[model.ID] = model.Created
		}
		return models
	}
	before := created()
	if before[undated] <= before[dated] || before["group:gpt-sol"] != before[undated] {
		t.Fatalf("%s should be the newest GPT Sol of the test catalog: %v", undated, before)
	}
	model := snap.graph.Models[undated]
	model.ReleaseDate = nil
	snap.graph.Models[undated] = model
	after := created()
	if date, listed := after[undated]; !listed || date != 0 {
		t.Errorf("a model without a date is listed %t with %d, want 0", listed, date)
	}
	if after["group:gpt-sol"] != before[dated] {
		t.Errorf("the group shows %d, want the date of its newest model that has one, %d", after["group:gpt-sol"], before[dated])
	}

	for _, test := range []struct{ routing, model string }{
		{`"filter":"'gpt-sol' in model.groupIds && 'gpt-6' in model.groupIds","sort":[{"by":"model.releaseDate","direction":"desc"},{"by":"deployment.id"}]`, dated},
		{`"filter":"'gpt-sol' in model.groupIds && 'gpt-6' in model.groupIds","sort":[{"by":"model.releaseDate"},{"by":"deployment.id"}]`, dated},
		{`"filter":"'gpt-sol' in model.groupIds && model.releaseDate >= '2000-01-01'","sort":[{"by":"model.releaseDate","direction":"desc"},{"by":"deployment.id"}]`, dated},
		{`"filter":"!has(model.releaseDate)","sort":[{"by":"deployment.id"}]`, undated},
		{`"filter":"model.id == '` + undated + `'","sort":[{"by":"model.releaseDate"},{"by":"deployment.id"}]`, undated},
	} {
		resolved, err := ResolveRequest(RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(`{"input":"hello"}`), AvailableCredentials: map[string][]int{"openai": {0}},
			Policy: composedPolicies(t, policy.OrganizationScope, `{"routing":{"fallbacks":0,`+test.routing+`}}`)})
		if err != nil || resolved.Deployment.ModelID != test.model {
			t.Errorf("%s: want %s, got %+v, %v", test.routing, test.model, resolved, err)
		}
	}
}

// A sort criterion can read a credential's kind beside deployment and provider facts, in any
// order. A criterion that ranks credentials apart orders the pairs across deployments, and the
// key's credential list orders only the credentials that every criterion leaves equal.
func TestSortCriteriaCombineDeploymentAndCredentialFacts(t *testing.T) {
	loadTestCatalog(t)
	// Each provider's credential list, in the order that the key assigns.
	kinds := map[schemas.ModelProvider][]string{
		schemas.OpenAI: {"encrypted", CredentialStored},
		schemas.Azure:  {CredentialStored, "encrypted"},
	}
	const ownFirst = `{"by":"credential.kind == 'encrypted' ? 1 : 0"}`
	for _, test := range []struct {
		name, routing string
		want          []string
	}{
		{"credential kind, then a provider list", `"sort":[` + ownFirst + `,{"order":["provider:azure","provider:openai"]}]`,
			[]string{"azure stored", "openai stored", "azure encrypted", "openai encrypted"}},
		{"a provider list, then credential kind", `"sort":[{"order":["provider:openai","provider:azure"]},` + ownFirst + `]`,
			[]string{"openai stored", "openai encrypted", "azure stored", "azure encrypted"}},
		{"strings in alphabetical order", `"sort":[{"by":"credential.kind"},{"by":"provider.id"}]`,
			[]string{"azure encrypted", "openai encrypted", "azure stored", "openai stored"}},
		{"strings in reverse order", `"sort":[{"by":"provider.id","direction":"desc"},{"by":"credential.kind","direction":"desc"}]`,
			[]string{"openai stored", "openai encrypted", "azure stored", "azure encrypted"}},
		{"price, then credential kind, then provider", `"sort":[{"by":"blendedPrice(3, 1)"},` + ownFirst + `,{"by":"provider.id"}]`,
			[]string{"azure stored", "openai stored", "azure encrypted", "openai encrypted"}},
		{"price, then provider: the credential lists order the rest", `"sort":[{"by":"blendedPrice(3, 1)"},{"by":"provider.id"}]`,
			[]string{"azure stored", "azure encrypted", "openai encrypted", "openai stored"}},
	} {
		source, err := policy.CompileSource([]byte(`{"routing":{"fallbacks":2,"nodes":{"allow":["deployment:openai-gpt-5.6-sol","deployment:azure-gpt-5.6-sol"]},` + test.routing + `}}`))
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		simulation := simulate(RequestInput{Policy: config, AvailableCredentials: map[string][]int{"openai": {0, 1}, "azure": {0, 1}},
			CredentialKind: func(provider schemas.ModelProvider, index int) string { return kinds[provider][index] }},
			RouteResponses, "gpt-5.6-sol", "")
		var got []string
		for _, pair := range simulation.Pairs {
			got = append(got, string(pair.Provider)+" "+kinds[pair.Provider][pair.Credential])
		}
		if simulation.Err != nil || !slices.Equal(got, test.want) {
			t.Fatalf("%s: order %v (%v), want %v", test.name, got, simulation.Err, test.want)
		}
	}
}

// A sort expression can read the request beside a candidate's facts, so one policy orders
// candidates differently for different requests. A rule with a condition cannot set the sort.
func TestASortExpressionThatReadsTheRequestOrdersEachRequestItsOwnWay(t *testing.T) {
	loadTestCatalog(t)
	source, err := policy.CompileSource([]byte(`{"routing":{"fallbacks":1,"nodes":{"allow":["deployment:openai-gpt-5.6-sol","deployment:azure-gpt-5.6-sol"]},
		"sort":[{"by":"request.interface == 'responses' && provider.id == 'openai' ? 0 : 1"},{"by":"provider.id"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
	if err != nil {
		t.Fatal(err)
	}
	for route, want := range map[Route][]schemas.ModelProvider{
		RouteResponses: {schemas.OpenAI, schemas.Azure},
		RouteChat:      {schemas.Azure, schemas.OpenAI},
	} {
		simulation := simulate(RequestInput{Policy: config, AvailableCredentials: map[string][]int{"openai": {0}, "azure": {0}}},
			route, "gpt-5.6-sol", "")
		var got []schemas.ModelProvider
		for _, pair := range simulation.Pairs {
			got = append(got, pair.Provider)
		}
		if simulation.Err != nil || !slices.Equal(got, want) {
			t.Fatalf("%s: order %v (%v), want %v", route, got, simulation.Err, want)
		}
	}
	if _, err := policy.CompileSource([]byte(`{"rules":{"r":{"when":"request.interface == 'responses'","mode":"default","routing":{"sort":[{"order":["provider:openai"]}]}}}}`)); err == nil {
		t.Fatal("a rule with a condition set the sort")
	}
}
