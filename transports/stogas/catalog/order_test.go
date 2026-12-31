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
	"github.com/maximhq/bifrost/transports/stogas/billing"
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
				if next, _ := resolved.NextPair(nil, PairFailure); next != nil {
					t.Fatalf("the last pair left a slot: %+v", next)
				}
			}
		}
	}
}

// A failure tells the pairs that would most likely fail the same way to wait until no other pair is left, and a fixed
// order adds the pairs of the failed one's deployment, route, provider, model or author, whatever failed.
func TestTheFailureDecidesWhichPairFollows(t *testing.T) {
	loadTestCatalog(t)
	const pair, account, credential, balance, deployment = PairFailure, AccountFailure, CredentialFailure, BalanceFailure, DeploymentFailure
	const fable, fableUS, opus, fableAWS, sol = "anthropic-claude-fable-5-1", "anthropic-claude-fable-5-1-us", "anthropic-claude-opus-4-6", "aws-claude-fable-5-1", "openai-gpt-5.6-sol"
	// Three models of two authors at three providers, and one model over two routes of AWS and one of Anthropic.
	mixed := []string{fable, fableUS, opus, fableAWS, sol}
	routes := []string{fableAWS, "aws-claude-fable-5-1-us", "aws-claude-fable-5-1-anthropic-hosted", fable}
	one := map[string][]int{"anthropic": {0}, "aws": {0}, "openai": {0}}
	two := map[string][]int{"anthropic": {4, 2}, "aws": {3}, "openai": {0}}
	for _, test := range []struct {
		name, order string
		deployments []string
		credentials map[string][]int
		causes      []FailureCause
		want        string
	}{
		{"nothing else waits", "", mixed, one, []FailureCause{pair, pair}, "fable#0 fable-us#0 opus#0"},
		{"one rate limit counts a model in every region", "", mixed, one, []FailureCause{account, account}, "fable#0 opus#0 fable-aws#0"},
		{"the next credential has a rate limit of its own", "", mixed, two, []FailureCause{account, account}, "fable#4 fable#2 opus#4"},
		{"a dead key serves nothing", "", mixed, one, []FailureCause{credential, credential}, "fable#0 fable-aws#0 sol#0"},
		{"the next key, then the next provider", "", mixed, two, []FailureCause{credential, credential}, "fable#4 fable#2 fable-aws#3"},
		{"the balance does not cover the deployment's price", "", mixed, two, []FailureCause{balance, balance}, "fable#4 fable-us#4 opus#4"},
		{"each deployment in turn", "", mixed, two, []FailureCause{deployment, deployment}, "fable#4 fable-us#4 opus#4"},
		{"an account, then its deployment", policy.FallbackOrderFailure, mixed, two, []FailureCause{account, deployment}, "fable#4 fable#2 fable-us#2"},
		{"a deployment, then an account", "", mixed, two, []FailureCause{deployment, account}, "fable#4 fable-us#4 fable-us#2"},
		{"all that is left waits", "", mixed[:2], two, []FailureCause{credential, credential, pair}, "fable#4 fable#2 fable-us#4"},
		{"the fewest reasons to wait", "", mixed[:3], one, []FailureCause{credential, deployment}, "fable#0 fable-us#0 opus#0"},

		{"credentials: a deployment's failure sets nothing back", policy.FallbackOrderCredentials, mixed, two, []FailureCause{deployment, deployment}, "fable#4 fable#2 fable-us#4"},
		{"credentials: a rate limit still does", policy.FallbackOrderCredentials, mixed, two, []FailureCause{account, account}, "fable#4 fable#2 opus#4"},
		{"deployments", policy.FallbackOrderDeployments, mixed, two, []FailureCause{pair, pair}, "fable#4 fable-us#4 opus#4"},
		{"deployments: a dead key also rules out its others", policy.FallbackOrderDeployments, mixed, two, []FailureCause{credential, credential}, "fable#4 fable-us#2 fable-aws#3"},
		{"deployments with one deployment", policy.FallbackOrderDeployments, mixed[:1], two, []FailureCause{pair, pair}, "fable#4 fable#2"},
		{"deployments over routes", policy.FallbackOrderDeployments, routes, one, []FailureCause{pair, pair}, "fable-aws#0 fable-aws-us#0 fable-hosted#0"},
		{"routes", policy.FallbackOrderRoutes, routes, one, []FailureCause{pair, pair}, "fable-aws#0 fable-hosted#0 fable#0"},
		{"providers", policy.FallbackOrderProviders, routes, one, []FailureCause{pair, pair}, "fable-aws#0 fable#0 fable-aws-us#0"},
		{"providers after a deployment's failure", policy.FallbackOrderProviders, mixed, two, []FailureCause{deployment, deployment}, "fable#4 fable-aws#3 sol#0"},
		{"models", policy.FallbackOrderModels, mixed, one, []FailureCause{pair, pair}, "fable#0 opus#0 sol#0"},
		{"models with one model", policy.FallbackOrderModels, routes, one, []FailureCause{pair, pair}, "fable-aws#0 fable-aws-us#0 fable-hosted#0"},
		// Once every author has failed, the rest follow in routing order.
		{"authors", policy.FallbackOrderAuthors, mixed, one, []FailureCause{pair, pair}, "fable#0 sol#0 fable-us#0"},
	} {
		config := policyConfig(3)
		config.Routing.FallbackOrder = test.order
		config.Routing.Nodes = allowDeployments(test.deployments...)
		config.Routing.Query = mustRouting(t, "", []policy.Sort{{Order: deployments(test.deployments...)}})
		input := RequestInput{Body: []byte(`{"input":"hello"}`), Method: "POST", Path: "/v1/responses", Policy: config, AvailableCredentials: test.credentials}
		calls, resolved := callsAfter(t, input, test.causes...)
		short := strings.NewReplacer("anthropic-claude-", "", "aws-claude-fable-5-1-anthropic-hosted", "fable-hosted", "aws-claude-fable-5-1", "fable-aws", "openai-gpt-5.6-", "", "fable-5-1", "fable", "opus-4-6", "opus")
		if got := short.Replace(strings.Join(calls, " ")); got != test.want {
			t.Errorf("%s: the request calls %s, want %s", test.name, got, test.want)
		}
		if len(calls) == 3 && resolved.HasNextPair() {
			t.Errorf("%s: a fourth pair", test.name)
		}
	}
	// A sort that ranks the credentials of a deployment apart keeps its order.
	config := policyConfig(3)
	config.Routing.Nodes = allowDeployments(fable, fableAWS)
	config.Routing.Query = mustRouting(t, "", []policy.Sort{{By: "credential.kind == 'encrypted' ? 1 : 0"}, {Order: deployments(fable, fableAWS)}})
	calls, _ := callsAfter(t, RequestInput{Body: []byte(`{"input":"hello"}`), Method: "POST", Path: "/v1/responses", Policy: config, AvailableCredentials: two,
		CredentialKind: func(_ schemas.ModelProvider, index int) string {
			return map[bool]string{true: "encrypted", false: CredentialStored}[index == 2]
		}}, account, account)
	if want := []string{fable + "#4", fableAWS + "#3", fable + "#2"}; !slices.Equal(calls, want) {
		t.Errorf("a sort by credentials calls %v, want %v", calls, want)
	}
}

// callsAfter lists the pairs that a request calls while its calls fail with causes, and returns the last one.
func callsAfter(t *testing.T, input RequestInput, causes ...FailureCause) (calls []string, last *ResolvedRequest) {
	t.Helper()
	next, err := ResolveRequest(input)
	for _, cause := range append(causes, PairFailure) {
		if err != nil {
			break
		}
		last = next
		calls = append(calls, fmt.Sprintf("%s#%d", last.Deployment.ID, last.CredentialIndex))
		if len(calls) > len(causes) {
			break
		}
		next, err = last.NextPair(nil, cause)
	}
	if last == nil || err != nil && !errors.Is(err, ErrModelUnavailable) {
		t.Fatal(err)
	}
	return calls, last
}

// The refusal of a policy tells the pairs under the same limit or rule to wait, since a limit that is used up for one
// model has room for another, and a rule for one provider lets another one serve the request.
func TestAPolicysRefusalSetsBackThePairsUnderIt(t *testing.T) {
	loadTestCatalog(t)
	order := []string{"anthropic-claude-opus-5-5", "anthropic-claude-opus-5-5-us", "anthropic-claude-sonnet-5-5", "openai-gpt-5.6-sol"}
	const opus, opusUS, sonnet, sol = "anthropic-claude-opus-5-5#", "anthropic-claude-opus-5-5-us#", "anthropic-claude-sonnet-5-5#", "openai-gpt-5.6-sol#"
	nodes, _ := json.Marshal(deployments(order...))
	routing := func(fallbacks int) string {
		return fmt.Sprintf(`"routing":{"fallbacks":%d,"nodes":{"allow":%s},"sort":[{"order":%s}]}`, fallbacks, nodes, nodes)
	}
	const perModel = `"limits":{"opus":{"usd":"20","when":"'claude-opus' in model.groupIds"},"claude":{"usd":"50","when":"provider.id == 'anthropic'"},"all":{"usd":"100"}}`
	const perProvider = `"rules":{"opus":{"when":"'claude-opus' in model.groupIds","input":{"asciiOnly":true}},"anthropic":{"when":"provider.id == 'anthropic'","screening":{"services":[{"url":"https://example.com"}]}}}`
	limit := func(scope policy.Scope, id, name string) error {
		return &billing.PolicyRefusal{RequestError: billing.ErrRateLimit, By: billing.RefusedBy{Policy: billing.PolicyName{Scope: scope, ID: id}, Limit: name, Each: "member"}}
	}
	check := func(scope policy.Scope, id, rule string) error {
		return APIError{StatusCode: 400, Code: "screening_refused", RefusedBy: billing.RefusedBy{Policy: billing.PolicyName{Scope: scope, ID: id}, Rule: rule}}
	}
	for _, test := range []struct {
		name string
		// organization and credential are the settings of the organization and of Anthropic's first credential.
		organization, credential string
		refusals                 []error
		want                     []string
	}{
		{"a limit for one group of models", perModel, "", []error{limit("organization", "org", "opus")}, []string{opus + "0", sonnet + "0"}},
		{"a limit for one provider", perModel, "", []error{limit("organization", "org", "claude")}, []string{opus + "0", sol + "0"}},
		{"two limits in turn", perModel, "", []error{limit("organization", "org", "opus"), limit("organization", "org", "claude")}, []string{opus + "0", sonnet + "0", sol + "0"}},
		// Another deployment can cost less, and the same one cannot.
		{"a limit for every request", perModel, "", []error{limit("organization", "org", "all"), limit("organization", "org", "all")}, []string{opus + "0", opusUS + "0", sonnet + "0"}},
		{"a limit of the credential", perModel, "", []error{limit("credential", "0", "all"), limit("credential", "1", "all")}, []string{opus + "0", opus + "1", sol + "0"}},
		{"a limit of the credential for one group of models", "", perModel, []error{limit("credential", "0", "opus"), billing.ErrByokTarget}, []string{opus + "0", opus + "1", opusUS + "1"}},
		{"a disabled credential", "", "", []error{&billing.PolicyRefusal{RequestError: billing.ErrRateLimit, By: billing.RefusedBy{Policy: billing.PolicyName{Scope: "credential", ID: "0"}}}}, []string{opus + "0", opus + "1"}},
		{"a rule for one group of models", perProvider, "", []error{check("organization", "org", "opus")}, []string{opus + "0", sonnet + "0"}},
		{"a rule for one provider", perProvider, "", []error{check("organization", "org", "anthropic")}, []string{opus + "0", sol + "0"}},
		// The service answers the same for the model, and is asked again about another one.
		{"a service for every request", `"screening":{"services":[{"url":"https://example.com"}]}`, "", []error{check("organization", "org", "")}, []string{opus + "0", sonnet + "0"}},
		{"a service of the credential", "", `"screening":{"services":[{"url":"https://example.com"}]}`, []error{check("credential", "0", "")}, []string{opus + "0", opus + "1"}},
		{"a balance", "", "", []error{billing.ErrInsufficientBalance}, []string{opus + "0", opusUS + "0"}},
		{"a credential without the deployment", "", "", []error{billing.ErrByokTarget}, []string{opus + "0", opus + "1"}},
		{"an expired session of the credential", "", "", []error{billing.ErrByok}, []string{opus + "0", opus + "1"}},
	} {
		places := []policy.ScopedSource{{Scope: policy.OrganizationScope, ID: "org"}, {Scope: policy.CredentialScope}, {Scope: policy.KeyScope, ID: "key"}}
		var own [2]RequestPolicy
		for index, settings := range []string{test.credential, ""} {
			places[1].ID = fmt.Sprint(index)
			own[index] = composeChain(t, places, test.organization, settings, routing(len(test.refusals)))
		}
		input := RequestInput{Body: []byte(`{"input":"hello"}`), Method: "POST", Path: "/v1/responses", Policy: own[1].Config, PolicyVersions: own[1].Versions,
			AvailableCredentials: map[string][]int{"anthropic": {0, 1}, "openai": {0}},
			CredentialPolicy: func(provider schemas.ModelProvider, index int) (RequestPolicy, error) {
				if provider == schemas.OpenAI {
					index = 1
				}
				return own[index], nil
			}}
		next, err := ResolveRequest(input)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		calls := []string{fmt.Sprintf("%s#%d", next.Deployment.ID, next.CredentialIndex)}
		for _, refusal := range test.refusals {
			if next, err = next.NextPair(refusal, RefusalCause(refusal, CredentialFailure)); err != nil {
				t.Fatalf("%s: after %v: %v", test.name, calls, err)
			}
			calls = append(calls, fmt.Sprintf("%s#%d", next.Deployment.ID, next.CredentialIndex))
		}
		if !slices.Equal(calls, test.want) {
			t.Errorf("%s: the request goes to %v, want %v", test.name, calls, test.want)
		}
	}
}

// A rule that refuses what a request says at one provider sends that request to another, within one fallback, and leaves
// every other request at the first.
func TestARuleSendsWhatItRefusesElsewhere(t *testing.T) {
	loadTestCatalog(t)
	const nodes = `["deployment:anthropic-claude-opus-5-5","deployment:anthropic-claude-opus-5-5-us","deployment:openai-gpt-5.6-sol"]`
	for rule, refused := range map[string]string{
		`"redaction":{"presets":["email_address"],"action":"refuse"}`: "Write to jane.doe@contoso.com",
		`"input":{"asciiOnly":true}`:                                  "Grüße",
	} {
		value := composeChain(t, []policy.ScopedSource{{Scope: policy.OrganizationScope, ID: "org"}},
			`"rules":{"strict":{"when":"provider.id == 'anthropic'",`+rule+`}},"routing":{"fallbacks":1,"nodes":{"allow":`+nodes+`},"sort":[{"order":`+nodes+`}]}`)
		for text, want := range map[string]string{"Hello": "anthropic-claude-opus-5-5", refused: "openai-gpt-5.6-sol"} {
			var skipped []string
			resolved, err := ResolveRequest(RequestInput{Body: fmt.Appendf(nil, `{"input":%q}`, text), Method: "POST", Path: "/v1/responses", Policy: value.Config, PolicyVersions: value.Versions,
				AvailableCredentials: map[string][]int{"anthropic": {0, 1}, "openai": {0}},
				PairSkipped: func(_ schemas.ModelProvider, _ int, deployment Deployment, err error) {
					skipped = append(skipped, deployment.ID+" by "+PublicError(err).RefusedBy.Rule)
				}})
			if err != nil || resolved.Deployment.ID != want || (text == refused) != slices.Equal(skipped, []string{"anthropic-claude-opus-5-5 by strict"}) {
				t.Errorf("%s with %q: served by %+v after %v, error %v", rule, text, resolved, skipped, err)
			}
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

// failure is one way in which a call can fail.
type failure struct {
	cause FailureCause
	by    billing.RefusedBy
}

// waysToFail are the failures of a pair whose policy names refusers, but for a ModelFailure.
func waysToFail(refusers []billing.RefusedBy) (ways []failure) {
	for _, cause := range []FailureCause{PairFailure, AccountFailure, CredentialFailure, BalanceFailure, DeploymentFailure} {
		ways = append(ways, failure{cause: cause})
	}
	// Only the database knows a limit that counts every request.
	for _, by := range append(refusers, billing.RefusedBy{Policy: billing.PolicyName{Scope: policy.OrganizationScope, ID: "org"}, Limit: "every request"}) {
		ways = append(ways, failure{PolicyFailure, by})
	}
	return ways
}

// callsOf lists the pairs that a request calls while its calls fail as run says, up to the call after the last failure.
func callsOf(queue pairQueue, run []failure) (calls []pairChoice) {
	for i := 0; i <= len(run) && queue.hasNext(); i++ {
		calls = append(calls, queue.call())
		if i < len(run) {
			queue.fail(run[i].cause, run[i].by)
		}
	}
	return calls
}

// expectedCalls is the rule that a queue follows, one pair at a time: the next call goes to the first pair in routing
// order among those that the fewest reasons tell to wait. No pair is called twice, and each name of a request gets a
// call while there are calls for all of them.
func expectedCalls(pairs []pairChoice, slots int, order string, run []failure) (calls []pairChoice) {
	reasons := make([]int, len(pairs))
	left, unserved := map[int]bool{}, map[*requestVariants]bool{}
	for i, pair := range pairs {
		left[i], unserved[pair.variants] = true, true
	}
	for len(calls) <= len(run) && len(left) > 0 {
		names := map[*requestVariants]bool{}
		for i := range left {
			if unserved[pairs[i].variants] {
				names[pairs[i].variants] = true
			}
		}
		next := -1
		for i, pair := range pairs {
			if left[i] && (len(names) < slots-len(calls) || names[pair.variants]) && (next < 0 || reasons[i] < reasons[next]) {
				next = i
			}
		}
		call := pairs[next]
		calls = append(calls, call)
		delete(unserved, call.variants)
		for i, pair := range pairs {
			credential := pair.candidate.Provider == call.candidate.Provider && pair.index == call.index
			deployment := pair.candidate.Provider == call.candidate.Provider && pair.candidate.Deployment.ID == call.candidate.Deployment.ID
			model := pair.candidate.Deployment.ModelID == call.candidate.Deployment.ModelID
			if credential && deployment {
				delete(left, i)
			}
			if len(calls) > len(run) {
				continue
			}
			failed := run[len(calls)-1]
			under := slices.Contains(pair.policy().refusers(), failed.by) || !slices.Contains(call.policy().refusers(), failed.by)
			for _, waits := range []bool{
				map[string]bool{
					policy.FallbackOrderDeployments: deployment,
					policy.FallbackOrderRoutes:      pair.candidate.Deployment.RouteID == call.candidate.Deployment.RouteID,
					policy.FallbackOrderProviders:   pair.candidate.Deployment.providerID() == call.candidate.Deployment.providerID(),
					policy.FallbackOrderModels:      model,
					policy.FallbackOrderAuthors:     pair.candidate.Deployment.AuthorID == call.candidate.Deployment.AuthorID,
				}[order],
				failed.cause == AccountFailure && credential && model,
				failed.cause == CredentialFailure && credential,
				failed.cause == BalanceFailure && call.candidate.credentialKind == CredentialManaged && pair.candidate.credentialKind == CredentialManaged,
				failed.cause == BalanceFailure && call.candidate.credentialKind != CredentialManaged && deployment,
				failed.cause == PolicyFailure && under,
				failed.cause == PolicyFailure && under && failed.by.Limit != "" && deployment,
				failed.cause == PolicyFailure && under && failed.by.Limit == "" && model,
				failed.cause == DeploymentFailure && deployment && order != policy.FallbackOrderCredentials,
			} {
				if waits {
					reasons[i]++
				}
			}
		}
	}
	return calls
}

// Every run of failures calls the pairs that expectedCalls finds, under every fallback order and for requests that list
// several models, and reachable marks the pairs of all runs and no other. A plan keeps these alone.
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
	// A policy of the organization, whose top level can check what a request says, and one of each credential.
	chains := make([]*policy.Config, 2)
	places := []policy.ScopedSource{{Scope: policy.OrganizationScope, ID: "org"}, {Scope: policy.CredentialScope}}
	for i, settings := range []string{"", `"input":{"asciiOnly":true}`} {
		chains[i] = composeChain(t, places, settings, "").Config
	}
	limits := []policy.LimitMatch{{Source: 0, Name: "some"}, {Source: 0, Name: "others"}, {Source: 1, Name: "some"}}
	for trial := range 3000 {
		// Up to five deployments with up to three credentials each, whose candidate is under some of the limits.
		var candidates []*ResolvedRequest
		for d := range 1 + random.IntN(5) {
			config := *chains[random.IntN(len(chains))]
			for _, limit := range limits {
				if random.IntN(2) == 0 {
					config.ActiveLimits = append(config.ActiveLimits, limit)
				}
			}
			deployment := Deployment{ID: fmt.Sprintf("d%d", d), ModelID: fmt.Sprintf("m%d", random.IntN(3)), RouteID: fmt.Sprintf("r%d", random.IntN(3)), snapshot: snap}
			deployment.AuthorID = graph.Models[deployment.ModelID].AuthorID
			candidates = append(candidates, &ResolvedRequest{Provider: schemas.ModelProvider(deployment.providerID()), Deployment: deployment,
				policy: RequestPolicy{Config: &config}, credentialKind: []string{CredentialManaged, CredentialStored}[random.IntN(2)]})
		}
		order, slots, names := orders[trial%len(orders)], 1+random.IntN(3), 1
		if trial/len(orders)%2 == 1 {
			names = 1 + random.IntN(4)
		}
		// What the request names selects some of them, in a random routing order, and two names can select the same.
		var pairs []pairChoice
		for range names {
			name := &requestVariants{policies: map[credentialCandidate]requestPolicyResult{}, load: func(_ schemas.ModelProvider, index int) (RequestPolicy, error) {
				return RequestPolicy{Versions: &billing.PolicyVersions{{Scope: policy.OrganizationScope, ID: "org"}, {Scope: policy.CredentialScope, ID: fmt.Sprint(index)}}}, nil
			}}
			var own []pairChoice
			for _, candidate := range candidates {
				if names == 1 || random.IntN(2) == 0 {
					for credential := range 1 + random.IntN(3) {
						own = append(own, pairChoice{candidate, credential, name})
					}
				}
			}
			random.Shuffle(len(own), func(i, j int) { own[i], own[j] = own[j], own[i] })
			pairs = append(pairs, own...)
		}
		if len(pairs) == 0 {
			continue
		}
		queue := newPairQueue(pairs, slots, order)
		reached := queue.reachable()
		kept := slices.DeleteFunc(slices.Clone(pairs), func(pair pairChoice) bool { return !reached[pair] })
		plan, taken := newPairQueue(kept, slots, order), map[pairChoice]bool{}
		var walk func([]failure)
		walk = func(run []failure) {
			calls := callsOf(queue, run)
			if want := expectedCalls(pairs, slots, order, run); !slices.Equal(calls, want) {
				t.Fatalf("trial %d: order %q, %d calls of %v after %v: %v, want %v", trial, order, slots, pairs, run, calls, want)
			}
			// With fewer pairs, a name can lose its last one, which leaves a call to another name.
			want := calls
			if names > 1 {
				want = expectedCalls(kept, slots, order, run)
			}
			if got := callsOf(plan, run); !slices.Equal(got, want) {
				t.Fatalf("trial %d: order %q, %d calls of the kept %v after %v: %v, want %v", trial, order, slots, kept, run, got, want)
			}
			for _, call := range calls {
				taken[call] = true
			}
			if len(calls) == slots || len(calls) <= len(run) {
				return
			}
			for _, way := range waysToFail(calls[len(calls)-1].policy().refusers()) {
				walk(append(slices.Clone(run), way))
			}
		}
		walk(nil)
		if !maps.Equal(reached, taken) {
			t.Fatalf("trial %d: order %q, %d calls of %v: reached %v, runs took %v", trial, order, slots, pairs, reached, taken)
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
					return PairFailure, waiting
				}
				return PairFailure, nil
			},
			CheckCandidate: func(provider schemas.ModelProvider, _ int, _ Deployment) error {
				checked = append(checked, provider)
				return nil
			},
			PairSkipped: func(_ schemas.ModelProvider, _ int, _ Deployment, err error) { skipped = append(skipped, err) },
		})
		for next := resolved; err == nil && next != nil; {
			next, err = next.NextPair(nil, PairFailure)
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
				return PairFailure, nil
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
				return PairFailure, errors.New("waiting")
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
			policy:      `{"routing":{"fallbacks":1,"filter":"'claude' in model.groupIds","sort":[{"by":"blendedPrice(3, 1)"}]}}`,
			deployment:  "anthropic-claude-haiku-5-5",
		},
		{
			// Claude Haiku 5.5 and 4.5 come first, each worldwide and in the US. Rate limits on both models
			// leave Claude Sonnet 5 and 5.5, which cost the same.
			name:        "a tie that only rate limits reach",
			body:        `{"input":"hello"}`,
			credentials: anthropic,
			policy:      `{"routing":{"filter":"'claude' in model.groupIds","sort":[{"by":"blendedPrice(3, 1)"}]}}`,
			code:        ErrModelAmbiguous.Code,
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
