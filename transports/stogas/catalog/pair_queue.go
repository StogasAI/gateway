package catalog

import (
	"errors"
	"math/big"
	"slices"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// FailureCause says which other pairs would most likely fail as a failed pair did. They wait until
// no other pair is left. None is certain to fail: a limit can still have room for a cheaper
// deployment, and a provider can refuse a key in one of its regions alone.
type FailureCause uint8

const (
	// PairFailure says nothing about any other pair: the credential's account does not hold the
	// deployment.
	PairFailure FailureCause = iota
	// AccountFailure is a provider's answer about one model: the account reached its rate limit, or
	// has no access. The credential's other deployments of the model wait, because providers count
	// one limit for a model wherever it runs (Anthropic, Google Cloud).
	AccountFailure
	// CredentialFailure is one of everything that the credential calls: the provider refused its key,
	// its account has no credit left, or the gateway cannot use it.
	CredentialFailure
	// BalanceFailure is a balance that does not cover the pair. After a pair on our account the
	// others there wait, because a customer pays only our fee for a call on their own, and after one
	// on the customer's own the deployment's others, which cost the same.
	BalanceFailure
	// PolicyFailure is the refusal of one policy: by the state of its credential, by a limit without
	// room for the pair, or by what the request says. The pairs under the same policy, rule or limit
	// wait. Longest wait those that cost the same, after a limit, and else those of the model, for
	// which the answer of a screening service stands.
	PolicyFailure
	// DeploymentFailure is one that any account of the deployment would meet, such as a server
	// error, a timeout or an input that the deployment refuses. The deployment's other pairs wait.
	DeploymentFailure
	// ModelFailure is one that the model gives wherever it runs: it declined the request. No other
	// pair of the model follows.
	ModelFailure
)

// RefusalCause is the cause of the gateway's own refusal of a pair before its call, or otherwise
// when neither a policy nor the balance decided it.
func RefusalCause(err error, otherwise FailureCause) FailureCause {
	switch {
	case errors.Is(err, billing.ErrByokTarget):
		return PairFailure
	case errors.Is(err, billing.ErrInsufficientBalance), errors.Is(err, billing.ErrBalanceHeld):
		return BalanceFailure
	case refuserOf(err) != billing.RefusedBy{}:
		return PolicyFailure
	}
	return otherwise
}

// refuserOf names the policy that refused a pair, with its rule or its limit, or nothing after any
// other failure.
func refuserOf(err error) billing.RefusedBy {
	by := PublicError(err).RefusedBy
	if refusal, ok := errors.AsType[*billing.PolicyRefusal](err); ok {
		by = refusal.By
	}
	by.Each = "" // It says what the limit counts, and not which one it is.
	return by
}

// anyLimit stands for a limit that counts every request. Only the database knows those.
var anyLimit = billing.RefusedBy{Limit: "*"}

// pairChoice is one deployment and credential in routing order. variants belongs to the model of the
// request that the pair serves.
type pairChoice struct {
	candidate *ResolvedRequest
	index     int
	variants  *requestVariants
}

// nodeKey names a catalog node: a deployment of one provider, or a route, provider, model or author.
type nodeKey struct {
	provider schemas.ModelProvider
	id       string
}

func (c pairChoice) deployment() nodeKey {
	return nodeKey{c.candidate.Provider, c.candidate.Deployment.ID}
}

// node is the choice's node at the level that a fixed fallback order sets back after every failure.
// The order by failure and the one of credentials set none back.
func (c pairChoice) node(order string) (node nodeKey, fixed bool) {
	switch order {
	case policy.FallbackOrderDeployments:
		return c.deployment(), true
	case policy.FallbackOrderRoutes:
		return nodeKey{id: c.candidate.Deployment.RouteID}, true
	case policy.FallbackOrderProviders:
		return nodeKey{id: c.candidate.Deployment.providerID()}, true
	case policy.FallbackOrderModels:
		return nodeKey{id: c.candidate.Deployment.ModelID}, true
	case policy.FallbackOrderAuthors:
		return nodeKey{id: c.candidate.Deployment.AuthorID}, true
	}
	return nodeKey{}, false
}

// pairPolicy is the policy of a pair: the settings of a candidate, whose credentials share them, and
// the resources of one credential's policies.
type pairPolicy struct {
	config   *policy.Config
	versions *billing.PolicyVersions
}

func (c pairChoice) policy() pairPolicy {
	config := c.candidate.policy.Config
	if config == nil {
		return pairPolicy{}
	}
	value, _ := c.variants.policyFor(c.candidate.Provider, c.index)
	return pairPolicy{config, value.Versions}
}

// refusers names what in the policy can refuse a pair before its call: its limits that count some
// requests alone, and the policies and rules that check what a request says.
func (p pairPolicy) refusers() (names []billing.RefusedBy) {
	if p.config == nil {
		return nil
	}
	value := RequestPolicy{Config: p.config, Versions: p.versions}
	for _, match := range p.config.ActiveLimits {
		names = append(names, value.refusedBy(policy.Origin{Source: match.Source, Limit: match.Name}, true))
	}
	for _, place := range p.config.RequestChecks() {
		if name := value.refusedBy(place, true); !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names
}

// pairSet is a set of pairs, as a number whose bits stand for their places in routing order.
type pairSet = *big.Int

func both(a, b pairSet) pairSet    { return new(big.Int).And(a, b) }
func either(a, b pairSet) pairSet  { return new(big.Int).Or(a, b) }
func without(a, b pairSet) pairSet { return new(big.Int).AndNot(a, b) }

// pairQueue holds the pairs that a request can call, in routing order, and what decides which of
// them the next call takes.
type pairQueue struct {
	choices []pairChoice
	// slots is how many more pairs the request can call.
	slots int
	// order is the routing.fallbackOrder of the request's policies.
	order string
	// left are the pairs that a call can still take.
	left pairSet
	// uncalled are the pairs of each model of the request that had no call.
	uncalled []pairSet
	// waiting[i] are the pairs that wait for more than i reasons.
	waiting []pairSet
	// under are the pairs under each limit and rule that not every pair is under.
	under map[billing.RefusedBy]pairSet
	last  *calledPair
}

// calledPair is the pair handed out last, with the pairs that have something in common with it.
type calledPair struct {
	choice pairChoice
	// credential, model and deployment are the pairs with the same one, ours those on our account
	// after a pair there, and node those that a fixed fallback order sets back.
	credential, model, deployment, ours, node pairSet
}

func newPairQueue(choices []pairChoice, slots int, order string) pairQueue {
	q := pairQueue{choices: choices, slots: slots, order: order, left: new(big.Int), under: map[billing.RefusedBy]pairSet{}}
	policies := map[pairPolicy]pairSet{}
	// From the last pair to the first, so that each set grows once.
	for i, choice := range slices.Backward(choices) {
		q.left.SetBit(q.left, i, 1)
		if i == len(choices)-1 || choices[i+1].variants != choice.variants {
			q.uncalled = append(q.uncalled, new(big.Int))
		}
		model := q.uncalled[len(q.uncalled)-1]
		model.SetBit(model, i, 1)
		own := choice.policy()
		if policies[own] == nil {
			policies[own] = new(big.Int)
		}
		policies[own].SetBit(policies[own], i, 1)
	}
	for own, pairs := range policies {
		for _, name := range own.refusers() {
			if q.under[name] == nil {
				q.under[name] = new(big.Int)
			}
			q.under[name].Or(q.under[name], pairs)
		}
	}
	return q
}

func (q *pairQueue) hasNext() bool { return q.slots > 0 && q.left.Sign() != 0 }

// next is the place of the pair that the next call takes: the first among those that wait for the
// fewest reasons. Each model that the request lists gets a call, so once no more calls are left than
// models without one, only the pairs of those models count.
func (q *pairQueue) next() int {
	among, uncalled, models := q.left, new(big.Int), 0
	for _, model := range q.uncalled {
		if pairs := both(model, q.left); pairs.Sign() != 0 {
			uncalled.Or(uncalled, pairs)
			models++
		}
	}
	if models >= q.slots {
		among = uncalled
	}
	for _, waiting := range q.waiting {
		if open := without(among, waiting); open.Sign() != 0 {
			return int(open.TrailingZeroBits())
		}
	}
	return int(among.TrailingZeroBits())
}

// call takes the next pair out of the queue, under every model of the request that reaches it.
func (q *pairQueue) call() pairChoice {
	place := q.next()
	called := q.choices[place]
	last := &calledPair{called, new(big.Int), new(big.Int), new(big.Int), new(big.Int), new(big.Int)}
	node, fixed := called.node(q.order)
	ours := called.candidate.credentialKind == CredentialManaged
	for i, choice := range slices.Backward(q.choices) {
		mark := func(set pairSet, alike bool) {
			if alike {
				set.SetBit(set, i, 1)
			}
		}
		mark(last.credential, choice.index == called.index && choice.candidate.Provider == called.candidate.Provider)
		mark(last.model, choice.candidate.Deployment.ModelID == called.candidate.Deployment.ModelID)
		mark(last.deployment, choice.deployment() == called.deployment())
		mark(last.ours, ours && choice.candidate.credentialKind == CredentialManaged)
		if fixed {
			other, _ := choice.node(q.order)
			mark(last.node, other == node)
		}
	}
	q.slots, q.last = q.slots-1, last
	q.left = without(q.left, both(last.credential, last.deployment))
	q.uncalled = slices.DeleteFunc(slices.Clone(q.uncalled), func(model pairSet) bool { return model.Bit(place) != 0 })
	return called
}

// alike are the pairs that a failure of the pair handed out last tells to wait, one set for each
// reason. by names the policy behind a PolicyFailure.
func (q *pairQueue) alike(cause FailureCause, by billing.RefusedBy) (reasons []pairSet) {
	last := q.last
	add := func(pairs pairSet) {
		// A reason for every pair tells none apart.
		if pairs = both(pairs, q.left); pairs.Sign() != 0 && pairs.Cmp(q.left) != 0 {
			reasons = append(reasons, pairs)
		}
	}
	add(last.node)
	switch cause {
	case AccountFailure:
		add(both(last.credential, last.model))
	case CredentialFailure:
		add(last.credential)
	case BalanceFailure:
		if last.choice.candidate.credentialKind == CredentialManaged {
			add(last.ours)
		} else {
			add(last.deployment)
		}
	case PolicyFailure:
		under := q.under[by]
		switch {
		case under != nil:
		case by.Policy.Scope == policy.CredentialScope:
			under = last.credential
		default:
			under = q.left
		}
		add(under)
		if by.Limit != "" {
			add(both(under, last.deployment))
		} else {
			add(both(under, last.model))
		}
	case DeploymentFailure:
		if q.order != policy.FallbackOrderCredentials {
			add(last.deployment)
		}
	}
	return reasons
}

// fail notes how the pair handed out last failed.
func (q *pairQueue) fail(cause FailureCause, by billing.RefusedBy) {
	switch {
	case q.last == nil: // No pair was handed out.
	case cause == ModelFailure:
		q.left = without(q.left, q.last.model)
	default:
		q.wait(q.alike(cause, by))
	}
}

// wait gives the pairs of each set one more reason to wait.
func (q *pairQueue) wait(reasons []pairSet) {
	for _, pairs := range reasons {
		waiting := make([]pairSet, 0, len(q.waiting)+1)
		for _, before := range q.waiting {
			waiting = append(waiting, either(before, pairs))
			pairs = both(before, pairs)
		}
		q.waiting = append(waiting, pairs)
	}
}

// failures are the reasons that other pairs get to wait in each way in which the pair handed out last
// can fail, but for a ModelFailure.
func (q *pairQueue) failures() (ways [][]pairSet) {
	add := func(cause FailureCause, by billing.RefusedBy) {
		reasons := q.alike(cause, by)
		if !slices.ContainsFunc(ways, func(way []pairSet) bool {
			return slices.EqualFunc(way, reasons, func(a, b pairSet) bool { return a.Cmp(b) == 0 })
		}) {
			ways = append(ways, reasons)
		}
	}
	for _, cause := range []FailureCause{PairFailure, AccountFailure, CredentialFailure, BalanceFailure, DeploymentFailure} {
		add(cause, billing.RefusedBy{})
	}
	for _, by := range append(q.last.choice.policy().refusers(), anyLimit) {
		add(PolicyFailure, by)
	}
	return ways
}

// reachable marks the pairs that the request reaches after some run of failures.
func (q pairQueue) reachable() map[pairChoice]bool {
	reached := make(map[pairChoice]bool)
	var walk func(pairQueue)
	walk = func(q pairQueue) {
		if q.slots == 1 { // Nothing follows the last call, so its failure tells nothing.
			reached[q.choices[q.next()]] = true
			return
		}
		reached[q.call()] = true
		if !q.hasNext() {
			return
		}
		for _, reasons := range q.failures() {
			after := q
			after.wait(reasons)
			walk(after)
		}
	}
	if q.hasNext() {
		walk(q)
	}
	return reached
}
