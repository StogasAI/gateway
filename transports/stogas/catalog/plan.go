package catalog

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// requestPlan hands out the request's deployment and credential pairs. Every pair uses one of the
// queue's slots, whether its provider is called or its local preparation fails, and the cause of
// each failure decides the pair that follows.
type requestPlan struct {
	pairQueue
	input RequestInput
	// variants are those of the model of the pair handed out last, and of the first model before that.
	variants *requestVariants
	firstErr error
	resolve  func(*requestVariants, routingSelection, RequestPolicy) (*ResolvedRequest, error)
	// reports are the report-only rules that would have refused the request.
	reports []billing.ReportOnlyRefusal
}

// take resolves the pair that follows a failure of the given cause, recording failure as the
// previous pair's local error. A pair that waits, or fails its credential check or body
// preparation, uses its slot. With no pair left, take returns the error that fail kept.
func (p *requestPlan) take(failure error, cause FailureCause) (*ResolvedRequest, error) {
	if failure != nil && StopsPlan(failure) {
		return nil, p.variants.clientError(failure)
	}
	p.fail(failure)
	for {
		if cause == ModelFailure {
			p.leaveModel()
		}
		if setsBack(p.order, cause) && p.taken != (nodeKey{}) && !slices.Contains(p.failed, p.taken) {
			p.failed = append(p.failed, p.taken)
		}
		if p.slots == 0 || len(p.choices) == 0 {
			break
		}
		choice := p.call(p.next())
		p.variants = choice.variants
		candidate := choice.candidate
		if p.input.PairWaits != nil && p.slots > 0 && len(p.choices) > 0 {
			var timeouts *policy.Timeouts
			if config := candidate.policy.Config; config != nil {
				timeouts = config.Timeouts
			}
			var err error
			if cause, err = p.input.PairWaits(candidate.Provider, choice.index, candidate.Deployment, timeouts); err != nil {
				p.skip(candidate.Deployment, err)
				continue
			}
		}
		// A credential that cannot serve says nothing about the deployment.
		cause = AccountFailure
		if p.input.CheckCandidate != nil {
			if err := p.input.CheckCandidate(candidate.Provider, choice.index, candidate.Deployment); err != nil {
				if StopsPlan(err) {
					return nil, p.variants.clientError(err)
				}
				p.skip(candidate.Deployment, err)
				continue
			}
		}
		value, _ := p.variants.policyFor(candidate.Provider, choice.index)
		value.Config = candidate.policy.Config
		selection := routingSelection{provider: candidate.Provider, deployment: &candidate.Deployment, credential: choice.index, ours: candidate.credentialKind == CredentialManaged}
		resolved, capped, err := (*ResolvedRequest)(nil), []string(nil), error(nil)
		if selection, capped, err = p.variants.params.under(value.Config.OutputCaps(), selection); err == nil {
			p.variants.selections = []routingSelection{selection}
			resolved, err = p.resolve(p.variants, selection, value)
		}
		if err == nil {
			resolved.plan, resolved.params, resolved.capped = p, selection.params, capped
			resolved.credentialKind, resolved.accountOptions, resolved.checked = candidate.credentialKind, candidate.accountOptions, checksRequest(value.Config)
			resolved.dropToolFields()
			resolved.dropped = resolved.droppedParams()
			return resolved, nil
		}
		if StopsPlan(err) {
			return nil, p.variants.clientError(err)
		}
		// The deployment cannot take the request as its policies leave it.
		p.skip(candidate.Deployment, err)
		cause = DeploymentFailure
	}
	switch {
	case p.firstErr != nil:
		return nil, p.firstErr
	default:
		return nil, ErrModelUnavailable
	}
}

// skip records the failure of a pair that the plan refused before its call.
func (p *requestPlan) skip(deployment Deployment, err error) {
	if p.input.PairSkipped != nil {
		p.input.PairSkipped(deployment, err)
	}
	p.fail(err)
}

// fail keeps the first local error, unless the input prefers a later one.
func (p *requestPlan) fail(err error) {
	err = p.variants.clientError(err)
	if p.firstErr == nil || p.input.prefers(err, p.firstErr) {
		p.firstErr = err
	}
}

func (input RequestInput) prefers(err, kept error) bool {
	if input.Prefers != nil {
		return input.Prefers(err, kept)
	}
	return retriesSooner(err, kept)
}

// retriesSooner reports whether waiting ends err before other: a client that
// waits for it can then pass on that pair. An error that waiting cannot end
// never ends sooner.
func retriesSooner(err, other error) bool {
	var wait, otherWait interface{ RetryAfter() time.Duration }
	if !errors.As(err, &wait) {
		return false
	}
	return !errors.As(other, &otherWait) || wait.RetryAfter() < otherWait.RetryAfter()
}

// capacityError marks a failed memory reservation, which every pair would repeat.
type capacityError struct{ error }

func (e capacityError) Unwrap() error { return e.error }

// StopsPlan reports errors that another pair cannot avoid. A client key that
// fails to open its content must not route the request elsewhere, and a caller
// that left, or whose time ran out, gets no other pair.
func StopsPlan(err error) bool {
	var capacity capacityError
	return errors.Is(err, customerkey.ErrKey) || errors.Is(err, customerkey.ErrEnvelope) || errors.As(err, &capacity) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// FailureCause says what a failed pair rules out, which decides the pair that follows.
type FailureCause uint8

const (
	// AccountFailure rules out the pair alone: its provider account refused the request for its
	// key, access, credit or rate limit, or the gateway refused the pair before its call. The
	// next pair in routing order follows, which is often the deployment's next credential.
	AccountFailure FailureCause = iota
	// DeploymentFailure is one that any account of the deployment would meet, such as a server
	// error, a timeout or an input that the deployment refuses. The deployment's other pairs
	// wait until no other deployment's pair is left.
	DeploymentFailure
	// ModelFailure is one that the model gives wherever it runs: it declined the request. No other
	// pair of the model follows.
	ModelFailure
)

// pairChoice is one deployment and credential in routing order. variants belongs to the model of the
// request that the pair serves.
type pairChoice struct {
	candidate *ResolvedRequest
	index     int
	variants  *requestVariants
}

// nodeKey names the catalog node whose other pairs wait after one of its pairs fails: a
// deployment of one provider, or a route, provider, model or author.
type nodeKey struct {
	provider schemas.ModelProvider
	id       string
}

// node is the choice's node at the level that the fallback order sets back. The failure order
// sets back deployments, and the credentials order none, so either counts deployments.
func (c pairChoice) node(order string) nodeKey {
	var id string
	switch order {
	case policy.FallbackOrderRoutes:
		id = c.candidate.Deployment.RouteID
	case policy.FallbackOrderProviders:
		id = c.candidate.Deployment.providerID()
	case policy.FallbackOrderModels:
		id = c.candidate.Deployment.ModelID
	case policy.FallbackOrderAuthors:
		id = c.candidate.Deployment.AuthorID
	}
	if id == "" {
		return nodeKey{c.candidate.Provider, c.candidate.Deployment.ID}
	}
	return nodeKey{id: id}
}

// pairQueue holds the pairs that a request can still call, in routing order, and what decides among
// them.
type pairQueue struct {
	choices []pairChoice
	// slots is how many more pairs the request can call.
	slots int
	// order is the routing.fallbackOrder of the request's policies.
	order string
	// taken is the node of the pair handed out last at the order's level, and failed lists
	// those whose failure set their other pairs back.
	taken  nodeKey
	failed []nodeKey
	// model is the ID of the model that the pair handed out last serves.
	model string
	// called lists the variants of the models that had a call.
	called []*requestVariants
}

// next is the index of the pair that follows: the first whose node at the order's level has not
// failed, else the first. Each model that the request lists gets a call, so once no more calls are
// left than models without one, only the pairs of those models count.
func (q *pairQueue) next() int {
	var waiting []*requestVariants
	for _, choice := range q.choices {
		if !slices.Contains(q.called, choice.variants) && !slices.Contains(waiting, choice.variants) {
			waiting = append(waiting, choice.variants)
		}
	}
	first := -1
	for i, choice := range q.choices {
		if len(waiting) >= q.slots && !slices.Contains(waiting, choice.variants) {
			continue
		}
		if !slices.Contains(q.failed, choice.node(q.order)) {
			return i
		}
		if first < 0 {
			first = i
		}
	}
	return first
}

// call takes the pair at an index out of the queue, under every model of the request that reaches it.
func (q *pairQueue) call(i int) pairChoice {
	choice := q.choices[i]
	q.choices = slices.DeleteFunc(q.choices, func(other pairChoice) bool {
		return other.index == choice.index && other.node("") == choice.node("")
	})
	q.slots, q.taken, q.called = q.slots-1, choice.node(q.order), append(slices.Clip(q.called), choice.variants)
	q.model = choice.candidate.Deployment.ModelID
	return choice
}

// leaveModel takes the other pairs of the last pair's model out of the queue.
func (q *pairQueue) leaveModel() {
	q.choices = slices.DeleteFunc(q.choices, func(choice pairChoice) bool { return choice.candidate.Deployment.ModelID == q.model })
}

// setsBack reports whether a failure of this cause makes the other pairs of the failed pair's
// node wait, under the fallback order that the request's policies set (routing.fallbackOrder).
func setsBack(order string, cause FailureCause) bool {
	switch order {
	case "", policy.FallbackOrderFailure:
		return cause == DeploymentFailure
	case policy.FallbackOrderCredentials:
		return false
	}
	return true
}

// reachable marks the pairs that the request reaches after some run of failures. Where what failed
// decides the order, each failure has one of two causes, so a request of three calls follows one
// of four paths; a fixed order leaves one path.
func (q pairQueue) reachable() map[pairChoice]bool {
	reached := make(map[pairChoice]bool, len(q.choices))
	keeps, moves := !setsBack(q.order, AccountFailure), setsBack(q.order, DeploymentFailure)
	var walk func(left pairQueue)
	walk = func(left pairQueue) {
		if left.slots == 0 || len(left.choices) == 0 {
			return
		}
		left.choices = slices.Clone(left.choices)
		reached[left.call(left.next())] = true
		if keeps {
			walk(left)
		}
		if moves {
			left.failed = append(slices.Clip(left.failed), left.taken)
			walk(left)
		}
	}
	walk(q)
	return reached
}

// NextPair resolves the deployment and credential pair that follows a failure of this pair.
// failure is the local error that stopped this pair before its provider call, or nil after a
// provider failure, and cause is what the failure rules out. With no pair left, it returns the
// request's first local error, or a later one that ends sooner by waiting, or an error no other
// pair can avoid.
func (r *ResolvedRequest) NextPair(failure error, cause FailureCause) (*ResolvedRequest, error) {
	if r == nil || r.plan == nil {
		if failure == nil {
			failure = ErrModelUnavailable
		}
		return nil, failure
	}
	return r.plan.take(failure, cause)
}

// HasNextPair reports whether NextPair can still resolve another pair. Only
// the request's owner calls NextPair, so the answer holds until it does.
func (r *ResolvedRequest) HasNextPair() bool {
	return r != nil && r.plan != nil && r.plan.slots > 0 && len(r.plan.choices) > 0
}

// HasNextModel reports whether NextPair can still resolve a pair of another model than the last one's,
// which follows a ModelFailure.
func (r *ResolvedRequest) HasNextModel() bool {
	return r.HasNextPair() && slices.ContainsFunc(r.plan.choices, func(choice pairChoice) bool {
		return choice.candidate.Deployment.ModelID != r.plan.model
	})
}

// TakeEveryPair lets NextPair hand out every pair that the request can reach, in routing order
// when each failure is an AccountFailure, so that a dry run shows each body that the request
// could send.
func (r *ResolvedRequest) TakeEveryPair() {
	if r != nil && r.plan != nil {
		r.plan.slots = len(r.plan.choices)
	}
}

// ReportOnlyRefusals returns the report-only rules that would have refused the request. It reads the plan,
// so it answers only until ReleasePlan.
func (r *ResolvedRequest) ReportOnlyRefusals() []billing.ReportOnlyRefusal {
	if r == nil || r.plan == nil {
		return nil
	}
	return r.plan.reports
}

// ReleasePlan drops the decoded input and routing state kept for later pairs.
// Every pair from the same plan shares it.
func (r *ResolvedRequest) ReleasePlan() {
	if r == nil || r.plan == nil {
		return
	}
	*r.plan = requestPlan{}
	r.plan = nil
}
