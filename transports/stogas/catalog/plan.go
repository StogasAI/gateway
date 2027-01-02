package catalog

import (
	"context"
	"errors"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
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
	reports []billing.ReportOnlyRule
}

// first resolves the first pair that prepares.
func (p *requestPlan) first() (*ResolvedRequest, error) { return p.take(nil, PairFailure) }

// take resolves the pair that follows a failure of the given cause, recording failure as the
// previous pair's local error. A pair that waits, or fails its credential check or body
// preparation, uses its slot. With no pair left, take returns the error that keep kept.
func (p *requestPlan) take(failure error, cause FailureCause) (*ResolvedRequest, error) {
	if failure != nil {
		if StopsPlan(failure) {
			return nil, p.variants.clientError(failure)
		}
		p.keep(failure)
	}
	p.fail(cause, refuserOf(failure))
	for p.hasNext() {
		choice := p.call()
		p.variants = choice.variants
		candidate := choice.candidate
		if p.input.PairWaits != nil && p.hasNext() {
			waits := callWaits(candidate.policy.Config, rawJSONTrue(p.variants.fields["stream"]))
			if earlier, err := p.input.PairWaits(candidate.Provider, choice.index, candidate.Deployment, waits); err != nil {
				p.skip(choice, err, earlier)
				continue
			}
		}
		if p.input.CheckCandidate != nil {
			if err := p.input.CheckCandidate(candidate.Provider, choice.index, candidate.Deployment); err != nil {
				if StopsPlan(err) {
					return nil, p.variants.clientError(err)
				}
				p.skip(choice, err, RefusalCause(err, CredentialFailure))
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
		p.skip(choice, err, RefusalCause(err, DeploymentFailure))
	}
	if p.firstErr != nil {
		return nil, p.firstErr
	}
	return nil, ErrModelUnavailable
}

// skip records the failure of a pair that the plan refused before its call.
func (p *requestPlan) skip(pair pairChoice, err error, cause FailureCause) {
	if p.input.PairSkipped != nil {
		p.input.PairSkipped(pair.candidate.Provider, pair.index, pair.candidate.Deployment, err)
	}
	p.keep(err)
	p.fail(cause, refuserOf(err))
}

// keep keeps the first local error, unless the input prefers a later one.
func (p *requestPlan) keep(err error) {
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

// NoCapacity marks a refusal of the gateway's memory.
func NoCapacity(err error) error { return capacityError{err} }

// StopsPlan reports errors that another pair cannot avoid. A client key that
// fails to open its content must not route the request elsewhere, and a caller
// that left, or whose time ran out, gets no other pair.
func StopsPlan(err error) bool {
	var capacity capacityError
	return errors.Is(err, customerkey.ErrKey) || errors.Is(err, customerkey.ErrEnvelope) || errors.As(err, &capacity) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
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
	return r != nil && r.plan != nil && r.plan.hasNext()
}

// HasNextModel reports whether NextPair can still resolve a pair of another model than the last one's,
// which follows a ModelFailure.
func (r *ResolvedRequest) HasNextModel() bool {
	return r.HasNextPair() && without(r.plan.left, r.plan.last.model).Sign() != 0
}

// TakeEveryPair lets NextPair hand out every pair that the request can reach, in routing order
// when each failure is a PairFailure, so that a dry run shows each body that the request
// could send.
func (r *ResolvedRequest) TakeEveryPair() {
	if r != nil && r.plan != nil {
		r.plan.slots = len(r.plan.choices)
	}
}

// ReportOnlyRules returns the report-only rules that would have refused the request. It reads the plan,
// so it answers only until ReleasePlan.
func (r *ResolvedRequest) ReportOnlyRules() []billing.ReportOnlyRule {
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
