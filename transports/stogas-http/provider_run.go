package stogashttp

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/processing/exporter"
	"github.com/maximhq/bifrost/transports/stogas/processing/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/screening"
)

// providerRun takes one inference request through its deployment and
// credential pairs: up to three pairs, and up to three retries on each. Every
// provider call is an attempt in the request log.
//
// Only the request's owner uses a run: the handler, then the stream writer or
// the detached unary owner. A provider call runs in its own goroutine, and the
// owner touches neither the run nor its state until the call returns.
type providerRun struct {
	server  *Server
	client  *requestContext
	request *schemas.BifrostContext
	state   *stogas.State
	cancel  context.CancelFunc

	// The plan and what it needs stay until no other pair can follow.
	plan                *catalog.ResolvedRequest
	credential          apiCredential
	keyConfig           *billing.KeyConfigSnapshot
	planBytes           int // the request that the plan keeps for later pairs
	prepared            *billing.PreparedCredential
	bodyBytes           int
	startedAt           time.Time
	finishPreprocessing func()
	// arrival is how the request reached the gateway. The fields that the client sent with its policy and its
	// encryption keys go along with the requests that classify this one.
	arrival                        policy.Arrival
	sentPolicy, sentEncryptionKeys json.RawMessage
	// share is the request's place in its organization's CPU share.
	share *shareTicket

	// pair is bound for calls, held has the hold, called made the last logged
	// call, and attempted is the last pair whose preparation started. asked is
	// set once the database answered for a pair, by the settings of that moment.
	pair, held, called, attempted *providerPair
	asked                         bool
	pairs                         int           // pairs whose preparation started
	retries                       int           // calls after the first on the bound pair
	attempts                      int           // logged calls before the current one
	action                        failureAction // what the last logged call's failure allows
	last                          *schemas.BifrostError
	lastCtx                       *schemas.BifrostContext
	local                         error // the latest failure before a provider call
	// When no pair serves the request, the caller gets the failure that settled
	// kept from the earlier pairs, or current, the latest failure of the last
	// pair that failed. failures holds each failed pair's latest failure.
	settled, current *runFailure
	failures         []*runFailure
}

// providerPair keeps a pair's state and its context, which holds the prepared
// provider request and credential. Each call gets its own child context.
type providerPair struct {
	stogas.Pair
	ctx     *schemas.BifrostContext
	request *schemas.BifrostRequest
	number  int // its place among the run's pairs
	// credential is the ID of the customer's own credential that it calls with, or empty for ours.
	credential string
	// waits is where the memory of failed calls keeps the pair.
	waits pairKey
	// kept is the cost of what its reply needs of the request, screened the copy of the request for the
	// services that check the reply, and classification what the models that classify the request are asked.
	kept           int64
	screened       *screening.Request
	classification *classification
	// exports are the destinations of its export: its own, and those of every
	// earlier pair whose call reached a provider.
	exports *exportconfig.Config
}

type providerCall[T any] func(*schemas.BifrostContext, *schemas.BifrostRequest) (T, *schemas.BifrostError)

// billingFailure marks an error that the billing renderer describes.
type billingFailure struct{ error }

func (f billingFailure) Unwrap() error { return f.error }

// unsentCall is a provider call that never reached a provider: its transport
// proved so, or core failed before the call. It is not an attempt, and the
// next pair can still serve the request.
type unsentCall struct {
	failure              *schemas.BifrostError
	deployment, provider string
}

func (c *unsentCall) Error() string { return c.failure.Error.Message }

// bind prepares resolution for the next provider call. Its state replaces the
// previous pair's; after a failure it stays there for the next bind or the end
// of the run.
func (r *providerRun) bind(resolution *catalog.ResolvedRequest) error {
	next := &providerPair{
		ctx: schemas.NewBifrostContext(r.request, schemas.NoDeadline), number: r.pairs,
		credential: r.keyConfig.CustomerCredentialID(string(resolution.Provider), resolution.CredentialIndex),
		waits:      pairWaitKey(r.keyConfig, resolution.Provider, resolution.CredentialIndex, resolution.Deployment.ID, resolution.CallWaits()),
	}
	// A bridged request calls its provider with Chat Completions.
	next.ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolution.WireRequestType())
	r.pairs++
	previous := r.attempted
	r.attempted = next
	r.retire(previous)
	r.state.Pair = stogas.NewPair(resolution)
	r.state.PreparedCredential, r.prepared = r.prepared, nil
	err := r.prepare(next, resolution)
	r.state.PreparedCredential.Clear()
	r.state.PreparedCredential = nil
	next.Pair = r.state.Pair
	if next.Authorization != nil {
		previous, r.held = r.held, next
		r.retire(previous)
	}
	if err != nil {
		return err
	}
	previous, r.pair, r.retries = r.pair, next, 0
	r.retire(previous)
	r.hold()
	return nil
}

func (r *providerRun) prepare(pair *providerPair, resolution *catalog.ResolvedRequest) error {
	state := r.state
	if r.keyConfig.Claims != nil {
		pair.exports = resolution.ExportConfig
		// A pair whose call reached a provider sent the prompt, so its destinations get the
		// request's record whichever pair ends the request. r.called carries every such pair's.
		if r.called != nil && r.called.exports != nil {
			pair.exports = exportconfig.Combine(r.called.exports, resolution.ExportConfig)
		}
		if export := r.server.exports.Start(pair.exports, r.keyConfig.Claims.OrganizationID, state.RequestID, state.SessionID, exporter.Trace{
			Model: resolution.Deployment.ModelID, Provider: string(resolution.Provider),
			TraceID: state.Trace.TraceID, ParentSpanID: state.Trace.ParentSpanID, TraceFlags: state.Trace.Flags, TraceState: state.Trace.State,
		}); export != nil {
			state.Export = export.Redacted(state.ExportRedaction()).Timed(resolution.ProcessingClock())
		}
	}
	resolution.ExportConfig = nil
	request, err := r.prepareBody(pair, resolution)
	if err != nil {
		return err
	}
	// Database and provider waits are not preprocessing.
	r.finishPreprocessing()
	if err := r.waitError(); err != nil {
		return err
	}
	var previous *billing.Authorization
	if r.held != nil {
		previous = r.held.Authorization
	}
	r.asked = true
	err = stogas.AuthorizeState(r.request, r.client.request.Context(), r.server.runtime.Billing(), state, r.keyConfig, r.credential.EncryptionKeys, previous)
	if previous == nil && state.Authorization != nil {
		r.server.recordAdmission(r.client)
		r.server.markHeld(r.client, state.Authorization.OrganizationID)
	}
	// A request without a hold costs nothing, so its export never copies it.
	if state.Authorization != nil && state.Export.Active() {
		if ended := r.work(func() error {
			state.Export.Input(resolution.ExportBody(), resolution.Route == catalog.RouteResponses)
			return nil
		}); ended != nil && err == nil {
			return ended
		}
	}
	if err != nil {
		return billingFailure{err}
	}
	if err := r.screen(resolution); err != nil {
		return err
	}
	wireModel := resolution.Model
	if err := r.server.runtime.ApplyUpstreamCredentials(pair.ctx, state); err != nil {
		return billingFailure{err}
	}
	// The body names the Azure deployment that the hold chose.
	if stogas.BindHeldAccount(r.keyConfig, state, wireModel) {
		if err := r.work(func() (err error) {
			if request, err = resolution.ToBifrost(pair.ctx); err == nil {
				err = stogas.PrepareProviderRequest(pair.ctx, state, request)
			}
			return resolution.ClientError(err)
		}); err != nil {
			return err
		}
	}
	pair.request = request
	if err := r.keepScreened(pair, resolution); err != nil {
		return err
	}
	if err := r.prepareClassification(pair, resolution); err != nil {
		return err
	}
	pair.releaseInput(resolution)
	return nil
}

// work does more of a pair's preparation in the request's place.
func (r *providerRun) work(do func() error) error {
	if err := r.share.resume(); err != nil {
		return err
	}
	defer r.share.leave()
	return do()
}

// releaseInput drops the input of a pair whose preparation ended.
func (p *providerPair) releaseInput(resolution *catalog.ResolvedRequest) {
	resolution.ReleaseInput()
	bytes, values, objects := resolution.KeptJSON()
	p.kept = heldByteCost*int64(bytes+resolution.RestoredBytes()) + jsonCost(int64(bytes), values, objects)
}

// hold charges the request for what it keeps while it waits for a provider, its client or its
// settlement: the plan's copy of it while another pair may follow, and for each pair the provider
// body and what the reply and its check need.
func (r *providerRun) hold() {
	var cost int64
	if r.plan != nil {
		cost = heldByteCost * int64(r.planBytes)
	}
	pairs := []*providerPair{r.pair, r.held, r.called, r.attempted}
	for i, pair := range pairs {
		if pair == nil || slices.Contains(pairs[:i], pair) {
			continue
		}
		body, _ := providerutils.PreparedRequestBody(pair.ctx)
		cost += pair.kept + heldByteCost*int64(cap(body)+pair.screened.Bytes())
	}
	r.client.memory.hold(cost)
}

// prepareBody runs the pair's local steps up to its provider body: its credential's policy, its
// provider account, the request's checks, the hold's estimate and the body. They reach no database
// and no provider, and read no secret but the credential that planning prepared.
func (r *providerRun) prepareBody(pair *providerPair, resolution *catalog.ResolvedRequest) (_ *schemas.BifrostRequest, err error) {
	defer func() { err = resolution.ClientError(err) }()
	state := r.state
	selected, err := r.keyConfig.PolicyForCredential(string(resolution.Provider), resolution.CredentialIndex, r.credential.EncryptionKeys, r.startedAt)
	if err != nil {
		return nil, billingFailure{err}
	}
	state.PolicyVersions = selected.Logged.WithRequest(r.client.requestPolicySHA512)
	if r.held == nil {
		r.client.policyVersions = state.PolicyVersions
	}
	if err := r.client.acceptedPolicies.check(state.PolicyVersions); err != nil {
		// The destinations belong to policies that the caller did not accept, so they get no
		// record of the refusal either.
		state.Export.Discard()
		return nil, err
	}
	stogas.BindAccount(r.keyConfig, resolution)
	if err := stogas.ValidateRequest(state); err != nil {
		return nil, err
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		return nil, err
	}
	if err := r.share.pause(); err != nil {
		return nil, err
	}
	if err := state.Adapter.EstimateHold(state); err != nil {
		return nil, err
	}
	if err := r.share.pause(); err != nil {
		return nil, err
	}
	request, err := resolution.ToBifrost(pair.ctx)
	if err != nil {
		return nil, err
	}
	if err := r.share.pause(); err != nil {
		return nil, err
	}
	if err := stogas.PrepareProviderRequest(pair.ctx, state, request); err != nil {
		return nil, err
	}
	return request, nil
}

// bindFrom binds the first pair, or the next one that prepares.
func (r *providerRun) bindFrom(first *catalog.ResolvedRequest) bool {
	err := r.bind(first)
	r.finishPreprocessing()
	if err == nil {
		return true
	}
	r.local = err
	r.leave(err)
	return !stopsRequest(err) && r.advance(err, localCause(err))
}

// advance binds the next pair that prepares. failure is the local error that
// stopped the previous pair, or nil after a provider failure, and cause is what
// the failure rules out.
func (r *providerRun) advance(failure error, cause catalog.FailureCause) bool {
	defer r.share.leave()
	for {
		err := r.waitError()
		if err == nil {
			err = r.share.resume()
		}
		if err != nil {
			r.local = err
			return false
		}
		r.finishPreprocessing = r.server.beginWork(r.share, r.bodyBytes)
		// No call sends the failed pair's body again.
		providerutils.SetPreparedRequestBody(r.attempted.ctx, nil)
		r.attempted.screened, r.attempted.classification = nil, nil
		var resolution *catalog.ResolvedRequest
		if err = r.client.memory.prepare(r.bodyBytes, 0); err == nil {
			resolution, err = r.plan.NextPair(failure, cause)
		}
		if err == nil {
			err = r.holdPolicies()
		}
		if err == nil {
			err = r.bind(resolution)
		}
		r.finishPreprocessing()
		if err == nil {
			return true
		}
		r.local = err
		switch {
		case resolution != nil:
			r.leave(err)
		case stopsRequest(err):
			r.noteLocal(err, -1, "")
		}
		// A plan without another pair returns the failure that it kept, which
		// the run noted when its pair failed.
		if resolution == nil || stopsRequest(err) {
			return false
		}
		failure, cause = err, localCause(err)
	}
}

// localCause is what a pair's failure before its provider call says about the other pairs. One of the
// pair's credential or hold, and history that only another provider account reads, are the
// credential's. The pair's preparation fails for what the deployment takes, as does a call that never
// reached the provider.
func localCause(err error) catalog.FailureCause {
	otherwise := catalog.DeploymentFailure
	if errors.As(err, new(billingFailure)) || errors.As(err, new(catalog.OtherAccountError)) {
		otherwise = catalog.CredentialFailure
	}
	return catalog.RefusalCause(err, otherwise)
}

// failureCause is what a failed provider call says about the other pairs: the provider refused the
// credential or its account, or counted a limit or an access of the account for the model, or the
// model declined the request. Any other failure is the deployment's.
func failureCause(failure *schemas.BifrostError) catalog.FailureCause {
	switch ended := outcome.Of(failure); {
	case ended == outcome.AuthenticationError, ended == outcome.QuotaExceeded:
		return catalog.CredentialFailure
	case ended.Account():
		return catalog.AccountFailure
	case failure.Error != nil && errors.Is(failure.Error.Error, stogas.ErrDeclined):
		return catalog.ModelFailure
	}
	return catalog.DeploymentFailure
}

// holdPolicies charges for the policies that resolving pairs loaded.
func (r *providerRun) holdPolicies() error { return r.client.memory.holdPolicies(r.keyConfig.Parts()) }

// stopsRequest reports a failure before a provider call that no other pair
// avoids. Billing refusals of one pair, catalog checks and request preparation
// leave the next pair.
func stopsRequest(err error) bool {
	if refusal, ok := errors.AsType[billingFailure](err); ok {
		return !billing.PairRefused(refusal.error)
	}
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) ||
		errors.Is(err, errRequestMemoryCapacity) || catalog.StopsPlan(err) || refusesPolicies(err)
}

// failed records a failed call on the bound pair. It reports false for a call
// that reached no provider. The call's output window ends with it, so the
// caller waits for what follows within the total deadline.
func (r *providerRun) failed(failure *schemas.BifrostError, attempt *schemas.BifrostContext) bool {
	defer attempt.Cancel()
	r.client.responseWait.endOutput()
	count := r.state.Attempts.Count()
	// On its way to an instance of Chutes, a call can fail without any instance of the model. The
	// attempts that Chutes' transport makes within a call are logged, and this one is not.
	if count > r.attempts && r.pair.Resolution.Provider == catalog.ProviderChutes && requestNotSent(failure) {
		r.state.Attempts.RemoveLast()
		count--
	}
	if count <= r.attempts {
		r.remember(failure)
		r.local = &unsentCall{failure: failure, deployment: r.pair.Resolution.Deployment.ID, provider: callProvider(r.state)}
		r.leave(r.local)
		return false
	}
	// Chutes calls again inside its transport when the provider proves that it
	// did not run an invocation. Those calls use the pair's retries.
	r.retries += count - r.attempts - 1
	previous := r.called
	r.called, r.last, r.lastCtx = r.pair, failure, attempt
	r.retire(previous)
	ours := r.pair.credential == ""
	r.action = failureActionFor(failure, attempt, r.client.memory, ours)
	if providerRan(failure, ours) {
		r.client.providerRan.Store(true)
	}
	r.remember(failure)
	r.note(callFailure(r.state, failure, r.action, r.pair.number, count, r.pair.Resolution.Deployment.ID))
	return true
}

// next decides what follows a failed call: another call on the bound pair
// after the returned wait, a call on the next pair, or the end of the run.
func (r *providerRun) next(failure *schemas.BifrostError, attempt *schemas.BifrostContext) (time.Duration, bool) {
	if !r.failed(failure, attempt) {
		return 0, r.advance(r.local, failureCause(failure))
	}
	if err := r.waitError(); err != nil {
		r.local = err
		return 0, false
	}
	retries := r.pair.Resolution.Retries()
	if outcome.Raised(failure) == stogas.ErrSlowStart {
		// Its policies asked for another pair by now, so none of them is for this one.
		retries = 0
	}
	step, wait := nextStep(r.action, r.retries, retries,
		func() (time.Duration, bool) { return retryWait(r.retrySeed(), r.retries, failure) }, r.client.responseWait.remaining(),
		r.plan.HasNextPair())
	switch step {
	case stepRetry:
		r.retries++
		return wait, true
	case stepAdvance:
		return 0, r.advance(nil, failureCause(failure))
	default:
		return 0, false
	}
}

// releasePlan drops what only later pairs need.
func (r *providerRun) releasePlan() {
	r.plan.ReleasePlan()
	r.plan = nil
	r.keyConfig = nil
	r.sentPolicy, r.sentEncryptionKeys = nil, nil
	r.credential.EncryptionKeys.Clear()
	r.prepared.Clear()
	r.prepared = nil
}

// abandon drops a run that holds nothing and called no provider, as if the
// request had not been planned.
func (r *providerRun) abandon() {
	if r == nil {
		return
	}
	r.client.finishClientWait()
	r.releasePlan()
	attempted := r.attempted
	r.attempted = nil
	r.retire(attempted)
	r.cancel()
	r.client.responseWait, r.client.stopClientObservation = nil, nil
}

// retire releases a pair that no reference keeps.
func (r *providerRun) retire(p *providerPair) {
	if p == nil || p == r.pair || p == r.held || p == r.called || p == r.attempted {
		return
	}
	p.Export.Discard()
	p.ctx.Cancel()
}

// commit keeps the bound pair after its call succeeded.
func (r *providerRun) commit() {
	r.state.SkippedCandidates = r.client.skippedCandidates
	r.server.pairWaits.clear(r.pair.waits.general())
	// An answer that came after the caller's wait leaves what the memory holds of that wait.
	if !r.client.responseWait.timedOut() && r.state.ClientStopped().IsZero() {
		r.server.pairWaits.clear(r.pair.waits.output())
	}
	r.classify()
	r.releasePlan()
	previous := [...]*providerPair{r.held, r.called, r.attempted}
	r.held, r.called, r.attempted, r.last, r.lastCtx = r.pair, r.pair, r.pair, nil, nil
	r.settled, r.current = nil, nil
	for _, p := range previous {
		r.retire(p)
	}
	r.hold()
}

// end binds the pair whose outcome the request reports: the last logged call,
// else the pair with the hold. It returns that call's failure and context, or
// nil when no call reached a provider. Either way, response is what the caller
// gets unless the request's own processing of that call fails.
func (r *providerRun) end() (*schemas.BifrostError, *schemas.BifrostContext) {
	r.state.SkippedCandidates = r.client.skippedCandidates
	r.releasePlan()
	final := r.called
	if final == nil {
		final = r.held
	}
	if final == nil {
		final = r.attempted
	}
	if final.request == nil {
		// Its preparation failed before it released the input.
		final.releaseInput(final.Resolution)
	}
	previous := [...]*providerPair{r.pair, r.held, r.called, r.attempted}
	r.pair, r.held, r.called, r.attempted = final, final, final, final
	for _, p := range previous {
		r.retire(p)
	}
	r.state.Pair = final.Pair
	final.screened, final.classification = nil, nil
	r.hold()
	if r.last != nil {
		return r.last, r.lastCtx
	}
	if r.state.ProcessingError == nil && !cancelledLocally(r.local) {
		r.state.ProcessingError = gatewayFailure(r.failure())
	}
	return nil, nil
}
