package stogashttp

import (
	"context"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
	"github.com/maximhq/bifrost/transports/stogas/processing/exporter"
	"github.com/maximhq/bifrost/transports/stogas/processing/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/screening"
	"github.com/maximhq/bifrost/transports/stogas/providerio"
)

// A retry waits like the OpenAI and Anthropic SDKs: half a second, doubled
// for each retry, less up to a quarter, or longer when the provider asks. A
// provider that asks for more than retryMaxWait gets the next pair instead.
// The request's ID, and not chance, decides the part that spreads the waits,
// so the request's record repeats each wait and each choice that it made.
const (
	retryInitialWait = 500 * time.Millisecond
	retryMaxWait     = 8 * time.Second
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
	policyMemory        *requestMemoryLease
	policyBytes         int64
	planBytes           int // the request that the plan keeps for later pairs
	prepared            *billing.PreparedCredential
	bodyBytes           int
	startedAt           time.Time
	finishPreprocessing func()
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
	// kept is the cost of what its reply needs of the request, and screened the copy of the request for the
	// services that check the reply.
	kept     int64
	screened *screening.Request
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
			state.Export.Input(resolution.RawBody(), resolution.Route == catalog.RouteResponses)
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
		r.attempted.screened = nil
		var resolution *catalog.ResolvedRequest
		if err = r.client.memory.prepare(r.bodyBytes, 0); err == nil {
			resolution, err = r.plan.NextPair(failure, cause)
		}
		if err == nil {
			err = r.accountPolicyMemory()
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

// localCause is what a pair's failure before its provider call rules out. A refusal of the
// pair's credential, hold or limits rules out the pair alone, and so do history that only
// another provider account reads and the screening services of the pair's policies. The pair's
// preparation fails for what the deployment takes, as does a call that never reached the provider.
func localCause(err error) catalog.FailureCause {
	var refusal billingFailure
	var screened screeningFailure
	var otherAccount catalog.OtherAccountError
	if errors.As(err, &refusal) || errors.As(err, &screened) || errors.As(err, &otherAccount) {
		return catalog.AccountFailure
	}
	return catalog.DeploymentFailure
}

// failureCause is what a failed provider call rules out: its account for a failure of the
// account's key, access, credit or rate limit, its model where that declined the request, and
// otherwise its deployment.
func failureCause(failure *schemas.BifrostError) catalog.FailureCause {
	switch {
	case outcome.Of(failure).Account():
		return catalog.AccountFailure
	case failure.Error != nil && errors.Is(failure.Error.Error, stogas.ErrDeclined):
		return catalog.ModelFailure
	}
	return catalog.DeploymentFailure
}

// accountPolicyMemory charges the policy content that resolving pairs loaded.
func (r *providerRun) accountPolicyMemory() error {
	bytes := r.keyConfig.MemoryBytes()
	if grown := bytes - r.policyBytes; grown > 0 {
		if !r.policyMemory.grow(int(grown)) {
			return errRequestMemoryCapacity
		}
		r.policyBytes = bytes
	}
	return nil
}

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
	r.action = failureActionFor(failure, attempt, r.client.memory)
	if providerRan(failure) {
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

type runStep uint8

const (
	stepStop runStep = iota
	stepRetry
	stepAdvance
)

// nextStep decides what follows a failed provider call. The bound pair runs
// again while its retries last and its wait is one that a retry takes and
// shorter than the time the caller still waits; otherwise any failure but a
// final one passes to the next pair while one remains.
func nextStep(action failureAction, used, retries int, wait func() (time.Duration, bool), remaining time.Duration, fallback bool) (runStep, time.Duration) {
	if action == retryPair && used < retries {
		if wait, retried := wait(); retried && wait < remaining {
			return stepRetry, wait
		}
	}
	if action != stopRun && fallback {
		return stepAdvance, 0
	}
	return stepStop, 0
}

type failureAction uint8

const (
	stopRun failureAction = iota
	nextPair
	retryPair // or the next pair when the bound one cannot retry
)

// failureActionFor decides what may follow a failed provider call. A call that
// proves the provider did not run the request may be followed by another: one
// that never reached the provider, or a refusal. A 409 or a 429 may run again,
// and the provider's x-should-retry decides for any failure it comes with.
// Every other refusal can pass on another pair: the provider's reading of a
// request, its content filter and its limits are its own, and a refusal that
// this gateway does not know must not end a request that another pair serves.
// Failures of our own end the request, and so does a call that the provider
// ran.
//
// A lost connection, a timeout, a 408 or a 5xx does not show whether the
// provider ran the request. Another call follows it as it follows a 429,
// which is what the providers' own SDKs do by default and what a client would
// do with the error anyway; the failed call reported no usage, so it costs the
// customer nothing. A request makes one call unless its policies set
// routing.retries or routing.fallbacks.
func failureActionFor(failure *schemas.BifrostError, attempt *schemas.BifrostContext, memory *requestMemoryLease) failureAction {
	if failure == nil || memory != nil && memory.responseFailed.Load() || providerRan(failure) {
		return stopRun
	}
	action := nextPair
	switch ended := outcome.Of(failure); {
	case ended == outcome.Cancelled, ended == outcome.Unknown && !requestNotSent(failure):
		return stopRun
	case ended == outcome.RateLimited, ended.Fault(), !failure.IsBifrostError && failure.StatusCode != nil && *failure.StatusCode == http.StatusConflict:
		action = retryPair
	}
	switch stogas.ProviderHeader(attempt, "x-should-retry") {
	case "true":
		return retryPair
	case "false":
		if action == retryPair {
			// The header speaks for this provider account, not for other pairs.
			return nextPair
		}
	}
	return action
}

// requestNotSent reports a call that failed before the provider received the whole request, which
// the provider cannot have run. A failure with billed usage follows work that the provider ran for
// the request.
func requestNotSent(failure *schemas.BifrostError) bool {
	return failure.ExtraFields.BilledUsage == nil && failure.Error != nil && providerutils.RequestNotSent(failure.Error.Error)
}

// failedUnsent reports a call that the provider never received, and whose failure says no more than
// that. Others say why, such as a rejected credential.
func failedUnsent(failure *schemas.BifrostError) bool {
	switch outcome.Of(failure) {
	case outcome.ConnectionError, outcome.Timeout, outcome.Unknown:
		return requestNotSent(failure)
	}
	return false
}

// providerRan reports a failed call that the provider ran, or ran part of, so
// that another call would run it twice: a failure with billed usage, or an
// answer that the gateway cannot read.
func providerRan(failure *schemas.BifrostError) bool {
	return !requestNotSent(failure) && (failure.ExtraFields.BilledUsage != nil || outcome.Of(failure) == outcome.InvalidResponse)
}

// retrySeed names the bound pair's calls within the request, from which
// retryWait spreads their waits.
func (r *providerRun) retrySeed() string {
	return r.state.RequestID + "/" + strconv.Itoa(r.pair.number)
}

// retryWait is the wait before the next call on a pair, and whether a retry
// takes it: a provider that asks for more than retryMaxWait gets none.
func retryWait(seed string, retries int, failure *schemas.BifrostError) (time.Duration, bool) {
	spread := spreadOf(seed + "/" + strconv.Itoa(retries))
	wait := time.Duration(float64(min(retryInitialWait<<retries, retryMaxWait)) * (1 - 0.25*spread))
	after := time.Duration(failure.ExtraFields.RetryAfter) * time.Millisecond
	switch {
	case after <= wait:
		return wait, true
	case after > retryMaxWait:
		return after, false
	}
	// Calls that a provider refused together get the same wait, often in
	// whole seconds, and would otherwise retry together. A part of a second
	// on top spreads them, at the longest wait too.
	return after + time.Duration(spread*float64(time.Second)), true
}

// spreadOf maps seed evenly onto [0, 1). Requests that failed together have
// different IDs and so wait apart, as random waits would, while one request's
// wait can be computed again from its record.
func spreadOf(seed string) float64 {
	sum := sha512.Sum512([]byte(seed))
	return float64(binary.BigEndian.Uint64(sum[:8])>>11) / (1 << 53)
}

// waitError reports why the caller no longer waits for the response.
func (r *providerRun) waitError() error {
	if err := r.client.inferenceWaitError(); err != nil {
		return err
	}
	if !r.state.ClientStopped().IsZero() || !r.client.responseWait.waiting() {
		return context.Canceled
	}
	return nil
}

func (r *providerRun) waiting() bool { return r.waitError() == nil }

// pause waits out a retry's backoff, then reports whether the call may start
// and, if so, gives it an output idle window of idle, which limits the call
// itself when stops allows (responseDeadline.startOutput).
func (r *providerRun) pause(wait, idle time.Duration, stops bool) (started, limited bool) {
	if wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-r.request.Done():
			return false, false
		case <-r.client.request.Context().Done():
			return false, false
		case <-r.client.responseWait.done():
			return false, false
		}
	}
	if r.request.Err() != nil || !r.waiting() {
		return false, false
	}
	return r.client.responseWait.startOutput(idle, stops, r.silent(idle))
}

// startProviderCall calls the bound pair after wait, and not before its
// authorization lets the request start. A call that the caller stopped waiting
// for does not start and returns a result without called.
//
// A call with the customer's own credential stops when it sends no output
// within its output idle window, and fails with output_timeout, which a retry
// or a fallback follows when one is left. While another pair is left, a stream
// also stops when its model does not start within routing.fallbackAfterSeconds.
// The customer's provider bills that credential for the work the call did. A
// call with our credential runs on, because its provider bills us for that work
// and reports no usage that we could bill.
func startProviderCall[T any](r *providerRun, wait time.Duration, call providerCall[T]) <-chan providerResult[T] {
	if r.plan != nil && !r.plan.HasNextPair() {
		r.releasePlan()
		r.hold()
	}
	stops, follows := r.pair.credential != "", r.plan.HasNextPair()
	var limited time.Duration
	if authorization := r.pair.Authorization; authorization != nil {
		limited = time.Until(authorization.StartAt)
		wait = max(wait, limited)
	}
	r.attempts = r.state.Attempts.Count()
	attempt := schemas.NewBifrostContext(r.pair.ctx, schemas.NoDeadline)
	// The call goes to the deployment that the request was routed to, over a connection with the
	// key exchange that its route stated then, even once another catalog state is in effect.
	providerio.SetKeyExchange(attempt, r.pair.Resolution.Deployment.PostQuantumTLS)
	if resolution := r.pair.Resolution; resolution.Provider == catalog.ProviderChutes {
		stogas.SetChutesCall(attempt, resolution, 1+resolution.Retries()-r.retries, r.waiting)
	}
	if r.plan.HasNextModel() {
		stogas.SetOtherModel(attempt)
	}
	request, state, idle, attempts := r.pair.request, r.state, r.pair.Resolution.RequestTimeouts().OutputIdle(), r.attempts
	server, provider, deadline := r.server, r.pair.Resolution.Provider, r.client.responseWait
	ready := make(chan providerResult[T], 1)
	go func() {
		result := providerResult[T]{ctx: attempt}
		defer func() {
			// A detached call must still settle after a provider panic.
			if result.panic = recover(); result.panic != nil {
				result.failure = outcome.Raise(outcome.New(outcome.Unknown))
			}
			ready <- result
		}()
		paused := time.Now()
		resumed, outputLimited := r.pause(wait, idle, stops)
		if limited > 0 {
			// The log shows only the part of the pause that the rate caused, up to
			// when the caller stopped waiting.
			state.RateLimitWait += min(limited, time.Since(paused))
		}
		if !resumed {
			return
		}
		result.called = true
		if server != nil {
			defer server.providerCalls.begin(provider, time.Now())()
		}
		output := idle
		if !outputLimited {
			output = 0
		}
		var endLimits func() *outcome.Error
		if _, streamed := any(result.response).(stogas.ProviderStream); streamed {
			endLimits = r.limitStream(attempt, output, stops && follows).End
		} else {
			endLimits = limitReply(attempt, output)
		}
		result.response, result.failure = call(attempt, request)
		overdue := endLimits()
		// A failure that reports usage ran, whatever stopped it.
		atLimit := overdue != nil && (result.failure == nil || result.failure.ExtraFields.BilledUsage == nil)
		switch {
		case atLimit:
			// It ends as a provider's timeout, so a retry or a fallback follows it when one is left.
			var none T
			result.response, result.failure = none, outcome.Raise(overdue)
			if state.Attempts.Count() > attempts {
				state.Attempts.FailLast(result.failure)
			}
		case outputLimited && result.failure == nil:
			// The call's first output starts its idle window.
			deadline.observe(time.Now())
		}
		// The customer's limit tells nothing about whether this gateway reaches the provider.
		if server != nil && !atLimit {
			server.providers.observe(provider, result.failure, stogas.ProviderAnswered(attempt))
		}
	}()
	return ready
}

// limitReply ends a buffered call that has no response within output, unless that is zero. Such a
// call has no output before its response, so a timer cancels it. The returned function stops the
// limit, and returns its error if it ended the call. A call whose timer fired counts as ended even
// when its response came in at that moment, because its context is cancelled.
func limitReply(attempt *schemas.BifrostContext, output time.Duration) (end func() *outcome.Error) {
	if output == 0 {
		return func() *outcome.Error { return nil }
	}
	timer := time.AfterFunc(output, attempt.Cancel)
	return func() *outcome.Error {
		if timer.Stop() {
			return nil
		}
		return stogas.ErrOutputTimeout
	}
}

// limitStream limits the call of a stream: the time to its first output, unless output is zero, and
// the time until its model starts, after which it ends when ends is set. The memory of failed calls
// learns whether the model started in time. A caller whose own wait ends before then learns nothing
// about the pair.
func (r *providerRun) limitStream(attempt *schemas.BifrostContext, output time.Duration, ends bool) *stogas.StreamLimits {
	start := r.pair.Resolution.CallWaits().Start
	if r.server == nil || start >= r.client.responseWait.remaining() {
		start = 0
	}
	key := r.pair.waits.start()
	return stogas.LimitStream(attempt, output, start, ends, func(inTime bool) {
		if inTime {
			r.server.pairWaits.clear(key)
		} else {
			r.server.pairWaits.fail(key, time.Time{}, catalog.DeploymentFailure, stogas.ErrSlowStart.Answer)
		}
	})
}

// runProvider calls the bound pair, and the pairs after it, until a call
// succeeds or the run ends, while the caller waits. It returns the pending
// call when the caller stops waiting or a plain stream needs its first
// keepalive. Encrypted responses get keepalive records meanwhile.
func runProvider[T any](ctx *requestContext, r *providerRun, call providerCall[T], streaming bool) (providerResult[T], <-chan providerResult[T]) {
	var keepalive <-chan time.Time
	if _, encrypted := ctx.writer.(*sessionResponse); encrypted || streaming {
		ticker := time.NewTicker(responseKeepaliveInterval)
		defer ticker.Stop()
		keepalive = ticker.C
	}
	ready := startProviderCall(r, 0, call)
	for {
		result, pending := awaitResult(ctx, r.state.MarkClientStopped, ready, keepalive)
		switch {
		case pending != nil:
			// No call starts once the caller stops waiting, so only a call in
			// flight can still run the request.
			if ctx.responseWait.callInFlight() {
				ctx.providerRan.Store(true)
			}
			return result, pending
		case result.called && result.failure == nil:
			ctx.providerRan.Store(true)
			return result, pending
		case result.panic != nil:
			r.failed(result.failure, result.ctx)
			return result, nil
		case !result.called:
			r.stopped()
			return result, nil
		}
		delay, again := r.next(result.failure, result.ctx)
		if !again {
			return result, nil
		}
		ready = startProviderCall(r, delay, call)
	}
}

// stopped records a call that did not start because the caller stopped
// waiting or the request ran out of time.
func (r *providerRun) stopped() {
	if r.local = r.waitError(); r.local == nil {
		r.local = context.DeadlineExceeded
	}
}

// releasePlan drops what only later pairs need.
func (r *providerRun) releasePlan() {
	r.plan.ReleasePlan()
	r.plan = nil
	r.keyConfig = nil
	r.credential.EncryptionKeys.Clear()
	r.prepared.Clear()
	r.prepared = nil
	r.policyMemory.release()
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
	final.screened = nil
	r.hold()
	if r.last != nil {
		return r.last, r.lastCtx
	}
	if r.state.ProcessingError == nil && !cancelledLocally(r.local) {
		r.state.ProcessingError = gatewayFailure(r.failure())
	}
	return nil, nil
}

// cancelledLocally reports a failure that says only that the caller left.
func cancelledLocally(err error) bool {
	if unsent, ok := errors.AsType[*unsentCall](err); ok {
		return outcome.Of(unsent.failure) == outcome.Cancelled
	}
	return errors.Is(err, context.Canceled)
}

// endsWait reports a failure that says only that the caller left or ran out of
// time, which ends the run without telling anything about its pairs.
func endsWait(err error) bool {
	return cancelledLocally(err) || errors.Is(err, context.DeadlineExceeded)
}

// gatewayFailure records a response of the gateway's own as the request's
// gateway error.
func gatewayFailure(response errorResponse) *schemas.BifrostError {
	return outcome.Raise(outcome.Error{Outcome: outcome.Unknown, Answer: outcome.Answer{Status: response.status, Code: response.code()}}.Because(response.refusedBy))
}

// runFailure is a failure that the caller can get when no pair serves the
// request, as the caller would get it.
type runFailure struct {
	pair     int // the failed pair's number, or -1 for a failure of no pair
	response errorResponse
	at       time.Time // when it failed
	until    time.Time // when the wait that it asks for ends; zero without one
	passes   bool      // the caller's retry can pass it, once the wait ends
	ends     bool      // it ended the run
	gone     bool      // it says that the model is gone
	local    bool      // no provider call failed with it
	whole    bool      // it refuses the request, which no other pair avoids
	// deployment is the failed pair's deployment, or empty for a failure of
	// no pair.
	deployment string
}

// callFailure is the failed provider call numbered call among the request's
// logged calls, on deployment. A failure that only another pair avoids tells
// clients not to retry, as one whose wait is over a minute does
// (failureResponse); one that the pair passes by waiting tells them to
// retry, even when its status is one that they do not retry by themselves. A
// call that never reached the provider, or one that the provider may have run,
// answers with what the caller needs to know before sending the request again,
// unless its failure says more, and a failure after the provider ran part of
// the request tells clients not to retry, since a retry runs that part again.
func callFailure(state *stogas.State, failure *schemas.BifrostError, action failureAction, pair, call int, deployment string) *runFailure {
	ended := outcome.Of(failure)
	f := &runFailure{pair: pair, response: failureResponse(state, failure), at: time.Now(), ends: action == stopRun, deployment: deployment,
		gone: ended == outcome.ModelUnavailable || ended == outcome.ModelRetired}
	if wait := failureWait(f.response.status, failure); wait > 0 {
		f.until = f.at.Add(wait)
	}
	switch provider := callProvider(state); {
	case failedUnsent(failure):
		f.response = unsentResponse(call, deployment, provider)
	case action == stopRun && outcome.MayHaveRun(failure) && ended != outcome.InvalidResponse:
		// The request ends here because a second run is not acceptable. A call
		// that may run again answers with the provider's own error instead, and a
		// reply that arrived says how it failed.
		f.response = outcomeUnknownResponse(failure, providerWords(state, failure), call, deployment, provider)
	}
	switch {
	case action == nextPair, providerRan(failure):
		f.response.final = true
	case action == retryPair && !f.response.final:
		f.passes = true
		f.response.retry = !f.response.retried()
	}
	return f
}

// localFailure is a failure before a provider call, which passes when the
// caller's retry does.
func localFailure(err error, pair int, deployment string) *runFailure {
	f := &runFailure{pair: pair, response: localErrorResponse(err), at: time.Now(), local: true, whole: stopsRequest(err), deployment: deployment}
	var refusal interface{ RetryAfter() time.Duration }
	if unsent, ok := errors.AsType[*unsentCall](err); ok {
		if wait := failureWait(f.response.status, unsent.failure); wait > 0 {
			f.until = f.at.Add(wait)
		}
	} else if errors.As(err, &refusal) && refusal.RetryAfter() > 0 {
		f.until = f.at.Add(refusal.RetryAfter())
	}
	f.passes = f.response.retried()
	f.gone = f.response.gone()
	return f
}

// replaces reports whether f, which failed later, answers the caller instead
// of kept. The first failure answers, as the plan keeps its first local error,
// unless a later one ended the run or passes sooner by waiting. A failure that
// says the model is gone yields to any other, since another pair serves the
// model.
func (f *runFailure) replaces(kept *runFailure) bool {
	switch {
	case kept == nil, f.ends:
		return true
	case f.gone != kept.gone:
		return kept.gone
	case f.passes != kept.passes:
		return f.passes
	case f.passes:
		return kept.until.After(f.at) && f.until.Before(kept.until)
	}
	return false
}

// answer is the response with what remains of its wait.
func (f *runFailure) answer() errorResponse {
	response := f.response
	if !f.until.IsZero() {
		response.retryAfter = ""
		if wait := time.Until(f.until); wait > 0 {
			response.retryAfter = spreadRetryAfter(wait)
		}
	}
	return response
}

// note keeps a pair's latest failure: a later call on the same pair replaces
// its earlier one.
func (r *providerRun) note(f *runFailure) {
	if r.current != nil && (f.pair < 0 || f.pair != r.current.pair) {
		r.settled = r.reported()
	}
	if r.current != nil && f.pair >= 0 && f.pair == r.current.pair {
		r.failures[len(r.failures)-1] = f
	} else {
		r.failures = append(r.failures, f)
	}
	r.current = f
}

// noteLocal notes a failure before a provider call, unless it says only that
// the caller left or ran out of time.
func (r *providerRun) noteLocal(err error, pair int, deployment string) {
	if !endsWait(err) {
		r.note(localFailure(err, pair, deployment))
	}
}

// leave notes that the run leaves the pair whose preparation started last, because of a failure
// before a provider call. An earlier call of the pair is in the record as an attempt.
func (r *providerRun) leave(err error) {
	pair := r.attempted
	r.noteLocal(err, pair.number, pair.Resolution.Deployment.ID)
	if pair != r.called {
		r.skip(err, pair.Resolution.Deployment.ID, pair.credential)
	}
}

// skip lists a pair that got no provider call for the request's record, unless the failure is the
// request's: it says that the caller left or ran out of time, or no other pair avoids it.
func (r *providerRun) skip(err error, deployment, credential string) {
	if endsWait(err) || stopsRequest(err) {
		return
	}
	response := localErrorResponse(err)
	candidate := billing.SkippedCandidate{Deployment: deployment,
		EventError: billing.EventError{Code: response.code(), Status: response.status, RefusedBy: response.refusedBy}}
	if credential != "" {
		candidate.Byok = &credential
	}
	r.client.skippedCandidates = append(r.client.skippedCandidates, candidate)
}

func (r *providerRun) reported() *runFailure {
	if r.current == nil || r.settled != nil && !r.current.replaces(r.settled) {
		return r.settled
	}
	return r.current
}

// response is what the caller gets when no pair served the request.
func (r *providerRun) response() errorResponse { return r.exhausted(r.failure()) }

// failure is the failure that the request records when no pair served it: the
// run's reported failure, or why the run stopped when the caller left or ran
// out of time before any call reached a provider.
func (r *providerRun) failure() errorResponse {
	reported := r.reported()
	switch {
	case reported != nil && (r.last != nil || !endsWait(r.local)):
		return reported.answer()
	case r.last != nil:
		return failureResponse(r.state, r.last)
	}
	return localErrorResponse(r.local)
}

// reportsLocal reports that a waiting caller gets a failure that came before
// a provider call, though a call failed too. The request records it as its
// gateway error.
func (r *providerRun) reportsLocal() bool {
	reported := r.reported()
	return r.last != nil && reported != nil && reported.local && !endsWait(r.local)
}

// exhausted answers a request whose every pair failed, after more than one
// pair, with each pair's failure in the order of the pairs. It keeps the
// status, reason, wait and retry headers of the reported failure, so a client's
// retry rules still read the failure that its retry can pass. The code is
// fallbacks_exhausted, because one pair's code alone would read as that
// provider's answer to the whole request, as LiteLLM's and Portkey's last
// error does. When every pair failed with the same code, that code is the
// answer to the whole request and stays, so a client that acts on it, as
// Codex compacts on context_length_exceeded, still does. A reported failure
// that refuses the request and not one pair, such as the gateway's capacity,
// answers as itself.
func (r *providerRun) exhausted(response errorResponse) errorResponse {
	if reported := r.reported(); len(r.failures) < 2 || reported == nil || reported.whole {
		return response
	}
	// Each entry is the error that its pair alone would have answered, with
	// that answer's status and the pair's deployment.
	failures := make([]map[string]any, len(r.failures))
	shared := true
	for index, failure := range r.failures {
		entry := map[string]any{}
		if detail, ok := failure.response.payload["error"].(map[string]any); ok {
			maps.Copy(entry, detail)
		}
		entry["status"] = failure.response.status
		if failure.deployment != "" {
			entry["deployment"] = failure.deployment
		}
		failures[index] = entry
		code, _ := entry["code"].(string)
		shared = shared && code != "" && code == failures[0]["code"]
	}
	detail, _ := response.payload["error"].(map[string]any)
	if shared && detail != nil {
		answer := maps.Clone(detail)
		answer["failures"] = failures
		response.payload = map[string]any{"error": answer}
		return response
	}
	errorType := "upstream_error"
	if value, ok := detail["type"].(string); ok && value != "" {
		errorType = value
	}
	// A coding agent shows only the message, so that starts with the reason behind the status.
	reason, _ := detail["message"].(string)
	if !strings.HasSuffix(reason, ".") {
		reason += "."
	}
	response.payload = map[string]any{"error": map[string]any{
		"message":  reason + " Every other attempt failed too, and failures lists each error.",
		"type":     errorType,
		"code":     "fallbacks_exhausted",
		"param":    nil,
		"failures": failures,
	}}
	return response
}
