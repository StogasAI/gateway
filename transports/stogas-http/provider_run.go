package stogashttp

import (
	"context"
	"errors"
	"maps"
	"math/rand/v2"
	"net/http"
	"time"

	"github.com/maximhq/bifrost/core/network"
	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/chutese2ee"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/plugins/exporter"
)

// A retry waits like the OpenAI and Anthropic SDKs: half a second, doubled
// for each retry, less up to a quarter, or longer when the provider asks. A
// provider that asks for more than retryMaxWait gets the next pair instead.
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
	preparation         *requestMemoryLease
	prepared            *billing.PreparedCredential
	bodyBytes           int
	startedAt           time.Time
	finishPreprocessing func()
	// share is the request's place in its organization's CPU share.
	share *shareTicket

	// pair is bound for calls, held has the hold, called made the last logged
	// call, and attempted is the last pair whose preparation started.
	pair, held, called, attempted *providerPair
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
	number  int  // its place among the run's pairs
	ownKey  bool // it calls with the customer's own credential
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
	ctx                  *schemas.BifrostContext
	deployment, provider string
}

func (c *unsentCall) Error() string { return bifrostErrorMessage(c.failure) }

// bind prepares resolution for the next provider call. Its state replaces the
// previous pair's; after a failure it stays there for the next bind or the end
// of the run.
func (r *providerRun) bind(resolution *catalog.ResolvedRequest) error {
	next := &providerPair{
		ctx: schemas.NewBifrostContext(r.request, schemas.NoDeadline), number: r.pairs,
		ownKey: r.keyConfig.UsesBYOK(string(resolution.Provider), resolution.CredentialIndex),
	}
	// A bridged request calls its provider with Chat Completions.
	next.ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolution.WireRequestType())
	r.pairs++
	previous := r.attempted
	r.attempted = next
	r.retire(previous)
	r.state.Pair = stogas.NewPair(resolution, stogas.AdapterFor(resolution.Provider))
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
	return nil
}

func (r *providerRun) prepare(pair *providerPair, resolution *catalog.ResolvedRequest) error {
	state := r.state
	if r.keyConfig.Claims != nil {
		state.Export = r.server.exports.Start(resolution.ExportConfig, state.RequestID, state.SessionID, exporter.Trace{Model: resolution.Deployment.ModelID, TraceID: state.TraceID, ParentSpanID: state.ParentSpanID})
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
	err = stogas.AuthorizeState(r.request, r.client.request.Context(), r.server.runtime.Billing(), state, r.keyConfig, r.credential.EncryptionKeys, previous)
	if previous == nil && state.Authorization != nil {
		r.server.recordAdmission(r.client)
		r.client.markPaid()
	}
	// A request without a hold costs nothing, so its export never copies it.
	if state.Authorization != nil {
		state.Export.Input(resolution.RawBody(), resolution.Route == catalog.RouteResponses)
	}
	if err != nil {
		return billingFailure{err}
	}
	wireModel := resolution.Model
	if err := r.server.runtime.ApplyUpstreamCredentials(pair.ctx, state); err != nil {
		return billingFailure{err}
	}
	// The body names the Azure deployment that the hold chose.
	if stogas.BindHeldAccount(r.keyConfig, state, wireModel) {
		if request, err = resolution.ToBifrost(pair.ctx); err != nil {
			return err
		}
		if err := stogas.PrepareProviderRequest(pair.ctx, state, request); err != nil {
			return err
		}
	}
	resolution.ReleaseInput()
	pair.request = request
	return nil
}

// prepareBody runs the pair's local steps up to its provider body: its credential's policy, its
// provider account, the request's checks, the hold's estimate and the body. They reach no database
// and no provider, and read no secret but the credential that planning prepared.
func (r *providerRun) prepareBody(pair *providerPair, resolution *catalog.ResolvedRequest) (*schemas.BifrostRequest, error) {
	state := r.state
	selected, err := r.keyConfig.PolicyForCredential(string(resolution.Provider), resolution.CredentialIndex, r.credential.EncryptionKeys, r.startedAt)
	if err != nil {
		return nil, billingFailure{err}
	}
	state.PolicyVersions = selected.Logged.WithRequest(r.client.requestPolicySHA512)
	if r.held == nil {
		r.client.policyVersions = state.PolicyVersions
	}
	stogas.BindAccount(r.keyConfig, resolution)
	if err := state.Adapter.ValidateRequest(state); err != nil {
		return nil, err
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		return nil, err
	}
	if err := state.Adapter.EstimateHold(state); err != nil {
		return nil, err
	}
	request, err := resolution.ToBifrost(pair.ctx)
	if err != nil {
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
	r.noteLocal(err, r.attempted.number)
	return !stopsRequest(err) && r.advance(err)
}

// advance binds the next pair that prepares. failure is the local error that
// stopped the previous pair, or nil after a provider failure.
func (r *providerRun) advance(failure error) bool {
	for {
		if err := r.waitError(); err != nil {
			r.local = err
			return false
		}
		r.finishPreprocessing = r.server.beginWork(r.share, r.bodyBytes)
		resolution, err := r.plan.NextPair(failure)
		if err == nil {
			err = r.accountPolicyMemory()
		}
		pair := -1 // the plan's own failure, or one of the request
		if err == nil {
			err = r.bind(resolution)
			pair = r.attempted.number
		}
		r.finishPreprocessing()
		if err == nil {
			return true
		}
		r.local = err
		r.noteLocal(err, pair)
		if resolution == nil || stopsRequest(err) {
			return false
		}
		failure = err
	}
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
	var refusal billingFailure
	if errors.As(err, &refusal) {
		return !billing.PairRefused(refusal.error)
	}
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) ||
		errors.Is(err, errRequestMemoryCapacity) || errors.Is(err, customerkey.ErrKey) || errors.Is(err, customerkey.ErrEnvelope)
}

// failed records a failed call on the bound pair. It reports false for a call
// that reached no provider. The call's output window ends with it, so the
// caller waits for what follows within the total deadline.
func (r *providerRun) failed(failure *schemas.BifrostError, attempt *schemas.BifrostContext) bool {
	defer attempt.Cancel()
	r.client.responseWait.endOutput()
	count := r.state.ProviderAttemptCount()
	// A standard Chutes call records no dispatch, so its transport error alone shows that nothing was sent.
	if count > r.attempts && (chutese2ee.NotSent(attempt) || stogas.IsStandardCall(attempt) && requestNotSent(failure)) {
		r.state.MarkProviderNotSent()
		count--
	}
	if count <= r.attempts {
		r.local = &unsentCall{failure: failure, ctx: attempt, deployment: r.pair.Resolution.Deployment.ID, provider: callProvider(r.state)}
		r.noteLocal(r.local, r.pair.number)
		return false
	}
	// Chutes calls again inside its transport when the provider proves that it
	// did not run an invocation. Those calls use the pair's retries.
	r.retries += count - r.attempts - 1
	previous := r.called
	r.called, r.last, r.lastCtx = r.pair, failure, attempt
	r.retire(previous)
	r.action = failureActionFor(failure, attempt, r.client.memory)
	if providerRan(failure, attempt) {
		r.client.providerRan.Store(true)
	}
	f := callFailure(r.state, failure, attempt, r.action, r.pair.number, count, r.pair.Resolution.Deployment.ID)
	r.recordWait(f, failure)
	r.note(f)
	return true
}

// next decides what follows a failed call: another call on the bound pair
// after the returned wait, a call on the next pair, or the end of the run.
func (r *providerRun) next(failure *schemas.BifrostError, attempt *schemas.BifrostContext) (time.Duration, bool) {
	if !r.failed(failure, attempt) {
		return 0, r.advance(r.local)
	}
	if err := r.waitError(); err != nil {
		r.local = err
		return 0, false
	}
	step, wait := nextStep(r.action, r.retries, r.pair.Resolution.Retries(),
		func() time.Duration { return retryWait(r.retries, attempt) }, r.client.responseWait.remaining(),
		r.plan.HasNextPair())
	switch step {
	case stepRetry:
		r.retries++
		return wait, true
	case stepAdvance:
		return 0, r.advance(nil)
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
// again while its retries last and its wait fits both the longest retry wait
// and the time the caller still waits; otherwise any failure but a final one
// passes to the next pair while one remains.
func nextStep(action failureAction, used, retries int, wait func() time.Duration, remaining time.Duration, fallback bool) (runStep, time.Duration) {
	if action == retryPair && used < retries {
		if wait := wait(); wait <= retryMaxWait && wait < remaining {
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
	switch {
	case failure == nil, memory != nil && memory.responseFailed.Load():
		return stopRun
	case requestNotSent(failure):
		return retryPair
	case failure.AllowFallbacks != nil && !*failure.AllowFallbacks, providerRan(failure, attempt):
		return stopRun
	}
	action := statusFailureAction(failure)
	switch providerResponseHeader(attempt, "x-should-retry") {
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

// requestNotSent reports a call whose transport failed before the provider
// received the whole request, which the provider cannot have run. A failure
// with billed usage follows work that the provider ran for the request.
func requestNotSent(failure *schemas.BifrostError) bool {
	return failure.ExtraFields.BilledUsage == nil && failure.Error != nil && network.RequestNotSent(failure.Error.Error)
}

// outcomeUnknown reports a failure after the gateway sent the request that does
// not show whether the provider ran it: a lost connection, a timeout, a 408 or a
// 5xx, or a response that the gateway cannot read. No provider documents a 5xx
// as proof that nothing ran. Any other 4xx refuses the request, whatever error
// type it names.
func outcomeUnknown(failure *schemas.BifrostError, attempt *schemas.BifrostContext) bool {
	if status := failure.StatusCode; status != nil && *status >= http.StatusBadRequest {
		return *status == http.StatusRequestTimeout || *status >= http.StatusInternalServerError
	}
	switch billing.NormalizeUpstreamStatus(failure) {
	case "connection_error", "timeout", "provider_unavailable", "provider_overloaded":
		return true
	}
	return answerUnread(failure, attempt)
}

// answerUnread reports an answer that the gateway cannot read, which the
// provider gave after it took the request.
func answerUnread(failure *schemas.BifrostError, attempt *schemas.BifrostContext) bool {
	switch billing.NormalizeUpstreamStatus(failure) {
	case "invalid_response":
		return true
	case "provider_error":
		// A failure without a status came before the call, unless the provider
		// answered, as with a body that core cannot decode.
		return (failure.StatusCode == nil || *failure.StatusCode < http.StatusBadRequest) && providerAnswered(attempt)
	}
	return false
}

// providerRan reports a failed call that the provider ran, or ran part of, so
// that another call would run it twice: a failure with billed usage, or an
// answer that the gateway cannot read.
func providerRan(failure *schemas.BifrostError, attempt *schemas.BifrostContext) bool {
	return !requestNotSent(failure) && (failure.ExtraFields.BilledUsage != nil || answerUnread(failure, attempt))
}

// providerAnswered reports a call that got a response from its provider.
func providerAnswered(attempt *schemas.BifrostContext) bool {
	headers, _ := attempt.Value(schemas.BifrostContextKeyProviderResponseHeaders).(map[string]string)
	return len(headers) > 0
}

func statusFailureAction(failure *schemas.BifrostError) failureAction {
	if failure.StatusCode != nil && *failure.StatusCode == http.StatusConflict {
		return retryPair
	}
	// Failures of these kinds that the provider may have run never get here.
	switch billing.NormalizeUpstreamStatus(failure) {
	case "connection_error", "timeout", "rate_limited", "provider_unavailable", "provider_overloaded", "provider_error", "invalid_response":
		return retryPair
	case "cancelled":
		return stopRun
	default:
		return nextPair
	}
}

func retryWait(retries int, attempt *schemas.BifrostContext) time.Duration {
	wait := time.Duration(float64(min(retryInitialWait<<retries, retryMaxWait)) * (1 - 0.25*rand.Float64()))
	if after, ok := providerRetryAfter(attempt); ok && after > wait {
		if after >= retryMaxWait {
			return after
		}
		// Calls that a provider refused together get the same wait, often in
		// whole seconds, and would otherwise retry together. A random part of
		// a second spreads them and never makes a wait too long to retry.
		return min(after+rand.N(time.Second), retryMaxWait)
	}
	return wait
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
// itself when followed allows (responseDeadline.startOutput).
func (r *providerRun) pause(wait, idle time.Duration, followed bool) (started, limited bool) {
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
	return r.client.responseWait.startOutput(idle, followed)
}

// startProviderCall calls the bound pair after wait, and not before its
// authorization lets the request start. A call that the caller stopped waiting
// for does not start and returns a result without called.
//
// A call with the customer's own credential that a retry or a fallback can
// follow stops when it sends no output within its output idle window, and
// fails with output_timeout, which the next call follows. A call with our
// credential runs on, because its provider bills us for the work that a
// stopped call did and reports no usage that we could bill.
func startProviderCall[T any](r *providerRun, wait time.Duration, call providerCall[T]) <-chan providerResult[T] {
	fallback := r.plan.HasNextPair()
	if !fallback {
		r.releasePlan()
	}
	followed := stopsWithoutOutput(r.pair.ownKey, fallback, r.retries, r.pair.Resolution.Retries())
	var limited time.Duration
	if authorization := r.pair.Authorization; authorization != nil {
		limited = time.Until(authorization.StartAt)
		wait = max(wait, limited)
	}
	r.attempts = r.state.ProviderAttemptCount()
	attempt := schemas.NewBifrostContext(r.pair.ctx, schemas.NoDeadline)
	if resolution := r.pair.Resolution; resolution.Provider == catalog.ProviderChutes {
		// The call goes to the deployment that the request was routed to, even once another catalog
		// state is in effect.
		stogas.SetChutesCall(attempt, resolution, 1+resolution.Retries()-r.retries, r.waiting)
	}
	request, state, idle, attempts := r.pair.request, r.state, r.pair.Resolution.RequestTimeouts().OutputIdle(), r.attempts
	server, resolution, provider, deadline := r.server, r.pair.Resolution, r.pair.Resolution.Provider, r.client.responseWait
	ready := make(chan providerResult[T], 1)
	go func() {
		result := providerResult[T]{ctx: attempt}
		defer func() {
			// A detached call must still settle after a provider panic.
			if result.panic = recover(); result.panic != nil {
				result.failure = &schemas.BifrostError{
					StatusCode: schemas.Ptr(http.StatusInternalServerError), AllowFallbacks: schemas.Ptr(false),
					Error: &schemas.ErrorField{Message: "Provider request failed"},
				}
			}
			ready <- result
		}()
		paused := time.Now()
		resumed, outputLimited := r.pause(wait, idle, followed)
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
		_, streamed := any(result.response).(chan *schemas.BifrostStreamChunk)
		var stopped func(*schemas.BifrostError) bool
		if outputLimited {
			stopped = limitOutput(attempt, idle, streamed)
		}
		result.response, result.failure = call(attempt, request)
		// A failure that reports usage ran, whatever stopped it.
		atLimit := stopped != nil && stopped(result.failure) && (result.failure == nil || result.failure.ExtraFields.BilledUsage == nil)
		switch {
		case atLimit:
			var none T
			result.response, result.failure = none, outputTimeoutFailure(result.failure)
			if state.ProviderAttemptCount() > attempts {
				state.FailLatestProviderAttempt(result.failure)
			}
		case stopped != nil && result.failure == nil:
			// The call's first output starts its idle window.
			deadline.observe(time.Now())
		}
		if streamed && result.failure == nil {
			stogas.RecordStreamUpstream(attempt, state, resolution)
		}
		// The customer's limit tells nothing about whether this gateway reaches the provider.
		if server != nil && !atLimit {
			server.providers.observe(provider, result.failure)
		}
	}()
	return ready
}

// stopsWithoutOutput reports whether a call stops when it sends no output within its output idle
// window: only a call with the customer's own credential that a retry or a fallback can follow. A
// call with our credential always runs on, whatever can follow it.
func stopsWithoutOutput(ownKey, fallback bool, retried, retries int) bool {
	return ownKey && (fallback || retried < retries)
}

// limitOutput stops a call that sends no output within idle and returns a
// test of whether the call that returned was stopped. Core stops a stream and
// holds its startup events until its first output; a buffered call has no
// output before its response, so a timer cancels it. A buffered call whose
// timer fired counts as stopped even when its response came in at that
// moment, because its context is cancelled.
func limitOutput(attempt *schemas.BifrostContext, idle time.Duration, streamed bool) func(*schemas.BifrostError) bool {
	if streamed {
		attempt.SetValue(schemas.BifrostContextKeyStreamFirstTokenTimeout, idle)
		attempt.SetValue(schemas.BifrostContextKeyStreamCallerFallback, true)
		return func(failure *schemas.BifrostError) bool {
			return bifrostErrorCode(failure) == schemas.FirstTokenTimeoutErrorCode
		}
	}
	timer := time.AfterFunc(idle, attempt.Cancel)
	return func(*schemas.BifrostError) bool { return !timer.Stop() }
}

// outputTimeoutFailure is a call that the gateway stopped because it sent no
// output within its output idle window. It reports no usage, and a retry or a
// fallback follows it as it follows a provider's timeout.
func outputTimeoutFailure(failure *schemas.BifrostError) *schemas.BifrostError {
	status, errorType, code := http.StatusGatewayTimeout, schemas.RequestTimedOut, "output_timeout"
	stopped := &schemas.BifrostError{
		IsBifrostError: true,
		StatusCode:     &status,
		Type:           &errorType,
		Error: &schemas.ErrorField{
			Type:    &errorType,
			Code:    &code,
			Message: "The provider sent no output within the output idle limit.",
		},
	}
	if failure != nil {
		stopped.ExtraFields = failure.ExtraFields
	}
	return stopped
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
		result, pending := awaitProviderResult(ctx, r.state.MarkClientStopped, ready, keepalive)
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
	r.preparation.release()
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
	r.clearWait()
	r.releasePlan()
	previous := [...]*providerPair{r.held, r.called, r.attempted}
	r.held, r.called, r.attempted, r.last, r.lastCtx = r.pair, r.pair, r.pair, nil, nil
	r.settled, r.current = nil, nil
	for _, p := range previous {
		r.retire(p)
	}
}

// end binds the pair whose outcome the request reports: the last logged call,
// else the pair with the hold. It returns that call's failure and context, or
// nil when no call reached a provider. Either way, response is what the caller
// gets unless the request's own processing of that call fails.
func (r *providerRun) end() (*schemas.BifrostError, *schemas.BifrostContext) {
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
		final.Resolution.ReleaseInput()
	}
	previous := [...]*providerPair{r.pair, r.held, r.called, r.attempted}
	r.pair, r.held, r.called, r.attempted = final, final, final, final
	for _, p := range previous {
		r.retire(p)
	}
	r.state.Pair = final.Pair
	if r.last != nil {
		return r.last, r.lastCtx
	}
	if r.state.ProcessingError == nil && !cancelledLocally(r.local) {
		response := r.failure()
		r.state.ProcessingError, r.state.RefusedLimit = gatewayFailure(response), response.limit
	}
	return nil, nil
}

// cancelledLocally reports a failure that says only that the caller left.
func cancelledLocally(err error) bool {
	var unsent *unsentCall
	if errors.As(err, &unsent) {
		return billing.NormalizeUpstreamStatus(unsent.failure) == "cancelled"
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
	code := response.code()
	return &schemas.BifrostError{StatusCode: &response.status, Error: &schemas.ErrorField{Code: &code}}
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
}

// callFailure is the failed provider call numbered call among the request's
// logged calls, on deployment. A failure that only another pair avoids tells
// clients not to retry, as one whose wait is over a minute does
// (providerErrorResponse); one that the pair passes by waiting tells them to
// retry, even when its status is one that they do not retry by themselves. A
// call that never reached the provider, or one that the provider may have run,
// answers with what the caller needs to know before sending the request again,
// and a failure after the provider ran part of the request tells clients not
// to retry, since a retry runs that part again.
func callFailure(state *stogas.State, failure *schemas.BifrostError, attempt *schemas.BifrostContext, action failureAction, pair, call int, deployment string) *runFailure {
	f := &runFailure{pair: pair, response: providerErrorResponse(state, failure, attempt), at: time.Now(), ends: action == stopRun}
	if wait := providerErrorWait(f.response.status, attempt); wait > 0 {
		f.until = f.at.Add(wait)
	}
	switch provider := callProvider(state); {
	case requestNotSent(failure):
		f.response = unsentResponse(call, deployment, provider)
	case action == stopRun && outcomeUnknown(failure, attempt):
		// The request ends here because a second run is not acceptable. A call
		// that may run again answers with the provider's own error instead.
		f.response = outcomeUnknownResponse(failure, call, deployment, provider)
	}
	switch {
	case action == nextPair, failure.ExtraFields.BilledUsage != nil:
		f.response.final = true
	case action == retryPair && !f.response.final:
		f.passes = true
		f.response.retry = !f.response.retried()
	}
	f.gone = f.response.gone()
	return f
}

// localFailure is a failure before a provider call, which passes when the
// caller's retry does.
func localFailure(err error, pair int) *runFailure {
	f := &runFailure{pair: pair, response: localErrorResponse(err), at: time.Now(), local: true}
	var unsent *unsentCall
	var refusal interface{ RetryAfter() time.Duration }
	if errors.As(err, &unsent) {
		if wait := providerErrorWait(f.response.status, unsent.ctx); wait > 0 {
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
func (r *providerRun) noteLocal(err error, pair int) {
	if !endsWait(err) {
		r.note(localFailure(err, pair))
	}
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
		return providerErrorResponse(r.state, r.last, r.lastCtx)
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
// pair, with fallbacks_exhausted and each pair's failure in the order of the
// calls. It keeps the status, wait and retry headers of the reported failure,
// so a client's retry rules still read the failure that its retry can pass.
// One provider's code alone would read as that provider's answer to the whole
// request, as LiteLLM's and Portkey's last error does. A reported failure of
// the gateway's own, such as the balance or its capacity, answers as itself,
// since it refuses the request and not one pair.
func (r *providerRun) exhausted(response errorResponse) errorResponse {
	if reported := r.reported(); len(r.failures) < 2 || reported == nil || reported.local {
		return response
	}
	// Each entry is the error that its pair alone would have answered, with
	// that answer's status.
	failures := make([]map[string]any, len(r.failures))
	for index, failure := range r.failures {
		entry := map[string]any{}
		if detail, ok := failure.response.payload["error"].(map[string]any); ok {
			maps.Copy(entry, detail)
		}
		entry["status"] = failure.response.status
		failures[index] = entry
	}
	errorType := "upstream_error"
	if detail, ok := response.payload["error"].(map[string]any); ok {
		if value, ok := detail["type"].(string); ok && value != "" {
			errorType = value
		}
	}
	response.payload = map[string]any{"error": map[string]any{
		"message":  "Each deployment that the gateway tried for this request failed. failures lists their errors in the order of the calls.",
		"type":     errorType,
		"code":     "fallbacks_exhausted",
		"param":    nil,
		"failures": failures,
	}}
	return response
}
