package stogashttp

import (
	"context"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
	"github.com/maximhq/bifrost/transports/stogas/providerio"
)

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
		switch {
		case overdue != nil:
			// It ends as a provider's timeout, so a retry or a fallback follows it when one is left, and
			// keeps the usage that it reported.
			ended := outcome.Raise(overdue)
			if result.failure != nil {
				ended.ExtraFields.BilledUsage = result.failure.ExtraFields.BilledUsage
			}
			var none T
			result.response, result.failure = none, ended
			if state.Attempts.Count() > attempts {
				state.Attempts.FailLast(ended)
			}
		case outputLimited && result.failure == nil:
			// The call's first output starts its idle window.
			deadline.observe(time.Now())
		}
		// The customer's limit tells nothing about whether this gateway reaches the provider.
		if server != nil && overdue == nil {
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
