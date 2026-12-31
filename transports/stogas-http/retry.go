package stogashttp

import (
	"crypto/sha512"
	"encoding/binary"
	"net/http"
	"strconv"
	"time"

	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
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
// ran. ours says that the call used our credential.
//
// A lost connection, a timeout, a 408 or a 5xx does not show whether the
// provider ran the request. Another call follows it as it follows a 429,
// which is what the providers' own SDKs do by default and what a client would
// do with the error anyway. A request makes one call unless its policies set
// routing.retries or routing.fallbacks, and costs what its last one reports.
func failureActionFor(failure *schemas.BifrostError, attempt *schemas.BifrostContext, memory *requestMemoryLease, ours bool) failureAction {
	if failure == nil || memory != nil && memory.responseFailed.Load() || providerRan(failure, ours) {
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

// providerRan reports a failed call that the provider ran, so that no other
// follows it: one whose answer the gateway cannot read, and one with our
// credential that reported usage, which the request pays. With the customer's
// credential usage tells no more than a lost connection does: Claude and Gemini
// report the prompt's before they write anything, and OpenAI reports none until
// a reply ends.
func providerRan(failure *schemas.BifrostError, ours bool) bool {
	return !requestNotSent(failure) && (ours && failure.ExtraFields.BilledUsage != nil || outcome.Of(failure) == outcome.InvalidResponse)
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
