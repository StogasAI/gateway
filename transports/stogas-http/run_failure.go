package stogashttp

import (
	"context"
	"errors"
	"maps"
	"strings"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
)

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
