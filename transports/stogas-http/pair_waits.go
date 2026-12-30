package stogashttp

import (
	"errors"
	"sync"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
)

// pairWaits remembers, on this gateway, each credential and deployment that a request passes over
// while another pair remains, instead of spending a call that will probably fail too:
//
//   - A provider asked callers to wait longer than a retry waits. Providers count refused calls
//     against the limit (OpenAI) or say that earlier retries fail (Anthropic).
//   - Its last calls failed, pairFailures in a row. After pairHold one request tries the pair, and
//     the others still pass over it until that call answers or pairHold ends again. Without that
//     one request, a provider that hangs would take every request that arrives until the first of
//     them fails.
//
// The request's last pair always gets its call, so the memory never fails a request by itself.
type pairWaits struct {
	mu      sync.Mutex
	waiting map[pairKey]pairWait
}

// pairKey names a pair for the requests of one organization, since the failures of one never move
// another's requests: by the customer's credential, or for our own by the organization.
type pairKey struct {
	owner, deployment string
	// waits are how long a request's policies wait for a call. A failure is remembered under the one
	// that the call passed, because it says nothing about a request that waits longer, and under none
	// when it counts for all of them.
	waits catalog.CallWaits
}

type pairWait struct {
	until    time.Time // until when requests pass over the pair
	failures int       // failed calls since the pair last answered
	answer   catalog.APIError
	// cause is that of the last failure: a rate limit is the account's, and a lack of capacity
	// the deployment's.
	cause catalog.FailureCause
}

const (
	// maxPairWaits bounds the memory. A full table records no new pair until a wait ends, which
	// costs only the calls that the table would have saved.
	maxPairWaits = 4096
	// pairFailures is how many calls in a row fail before requests pass over their pair. Where one
	// call in a hundred fails by chance, three in a row do so once in a million.
	pairFailures = 3
	// pairHold is how long requests then pass over it: one failing call in that time finds out that
	// the provider is back, and no request is late by more than the hold.
	pairHold = 30 * time.Second
)

// waitingPair is a pair that the plan passed over during its wait.
type waitingPair struct{ until time.Time }

func (w waitingPair) Error() string { return "earlier calls of the pair failed" }

func (w waitingPair) RetryAfter() time.Duration { return time.Until(w.until) }

func pairWaitKey(keyConfig *billing.KeyConfigSnapshot, provider schemas.ModelProvider, index int, deployment string, waits catalog.CallWaits) pairKey {
	owner := keyConfig.CustomerCredentialID(string(provider), index)
	if owner == "" && keyConfig != nil && keyConfig.Claims != nil {
		owner = keyConfig.Claims.OrganizationID
	}
	return pairKey{owner, deployment, waits}
}

// general is the key of the failures that count for every request, output that of the calls without
// output in the request's time, and start that of the streams whose model started later than its
// policies wait before a fallback.
func (key pairKey) general() pairKey { return pairKey{owner: key.owner, deployment: key.deployment} }

func (key pairKey) output() pairKey {
	key.waits.Start = 0
	return key
}

func (key pairKey) start() pairKey {
	key.waits.Output = 0
	return key
}

// fail records a failed call, and until when its provider asked callers to wait, if it did.
func (w *pairWaits) fail(key pairKey, asked time.Time, cause catalog.FailureCause, answer outcome.Answer) {
	if key.owner == "" {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now()
	wait, ok := w.waiting[key]
	if !ok && len(w.waiting) >= maxPairWaits {
		for other, recorded := range w.waiting {
			if !recorded.until.After(now) {
				delete(w.waiting, other)
			}
		}
		if len(w.waiting) >= maxPairWaits {
			return
		}
	}
	wait.failures++
	if !asked.IsZero() {
		wait.until = asked
	}
	if held := now.Add(pairHold); wait.failures >= pairFailures && held.After(wait.until) {
		wait.until = held
	}
	wait.cause = cause
	wait.answer = catalog.APIError{Code: answer.Code, StatusCode: answer.Status, Type: answer.Type,
		Message: answer.Message + " Earlier calls failed, so this request did not call it."}
	if w.waiting == nil {
		w.waiting = make(map[pairKey]pairWait)
	}
	w.waiting[key] = wait
}

// clear forgets the failures under a key, once a call of its pair did not fail so.
func (w *pairWaits) clear(key pairKey) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.waiting, key)
}

// refusal is the error of a pair that a request passes over, or nil, with the cause of the failure
// behind it. It answers as the provider's failure did, with what remains of the wait. The request
// that finds a wait over tries the pair for the others, which go on to pass over it.
func (w *pairWaits) refusal(key pairKey) (catalog.FailureCause, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := time.Now()
	keys := [...]pairKey{key.general(), key.output(), key.start()}
	for _, key := range keys {
		if wait := w.waiting[key]; wait.until.After(now) {
			return wait.cause, errors.Join(waitingPair{wait.until}, wait.answer)
		}
	}
	for _, key := range keys {
		if wait := w.waiting[key]; wait.failures >= pairFailures {
			wait.until = now.Add(pairHold)
			w.waiting[key] = wait
		}
	}
	return catalog.AccountFailure, nil
}

// remember records the bound pair's failed call for the requests after this one, unless the
// failure tells nothing about them: the provider refused what this request asks for, or its caller
// left.
func (r *providerRun) remember(failure *schemas.BifrostError) {
	ended := outcome.Of(failure)
	if !ended.Fault() && !ended.Account() && ended != outcome.ModelUnavailable && ended != outcome.ModelRetired {
		return
	}
	answer, key := ended.Answer(), r.pair.waits.general()
	switch own := outcome.Raised(failure); own {
	case nil:
	case stogas.ErrSlowStart:
		return // Its limit counted it (limitStream).
	case stogas.ErrOutputTimeout:
		answer, key = own.Answer, r.pair.waits.output()
	default:
		answer = own.Answer
	}
	var asked time.Time
	if wait := failureWait(answer.Status, failure); wait > retryMaxWait {
		asked = time.Now().Add(wait)
	}
	r.server.pairWaits.fail(key, asked, failureCause(failure), answer)
}

// silent counts the call that starts now against its pair if the caller's wait ends before its
// first output. It is nil for a later call that the request's total limit leaves less than the
// time its policies give a call, which then says nothing about the pair.
func (r *providerRun) silent(idle time.Duration) func() {
	if r.server == nil || r.attempts > 0 && idle > r.client.responseWait.remaining() {
		return nil
	}
	waits, key := &r.server.pairWaits, r.pair.waits.output()
	return func() { waits.fail(key, time.Time{}, catalog.DeploymentFailure, stogas.ErrOutputTimeout.Answer) }
}
