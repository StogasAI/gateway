package stogashttp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/core/network"
	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/chutese2ee"
	"github.com/maximhq/bifrost/transports/stogas/providerio"
	"github.com/valyala/fasthttp"
)

// testRun binds one pair whose provider request is ready.
func testRun(server *Server, ctx *requestContext, request *schemas.BifrostContext, state *stogas.State, cancel context.CancelFunc) *providerRun {
	pair := &providerPair{Pair: state.Pair, ctx: schemas.NewBifrostContext(request, schemas.NoDeadline), request: &schemas.BifrostRequest{}}
	return &providerRun{server: server, client: ctx, request: request, state: state, cancel: cancel, pair: pair, attempted: pair}
}

func TestFailureActionFor(t *testing.T) {
	failure := func(status int, code string) *schemas.BifrostError {
		failure := &schemas.BifrostError{Error: &schemas.ErrorField{Message: "provider failure"}}
		if status != 0 {
			failure.StatusCode = schemas.Ptr(status)
		}
		if code != "" {
			failure.Error.Code = schemas.Ptr(code)
		}
		return failure
	}
	ours := failure(http.StatusInternalServerError, "")
	ours.AllowFallbacks = schemas.Ptr(false)
	billed := failure(http.StatusServiceUnavailable, "")
	billed.ExtraFields.BilledUsage = &schemas.BifrostLLMUsage{PromptTokens: 3}
	cancelled := failure(0, "")
	cancelled.Type = schemas.Ptr(schemas.RequestCancelled)
	timedOut := failure(0, "")
	timedOut.Type = schemas.Ptr(schemas.RequestTimedOut)
	unreachable := failure(0, "")
	unreachable.Type = schemas.Ptr(schemas.ProviderConnectionFailed)
	unsent := failure(http.StatusBadGateway, "")
	unsent.Type = schemas.Ptr(schemas.ProviderConnectionFailed)
	unsent.Error.Error = &network.NotSentError{Err: errors.New("dial tcp: connection refused")}
	unsentTimeout := failure(http.StatusGatewayTimeout, "")
	unsentTimeout.Type, unsentTimeout.AllowFallbacks = schemas.Ptr(schemas.RequestTimedOut), schemas.Ptr(false)
	unsentTimeout.Error.Error = &network.NotSentError{Err: fasthttp.ErrTimeout}
	overloadRefusal := failure(http.StatusTooManyRequests, "")
	overloadRefusal.Error.Type = schemas.Ptr("overloaded_error")
	billedUnsent := failure(http.StatusBadGateway, "")
	billedUnsent.Type = schemas.Ptr(schemas.ProviderConnectionFailed)
	billedUnsent.Error.Error = &network.NotSentError{Err: errors.New("dial tcp: connection refused")}
	billedUnsent.ExtraFields.BilledUsage = &schemas.BifrostLLMUsage{PromptTokens: 3}
	answered := map[string]string{"content-type": "application/json"}
	failedResponse := &requestMemoryLease{}
	failedResponse.responseFailed.Store(true)
	for _, test := range []struct {
		name    string
		failure *schemas.BifrostError
		headers map[string]string
		memory  *requestMemoryLease
		want    failureAction
		// account marks a failure of the provider account, after which the next pair in routing
		// order follows. Every other failure sets the deployment's other pairs back.
		account bool
	}{
		{name: "rate limit", failure: failure(http.StatusTooManyRequests, ""), want: retryPair, account: true},
		{name: "conflict", failure: failure(http.StatusConflict, ""), want: retryPair},
		{name: "overload that a 429 refuses", failure: overloadRefusal, want: retryPair},
		{name: "never sent", failure: unsent, want: retryPair},
		{name: "write timeout", failure: unsentTimeout, want: retryPair},
		{name: "failure before the call", failure: failure(0, ""), want: retryPair},
		// The provider may have run these, and another call follows.
		{name: "server error", failure: failure(http.StatusInternalServerError, ""), want: retryPair},
		{name: "unavailable", failure: failure(http.StatusServiceUnavailable, ""), want: retryPair},
		{name: "overloaded", failure: failure(529, ""), want: retryPair},
		{name: "request timeout", failure: failure(http.StatusRequestTimeout, ""), want: retryPair},
		{name: "timeout", failure: timedOut, want: retryPair},
		{name: "connection", failure: unreachable, want: retryPair},
		{name: "provider asks to retry a server error", failure: failure(http.StatusInternalServerError, ""), headers: map[string]string{"x-should-retry": "true"}, want: retryPair},
		{name: "provider refuses a retry of a server error", failure: failure(http.StatusInternalServerError, ""), headers: map[string]string{"x-should-retry": "false"}, want: nextPair},
		// The provider answered these, so it ran the request.
		{name: "invalid response", failure: failure(http.StatusBadGateway, "upstream_protocol_error"), want: stopRun},
		{name: "answer that core cannot read", failure: failure(0, ""), headers: answered, want: stopRun},
		{name: "quota", failure: failure(http.StatusTooManyRequests, "insufficient_quota"), want: nextPair, account: true},
		{name: "authentication", failure: failure(http.StatusUnauthorized, ""), want: nextPair, account: true},
		{name: "permission", failure: failure(http.StatusForbidden, ""), want: nextPair, account: true},
		{name: "deployment gone", failure: failure(http.StatusNotFound, ""), want: nextPair},
		{name: "model retired", failure: failure(http.StatusGone, ""), want: nextPair},
		{name: "model decommissioned", failure: failure(http.StatusBadRequest, "model_decommissioned"), want: nextPair},
		{name: "invalid request", failure: failure(http.StatusBadRequest, ""), want: nextPair},
		// A refusal that no rule names reads as a provider error, which a retry or a fallback follows.
		{name: "refusal with a status that no rule names", failure: failure(http.StatusTeapot, "new_provider_error"), want: retryPair},
		{name: "workspace that refuses the deployment's inference geo", failure: anthropicRefusal(http.StatusBadRequest, "inference_geo 'global' is not allowed for this workspace. Allowed values: ['us']"), headers: map[string]string{"x-should-retry": "false"}, want: nextPair, account: true},
		{name: "account spend limit", failure: anthropicRefusal(http.StatusBadRequest, "You have reached your specified workspace API usage limits. You will regain access on 2026-12-01 at 00:00 UTC."), want: nextPair, account: true},
		{name: "spend cap", failure: anthropicRefusal(http.StatusTooManyRequests, "You have reached your API usage limits: your organization has crossed its monthly API usage threshold."), want: nextPair, account: true},
		{name: "context length", failure: failure(http.StatusBadRequest, "context_length_exceeded"), want: nextPair},
		{name: "prompt longer than the deployment's window", failure: anthropicRefusal(http.StatusBadRequest, "prompt is too long: 215000 tokens > 200000 maximum"), want: nextPair},
		{name: "body larger than the provider takes", failure: failure(http.StatusRequestEntityTooLarge, ""), want: nextPair},
		{name: "image the provider cannot read", failure: failure(http.StatusBadRequest, "image_too_large"), want: nextPair},
		// Google's refusals of a URL that it cannot fetch share their statuses with a deployment that is
		// gone and a model that needs allowlisting (capture google-cloud/generate-content-files).
		{name: "URL whose page Google cannot find", failure: googleRefusal(http.StatusNotFound, "NOT_FOUND", "Cannot fetch content from the provided URL. The URL could not be found. Please double-check the URL for any errors."), want: nextPair},
		{name: "URL whose site does not answer Google", failure: googleRefusal(http.StatusBadRequest, "FAILED_PRECONDITION", "Cannot fetch content from the provided URL. The website is unavailable or did not respond. Please try again later or use a different URL."), want: nextPair},
		{name: "server of Chutes that timed out", failure: testBifrostError(http.StatusBadRequest, "An error occurred in model serving, error message is: [grammar validation or compilation failed: sandbox grammar compile timed out]", "invalid_request_error", "invalid_parameter_error"), want: retryPair},
		{name: "model that Google allows only on request", failure: googleRefusal(http.StatusBadRequest, "FAILED_PRECONDITION", ""), want: nextPair, account: true},
		{name: "content filter", failure: failure(http.StatusBadRequest, "content_filter"), want: nextPair},
		{name: "cancelled", failure: cancelled, want: stopRun},
		{name: "our failure", failure: ours, want: stopRun},
		{name: "billed usage", failure: billed, want: stopRun},
		{name: "billed usage before a call that never reached its provider", failure: billedUnsent, want: stopRun},
		{name: "response memory", failure: failure(http.StatusServiceUnavailable, ""), memory: failedResponse, want: stopRun},
		{name: "provider asks for a retry", failure: failure(http.StatusBadRequest, ""), headers: map[string]string{"x-should-retry": "true"}, want: retryPair},
		{name: "provider refuses a retry", failure: failure(http.StatusTooManyRequests, ""), headers: map[string]string{"X-Should-Retry": "false"}, want: nextPair, account: true},
		{name: "provider refuses a retry of a credential", failure: failure(http.StatusUnauthorized, ""), headers: map[string]string{"x-should-retry": "false"}, want: nextPair, account: true},
		{name: "provider asks to retry billed usage", failure: billed, headers: map[string]string{"x-should-retry": "true"}, want: stopRun},
		{name: "provider asks to retry our failure", failure: ours, headers: map[string]string{"x-should-retry": "true"}, want: stopRun},
	} {
		if got := failureActionFor(test.failure, retryAfterContext(test.headers), test.memory); got != test.want {
			t.Errorf("%s: action = %d, want %d", test.name, got, test.want)
		}
		if got := failureCause(test.failure); (got == catalog.AccountFailure) != test.account {
			t.Errorf("%s: cause = %d, want the account's: %v", test.name, got, test.account)
		}
	}
	// Billing's refusal of a pair before its call rules out the pair alone, as does history of
	// another provider account, and any other local failure the deployment.
	if localCause(billingFailure{errors.New("credential spend limit")}) != catalog.AccountFailure ||
		localCause(catalog.OtherAccountError{}) != catalog.AccountFailure ||
		localCause(errors.New("the adapter cannot convert the request")) != catalog.DeploymentFailure {
		t.Fatal("local failures have the wrong cause")
	}
}

// A call that never reached its provider leaves the request safe to send
// again, even when core reports it as a timeout. One that the provider ran, or
// ran part of, does not.
func TestProviderRan(t *testing.T) {
	failure := func(status int) *schemas.BifrostError {
		return &schemas.BifrostError{StatusCode: schemas.Ptr(status), Error: &schemas.ErrorField{Message: "provider failure"}}
	}
	unsentTimeout := failure(http.StatusGatewayTimeout)
	unsentTimeout.Type = schemas.Ptr(schemas.RequestTimedOut)
	unsentTimeout.Error.Error = &network.NotSentError{Err: context.DeadlineExceeded}
	billedRefusal := failure(http.StatusTooManyRequests)
	billedRefusal.ExtraFields.BilledUsage = &schemas.BifrostLLMUsage{PromptTokens: 3}
	billedUnsent := failure(http.StatusBadGateway)
	billedUnsent.Error.Error = &network.NotSentError{Err: errors.New("write: broken pipe")}
	billedUnsent.ExtraFields.BilledUsage = &schemas.BifrostLLMUsage{PromptTokens: 3}
	noStatus := &schemas.BifrostError{Error: &schemas.ErrorField{Message: "provider failure"}}
	for _, test := range []struct {
		name    string
		failure *schemas.BifrostError
		headers map[string]string
		want    bool
	}{
		{"a timeout that never reached the provider", unsentTimeout, nil, false},
		{"a refusal", failure(http.StatusTooManyRequests), nil, false},
		{"an invalid request", failure(http.StatusBadRequest), nil, false},
		{"a server error", failure(http.StatusInternalServerError), nil, false},
		{"a refusal after billed usage", billedRefusal, nil, true},
		{"billed usage before a call that never reached the provider", billedUnsent, nil, true},
		{"an answer that core cannot read", noStatus, map[string]string{"content-type": "application/json"}, true},
		{"a failure before the call", noStatus, nil, false},
	} {
		attempt := retryAfterContext(test.headers)
		if got := providerRan(test.failure, attempt); got != test.want {
			t.Errorf("%s: providerRan = %v, want %v", test.name, got, test.want)
		}
	}
}

// A caller that stops waiting marks the request as one that a provider may
// have run only while a call is in flight, since a call that has not started
// then never does.
func TestStoppedWaitMarksOnlyACallInFlight(t *testing.T) {
	for _, test := range []struct {
		name string
		rate time.Duration // how long the call waits for its rate
		ran  bool
	}{
		{name: "a call in flight", ran: true},
		// The deadline also ends the wait for the rate, so the run can see
		// either that the caller stopped waiting or that the call never started.
		{name: "a call that waits for its rate", rate: time.Minute},
	} {
		synctest.Test(t, func(t *testing.T) {
			ctx := &requestContext{writer: &testResponseWriter{httptest.NewRecorder()}, request: httptest.NewRequest(http.MethodPost, "/v1/responses", nil)}
			ctx.responseWait = newResponseDeadline(time.Now(), time.Second)
			defer ctx.responseWait.stop()
			request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
			defer cancel()
			state := &stogas.State{Pair: stogas.Pair{Resolution: testResolution(), Authorization: &billing.Authorization{StartAt: time.Now().Add(test.rate)}}}
			release := make(chan struct{})
			_, pending := runProvider(ctx, testRun(nil, ctx, request, state, cancel), func(*schemas.BifrostContext, *schemas.BifrostRequest) (string, *schemas.BifrostError) {
				<-release
				return "", nil
			}, false)
			if ctx.providerRan.Load() != test.ran || test.ran && pending == nil {
				t.Fatalf("%s: pending = %v, provider ran = %v", test.name, pending != nil, ctx.providerRan.Load())
			}
			close(release)
			cancel()
			if pending != nil {
				<-pending
			}
		})
	}
}

// anthropicRefusal is an Anthropic error that only its message ties to the key's account.
func anthropicRefusal(status int, message string) *schemas.BifrostError {
	errorType := "invalid_request_error"
	if status == http.StatusTooManyRequests {
		errorType = "rate_limit_error"
	}
	return &schemas.BifrostError{StatusCode: schemas.Ptr(status), Error: &schemas.ErrorField{Type: schemas.Ptr(errorType), Message: message}}
}

// googleRefusal is a refusal in Google's error format as core reads it: its status as the type and
// its code as the code.
func googleRefusal(status int, googleStatus, message string) *schemas.BifrostError {
	return &schemas.BifrostError{StatusCode: schemas.Ptr(status), Error: &schemas.ErrorField{Type: schemas.Ptr(googleStatus), Code: schemas.Ptr(strconv.Itoa(status)), Message: message}}
}

func retryAfterContext(headers map[string]string) *schemas.BifrostContext {
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	if headers != nil {
		ctx.SetValue(schemas.BifrostContextKeyProviderResponseHeaders, headers)
	}
	return ctx
}

func TestRetryWaitBacksOffAndHonorsRetryAfter(t *testing.T) {
	for _, test := range []struct {
		name     string
		retries  int
		headers  map[string]string
		min, max time.Duration
		refused  bool // no retry takes the wait
	}{
		{name: "first retry", min: 375 * time.Millisecond, max: 500 * time.Millisecond},
		{name: "third retry", retries: 2, min: 1500 * time.Millisecond, max: 2 * time.Second},
		{name: "longest backoff", retries: 10, min: 6 * time.Second, max: retryMaxWait},
		{name: "provider asks for longer", headers: map[string]string{"Retry-After": "3"}, min: 3 * time.Second, max: 4 * time.Second},
		{name: "provider asks for less", retries: 2, headers: map[string]string{"retry-after-ms": "10"}, min: 1500 * time.Millisecond, max: 2 * time.Second},
		{name: "provider asks for nearly the limit", headers: map[string]string{"retry-after-ms": "7500"}, min: 7500 * time.Millisecond, max: 8500 * time.Millisecond},
		// The limit is spread too, or every call that got it would retry at once.
		{name: "provider asks for the limit", headers: map[string]string{"Retry-After": "8"}, min: retryMaxWait, max: retryMaxWait + time.Second},
		{name: "provider asks just past the limit", headers: map[string]string{"retry-after-ms": "8001"}, min: 8001 * time.Millisecond, max: 8001 * time.Millisecond, refused: true},
		{name: "provider asks past the limit", headers: map[string]string{"Retry-After": "30"}, min: 30 * time.Second, max: 30 * time.Second, refused: true},
		{name: "provider asks for too long to represent", headers: map[string]string{"Retry-After": "1e300"}, min: math.MaxInt64, max: math.MaxInt64, refused: true},
	} {
		ctx := retryAfterContext(test.headers)
		least, most := time.Duration(math.MaxInt64), time.Duration(0)
		for request := range 100 {
			seed := fmt.Sprintf("req_%d/1", request)
			wait, retried := retryWait(seed, test.retries, ctx)
			if wait < test.min || wait > test.max || retried == test.refused {
				t.Fatalf("%s: wait = %s retried = %v, want %s to %s", test.name, wait, retried, test.min, test.max)
			}
			// A request's record repeats each wait that it took.
			if again, _ := retryWait(seed, test.retries, ctx); again != wait {
				t.Fatalf("%s: %s waited %s and then %s", test.name, seed, wait, again)
			}
			least, most = min(least, wait), max(most, wait)
		}
		// The waits of requests that failed together spread over the range.
		if test.max > test.min && most-least < (test.max-test.min)*3/4 {
			t.Fatalf("%s: waits from %s to %s, not spread over %s to %s", test.name, least, most, test.min, test.max)
		}
	}
}

func TestProviderRetryAfter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, test := range []struct {
			name    string
			headers map[string]string
			want    time.Duration
			ok      bool
		}{
			{name: "milliseconds", headers: map[string]string{"retry-after-ms": "1500.5"}, want: 1500500 * time.Microsecond, ok: true},
			{name: "milliseconds first", headers: map[string]string{"Retry-After-Ms": "250", "Retry-After": "9"}, want: 250 * time.Millisecond, ok: true},
			{name: "invalid milliseconds", headers: map[string]string{"retry-after-ms": "soon", "retry-after": "2.5"}, want: 2500 * time.Millisecond, ok: true},
			{name: "date", headers: map[string]string{"Retry-After": time.Now().Add(5 * time.Second).UTC().Format(http.TimeFormat)}, want: 5 * time.Second, ok: true},
			{name: "past date", headers: map[string]string{"Retry-After": time.Now().Add(-time.Minute).UTC().Format(http.TimeFormat)}, ok: true},
			{name: "huge", headers: map[string]string{"Retry-After": "1e300"}, want: math.MaxInt64, ok: true},
			{name: "infinite", headers: map[string]string{"Retry-After": "Inf"}, want: math.MaxInt64, ok: true},
			{name: "negative", headers: map[string]string{"Retry-After": "-1"}},
			{name: "not a number", headers: map[string]string{"Retry-After": "NaN"}},
			{name: "words", headers: map[string]string{"Retry-After": "soon"}},
			{name: "absent"},
		} {
			wait, ok := providerRetryAfter(retryAfterContext(test.headers))
			if wait != test.want || ok != test.ok {
				t.Errorf("%s: wait = %s, %t, want %s, %t", test.name, wait, ok, test.want, test.ok)
			}
		}
	})
}

func TestSpreadRetryAfterRoundsUpAndSpreads(t *testing.T) {
	for wait, want := range map[time.Duration][]string{
		0:                                {"1", "2"},
		time.Nanosecond:                  {"1", "2"},
		time.Second:                      {"1", "2"},
		time.Second + time.Millisecond:   {"2", "3"},
		59 * time.Second:                 {"59", "60"},
		59*time.Second + time.Nanosecond: {"60"},
		90*time.Second + time.Nanosecond: {"91"},
		time.Duration(math.MaxInt64):     {"9223372037"},
	} {
		seen := map[string]bool{}
		// Each value of a spread is missed by all 64 draws with chance 2⁻⁶⁴.
		for range 64 {
			seen[spreadRetryAfter(wait)] = true
		}
		if !maps.Equal(seen, map[string]bool{want[0]: true, want[len(want)-1]: true}) {
			t.Errorf("spreadRetryAfter(%s) = %v, want %v", wait, seen, want)
		}
	}
}

func TestResponseDeadlineGivesEachCallAnIdleWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		wait := newResponseDeadline(time.Now(), time.Minute)
		defer wait.stop()
		if !startCall(wait, 10*time.Second) || wait.remaining() != 10*time.Second {
			t.Fatalf("first call window = %s", wait.remaining())
		}
		time.Sleep(8 * time.Second)
		// A fallback's policy can set another idle window, which output renews.
		if !startCall(wait, 20*time.Second) || wait.remaining() != 20*time.Second {
			t.Fatalf("fallback window = %s", wait.remaining())
		}
		time.Sleep(15 * time.Second)
		wait.observe(time.Now())
		if wait.remaining() != 20*time.Second {
			t.Fatalf("renewed fallback window = %s", wait.remaining())
		}
		time.Sleep(25 * time.Second)
		if !wait.timedOut() {
			t.Fatal("a silent call outlived its idle window")
		}
		wait = newResponseDeadline(time.Now(), time.Minute)
		for range 6 {
			time.Sleep(9 * time.Second)
			if !startCall(wait, 10*time.Second) {
				t.Fatal("a call within the total deadline did not start")
			}
		}
		if wait.remaining() != 6*time.Second {
			t.Fatalf("window past the total deadline = %s", wait.remaining())
		}
		time.Sleep(6 * time.Second)
		synctest.Wait()
		if !wait.timedOut() || startCall(wait, 10*time.Second) {
			t.Fatal("a call started after the total deadline")
		}
		wait = newResponseDeadline(time.Now(), time.Minute)
		wait.stop()
		if startCall(wait, 10*time.Second) || wait.timedOut() || wait.remaining() != 0 {
			t.Fatal("a caller that left became a timeout or kept a window")
		}
	})
}

// startCall gives a call with our credential its output idle window.
func startCall(wait *responseDeadline, idle time.Duration) bool {
	started, _ := wait.startOutput(idle, false)
	return started
}

// A call with the customer's own credential limits itself: the caller waits
// within the total deadline until the call's first output starts its idle
// window. A window that reaches the total deadline limits nothing.
func TestResponseDeadlineLetsAStoppingCallLimitItself(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		wait := newResponseDeadline(time.Now(), time.Minute)
		defer wait.stop()
		if started, limited := wait.startOutput(10*time.Second, true); !started || !limited || wait.remaining() != time.Minute {
			t.Fatalf("stopping call: started %v, limited %v, remaining %s", started, limited, wait.remaining())
		}
		time.Sleep(15 * time.Second)
		synctest.Wait()
		if wait.timedOut() {
			t.Fatal("a limited call's silence timed the caller out")
		}
		wait.observe(time.Now())
		if wait.remaining() != 10*time.Second {
			t.Fatalf("window after the first output = %s", wait.remaining())
		}
		time.Sleep(10 * time.Second)
		synctest.Wait()
		if !wait.timedOut() {
			t.Fatal("silence after the first output did not time the caller out")
		}

		wait = newResponseDeadline(time.Now(), time.Minute)
		defer wait.stop()
		wait.startOutput(10*time.Second, true)
		time.Sleep(15 * time.Second)
		wait.endOutput()
		if started, limited := wait.startOutput(10*time.Second, false); !started || limited || wait.remaining() != 10*time.Second {
			t.Fatalf("the call after a stopped one: started %v, limited %v, remaining %s", started, limited, wait.remaining())
		}
		wait.endOutput()
		time.Sleep(40 * time.Second)
		if started, limited := wait.startOutput(10*time.Second, true); !started || limited || wait.remaining() != 5*time.Second {
			t.Fatalf("a window past the total deadline: started %v, limited %v, remaining %s", started, limited, wait.remaining())
		}
	})
}

func TestProviderPanicReachesTheOwner(t *testing.T) {
	ctx := &requestContext{writer: &sessionResponse{}, request: httptest.NewRequest(http.MethodPost, "/v1/responses", nil)}
	request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	defer cancel()
	run := testRun(&Server{}, ctx, request, &stogas.State{Pair: stogas.Pair{Resolution: testResolution()}}, cancel)
	calls := 0
	result, pending := runProvider(ctx, run, func(*schemas.BifrostContext, *schemas.BifrostRequest) (string, *schemas.BifrostError) {
		calls++
		panic(http.ErrAbortHandler)
	}, false)
	if pending != nil || result.panic != http.ErrAbortHandler || calls != 1 {
		t.Fatalf("panic = %v, calls = %d", result.panic, calls)
	}
	if result.failure == nil || *result.failure.StatusCode != http.StatusInternalServerError || failureActionFor(result.failure, result.ctx, nil) != stopRun {
		t.Fatal("a provider panic can start another call")
	}
}

// Every combination of failure, retry budget, wait and remaining time takes
// the step that the retry rules state, and asks for a wait only to retry.
func TestNextStepCoversEveryCombination(t *testing.T) {
	waits := []time.Duration{0, retryInitialWait, retryMaxWait, retryMaxWait + time.Second, time.Hour}
	remaining := []time.Duration{0, retryInitialWait, retryMaxWait, retryMaxWait + time.Second, time.Hour}
	for _, action := range []failureAction{stopRun, nextPair, retryPair} {
		for retries := 0; retries <= 3; retries++ {
			for used := 0; used <= retries+1; used++ {
				for _, wait := range waits {
					for _, left := range remaining {
						for choice := range 4 {
							hasNext, taken := choice&1 != 0, choice&2 != 0
							asked := false
							step, got := nextStep(action, used, retries, func() (time.Duration, bool) { asked = true; return wait, taken }, left, hasNext)
							retry := action == retryPair && used < retries && taken && wait < left
							want := stepStop
							switch {
							case retry:
								want = stepRetry
							case action != stopRun && hasNext:
								want = stepAdvance
							}
							if step != want {
								t.Fatalf("action=%d used=%d/%d wait=%s taken=%v left=%s next=%v: step %d, want %d", action, used, retries, wait, taken, left, hasNext, step, want)
							}
							if (step == stepRetry) != (got > 0 || wait == 0 && retry) || step != stepRetry && got != 0 {
								t.Fatalf("step %d returned wait %s", step, got)
							}
							// The wait is worked out only when a retry is possible.
							if asked != (action == retryPair && used < retries) {
								t.Fatalf("wait asked=%v for action=%d used=%d/%d", asked, action, used, retries)
							}
						}
					}
				}
			}
		}
	}
}

// A run over a plan of up to three pairs, each with its own retries, never
// calls a pair more than once plus its retries, never uses more pairs than the
// plan holds, never retries past the caller's wait, and ends at a final failure.
func TestRunStepsStayWithinThePlan(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 7))
	actions := []failureAction{stopRun, nextPair, retryPair}
	for trial := range 20000 {
		pairs := 1 + rng.IntN(3)
		budgets := make([]int, pairs)
		for i := range budgets {
			budgets[i] = rng.IntN(4)
		}
		left := time.Duration(rng.IntN(40)) * time.Second
		pair, used, calls := 0, 0, make([]int, pairs)
		for {
			calls[pair]++
			action := actions[rng.IntN(len(actions))]
			wait := time.Duration(rng.IntN(12)) * time.Second
			step, slept := nextStep(action, used, budgets[pair], func() (time.Duration, bool) { return wait, wait <= retryMaxWait }, left, pair+1 < pairs)
			if step == stepRetry {
				if action != retryPair || slept > retryMaxWait || slept >= left {
					t.Fatalf("trial %d: retried after action %d with wait %s of %s", trial, action, slept, left)
				}
				used++
				left -= slept
				continue
			}
			if action == stopRun && step != stepStop {
				t.Fatalf("trial %d: a final failure did not end the run", trial)
			}
			if step == stepStop {
				break
			}
			pair, used = pair+1, 0
		}
		for i, count := range calls {
			if count > 1+budgets[i] {
				t.Fatalf("trial %d: pair %d called %d times with %d retries", trial, i, count, budgets[i])
			}
		}
	}
}

// waitRefusal is a billing refusal that ends after wait.
type waitRefusal struct {
	*billing.RequestError
	wait time.Duration
}

func (e waitRefusal) Unwrap() error             { return e.RequestError }
func (e waitRefusal) RetryAfter() time.Duration { return e.wait }

// When no pair serves a request, the caller gets the failure that ended the
// run, else the first failure, unless a later one passes sooner by waiting. A
// pair counts with its latest failure, and a model that is gone yields to any
// other failure.
func TestRunReportsTheFailureThatPassesSoonest(t *testing.T) {
	type failure struct {
		pair    int
		status  int
		code    string
		headers map[string]string
		after   time.Duration // since the previous failure
		local   error         // a failure before a provider call
		unsent  bool          // the provider failure came before the call was sent
		notSent bool          // the call failed before the provider received the request
		billed  bool          // the provider ran part of the request before it failed
	}
	wait := func(seconds string) map[string]string { return map[string]string{"retry-after": seconds} }
	noRetry := map[string]string{"x-should-retry": "false"}
	for _, test := range []struct {
		name        string
		failures    []failure
		status      int
		code        string
		retryAfter  []string // the values that Retry-After can take; none when empty
		shouldRetry string
		gateway     bool // the request records the answer as its gateway error
		// alone marks an answer that lists no failures, though more than one
		// pair failed, and shared one that keeps the code that every pair
		// failed with.
		alone, shared bool
	}{
		{name: "a wait passes a credential failure", failures: []failure{{status: 429, headers: wait("30")}, {pair: 1, status: 401}},
			status: 429, code: "upstream_rate_limit_error", retryAfter: []string{"30", "31"}},
		{name: "a later wait passes an earlier credential failure", failures: []failure{{status: 401}, {pair: 1, status: 429, headers: wait("30")}},
			status: 429, code: "upstream_rate_limit_error", retryAfter: []string{"30", "31"}},
		{name: "an overload refusal passes a retired model", failures: []failure{{status: 429, code: "overloaded_error"}, {pair: 1, status: 410}}, status: 429},
		{name: "an unreachable provider passes a missing deployment", failures: []failure{{status: 502, notSent: true}, {pair: 1, status: 404}},
			status: 503, code: "upstream_unreachable"},
		{name: "an unreachable provider passes before a long wait", failures: []failure{{status: 502, notSent: true}, {pair: 1, status: 429, headers: wait("30")}},
			status: 503, code: "upstream_unreachable"},
		// A call that the provider may have run answers as the provider did, and
		// the caller's retry can
		// pass it, so it yields to no failure that only another pair avoids.
		{name: "a dropped connection", failures: []failure{{status: 404}, {pair: 1, code: schemas.ProviderConnectionFailed}}, status: 502},
		{name: "a server error", failures: []failure{{status: 401}, {pair: 1, status: 500}}, status: 500},
		{name: "a server error first", failures: []failure{{status: 500}, {pair: 1, status: 401}}, status: 500},
		{name: "a server error after a wait", failures: []failure{{status: 429, headers: wait("30")}, {pair: 1, status: 500}}, status: 500},
		{name: "a timeout", failures: []failure{{status: 401}, {pair: 1, status: 504}}, status: 504},
		{name: "an overload with its wait", failures: []failure{{status: 429, headers: wait("2")}, {pair: 1, status: 529, headers: wait("30")}},
			status: 429, code: "upstream_rate_limit_error", retryAfter: []string{"2", "3"}},
		{name: "an overload alone", failures: []failure{{status: 529, headers: wait("30")}}, status: 529, retryAfter: []string{"30", "31"}},
		{name: "an overload after billed usage ends the run", failures: []failure{{status: 529, billed: true}},
			status: 502, code: "upstream_outcome_unknown", shouldRetry: "false"},
		{name: "a refusal after billed usage ends the run", failures: []failure{{status: 429, headers: wait("2"), billed: true}},
			status: 429, code: "upstream_rate_limit_error", retryAfter: []string{"2", "3"}, shouldRetry: "false"},
		{name: "the shorter wait", failures: []failure{{status: 429, headers: wait("30")}, {pair: 1, status: 429, headers: wait("2")}},
			status: 429, code: "upstream_rate_limit_error", retryAfter: []string{"2", "3"}, shared: true},
		{name: "time on later pairs shortens the wait", failures: []failure{{status: 429, headers: wait("20")}, {pair: 1, status: 401, after: 8 * time.Second}},
			status: 429, code: "upstream_rate_limit_error", retryAfter: []string{"12", "13"}},
		{name: "a wait that ended passes now", failures: []failure{{status: 429, headers: wait("2")}, {pair: 1, status: 401, after: 5 * time.Second}},
			status: 429, code: "upstream_rate_limit_error"},
		{name: "the first of two credential failures", failures: []failure{{status: 401}, {pair: 1, status: 403}},
			status: 424, code: "upstream_authentication_failed", shouldRetry: "false"},
		{name: "a missing deployment yields", failures: []failure{{status: 404}, {pair: 1, status: 401}},
			status: 424, code: "upstream_authentication_failed", shouldRetry: "false"},
		{name: "a retired model yields", failures: []failure{{status: 410}, {pair: 1, status: 403}},
			status: 424, code: "upstream_access_denied", shouldRetry: "false"},
		{name: "every deployment gone", failures: []failure{{status: 404}, {pair: 1, status: 410}}, status: 404, shouldRetry: "false"},
		{name: "every window too small for one code", failures: []failure{{status: 400, code: "context_length_exceeded"}, {pair: 1, status: 400, code: "context_length_exceeded"}},
			status: 400, code: "context_length_exceeded", shouldRetry: "false", shared: true},
		{name: "the shorter wait first", failures: []failure{{status: 429, headers: wait("2")}, {pair: 1, status: 429, headers: wait("30")}},
			status: 429, code: "upstream_rate_limit_error", retryAfter: []string{"2", "3"}, shared: true},
		{name: "a gone model yields although its provider asks for a retry", failures: []failure{{status: 404, headers: map[string]string{"x-should-retry": "true"}}, {pair: 1, status: 401}},
			status: 424, code: "upstream_authentication_failed", shouldRetry: "false"},
		{name: "a later gone model yields although its provider asks for a retry", failures: []failure{{status: 401}, {pair: 1, status: 404, headers: map[string]string{"x-should-retry": "true"}}},
			status: 424, code: "upstream_authentication_failed", shouldRetry: "false"},
		{name: "a wait over a minute passes no other failure", failures: []failure{{status: 401}, {pair: 1, status: 429, headers: wait("300")}},
			status: 424, code: "upstream_authentication_failed", shouldRetry: "false"},
		// Another pair's refusal of the request does not end the run, so the caller gets the failure that a wait passes.
		{name: "a later pair's invalid request", failures: []failure{{status: 429, headers: wait("30")}, {pair: 1, status: 400}},
			status: 429, code: "upstream_rate_limit_error", retryAfter: []string{"30", "31"}},
		{name: "a later pair's content filter", failures: []failure{{status: 429, headers: wait("30")}, {pair: 1, status: 400, code: "content_filter"}},
			status: 429, code: "upstream_rate_limit_error", retryAfter: []string{"30", "31"}},
		{name: "every pair's content filter", failures: []failure{{status: 400, code: "content_filter"}, {pair: 1, status: 400}},
			status: 400, code: "content_filter", shouldRetry: "false"},
		{name: "every window too small", failures: []failure{{status: 400, code: "context_length_exceeded"}, {pair: 1, status: 413}},
			status: 400, code: "context_length_exceeded", shouldRetry: "false"},
		{name: "a pair's latest failure", failures: []failure{{status: 502, notSent: true}, {status: 429, headers: wait("30"), after: time.Second}, {pair: 1, status: 401}},
			status: 429, code: "upstream_rate_limit_error", retryAfter: []string{"30", "31"}},
		{name: "a provider that refuses retries", failures: []failure{{status: 429, headers: noRetry}, {pair: 1, status: 401}},
			status: 429, code: "upstream_rate_limit_error", shouldRetry: "false"},
		{name: "a wait over a minute", failures: []failure{{status: 429, headers: wait("300")}},
			status: 429, code: "upstream_rate_limit_error", retryAfter: []string{"300"}, shouldRetry: "false"},
		{name: "a provider that asks for a retry", failures: []failure{{status: 400, headers: map[string]string{"x-should-retry": "true"}}}, status: 400, shouldRetry: "true"},
		{name: "an unsent call's wait over a minute", failures: []failure{{status: 429, headers: wait("300"), unsent: true}},
			status: 429, code: "upstream_rate_limit_error", retryAfter: []string{"300"}, shouldRetry: "false"},
		{name: "a connection that never opened", failures: []failure{{unsent: true, notSent: true}},
			status: 503, code: "upstream_unreachable"},
		{name: "a refusal with a wait after a call", failures: []failure{{status: 401}, {pair: 1, local: billingFailure{waitRefusal{billing.ErrRateLimit, 300 * time.Millisecond}}}},
			status: 429, code: "rate_limit_exceeded", retryAfter: []string{"1", "2"}, gateway: true, alone: true},
		{name: "gateway capacity after a call", failures: []failure{{status: 401}, {pair: -1, local: errRequestMemoryCapacity}},
			status: 503, code: "gateway_capacity_exceeded", retryAfter: []string{"1", "2"}, gateway: true, alone: true},
		{name: "a refusal before a call keeps its place", failures: []failure{{local: billingFailure{billing.ErrInsufficientBalance}}, {pair: 1, status: 401}},
			status: 402, code: "insufficient_balance", gateway: true},
		{name: "the caller left", failures: []failure{{local: billingFailure{waitRefusal{billing.ErrRateLimit, time.Second}}}, {pair: 1, status: 401}, {pair: -1, local: context.Canceled}},
			status: 429, code: "rate_limit_exceeded", retryAfter: []string{"1", "2"}, alone: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := newTestRequest(t)
				run := &providerRun{client: ctx}
				for _, f := range test.failures {
					time.Sleep(f.after)
					if f.local != nil {
						run.local = f.local
						run.noteLocal(f.local, f.pair, localDeployment(f.pair))
						continue
					}
					failure := &schemas.BifrostError{Error: &schemas.ErrorField{Message: "provider failure"}}
					if f.status != 0 {
						failure.StatusCode = schemas.Ptr(f.status)
					}
					if f.code != "" {
						failure.Error.Code = schemas.Ptr(f.code)
					}
					attempt := retryAfterContext(f.headers)
					if f.notSent {
						failure.Error.Error = &network.NotSentError{Err: errors.New("dial tcp: connection refused")}
					}
					if f.unsent {
						run.local = &unsentCall{failure: failure, ctx: attempt, deployment: "deployment", provider: "openai"}
						run.noteLocal(run.local, f.pair, "deployment")
						continue
					}
					if f.billed {
						failure.ExtraFields.BilledUsage = &schemas.BifrostLLMUsage{PromptTokens: 3}
					}
					run.last, run.lastCtx = failure, attempt
					run.note(callFailure(run.state, failure, attempt, failureActionFor(failure, attempt, nil), f.pair, 1+f.pair, "deployment"))
				}
				if run.reportsLocal() != test.gateway {
					t.Fatalf("gateway error = %v", run.reportsLocal())
				}
				answer := run.response()
				(&Server{}).writeErrorResponse(ctx, run.failure())
				response := testResponse(ctx)
				body := map[string]map[string]any{}
				if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				code, _ := body["error"]["code"].(string)
				if response.Code != test.status || test.code != "" && code != test.code {
					t.Fatalf("answer = %d %q, want %d %q", response.Code, code, test.status, test.code)
				}
				if after := response.Header().Get("Retry-After"); after != "" && !slices.Contains(test.retryAfter, after) || after == "" && len(test.retryAfter) > 0 {
					t.Fatalf("Retry-After = %q, want one of %v", after, test.retryAfter)
				}
				if got := response.Header().Get("X-Should-Retry"); got != test.shouldRetry {
					t.Fatalf("X-Should-Retry = %q, want %q", got, test.shouldRetry)
				}
				// The caller gets the same status and waits, and every pair's
				// failure once more than one pair failed, under fallbacks_exhausted
				// unless every pair failed with one code.
				detail, _ := answer.payload["error"].(map[string]any)
				listed, want := 0, code
				if len(run.failures) > 1 && !test.alone {
					listed = len(run.failures)
					if !test.shared {
						want = "fallbacks_exhausted"
					}
				}
				failures, _ := detail["failures"].([]map[string]any)
				got, _ := detail["code"].(string)
				if answer.status != test.status || (answer.retryAfter == "") != (run.failure().retryAfter == "") || answer.final != run.failure().final ||
					got != want || len(failures) != listed {
					t.Fatalf("caller's answer = %d %v, want code %q with %d failures", answer.status, detail, want, listed)
				}
				for _, entry := range failures {
					if entry["deployment"] != "deployment" {
						t.Fatalf("a failure names no deployment: %v", entry)
					}
				}
			})
		})
	}
}

// localDeployment is the deployment of a pair that failed before its call; a
// failure of the request has none.
func localDeployment(pair int) string {
	if pair < 0 {
		return ""
	}
	return "deployment"
}

// The choice does not depend on how the failures arrive: against a reference
// that compares every pair's latest failure at once, the incremental choice
// picks the same failure.
func TestRunReportMatchesAReference(t *testing.T) {
	rng := rand.New(rand.NewPCG(11, 5))
	for trial := range 20000 {
		run := &providerRun{}
		var latest []*runFailure
		at := time.Unix(0, 0)
		for pair, count := 0, 1+rng.IntN(6); count > 0; count-- {
			if rng.IntN(3) == 0 {
				pair++
			}
			at = at.Add(time.Duration(rng.IntN(4)) * time.Second)
			f := &runFailure{pair: pair, at: at, passes: rng.IntN(2) == 0, gone: rng.IntN(3) == 0, ends: count == 1 && rng.IntN(4) == 0}
			if f.passes && rng.IntN(2) == 0 {
				f.until = at.Add(time.Duration(rng.IntN(6)) * time.Second)
			}
			if n := len(latest); n > 0 && latest[n-1].pair == pair {
				latest[n-1] = f
			} else {
				latest = append(latest, f)
			}
			run.note(f)
		}
		if got, want := run.reported(), referenceReport(latest); got != want {
			t.Fatalf("trial %d: reported %+v, want %+v", trial, *got, *want)
		}
	}
}

// referenceReport applies the rule to every pair's latest failure in order.
func referenceReport(failures []*runFailure) *runFailure {
	if last := failures[len(failures)-1]; last.ends {
		return last
	}
	var kept *runFailure
	for _, f := range failures {
		switch {
		case kept == nil:
			kept = f
		case f.gone != kept.gone:
			if kept.gone {
				kept = f
			}
		case f.passes && !kept.passes:
			kept = f
		case f.passes && kept.passes:
			// Each wait ends when it ends, or now if it already did.
			ready := func(g *runFailure) time.Time {
				if g.until.After(f.at) {
					return g.until
				}
				return f.at
			}
			if ready(f).Before(ready(kept)) {
				kept = f
			}
		}
	}
	return kept
}

// A call's output window ends with the call: until the next call starts, the
// caller waits within the total deadline.
func TestFailedCallEndsItsOutputWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		wait := newResponseDeadline(time.Now(), time.Minute)
		defer wait.stop()
		startCall(wait, 10*time.Second)
		time.Sleep(9900 * time.Millisecond)
		wait.endOutput()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if wait.timedOut() || wait.remaining() != 48100*time.Millisecond || !startCall(wait, 10*time.Second) {
			t.Fatalf("between calls: timed out %v, remaining %s", wait.timedOut(), wait.remaining())
		}
		// A window that ran out timed the caller out.
		time.Sleep(10 * time.Second)
		wait.endOutput()
		if !wait.timedOut() || startCall(wait, 10*time.Second) {
			t.Fatal("an expired window ended without a timeout")
		}
	})
}

// A provider call goes over a connection with the key exchange that the catalog states for the
// route of the deployment that the request was routed to. Claude Platform on AWS states a
// post-quantum hybrid and Bedrock states none, and one core provider runs both.
func TestProviderCallsTakeTheKeyExchangeOfTheirRoute(t *testing.T) {
	clients := providerio.Clients{PostQuantum: &fasthttp.Client{}, HybridOrP384: &fasthttp.Client{}}
	for _, test := range []struct {
		deployment, route string
		want              *fasthttp.Client
	}{
		{"aws-claude-fable-5-1-anthropic-hosted", "aws-claude-platform-messages", clients.PostQuantum},
		{"aws-claude-fable-5-1", "aws-bedrock-messages", clients.HybridOrP384},
	} {
		resolution := mustResolvedRequest(t, "/v1/chat/completions", `{"model":"`+test.deployment+`","messages":[{"role":"user","content":"Hi"}]}`)
		if resolution.Deployment.RouteID != test.route || resolution.CoreProvider() != catalog.ProviderAWS {
			t.Fatalf("%s resolved to route %s of %s", test.deployment, resolution.Deployment.RouteID, resolution.CoreProvider())
		}
		ctx := &requestContext{writer: &sessionResponse{}, request: httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)}
		request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
		run := testRun(&Server{}, ctx, request, &stogas.State{Pair: stogas.Pair{Resolution: resolution}}, cancel)
		result := <-startProviderCall(run, 0, func(attempt *schemas.BifrostContext, _ *schemas.BifrostRequest) (*fasthttp.Client, *schemas.BifrostError) {
			return clients.For(attempt), nil
		})
		cancel()
		if !result.called || result.response != test.want {
			t.Fatalf("%s: the call did not take the client of its route's key exchange", test.route)
		}
	}
	// A call that names no route requires a hybrid.
	if clients.For(t.Context()) != clients.PostQuantum {
		t.Fatal("a call without a route takes P-384")
	}
}

// A Chutes call goes to the chute of the deployment that the request was routed to, also when
// the catalog in effect names another one by the time the call starts.
func TestChutesCallsGoToTheRoutedChute(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusForbidden)
	}))
	defer upstream.Close()
	transport, err := chutese2ee.New(chutese2ee.Options{APIKey: "managed-key", APIBaseURL: upstream.URL, RequestTimeout: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	defer transport.Close()
	resolution := mustResolvedRequest(t, "/v1/chat/completions", `{"model":"provider:chutes qwen3.6-27b","messages":[{"role":"user","content":"Hi"}]}`)
	const routed = "0f9c1d2e-3b4a-4c5d-8e6f-7a8b9c0d1e2f"
	if resolution.Provider != catalog.ProviderChutes || resolution.Deployment.Upstream.ChuteID == "" || resolution.Deployment.Upstream.ChuteID == routed {
		t.Fatalf("resolution = %s %+v", resolution.Provider, resolution.Deployment.Upstream)
	}
	resolution.Deployment.Upstream.ChuteID = routed

	ctx := &requestContext{writer: &sessionResponse{}, request: httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)}
	request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	defer cancel()
	run := testRun(&Server{}, ctx, request, &stogas.State{Pair: stogas.Pair{Resolution: resolution}}, cancel)
	result := <-startProviderCall(run, 0, func(attempt *schemas.BifrostContext, _ *schemas.BifrostRequest) (int, *schemas.BifrostError) {
		call, reply := fasthttp.AcquireRequest(), fasthttp.AcquireResponse()
		defer fasthttp.ReleaseRequest(call)
		defer fasthttp.ReleaseResponse(reply)
		call.Header.SetMethod(http.MethodPost)
		call.Header.Set("Authorization", "Bearer managed-key")
		call.SetRequestURI(upstream.URL + "/v1/chat/completions")
		call.SetBodyString(`{"model":"` + resolution.Model + `"}`)
		if err := transport.DoRequestWithContext(attempt, call, reply); err != nil {
			t.Error(err)
		}
		return reply.StatusCode(), nil
	})
	if !result.called || result.response != http.StatusServiceUnavailable {
		t.Fatalf("called = %t, status = %d", result.called, result.response)
	}
	if chutes := transport.Diagnostics().Chutes; len(chutes) != 1 || chutes[0].ChuteID != routed {
		t.Fatalf("chutes = %+v", chutes)
	}
}
