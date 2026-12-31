package stogashttp

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/chutese2ee"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/providerio"
	"github.com/valyala/fasthttp"
)

// testRun binds one pair whose provider request is ready.
func testRun(server *Server, ctx *requestContext, request *schemas.BifrostContext, state *stogas.State, cancel context.CancelFunc) *providerRun {
	pair := &providerPair{Pair: state.Pair, ctx: schemas.NewBifrostContext(request, schemas.NoDeadline), request: &schemas.BifrostRequest{}}
	if state.Resolution != nil {
		pair.screened, _ = state.KeepScreened()
	}
	return &providerRun{server: server, client: ctx, request: request, state: state, cancel: cancel, pair: pair, attempted: pair}
}

// unsentFailure is a call that ended this way before its provider received it.
func unsentFailure(ended outcome.Outcome) *schemas.BifrostError {
	failure := outcome.Raise(outcome.New(ended))
	failure.Error.Error = &providerutils.NotSentError{Err: failure.Error.Error}
	return failure
}

// billed is a failure whose call reported usage before it failed.
func billed(failure *schemas.BifrostError) *schemas.BifrostError {
	failure.ExtraFields.BilledUsage = &schemas.BifrostLLMUsage{PromptTokens: 3}
	return failure
}

// The calls used our credential. With the customer's own, reported usage ends nothing
// (TestReportedUsageEndsOnlyACallWithOurCredential).
func TestFailureActionFor(t *testing.T) {
	status := func(status int) *schemas.BifrostError { return providerAnswered(status, nil, `{}`) }
	named := func(status int, code string) *schemas.BifrostError {
		return providerAnswered(status, nil, `{"error":{"message":"provider failure","code":"`+code+`"}}`)
	}
	raised := func(ended outcome.Outcome) *schemas.BifrostError { return outcome.Raise(outcome.New(ended)) }
	asks := func(retry string) map[string]string { return map[string]string{"X-Should-Retry": retry} }
	failedResponse := &requestMemoryLease{}
	failedResponse.responseFailed.Store(true)
	const account, credential = catalog.AccountFailure, catalog.CredentialFailure
	for _, test := range []struct {
		name    string
		failure *schemas.BifrostError
		headers map[string]string
		memory  *requestMemoryLease
		want    failureAction
		// cause is the DeploymentFailure where a case names none.
		cause catalog.FailureCause
	}{
		{name: "rate limit", failure: status(429), want: retryPair, cause: account},
		{name: "conflict", failure: status(409), want: retryPair},
		{name: "overload that a 429 refuses", failure: named(429, "overloaded_error"), want: retryPair},
		{name: "never sent", failure: unsentFailure(outcome.ConnectionError), want: retryPair},
		{name: "write timeout", failure: unsentFailure(outcome.Timeout), want: retryPair},
		{name: "no instance of Chutes", failure: unsentFailure(outcome.ProviderUnavailable), want: retryPair},
		// The provider would reject the same credential again.
		{name: "rejected sign-in", failure: unsentFailure(outcome.AuthenticationError), want: nextPair, cause: credential},
		{name: "failure of ours before the call", failure: unsentFailure(outcome.Unknown), want: nextPair},
		// The provider may have run these, and another call follows.
		{name: "server error", failure: status(500), want: retryPair},
		{name: "unavailable", failure: status(503), want: retryPair},
		{name: "overloaded", failure: status(529), want: retryPair},
		{name: "request timeout", failure: status(408), want: retryPair},
		{name: "the provider's own timeout", failure: status(504), want: retryPair},
		{name: "timeout", failure: raised(outcome.Timeout), want: retryPair},
		{name: "lost connection", failure: raised(outcome.ConnectionError), want: retryPair},
		{name: "provider asks to retry a server error", failure: status(500), headers: asks("true"), want: retryPair},
		{name: "provider refuses a retry of a server error", failure: status(500), headers: asks("false"), want: nextPair},
		// The provider answered these, so it ran the request.
		{name: "answer that the gateway cannot read", failure: outcome.Raise(outcome.ErrInvalidAnswer), want: stopRun},
		{name: "answer over the size limit", failure: outcome.Raise(outcome.ErrLargeAnswer), want: stopRun},
		{name: "quota", failure: named(429, "insufficient_quota"), want: nextPair, cause: credential},
		{name: "authentication", failure: status(401), want: nextPair, cause: credential},
		{name: "permission", failure: status(403), want: nextPair, cause: account},
		{name: "deployment gone", failure: status(404), want: nextPair},
		{name: "model retired", failure: status(410), want: nextPair},
		{name: "invalid request", failure: status(400), want: nextPair},
		{name: "refusal that no rule names", failure: named(418, "new_provider_error"), want: nextPair},
		{name: "workspace that refuses the deployment's inference geo", failure: anthropicRefusal(400, "inference_geo 'global' is not allowed for this workspace. Allowed values: ['us']"), headers: asks("false"), want: nextPair, cause: account},
		{name: "account spend limit", failure: anthropicRefusal(400, "You have reached your specified workspace API usage limits. You will regain access on 2026-12-01 at 00:00 UTC."), want: nextPair, cause: credential},
		{name: "spend cap", failure: anthropicRefusal(429, "You have reached your API usage limits: your organization has crossed its monthly API usage threshold."), want: nextPair, cause: credential},
		{name: "context length", failure: named(400, "context_length_exceeded"), want: nextPair},
		{name: "prompt longer than the deployment's window", failure: anthropicRefusal(400, "prompt is too long: 215000 tokens > 200000 maximum"), want: nextPair},
		{name: "body larger than the provider takes", failure: status(413), want: nextPair},
		{name: "image the provider cannot read", failure: named(400, "image_too_large"), want: nextPair},
		{name: "content filter", failure: named(400, "content_filter"), want: nextPair},
		// Google's refusals of a URL that it cannot fetch share their statuses with a deployment that is
		// gone and a model that needs allowlisting (capture google-cloud/generate-content-files).
		{name: "URL whose page Google cannot find", failure: googleRefusal(404, "NOT_FOUND", "Cannot fetch content from the provided URL. The URL could not be found. Please double-check the URL for any errors."), want: nextPair},
		{name: "URL whose site does not answer Google", failure: googleRefusal(400, "FAILED_PRECONDITION", "Cannot fetch content from the provided URL. The website is unavailable or did not respond. Please try again later or use a different URL."), want: nextPair},
		{name: "model that Google allows only on request", failure: googleRefusal(400, "FAILED_PRECONDITION", "The model needs an allowlist."), want: nextPair, cause: account},
		{name: "server of Chutes that timed out", failure: named(400, "invalid_parameter_error"), want: nextPair},
		{name: "server of Chutes that timed out, in its words", failure: providerAnswered(400, nil,
			`{"error":{"message":"An error occurred in model serving, error message is: [grammar validation or compilation failed: sandbox grammar compile timed out]","code":"invalid_parameter_error"}}`), want: retryPair},
		// Another call answers nothing here.
		{name: "cancelled", failure: raised(outcome.Cancelled), want: stopRun},
		{name: "our failure", failure: raised(outcome.Unknown), want: stopRun},
		{name: "no room for the reply", failure: outcome.Raise(providerio.ErrCapacity), want: stopRun},
		{name: "response memory", failure: status(503), memory: failedResponse, want: stopRun},
		{name: "billed usage", failure: billed(status(503)), want: stopRun},
		{name: "billed usage before a call that never reached its provider", failure: billed(unsentFailure(outcome.ConnectionError)), want: stopRun},
		{name: "provider asks for a retry", failure: status(400), headers: asks("true"), want: retryPair},
		{name: "provider refuses a retry", failure: status(429), headers: asks("false"), want: nextPair, cause: account},
		{name: "provider refuses a retry of a credential", failure: status(401), headers: asks("false"), want: nextPair, cause: credential},
		{name: "provider asks to retry billed usage", failure: billed(status(503)), headers: asks("true"), want: stopRun},
		{name: "provider asks to retry our failure", failure: raised(outcome.Unknown), headers: asks("true"), want: stopRun},
	} {
		if got := failureActionFor(test.failure, answeredContext(test.headers), test.memory, true); got != test.want {
			t.Errorf("%s: action = %d, want %d", test.name, got, test.want)
		}
		if got, want := failureCause(test.failure), cmp.Or(test.cause, catalog.DeploymentFailure); got != want {
			t.Errorf("%s: cause = %d, want %d", test.name, got, want)
		}
	}
}

// A pair that the gateway refuses before its call tells other pairs to wait for what refused it: a policy, the balance
// or the credential, and otherwise the deployment.
func TestLocalFailuresBlameWhatRefusedThePair(t *testing.T) {
	byKey := billing.RefusedBy{Policy: billing.PolicyName{Scope: policy.KeyScope, ID: "key"}}
	spent := byKey
	spent.Limit = "daily"
	for name, test := range map[string]struct {
		err  error
		want catalog.FailureCause
	}{
		"a limit":                         {billingFailure{&billing.PolicyRefusal{RequestError: billing.ErrRateLimit, By: spent}}, catalog.PolicyFailure},
		"a limit, in the client's words":  {publicCatalogError(&billing.PolicyRefusal{RequestError: billing.ErrRateLimit, By: spent}), catalog.PolicyFailure},
		"what the request says":           {catalog.APIError{StatusCode: 400, RefusedBy: byKey}, catalog.PolicyFailure},
		"the balance":                     {billingFailure{billing.ErrInsufficientBalance}, catalog.BalanceFailure},
		"a balance on hold":               {billingFailure{waitRefusal{billing.ErrBalanceHeld, 0}}, catalog.BalanceFailure},
		"a deployment outside an account": {billingFailure{billing.ErrByokTarget}, catalog.PairFailure},
		"a credential without access":     {billingFailure{billing.ErrByok}, catalog.CredentialFailure},
		"history of another account":      {catalog.OtherAccountError{APIError: catalog.APIError{StatusCode: 400}}, catalog.CredentialFailure},
		"a request that no adapter takes": {errors.New("the adapter cannot convert the request"), catalog.DeploymentFailure},
	} {
		if got := localCause(test.err); got != test.want {
			t.Errorf("%s: cause = %d, want %d", name, got, test.want)
		}
	}
}

// Only the account that wrote a compaction or a message to an agent reads it, on Bedrock only through the
// model that wrote it. A request that holds one goes to that pair, whatever its place in the order, with
// the one call that it may make.
func TestCiphertextFindsItsAccount(t *testing.T) {
	stored := func(id string) billing.CredentialSelection {
		return billing.CredentialSelection{Mode: "stored", Credential: &billing.CachedCredential{ID: id, EncryptedSecret: "sealed"}}
	}
	// Routing asks only the first credentials of a class about a deployment when nothing sets them apart.
	var many []billing.CredentialSelection
	for i := range 12 {
		many = append(many, stored(fmt.Sprintf("openai-%d", i)))
	}
	keyConfig := &billing.KeyConfigSnapshot{Config: &policy.Config{}, Credentials: map[string][]billing.CredentialSelection{"openai": many}}
	indexes := make([]int, len(many))
	for i := range indexes {
		indexes[i] = i
	}
	const cipher = "gAAAABrTzVh8dQ2mX0aLr5tYk3nWc7bUe9pSg1fHj4oKi6lMq_ZvNxBwDyCsRuTgEhFaJPbQcOdIeAtGrKsLm=="
	bound := func(index int) string { return "openai:" + keyConfig.AccountTag("openai", index, "") + ":" + cipher }
	message := func(content string) string {
		return `{"type":"agent_message","author":"/root","recipient":"/root/find","content":[{"type":"input_text","text":"Task"},{"type":"encrypted_content","encrypted_content":"` + content + `"}]}`
	}
	compaction := func(content string) string {
		return `{"type":"compaction","encrypted_content":"` + content + `"}`
	}
	resolve := func(items string, account func(schemas.ModelProvider, int, catalog.Deployment) string) (*catalog.ResolvedRequest, error) {
		return catalog.ResolveRequest(catalog.RequestInput{
			Path: "/v1/responses", AvailableCredentials: map[string][]int{"openai": indexes}, CredentialAccount: account,
			CredentialClass: func(schemas.ModelProvider, int) int { return 0 },
			Body:            []byte(`{"model":"provider:openai gpt-6.1-sol","input":[{"type":"additional_tools","role":"developer","tools":[]},{"role":"user","content":"hi"},` + items + `]}`),
		})
	}
	prepare := func(resolution *catalog.ResolvedRequest) (dryRunCall, error) {
		client := newTestRequest(t)
		run := &providerRun{server: &Server{}, client: client, startedAt: time.Now(), keyConfig: keyConfig, plan: resolution}
		var err error
		if run.request, run.state, run.cancel, err = newRequestContext(client, run.startedAt, resolution, run.credential, ""); err != nil {
			t.Fatal(err)
		}
		defer run.cancel()
		return run.server.dryRunCall(run, resolution)
	}
	accounts := stogas.CredentialAccount(keyConfig)
	for name, test := range map[string]struct {
		items  string
		serves int
	}{
		"nothing":                    {`{"role":"user","content":"go on"}`, 0},
		"a message of the first":     {message(bound(0)), 0},
		"a message of a later one":   {message(bound(11)), 11},
		"a compaction of a late one": {compaction(bound(7)), 7},
		"several of one account":     {compaction(bound(5)) + "," + message(bound(5)) + "," + message(bound(5)), 5},
	} {
		resolution, err := resolve(test.items, accounts)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if resolution.CredentialIndex != test.serves {
			t.Errorf("%s: the credential %d serves, want %d", name, resolution.CredentialIndex, test.serves)
		}
		if call, err := prepare(resolution); err != nil || bytes.Contains(call.Body, []byte("openai:")) || strings.Contains(test.items, cipher) != bytes.Contains(call.Body, []byte(cipher)) {
			t.Errorf("%s: the provider gets %s, %v", name, call.Body, err)
		}
	}
	for name, test := range map[string]struct{ items, path string }{
		"another account's message":    {message("openai:acct-of-somebody:" + cipher), "input[2].content[1].encrypted_content"},
		"another account's compaction": {compaction("openai:acct-of-somebody:" + cipher), "input[2].encrypted_content"},
		"an unbound message":           {message(cipher), "input[2].content[1].encrypted_content"},
		"messages of two accounts":     {message(bound(0)) + "," + message(bound(0)) + "," + message(bound(1)), "input[4].content[1].encrypted_content"},
	} {
		_, err := resolve(test.items, accounts)
		if refusal := catalog.PublicError(err); err == nil || refusal.StatusCode != 400 || refusal.Param != test.path {
			t.Errorf("%s: the refusal is %+v, want one of %s", name, refusal, test.path)
		}
		// The checks of a pair refuse the same, as for an Azure credential whose deployment moved since.
		resolution, err := resolve(test.items, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if name == "messages of two accounts" {
			continue // The first credential reads the first two.
		}
		if _, err := prepare(resolution); err == nil || catalog.PublicError(err).Param != test.path || localCause(err) != catalog.CredentialFailure {
			t.Errorf("%s: the pair's checks answer %v, want a refusal of %s", name, err, test.path)
		}
	}
}

// A call that never reached its provider leaves the request safe to send
// again. One that the provider ran, or ran part of, does not.
func TestProviderRan(t *testing.T) {
	for _, test := range []struct {
		name    string
		failure *schemas.BifrostError
		want    bool
	}{
		{"a timeout that never reached the provider", unsentFailure(outcome.Timeout), false},
		{"a refusal", providerAnswered(429, nil, `{}`), false},
		{"an invalid request", providerAnswered(400, nil, `{}`), false},
		{"a server error", providerAnswered(500, nil, `{}`), false},
		{"a lost connection", outcome.Raise(outcome.New(outcome.ConnectionError)), false},
		{"a refusal after billed usage", billed(providerAnswered(429, nil, `{}`)), true},
		{"billed usage before a call that never reached the provider", billed(unsentFailure(outcome.ConnectionError)), true},
		{"an answer that the gateway cannot read", outcome.Raise(outcome.ErrInvalidAnswer), true},
		{"a failure before the call", unsentFailure(outcome.Unknown), false},
	} {
		if got := providerRan(test.failure, true); got != test.want {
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
			state := stogas.NewState(testResolution(), "")
			state.Authorization = &billing.Authorization{StartAt: time.Now().Add(test.rate)}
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

// After a reply in which Claude declined the request, another model gets it. When none serves it, the client
// reads Claude's own explanation.
func TestADeclinedRequestGoesToAnotherModel(t *testing.T) {
	for explanation, message := range map[string]string{
		"This request is about malware.": "This request is about malware.",
		"":                               "The provider's content filter refused the request.",
	} {
		failure := &schemas.BifrostError{Error: &schemas.ErrorField{Error: stogas.ErrDeclined, Code: new(string(outcome.ContentFilter)), Message: explanation}}
		if action, cause := failureActionFor(failure, answeredContext(nil), nil, true), failureCause(failure); action != nextPair || cause != catalog.ModelFailure {
			t.Fatalf("action=%d cause=%d", action, cause)
		}
		state := stogas.NewState(&catalog.ResolvedRequest{Provider: schemas.Anthropic}, "")
		answer := failureResponse(state, failure)
		if want := map[string]any{"error": map[string]any{"message": message, "type": "invalid_request_error", "code": "content_filter", "param": nil, "provider": "anthropic"}}; answer.status != http.StatusBadRequest || !reflect.DeepEqual(answer.payload, want) {
			t.Fatalf("answer = %d %v", answer.status, answer.payload)
		}
	}
	// A provider's own filter belongs to the deployment, and another provider of the model can serve the request.
	if cause := failureCause(providerAnswered(http.StatusBadRequest, nil, `{"error":{"message":"filtered","code":"content_filter"}}`)); cause != catalog.DeploymentFailure {
		t.Fatalf("a provider's filter: cause = %d", cause)
	}
}

// anthropicRefusal is an Anthropic error that only its message tells apart from others.
func anthropicRefusal(status int, message string) *schemas.BifrostError {
	kind := "invalid_request_error"
	if status == http.StatusTooManyRequests {
		kind = "rate_limit_error"
	}
	return providerAnswered(status, nil, `{"type":"error","error":{"type":"`+kind+`","message":"`+message+`"}}`)
}

// googleRefusal is a refusal in Google's error format.
func googleRefusal(status int, name, message string) *schemas.BifrostError {
	return providerAnswered(status, nil, fmt.Sprintf(`{"error":{"code":%d,"message":%q,"status":%q}}`, status, message, name))
}

// answeredContext is the context of a call that its provider answered with headers.
func answeredContext(headers map[string]string) *schemas.BifrostContext {
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	if headers != nil {
		ctx.SetValue(schemas.BifrostContextKeyProviderResponseHeaders, headers)
	}
	return ctx
}

func TestRetryWaitBacksOffAndHonorsRetryAfter(t *testing.T) {
	const tooLong = math.MaxInt64 / time.Millisecond * time.Millisecond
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
		{name: "provider asks for too long to represent", headers: map[string]string{"Retry-After": "1e300"}, min: tooLong, max: tooLong, refused: true},
	} {
		failure := providerAnswered(429, test.headers, `{}`)
		least, most := time.Duration(math.MaxInt64), time.Duration(0)
		for request := range 100 {
			seed := fmt.Sprintf("req_%d/1", request)
			wait, retried := retryWait(seed, test.retries, failure)
			if wait < test.min || wait > test.max || retried == test.refused {
				t.Fatalf("%s: wait = %s retried = %v, want %s to %s", test.name, wait, retried, test.min, test.max)
			}
			// A request's record repeats each wait that it took.
			if again, _ := retryWait(seed, test.retries, failure); again != wait {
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
	started, _ := wait.startOutput(idle, false, nil)
	return started
}

// A call with the customer's own credential limits itself: the caller waits
// within the total deadline until the call's first output starts its idle
// window. A window that reaches the total deadline limits nothing.
func TestResponseDeadlineLetsAStoppingCallLimitItself(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		wait := newResponseDeadline(time.Now(), time.Minute)
		defer wait.stop()
		if started, limited := wait.startOutput(10*time.Second, true, nil); !started || !limited || wait.remaining() != time.Minute {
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
		wait.startOutput(10*time.Second, true, nil)
		time.Sleep(15 * time.Second)
		wait.endOutput()
		if started, limited := wait.startOutput(10*time.Second, false, nil); !started || limited || wait.remaining() != 10*time.Second {
			t.Fatalf("the call after a stopped one: started %v, limited %v, remaining %s", started, limited, wait.remaining())
		}
		wait.endOutput()
		time.Sleep(40 * time.Second)
		if started, limited := wait.startOutput(10*time.Second, true, nil); !started || limited || wait.remaining() != 5*time.Second {
			t.Fatalf("a window past the total deadline: started %v, limited %v, remaining %s", started, limited, wait.remaining())
		}
	})
}

// A call with the customer's own credential ends as a timeout when it sends no output within its
// policies' limit, also after it reported usage, and says nothing about the way to its provider.
func TestASilentCallEndsAtItsOutputLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		resolution, err := catalog.ResolveRequest(catalog.RequestInput{
			Path: "/v1/chat/completions", Body: []byte(`{"model":"provider:openai gpt-5.6-sol","messages":[{"role":"user","content":"Hi"}]}`),
			Policy: &policy.Config{Timeouts: &policy.Timeouts{OutputIdleSeconds: new(10)}},
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, test := range []struct {
			name       string
			credential string // the customer's, or empty for ours
			failed     func(attempt *schemas.BifrostContext) *schemas.BifrostError
			want       *outcome.Error // nil for the call's own result
			took       time.Duration
			left       time.Duration // how long the caller then waits for output
		}{
			{"a silent call", "credential", func(attempt *schemas.BifrostContext) *schemas.BifrostError {
				<-attempt.Done()
				return outcome.Raise(outcome.New(outcome.Cancelled))
			}, stogas.ErrOutputTimeout, 10 * time.Second, 50 * time.Second},
			{"a call that reported usage", "credential", func(attempt *schemas.BifrostContext) *schemas.BifrostError {
				<-attempt.Done()
				return billed(outcome.Raise(outcome.New(outcome.Cancelled)))
			}, stogas.ErrOutputTimeout, 10 * time.Second, 50 * time.Second},
			{"a call that answers in time", "credential", func(*schemas.BifrostContext) *schemas.BifrostError {
				time.Sleep(9 * time.Second)
				return nil
			}, nil, 9 * time.Second, 10 * time.Second},
			// The provider bills this one to us, so it runs on.
			{"a silent call with our credential", "", func(*schemas.BifrostContext) *schemas.BifrostError {
				time.Sleep(30 * time.Second)
				return nil
			}, nil, 30 * time.Second, 0},
		} {
			ctx := newTestRequest(t)
			ctx.responseWait = newResponseDeadline(time.Now(), time.Minute)
			request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
			server := &Server{}
			run := testRun(server, ctx, request, stogas.NewState(resolution, ""), cancel)
			run.pair.credential = test.credential
			started, own := time.Now(), (*schemas.BifrostError)(nil)
			result := <-startProviderCall(run, 0, func(attempt *schemas.BifrostContext, _ *schemas.BifrostRequest) (string, *schemas.BifrostError) {
				own = test.failed(attempt)
				return "reply", own
			})
			if test.want == nil && result.failure != own || outcome.Raised(result.failure) != test.want && test.want != nil {
				t.Errorf("%s ended as %+v", test.name, result.failure)
			}
			if own != nil && result.failure.ExtraFields.BilledUsage != own.ExtraFields.BilledUsage {
				t.Errorf("%s lost its usage", test.name)
			}
			if (result.response == "") != (test.want != nil) || time.Since(started) != test.took || max(0, ctx.responseWait.remaining()) != test.left {
				t.Errorf("%s: reply %q after %s, with %s left", test.name, result.response, time.Since(started), ctx.responseWait.remaining())
			}
			if reach := server.providers.diagnostics(); reach.Unanswered != 0 {
				t.Errorf("%s counted against the way to its provider", test.name)
			}
			ctx.responseWait.stop()
			cancel()
		}
	})
}

// startLimitedRequest is a request for a stream whose policy calls its other pair once five seconds
// passed without a start.
func startLimitedRequest(t *testing.T) *catalog.ResolvedRequest {
	t.Helper()
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Path:   "/v1/chat/completions",
		Body:   []byte(`{"model":"provider:openai gpt-5.6-sol","models":["deployment:anthropic-claude-opus-4-5"],"messages":[{"role":"user","content":"Hi"}],"stream":true}`),
		Policy: &policy.Config{Routing: policy.Routing{FallbackAfterSeconds: new(5), Retries: 2}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return resolution
}

// A stream whose model does not start within routing.fallbackAfterSeconds ends when the customer's
// credential pays for it and another pair is left. Any other runs on, and the memory of failed calls
// counts it too, unless the caller's own wait ends before the stream was due.
func TestASlowStartMakesWayForTheNextPair(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const answers = 8 * time.Second
		for _, test := range []struct {
			name, credential string
			follows          bool
			waits            time.Duration // how long the caller waits
			ends             bool
			late             int
		}{
			{"the customer's credential", "credential", true, time.Minute, true, 1},
			{"the customer's credential on the last pair", "credential", false, time.Minute, false, 1},
			{"our credential", "", true, time.Minute, false, 1},
			{"a caller who waits no longer", "credential", true, 5 * time.Second, false, 0},
		} {
			resolution := startLimitedRequest(t)
			ctx := newTestRequest(t)
			ctx.responseWait = newResponseDeadline(time.Now(), test.waits)
			request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
			server := &Server{}
			run := testRun(server, ctx, request, stogas.NewState(resolution, ""), cancel)
			run.pair.credential, run.pair.waits = test.credential, pairKey{"owner", resolution.Deployment.ID, resolution.CallWaits()}
			if test.follows {
				run.plan = resolution
			}
			started := time.Now()
			result := <-startProviderCall(run, 0, func(attempt *schemas.BifrostContext, _ *schemas.BifrostRequest) (stogas.ProviderStream, *schemas.BifrostError) {
				select {
				case <-time.After(answers):
					return stogas.ProviderStream{}, nil
				case <-providerutils.AttemptAbortFromContext(attempt).Done():
					return stogas.ProviderStream{}, outcome.Raise(outcome.New(outcome.Cancelled))
				}
			})
			took := answers
			if test.ends {
				took = 5 * time.Second
			}
			if ended := outcome.Raised(result.failure) == stogas.ErrSlowStart; ended != test.ends || time.Since(started) != took {
				t.Errorf("%s: after %s it ended as %+v", test.name, time.Since(started), result.failure)
			}
			synctest.Wait()
			if late := server.pairWaits.waiting[run.pair.waits.start()].failures; late != test.late {
				t.Errorf("%s: %d late starts", test.name, late)
			}
			ctx.responseWait.stop()
			cancel()
		}
	})
}

// A slow start is no reason to call the same pair again, and an output limit is.
func TestASlowStartGetsNoRetry(t *testing.T) {
	for failure, retried := range map[*outcome.Error]bool{stogas.ErrSlowStart: false, stogas.ErrOutputTimeout: true} {
		server := &Server{}
		run := waitingRun(t, server, "stored", "org", "openai-gpt-5.6-sol")
		run.state.Resolution = startLimitedRequest(t)
		run.pair.Pair, run.attempts = run.state.Pair, -1 // Its call is logged.
		if _, again := run.next(outcome.Raise(failure), answeredContext(nil)); again != retried || run.action != retryPair {
			t.Errorf("%s: retried %t with action %d", failure.Answer.Message, again, run.action)
		}
		// The limit of a start counts by itself, for a call that runs on too.
		if remembered := len(server.pairWaits.waiting) == 1; remembered != retried {
			t.Errorf("%s: remembered %t", failure.Answer.Message, remembered)
		}
	}
}

// A failed call with the customer's credential gets its retry although it reported usage, and the client
// may repeat it when none is left. With our credential the request pays that usage, and ends.
func TestReportedUsageEndsOnlyACallWithOurCredential(t *testing.T) {
	for name, test := range map[string]struct {
		failure *schemas.BifrostError
		retried bool // with the customer's credential
	}{
		"an overload":                            {providerAnswered(529, nil, `{}`), true},
		"a lost connection":                      {outcome.Raise(outcome.New(outcome.ConnectionError)), true},
		"no output in time":                      {outcome.Raise(stogas.ErrOutputTimeout), true},
		"a call that Gemini could not finish":    {brokenGeminiCall(), true},
		"an invalid request":                     {providerAnswered(400, nil, `{}`), false},
		"an answer that the gateway cannot read": {outcome.Raise(outcome.ErrInvalidAnswer), false},
		"our own failure":                        {outcome.Raise(outcome.New(outcome.Unknown)), false},
	} {
		for _, mode := range []string{"stored", "managed"} {
			failure, retried := *test.failure, test.retried && mode == "stored"
			run := waitingRun(t, &Server{}, mode, "org", "openai-gpt-5.6-sol")
			run.state.Resolution = startLimitedRequest(t)
			run.pair.Pair, run.attempts = run.state.Pair, -1 // Its call is logged.
			_, again := run.next(billed(&failure), answeredContext(nil))
			if again != retried || run.failure().final == retried || run.last.ExtraFields.BilledUsage == nil {
				t.Errorf("%s with a %s credential: retried %t, answered with %+v", name, mode, again, run.failure())
			}
		}
	}
}

// The request's record names each pair that got no provider call, with its credential and the reason. It
// lists no pair that an attempt shows, and none for a failure of the request.
func TestTheRecordNamesEachPairWithoutACall(t *testing.T) {
	const deployment = "openai-gpt-5.6-sol"
	limit := billing.RefusedBy{Policy: billing.PolicyName{Scope: policy.CredentialScope, ID: "byok-of-org"}, Limit: "daily"}
	unsent := func(run *providerRun) { run.failed(unsentFailure(outcome.ConnectionError), answeredContext(nil)) }
	for _, test := range []struct {
		name, mode string
		leaves     func(run *providerRun)
		want       *billing.EventError // nil where the record lists nothing
	}{
		{"a call that never reached its provider", "stored", unsent, &billing.EventError{Code: "upstream_unreachable", Status: 503}},
		{"the same with our credential", "managed", unsent, &billing.EventError{Code: "upstream_unreachable", Status: 503}},
		{"a retry that never reached its provider", "stored", func(run *providerRun) {
			run.called = run.pair
			unsent(run)
		}, nil},
		{"a refusal of its credential", "stored", func(run *providerRun) {
			run.leave(billingFailure{&billing.PolicyRefusal{RequestError: billing.ErrByok, By: limit}})
		}, &billing.EventError{Code: "byok_unavailable", Status: 503, RefusedBy: limit}},
		{"earlier calls that failed", "stored", func(run *providerRun) {
			run.server.pairWaits.fail(run.pair.waits.general(), time.Now().Add(time.Minute), catalog.AccountFailure, outcome.RateLimited.Answer())
			run.skip(refused(&run.server.pairWaits, run.pair.waits), deployment, run.pair.credential)
		}, &billing.EventError{Code: "upstream_rate_limit_error", Status: 429}},
		{"the capacity of the gateway", "stored", func(run *providerRun) { run.leave(errRequestMemoryCapacity) }, nil},
		{"a caller that left", "stored", func(run *providerRun) { run.leave(context.Canceled) }, nil},
	} {
		run := waitingRun(t, &Server{}, test.mode, "org", deployment)
		test.leaves(run)
		run.end()
		var want []billing.SkippedCandidate
		if test.want != nil {
			want = []billing.SkippedCandidate{{Deployment: deployment, EventError: *test.want}}
			if test.mode == "stored" {
				want[0].Byok = new("byok-of-org")
			}
		}
		if got := run.state.SkippedCandidates; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, want %+v", test.name, got, want)
		}
	}
}

func TestProviderPanicReachesTheOwner(t *testing.T) {
	ctx := &requestContext{writer: &sessionResponse{}, request: httptest.NewRequest(http.MethodPost, "/v1/responses", nil)}
	request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	defer cancel()
	run := testRun(&Server{}, ctx, request, stogas.NewState(testResolution(), ""), cancel)
	calls := 0
	result, pending := runProvider(ctx, run, func(*schemas.BifrostContext, *schemas.BifrostRequest) (string, *schemas.BifrostError) {
		calls++
		panic(http.ErrAbortHandler)
	}, false)
	if pending != nil || result.panic != http.ErrAbortHandler || calls != 1 {
		t.Fatalf("panic = %v, calls = %d", result.panic, calls)
	}
	if result.failure == nil || *result.failure.StatusCode != http.StatusInternalServerError || failureActionFor(result.failure, result.ctx, nil, true) != stopRun {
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
		lost    bool          // the connection broke after the provider received the request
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
		{name: "an overload refusal passes a retired model", failures: []failure{{status: 429, code: "overloaded_error"}, {pair: 1, status: 410}}, status: 503},
		{name: "an unreachable provider passes a missing deployment", failures: []failure{{status: 502, notSent: true}, {pair: 1, status: 404}},
			status: 503, code: "upstream_unreachable"},
		{name: "an unreachable provider passes before a long wait", failures: []failure{{status: 502, notSent: true}, {pair: 1, status: 429, headers: wait("30")}},
			status: 503, code: "upstream_unreachable"},
		// A call that the provider may have run answers as the provider did, and
		// the caller's retry can
		// pass it, so it yields to no failure that only another pair avoids.
		{name: "a dropped connection", failures: []failure{{status: 404}, {pair: 1, lost: true}}, status: 502},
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
		{name: "a balance on hold after a call", failures: []failure{{status: 401}, {pair: 1, local: billingFailure{waitRefusal{billing.ErrBalanceHeld, 0}}}},
			status: 402, code: "insufficient_balance", retryAfter: []string{"1", "2"}, shouldRetry: "true", gateway: true},
		{name: "gateway capacity after a call", failures: []failure{{status: 401}, {pair: -1, local: errRequestMemoryCapacity}},
			status: 503, code: "gateway_capacity_exceeded", retryAfter: strings.Fields("5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21"), gateway: true, alone: true},
		{name: "a refusal before a call keeps its place", failures: []failure{{local: billingFailure{billing.ErrInsufficientBalance}}, {pair: 1, status: 401}},
			status: 402, code: "insufficient_balance", shouldRetry: "false", gateway: true},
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
					failure := providerAnswered(f.status, f.headers, `{"error":{"message":"provider failure","code":"`+f.code+`"}}`)
					attempt := answeredContext(f.headers)
					if f.notSent {
						failure = unsentFailure(outcome.ConnectionError)
					} else if f.lost {
						failure = outcome.Raise(outcome.New(outcome.ConnectionError))
					}
					if f.unsent {
						run.local = &unsentCall{failure: failure, deployment: "deployment", provider: "openai"}
						run.noteLocal(run.local, f.pair, "deployment")
						continue
					}
					if f.billed {
						failure.ExtraFields.BilledUsage = &schemas.BifrostLLMUsage{PromptTokens: 3}
					}
					run.last, run.lastCtx = failure, attempt
					run.note(callFailure(run.state, failure, failureActionFor(failure, attempt, nil, true), f.pair, 1+f.pair, "deployment"))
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
				// The caller gets the same status, reason and waits, and every pair's
				// failure once more than one pair failed, under fallbacks_exhausted
				// unless every pair failed with one code.
				detail, _ := answer.payload["error"].(map[string]any)
				reason, _ := body["error"]["message"].(string)
				listed, want := 0, code
				if len(run.failures) > 1 && !test.alone {
					listed = len(run.failures)
					if !test.shared {
						want = "fallbacks_exhausted"
						reason = strings.TrimSuffix(reason, ".") + ". Every other attempt failed too, and failures lists each error."
					}
				}
				if reason == "" || detail["message"] != reason {
					t.Fatalf("message = %q, want %q", detail["message"], reason)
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
		{"aws-claude-fable-5-1", "aws-bedrock-runtime-messages", clients.HybridOrP384},
	} {
		resolution := mustResolvedRequest(t, "/v1/chat/completions", `{"model":"deployment:`+test.deployment+`","messages":[{"role":"user","content":"Hi"}]}`)
		if resolution.Deployment.RouteID != test.route || resolution.CoreProvider() != catalog.ProviderAWS {
			t.Fatalf("%s resolved to route %s of %s", test.deployment, resolution.Deployment.RouteID, resolution.CoreProvider())
		}
		ctx := &requestContext{writer: &sessionResponse{}, request: httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)}
		request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
		run := testRun(&Server{}, ctx, request, stogas.NewState(resolution, ""), cancel)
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
	run := testRun(&Server{}, ctx, request, stogas.NewState(resolution, ""), cancel)
	result := <-startProviderCall(run, 0, func(attempt *schemas.BifrostContext, _ *schemas.BifrostRequest) (outcome.Outcome, *schemas.BifrostError) {
		call, reply := fasthttp.AcquireRequest(), fasthttp.AcquireResponse()
		defer fasthttp.ReleaseRequest(call)
		defer fasthttp.ReleaseResponse(reply)
		call.Header.SetMethod(http.MethodPost)
		call.Header.Set("Authorization", "Bearer managed-key")
		call.SetRequestURI(upstream.URL + "/v1/chat/completions")
		call.SetBodyString(`{"model":"` + resolution.Model + `"}`)
		// The call ends at the list of the chute's instances, which Chutes refuses to the key.
		err := providerutils.DoStreamingRequest(attempt, &fasthttp.Client{Transport: transport}, call, reply)
		var failed *outcome.Error
		if !errors.As(err, &failed) {
			t.Errorf("the call ended with %v", err)
			return "", nil
		}
		return failed.Outcome, nil
	})
	if !result.called || result.response != outcome.ProviderUnavailable {
		t.Fatalf("called = %t, ended as %s", result.called, result.response)
	}
	if chutes := transport.Diagnostics().Chutes; len(chutes) != 1 || chutes[0].ChuteID != routed {
		t.Fatalf("chutes = %+v", chutes)
	}
}
