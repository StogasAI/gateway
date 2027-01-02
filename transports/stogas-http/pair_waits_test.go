package stogashttp

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
)

// waitingRun is a request whose bound pair calls deployment, with a credential of the customer or
// with ours, under a time limit of ten seconds for its first output.
func waitingRun(t *testing.T, server *Server, mode, organization, deployment string) *providerRun {
	keyConfig := &billing.KeyConfigSnapshot{
		Claims:      &billing.APIKeyClaims{OrganizationID: organization},
		Credentials: map[string][]billing.CredentialSelection{"openai": {{Mode: mode, ID: "byok-of-" + organization}}},
	}
	resolution := &catalog.ResolvedRequest{Provider: schemas.OpenAI, Deployment: catalog.Deployment{ID: deployment}}
	ctx := newTestRequest(t)
	ctx.responseWait = newResponseDeadline(time.Now(), time.Minute)
	t.Cleanup(ctx.responseWait.stop)
	request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	t.Cleanup(cancel)
	run := testRun(server, ctx, request, stogas.NewState(resolution, ""), cancel)
	run.keyConfig = keyConfig
	run.pair.credential = keyConfig.CustomerCredentialID("openai", 0)
	run.pair.waits = pairWaitKey(keyConfig, resolution.Provider, 0, deployment, catalog.CallWaits{Output: 10 * time.Second})
	return run
}

// refused is the refusal of a pair that a request passes over, or nil.
func refused(waits *pairWaits, key pairKey) error {
	_, err := waits.refusal(key)
	return err
}

// A provider that asks callers to wait longer than a retry waits holds its pair from its first
// refusal until that time, whoever's credential it is, and answers with what remains of the wait. A
// shorter wait is the retry's, and one failure alone holds nothing.
func TestAProvidersWaitHoldsItsPair(t *testing.T) {
	for _, test := range []struct {
		name    string
		status  int
		code    string
		headers map[string]string
		mode    string
		answer  string // the refusal's code while the pair waits, or empty when it does not
		cause   catalog.FailureCause
	}{
		{name: "a long rate limit", status: 429, headers: map[string]string{"retry-after": "30"}, mode: "stored", answer: "upstream_rate_limit_error", cause: catalog.AccountFailure},
		{name: "a long rate limit of our own account", status: 429, headers: map[string]string{"retry-after": "30"}, mode: "managed", answer: "upstream_rate_limit_error", cause: catalog.AccountFailure},
		{name: "a long overload", status: 529, headers: map[string]string{"retry-after": "30"}, mode: "encrypted", answer: "upstream_capacity_unavailable", cause: catalog.DeploymentFailure},
		{name: "a long unavailability", status: 503, headers: map[string]string{"retry-after": "30"}, mode: "stored", answer: "upstream_capacity_unavailable", cause: catalog.DeploymentFailure},
		{name: "a provider that refuses retries", status: 429, headers: map[string]string{"retry-after": "30", "x-should-retry": "false"}, mode: "stored", answer: "upstream_rate_limit_error", cause: catalog.AccountFailure},
		{name: "a wait that a retry covers", status: 429, headers: map[string]string{"retry-after": "8"}, mode: "stored"},
		{name: "no wait", status: 503, mode: "stored"},
		{name: "an exhausted quota", status: 429, code: "insufficient_quota", headers: map[string]string{"retry-after": "30"}, mode: "stored"},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server := &Server{}
				run := waitingRun(t, server, test.mode, "org", "openai-gpt-5.6-sol")
				run.remember(providerAnswered(test.status, test.headers, `{"error":{"message":"provider failure","code":"`+test.code+`"}}`))
				time.Sleep(10 * time.Second)
				cause, refusal := server.pairWaits.refusal(run.pair.waits)
				if (refusal != nil) != (test.answer != "") {
					t.Fatalf("refusal = %v", refusal)
				}
				if refusal == nil {
					return
				}
				response := catalogErrorResponse(refusal)
				if response.code() != test.answer || cause != test.cause || response.retryAfter != "20" && response.retryAfter != "21" || response.final {
					t.Fatalf("answers %d %q after %q with cause %d", response.status, response.code(), response.retryAfter, cause)
				}
				for _, other := range []*providerRun{
					waitingRun(t, server, test.mode, "org", "another-deployment"),
					waitingRun(t, server, test.mode, "another-org", "openai-gpt-5.6-sol"),
				} {
					if err := refused(&server.pairWaits, other.pair.waits); err != nil {
						t.Fatalf("held %+v too: %v", other.pair.waits, err)
					}
				}
				time.Sleep(20 * time.Second)
				// Every request calls it again.
				for range 2 {
					if err := refused(&server.pairWaits, run.pair.waits); err != nil {
						t.Fatalf("an ended wait still refused its pair: %v", err)
					}
				}
				run.remember(providerAnswered(503, map[string]string{"retry-after": "60"}, `{}`))
				run.commit()
				if err := refused(&server.pairWaits, run.pair.waits); err != nil {
					t.Fatalf("a pair that answered still waits: %v", err)
				}
			})
		})
	}
}

// A pair that is passed over is refused with the code of the calls that failed, for the caller and for
// the request's record.
func TestARefusalKeepsTheCodeOfTheEarlierCalls(t *testing.T) {
	for _, ended := range []outcome.Outcome{
		outcome.AuthenticationError, outcome.PermissionError, outcome.QuotaExceeded, outcome.RateLimited, outcome.ModelUnavailable, outcome.ModelRetired,
		outcome.ProviderUnavailable, outcome.ProviderOverloaded, outcome.ProviderError, outcome.Timeout, outcome.ConnectionError, outcome.InvalidResponse,
	} {
		run := waitingRun(t, &Server{}, "stored", "org", "openai-gpt-5.6-sol")
		for range pairFailures {
			run.remember(outcome.Raise(outcome.New(ended)))
		}
		run.skip(refused(&run.server.pairWaits, run.pair.waits), "openai-gpt-5.6-sol", run.pair.credential)
		skipped := run.client.skippedCandidates
		if want := ended.Answer(); len(skipped) != 1 || skipped[0].Code != want.Code || skipped[0].Status != want.Status {
			t.Errorf("%s: %+v, want %d %s", ended, skipped, want.Status, want.Code)
		}
	}
}

// Three failed calls in a row hold their pair for 30 seconds. One request then tries it while the
// others still pass over it, until that call answers or fails too.
func TestFailuresInARowHoldTheirPair(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &Server{}
		run := waitingRun(t, server, "managed", "org", "openai-gpt-5.6-sol")
		waits, key := &server.pairWaits, run.pair.waits
		unavailable := providerAnswered(503, nil, `{}`)
		fails := func(times int) {
			for range times {
				if err := refused(waits, key); err != nil {
					t.Fatalf("held before the failures in a row: %v", err)
				}
				run.remember(unavailable)
			}
		}
		fails(2)
		run.commit()
		fails(3)
		cause, err := waits.refusal(key)
		if response := catalogErrorResponse(err); err == nil || cause != catalog.DeploymentFailure || response.status != 503 || response.code() != "upstream_capacity_unavailable" {
			t.Fatalf("after three failures: %v with cause %d", err, cause)
		}
		time.Sleep(pairHold)
		if err := refused(waits, key); err != nil {
			t.Fatalf("no request tried the pair: %v", err)
		}
		if refused(waits, key) == nil {
			t.Fatal("a second request tried the pair")
		}
		// The call takes a while, then fails as well.
		time.Sleep(pairHold / 2)
		run.remember(unavailable)
		time.Sleep(pairHold - time.Second)
		if refused(waits, key) == nil {
			t.Fatal("the failed call did not hold the pair again")
		}
		time.Sleep(time.Second)
		if err := refused(waits, key); err != nil {
			t.Fatalf("no request tried the pair again: %v", err)
		}
		run.commit()
		for range 2 {
			if err := refused(waits, key); err != nil {
				t.Fatalf("a pair that answered is still held: %v", err)
			}
		}
	})
}

// Only a failure that other requests on the pair would meet too counts: one of the provider, of the
// account or of the model there. A refusal of what this request asks for neither counts nor clears.
func TestOnlyAPairsOwnFailuresCount(t *testing.T) {
	counted := map[outcome.Outcome]bool{
		outcome.AuthenticationError: true, outcome.PermissionError: true, outcome.QuotaExceeded: true, outcome.RateLimited: true,
		outcome.ModelUnavailable: true, outcome.ModelRetired: true,
		outcome.ProviderUnavailable: true, outcome.ProviderOverloaded: true, outcome.ProviderError: true, outcome.Timeout: true,
		outcome.ConnectionError: true, outcome.InvalidResponse: true,
		outcome.InvalidRequest: false, outcome.ContextLengthExceeded: false, outcome.RequestTooLarge: false, outcome.InvalidImage: false,
		outcome.ContentFilter: false, outcome.Cancelled: false, outcome.Unknown: false,
	}
	for ended, counts := range counted {
		server := &Server{}
		run := waitingRun(t, server, "stored", "org", "openai-gpt-5.6-sol")
		for range pairFailures {
			run.remember(outcome.Raise(outcome.New(ended)))
		}
		if held := refused(&server.pairWaits, run.pair.waits) != nil; held != counts {
			t.Errorf("%s holds its pair: %v", ended, held)
		}
	}
	server := &Server{}
	run := waitingRun(t, server, "stored", "org", "openai-gpt-5.6-sol")
	for _, status := range []int{503, 400, 401, 400, 500} {
		if err := refused(&server.pairWaits, run.pair.waits); err != nil {
			t.Fatalf("held before %d: %v", status, err)
		}
		run.remember(providerAnswered(status, nil, `{}`))
	}
	if refused(&server.pairWaits, run.pair.waits) == nil {
		t.Fatal("refused requests between the failures cleared them")
	}
}

// Calls that sent nothing within their policies' limit hold the pair only for requests that wait no
// longer than that, and an answer that came later leaves them held.
func TestATimeLimitHoldsOnlyItsOwnRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &Server{}
		run := waitingRun(t, server, "stored", "org", "openai-gpt-5.6-sol")
		patient := run.pair.waits
		patient.waits.Output = time.Minute
		for range pairFailures {
			run.remember(outcome.Raise(stogas.ErrOutputTimeout))
		}
		response := catalogErrorResponse(refused(&server.pairWaits, run.pair.waits))
		if response.status != http.StatusGatewayTimeout || response.code() != "output_timeout" {
			t.Fatalf("answers %d %q", response.status, response.code())
		}
		if err := refused(&server.pairWaits, patient); err != nil {
			t.Fatalf("a request that waits longer passes over the pair: %v", err)
		}
		run.state.MarkClientStopped()
		run.commit()
		if refused(&server.pairWaits, run.pair.waits) == nil {
			t.Fatal("an answer that nobody waited for cleared the limit")
		}
		// The provider's own failures count for every request, whatever its limit.
		for range pairFailures {
			run.remember(outcome.Raise(outcome.New(outcome.Timeout)))
		}
		if refused(&server.pairWaits, patient) == nil {
			t.Fatal("the provider's failures held only one limit")
		}
	})
}

// Late starts hold their pair for the streams whose policies wait as long for a start, whatever they
// give the first output, and for no other request.
func TestLateStartsHoldOnlyStreamsThatWaitAsLong(t *testing.T) {
	var waits pairWaits
	key := pairKey{"credential", "deployment", catalog.CallWaits{Output: 10 * time.Second, Start: 5 * time.Second}}
	for range pairFailures {
		waits.fail(key.start(), time.Time{}, catalog.DeploymentFailure, stogas.ErrSlowStart.Answer)
	}
	for wait, held := range map[catalog.CallWaits]bool{
		key.waits: true,
		{Output: time.Minute, Start: 5 * time.Second}:      true,
		{Output: 10 * time.Second, Start: 8 * time.Second}: false,
		{Output: 10 * time.Second}:                         false,
	} {
		key.waits = wait
		if err := refused(&waits, key); (err != nil) != held {
			t.Errorf("a request that waits %+v: %v", wait, err)
		}
	}
}

// A call with our credential runs on when its caller's wait ends, so that end counts against its
// pair, before the call returns. Output, a caller that left, and a later call that the total limit
// cut short do not count.
func TestASilentCallCountsWhenItsCallersWaitEnds(t *testing.T) {
	for _, test := range []struct {
		name    string
		mode    string
		earlier int           // calls of the request before this one
		idle    time.Duration // the limit of a call
		during  func(*providerRun)
		counts  bool
	}{
		{name: "nothing within the limit", mode: "managed", idle: 10 * time.Second, counts: true},
		{name: "nothing within the total limit, on the first call", mode: "stored", idle: time.Hour, counts: true},
		{name: "nothing within what the total limit left", mode: "managed", earlier: 1, idle: time.Hour},
		{name: "a second call that had its whole limit", mode: "managed", earlier: 1, idle: 10 * time.Second, counts: true},
		{name: "output, then nothing", mode: "managed", idle: 10 * time.Second,
			during: func(run *providerRun) { run.client.responseWait.observe(time.Now()) }},
		{name: "a caller that left", mode: "managed", idle: 10 * time.Second,
			during: func(run *providerRun) { run.client.responseWait.stop() }},
		// It stops by itself, and its failure counts.
		{name: "a call with the customer's credential", mode: "stored", idle: 10 * time.Second},
	} {
		synctest.Test(t, func(t *testing.T) {
			server := &Server{}
			run := waitingRun(t, server, test.mode, "org", "openai-gpt-5.6-sol")
			run.attempts = test.earlier
			if started, _ := run.pause(0, test.idle, run.pair.credential != ""); !started {
				t.Fatalf("%s: the call did not start", test.name)
			}
			time.Sleep(5 * time.Second)
			if test.during != nil {
				test.during(run)
			}
			time.Sleep(time.Hour)
			synctest.Wait()
			if failures := server.pairWaits.waiting[run.pair.waits].failures; (failures == 1) != test.counts || failures > 1 {
				t.Errorf("%s: %d failures", test.name, failures)
			}
		})
	}
}

// The last pair of a request counts like the others, though the run has dropped its plan by then.
func TestThePlansLastPairIsRemembered(t *testing.T) {
	server := &Server{}
	run := waitingRun(t, server, "stored", "org", "openai-gpt-5.6-sol")
	run.releasePlan()
	run.remember(providerAnswered(429, map[string]string{"retry-after": "30"}, `{}`))
	if refused(&server.pairWaits, run.pair.waits) == nil {
		t.Fatal("the last pair's wait was lost")
	}
	run.commit()
	if err := refused(&server.pairWaits, run.pair.waits); err != nil {
		t.Fatalf("the last pair answered and is still held: %v", err)
	}
}

// A full table makes room only from pairs that no request passes over.
func TestPairWaitsStayBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var waits pairWaits
		answer := outcome.RateLimited.Answer()
		wait := func(name string, wait time.Duration) pairKey {
			key := pairKey{owner: name, deployment: "d"}
			waits.fail(key, time.Now().Add(wait), catalog.AccountFailure, answer)
			return key
		}
		for i := range maxPairWaits {
			wait(fmt.Sprint(i), time.Duration(i%2+1)*time.Minute)
		}
		if refused(&waits, wait("late", time.Hour)) != nil || len(waits.waiting) != maxPairWaits {
			t.Fatalf("a full table took a new pair: %d", len(waits.waiting))
		}
		// A pair that it holds still changes.
		wait("0", time.Hour)
		time.Sleep(90 * time.Second)
		if refused(&waits, wait("late", time.Hour)) == nil || len(waits.waiting) != maxPairWaits/2+2 {
			t.Fatalf("ended waits were kept: %d", len(waits.waiting))
		}
		waits.fail(pairKey{deployment: "d"}, time.Now().Add(time.Hour), catalog.AccountFailure, answer)
		if refused(&waits, pairKey{deployment: "d"}) != nil {
			t.Fatal("remembered a pair that belongs to nobody")
		}
	})
}

// A refused pair counts like a call: its wait passes a later credential failure, and the caller gets
// what remains of it.
func TestWaitingPairRanksLikeItsCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var waits pairWaits
		key := pairKey{owner: "credential", deployment: "deployment"}
		waits.fail(key, time.Now().Add(30*time.Second), catalog.AccountFailure, outcome.RateLimited.Answer())
		time.Sleep(5 * time.Second)
		run := &providerRun{client: newTestRequest(t)}
		run.noteLocal(refused(&waits, key), -1, "deployment")
		failure := providerAnswered(401, nil, `{"error":{"message":"bad key"}}`)
		run.last, run.lastCtx = failure, answeredContext(nil)
		run.note(callFailure(run.state, failure, nextPair, 1, 2, "deployment"))
		response := run.response()
		var refusal interface{ RetryAfter() time.Duration }
		if response.status != 429 || response.retryAfter != "25" && response.retryAfter != "26" || response.final ||
			!errors.As(refused(&waits, key), &refusal) {
			t.Fatalf("answer %d after %q, final %v", response.status, response.retryAfter, response.final)
		}
	})
}
