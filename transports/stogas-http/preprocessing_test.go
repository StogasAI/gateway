package stogashttp

import (
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/ingress"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

func TestPreprocessingActivityConcurrent(t *testing.T) {
	server := &Server{}
	var workers sync.WaitGroup
	for range 100 {
		workers.Go(func() {
			for range 100 {
				finish := server.preprocessing.begin(1024)
				stats := server.preprocessing.diagnostics()
				if stats.Active < 1 {
					t.Errorf("activity invariant broken: %+v", stats)
				}
				finish()
				finish()
			}
		})
	}
	workers.Wait()
	stats := server.preprocessing.diagnostics()
	if stats.Active != 0 || stats.Completed != 10000 || stats.InputBytes != 1024*10000 || stats.InputBytesBuckets[11] != 10000 || stats.TotalWallTimeMicros < stats.MaxWallTimeMicros {
		t.Fatalf("unexpected activity: %+v", stats)
	}
	var timed uint64
	for _, count := range stats.WallTimeMicrosBuckets {
		timed += count
	}
	if timed != stats.Completed {
		t.Fatalf("duration observations were lost or duplicated: %d != %d", timed, stats.Completed)
	}
}

func TestPreprocessingAcceptsBurstAndFinishesFailedResolution(t *testing.T) {
	server := &Server{turns: ingress.NewTurns()}
	burst := runtime.GOMAXPROCS(0)*2 + 1
	finishes := make([]func(), burst)
	for i := range finishes {
		finishes[i] = server.preprocessing.begin(0)
	}
	if stats := server.preprocessing.diagnostics(); stats.Active != burst || stats.Peak != burst {
		t.Fatalf("burst not tracked: %+v", stats)
	}
	for _, finish := range finishes {
		_, err := catalog.ResolveRequest(catalog.RequestInput{Path: "/not-a-route"})
		finish()
		finish() // Success and deferred cleanup may release the same lease.
		if !errors.Is(err, catalog.ErrRouteUnavailable) {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if server.privateDiagnosticsSnapshot(true).Requests.Preprocessing.Active != 0 {
		t.Fatal("failed resolution leaked activity")
	}
}

func TestPreprocessingExcludesAuthorization(t *testing.T) {
	for _, request := range []struct{ path, body string }{
		{"/v1/chat/completions", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hello"}]}`},
		{"/v1/responses", `{"model":"provider:openai gpt-5.5","input":"hello"}`},
	} {
		t.Run(request.path, func(t *testing.T) {
			server := &Server{}
			ctx := newTestRequest(t)
			testRequestBody(ctx, request.body)
			resolution := mustResolvedRequest(t, request.path, request.body)
			run := &providerRun{
				server: server, client: ctx, credential: apiCredential{Raw: "invalid"}, startedAt: time.Now(),
				keyConfig: &billing.KeyConfigSnapshot{
					PolicySnapshot: billing.PolicySnapshot{Config: &policy.Config{}},
					Credentials:    map[string][]billing.CredentialSelection{string(resolution.Provider): {{}}},
				},
				finishPreprocessing: server.preprocessing.begin(len(request.body)),
			}
			defer run.finishPreprocessing()
			var err error
			run.request, run.state, run.cancel, err = newRequestContext(ctx, run.startedAt, resolution, run.credential, "")
			if err != nil {
				t.Fatal(err)
			}
			defer run.cancel()
			var refusal billingFailure
			if err := run.bind(resolution); !errors.As(err, &refusal) || !errors.Is(err, billing.ErrInvalidAPIKey) {
				t.Fatalf("did not reach authorization: %v", err)
			}
			if server.preprocessing.diagnostics().Active != 0 {
				t.Fatal("authorization remained in preprocessing activity")
			}
		})
	}
}

func TestRequestWorkBucketBoundaries(t *testing.T) {
	for _, tc := range []struct {
		bytes  uint64
		bucket int
	}{
		{0, 0}, {1, 1}, {2, 2}, {3, 2}, {4, 3},
		{1023, 10}, {1024, 11}, {50 << 20, 26}, {128 << 20, 28},
	} {
		var activity requestWorkActivity
		activity.start()
		activity.finish(time.Duration(tc.bytes)*time.Microsecond, tc.bytes)
		stats := activity.diagnostics()
		if stats.Active != 0 || stats.Completed != 1 || stats.InputBytes != tc.bytes || stats.TotalWallTimeMicros != tc.bytes || stats.MaxWallTimeMicros != tc.bytes {
			t.Fatalf("incorrect totals for %d: %+v", tc.bytes, stats)
		}
		for i := range stats.InputBytesBuckets {
			want := uint64(0)
			if i == tc.bucket {
				want = 1
			}
			if stats.InputBytesBuckets[i] != want || stats.WallTimeMicrosBuckets[i] != want {
				t.Fatalf("value %d: bucket %d = %d/%d, want %d", tc.bytes, i, stats.InputBytesBuckets[i], stats.WallTimeMicrosBuckets[i], want)
			}
		}
	}
	var short requestWorkActivity
	for range 10 {
		short.start()
		short.finish(900*time.Nanosecond, 1)
	}
	if stats := short.diagnostics(); stats.TotalWallTimeMicros != 9 || stats.WallTimeMicrosBuckets[0] != 10 {
		t.Fatalf("rounding individual samples lost cumulative time: %+v", stats)
	}
}

func TestJSONDecodeDiagnosticsIncludeRejectedRequests(t *testing.T) {
	for _, body := range []string{`{"input":"private-marker",`, `{"input":"private-marker","input":"duplicate"}`, `{"input":"private-marker"}`} {
		server := &Server{turns: ingress.NewTurns()}
		ctx := newTestRequest(t)
		testRequestBody(ctx, body)
		ctx.credential = &apiCredential{Raw: "private-credential"}
		// Invalid JSON fails decoding; valid JSON proceeds to the unavailable
		// billing service. Both must close the decoding observation exactly once.
		if server.startRun(ctx, time.Now()) != nil {
			t.Fatal("request unexpectedly prepared without a runtime")
		}
		stats := server.privateDiagnosticsSnapshot(true).Requests
		if stats.JSONDecode.Active != 0 || stats.JSONDecode.Completed != 1 || stats.JSONDecode.InputBytes != uint64(len(body)) || stats.Preprocessing.Completed != 0 {
			t.Fatalf("decoding was lost or included later work: %+v", stats)
		}
		encoded, err := json.Marshal(stats)
		if err != nil || strings.Contains(string(encoded), "private-") {
			t.Fatalf("request data entered aggregate diagnostics: err=%v", err)
		}
	}
}

// Where policies keep conversations together, requests that share a session, or else a prompt
// cache key, share one order. Every other request draws by its own ID, so the same body sent again
// draws again, and routing.affinity none draws every request by its ID.
func TestTheOrderSeedFollowsTheSessionThenTheCacheKeyThenTheRequestID(t *testing.T) {
	seed := func(body, requestID string, header http.Header, conversation bool) uint64 {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(body), &fields); err != nil {
			t.Fatal(err)
		}
		return orderSeed(fields, header, func() string { return requestID })(conversation)
	}
	session := http.Header{"X-Session-Id": {"s1"}}
	other := http.Header{"X-Session-Id": {"s2"}}
	for _, test := range []struct {
		name                  string
		left, right           string
		leftHeader, rightHead http.Header
		conversation, same    bool
	}{
		{"one prompt cache key", `{"input":"a","prompt_cache_key":"k"}`, `{"input":"b","prompt_cache_key":"k"}`, nil, nil, true, true},
		{"one session", `{"input":"a"}`, `{"input":"b"}`, session, session, true, true},
		{"one session with two prompt cache keys", `{"input":"a","prompt_cache_key":"k"}`, `{"input":"a","prompt_cache_key":"j"}`, session, session, true, true},
		{"two sessions with one prompt cache key", `{"input":"a","prompt_cache_key":"k"}`, `{"input":"a","prompt_cache_key":"k"}`, session, other, true, false},
		{"one body sent twice", `{"input":"a"}`, `{"input":"a"}`, nil, nil, true, false},
		{"one session without affinity", `{"input":"a","prompt_cache_key":"k"}`, `{"input":"b","prompt_cache_key":"k"}`, session, session, false, false},
	} {
		left := seed(test.left, "request-1", test.leftHeader, test.conversation)
		if same := left == seed(test.right, "request-2", test.rightHead, test.conversation); same != test.same {
			t.Errorf("%s: same seed %t, want %t", test.name, same, test.same)
		}
	}
	// The record holds the request ID and the session, so a reader can repeat those draws, and a
	// key or session alone hashes as releases before deterministic orders drew from it.
	for _, test := range []struct {
		body, want   string
		header       http.Header
		conversation bool
	}{
		{`{"input":"a"}`, "request-1", nil, true},
		{`{"input":"a","prompt_cache_key":"k"}`, "k", nil, true},
		{`{"input":"a","prompt_cache_key":"k"}`, "s1", session, true},
		{`{"input":"a","prompt_cache_key":"k"}`, "request-1", session, false},
	} {
		sum := sha512.Sum512([]byte(test.want))
		if got := seed(test.body, "request-1", test.header, test.conversation); got != binary.BigEndian.Uint64(sum[:8]) {
			t.Errorf("seed of %s (conversation %t) is not the hash of %q", test.body, test.conversation, test.want)
		}
	}
}
