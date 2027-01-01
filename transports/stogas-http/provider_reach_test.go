package stogashttp

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
	"github.com/maximhq/bifrost/transports/stogas/providerio"
	"github.com/valyala/fasthttp"
)

// Unanswered calls count until any provider answers. The monitor needs two
// providers unanswered, so one provider's outage is not this gateway's fault.
func TestProviderReachCountsUnansweredProvidersUntilAnAnswer(t *testing.T) {
	var reach providerReach
	if diagnostics := reach.diagnostics(); diagnostics != (providerReachDiagnostics{}) {
		t.Fatalf("new reach = %+v", diagnostics)
	}
	unanswered := func(provider schemas.ModelProvider, ended outcome.Outcome) {
		reach.observe(provider, outcome.Raise(outcome.New(ended)), false)
	}
	unanswered(schemas.OpenAI, outcome.ConnectionError)
	first := reach.diagnostics()
	if first.Unanswered != 1 || first.UnansweredProviders != 1 || first.UnansweredSince == nil || !first.UnansweredSince.Equal(*first.LastUnansweredAt) {
		t.Fatalf("after a connection failure: %+v", first)
	}
	time.Sleep(2 * time.Millisecond)
	// Timeouts are unanswered too: a dropped connection times out instead of
	// failing. Cancellations and this gateway's own failures change nothing.
	unanswered(schemas.Anthropic, outcome.Timeout)
	unanswered(schemas.OpenAI, outcome.Cancelled)
	unanswered(schemas.Gemini, outcome.Unknown)
	second := reach.diagnostics()
	if second.Unanswered != 2 || second.UnansweredProviders != 2 || !second.UnansweredSince.Equal(*first.UnansweredSince) ||
		!second.LastUnansweredAt.After(*first.LastUnansweredAt) {
		t.Fatalf("after a timeout: %+v", second)
	}
	// A provider that answered was reached, whatever its status says, its own
	// timeout included, and also when its connection broke in the middle of a reply.
	for name, failure := range map[string]*schemas.BifrostError{
		"a refusal":            providerAnswered(http.StatusUnauthorized, nil, `{}`),
		"its own timeout":      providerAnswered(http.StatusGatewayTimeout, nil, `{}`),
		"a reply that stopped": outcome.Raise(outcome.New(outcome.ConnectionError)),
		"a success":            nil,
	} {
		unanswered(schemas.OpenAI, outcome.ConnectionError)
		before := reach.diagnostics()
		reach.observe(schemas.Gemini, failure, true)
		if after := reach.diagnostics(); before.UnansweredProviders == 0 || after.Unanswered != before.Unanswered || after.UnansweredProviders != 0 ||
			after.UnansweredSince != nil || !after.LastUnansweredAt.Equal(*before.LastUnansweredAt) {
			t.Fatalf("after %s: %+v", name, after)
		}
	}
}

func TestProviderCallsReportTheirReach(t *testing.T) {
	ctx := &requestContext{writer: &sessionResponse{}, request: httptest.NewRequest(http.MethodPost, "/v1/responses", nil)}
	request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	defer cancel()
	server := &Server{}
	run := testRun(server, ctx, request, stogas.NewState(testResolution(), ""), cancel)
	result := <-startProviderCall(run, 0, func(*schemas.BifrostContext, *schemas.BifrostRequest) (string, *schemas.BifrostError) {
		return "", outcome.Raise(outcome.New(outcome.ConnectionError))
	})
	if !result.called || server.providers.diagnostics().UnansweredProviders != 1 {
		t.Fatalf("called = %t, reach = %+v", result.called, server.providers.diagnostics())
	}
	// A panic is this gateway's failure, not a provider's answer.
	result = <-startProviderCall(run, 0, func(*schemas.BifrostContext, *schemas.BifrostRequest) (string, *schemas.BifrostError) {
		panic(http.ErrAbortHandler)
	})
	if result.panic == nil || server.providers.diagnostics().UnansweredSince == nil {
		t.Fatalf("panic = %v, reach = %+v", result.panic, server.providers.diagnostics())
	}
	// The transport's record of the answer counts, whatever the call makes of it.
	provider := httptest.NewServer(http.NotFoundHandler())
	defer provider.Close()
	client := &fasthttp.Client{Transport: providerio.NewTransport(1<<20, false)}
	defer client.CloseIdleConnections()
	result = <-startProviderCall(run, 0, func(attempt *schemas.BifrostContext, _ *schemas.BifrostRequest) (string, *schemas.BifrostError) {
		providerio.RecordStatus(attempt)
		call, reply := fasthttp.AcquireRequest(), fasthttp.AcquireResponse()
		call.SetRequestURI(provider.URL)
		if err := providerutils.DoStreamingRequest(attempt, client, call, reply); err != nil {
			t.Error(err)
		}
		return "", outcome.Raise(outcome.ErrInvalidAnswer)
	})
	if !result.called || server.providers.diagnostics().UnansweredSince != nil {
		t.Fatalf("called = %t, reach = %+v", result.called, server.providers.diagnostics())
	}
}

// The peak covers the last one to two minutes and calls that started earlier
// and still run, so a monitor that reads once a minute sees every saturation.
func TestProviderCallsReportRecentPeakPerProvider(t *testing.T) {
	var calls providerCalls
	start := time.Date(2026, 10, 28, 12, 0, 10, 0, time.UTC)
	if got := calls.diagnostics(start); got != (providerCallDiagnostics{Connections: stogas.ProviderConnections}) {
		t.Fatalf("no calls = %+v", got)
	}
	var ends []func()
	for range 3 {
		ends = append(ends, calls.begin(schemas.OpenAI, start))
	}
	long := calls.begin(schemas.Anthropic, start)
	ends = append(ends, calls.begin(schemas.Anthropic, start))
	if got := calls.diagnostics(start).Open; got != 5 {
		t.Fatalf("calls of both providers = %d, want 5", got)
	}
	for _, end := range ends {
		end()
	}
	want := providerCallDiagnostics{Connections: stogas.ProviderConnections, Open: 1, RecentPeak: 3, RecentPeakProvider: string(schemas.OpenAI)}
	if got := calls.diagnostics(start); got != want {
		t.Fatalf("after a burst = %+v, want %+v", got, want)
	}
	// The next minute still reports the last minute's peak.
	if got := calls.diagnostics(start.Add(time.Minute)); got != want {
		t.Fatalf("a minute later = %+v, want %+v", got, want)
	}
	// After that only the call that still runs counts.
	want = providerCallDiagnostics{Connections: stogas.ProviderConnections, Open: 1, RecentPeak: 1, RecentPeakProvider: string(schemas.Anthropic)}
	if got := calls.diagnostics(start.Add(2 * time.Minute)); got != want {
		t.Fatalf("two minutes later = %+v, want %+v", got, want)
	}
	long()
	if got := calls.diagnostics(start.Add(5 * time.Minute)); got != (providerCallDiagnostics{Connections: stogas.ProviderConnections}) {
		t.Fatalf("after every call ended = %+v", got)
	}
}

// A call counts while it runs, and a panic still ends it.
func TestStartProviderCallCountsRunningCalls(t *testing.T) {
	ctx := &requestContext{writer: &sessionResponse{}, request: httptest.NewRequest(http.MethodPost, "/v1/responses", nil)}
	request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	defer cancel()
	server := &Server{}
	release := make(chan struct{})
	running := make(chan struct{})
	run := testRun(server, ctx, request, stogas.NewState(testResolution(), ""), cancel)
	ready := startProviderCall(run, 0, func(*schemas.BifrostContext, *schemas.BifrostRequest) (string, *schemas.BifrostError) {
		close(running)
		<-release
		panic("provider")
	})
	<-running
	if got := server.providerCalls.diagnostics(time.Now()); got.RecentPeak != 1 {
		t.Fatalf("while running = %+v", got)
	}
	close(release)
	if result := <-ready; result.panic == nil {
		t.Fatal("the panic was not reported")
	}
	server.providerCalls.mu.Lock()
	defer server.providerCalls.mu.Unlock()
	for provider, calls := range server.providerCalls.running {
		if calls != 0 {
			t.Fatalf("%s still counts %d calls", provider, calls)
		}
	}
}
