package stogashttp

import (
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
)

func TestRequestDrainRejectsNewWorkAndWaitsForEveryActiveRequest(t *testing.T) {
	drain := newRequestDrain()
	if !drain.begin() {
		t.Fatal("request drain rejected first request before draining")
	}
	if !drain.begin() {
		t.Fatal("request drain rejected work before draining")
	}
	drain.leave()
	drain.leave()
	if !drain.serves() || !drain.diagnostics().Draining || !drain.begin() {
		t.Fatal("a gateway that leaves refused a request")
	}
	drain.end()
	if active := drain.diagnostics().Active; active != 3 {
		t.Fatalf("%d active, not both requests and the drain itself", active)
	}
	idle := drain.close()
	if drain.begin() || drain.serves() {
		t.Fatal("request drain accepted work after it closed")
	}
	drain.leave()
	if state := drain.diagnostics(); state.Active != 2 || !state.Draining {
		t.Fatalf("a repeated command changed a closed drain: %+v", state)
	}
	drain.end()
	select {
	case <-idle:
		t.Fatal("request drain completed with active work")
	default:
	}
	drain.end()
	select {
	case <-idle:
	case <-time.After(time.Second):
		t.Fatal("request drain did not complete at zero active requests")
	}
}

func TestServerDrainWaitsForActiveRequest(t *testing.T) {
	server := &Server{requests: newRequestDrain()}
	if !server.requests.begin() {
		t.Fatal("request drain rejected work before draining")
	}
	done := make(chan struct{})
	go func() {
		server.shutdownWithContext(t.Context())
		close(done)
	}()

	// A server that never starts draining fails at go test's -timeout.
	for !server.requests.diagnostics().Draining {
		time.Sleep(time.Millisecond)
	}
	select {
	case <-done:
		t.Fatal("server drain completed with an active request")
	default:
	}

	server.requests.end()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("server drain did not complete after the active request")
	}
}

func TestGuestShutdownBudgetPreservesRequestLifetimeAndHardCap(t *testing.T) {
	if downstreamWriteIdleTimeout != time.Minute {
		t.Fatalf("downstream write idle timeout = %s, want 1m", downstreamWriteIdleTimeout)
	}
	if serverShutdownTimeout != 5*time.Minute {
		t.Fatalf("server shutdown timeout = %s, want 5m", serverShutdownTimeout)
	}
	if got := billing.GatewayRequestLifetime + serverShutdownTimeout; got != guestShutdownHardCap || got > 65*time.Minute {
		t.Fatalf("guest shutdown budget = %s, want %s", got, guestShutdownHardCap)
	}
}
