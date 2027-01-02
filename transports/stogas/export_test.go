package stogas

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/processing"
	"github.com/maximhq/bifrost/transports/stogas/processing/exporter"
	"github.com/maximhq/bifrost/transports/stogas/processing/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient/webhooktest"
)

type exportTestLease struct{}

func (exportTestLease) Add(int)  {}
func (exportTestLease) Release() {}

// The request record marks export only when a destination gets the record,
// and only then does the record leave.
func TestExportFollowsTheRequestOutcome(t *testing.T) {
	var received atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { received.Add(1) }))
	defer receiver.Close()
	engine := exporter.New(context.Background(), exporter.Options{
		Receivers: webhookclient.Options{Gateway: webhooktest.Gateway{}, Local: true}, Trials: webhooktest.Gateway{},
		NewLease: func(string) exporter.Lease { return exportTestLease{} }, Room: 1 << 20,
	})
	defer engine.Close()
	failures := &exportconfig.Config{Destinations: []exportconfig.Destination{{URL: receiver.URL, Sample: &exportconfig.Sample{0, 1, 0, 1, 0}}}}
	served := []billing.ProviderAttempt{{Status: "success"}}
	failed := []billing.ProviderAttempt{{Status: "timeout"}}

	finish := func(attempts []billing.ProviderAttempt) *billing.RequestEvent {
		state := testState(&State{RequestID: "request", Export: engine.Start(failures, "organization", "request", "", exporter.Trace{})})
		// An earlier pass over the same event may have marked it.
		state.FinalEvent = &billing.RequestEvent{RequestID: "request", ProviderAttempts: attempts, Processing: processing.Metrics{Export: &processing.ExportMetrics{}}}
		finalizeExportMetrics(state)
		marked := state.FinalEvent.Processing.Export != nil
		FinalizeExportState(state)
		if state.Export != nil || marked != (state.FinalEvent.Processing.Export != nil) {
			t.Fatal("finishing the export kept the capture or changed the record's mark")
		}
		return state.FinalEvent
	}
	if event := finish(served); event.Processing.Export != nil {
		t.Fatal("a served request is marked as exported to a destination that gets only failures")
	}
	if event := finish(failed); event.Processing.Export == nil {
		t.Fatal("a failed request is not marked as exported")
	}
	deadline := time.Now().Add(10 * time.Second)
	for engine.Diagnostics().Delivered != 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if d := engine.Diagnostics(); received.Load() != 1 || d.Delivered != 1 || d.ReservedBytes != 0 || d.Failed != 0 {
		t.Fatalf("received %d records, diagnostics %+v", received.Load(), d)
	}

	// Without a capture, the record carries no mark.
	state := testState(&State{RequestID: "request", FinalEvent: &billing.RequestEvent{ProviderAttempts: failed, Processing: processing.Metrics{Export: &processing.ExportMetrics{}}}})
	finalizeExportMetrics(state)
	if state.FinalEvent.Processing.Export != nil {
		t.Fatal("a request without a capture is marked as exported")
	}
}
