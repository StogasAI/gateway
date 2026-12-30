package stogas

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/processing"
)

func TestUpstreamRecordReadsEachProvidersHeaders(t *testing.T) {
	reply := &schemas.BifrostResponse{ResponsesResponse: &schemas.BifrostResponsesResponse{Model: "customer-sol"}}
	for _, test := range []struct {
		provider schemas.ModelProvider
		headers  map[string]string
		want     billing.UpstreamRecord
	}{
		{schemas.OpenAI, map[string]string{"X-Request-Id": "req_1"}, billing.UpstreamRecord{RequestID: "req_1", Model: "customer-sol"}},
		{schemas.Anthropic, map[string]string{"Request-Id": "req_011", "X-Request-Id": "proxy"}, billing.UpstreamRecord{RequestID: "req_011", Model: "customer-sol"}},
		// Azure's reply names the deployment that the customer chose, so only its header names
		// the model. x-ms-region may name the account's location rather than where the call ran,
		// so the record leaves it out.
		{schemas.Azure, map[string]string{
			"x-request-id": "x-1", "apim-request-id": "apim-1",
			"x-ms-served-model": "gpt-5.6-sol-2026-07-09", "x-ms-region": "West US 3",
		}, billing.UpstreamRecord{RequestID: "apim-1", Model: "gpt-5.6-sol-2026-07-09"}},
		{schemas.Azure, map[string]string{"x-request-id": "x-1"}, billing.UpstreamRecord{RequestID: "x-1"}},
		// Claude on Azure sends no such header, and its reply names the model, not the deployment.
		{schemas.Azure, map[string]string{"apim-request-id": "apim-2", "request-id": "req_3"}, billing.UpstreamRecord{RequestID: "apim-2", Model: "customer-sol"}},
		{catalog.ProviderAWS, map[string]string{"request-id": "req_2", "X-Amzn-Requestid": "aws-2"}, billing.UpstreamRecord{RequestID: "aws-2", Model: "customer-sol"}},
		{catalog.ProviderGoogleCloud, nil, billing.UpstreamRecord{Model: "customer-sol"}},
	} {
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		if test.headers != nil {
			ctx.SetValue(schemas.BifrostContextKeyProviderResponseHeaders, test.headers)
		}
		resolution := &catalog.ResolvedRequest{Provider: test.provider}
		if test.headers["request-id"] == "req_3" {
			resolution.Deployment.RouteID = "azure-anthropic-messages"
		}
		if got := readUpstreamRecord(ctx, resolution, reply); !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s %v: record = %#v, want %#v", test.provider, test.headers, got, test.want)
		}
	}
}

func TestProviderAttemptInputsKeepEarlierErrorsAndProjectTheFinalFailure(t *testing.T) {
	base := time.Now().UTC().Add(-time.Second)
	primaryStatus := 503
	fallbackStatus := 429
	primaryError := &schemas.BifrostError{StatusCode: &primaryStatus, Error: &schemas.ErrorField{Message: "primary unavailable"}}
	fallbackError := &schemas.BifrostError{StatusCode: &fallbackStatus, Error: &schemas.ErrorField{Message: "fallback rate limited"}}
	state := testState(&State{})
	primary := state.beginAttempt(base)
	state.Attempts.finish(primary, base.Add(20*time.Millisecond), nil, primaryError)
	fallback := state.beginAttempt(base.Add(30 * time.Millisecond))
	state.Attempts.finish(fallback, base.Add(70*time.Millisecond), nil, fallbackError)

	attempts := state.providerAttemptInputs()
	if len(attempts) != 2 || attempts[0].Error != primaryError || attempts[1].Error != fallbackError {
		t.Fatalf("attempt errors were reassigned: %#v", attempts)
	}

	protocolStatus := 502
	protocolError := &schemas.BifrostError{StatusCode: &protocolStatus, Error: &schemas.ErrorField{Message: "missing usage"}}
	state.BifrostError = protocolError
	attempts = state.providerAttemptInputs()
	if attempts[0].Error != primaryError || attempts[1].Error != protocolError {
		t.Fatalf("final protocol failure was not projected onto the final attempt: %#v", attempts)
	}
}

// A call that nothing ended, such as one of a request that the gateway gave up, ends with its record, and
// once ended it keeps its end.
func TestACallThatNothingEndedEndsWithTheRecord(t *testing.T) {
	state := testState(&State{})
	started := time.Now()
	first := state.beginAttempt(started)
	last := state.beginAttempt(started.Add(-time.Minute))
	if first.CompletedAt != started {
		t.Fatalf("the next call ended the first at %v, want its own start %v, before which no call ends", first.CompletedAt, started)
	}
	attempts := state.providerAttemptInputs()
	ended := attempts[1].CompletedAt
	if len(attempts) != 2 || ended.Before(started) || time.Since(ended) > time.Minute {
		t.Fatalf("calls %+v, want the last one to end with the record", attempts)
	}
	state.Attempts.EndLast()
	state.Attempts.finish(last, ended.Add(time.Hour), nil, nil)
	if got := state.providerAttemptInputs()[1].CompletedAt; got != ended {
		t.Fatalf("an ended call ended again at %v, want %v", got, ended)
	}
}

// TestProcessingTimeOutsideCalls checks which processing time the record takes out of the gateway's
// own time: the work before the first provider call and after the last one until the response was ready.
// The work between the first call's start and the last call's end lies in the provider's time already,
// and work for the record alone, such as naming the language of a reply that broke off, keeps no client
// waiting.
func TestProcessingTimeOutsideCalls(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/chat/completions", Body: []byte(`{"model":"deployment:anthropic-claude-haiku-5-5","messages":[{"role":"user","content":"hi"}]}`)})
	if err != nil {
		t.Fatal(err)
	}
	state := NewState(resolution, "sk-test")
	clock := resolution.ProcessingClock()
	before := clock.Total() + 3*time.Millisecond
	clock.Add(processing.Screening, 3*time.Millisecond)
	if got := state.processingTimeOutsideCalls(); got != before {
		t.Fatalf("without a call: %v, want all %v", got, before)
	}
	first := state.beginAttempt(time.Now())
	clock.Add(processing.ResponseRedaction, 5*time.Millisecond)
	state.Attempts.finish(first, time.Now(), nil, nil)
	clock.Add(processing.Screening, 7*time.Millisecond)
	second := state.beginAttempt(time.Now())
	clock.Add(processing.ResponseRedaction, 11*time.Millisecond)
	if got := state.processingTimeOutsideCalls(); got != before {
		t.Fatalf("during the last call: %v, want %v", got, before)
	}
	state.Attempts.finish(second, time.Now(), nil, nil)
	clock.Add(processing.Export, 13*time.Millisecond)
	if got := state.processingTimeOutsideCalls(); got != before+13*time.Millisecond {
		t.Fatalf("after the last call: %v, want %v", got, before+13*time.Millisecond)
	}
	state.MarkResponseReady()
	clock.Add(processing.Classification, 17*time.Millisecond)
	state.MarkResponseReady()
	if got := state.processingTimeOutsideCalls(); got != before+13*time.Millisecond {
		t.Fatalf("after the response was ready: %v, want %v", got, before+13*time.Millisecond)
	}
}

// A client that leaves during a call makes the response ready while the provider still answers, so that no
// work after that moment counts, also not the work before the call twice.
func TestProcessingTimeOfAStreamWhoseClientLeft(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/chat/completions", Body: []byte(`{"model":"deployment:anthropic-claude-haiku-5-5","messages":[{"role":"user","content":"hi"}],"stream":true}`)})
	if err != nil {
		t.Fatal(err)
	}
	state := NewState(resolution, "sk-test")
	clock := resolution.ProcessingClock()
	clock.Add(processing.Screening, 3*time.Millisecond)
	before := clock.Total()
	call := state.beginAttempt(time.Now())
	clock.Add(processing.ResponseRedaction, 5*time.Millisecond)
	state.MarkResponseReady()
	clock.Add(processing.ResponseRedaction, 7*time.Millisecond)
	state.Attempts.finish(call, time.Now(), nil, nil)
	clock.Add(processing.Classification, 11*time.Millisecond)
	if got := state.processingTimeOutsideCalls(); got != before {
		t.Fatalf("processing time = %v, want the %v before the call", got, before)
	}
}
