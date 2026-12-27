package stogas

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/plugins"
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
			resolution.Deployment.Upstream.ModelFormat = "Anthropic"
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
	state := &State{}
	primary := state.beginProviderAttempt(base)
	state.finishProviderAttempt(primary, base.Add(20*time.Millisecond), nil, primaryError)
	fallback := state.beginProviderAttempt(base.Add(30 * time.Millisecond))
	state.finishProviderAttempt(fallback, base.Add(70*time.Millisecond), nil, fallbackError)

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

// TestPluginTimeOutsideCalls checks which plugin time the record takes out of the gateway's own
// time: the work before the first provider call and after the last one. The work between the
// first call's start and the last call's end lies in the provider's time already.
func TestPluginTimeOutsideCalls(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/chat/completions", Body: []byte(`{"model":"deployment:anthropic-claude-haiku-5-5","messages":[{"role":"user","content":"hi"}]}`)})
	if err != nil {
		t.Fatal(err)
	}
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	clock := resolution.PluginClock()
	before := clock.Total() + 3*time.Millisecond
	clock.Add(plugins.Screening, 3*time.Millisecond)
	if got := state.pluginTimeOutsideCalls(); got != before {
		t.Fatalf("without a call: %v, want all %v", got, before)
	}
	first := state.beginProviderAttempt(time.Now())
	clock.Add(plugins.ResponseRedaction, 5*time.Millisecond)
	state.finishProviderAttempt(first, time.Now(), nil, nil)
	clock.Add(plugins.Screening, 7*time.Millisecond)
	second := state.beginProviderAttempt(time.Now())
	clock.Add(plugins.ResponseRedaction, 11*time.Millisecond)
	if got := state.pluginTimeOutsideCalls(); got != before {
		t.Fatalf("during the last call: %v, want %v", got, before)
	}
	state.finishProviderAttempt(second, time.Now(), nil, nil)
	clock.Add(plugins.Export, 13*time.Millisecond)
	if got := state.pluginTimeOutsideCalls(); got != before+13*time.Millisecond {
		t.Fatalf("after the last call: %v, want %v", got, before+13*time.Millisecond)
	}
}
