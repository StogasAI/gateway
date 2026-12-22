package billing

import (
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
)

func TestProviderAttemptStatusUsesCanonicalResponseTerminal(t *testing.T) {
	refusal := "refusal"
	contentFilter := string(schemas.ResponsesResponseIncompleteReasonContentFilter)
	tests := []struct {
		name     string
		response *schemas.BifrostResponse
		want     string
	}{
		{
			name: "ordinary success",
			response: &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
				FinishReason: schemas.Ptr("stop"),
			}}}},
			want: "success",
		},
		{
			name: "classifier refusal",
			response: &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
				FinishReason: &refusal,
			}}}},
			want: "content_filter",
		},
		{
			name: "responses content filter",
			response: &schemas.BifrostResponse{ResponsesResponse: &schemas.BifrostResponsesResponse{
				IncompleteDetails: &schemas.ResponsesResponseIncompleteDetails{Reason: contentFilter},
			}},
			want: "content_filter",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := providerAttemptStatus(nil, tt.response, false); got != tt.want {
				t.Fatalf("providerAttemptStatus = %s, want %s", got, tt.want)
			}
		})
	}

	// OpenAI ends a reply that carries a refusal with the finish reason stop.
	if got := providerAttemptStatus(nil, tests[0].response, true); got != "content_filter" {
		t.Fatalf("refusal content must count as a refusal, got %s", got)
	}
	status := 502
	err := &schemas.BifrostError{StatusCode: &status}
	if got := providerAttemptStatus(err, tests[1].response, true); got != "provider_error" {
		t.Fatalf("terminal error must take precedence over response metadata, got %s", got)
	}
}

func TestFinishReasonReadsResponsesIncompleteDetails(t *testing.T) {
	truncated := &schemas.BifrostResponsesResponse{
		IncompleteDetails: &schemas.ResponsesResponseIncompleteDetails{Reason: schemas.ResponsesResponseIncompleteReasonMaxOutputTokens},
	}
	for name, response := range map[string]*schemas.BifrostResponse{
		"response": {ResponsesResponse: truncated},
		"stream":   {ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{Response: truncated}},
	} {
		if got := finishReason(response); got != "max_output_tokens" {
			t.Fatalf("%s: finishReason = %q, want max_output_tokens", name, got)
		}
	}
	stopped := &schemas.BifrostResponse{ResponsesResponse: &schemas.BifrostResponsesResponse{
		StopReason:        schemas.Ptr("max_tokens"),
		IncompleteDetails: truncated.IncompleteDetails,
	}}
	if got := finishReason(stopped); got != "max_tokens" {
		t.Fatalf("a provider's stop reason must win over incomplete details, got %q", got)
	}
	if got := finishReason(&schemas.BifrostResponse{ResponsesResponse: &schemas.BifrostResponsesResponse{}}); got != "" {
		t.Fatalf("a complete OpenAI response names no reason, got %q", got)
	}
}

func TestProviderTelemetryCannotExpandTheRequestLog(t *testing.T) {
	requestID := strings.Repeat("r", maxProviderResponseIDBytes+1)
	finishReason := strings.Repeat("f", maxProviderReasonBytes+1)
	response := &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{
		ID: requestID,
		Choices: []schemas.BifrostResponseChoice{{
			FinishReason: &finishReason,
		}},
	}}
	attempts := requestProviderAttempts(EventInput{ProviderAttempts: []ProviderAttemptInput{{
		Provider: strings.Repeat("p", maxProviderNameBytes+1),
		Response: response,
		Upstream: UpstreamRecord{
			RequestID: strings.Repeat("q", maxProviderRequestIDBytes+1),
			Model:     "gpt-5\n2026",
		},
	}}}, time.Unix(1, 0), 1)
	if len(attempts) != 1 || attempts[0].Provider != "" || attempts[0].ProviderResponseID != "" || attempts[0].FinishReason != "" ||
		attempts[0].ProviderRequestID != "" || attempts[0].ProviderModel != "" {
		t.Fatalf("oversized provider telemetry was retained: %#v", attempts)
	}
}

func TestFailedAttemptsRecordOnlyWhatTheProviderSaid(t *testing.T) {
	at := time.Unix(1, 0)
	code, status := "server_is_overloaded", 503
	attempts := requestProviderAttempts(EventInput{ProviderAttempts: []ProviderAttemptInput{
		// An error inside a reply that began as a success, one with its own HTTP status, and a call
		// that got no answer.
		{Error: &schemas.BifrostError{Error: &schemas.ErrorField{Code: &code}}, Upstream: UpstreamRecord{Status: 200}},
		{Error: &schemas.BifrostError{StatusCode: &status}, Upstream: UpstreamRecord{Status: 503}},
		{Error: outcome.Raise(outcome.New(outcome.ConnectionError))},
	}}, at, 0)
	want := []struct {
		status, code string
		statusCode   int
	}{{"provider_overloaded", code, 200}, {"provider_unavailable", "", 503}, {"connection_error", "", 0}}
	if len(attempts) != len(want) {
		t.Fatalf("recorded %d attempts", len(attempts))
	}
	for index, attempt := range attempts {
		recorded := 0
		if attempt.StatusCode != nil {
			recorded = *attempt.StatusCode
		}
		if attempt.Status != want[index].status || string(attempt.ErrorCode) != want[index].code || recorded != want[index].statusCode || attempt.FinishReason != "" {
			t.Errorf("attempt %d is recorded as %+v, want %+v", index+1, attempt, want[index])
		}
	}
}
