package stogas

import (
	"context"
	"fmt"
	"github.com/maximhq/bifrost/transports/stogas/money"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	bifrost "github.com/maximhq/bifrost/core"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/plugins"
)

func TestBifrostRetryFeedsProviderAttemptsIntoFinalEvent(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(5 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = fmt.Fprint(w, `{"error":{"message":"upstream unavailable","type":"server_error"}}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"id":"provider-request","object":"chat.completion","created":1,"model":"gpt-5","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`)
	}))
	t.Cleanup(server.Close)

	providerConfig := newProviderConfig(server.URL, true, false)
	providerConfig.OpenAIConfig = &schemas.OpenAIConfig{DisableStore: true}
	providerConfig.NetworkConfig.MaxRetries = 1
	providerConfig.NetworkConfig.RetryBackoffInitial = time.Millisecond
	providerConfig.NetworkConfig.RetryBackoffMax = time.Millisecond
	providerAccount := &account{
		keys: map[schemas.ModelProvider]schemas.Key{
			schemas.OpenAI: {
				ID:      "openai-test",
				Name:    "openai-test",
				Value:   *schemas.NewSecretVar("sk-test"),
				Models:  schemas.WhiteList{"*"},
				Weight:  1,
				Enabled: schemas.Ptr(true),
			},
		},
		providerConfigs: map[schemas.ModelProvider]schemas.ProviderConfig{
			schemas.OpenAI: providerConfig,
		},
	}
	tracer := newProviderAttemptTracer(schemas.DefaultTracer())
	client, err := bifrost.Init(context.Background(), schemas.BifrostConfig{
		Account:         providerAccount,
		InitialPoolSize: 1,
		Logger:          bifrost.NewDefaultLogger(schemas.LogLevelError),
		Tracer:          tracer,
	})
	if err != nil {
		t.Fatalf("initialize Bifrost: %v", err)
	}
	t.Cleanup(client.Shutdown)

	state := &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{
				Route:       catalog.RouteChat,
				RequestType: schemas.ChatCompletionRequest,
				Provider:    schemas.OpenAI,
				Model:       "gpt-5",
			},
			Authorization: &billing.Authorization{
				AuthorizedBilledCostUSD: new(money.USD),
				ProviderKey:             "openai",
				RequestID:               "request-real-retry",
			},
		},
		StartedAt:       time.Now().UTC(),
		RequestType:     string(schemas.ChatCompletionRequest),
		UpstreamCostUSD: "0",
	}
	ctx := schemas.NewBifrostContext(context.Background(), time.Now().Add(10*time.Second))
	SetState(ctx, state)
	response, bifrostErr := client.ChatCompletionRequest(ctx, &schemas.BifrostChatRequest{
		Provider: schemas.OpenAI,
		Model:    "gpt-5",
		Input: []schemas.ChatMessage{{
			Role:    schemas.ChatMessageRoleUser,
			Content: &schemas.ChatMessageContent{ContentStr: schemas.Ptr("hello")},
		}},
	})
	state.MarkProviderCompleted()
	if bifrostErr != nil {
		t.Fatalf("Bifrost retry returned error after %d requests: %s", hits.Load(), bifrostErr.GetErrorString())
	}
	if response == nil {
		t.Fatal("Bifrost retry returned no response")
	}
	state.Response = &schemas.BifrostResponse{ChatResponse: response}

	event := PrepareFinalState(state)
	if event == nil {
		t.Fatal("PrepareFinalState returned nil")
	}
	if hits.Load() != 2 || len(event.ProviderAttempts) != 2 {
		t.Fatalf("real retry hits=%d attempts=%#v", hits.Load(), event.ProviderAttempts)
	}
	if event.ProviderAttempts[0].Provider != "openai" || event.ProviderAttempts[1].Provider != "openai" {
		t.Fatalf("provider re-entry path = %#v", event.ProviderAttempts)
	}
	if event.ProviderAttempts[0].Status != "provider_unavailable" || event.ProviderAttempts[1].Status != "success" {
		t.Fatalf("provider statuses = %#v", event.ProviderAttempts)
	}
	if event.ProviderAttempts[0].LatencyMS == 0 || event.ProviderAttempts[1].LatencyMS == 0 {
		t.Fatalf("provider attempt timing was not captured: %#v", event.ProviderAttempts)
	}
	// The second call starts after the first one ends.
	if first, second := event.ProviderAttempts[0], event.ProviderAttempts[1]; second.StartMS < first.StartMS+first.LatencyMS {
		t.Fatalf("provider calls overlap: %#v", event.ProviderAttempts)
	}
}

func TestProviderAttemptTracerFeedsRetrySequenceIntoFinalEvent(t *testing.T) {
	base := time.Now().UTC().Add(-time.Second)
	timestamps := []time.Time{
		base.Add(10 * time.Millisecond),
		base.Add(40 * time.Millisecond),
		base.Add(55 * time.Millisecond),
		base.Add(145 * time.Millisecond),
	}
	nextTimestamp := 0
	tracer := newProviderAttemptTracer(schemas.DefaultTracer())
	tracer.now = func() time.Time {
		if nextTimestamp >= len(timestamps) {
			t.Fatalf("provider attempt tracer requested an unexpected timestamp")
		}
		value := timestamps[nextTimestamp]
		nextTimestamp++
		return value
	}

	finalResponse := &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{ID: "provider-request"}}
	statusCode := 502
	firstError := &schemas.BifrostError{
		StatusCode: &statusCode,
		Error:      &schemas.ErrorField{Message: "upstream unavailable"},
	}
	state := &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{
				Route:       catalog.RouteChat,
				RequestType: schemas.ChatCompletionRequest,
				Provider:    schemas.OpenAI,
				Model:       "gpt-5",
			},
			Authorization: &billing.Authorization{
				AuthorizedBilledCostUSD: new(money.USD),
				ProviderKey:             "openai",
				RequestID:               "request-1",
			},
		},
		StartedAt:           base,
		RequestType:         string(schemas.ChatCompletionRequest),
		ProviderCompletedAt: base.Add(150 * time.Millisecond),
		Response:            finalResponse,
		UpstreamCostUSD:     "0",
	}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	SetState(ctx, state)

	_, first := tracer.StartSpan(ctx, "chat gpt-5", schemas.SpanKindLLMCall)
	tracer.SetAttribute(first, schemas.AttrBifrostProviderName, "openai")
	tracer.PopulateLLMResponseAttributes(ctx, first, nil, firstError)
	tracer.EndSpan(first, schemas.SpanStatusError, "request failed")

	_, retry := tracer.StartSpan(ctx, "retry.attempt.1", schemas.SpanKindRetry)
	tracer.SetAttribute(retry, schemas.AttrBifrostProviderName, "openai")
	tracer.PopulateLLMResponseAttributes(ctx, retry, finalResponse, nil)
	tracer.EndSpan(retry, schemas.SpanStatusOk, "")

	event := PrepareFinalState(state)
	if event == nil {
		t.Fatal("PrepareFinalState returned nil")
	}
	if len(event.ProviderAttempts) != 2 {
		t.Fatalf("provider attempts = %#v, want two attempts", event.ProviderAttempts)
	}
	firstAttempt, retryAttempt := event.ProviderAttempts[0], event.ProviderAttempts[1]
	if firstAttempt.Provider != "openai" || retryAttempt.Provider != "openai" {
		t.Fatalf("provider re-entry was not preserved: %#v", event.ProviderAttempts)
	}
	if firstAttempt.LatencyMS != 30 || retryAttempt.LatencyMS != 90 {
		t.Fatalf("provider attempt latencies = %d,%d, want 30,90", firstAttempt.LatencyMS, retryAttempt.LatencyMS)
	}
	if firstAttempt.Status != "provider_error" || retryAttempt.Status != "success" {
		t.Fatalf("provider attempt statuses = %q,%q", firstAttempt.Status, retryAttempt.Status)
	}
	if retryAttempt.ProviderResponseID != "provider-request" {
		t.Fatalf("final provider response ID = %q", retryAttempt.ProviderResponseID)
	}
	// Provider time runs from the first call's start at 10 ms to the retry's end at 145 ms.
	if first := event.ProviderAttempts[0]; first.StartMS != 10 || retryAttempt.StartMS+retryAttempt.LatencyMS != 145 {
		t.Fatalf("provider calls = %#v, want a start at 10 ms and an end at 145 ms", event.ProviderAttempts)
	}
}

// Each attempt records the provider's own request ID, which its support uses to find the call.
// A call that gets no reply has none, rather than the previous call's.
func TestBifrostRetriesRecordEachCallsProviderRequestID(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hit := hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch hit {
		case 1:
			w.Header().Set("X-Request-Id", "req_first")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = fmt.Fprint(w, `{"error":{"message":"upstream unavailable","type":"server_error"}}`)
		case 2:
			connection, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = connection.Close()
			}
		default:
			w.Header().Set("X-Request-Id", "req_last")
			_, _ = fmt.Fprint(w, `{"id":"chatcmpl-last","object":"chat.completion","created":1,"model":"gpt-5-2026-01-01","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`)
		}
	}))
	t.Cleanup(server.Close)

	providerConfig := newProviderConfig(server.URL, true, false)
	providerConfig.OpenAIConfig = &schemas.OpenAIConfig{DisableStore: true}
	providerConfig.NetworkConfig.MaxRetries = 2
	providerConfig.NetworkConfig.RetryBackoffInitial = time.Millisecond
	providerConfig.NetworkConfig.RetryBackoffMax = time.Millisecond
	client, err := bifrost.Init(context.Background(), schemas.BifrostConfig{
		Account: &account{
			keys: map[schemas.ModelProvider]schemas.Key{schemas.OpenAI: {
				ID: "openai-test", Name: "openai-test", Value: *schemas.NewSecretVar("sk-test"),
				Models: schemas.WhiteList{"*"}, Weight: 1, Enabled: schemas.Ptr(true),
			}},
			providerConfigs: map[schemas.ModelProvider]schemas.ProviderConfig{schemas.OpenAI: providerConfig},
		},
		InitialPoolSize: 1,
		Logger:          bifrost.NewDefaultLogger(schemas.LogLevelError),
		Tracer:          newProviderAttemptTracer(schemas.DefaultTracer()),
	})
	if err != nil {
		t.Fatalf("initialize Bifrost: %v", err)
	}
	t.Cleanup(client.Shutdown)

	state := &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{
				Route: catalog.RouteChat, RequestType: schemas.ChatCompletionRequest, Provider: schemas.OpenAI, Model: "gpt-5",
			},
			Authorization: &billing.Authorization{
				AuthorizedBilledCostUSD: new(money.USD), ProviderKey: "openai", RequestID: "request-provider-ids",
			},
		},
		StartedAt: time.Now().UTC(), RequestType: string(schemas.ChatCompletionRequest), UpstreamCostUSD: "0",
	}
	ctx := schemas.NewBifrostContext(context.Background(), time.Now().Add(10*time.Second))
	SetState(ctx, state)
	response, bifrostErr := client.ChatCompletionRequest(ctx, &schemas.BifrostChatRequest{
		Provider: schemas.OpenAI,
		Model:    "gpt-5",
		Input: []schemas.ChatMessage{{
			Role:    schemas.ChatMessageRoleUser,
			Content: &schemas.ChatMessageContent{ContentStr: schemas.Ptr("hello")},
		}},
	})
	state.MarkProviderCompleted()
	if bifrostErr != nil {
		t.Fatalf("retries returned error after %d requests: %s", hits.Load(), bifrostErr.GetErrorString())
	}
	state.Response = &schemas.BifrostResponse{ChatResponse: response}

	event := PrepareFinalState(state)
	if event == nil || hits.Load() != 3 || len(event.ProviderAttempts) != 3 {
		t.Fatalf("hits=%d event=%#v", hits.Load(), event)
	}
	for index, want := range []billing.ProviderAttempt{
		{ProviderRequestID: "req_first"},
		{},
		{ProviderRequestID: "req_last", ProviderResponseID: "chatcmpl-last", ProviderModel: "gpt-5-2026-01-01"},
	} {
		got := event.ProviderAttempts[index]
		if got.ProviderRequestID != want.ProviderRequestID || got.ProviderResponseID != want.ProviderResponseID ||
			got.ProviderModel != want.ProviderModel {
			t.Errorf("attempt %d = %#v, want provider IDs %#v", index, got, want)
		}
	}
}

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

// The gateway keeps no trace, so core never completes a stream's call through the tracer. The
// stream's record must still name the call, from its headers as it starts and its final response.
func TestStreamedCallRecordsProviderIDsWithoutATrace(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-Request-Id", "req_stream")
		for _, chunk := range []string{
			`{"id":"chatcmpl-stream","object":"chat.completion.chunk","created":1,"model":"gpt-5-2026-01-01","choices":[{"index":0,"delta":{"role":"assistant","content":"ok"},"finish_reason":null}]}`,
			`{"id":"chatcmpl-stream","object":"chat.completion.chunk","created":1,"model":"gpt-5-2026-01-01","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`,
		} {
			_, _ = fmt.Fprintf(w, "data: %s\n\n", chunk)
		}
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	t.Cleanup(server.Close)
	providerConfig := newProviderConfig(server.URL, true, false)
	providerConfig.OpenAIConfig = &schemas.OpenAIConfig{DisableStore: true}
	client, err := bifrost.Init(context.Background(), schemas.BifrostConfig{
		Account: &account{
			keys: map[schemas.ModelProvider]schemas.Key{schemas.OpenAI: {
				ID: "openai-test", Name: "openai-test", Value: *schemas.NewSecretVar("sk-test"),
				Models: schemas.WhiteList{"*"}, Weight: 1, Enabled: schemas.Ptr(true),
			}},
			providerConfigs: map[schemas.ModelProvider]schemas.ProviderConfig{schemas.OpenAI: providerConfig},
		},
		InitialPoolSize: 1,
		Logger:          bifrost.NewDefaultLogger(schemas.LogLevelError),
		// As the gateway runs: no trace, so core stores no deferred stream span.
		Tracer: newProviderAttemptTracer(schemas.DefaultTracer()),
	})
	if err != nil {
		t.Fatalf("initialize Bifrost: %v", err)
	}
	t.Cleanup(client.Shutdown)
	resolution := &catalog.ResolvedRequest{
		Route: catalog.RouteChat, RequestType: schemas.ChatCompletionStreamRequest, Provider: schemas.OpenAI, Model: "gpt-5",
	}
	state := &State{
		Pair: Pair{
			Resolution: resolution,
			Authorization: &billing.Authorization{
				AuthorizedBilledCostUSD: new(money.USD), ProviderKey: "openai", RequestID: "request-stream-ids",
			},
		},
		StartedAt: time.Now().UTC(), RequestType: string(schemas.ChatCompletionStreamRequest), UpstreamCostUSD: "0",
	}
	ctx := schemas.NewBifrostContext(context.Background(), time.Now().Add(10*time.Second))
	SetState(ctx, state)
	stream, bifrostErr := client.ChatCompletionStreamRequest(ctx, &schemas.BifrostChatRequest{
		Provider: schemas.OpenAI,
		Model:    "gpt-5",
		Input: []schemas.ChatMessage{{
			Role:    schemas.ChatMessageRoleUser,
			Content: &schemas.ChatMessageContent{ContentStr: schemas.Ptr("hello")},
		}},
	})
	if bifrostErr != nil {
		t.Fatalf("stream: %s", bifrostErr.GetErrorString())
	}
	RecordStreamUpstream(ctx, state, resolution)
	for chunk := range stream {
		// The adapter keeps each chunk as the response, so the last one is the final response.
		if chunk.BifrostChatResponse != nil {
			state.Response = &schemas.BifrostResponse{ChatResponse: chunk.BifrostChatResponse}
		}
	}
	state.MarkProviderCompleted()

	event := PrepareFinalState(state)
	if event == nil || len(event.ProviderAttempts) != 1 {
		t.Fatalf("event = %#v", event)
	}
	got := event.ProviderAttempts[0]
	if got.ProviderRequestID != "req_stream" || got.ProviderResponseID != "chatcmpl-stream" || got.ProviderModel != "gpt-5-2026-01-01" {
		t.Fatalf("streamed attempt = request %q, response %q, model %q", got.ProviderRequestID, got.ProviderResponseID, got.ProviderModel)
	}
}

// A streamed Azure call takes its model from the header read as the stream started, never from the
// reply, which can repeat the customer's deployment name. A reply's own values are not replaced.
func TestStreamUpstreamKeepsAzuresHeaderModelAndEarlierValues(t *testing.T) {
	azure := &catalog.ResolvedRequest{Provider: schemas.Azure}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	ctx.SetValue(schemas.BifrostContextKeyProviderResponseHeaders, map[string]string{
		"apim-request-id": "apim-stream", "x-ms-served-model": "gpt-5.6-sol-2026-07-09",
	})
	deployment := &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{ID: "chatcmpl-azure", Model: "customer-sol"}}
	for _, test := range []struct {
		name    string
		ctx     *schemas.BifrostContext
		earlier billing.UpstreamRecord
		want    billing.UpstreamRecord
	}{
		{"headers", ctx, billing.UpstreamRecord{}, billing.UpstreamRecord{RequestID: "apim-stream", Model: "gpt-5.6-sol-2026-07-09"}},
		{"no headers", schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), billing.UpstreamRecord{}, billing.UpstreamRecord{}},
		{"earlier values", ctx, billing.UpstreamRecord{RequestID: "apim-reply", Model: "gpt-5.6-sol-2026-07-10"}, billing.UpstreamRecord{RequestID: "apim-reply", Model: "gpt-5.6-sol-2026-07-10"}},
	} {
		state := &State{Pair: Pair{Resolution: azure}, Response: deployment}
		index := state.beginProviderAttempt(time.Now())
		state.setProviderAttemptProvider(index, string(schemas.Azure))
		state.setProviderAttemptUpstream(index, test.earlier)
		RecordStreamUpstream(test.ctx, state, azure)
		attempts := state.providerAttemptInputs()
		if len(attempts) != 1 || !reflect.DeepEqual(attempts[0].Upstream, test.want) {
			t.Errorf("%s: record = %#v, want %#v", test.name, attempts, test.want)
		}
	}
}

func TestProviderAttemptTracerRetainsDeferredStreamingAttempt(t *testing.T) {
	base := time.Now().UTC().Add(-time.Second)
	timestamps := []time.Time{
		base.Add(10 * time.Millisecond),
		base.Add(30 * time.Millisecond),
		base.Add(40 * time.Millisecond),
		base.Add(100 * time.Millisecond),
	}
	nextTimestamp := 0
	tracer := newProviderAttemptTracer(schemas.DefaultTracer())
	tracer.now = func() time.Time {
		value := timestamps[nextTimestamp]
		nextTimestamp++
		return value
	}
	state := &State{}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	SetState(ctx, state)
	statusCode := 503
	firstError := &schemas.BifrostError{
		StatusCode: &statusCode,
		Error:      &schemas.ErrorField{Message: "upstream unavailable"},
	}

	_, first := tracer.StartSpan(ctx, "chat gpt-5", schemas.SpanKindLLMCall)
	tracer.SetAttribute(first, schemas.AttrBifrostProviderName, "openai")
	tracer.PopulateLLMResponseAttributes(ctx, first, nil, firstError)
	tracer.EndSpan(first, schemas.SpanStatusError, "request failed")

	_, streamingRetry := tracer.StartSpanID(ctx, "retry.attempt.1", schemas.SpanKindRetry)
	tracer.PopulateLLMRequestAttributes(streamingRetry, &schemas.BifrostRequest{
		RequestType:      schemas.ResponsesStreamRequest,
		ResponsesRequest: &schemas.BifrostResponsesRequest{Provider: schemas.Anthropic, Model: "claude-opus-5"},
	})
	tracer.StoreDeferredSpan("trace-1", streamingRetry)
	deferred := tracer.GetDeferredSpanHandle("trace-1")
	if deferred != streamingRetry {
		t.Fatalf("deferred provider span = %#v, want wrapped retry span", deferred)
	}
	response := &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{ID: "stream-response"}}
	tracer.PopulateLLMResponseAttributes(ctx, deferred, response, nil)
	tracer.EndSpan(deferred, schemas.SpanStatusOk, "")
	tracer.ClearDeferredSpan("trace-1")

	attempts := state.providerAttemptInputs()
	if len(attempts) != 2 {
		t.Fatalf("deferred provider attempts = %#v, want two attempts", attempts)
	}
	if attempts[0].Provider != "openai" || attempts[1].Provider != "anthropic" {
		t.Fatalf("deferred attempt lost typed request identity: %#v", attempts)
	}
	if attempts[1].CompletedAt.Sub(attempts[1].StartedAt) != 60*time.Millisecond || attempts[1].Response != response || attempts[1].Error != nil {
		t.Fatalf("final deferred attempt was not retained: %#v", attempts[1])
	}
	if tracer.GetDeferredSpanHandle("trace-1") != nil {
		t.Fatal("deferred provider span was not cleared")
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
	state.setProviderAttemptProvider(primary, "openai")
	state.finishProviderAttempt(primary, base.Add(20*time.Millisecond), nil, primaryError)
	fallback := state.beginProviderAttempt(base.Add(30 * time.Millisecond))
	state.setProviderAttemptProvider(fallback, "anthropic")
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

func TestStoppedProviderAttemptKeepsTheGatewaysOutcome(t *testing.T) {
	cancelledStatus, timeoutStatus := 499, 504
	cancelled := &schemas.BifrostError{StatusCode: &cancelledStatus, Error: &schemas.ErrorField{Message: "request cancelled"}}
	stopped := &schemas.BifrostError{StatusCode: &timeoutStatus, Error: &schemas.ErrorField{Message: "no output"}}
	state := &State{}
	call := state.beginProviderAttempt(time.Now().Add(-time.Second))
	state.FailLatestProviderAttempt(stopped)
	stoppedAt := time.Now()
	// Core finishes the cancelled call's record after the stop, while the retry starts.
	state.beginProviderAttempt(stoppedAt.Add(time.Second))
	state.finishProviderAttempt(call, stoppedAt.Add(2*time.Second), nil, cancelled)

	attempts := state.providerAttemptInputs()
	if attempts[0].Error != stopped || attempts[0].CompletedAt.After(stoppedAt) {
		t.Fatalf("the stopped call lost the gateway's outcome: %#v", attempts[0])
	}
}

func TestChutesSafeRetriesRetainEachInvocationInFinalEvent(t *testing.T) {
	base := time.Now().Add(-time.Second)
	tracer := newProviderAttemptTracer(schemas.DefaultTracer())
	now := base
	tracer.now = func() time.Time { return now }
	state := &State{Pair: Pair{Resolution: &catalog.ResolvedRequest{Provider: catalog.ProviderChutes}}}
	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	defer ctx.Cancel()
	SetState(ctx, state)
	_, handle := tracer.StartSpan(ctx, "chutes invocation", schemas.SpanKindLLMCall)
	tracer.SetAttribute(handle, schemas.AttrBifrostProviderName, "chutes")
	span := handle.(*providerAttemptSpan)
	busy, gone := "10000000-0000-4000-8000-000000000001", "10000000-0000-4000-8000-000000000002"
	span.nextChutesInvocation(http.StatusTooManyRequests, busy, base.Add(30*time.Millisecond), base.Add(40*time.Millisecond))
	span.nextChutesInvocation(http.StatusNotFound, gone, base.Add(60*time.Millisecond), base.Add(70*time.Millisecond))
	response := &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{ID: "completed-invocation"}}
	tracer.PopulateLLMResponseAttributes(ctx, handle, response, nil)
	now = base.Add(100 * time.Millisecond)
	tracer.EndSpan(handle, schemas.SpanStatusOk, "")
	tracer.EndSpan(handle, schemas.SpanStatusOk, "")
	event, err := billing.NewRequestEvent(billing.EventInput{
		Authorization: &billing.Authorization{
			AuthorizedBilledCostUSD: new(money.USD),
			ProviderKey:             "chutes", RequestID: "safe-retries",
		},
		StartedAt: base, RequestType: string(schemas.ChatCompletionRequest),
		UpstreamCostUSD: "0", ProviderAttempts: state.providerAttemptInputs(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(event.ProviderAttempts) != 3 {
		t.Fatalf("provider attempts = %#v", event.ProviderAttempts)
	}
	// Each rejected call names the instance that rejected it. The final call's instance comes from
	// the transport's metadata on the context, which this context lacks.
	for i, want := range []struct {
		status   string
		code     int
		ms       uint32
		instance string
	}{{"rate_limited", 429, 30, busy}, {"model_unavailable", 404, 20, gone}, {"success", 200, 30, ""}} {
		got := event.ProviderAttempts[i]
		if got.Provider != "chutes" || got.Status != want.status || got.StatusCode == nil || *got.StatusCode != want.code || got.LatencyMS != want.ms ||
			got.ProviderAttestation["instance_id"] != want.instance || len(got.ProviderAttestation) > 1 {
			t.Fatalf("attempt %d = %#v, want %#v", i, got, want)
		}
		if i < 2 && got.ProviderResponseID != "" {
			t.Fatalf("final response leaked onto rejected attempt: %#v", got)
		}
	}
	if last := event.ProviderAttempts[2]; last.ProviderResponseID != "completed-invocation" {
		t.Fatalf("final invocation missing response identity: %#v", last)
	}
}

// TestPluginTimeOutsideCalls checks which plugin time the record takes out of the gateway's own
// time: the work before the first provider call and after the last one. The work between the
// first call's start and the last call's end lies in the provider's time already.
func TestPluginTimeOutsideCalls(t *testing.T) {
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/chat/completions", Body: []byte(`{"model":"anthropic-claude-haiku-5-5","messages":[{"role":"user","content":"hi"}]}`)})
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
