package stogas

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/accesstoken"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/money"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
	"github.com/maximhq/bifrost/transports/stogas/providerio"
	"github.com/valyala/fasthttp"
)

// testProviders is a gateway whose one provider is a test's server at url.
func testProviders(t testing.TB, name schemas.ModelProvider, url string) providers {
	t.Helper()
	implementation, err := newCoreProvider(name, name, url, &providerTransport{localClients()})
	if err != nil {
		t.Fatal(err)
	}
	key := schemas.Key{Value: literalSecret("test-key")}
	if name == schemas.Azure {
		key.AzureKeyConfig = &schemas.AzureKeyConfig{Endpoint: literalSecret(url)}
	}
	return providers{name: {implementation, key}}
}

// testCall is a short request to a provider on one of the two interfaces.
func testCall(provider schemas.ModelProvider, model string, responses, streaming bool) *schemas.BifrostRequest {
	switch {
	case responses:
		request := &schemas.BifrostRequest{RequestType: schemas.ResponsesRequest, ResponsesRequest: &schemas.BifrostResponsesRequest{
			Provider: provider, Model: model,
			Input:  []schemas.ResponsesMessage{{Role: new(schemas.ResponsesInputMessageRoleUser), Content: &schemas.ResponsesMessageContent{ContentStr: new("hello")}}},
			Params: &schemas.ResponsesParameters{MaxOutputTokens: new(16)},
		}}
		if streaming {
			request.RequestType = schemas.ResponsesStreamRequest
		}
		return request
	default:
		request := &schemas.BifrostRequest{RequestType: schemas.ChatCompletionRequest, ChatRequest: &schemas.BifrostChatRequest{
			Provider: provider, Model: model,
			Input:  []schemas.ChatMessage{{Role: schemas.ChatMessageRoleUser, Content: &schemas.ChatMessageContent{ContentStr: new("hello")}}},
			Params: &schemas.ChatParameters{MaxCompletionTokens: new(16)},
		}}
		if streaming {
			request.RequestType = schemas.ChatCompletionStreamRequest
		}
		return request
	}
}

// testCallContext is the context of one call of a request, which is state or, without one, says nothing.
func testCallContext(t testing.TB, state *State) *schemas.BifrostContext {
	t.Helper()
	ctx, cancel := schemas.NewBifrostContextWithTimeout(t.Context(), 20*time.Second)
	// A parallel subtest keeps its cleanups until its parent ends, so this one lets go of the call and its state.
	t.Cleanup(func() { cancel(); cancel = nil })
	if state == nil {
		state = testState(&State{})
	}
	SetState(ctx, state)
	return ctx
}

// streamChunks reads a stream to its end and fails the test when the stream does.
func streamChunks(t testing.TB, stream ProviderStream) []*schemas.BifrostStreamChunk {
	t.Helper()
	chunks := stream.Started
	for chunk := range stream.Chunks {
		if chunk.BifrostError != nil {
			t.Fatalf("stream: %+v", chunk.BifrostError.Error)
		}
		chunks = append(chunks, chunk)
	}
	return chunks
}

// signCall signs one call in and returns the headers that sign its body, as begin and the transport do.
func signCall(in signIn, body []byte) (map[string]string, *schemas.BifrostError) {
	sign, err := in(context.Background())
	if err != nil {
		return nil, signInFailure(err)
	}
	headers, err := sign(body)
	if err != nil {
		return nil, signInFailure(err)
	}
	return headers, nil
}

func testCallState(provider schemas.ModelProvider, requestType schemas.RequestType) *State {
	return testState(&State{
		Resolution: &catalog.ResolvedRequest{Route: catalog.RouteChat, RequestType: requestType, Provider: provider, Model: "gpt-5"},
		Authorization: &billing.Authorization{
			AuthorizedBilledCostUSD: new(money.USD), ProviderKey: string(provider), RequestID: "request-attempts",
		},
		StartedAt: time.Now().UTC(), UpstreamCostUSD: "0",
	})
}

// Each call of a request is an attempt of its record, with its own time, the status and code of the
// provider's answer, and the IDs that the provider gave it, which its support uses to find the call. A
// call that got no answer has none of them.
func TestEachCallIsAnAttemptWithItsOwnTimeAndProviderIDs(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hit := hits.Add(1)
		time.Sleep(5 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		switch hit {
		case 1:
			w.Header().Set("X-Request-Id", "req_first")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = fmt.Fprint(w, `{"error":{"message":"upstream unavailable","type":"server_error"}}`)
		case 2:
			panic(http.ErrAbortHandler)
		default:
			w.Header().Set("X-Request-Id", "req_last")
			_, _ = fmt.Fprint(w, `{"id":"chatcmpl-last","object":"chat.completion","created":1,"model":"gpt-5-2026-01-01","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`)
		}
	}))
	t.Cleanup(server.Close)
	gateway := testProviders(t, schemas.OpenAI, server.URL)
	state := testCallState(schemas.OpenAI, schemas.ChatCompletionRequest)
	for call := range 3 {
		response, failure := gateway.Call(testCallContext(t, state), testCall(schemas.OpenAI, "gpt-5", false, false))
		if last := call == 2; last != (failure == nil) || last != (response != nil) {
			t.Fatalf("call %d = %+v, %+v", call, response, failure)
		}
		state.Response = response
	}
	state.Attempts.EndLast()

	event := PrepareFinalState(state)
	if event == nil || hits.Load() != 3 || len(event.ProviderAttempts) != 3 {
		t.Fatalf("hits=%d event=%#v", hits.Load(), event)
	}
	for index, want := range []billing.ProviderAttempt{
		{Status: "provider_unavailable", StatusCode: new(503), ErrorCode: "server_error", ProviderRequestID: "req_first"},
		{Status: "connection_error"},
		{Status: "success", StatusCode: new(200), ProviderRequestID: "req_last", ProviderResponseID: "chatcmpl-last", ProviderModel: "gpt-5-2026-01-01"},
	} {
		got := event.ProviderAttempts[index]
		if got.Provider != "openai" || got.Status != want.Status || !reflect.DeepEqual(got.StatusCode, want.StatusCode) ||
			got.ErrorCode != want.ErrorCode || got.ProviderRequestID != want.ProviderRequestID ||
			got.ProviderResponseID != want.ProviderResponseID || got.ProviderModel != want.ProviderModel {
			t.Errorf("attempt %d = %#v, want %#v", index, got, want)
		}
		if got.LatencyMS < 5 || index > 0 && got.StartMS < event.ProviderAttempts[index-1].StartMS+event.ProviderAttempts[index-1].LatencyMS {
			t.Errorf("attempt %d ran from %d ms for %d ms: %#v", index, got.StartMS, got.LatencyMS, event.ProviderAttempts)
		}
	}
}

// A call that the gateway stops ends as a cancellation, because that is how the provider's client sees
// it. The attempt records why the gateway stopped it.
func TestAStoppedCallRecordsWhyTheGatewayStoppedIt(t *testing.T) {
	state := testCallState(schemas.OpenAI, schemas.ChatCompletionRequest)
	ctx := testCallContext(t, state)
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		_, _ = io.Copy(io.Discard, request.Body)
		// The attempt has started, so it lasts at least this long.
		time.AfterFunc(20*time.Millisecond, ctx.Cancel)
		<-request.Context().Done()
	}))
	t.Cleanup(server.Close)
	_, failure := testProviders(t, schemas.OpenAI, server.URL).Call(ctx, testCall(schemas.OpenAI, "gpt-5", false, false))
	if outcome.Of(failure) != outcome.Cancelled {
		t.Fatalf("the stopped call ended as %+v", failure)
	}
	state.BifrostError = outcome.Raise(ErrOutputTimeout)
	state.Attempts.FailLast(state.BifrostError)
	state.Attempts.EndLast()
	event := PrepareFinalState(state)
	if event == nil || len(event.ProviderAttempts) != 1 {
		t.Fatalf("event = %#v", event)
	}
	if attempt := event.ProviderAttempts[0]; attempt.Status != "timeout" || attempt.ErrorCode != "" || attempt.StatusCode != nil || attempt.LatencyMS < 20 {
		t.Fatalf("attempt = %#v", attempt)
	}
}

// A stream's attempt gets the provider's request ID from the headers, as the stream starts, and
// the reply's own ID and model from its last event.
func TestAStreamedCallRecordsItsProviderIDs(t *testing.T) {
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
	state := testCallState(schemas.OpenAI, schemas.ChatCompletionStreamRequest)
	stream, failure := testProviders(t, schemas.OpenAI, server.URL).Stream(testCallContext(t, state), testCall(schemas.OpenAI, "gpt-5", false, true))
	if failure != nil {
		t.Fatalf("stream: %s", failure.GetErrorString())
	}
	for _, chunk := range streamChunks(t, stream) {
		// The adapter keeps each chunk as the response, so the last one is the final response.
		if chunk.BifrostChatResponse != nil {
			state.Response = &schemas.BifrostResponse{ChatResponse: chunk.BifrostChatResponse}
		}
	}
	state.Attempts.EndLast()

	event := PrepareFinalState(state)
	if event == nil || len(event.ProviderAttempts) != 1 {
		t.Fatalf("event = %#v", event)
	}
	got := event.ProviderAttempts[0]
	if got.ProviderRequestID != "req_stream" || got.ProviderResponseID != "chatcmpl-stream" || got.ProviderModel != "gpt-5-2026-01-01" {
		t.Fatalf("streamed attempt = request %q, response %q, model %q", got.ProviderRequestID, got.ProviderResponseID, got.ProviderModel)
	}
}

// A provider that answers a stream request with something else, or breaks off before any output,
// got the request, so nothing may read the failure as one that no provider ran. The call itself goes
// out once, and a stream that ends without its last event broke off, however its connection closed.
func TestAStreamThatFailsBeforeItsOutputGoesOutOnce(t *testing.T) {
	// What each format sends until its first output, while the model may reason in silence. Claude and
	// Gemini state usage there.
	const (
		chat      = `data: {"id":"chatcmpl-1","object":"chat.completion.chunk","created":1,"model":"gpt-5","choices":[{"index":0,"delta":{"role":"assistant","content":""},"finish_reason":null}]}` + "\n\n"
		responses = "event: response.created\n" + `data: {"type":"response.created","sequence_number":0,"response":{"id":"resp_1","object":"response","created_at":1,"status":"in_progress","model":"gpt-5","output":[]}}` + "\n\n" +
			"event: response.output_item.added\n" + `data: {"type":"response.output_item.added","sequence_number":1,"output_index":0,"item":{"id":"rs_1","type":"reasoning","summary":[]}}` + "\n\n"
		claude = "event: message_start\n" + `data: {"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[],"usage":{"input_tokens":25,"output_tokens":1}}}` + "\n\n" +
			"event: content_block_start\n" + `data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}` + "\n\nevent: ping\ndata: {\"type\":\"ping\"}\n\n"
		gemini = `data: {"candidates":[{"index":0,"content":{"role":"model","parts":[{"text":""}]}}],"usageMetadata":{"promptTokenCount":25,"thoughtsTokenCount":3,"totalTokenCount":28}}` + "\n\n"
	)
	for _, format := range []struct {
		provider  schemas.ModelProvider
		responses bool
		start     string
		usage     int // the prompt tokens that the start states
	}{
		{schemas.OpenAI, false, chat, 0}, {schemas.OpenAI, true, responses, 0},
		{schemas.Azure, false, chat, 0}, {schemas.Azure, true, responses, 0},
		{schemas.Anthropic, false, claude, 25}, {schemas.Anthropic, true, claude, 25},
		{schemas.Gemini, false, gemini, 25}, // which gets a Responses request in this form too
	} {
		for name, broken := range map[string]struct {
			sent  string
			whole bool // the connection closes as after a whole reply
			usage int
		}{
			"cut after its headers":    {"", false, 0},
			"closed after its headers": {"", true, 0},
			"cut after a comment":      {": ping\n\n", false, 0},
			"closed after a comment":   {": ping\n\n", true, 0},
			"cut in an event":          {"event: message_start\ndata: {\"type\":\"mess", false, 0},
			"cut after its start":      {format.start, false, format.usage},
			"closed after its start":   {format.start, true, format.usage},
			"no stream":                {`{"error":{"message":"generation interrupted"}}`, true, 0},
		} {
			t.Run(fmt.Sprintf("%s/responses=%t/%s", format.provider, format.responses, name), func(t *testing.T) {
				var calls atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					calls.Add(1)
					w.Header().Set("Content-Type", "text/event-stream")
					if name == "no stream" {
						w.Header().Set("Content-Type", "application/json")
					}
					_, _ = io.WriteString(w, broken.sent)
					w.(http.Flusher).Flush()
					if !broken.whole {
						panic(http.ErrAbortHandler)
					}
				}))
				t.Cleanup(server.Close)
				model := "gpt-5"
				if format.provider == schemas.Anthropic {
					model = "claude-sonnet-4-6"
				}
				state := testCallState(format.provider, schemas.ChatCompletionStreamRequest)
				stream, failure := testProviders(t, format.provider, server.URL).Stream(testCallContext(t, state), testCall(format.provider, model, format.responses, true))
				if failure == nil || stream.Chunks != nil || stream.Started != nil {
					t.Fatalf("the stream started: %+v", stream)
				}
				if failure.Error == nil || providerutils.RequestNotSent(failure.Error.Error) || calls.Load() != 1 {
					t.Fatalf("%d calls, failure %+v", calls.Load(), failure.Error)
				}
				// A lost connection can pass to the next deployment. The usage that it stated is the customer's to
				// know.
				if ended := outcome.Of(failure); name != "no stream" && ended != outcome.ConnectionError {
					t.Fatalf("the stream ended as %s", ended)
				}
				usage := 0
				if stated := failure.ExtraFields.BilledUsage; stated != nil {
					usage = stated.PromptTokens
				}
				if usage != broken.usage {
					t.Fatalf("the failure states %d prompt tokens, want %d", usage, broken.usage)
				}
				if attempts := state.providerAttemptInputs(); len(attempts) != 1 || attempts[0].Error != failure {
					t.Fatalf("attempts = %#v", attempts)
				}
			})
		}
	}
}

// A whole reply that ends before its JSON does broke off as well, however its connection closed. One
// that ends in another form is an answer, which the gateway cannot read.
func TestAReplyThatEndsEarlyIsALostConnection(t *testing.T) {
	for _, format := range []struct {
		provider  schemas.ModelProvider
		model     string
		responses bool
		reply     string
	}{
		{schemas.OpenAI, "gpt-5", false, `{"id":"chatcmpl-1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"Hel`},
		{schemas.OpenAI, "gpt-5", true, `{"id":"resp_1","object":"response","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Hel`},
		{schemas.Azure, "gpt-5", false, `{"id":"chatcmpl-1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"Hel`},
		{schemas.Anthropic, "claude-sonnet-4-6", false, `{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"text","text":"Hel`},
		{schemas.Anthropic, "claude-sonnet-4-6", true, `{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"text","text":"Hel`},
		{schemas.Gemini, "gemini-3.8-flash", false, `{"candidates":[{"content":{"role":"model","parts":[{"text":"Hel`},
	} {
		for name, answer := range map[string]struct {
			body  string
			whole bool // the connection closes as after a whole reply
			want  outcome.Outcome
		}{
			"nothing, and cut":           {"", false, outcome.ConnectionError},
			"nothing":                    {"", true, outcome.ConnectionError},
			"spaces":                     {" \n \n", true, outcome.ConnectionError},
			"half a reply, cut":          {format.reply, false, outcome.ConnectionError},
			"half a reply":               {format.reply, true, outcome.ConnectionError},
			"a web page":                 {"<html><body>Welcome</body></html>", true, outcome.InvalidResponse},
			"a text that no one expects": {"ok", true, outcome.InvalidResponse},
		} {
			t.Run(fmt.Sprintf("%s/responses=%t/%s", format.provider, format.responses, name), func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, answer.body)
					w.(http.Flusher).Flush()
					if !answer.whole {
						panic(http.ErrAbortHandler)
					}
				}))
				t.Cleanup(server.Close)
				state := testCallState(format.provider, schemas.ChatCompletionRequest)
				reply, failure := testProviders(t, format.provider, server.URL).Call(testCallContext(t, state), testCall(format.provider, format.model, format.responses, false))
				if failure == nil || outcome.Of(failure) != answer.want || providerutils.RequestNotSent(failure.Error.Error) {
					t.Fatalf("reply %+v, failure %+v (%s)", reply, failure, outcome.Of(failure))
				}
			})
		}
	}
}

// A stream whose first output does not come in time ends with the policy's timeout, and states the
// usage that it had reported. Once the output came, the limit no longer applies.
func TestTheOutputIdleLimitEndsAStreamBeforeItsFirstOutput(t *testing.T) {
	const start = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-haiku-5-5\",\"content\":[],\"usage\":{\"input_tokens\":25,\"output_tokens\":1}}}\n\n"
	const text = "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n" +
		"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hello\"}}\n\n"
	const end = "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n" +
		"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":2}}\n\n" +
		"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	for _, answers := range []bool{false, true} {
		t.Run(fmt.Sprintf("answers=%t", answers), func(t *testing.T) {
			late := make(chan struct{})
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, start)
				if answers {
					_, _ = io.WriteString(w, text)
				}
				w.(http.Flusher).Flush()
				select {
				case <-request.Context().Done():
				case <-late:
					_, _ = io.WriteString(w, end)
				}
			}))
			t.Cleanup(server.Close)
			ctx := testCallContext(t, testCallState(schemas.Anthropic, schemas.ChatCompletionStreamRequest))
			// Only the silent stream waits for its limit. The other one's passes when the test says so,
			// so a busy machine has all the time that it needs for the first output.
			limit := 2 * time.Second
			if answers {
				limit = time.Hour
			}
			LimitStream(ctx, limit, 0, false, nil)
			stream, failure := testProviders(t, schemas.Anthropic, server.URL).Stream(ctx, testCall(schemas.Anthropic, "claude-haiku-5-5", false, true))
			if answers {
				if failure != nil {
					t.Fatalf("a stream that answered in time failed: %+v", failure.Error)
				}
				providerutils.AttemptAbortFromContext(ctx).Expire()
				close(late)
				streamChunks(t, stream)
				return
			}
			if failure == nil || failure.StatusCode == nil || *failure.StatusCode != http.StatusGatewayTimeout {
				t.Fatalf("a silent stream = %+v", failure)
			}
			if usage := failure.ExtraFields.BilledUsage; usage == nil || usage.PromptTokens != 25 {
				t.Fatalf("the reported usage was lost: %+v", usage)
			}
		})
	}
}

// A provider can fail a turn inside a stream that began with a 200. Its error reads the same whether
// it comes before the first output, when another call can still follow, or after it.
func TestAStreamsOwnErrorSaysWhatFailed(t *testing.T) {
	const (
		chatStart = `{"id":"chatcmpl-1","object":"chat.completion.chunk","created":1,"model":"model","choices":[{"index":0,"delta":{"role":"assistant","content":"hello"},"finish_reason":null}]}`
		created   = `{"type":"response.created","sequence_number":0,"response":{"id":"resp_1","object":"response","created_at":1,"status":"in_progress","model":"model","output":[]}}`
		added     = `{"type":"response.output_item.added","sequence_number":1,"output_index":0,"item":{"id":"msg_1","type":"message","status":"in_progress","role":"assistant","content":[]}}`
		text      = `{"type":"response.output_text.delta","sequence_number":2,"item_id":"msg_1","output_index":0,"content_index":0,"delta":"hello"}`
		claude    = `{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"model","content":[],"usage":{"input_tokens":1,"output_tokens":1}}}`
		block     = `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`
		delta     = `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hello"}}`
		gemini    = `{"candidates":[{"content":{"role":"model","parts":[{"text":"hello"}]},"index":0}],"modelVersion":"model"}`
	)
	for _, test := range []struct {
		name, api     schemas.ModelProvider
		responses     bool
		start, output []string
		failure       string
		ended         outcome.Outcome
		code, message string
	}{
		{schemas.OpenAI, schemas.OpenAI, false, nil, []string{chatStart},
			`{"error":{"message":"The server had an error.","type":"server_error","param":null,"code":null}}`,
			outcome.ProviderError, "server_error", "The server had an error."},
		{schemas.Azure, schemas.Azure, false, nil, []string{chatStart},
			`{"error":{"message":"Too many requests.","type":"requests","param":null,"code":"rate_limit_exceeded"}}`,
			outcome.RateLimited, "rate_limit_exceeded", "Too many requests."},
		{catalog.CoreProviderGoogleCloudChatCompletions, schemas.OpenAI, false, nil, []string{chatStart},
			// The form of vLLM, which serves open models.
			`{"error":{"object":"error","message":"The engine died.","type":"InternalServerError","param":null,"code":500}}`,
			outcome.ProviderError, "InternalServerError", "The engine died."},
		{schemas.OpenAI, schemas.OpenAI, true, []string{created}, []string{added, text},
			`{"type":"response.failed","sequence_number":3,"response":{"id":"resp_1","object":"response","created_at":1,"status":"failed","model":"model","output":[],"error":{"code":"server_is_overloaded","message":"Our servers are overloaded."}}}`,
			outcome.ProviderOverloaded, "server_is_overloaded", "Our servers are overloaded."},
		{schemas.Azure, schemas.Azure, true, []string{created}, []string{added, text},
			`{"type":"error","sequence_number":3,"code":"insufficient_quota","message":"You exceeded your quota.","param":null}`,
			outcome.QuotaExceeded, "insufficient_quota", "You exceeded your quota."},
		{schemas.Anthropic, schemas.Anthropic, false, []string{claude}, []string{block, delta},
			`{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"},"request_id":"req_1"}`,
			outcome.ProviderOverloaded, "overloaded_error", "Overloaded"},
		{catalog.ProviderAWS, schemas.Anthropic, true, []string{claude}, []string{block, delta},
			`{"type":"error","error":{"type":"api_error","message":"Internal server error"}}`,
			outcome.ProviderError, "api_error", "Internal server error"},
		{catalog.CoreProviderGoogleCloudGenerateContent, schemas.Gemini, false, nil, []string{gemini},
			`{"error":{"code":429,"message":"Resource exhausted.","status":"RESOURCE_EXHAUSTED"}}`,
			outcome.RateLimited, "RESOURCE_EXHAUSTED", "Resource exhausted."},
	} {
		for _, late := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/responses=%t/late=%t", test.name, test.responses, late), func(t *testing.T) {
				events := append([]string{}, test.start...)
				if late {
					events = append(events, test.output...)
				}
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "text/event-stream")
					for _, event := range append(events, test.failure) {
						var named struct{ Type string }
						_ = json.Unmarshal([]byte(event), &named)
						if named.Type != "" {
							_, _ = fmt.Fprintf(w, "event: %s\n", named.Type)
						}
						_, _ = fmt.Fprintf(w, "data: %s\n\n", event)
					}
				}))
				t.Cleanup(server.Close)
				implementation, err := newCoreProvider(test.name, test.api, server.URL, &providerTransport{localClients()})
				if err != nil {
					t.Fatal(err)
				}
				key := schemas.Key{Value: literalSecret("test-key"), AzureKeyConfig: &schemas.AzureKeyConfig{Endpoint: literalSecret(server.URL)}}
				stream, failure := providers{test.name: {implementation, key}}.Stream(testCallContext(t, nil), testCall(test.name, "model", test.responses, true))
				if late != (failure == nil) {
					t.Fatalf("the stream started: %t, failure %+v", late, failure)
				}
				if late {
					for chunk := range stream.Chunks {
						if chunk.BifrostError != nil {
							failure = chunk.BifrostError
						}
					}
				}
				if failure == nil || outcome.Of(failure) != test.ended || outcome.Code(failure) != test.code || failure.Error.Message != test.message {
					t.Fatalf("got %s %+v", outcome.Of(failure), failure)
				}
			})
		}
	}
}

// A stream that breaks off states the usage that it had reported, which Stogas's own account pays.
func TestABrokenStreamStatesItsReportedUsage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-haiku-5-5\",\"content\":[],\"usage\":{\"input_tokens\":25,\"output_tokens\":1}}}\n\n"+
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n"+
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hello\"}}\n\n")
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}))
	t.Cleanup(server.Close)
	for _, responses := range []bool{false, true} {
		stream, failure := testProviders(t, schemas.Anthropic, server.URL).Stream(testCallContext(t, nil), testCall(schemas.Anthropic, "claude-haiku-5-5", responses, true))
		if failure != nil {
			t.Fatalf("responses=%t: %+v", responses, failure.Error)
		}
		for chunk := range stream.Chunks {
			if chunk.BifrostError != nil {
				failure = chunk.BifrostError
			}
		}
		if failure == nil || failure.ExtraFields.BilledUsage == nil || failure.ExtraFields.BilledUsage.PromptTokens != 25 {
			t.Errorf("responses=%t: failure %+v", responses, failure)
		}
	}
}

// A call without a provider or an account of its own never becomes an attempt, and one whose
// account cannot sign in is an attempt that no provider got.
func TestACallThatCannotSignInIsNotSent(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	gateway := testProviders(t, schemas.OpenAI, server.URL)
	keyless := providers{schemas.OpenAI: {coreProvider: gateway[schemas.OpenAI].coreProvider}}
	for name, test := range map[string]struct {
		gateway  providers
		account  *providerAccount
		ended    outcome.Outcome
		attempts int
	}{
		"no such provider": {providers{}, nil, outcome.ProviderUnavailable, 0},
		"no account":       {keyless, nil, outcome.ProviderUnavailable, 0},
		"an empty key":     {keyless, &providerAccount{}, outcome.ProviderUnavailable, 0},
		"a rejected credential": {keyless, &providerAccount{key: schemas.Key{Value: literalSecret(signedByGateway)}, signIn: func(context.Context) (signer, error) {
			return nil, accesstoken.ErrCredential
		}}, outcome.AuthenticationError, 1},
		"a sign-in service that is down": {keyless, &providerAccount{key: schemas.Key{Value: literalSecret(signedByGateway)}, signIn: func(context.Context) (signer, error) {
			return nil, accesstoken.ErrUnavailable
		}}, outcome.ProviderUnavailable, 1},
		"a body that cannot be signed": {keyless, &providerAccount{key: schemas.Key{Value: literalSecret(signedByGateway)}, signIn: func(context.Context) (signer, error) {
			return func([]byte) (map[string]string, error) { return nil, errors.New("no signature") }, nil
		}}, outcome.Unknown, 1},
	} {
		for _, streaming := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/streaming=%t", name, streaming), func(t *testing.T) {
				state := testCallState(schemas.OpenAI, schemas.ChatCompletionRequest)
				ctx := testCallContext(t, state)
				if test.account != nil {
					setProviderAccount(ctx, *test.account)
				}
				var failure *schemas.BifrostError
				if request := testCall(schemas.OpenAI, "gpt-5", false, streaming); streaming {
					_, failure = test.gateway.Stream(ctx, request)
				} else {
					_, failure = test.gateway.Call(ctx, request)
				}
				if failure == nil || failure.Error == nil || !providerutils.RequestNotSent(failure.Error.Error) {
					t.Fatalf("failure = %+v", failure)
				}
				if got := outcome.Of(failure); got != test.ended {
					t.Fatalf("ended as %s, want %s", got, test.ended)
				}
				if state.Attempts.Count() != test.attempts || calls.Load() != 0 {
					t.Fatalf("%d attempts and %d calls", state.Attempts.Count(), calls.Load())
				}
			})
		}
	}
}

// A signed call goes to its account's URL with only the signature that covers its body, whatever
// headers core gave it.
func TestASignedCallCarriesOnlyItsAccountsSignature(t *testing.T) {
	type sent struct {
		path    string
		headers http.Header
		body    string
	}
	received := make(chan sent, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		received <- sent{request.URL.RequestURI(), request.Header, string(body)}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"msg_1","type":"message","role":"assistant","model":"claude-haiku-5-5","content":[{"type":"text","text":"hello"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`)
	}))
	t.Cleanup(server.Close)
	implementation, err := newCoreProvider(catalog.ProviderAWS, schemas.Anthropic, noBaseURL, &providerTransport{localClients()})
	if err != nil {
		t.Fatal(err)
	}
	ctx := testCallContext(t, nil)
	var signed string
	setProviderAccount(ctx, providerAccount{
		key: schemas.Key{Value: literalSecret(signedByGateway)},
		url: server.URL + "/anthropic/v1/messages?beta=1",
		signIn: func(context.Context) (signer, error) {
			return func(body []byte) (map[string]string, error) {
				signed = string(body)
				return map[string]string{"Authorization": "signed", "X-Amz-Date": "20260101T000000Z"}, nil
			}, nil
		},
	})
	providerutils.SetPreparedRequestBody(ctx, []byte(`{"model":"claude-haiku-5-5","max_tokens":16,"messages":[{"role":"user","content":"hello"}]}`))
	if _, failure := (providers{catalog.ProviderAWS: {coreProvider: implementation}}).Call(ctx, testCall(catalog.ProviderAWS, "claude-haiku-5-5", false, false)); failure != nil {
		t.Fatalf("call: %+v", failure.Error)
	}
	got := <-received
	if got.path != "/anthropic/v1/messages?beta=1" || got.body != signed || signed == "" ||
		got.headers.Get("Authorization") != "signed" || got.headers.Get("X-Amz-Date") != "20260101T000000Z" || got.headers.Get("X-Api-Key") != "" {
		t.Fatalf("sent %+v, signed %s", got, signed)
	}
}

// A provider can close a pooled connection while it sits idle. The next call passes over it, and
// one whose connection closes after the provider read the request does not go again.
func TestACallPassesOverADeadConnectionAndNeverRepeatsAReceivedRequest(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	var received atomic.Int32
	closed := make(chan struct{}, 4)
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				request, response := fasthttp.AcquireRequest(), fasthttp.AcquireResponse()
				defer func() { _ = connection.Close(); closed <- struct{}{} }()
				if request.Read(bufio.NewReader(connection)) != nil {
					return
				}
				// The third request gets no answer.
				if received.Add(1) == 3 {
					return
				}
				response.Header.SetContentType("application/json")
				response.SetBodyString(`{"id":"chatcmpl-1","object":"chat.completion","created":1,"model":"gpt-5","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`)
				_, _ = response.WriteTo(connection)
			}()
		}
	}()
	gateway := testProviders(t, schemas.OpenAI, "http://"+listener.Addr().String())
	for call := range 2 {
		if _, failure := gateway.Call(testCallContext(t, nil), testCall(schemas.OpenAI, "gpt-5", false, false)); failure != nil {
			t.Fatalf("call %d: %+v", call, failure.Error)
		}
		// The server closes each connection after one answer, which the client keeps in its pool.
		<-closed
	}
	_, failure := gateway.Call(testCallContext(t, nil), testCall(schemas.OpenAI, "gpt-5", false, false))
	if failure == nil || failure.Error == nil || providerutils.RequestNotSent(failure.Error.Error) || received.Load() != 3 {
		t.Fatalf("received %d, failure %+v", received.Load(), failure)
	}
}

// chutese2ee invokes another instance within the call when one refuses it before it ran the
// request, and each invocation is an attempt.
func TestChutesRetriesWithinACallAreAttempts(t *testing.T) {
	base := time.Now().Add(-time.Second)
	state := testState(&State{Resolution: &catalog.ResolvedRequest{Provider: catalog.ProviderChutes}})
	call := &providerCall{ctx: testCallContext(t, state), state: state, attempt: state.beginAttempt(base)}
	// The transport keeps the status of each invocation's answer on the call's context.
	providerio.RecordStatus(call.ctx)
	answered := func(status int) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		defer server.Close()
		request, response := fasthttp.AcquireRequest(), fasthttp.AcquireResponse()
		request.SetRequestURI(server.URL)
		if err := sendThrough(call.ctx, providerio.NewTransport(1<<10, true), request, response); err != nil {
			t.Fatal(err)
		}
	}
	busy, gone := "10000000-0000-4000-8000-000000000001", "10000000-0000-4000-8000-000000000002"
	answered(http.StatusTooManyRequests)
	call.nextChutesInvocation(busy, base.Add(30*time.Millisecond), base.Add(40*time.Millisecond))
	answered(http.StatusNotFound)
	call.nextChutesInvocation(gone, base.Add(60*time.Millisecond), base.Add(70*time.Millisecond))
	answered(http.StatusOK)
	call.finish(&schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{ID: "completed-invocation"}}, nil)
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
	// Each refused call names the instance that refused it. The last call's instance comes from
	// the transport's record on the call's context, which this context lacks.
	for i, want := range []struct {
		status   string
		code     int
		ms       uint32
		instance string
	}{{"provider_unavailable", 429, 30, busy}, {"provider_unavailable", 404, 20, gone}, {"success", 200, 0, ""}} {
		got := event.ProviderAttempts[i]
		if got.Provider != "chutes" || got.Status != want.status || got.StatusCode == nil || *got.StatusCode != want.code ||
			want.ms != 0 && got.LatencyMS != want.ms || got.ProviderAttestation["instance_id"] != want.instance || len(got.ProviderAttestation) > 1 {
			t.Fatalf("attempt %d = %#v, want %#v", i, got, want)
		}
		if i < 2 && got.ProviderResponseID != "" {
			t.Fatalf("final response leaked onto a refused attempt: %#v", got)
		}
	}
	if last := event.ProviderAttempts[2]; last.ProviderResponseID != "completed-invocation" {
		t.Fatalf("the last attempt misses its response: %#v", last)
	}
}

// A gateway has a provider for each route of the catalog, and Chutes only with the key of
// Stogas's own account. Without it the gateway refuses a catalog that serves Chutes at startup and
// when Control approves one.
func TestAGatewayHasAProviderForEachRouteOfTheCatalog(t *testing.T) {
	without, err := newProviders(Config{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if transport, err := newChutesE2EETransport(Config{}); err != nil || transport != nil {
		t.Fatalf("a Chutes transport %v was built without a key: %v", transport, err)
	}
	config := Config{ChutesAPIKey: "sk-chutes"}
	encrypted, err := newChutesE2EETransport(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(encrypted.Close)
	with, err := newProviders(config, encrypted)
	if err != nil {
		t.Fatal(err)
	}
	if _, chutes := without[catalog.ProviderChutes]; chutes || len(without) != 13 || len(with) != 14 {
		t.Fatalf("%d providers without Chutes, %d with it", len(without), len(with))
	}
	for name, provider := range with {
		if own := provider.key.Value.GetValue(); (name == catalog.ProviderChutes) != (own == "sk-chutes") || name != catalog.ProviderChutes && own != "" {
			t.Errorf("%s has the key %q of its own", name, own)
		}
	}
	var routes map[string]struct {
		ProviderID schemas.ModelProvider `json:"providerId"`
	}
	if err := json.Unmarshal(activeCatalogRecords(t, "routes"), &routes); err != nil || len(routes) == 0 {
		t.Fatalf("%d routes: %v", len(routes), err)
	}
	for id, route := range routes {
		resolution := &catalog.ResolvedRequest{Provider: route.ProviderID, Deployment: catalog.Deployment{RouteID: id}}
		if _, ok := with[resolution.CoreProvider()]; !ok {
			t.Errorf("route %s takes the provider %s, which the gateway does not build", id, resolution.CoreProvider())
		}
	}
}
