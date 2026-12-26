package stogas

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// TestEveryToolCallReachesTheClient replays recorded replies that call several tools in one turn,
// from models that ignore parallel_tool_calls false or have no such setting. The provider bills
// every call, so the client gets every one, also when it asked for one call at a time.
func TestEveryToolCallReachesTheClient(t *testing.T) {
	catalogtest.UseFallback(t)
	calls := func(reply *schemas.BifrostChatResponse) int {
		return len(reply.Choices[0].Message.ChatAssistantMessage.ToolCalls)
	}
	t.Run("Kimi K3 on Bedrock", func(t *testing.T) {
		// Bedrock took parallel_tool_calls false and answered with two calls (capture
		// aws/chat-completions-tools).
		recorded := exchange(t, providerCapture(t, "aws/chat-completions-tools"), "parallel_tool_calls false")
		state, err := resolveAWSChatState(t, awsChatRequest(t, recorded))
		if err != nil {
			t.Fatal(err)
		}
		reply := &schemas.BifrostChatResponse{}
		if err := sonic.Unmarshal(recorded.Response.Body, reply); err != nil {
			t.Fatal(err)
		}
		if calls(reply) != 2 {
			t.Fatalf("the recording holds %d calls, want 2", calls(reply))
		}
		if err := state.Adapter.IngestResponse(state, &schemas.BifrostResponse{ChatResponse: reply}, nil); err != nil {
			t.Fatal(err)
		}
		if calls(reply) != 2 {
			t.Fatalf("the client got %d calls", calls(reply))
		}
	})
	t.Run("Gemini", func(t *testing.T) {
		// Gemini has no setting for one call per turn (capture google-cloud/generate-content-tools).
		recorded := exchange(t, providerCapture(t, "google-cloud/generate-content-tools"), "tools at mode AUTO")
		for _, setting := range []string{``, `,"parallel_tool_calls":false`} {
			if got := calls(geminiClientReply(t, geminiAsk+setting+`}`, recorded)); got != 2 {
				t.Fatalf("the client got %d calls with %q, want 2", got, setting)
			}
		}
	})
	t.Run("Gemma 4 on Google Cloud", func(t *testing.T) {
		// Gemma 4 took parallel_tool_calls false and called the tool for each of five cities, in a
		// reply and in a stream that sends every call at index 0 (capture
		// google-cloud/chat-completions-fields).
		recorded := providerCapture(t, "google-cloud/chat-completions-fields")
		model := "google/gemma-4-26b-a4b-it-maas"
		// The contract asks until a reply calls several tools, so the last run that it recorded did.
		last := func(label string) providerExchange {
			var found providerExchange
			for run := 1; ; run++ {
				next, ok := recorded[fmt.Sprintf("%s %s, run %d", model, label, run)]
				if !ok {
					break
				}
				found = next
			}
			if found.Name == "" {
				t.Fatalf("the capture has no run of %q", label)
			}
			return found
		}
		t.Run("reply", func(t *testing.T) {
			sent := last("five cities with parallel_tool_calls false")
			reply := googleChatReply(t, sent)
			if reply == nil || calls(reply) < 2 {
				t.Fatal("the recording holds no reply with several calls")
			}
			want := calls(reply)
			state, err := resolveGoogleState(t, geminiChatPath, googleChatRequest(t, sent))
			if err != nil {
				t.Fatal(err)
			}
			if err := state.Adapter.IngestResponse(state, &schemas.BifrostResponse{ChatResponse: reply}, nil); err != nil {
				t.Fatal(err)
			}
			if calls(reply) != want {
				t.Fatalf("the client got %d calls, want %d", calls(reply), want)
			}
		})
		t.Run("stream", func(t *testing.T) {
			sent := last("five cities streamed with parallel_tool_calls false")
			state, err := resolveGoogleState(t, geminiChatPath, googleChatRequest(t, sent))
			if err != nil {
				t.Fatal(err)
			}
			cities := map[string]bool{}
			for _, call := range streamedToolCalls(t, state, model, sent.Response.Events) {
				cities[call.city(t)] = true
			}
			if len(cities) != 5 {
				t.Fatalf("the calls name %d cities, want 5", len(cities))
			}
		})
	})
}

// TestStreamedToolCallsReachTheClientWhole replays the recorded streams of the models that Bedrock
// and Agent Platform serve on their Chat Completions APIs, in which each model calls the tool once.
// The servers split the call in their own ways: Qwen3's sends the call and the start of its
// arguments as two deltas of one chunk.
func TestStreamedToolCallsReachTheClientWhole(t *testing.T) {
	catalogtest.UseFallback(t)
	replay := func(capture, model string, resolve func(*testing.T, string) (*State, error), request func(*testing.T, providerExchange) string) {
		t.Run(model, func(t *testing.T) {
			sent := exchange(t, providerCapture(t, capture), model+" streamed tool call")
			state, err := resolve(t, request(t, sent))
			if err != nil {
				t.Fatal(err)
			}
			calls := streamedToolCalls(t, state, model, sent.Response.Events)
			if len(calls) != 1 || calls[0].id == "" || calls[0].city(t) != "Paris" {
				t.Fatalf("the client got %+v", calls)
			}
		})
	}
	for _, model := range awsInRegionModels {
		replay("aws/chat-completions-in-region-fields", model, resolveAWSChatState, awsChatRequest)
	}
	for model := range googleOpenModels {
		replay("google-cloud/chat-completions-fields", model, func(t *testing.T, body string) (*State, error) {
			return resolveGoogleState(t, geminiChatPath, body)
		}, googleChatRequest)
	}
}

type streamedToolCall struct{ id, name, arguments string }

// city is the argument of the recorded calls.
func (call streamedToolCall) city(t *testing.T) string {
	t.Helper()
	var arguments struct{ City string }
	if call.name != "get_weather" || json.Unmarshal([]byte(call.arguments), &arguments) != nil || arguments.City == "" {
		t.Fatalf("the client got %q with arguments %q", call.name, call.arguments)
	}
	return arguments.City
}

// streamedToolCalls runs a recorded stream through core and the gateway's checks and returns the
// tool calls that a client gets, which joins the deltas by their index.
func streamedToolCalls(t *testing.T, state *State, model string, events []json.RawMessage) []streamedToolCall {
	t.Helper()
	var calls []streamedToolCall
	for _, chunk := range chatStreamThroughCore(t, model, events) {
		if err := state.Adapter.IngestChunk(state, chunk); err != nil {
			t.Fatal(err)
		}
		for _, choice := range chunk.BifrostChatResponse.Choices {
			if choice.ChatStreamResponseChoice == nil || choice.Delta == nil {
				continue
			}
			seen := map[uint16]bool{}
			for _, delta := range choice.Delta.ToolCalls {
				if seen[delta.Index] || int(delta.Index) > len(calls) {
					t.Fatalf("a chunk has the deltas %+v after %d calls", choice.Delta.ToolCalls, len(calls))
				}
				seen[delta.Index] = true
				if int(delta.Index) == len(calls) {
					calls = append(calls, streamedToolCall{})
				}
				call := &calls[delta.Index]
				if delta.ID != nil {
					call.id += *delta.ID
				}
				if delta.Function.Name != nil {
					call.name += *delta.Function.Name
				}
				call.arguments += delta.Function.Arguments
			}
		}
	}
	return calls
}

// chatStreamThroughCore serves recorded Chat Completions events to core's OpenAI provider and
// returns the chunks that core makes of them, as a provider's stream reaches the gateway.
func chatStreamThroughCore(t *testing.T, model string, events []json.RawMessage) []*schemas.BifrostStreamChunk {
	t.Helper()
	var body bytes.Buffer
	for _, event := range events {
		// An event of the capture spans several lines, and an SSE data line ends at the first.
		body.WriteString("data: ")
		if err := json.Compact(&body, event); err != nil {
			t.Fatal(err)
		}
		body.WriteString("\n\n")
	}
	body.WriteString("data: [DONE]\n\n")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Write(body.Bytes())
	}))
	t.Cleanup(server.Close)
	stream, failure := testProviders(t, schemas.OpenAI, server.URL).Stream(testCallContext(t, nil), testCall(schemas.OpenAI, model, false, true))
	if failure != nil {
		t.Fatalf("stream: %+v", failure.Error)
	}
	return slices.DeleteFunc(streamChunks(t, stream), func(chunk *schemas.BifrostStreamChunk) bool { return chunk.BifrostChatResponse == nil })
}
