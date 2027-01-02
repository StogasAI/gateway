package stogashttp

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// failedStream is the end of a Responses stream that failed: the names of its events, and what the
// last two say.
type failedStream struct {
	names []string
	error struct {
		Type           string         `json:"type"`
		SequenceNumber int            `json:"sequence_number"`
		Error          map[string]any `json:"error"`
	}
	failed struct {
		Type           string         `json:"type"`
		SequenceNumber int            `json:"sequence_number"`
		Response       map[string]any `json:"response"`
	}
}

func readFailedStream(t *testing.T, body string) failedStream {
	t.Helper()
	var read failedStream
	events := parseSSEEvents(t, body)
	for _, event := range events {
		read.names = append(read.names, event.name)
	}
	if len(events) < 2 || strings.Contains(body, "[DONE]") {
		t.Fatalf("stream = %q", body)
	}
	for index, target := range []any{&read.error, &read.failed} {
		encoded, err := json.Marshal(events[len(events)-2+index].data)
		if err != nil || json.Unmarshal(encoded, target) != nil {
			t.Fatalf("stream = %q", body)
		}
	}
	if read.error.Type != "error" || read.failed.Type != "response.failed" || !slices.Equal(read.names[len(events)-2:], []string{"error", "response.failed"}) ||
		read.failed.SequenceNumber != read.error.SequenceNumber+1 {
		t.Fatalf("the stream ends with %+v and %+v", read.error, read.failed)
	}
	if output, ok := read.failed.Response["output"].([]any); !ok || len(output) != 0 || read.failed.Response["status"] != "failed" ||
		!reflect.DeepEqual(read.failed.Response["error"], map[string]any{"code": read.error.Error["code"], "message": read.error.Error["message"]}) {
		t.Fatalf("the failed response is %+v", read.failed.Response)
	}
	return read
}

// A Responses stream that fails ends as one of OpenAI's does. Its last event is about the response
// that the client knows, with the served model and what the client asked for.
func TestAFailedResponsesStreamEndsWithItsResponse(t *testing.T) {
	const settings = `"instructions":"Be brief.","metadata":{"run":"7"},"max_output_tokens":64`
	created := func(id string) *schemas.BifrostStreamChunk {
		return &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
			Type: schemas.ResponsesStreamResponseTypeCreated,
			Response: &schemas.BifrostResponsesResponse{
				ID: &id, CreatedAt: 1_767_081_600, Object: "response", Model: "gpt-5.5-2026-04-23", Status: new(schemas.ResponsesResponseStatusInProgress),
			},
		}}
	}
	delta := &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
		Type: schemas.ResponsesStreamResponseTypeOutputTextDelta, SequenceNumber: 9, OutputIndex: new(0), ContentIndex: new(0), ItemID: new("msg_1"), Delta: new("Hel"),
	}}
	chat := func(text string) *schemas.BifrostStreamChunk {
		return &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{
			ID: "chatcmpl-bridged", Object: "chat.completion.chunk", Created: 1_767_081_600,
			Choices: []schemas.BifrostResponseChoice{{ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
				Delta: &schemas.ChatStreamResponseChoiceDelta{Role: new(string(schemas.ChatMessageRoleAssistant)), Content: &text},
			}}},
		}}
	}
	for name, test := range map[string]struct {
		model  string
		chunks []*schemas.BifrostStreamChunk
		id     string
		next   int
	}{
		"after some output": {model: "provider:openai gpt-5.5", chunks: []*schemas.BifrostStreamChunk{created("resp_1"), delta}, id: "resp_1", next: 2},
		"before any event":  {model: "provider:openai gpt-5.5", id: "resp_018f4f70-7c88-7b9a-baf8-31a93d2cf614"},
		"on a deployment that takes Chat Completions": {
			model: "deployment:chutes-glm-5.2", chunks: []*schemas.BifrostStreamChunk{chat("Hel")}, id: "chatcmpl-bridged", next: 5,
		},
	} {
		t.Run(name, func(t *testing.T) {
			state := preparedState(t, "/v1/responses", `{"model":"`+test.model+`","input":"hi","stream":true,`+settings+`}`)
			state.RequestID, state.StartedAt = "018f4f70-7c88-7b9a-baf8-31a93d2cf614", time.Unix(1_767_081_600, 0)
			ctx := newTestRequest(t)
			request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
			stream := make(chan *schemas.BifrostStreamChunk, len(test.chunks)+1)
			for _, chunk := range test.chunks {
				stream <- chunk
			}
			stream <- &schemas.BifrostStreamChunk{BifrostError: testBifrostError(502, "The model stopped", "server_error", "")}
			close(stream)
			read := readFailedStream(t, readResponseBodyStream(t, startTestStream(&Server{}, ctx, request, state, stream, cancel, nil)))
			if len(read.names) != test.next+2 || read.error.SequenceNumber != test.next {
				t.Fatalf("events %v end with number %d", read.names, read.error.SequenceNumber)
			}
			if read.error.Error["code"] != "upstream_server_error" || read.error.Error["provider"] != string(state.Resolution.Provider) {
				t.Fatalf("error = %+v", read.error.Error)
			}
			for field, want := range map[string]any{
				"id": test.id, "object": "response", "created_at": 1_767_081_600.0, "model": state.Resolution.Deployment.ModelID,
				"instructions": "Be brief.", "metadata": map[string]any{"run": "7"}, "max_output_tokens": 64.0, "usage": nil,
			} {
				if got := read.failed.Response[field]; !reflect.DeepEqual(got, want) {
					t.Errorf("%s = %v, want %v", field, got, want)
				}
			}
		})
	}
}

// A request whose call fails after a keepalive has fixed the status ends its stream the same way.
func TestAResponsesStreamWhoseCallsFailEndsWithItsResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &Server{memory: newRequestMemoryAdmission()}
		ctx := newTestRequest(t)
		request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
		state := preparedState(t, "/v1/responses", `{"model":"provider:openai gpt-5.5","input":"hi","stream":true}`)
		state.RequestID = "018f4f70-7c88-7b9a-baf8-31a93d2cf614"
		run := testRun(server, ctx, request, state, cancel)
		call := func(*schemas.BifrostContext, *schemas.BifrostRequest) (stogas.ProviderStream, *schemas.BifrostError) {
			time.Sleep(20 * time.Second)
			return stogas.ProviderStream{}, providerAnswered(503, nil, `{"error":{"message":"Busy","code":"server_is_overloaded"}}`)
		}
		started, pending := runProvider(ctx, run, call, true)
		if pending == nil {
			t.Fatal("the silent call did not outlast the keepalive")
		}
		body := readResponseBodyStream(t, server.startSSEStream(ctx, run, started, pending, call, func() {}))
		if !strings.HasPrefix(body, ": STOGAS PROCESSING\n\n") || !state.Ended {
			t.Fatalf("stream = %q, and the request ended before its last event: %t", body, state.Ended)
		}
		read := readFailedStream(t, strings.ReplaceAll(body, ": STOGAS PROCESSING\n\n", ""))
		if len(read.names) != 2 || read.error.SequenceNumber != 0 || read.failed.Response["id"] != "resp_018f4f70-7c88-7b9a-baf8-31a93d2cf614" {
			t.Fatalf("events = %v with %+v", read.names, read.failed.Response)
		}
	})
}

// Events that a redaction held back never reached the client, so the failure is the first that it
// gets, and it names no response that only those events named.
func TestAFailedResponsesStreamCountsWhatTheClientGot(t *testing.T) {
	state := heldReplyStateFor(t, catalog.RouteResponses, `{"model":"provider:openai gpt-5.5","input":"hi","stream":true}`, refusePhones)
	state.RequestID = "018f4f70-7c88-7b9a-baf8-31a93d2cf614"
	ctx := newTestRequest(t)
	request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	stream := make(chan *schemas.BifrostStreamChunk, 3)
	stream <- &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
		Type: schemas.ResponsesStreamResponseTypeCreated, Response: &schemas.BifrostResponsesResponse{ID: new("resp_held"), CreatedAt: 1_767_081_600, Object: "response"},
	}}
	stream <- &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
		Type: schemas.ResponsesStreamResponseTypeOutputTextDelta, SequenceNumber: 1, OutputIndex: new(0), ContentIndex: new(0), ItemID: new("msg_1"), Delta: new("Call"),
	}}
	stream <- &schemas.BifrostStreamChunk{BifrostError: testBifrostError(502, "The model stopped", "server_error", "")}
	close(stream)
	body := readResponseBodyStream(t, startTestStream(&Server{}, ctx, request, state, stream, cancel, nil))
	read := readFailedStream(t, body)
	if len(read.names) != 2 || read.error.SequenceNumber != 0 || read.failed.Response["id"] != "resp_"+state.RequestID || strings.Contains(body, "resp_held") {
		t.Fatalf("stream = %q", body)
	}
}
