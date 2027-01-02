package stogashttp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/bridge"
	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/confidential/proof"
	"github.com/maximhq/bifrost/transports/stogas/confidential/proof/prooftest"
)

const (
	messagesRequestID = "018f4f70-7c88-7b9a-baf8-31a93d2cf615"
	// recordedClaudeModel is the model that Claude names in the recorded exchanges, which the
	// client gets as the served model, messagesModel.
	recordedClaudeModel = "anthropic.claude-haiku-4-5-20251001-v1:0"
	messagesModel       = "claude-haiku-4-5"
)

// messagesState is the state of a Messages request that Claude serves as messagesModel.
func messagesState(requestType schemas.RequestType) *stogas.State {
	resolution := &catalog.ResolvedRequest{Route: catalog.RouteResponses, RequestType: requestType, Provider: schemas.Anthropic, Messages: true}
	resolution.Deployment.RouteID, resolution.Deployment.ModelID = "anthropic-messages", messagesModel
	state := stogas.NewState(resolution, "")
	state.RequestID = messagesRequestID
	return state
}

// recordedExchange is a request that a provider received and its reply, whole or as the data of each
// event of a stream, as the captures of package stogas hold it.
type recordedExchange struct {
	Name    string `json:"name"`
	Request struct {
		Path string          `json:"path"`
		Body json.RawMessage `json:"body"`
	} `json:"request"`
	Response struct {
		Body   json.RawMessage   `json:"body"`
		Events []json.RawMessage `json:"events"`
	} `json:"response"`
}

func readExchange(t *testing.T, capture, name string) recordedExchange {
	t.Helper()
	data, err := os.ReadFile("../stogas/testdata/provider/" + capture + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var recorded struct {
		Exchanges []recordedExchange `json:"exchanges"`
	}
	if err := json.Unmarshal(data, &recorded); err != nil {
		t.Fatal(err)
	}
	for _, exchange := range recorded.Exchanges {
		if exchange.Name == name {
			return exchange
		}
	}
	t.Fatalf("%s has no exchange %q", capture, name)
	return recordedExchange{}
}

// recordedClaudeExchange reads an exchange that Claude answered through Amazon Bedrock: the whole
// reply, or the data of each event of a stream as the capture holds it, over several lines.
func recordedClaudeExchange(t *testing.T, name string) (json.RawMessage, []json.RawMessage) {
	t.Helper()
	exchange := readExchange(t, "aws/eager-input-streaming", name)
	return exchange.Response.Body, exchange.Response.Events
}

// claudeEventChunk is a chunk of core's Responses stream that carries one of Claude's events. Core
// puts each event on one chunk, or on a chunk of its own when the event yields no other.
func claudeEventChunk(kind schemas.ResponsesStreamResponseType, raw json.RawMessage) *schemas.BifrostStreamChunk {
	chunk := &schemas.BifrostResponsesStreamResponse{Type: kind}
	if raw != nil {
		chunk.ExtraFields.RawResponse = string(raw)
	}
	return &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: chunk}
}

// streamMessages delivers the chunks to a Messages client and returns what it reads.
func streamMessages(t *testing.T, chunks ...*schemas.BifrostStreamChunk) string {
	t.Helper()
	ctx := newTestRequest(t)
	bifrostCtx, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	stream := make(chan *schemas.BifrostStreamChunk)
	reader := startTestStream(&Server{}, ctx, bifrostCtx, messagesState(schemas.ResponsesStreamRequest), stream, cancel, nil)
	defer reader.Close()
	go func() {
		for _, chunk := range chunks {
			stream <- chunk
		}
		close(stream)
	}()
	return readResponseBodyStream(t, reader)
}

func compactJSON(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		t.Fatal(err)
	}
	return compact.String()
}

// A Messages client reads Claude's own events, each on one line under its type, with the served
// model in place of Claude's name for it, and nothing that core adds: no event for a chunk that
// carries none of Claude's, and no end marker.
func TestMessagesStreamSendsClaudesOwnEvents(t *testing.T) {
	_, events := recordedClaudeExchange(t, "stream cut inside the call")
	chunks := []*schemas.BifrostStreamChunk{
		claudeEventChunk(schemas.ResponsesStreamResponseTypeCreated, events[0]),
		// Core's second chunk for message_start carries no event.
		claudeEventChunk(schemas.ResponsesStreamResponseTypeInProgress, nil),
		claudeEventChunk(schemas.ResponsesStreamResponseTypeProviderRawEvent, json.RawMessage(`{"type": "ping"}`)),
	}
	for _, event := range events[1:] {
		chunks = append(chunks, claudeEventChunk(schemas.ResponsesStreamResponseTypeProviderRawEvent, event))
	}
	// Core gives message_stop with the event that completes the response.
	chunks[len(chunks)-1].BifrostResponsesStreamResponse.Type = schemas.ResponsesStreamResponseTypeCompleted
	// The capture holds each event over several lines, which the client gets on one. An event on
	// one line passes byte for byte.
	want := "event: message_start\ndata: " +
		strings.Replace(compactJSON(t, events[0]), `"`+recordedClaudeModel+`"`, `"`+messagesModel+`"`, 1) + "\n\n" +
		"event: ping\ndata: {\"type\": \"ping\"}\n\n"
	for _, event := range events[1:] {
		var head struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(event, &head); err != nil {
			t.Fatal(err)
		}
		want += "event: " + head.Type + "\ndata: " + compactJSON(t, event) + "\n\n"
	}
	if got := streamMessages(t, chunks...); got != want {
		t.Fatalf("stream =\n%s\nwant\n%s", got, want)
	}
}

// A Messages stream that asks for a receipt gets it right before message_stop, and the receipt
// signs the message that the stream's events assemble to.
func TestMessagesStreamReceiptSignsTheAssembledMessage(t *testing.T) {
	service, publicKey, boot := testProofService(t)
	ctx := newTestRequest(t)
	testRequestBody(ctx, `{"model":"provider:anthropic claude-haiku-4-5","max_tokens":64,"messages":[{"role":"user","content":"hi"}],"stream":true}`)
	bifrostCtx, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	bifrostCtx.SetValue(stogasMetadataKey, true)
	// A receipt names the catalog that the request resolved in.
	state := stogas.NewState(mustResolvedRequest(t, "/v1/messages", string(ctx.body)), "")
	state.RequestID = messagesRequestID
	state.NodeID = strings.Repeat("6", 64)
	// The record of the call that Claude served, which the receipt signs.
	state.FinalEvent = &billing.RequestEvent{
		RequestID: messagesRequestID, CreatedAt: "2026-08-24T12:34:56.789Z", CatalogVersion: new(uint64(7)),
		ProviderAttempts: []billing.ProviderAttempt{{CatalogChainHash: billing.NullableString("sha512:" + strings.Repeat("a", 128)), Provider: "anthropic", Status: "success"}},
		Usage:            billing.RequestUsage{BilledCostUSD: "0", UpstreamCostUSD: "0", Meters: billing.EventMeters{}},
	}
	stream := make(chan *schemas.BifrostStreamChunk)
	reader := startTestStream(&Server{proofs: service}, ctx, bifrostCtx, state, stream, cancel, nil)
	defer reader.Close()
	go func() {
		inProgress, completed := schemas.ResponsesResponseStatusInProgress, schemas.ResponsesResponseStatusCompleted
		created := claudeEventChunk(schemas.ResponsesStreamResponseTypeCreated, json.RawMessage(
			`{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"`+recordedClaudeModel+
				`","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":3,"output_tokens":1}}}`))
		created.BifrostResponsesStreamResponse.Response = &schemas.BifrostResponsesResponse{ID: new("msg_1"), Object: "response", Status: &inProgress}
		stream <- created
		events := []string{
			`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hel"}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"lo"}}`,
			`{"type":"content_block_stop","index":0}`,
			`{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":2}}`,
		}
		for index, event := range events {
			chunk := claudeEventChunk(schemas.ResponsesStreamResponseTypeProviderRawEvent, json.RawMessage(event))
			chunk.BifrostResponsesStreamResponse.SequenceNumber = index + 1
			stream <- chunk
		}
		stop := claudeEventChunk(schemas.ResponsesStreamResponseTypeCompleted, json.RawMessage(`{"type":"message_stop"}`))
		stop.BifrostResponsesStreamResponse.SequenceNumber = len(events) + 1
		stop.BifrostResponsesStreamResponse.Response = &schemas.BifrostResponsesResponse{
			ID: new("msg_1"), Object: "response", Status: &completed,
			Usage: &schemas.ResponsesResponseUsage{InputTokens: 3, OutputTokens: 2, TotalTokens: 5},
		}
		stream <- stop
		close(stream)
	}()

	body := readResponseBodyStream(t, reader)
	signed, object := streamReceipt(t, body)
	if !strings.HasPrefix(signed, `{"type":"message_stop","stogas":{`) || !strings.HasSuffix(body, "event: message_stop\ndata: "+signed+"\n\n") {
		t.Fatalf("want the receipt on message_stop, got %q", body)
	}
	var receipt proof.Object
	if err := json.Unmarshal(object, &receipt); err != nil {
		t.Fatal(err)
	}
	message := []byte(`{"id":"msg_1","type":"message","role":"assistant","model":"` + messagesModel + `",` +
		`"content":[{"type":"text","text":"Hello"}],"stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":3,"output_tokens":2}}`)
	request := prooftest.Digest(ctx.body, "encryption_keys")
	if !prooftest.VerifyDigests(publicKey, receipt, boot, request, prooftest.Digest(message)) ||
		!prooftest.VerifyDigests(publicKey, receipt, boot, request, streamDigest(t, body)) {
		t.Fatalf("the receipt does not sign the assembled message: %q", body)
	}
}

// A failure after the stream starts ends it with Anthropic's error event, whose type names the
// failure as Anthropic does, so that Claude Code treats Claude's overload as an overload.
func TestMessagesStreamEndsWithAnthropicErrorEvent(t *testing.T) {
	_, events := recordedClaudeExchange(t, "stream cut inside the call")
	overloaded := testBifrostError(529, "Overloaded", "overloaded_error", "")
	body := streamMessages(t,
		claudeEventChunk(schemas.ResponsesStreamResponseTypeCreated, events[0]),
		&schemas.BifrostStreamChunk{BifrostError: overloaded},
	)
	_, last, found := strings.Cut(body, "\n\nevent: error\ndata: ")
	if !found || strings.Count(body, "event: ") != 2 {
		t.Fatalf("stream = %q", body)
	}
	var payload struct {
		Type      string         `json:"type"`
		Error     map[string]any `json:"error"`
		RequestID string         `json:"request_id"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSuffix(last, "\n\n")), &payload); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"type": "overloaded_error", "message": "Overloaded", "code": "upstream_capacity_unavailable", "provider": "anthropic",
		"details": map[string]any{"error_code": "upstream_capacity_unavailable"},
	}
	if payload.Type != "error" || !reflect.DeepEqual(payload.Error, want) || payload.RequestID != messagesRequestID {
		t.Fatalf("error event = %+v", payload)
	}
}

// A Messages client that asks for no stream reads Claude's own JSON, every field that Claude sent
// included, with the served model.
func TestMessagesReplyIsClaudesJSON(t *testing.T) {
	recorded, _ := recordedClaudeExchange(t, "whole")
	reply := &schemas.BifrostResponse{ResponsesResponse: &schemas.BifrostResponsesResponse{}}
	reply.ResponsesResponse.ExtraFields.RawResponse = recorded
	state := messagesState(schemas.ResponsesRequest)
	_, payload, failure := unaryReplyPayload(state, nil, reply)
	if failure != nil {
		t.Fatal(failure.Error.Message)
	}
	want := strings.Replace(string(recorded), `"`+recordedClaudeModel+`"`, `"`+messagesModel+`"`, 1)
	if string(payload) != want {
		t.Fatalf("reply = %s\nwant %s", payload, want)
	}

	// Core keeps Claude's JSON for every Messages call, so a reply without it is the gateway's
	// failure, not an empty answer.
	reply.ResponsesResponse.ExtraFields.RawResponse = nil
	if _, _, failure := unaryReplyPayload(messagesState(schemas.ResponsesRequest), nil, reply); failure == nil {
		t.Fatal("a reply without Claude's JSON passed")
	}
}

// openModelMessages is a Messages request that a deployment behind Chat Completions serves.
const openModelMessages = `{"model":"deployment:chutes-glm-5.2","max_tokens":64,"messages":[{"role":"user","content":"hi"}]%s}`

// A Messages client of another model reads the reply's stream as Claude's events, with the served
// model and nothing of the interface that the provider answered on. The receipt comes right before
// message_stop, and signs the message that the events assemble to.
func TestMessagesStreamOfAnotherModel(t *testing.T) {
	service, publicKey, boot := testProofService(t)
	ctx := newTestRequest(t)
	testRequestBody(ctx, fmt.Sprintf(openModelMessages, `,"stream":true`))
	state := bridgedTestState(t, "/v1/messages", string(ctx.body))
	state.RequestID, state.NodeID = messagesRequestID, strings.Repeat("6", 64)
	state.FinalEvent = servedEvent(messagesRequestID)
	bifrostCtx, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	bifrostCtx.SetValue(stogasMetadataKey, true)
	stream := make(chan *schemas.BifrostStreamChunk)
	reader := startTestStream(&Server{proofs: service}, ctx, bifrostCtx, state, stream, cancel, nil)
	defer reader.Close()
	go sendBridgedChunks(stream, state, false)
	body := readResponseBodyStream(t, reader)

	const none = `"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"cache_creation":{"ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":0}`
	want := []string{
		`{"type":"message_start","message":{"id":"chatcmpl-bridged","type":"message","role":"assistant","model":"glm-5.2","content":[],` +
			`"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":0,"output_tokens":0,` + none + `}}}`,
		`{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"Short."}}`,
		`{"type":"content_block_stop","index":0}`,
		`{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}`,
		`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Hello"}}`,
		`{"type":"content_block_stop","index":1}`,
		`{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"input_tokens":3,"output_tokens":4,` + none + `}}`,
		`{"type":"message_stop"}`,
	}
	events := parseSSEEvents(t, body)
	if len(events) != len(want) {
		t.Fatalf("%d events, want %d: %s", len(events), len(want), body)
	}
	for index, event := range events {
		delete(event.data, "stogas")
		var wanted map[string]json.RawMessage
		if err := json.Unmarshal([]byte(want[index]), &wanted); err != nil {
			t.Fatal(err)
		}
		if event.name != string(bytes.Trim(event.data["type"], `"`)) || !sameJSON(t, event.data, wanted) {
			t.Errorf("event %d %s = %s\nwant %s", index, event.name, event.data, want[index])
		}
	}

	signed, object := streamReceipt(t, body)
	if !strings.HasPrefix(signed, `{"type":"message_stop","stogas":{`) || !strings.HasSuffix(body, "event: message_stop\ndata: "+signed+"\n\n") {
		t.Fatalf("want the receipt on message_stop, got %q", body)
	}
	var receipt proof.Object
	if err := json.Unmarshal(object, &receipt); err != nil {
		t.Fatal(err)
	}
	if !prooftest.VerifyDigests(publicKey, receipt, boot, prooftest.Digest(ctx.body, "encryption_keys"), streamDigest(t, body)) {
		t.Fatalf("the receipt does not sign the assembled message: %q", body)
	}
}

// sameJSON reports whether two values have the same JSON, whatever the order of its members.
func sameJSON(t *testing.T, got, want any) bool {
	t.Helper()
	var read [2]any
	for index, value := range []any{got, want} {
		encoded, err := json.Marshal(value)
		if err != nil || json.Unmarshal(encoded, &read[index]) != nil {
			t.Fatalf("%v is no JSON", value)
		}
	}
	return reflect.DeepEqual(read[0], read[1])
}

// The stream of another model that fails after its start ends with Anthropic's error event.
func TestMessagesStreamOfAnotherModelEndsWithAnthropicsErrorEvent(t *testing.T) {
	state := bridgedTestState(t, "/v1/messages", fmt.Sprintf(openModelMessages, `,"stream":true`))
	state.RequestID = messagesRequestID
	bifrostCtx, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	stream := make(chan *schemas.BifrostStreamChunk)
	reader := startTestStream(&Server{}, newTestRequest(t), bifrostCtx, state, stream, cancel, nil)
	defer reader.Close()
	go func() {
		stream <- &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{
			ID: "chatcmpl-bridged", Object: "chat.completion.chunk", Model: state.Resolution.Model,
			Choices: []schemas.BifrostResponseChoice{{ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
				Delta: &schemas.ChatStreamResponseChoiceDelta{Content: new("Hel")},
			}}},
		}}
		stream <- &schemas.BifrostStreamChunk{BifrostError: testBifrostError(http.StatusServiceUnavailable, "The engine died.", "InternalServerError", "")}
		close(stream)
	}()
	events := parseSSEEvents(t, readResponseBodyStream(t, reader))
	var names []string
	for _, event := range events {
		names = append(names, event.name)
	}
	if got, want := strings.Join(names, " "), "message_start content_block_start content_block_delta error"; got != want {
		t.Fatalf("events = %s, want %s", got, want)
	}
	last := events[len(events)-1].data
	var failure map[string]any
	if err := json.Unmarshal(last["error"], &failure); err != nil {
		t.Fatal(err)
	}
	if string(last["request_id"]) != `"`+messagesRequestID+`"` || failure["type"] != "api_error" || failure["message"] != "The engine died." {
		t.Fatalf("error event = %s", last)
	}
}

// A Messages client that asks for no stream reads another model's reply as one of Claude's messages.
func TestMessagesReplyOfAnotherModel(t *testing.T) {
	state := bridgedTestState(t, "/v1/messages", fmt.Sprintf(openModelMessages, ``))
	response := &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{
		ID: "chatcmpl-1", Object: "chat.completion", Created: 1_700_000_000, Model: state.Resolution.Model,
		Choices: []schemas.BifrostResponseChoice{{
			FinishReason: new("stop"),
			ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{Message: &schemas.ChatMessage{
				Role: schemas.ChatMessageRoleAssistant, Content: &schemas.ChatMessageContent{ContentStr: new("Hello")},
				ChatAssistantMessage: &schemas.ChatAssistantMessage{Reasoning: new("Short.")},
			}},
		}},
		Usage: &schemas.BifrostLLMUsage{PromptTokens: 3, CompletionTokens: 4, TotalTokens: 7},
	}}
	reply, _, failure := ingestProviderResult(nil, schemas.NewBifrostContext(t.Context(), schemas.NoDeadline), state, response, nil)
	if failure != nil {
		t.Fatal(failure.Error.Message)
	}
	_, payload, failure := unaryReplyPayload(state, nil, reply)
	if failure != nil {
		t.Fatal(failure.Error.Message)
	}
	const want = `{"id":"chatcmpl-1","type":"message","role":"assistant","model":"glm-5.2",` +
		`"content":[{"type":"thinking","thinking":"Short.","signature":""},{"type":"text","text":"Hello"}],` +
		`"stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":3,"output_tokens":4,` +
		`"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"cache_creation":{"ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":0}}}`
	if !sameJSON(t, json.RawMessage(payload), json.RawMessage(want)) {
		t.Fatalf("reply = %s\nwant %s", payload, want)
	}
}

// A redaction reads the reply of another model as it reads one of Claude's: the text and the input of a tool get the
// request's values back and lose what the policy replaces, also where the provider's stream cuts them. Thinking stays.
func TestMessagesReplyOfAnotherModelIsRedacted(t *testing.T) {
	const (
		text  = "<EMAIL_ADDRESS_1> or +44 20 7123 4567"
		input = `{"to":"<EMAIL_ADDRESS_1>"}`
		want  = `[{"type":"thinking","thinking":"<EMAIL_ADDRESS_1>","signature":""},{"type":"text","text":"ana@contoso.com or <PHONE_NUMBER>"},` +
			`{"type":"tool_use","id":"call_1","name":"send","input":{"to":"ana@contoso.com"}}]`
	)
	state := func(more string) *stogas.State {
		return heldReplyStateFor(t, catalog.RouteMessages, `{"model":"deployment:chutes-glm-5.2","max_tokens":64,"messages":[{"role":"user","content":"I am ana@contoso.com"}],`+
			`"tools":[{"name":"send","input_schema":{"type":"object"}}]`+more+`}`, restoreEmails, replacePhones)
	}
	call := func(name, arguments string) []schemas.ChatAssistantMessageToolCall {
		called := schemas.ChatAssistantMessageToolCall{Index: 0, Function: schemas.ChatAssistantMessageToolCallFunction{Arguments: arguments}}
		if name != "" {
			called.ID, called.Type, called.Function.Name = new("call_1"), new("function"), new(name)
		}
		return []schemas.ChatAssistantMessageToolCall{called}
	}

	streamed := state(`,"stream":true`)
	chunk := func(delta schemas.ChatStreamResponseChoiceDelta, finish *string, usage *schemas.BifrostLLMUsage) *schemas.BifrostStreamChunk {
		return &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{ID: "chatcmpl-1", Object: "chat.completion.chunk", Model: "glm-5.2", Usage: usage,
			Choices: []schemas.BifrostResponseChoice{{FinishReason: finish, ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &delta}}}}}
	}
	chunks := []*schemas.BifrostStreamChunk{chunk(schemas.ChatStreamResponseChoiceDelta{Reasoning: new("<EMAIL_ADDRESS_1>")}, nil, nil)}
	for piece := range slices.Chunk([]byte(text), 7) {
		chunks = append(chunks, chunk(schemas.ChatStreamResponseChoiceDelta{Content: new(string(piece))}, nil, nil))
	}
	chunks = append(chunks, chunk(schemas.ChatStreamResponseChoiceDelta{ToolCalls: call("send", "")}, nil, nil))
	for piece := range slices.Chunk([]byte(input), 7) {
		chunks = append(chunks, chunk(schemas.ChatStreamResponseChoiceDelta{ToolCalls: call("", string(piece))}, nil, nil))
	}
	usage := &schemas.BifrostLLMUsage{PromptTokens: 3, CompletionTokens: 4, TotalTokens: 7}
	chunks = append(chunks, chunk(schemas.ChatStreamResponseChoiceDelta{}, new("tool_calls"), usage))
	request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	stream := make(chan *schemas.BifrostStreamChunk, len(chunks))
	for _, chunk := range chunks {
		stream <- chunk
	}
	close(stream)
	reader := startTestStream(&Server{}, newTestRequest(t), request, streamed, stream, cancel, nil)
	defer reader.Close()
	body := readResponseBodyStream(t, reader)
	var blocks []map[string]any
	for _, event := range parseSSEEvents(t, body) {
		var block struct {
			ContentBlock map[string]any    `json:"content_block"`
			Delta        map[string]string `json:"delta"`
		}
		encoded, _ := json.Marshal(event.data)
		switch _ = json.Unmarshal(encoded, &block); event.name {
		case "content_block_start":
			blocks = append(blocks, block.ContentBlock)
		case "content_block_delta":
			last := blocks[len(blocks)-1]
			for name, text := range block.Delta {
				if name == "partial_json" {
					before, _ := last["input"].(string)
					last["input"] = before + text
				} else if name != "type" {
					before, _ := last[name].(string)
					last[name] = before + text
				}
			}
		}
	}
	if len(blocks) == 3 {
		input, _ := blocks[2]["input"].(string)
		blocks[2]["input"] = json.RawMessage(input)
	}
	if !sameJSON(t, blocks, json.RawMessage(want)) {
		t.Fatalf("stream = %v in %s", blocks, body)
	}

	memory, _ := newRequestMemoryAdmission().acquire(0)
	defer memory.release()
	_, payload, failure := unaryReplyPayload(state(""), memory, &schemas.BifrostResponse{ResponsesResponse: bridge.ResponsesReply(&schemas.BifrostChatResponse{
		ID: "chatcmpl-1", Object: "chat.completion", Model: "glm-5.2", Usage: usage,
		Choices: []schemas.BifrostResponseChoice{{FinishReason: new("tool_calls"), ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{Message: &schemas.ChatMessage{
			Role: schemas.ChatMessageRoleAssistant, Content: &schemas.ChatMessageContent{ContentStr: new(text)},
			ChatAssistantMessage: &schemas.ChatAssistantMessage{Reasoning: new("<EMAIL_ADDRESS_1>"), ToolCalls: call("send", input)},
		}}}},
	})})
	if failure != nil {
		t.Fatal(failure.Error.Message)
	}
	var message struct {
		Content json.RawMessage `json:"content"`
	}
	if err := json.Unmarshal(payload, &message); err != nil || !sameJSON(t, message.Content, json.RawMessage(want)) {
		t.Fatalf("reply = %s", payload)
	}
}

// The gateway's own refusals of a Messages request take Anthropic's shape and headers, which
// Anthropic's SDKs read; the other routes keep theirs.
func TestMessagesRefusalsTakeAnthropicsShape(t *testing.T) {
	for _, test := range []struct {
		path      string
		anthropic bool
	}{
		{"/v1/messages", true},
		{"/v1/chat/completions", false},
	} {
		ctx := newTestRequest(t)
		ctx.request.Method = http.MethodPost
		testRequestURI(ctx, test.path)
		if _, ok := (&Server{}).requireAPIKey(ctx); ok {
			t.Fatalf("%s: a request without an API key passed", test.path)
		}
		response := testResponse(ctx)
		requestID := response.Header().Get("X-Request-ID")
		var body map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		detail, _ := body["error"].(map[string]any)
		if response.Code != http.StatusUnauthorized || requestID == "" || detail["message"] != "Missing API key. Send it as 'Authorization: Bearer <API key>' or 'x-api-key: <API key>'." {
			t.Fatalf("%s: status %d, body %s", test.path, response.Code, response.Body)
		}
		if !test.anthropic {
			if _, present := body["type"]; present || response.Header().Get("Request-Id") != "" {
				t.Fatalf("%s: body %s", test.path, response.Body)
			}
			continue
		}
		if body["type"] != "error" || detail["type"] != "authentication_error" || body["request_id"] != requestID ||
			response.Header().Get("Request-Id") != requestID {
			t.Fatalf("%s: body %s, headers %v", test.path, response.Body, response.Header())
		}
		if _, present := detail["param"]; present {
			t.Fatalf("%s: body %s", test.path, response.Body)
		}
	}
}

// A code of Anthropic's own reaches the client where Anthropic wrote it, because Claude Code reads
// some, such as the one that ends its auto mode, from details.error_code.
func TestMessagesErrorsKeepAnthropicsCode(t *testing.T) {
	const message, code = "This organization can no longer send these requests.", "auto_mode_gateway_check_retired"
	failure := providerAnswered(http.StatusBadRequest, nil, `{"type":"error","error":{"type":"invalid_request_error","message":"`+message+
		`","details":{"error_visibility":"user_facing","error_code":"`+code+`"}},"request_id":"req_1"}`)
	want := map[string]any{"type": "error", "request_id": messagesRequestID, "error": map[string]any{
		"type": "invalid_request_error", "message": message, "code": code, "details": map[string]any{"error_code": code}, "provider": "anthropic",
	}}
	if got := failurePayload(messagesState(schemas.ResponsesRequest), failure); !reflect.DeepEqual(got, want) {
		t.Fatalf("error = %v\nwant %v", got, want)
	}
}

// Anthropic's SDKs add beta=true to the URL of a beta call and send anthropic-beta, which the
// Messages route reads (catalog.Betas). Every other route refuses the query and ignores the header.
func TestMessagesRouteTakesBetaQueryAndHeader(t *testing.T) {
	for _, test := range []struct {
		uri    string
		header string
		query  bool
		refuse string
	}{
		{uri: "/v1/messages?beta=true", header: "anthropic-beta", query: true},
		{uri: "/v1/messages", header: "x-stogas-trace", query: true, refuse: "x-stogas-trace"},
		{uri: "/v1/messages?beta=false", header: "anthropic-beta"},
		{uri: "/v1/messages?beta=true&limit=1", header: "anthropic-beta"},
		{uri: "/v1/chat/completions?beta=true", header: "anthropic-beta"},
		{uri: "/v1/responses", header: "anthropic-beta", query: true},
	} {
		ctx := newTestRequest(t)
		testRequestURI(ctx, test.uri)
		ctx.request.Header.Set(test.header, "claude-code-20250219")
		if got := acceptedInferenceQuery(ctx.request); got != test.query {
			t.Errorf("%s: query accepted = %v", test.uri, got)
		}
		if got := unsupportedInferenceHeader(ctx); got != test.refuse {
			t.Errorf("%s with %s: refused header = %q, want %q", test.uri, test.header, got, test.refuse)
		}
	}
}
