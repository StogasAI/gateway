package stogas

import (
	"context"
	"encoding/json"
	"maps"
	"strconv"
	"strings"
	"testing"

	"github.com/bytedance/sonic"

	"github.com/maximhq/bifrost/core/providers/anthropic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// Anthropic opens thinking blocks with an empty signature and reports the stop
// reason after every block has closed, as its streaming documentation shows.
var anthropicTruncatedThinkingStream = []string{
	`{"type":"message_start","message":{"id":"msg_01thinking","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":12,"output_tokens":1}}}`,
	`{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}`,
	`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"The user wants a greeting."}}`,
	`{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"EqQBCgIYAhIM"}}`,
	`{"type":"content_block_stop","index":0}`,
	`{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}`,
	`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Hello"}}`,
	`{"type":"content_block_stop","index":1}`,
	`{"type":"message_delta","delta":{"stop_reason":"max_tokens","stop_sequence":null},"usage":{"output_tokens":24}}`,
	`{"type":"message_stop"}`,
}

func TestAnthropicThinkingResponsesStreamPassesValidation(t *testing.T) {
	_, ctx, state := providerBody(t, "/v1/responses", `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi","reasoning":{"effort":"medium"},"max_output_tokens":2048,"stream":true}`)
	streamState := anthropic.AcquireAnthropicResponsesStreamState()
	defer anthropic.ReleaseAnthropicResponsesStreamState(streamState)

	sequence := 0
	var terminal schemas.ResponsesStreamResponseType
	for _, line := range anthropicTruncatedThinkingStream {
		var event anthropic.AnthropicStreamEvent
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatal(err)
		}
		chunks, bifrostErr, _ := event.ToBifrostResponsesStream(ctx, sequence, streamState)
		if bifrostErr != nil {
			t.Fatalf("convert %s: %v", event.Type, bifrostErr.Error)
		}
		for _, chunk := range chunks {
			if err := state.Adapter.IngestChunk(state, &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: chunk}); err != nil {
				t.Fatalf("ingest %s: %v", chunk.Type, err)
			}
			terminal = chunk.Type
		}
		sequence += len(chunks)
	}
	if terminal != schemas.ResponsesStreamResponseTypeIncomplete {
		t.Fatalf("terminal event = %s, want response.incomplete", terminal)
	}
}

func TestAnthropicThinkingChatResponsePassesValidation(t *testing.T) {
	state := resolvedChatValidationState(t, `{"model":"deployment:anthropic-claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}],"reasoning_effort":"medium"}`)
	var message anthropic.AnthropicMessageResponse
	if err := json.Unmarshal([]byte(`{"id":"msg_01thinking","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"thinking","thinking":"The user wants a greeting.","signature":"EqQBCgIYAhIM"},{"type":"text","text":"Hello"}],"stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":12,"output_tokens":24}}`), &message); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := schemas.NewBifrostContextWithCancel(context.Background())
	defer cancel()
	response := message.ToBifrostChatResponse(ctx)
	response.BackfillParams(&schemas.BifrostChatRequest{Model: "claude-sonnet-4-6"})
	if err := state.Adapter.IngestResponse(state, &schemas.BifrostResponse{ChatResponse: response}, nil); err != nil {
		t.Fatal(err)
	}
	if reasoning := response.Choices[0].Message.Reasoning; reasoning == nil || *reasoning != "The user wants a greeting." {
		t.Fatalf("reasoning = %v, want the thinking text", reasoning)
	}
}

// Claude writes a progress update as a thinking block right before the tool call it introduces,
// so one can follow text or an earlier tool call. Display "updates" returns the reasoning as a
// signed block without text and the updates as readable blocks.
const claudeProgressUpdateBlocks = `{"type":"thinking","thinking":"","signature":"c2lnLXJlYXNvbg=="},` +
	`{"type":"thinking","thinking":"Found the config.","signature":"c2lnLXVwZGF0ZTE="},` +
	`{"type":"tool_use","id":"toolu_01","name":"lookup","input":{"q":"a"}},` +
	`{"type":"thinking","thinking":"Reading the tests next.","signature":"c2lnLXVwZGF0ZTI="},` +
	`{"type":"tool_use","id":"toolu_02","name":"lookup","input":{"q":"b"}}`

const claudeProgressUpdateModel = `"model":"deployment:anthropic-claude-fable-5-1","reasoning":{"effort":"medium","display":"updates"}`

const claudeProgressUpdateTool = `"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object","properties":{"q":{"type":"string"}}}}}]`

// Each update is a paragraph of the reasoning text.
const claudeProgressUpdateText = "Found the config.\n\nReading the tests next."

// What Claude must get back: the hidden reasoning with its empty text, the update after it, and
// both calls. The update between the calls is left out, which Anthropic allows.
const claudeProgressUpdateHistory = `type="thinking" thinking="" signature="c2lnLXJlYXNvbg=="` + "\n" +
	`type="thinking" thinking="Found the config." signature="c2lnLXVwZGF0ZTE="` + "\n" +
	`type="tool_use" id="toolu_01"` + "\n" +
	`type="tool_use" id="toolu_02"`

// claudeHistoryAfter sends an assistant message back with the results of its two tool calls and
// returns the blocks that Claude gets for it.
func claudeHistoryAfter(t *testing.T, assistant string) string {
	t.Helper()
	body, _, _ := providerBody(t, "/v1/chat/completions", `{`+claudeProgressUpdateModel+`,`+claudeProgressUpdateTool+
		`,"messages":[{"role":"user","content":"hi"},`+assistant+
		`,{"role":"tool","tool_call_id":"toolu_01","content":"a"},{"role":"tool","tool_call_id":"toolu_02","content":"b"}]}`)
	return blockFields(assistantBlocks(t, body)[0], "type", "thinking", "signature", "id")
}

// A Chat reply keeps every progress update readable in its reasoning text, and its
// reasoning_details hold only the thinking that starts it, which is all that the client can send
// back in place. The client sends the reply back unchanged, and Claude gets that thinking.
func TestClaudeProgressUpdatesReachChatClients(t *testing.T) {
	request := `{` + claudeProgressUpdateModel + `,` + claudeProgressUpdateTool + `,"messages":[{"role":"user","content":"hi"}]`
	state := resolvedChatValidationState(t, request+`}`)
	var message anthropic.AnthropicMessageResponse
	if err := json.Unmarshal([]byte(`{"id":"msg_01updates","type":"message","role":"assistant","model":"claude-fable-5-1","content":[`+claudeProgressUpdateBlocks+
		`],"stop_reason":"tool_use","stop_sequence":null,"usage":{"input_tokens":12,"output_tokens":60}}`), &message); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := schemas.NewBifrostContextWithCancel(context.Background())
	defer cancel()
	response := message.ToBifrostChatResponse(ctx)
	response.BackfillParams(&schemas.BifrostChatRequest{Model: "claude-fable-5-1"})
	if err := state.Adapter.IngestResponse(state, &schemas.BifrostResponse{ChatResponse: response}, nil); err != nil {
		t.Fatal(err)
	}
	reply := response.Choices[0].Message
	if reasoning := reply.Reasoning; reasoning == nil || *reasoning != claudeProgressUpdateText || len(reply.ToolCalls) != 2 {
		t.Fatalf("reply = %+v", reply.ChatAssistantMessage)
	}
	assistant, err := sonic.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	if got := claudeHistoryAfter(t, string(assistant)); got != claudeProgressUpdateHistory {
		t.Fatalf("Claude gets\n%s\nwant\n%s", got, claudeProgressUpdateHistory)
	}

	// A streaming client joins the deltas of each detail and call by index. The hidden reasoning
	// streams as a signature alone, so its detail has no text.
	streaming := resolvedChatValidationState(t, request+`,"stream":true}`)
	type detail struct{ text, signature *string }
	var details []detail
	var calls []string
	streamed := ""
	for _, streamChunk := range claudeStreamChunks(t, testCallContext(t, nil), anthropicStreamLines(t, claudeProgressUpdateBlocks, "tool_use"), false) {
		if err := streaming.Adapter.IngestChunk(streaming, streamChunk); err != nil {
			t.Fatalf("ingest: %v", err)
		}
		chunk := streamChunk.BifrostChatResponse
		if chunk == nil || len(chunk.Choices) == 0 {
			continue
		}
		delta := chunk.Choices[0].ChatStreamResponseChoice.Delta
		if delta == nil {
			continue
		}
		if delta.Reasoning != nil {
			streamed += *delta.Reasoning
		}
		for _, part := range delta.ReasoningDetails {
			for len(details) <= part.Index {
				details = append(details, detail{})
			}
			if part.Text != nil {
				text := *part.Text
				if details[part.Index].text != nil {
					text = *details[part.Index].text + text
				}
				details[part.Index].text = &text
			}
			if part.Signature != nil {
				details[part.Index].signature = part.Signature
			}
		}
		for _, call := range delta.ToolCalls {
			if call.ID != nil {
				calls = append(calls, `{"id":"`+*call.ID+`","type":"function","function":{"name":"lookup","arguments":"{}"}}`)
			}
		}
	}
	if streamed != claudeProgressUpdateText {
		t.Fatalf("streamed reasoning = %q", streamed)
	}
	parts := make([]string, len(details))
	for index, part := range details {
		parts[index] = `{"type":"reasoning.text","index":` + strconv.Itoa(index) + `,"signature":"` + *part.signature + `"`
		if part.text != nil {
			parts[index] += `,"text":"` + *part.text + `"`
		}
		parts[index] += `}`
	}
	assembled := `{"role":"assistant","reasoning":` + strconv.Quote(streamed) + `,"reasoning_details":[` + strings.Join(parts, ",") + `],"tool_calls":[` + strings.Join(calls, ",") + `]}`
	if got := claudeHistoryAfter(t, assembled); got != claudeProgressUpdateHistory {
		t.Fatalf("after a stream Claude gets\n%s\nwant\n%s\nfrom %s", got, claudeProgressUpdateHistory, assembled)
	}
}

// A Responses client asks for progress updates alone with reasoning.summary "updates". Each of
// Claude's thinking blocks becomes a reasoning item, an update with its text as the summary, and
// the items sent back give Claude the same history as a Chat reply does.
func TestClaudeProgressUpdatesReachResponsesClients(t *testing.T) {
	request := `{"model":"deployment:anthropic-claude-fable-5-1","reasoning":{"effort":"medium","summary":"updates"},"include":["reasoning.encrypted_content"],` +
		`"tools":[{"type":"function","name":"lookup","parameters":{"type":"object","properties":{"q":{"type":"string"}}}}],"input":[{"role":"user","content":"hi"}`
	body, ctx, state := providerBody(t, "/v1/responses", request+`],"stream":true}`)
	if display := string(body["thinking"]); !strings.Contains(display, `"display":"updates"`) {
		t.Fatalf("thinking = %s", display)
	}
	streamState := anthropic.AcquireAnthropicResponsesStreamState()
	defer anthropic.ReleaseAnthropicResponsesStreamState(streamState)
	var items, summaries []string
	sequence := 0
	for _, event := range anthropicStreamEvents(t, claudeProgressUpdateBlocks, "tool_use") {
		chunks, bifrostErr, _ := event.ToBifrostResponsesStream(ctx, sequence, streamState)
		if bifrostErr != nil {
			t.Fatalf("convert %s: %v", event.Type, bifrostErr.Error)
		}
		for _, chunk := range chunks {
			if err := state.Adapter.IngestChunk(state, &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: chunk}); err != nil {
				t.Fatalf("ingest %s: %v", chunk.Type, err)
			}
			if chunk.Type != schemas.ResponsesStreamResponseTypeCompleted {
				continue
			}
			for _, item := range chunk.Response.Output {
				encoded, err := json.Marshal(item)
				if err != nil {
					t.Fatal(err)
				}
				items = append(items, string(encoded))
				if item.ResponsesReasoning != nil {
					for _, summary := range item.ResponsesReasoning.Summary {
						summaries = append(summaries, summary.Text)
					}
				}
			}
		}
		sequence += len(chunks)
	}
	if got := strings.Join(summaries, "\n\n"); len(items) != 5 || got != claudeProgressUpdateText {
		t.Fatalf("output = %d items with summaries %q", len(items), got)
	}
	next, _, _ := providerBody(t, "/v1/responses", request+`,`+strings.Join(items, ",")+
		`,{"type":"function_call_output","call_id":"toolu_01","output":"a"},{"type":"function_call_output","call_id":"toolu_02","output":"b"}]}`)
	if got := blockFields(assistantBlocks(t, next)[0], "type", "thinking", "signature", "id"); got != claudeProgressUpdateHistory {
		t.Fatalf("Claude gets\n%s\nwant\n%s", got, claudeProgressUpdateHistory)
	}
}

// anthropicStreamEvents streams the content blocks of a reply as Anthropic does.
func anthropicStreamEvents(t *testing.T, blocks, stopReason string) []anthropic.AnthropicStreamEvent {
	t.Helper()
	lines := anthropicStreamLines(t, blocks, stopReason)
	events := make([]anthropic.AnthropicStreamEvent, len(lines))
	for index, line := range lines {
		if err := json.Unmarshal(line, &events[index]); err != nil {
			t.Fatal(err)
		}
	}
	return events
}

// anthropicStreamLines is anthropicStreamEvents as Anthropic writes them.
func anthropicStreamLines(t *testing.T, blocks, stopReason string) []json.RawMessage {
	t.Helper()
	var content []map[string]json.RawMessage
	if err := json.Unmarshal([]byte("["+blocks+"]"), &content); err != nil {
		t.Fatal(err)
	}
	lines := []string{`{"type":"message_start","message":{"id":"msg_01updates","type":"message","role":"assistant","model":"claude-fable-5-1","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":12,"output_tokens":1}}}`}
	for index, block := range content {
		var deltas []string
		switch string(block["type"]) {
		case `"thinking"`:
			// Hidden reasoning streams an empty text before its signature.
			deltas = []string{
				`{"type":"thinking_delta","thinking":` + string(block["thinking"]) + `}`,
				`{"type":"signature_delta","signature":` + string(block["signature"]) + `}`,
			}
			block["thinking"], block["signature"] = json.RawMessage(`""`), json.RawMessage(`""`)
		case `"tool_use"`:
			partial, err := json.Marshal(string(block["input"]))
			if err != nil {
				t.Fatal(err)
			}
			deltas = []string{`{"type":"input_json_delta","partial_json":` + string(partial) + `}`}
			block["input"] = json.RawMessage(`{}`)
		}
		start, err := json.Marshal(block)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, `{"type":"content_block_start","index":`+strconv.Itoa(index)+`,"content_block":`+string(start)+`}`)
		for _, delta := range deltas {
			lines = append(lines, `{"type":"content_block_delta","index":`+strconv.Itoa(index)+`,"delta":`+delta+`}`)
		}
		lines = append(lines, `{"type":"content_block_stop","index":`+strconv.Itoa(index)+`}`)
	}
	lines = append(lines, `{"type":"message_delta","delta":{"stop_reason":"`+stopReason+`","stop_sequence":null},"usage":{"output_tokens":60}}`, `{"type":"message_stop"}`)
	events := make([]json.RawMessage, len(lines))
	for index, line := range lines {
		events[index] = json.RawMessage(line)
	}
	return events
}

// What a request says of Claude's thinking without an effort leaves the thinking itself alone. A
// model that thinks without being asked shows it in the display that the request asks for: a Chat
// client gets it summarized unless it asks otherwise, and a Responses client only when it asks. A
// model that does not think by default gets no thinking setting.
func TestClaudeDisplayWithoutAnEffortKeepsTheDefaultThinking(t *testing.T) {
	const summarized, updates, omitted = `{"type":"adaptive","display":"summarized"}`, `{"type":"adaptive","display":"updates"}`, `{"type":"adaptive","display":"omitted"}`
	for _, test := range []struct{ model, display, chat, responses string }{
		{"deployment:anthropic-claude-fable-5-1", "updates", updates, updates},
		{"deployment:anthropic-claude-fable-5-1", "", summarized, ""},
		{"deployment:anthropic-claude-opus-5", "summarized", summarized, summarized},
		{"deployment:anthropic-claude-haiku-5-5", "omitted", omitted, omitted},
		{"deployment:anthropic-claude-haiku-5-5", "", summarized, ""},
		{"deployment:anthropic-claude-opus-4-8", "summarized", "", ""},
		{"deployment:anthropic-claude-opus-4-8", "", "", ""},
	} {
		chat, responses := "", ""
		if test.display != "" {
			summary := map[string]string{"updates": "updates", "summarized": "auto", "omitted": "none"}[test.display]
			chat, responses = `"reasoning":{"display":"`+test.display+`"},`, `"reasoning":{"summary":"`+summary+`"},`
		}
		for _, sent := range []struct{ path, request, want string }{
			{"/v1/chat/completions", chat + `"messages":[{"role":"user","content":"hi"}]`, test.chat},
			{"/v1/responses", responses + `"input":"hi"`, test.responses},
		} {
			body, _, _ := providerBody(t, sent.path, `{"model":"`+test.model+`",`+sent.request+`}`)
			if got := string(body["thinking"]); got != sent.want && (sent.want == "" || !sameJSON(t, []byte(got), []byte(sent.want))) || body["output_config"] != nil {
				t.Errorf("%s %s display %q: thinking = %s, output_config = %s, want %s", sent.path, test.model, test.display, got, body["output_config"], sent.want)
			}
		}
	}
}

// A Messages request's thinking reaches every hosting as the client sent it, without the display
// that Chat and Responses requests get when they name none.
func TestMessagesThinkingReachesEveryClaudeHostingAsSent(t *testing.T) {
	hostings := maps.Clone(claudeCodeDeployments)
	hostings["claude-haiku-5-5"] = []string{"anthropic-claude-haiku-5-5"}
	hostings["claude-fable-5-1"] = []string{"anthropic-claude-fable-5-1", "aws-claude-fable-5-1", "aws-claude-fable-5-1-anthropic-hosted",
		"google-cloud-claude-fable-5-1", "google-cloud-claude-fable-5-1-anthropic-hosted"}
	for _, test := range []struct{ model, thinking, beta string }{
		{"claude-fable-5-1", ``, ""},
		{"claude-fable-5-1", `{"type":"adaptive"}`, ""},
		{"claude-fable-5-1", `{"type":"adaptive","display":"titles"}`, "thinking-display-titles-2026-12-01"},
		{"claude-opus-5-5", ``, ""},
		{"claude-opus-5-5", `{"type":"adaptive"}`, ""},
		{"claude-opus-5-5", `{"type":"adaptive","display":"omitted"}`, ""},
		{"claude-opus-5-5", `{"type":"adaptive","display":"summarized"}`, ""},
		{"claude-opus-5-5", `{"type":"adaptive","display":"titles"}`, "thinking-display-titles-2026-12-01"},
		{"claude-haiku-5-5", `{"type":"disabled"}`, ""},
		{"claude-sonnet-4-6", `{"type":"enabled","budget_tokens":2048}`, ""},
		{"claude-sonnet-4-6", `{"type":"enabled","budget_tokens":2048,"display":"omitted"}`, ""},
	} {
		for _, deploymentID := range hostings[test.model] {
			body := `{"max_tokens":4096,"messages":[{"role":"user","content":"hi"}]`
			if test.thinking != "" {
				body += `,"thinking":` + test.thinking
			}
			hosting, notes, _, _ := claudeMessagesProviderCall(t, claudeCodeRequest{Name: test.thinking, AnthropicBeta: test.beta, Body: json.RawMessage(body + `}`)}, deploymentID)
			got := ""
			if hosting["thinking"] != nil {
				got = encodeJSON(t, hosting["thinking"])
			}
			if got != test.thinking && (got == "" || test.thinking == "" || !sameJSON(t, []byte(got), []byte(test.thinking))) || hosting["output_config"] != nil {
				t.Errorf("%s: thinking = %s with %v, want %s", deploymentID, got, hosting["output_config"], test.thinking)
			}
			if test.beta != "" && !strings.Contains(strings.Join(notes, "\n"), test.beta) {
				t.Errorf("%s: the call lost beta %s: %v", deploymentID, test.beta, notes)
			}
		}
	}
}

// Claude Sonnet 5.5 turns thinking off by a type of its own, which every API sends to every hosting
// of the model for thinking that is off (capture anthropic/thinking-between-tools). A Messages request
// keeps its effort, also one that Claude refuses while its thinking is off.
func TestThinkingOffReachesClaudeSonnet55AsItsOwnType(t *testing.T) {
	recorded := providerCapture(t, "anthropic/thinking-between-tools")
	deployments := []string{"anthropic-claude-sonnet-5-5", "aws-claude-sonnet-5-5", "google-cloud-claude-sonnet-5-5", "azure-claude-sonnet-5-5-v2"}
	catalogtest.UseFallback(t)
	for _, test := range []struct{ path, setting, effort, taken string }{
		{"/v1/chat/completions", `"reasoning_effort":"none"`, "", "between_tools"},
		{"/v1/chat/completions", `"reasoning":{"enabled":false}`, "", "between_tools"},
		{"/v1/responses", `"reasoning":{"effort":"none"}`, "", "between_tools"},
		{"/v1/messages", `"thinking":{"type":"disabled"}`, "", "between_tools"},
		{"/v1/messages", `"thinking":{"type":"between_tools"}`, "", "between_tools"},
		{"/v1/messages", `"thinking":{"type":"between_tools"}`, "low", "between_tools at low"},
		{"/v1/messages", `"thinking":{"type":"disabled"}`, "medium", "between_tools at medium"},
		{"/v1/messages", `"thinking":{"type":"between_tools"}`, "xhigh", "between_tools at xhigh"},
		{"/v1/messages", `"thinking":{"type":"disabled"}`, "max", "between_tools at max"},
	} {
		taken := exchange(t, recorded, "claude-sonnet-5-5 "+test.taken)
		var want map[string]json.RawMessage
		if err := json.Unmarshal(taken.Request.Body, &want); err != nil {
			t.Fatalf("%s: %v", test.taken, err)
		}
		request := test.setting + `,"messages":[{"role":"user","content":"hi"}],"max_tokens":4096`
		if test.path == "/v1/responses" {
			request = test.setting + `,"input":"hi"`
		}
		if test.effort != "" {
			request += `,"output_config":{"effort":"` + test.effort + `"}`
		}
		for _, deployment := range deployments {
			body, _, _ := providerBody(t, test.path, `{"model":"deployment:`+deployment+`",`+request+`}`)
			for _, name := range []string{"thinking", "output_config"} {
				if string(body[name]) != string(want[name]) && !sameJSON(t, body[name], want[name]) {
					t.Errorf("%s %s with %s %s: %s = %s, want %s", test.path, deployment, test.setting, test.effort, name, body[name], want[name])
				}
			}
		}
	}
}
