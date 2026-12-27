package stogas

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

// Claude ends a reply for reasons that OpenAI's interfaces have other words for, or none. Each
// interface names the reason in its own words, whole and streamed, so that a client knows whether
// the reply is all there: a reply that never fit its schema (schema_enforcement_failed) can be empty,
// end inside its JSON or leave a strict tool call's block open, and ends as one that a limit cut.
func TestEachInterfaceSaysWhyClaudeStopped(t *testing.T) {
	const (
		model  = "claude-haiku-5-5"
		tools  = `"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object","properties":{"key":{"type":"string"}}}}}]`
		tool   = `"tools":[{"type":"function","name":"lookup","parameters":{"type":"object","properties":{"key":{"type":"string"}}}}]`
		start  = `{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"` + model + `","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":12,"output_tokens":1}}}`
		text   = `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`
		word   = `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"{\"name\":"}}`
		stop   = `{"type":"content_block_stop","index":0}`
		call   = `{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_1","name":"lookup","input":{}}}`
		input  = `{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"key\":\"a\"}"}}`
		open   = `{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_2","name":"lookup","input":{}}}`
		broken = `{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"key\":"}}`

		cutText  = `{"type":"text","text":"{\"name\":"}`
		wholeUse = `{"type":"tool_use","id":"toolu_1","name":"lookup","input":{"key":"a"}}`
	)
	for _, test := range []struct {
		name, reason, sequence, details string
		content                         string
		events                          []string
		finish, status, incomplete      string
	}{
		{"a finished turn", "end_turn", `null`, `null`, cutText, []string{text, word, stop}, "stop", "completed", ""},
		{"a stop sequence", "stop_sequence", `"END"`, `null`, cutText, []string{text, word, stop}, "stop", "completed", ""},
		{"a tool call", "tool_use", `null`, `null`, wholeUse, []string{call, input, stop}, "tool_calls", "completed", ""},
		{"the output limit", "max_tokens", `null`, `null`, cutText, []string{text, word, stop}, "length", "incomplete", "max_output_tokens"},
		{"the context window", "model_context_window_exceeded", `null`, `null`, cutText, []string{text, word, stop}, "length", "incomplete", "max_output_tokens"},
		{"a refusal", "refusal", `null`, `{"type":"refusal","category":"cyber","explanation":"Not this."}`, "", nil, "content_filter", "incomplete", "content_filter"},
		{"a reason that Anthropic adds later", "another_limit", `null`, `null`, cutText, []string{text, word, stop}, "another_limit", "completed", ""},
		{"a schema that nothing fit", "schema_enforcement_failed", `null`, `null`, "", nil, "length", "incomplete", "max_output_tokens"},
		{"JSON that ended early", "schema_enforcement_failed", `null`, `null`, cutText, []string{text, word, stop}, "length", "incomplete", "max_output_tokens"},
		{"a strict call left out", "schema_enforcement_failed", `null`, `null`, wholeUse, []string{call, input, stop, open, broken}, "length", "incomplete", "max_output_tokens"},
	} {
		for _, streaming := range []bool{false, true} {
			form := "whole"
			if streaming {
				form = "streamed"
			}
			ending := `"stop_reason":"` + test.reason + `","stop_sequence":` + test.sequence + `,"stop_details":` + test.details
			answer := `{"id":"msg_1","type":"message","role":"assistant","model":"` + model + `","content":[` + test.content + `],` + ending + `,"usage":{"input_tokens":12,"output_tokens":5}}`
			events := make([]json.RawMessage, 0, len(test.events)+3)
			for _, event := range append(append([]string{start}, test.events...), `{"type":"message_delta","delta":{`+ending+`},"usage":{"output_tokens":5}}`, `{"type":"message_stop"}`) {
				events = append(events, json.RawMessage(event))
			}

			t.Run(test.name+"/chat "+form, func(t *testing.T) {
				_, ctx, state := providerBody(t, "/v1/chat/completions", `{"model":"deployment:anthropic-claude-haiku-5-5",`+tools+`,"messages":[{"role":"user","content":"hi"}]}`)
				var end schemas.BifrostResponseChoice
				if streaming {
					for _, chunk := range claudeStreamChunks(t, ctx, events, false) {
						if err := state.Adapter.IngestChunk(state, chunk); err != nil {
							t.Fatalf("%s: %v", encodeJSON(t, chunk), err)
						}
						if reply := chunk.BifrostChatResponse; reply != nil && len(reply.Choices) == 1 && reply.Choices[0].FinishReason != nil {
							end = reply.Choices[0]
						}
					}
				} else {
					reply := claudeAnswer(t, ctx, answer, false)
					if err := state.Adapter.IngestResponse(state, reply, nil); err != nil {
						t.Fatalf("%s: %v", encodeJSON(t, reply.ChatResponse), err)
					}
					end = reply.ChatResponse.Choices[0]
				}
				if end.FinishReason == nil || *end.FinishReason != test.finish || encodeJSON(t, end.StopSequence) != test.sequence || (end.StopDetails == nil) != (test.details == "null") {
					t.Fatalf("the client gets %s", encodeJSON(t, end))
				}
			})

			t.Run(test.name+"/responses "+form, func(t *testing.T) {
				_, ctx, state := providerBody(t, "/v1/responses", `{"model":"deployment:anthropic-claude-haiku-5-5",`+tool+`,"input":"hi"}`)
				var end *schemas.BifrostResponsesResponse
				if streaming {
					for _, chunk := range claudeStreamChunks(t, ctx, events, true) {
						if err := state.Adapter.IngestChunk(state, chunk); err != nil {
							t.Fatalf("%s: %v", encodeJSON(t, chunk), err)
						}
						event := chunk.BifrostResponsesStreamResponse
						if event.Type == schemas.ResponsesStreamResponseType("response."+test.status) {
							end = event.Response
						}
						event.WithDefaults()
					}
				} else {
					reply := claudeAnswer(t, ctx, answer, true)
					if err := state.Adapter.IngestResponse(state, reply, nil); err != nil {
						t.Fatalf("%s: %v", encodeJSON(t, reply.ResponsesResponse), err)
					}
					end = reply.ResponsesResponse
				}
				if end == nil {
					t.Fatalf("no %s event", test.status)
				}
				incomplete := ""
				if end.IncompleteDetails != nil {
					incomplete = end.IncompleteDetails.Reason
				}
				if *end.Status != test.status || incomplete != test.incomplete || encodeJSON(t, end.StopSequence) != test.sequence || (end.StopDetails == nil) != (test.details == "null") {
					t.Fatalf("the client gets %s", encodeJSON(t, end))
				}
				// A text without citations has an empty list of them, as OpenAI's own texts do.
				if reply := encodeJSON(t, end.Output); strings.Contains(reply, `"output_text"`) != strings.Contains(reply, `"annotations":[]`) {
					t.Fatalf("the client gets %s", reply)
				}
			})
		}
	}
}

// claudeAnswer is what core reads from a whole reply of Claude's.
func claudeAnswer(t *testing.T, ctx *schemas.BifrostContext, body string, responses bool) *schemas.BifrostResponse {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(server.Close)
	reply, failure := testProviders(t, schemas.Anthropic, server.URL).Call(ctx, testCall(schemas.Anthropic, "claude-haiku-5-5", responses, false))
	if failure != nil {
		t.Fatalf("call: %+v", failure.Error)
	}
	return reply
}
