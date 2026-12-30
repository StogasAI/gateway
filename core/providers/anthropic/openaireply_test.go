package anthropic

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

// TestRepliesOfOpenAIInClaudesForm converts replies that OpenAI's Responses API streams, in the events that it sends.
// The blocks of the stream are those of the whole reply.
func TestRepliesOfOpenAIInClaudesForm(t *testing.T) {
	t.Parallel()
	const reasoned, unfinished = "gAAAAAwhole", "gAAAAAstart"
	added := func(index, item string) string {
		return `{"type":"response.output_item.added","output_index":` + index + `,"item":` + item + `}`
	}
	done := func(index, item string) string {
		return `{"type":"response.output_item.done","output_index":` + index + `,"item":` + item + `}`
	}
	message := `{"id":"msg_1","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"Sunny","annotations":[]}]}`
	text := []string{
		added("1", `{"id":"msg_1","type":"message","role":"assistant","status":"in_progress","content":[]}`),
		`{"type":"response.output_text.delta","output_index":1,"item_id":"msg_1","content_index":0,"delta":"Sunny"}`,
		done("1", message),
	}
	call := `{"id":"mcp_1","type":"mcp_call","server_label":"weather","name":"look_up","arguments":"{\"city\":\"Paris\"}",`
	calls := func(state, result string) []string {
		return append([]string{
			added("0", `{"id":"mcp_1","type":"mcp_call","server_label":"weather","name":"look_up","arguments":"","status":"in_progress"}`),
			`{"type":"response.mcp_call.in_progress","output_index":0,"item_id":"mcp_1"}`,
			`{"type":"response.mcp_call_arguments.delta","output_index":0,"item_id":"mcp_1","delta":"{\"city\":\"Paris\"}"}`,
			`{"type":"response.mcp_call_arguments.done","output_index":0,"item_id":"mcp_1","arguments":"{\"city\":\"Paris\"}"}`,
			`{"type":"response.mcp_call.` + state + `","output_index":0,"item_id":"mcp_1"}`,
			done("0", call+result+`}`),
		}, text...)
	}
	const answer = `{"type":"text","text":"Sunny"}`
	const looked = `{"type":"mcp_tool_use","id":"mcp_1","name":"look_up","input":{"city":"Paris"},"server_name":"weather"}`
	for name, test := range map[string]struct {
		events []string
		// output is the output of the whole reply, and want the content of both messages.
		output, want string
	}{
		// OpenAI writes the start of the encrypted reasoning when the item starts, and all of it at its end.
		"encrypted reasoning": {
			events: append([]string{
				added("0", `{"id":"rs_1","type":"reasoning","summary":[],"encrypted_content":"`+unfinished+`"}`),
				done("0", `{"id":"rs_1","type":"reasoning","summary":[],"encrypted_content":"`+reasoned+`"}`),
			}, text...),
			output: `[{"id":"rs_1","type":"reasoning","summary":[],"encrypted_content":"` + reasoned + `"},` + message + `]`,
			want:   `[{"type":"redacted_thinking","data":"` + reasoned + `"},` + answer + `]`,
		},
		"encrypted reasoning with a summary": {
			events: append([]string{
				added("0", `{"id":"rs_1","type":"reasoning","summary":[],"encrypted_content":"`+unfinished+`"}`),
				`{"type":"response.reasoning_summary_part.added","output_index":0,"item_id":"rs_1","summary_index":0,"part":{"type":"summary_text","text":""}}`,
				`{"type":"response.reasoning_summary_text.delta","output_index":0,"item_id":"rs_1","summary_index":0,"delta":"Look "}`,
				`{"type":"response.reasoning_summary_text.delta","output_index":0,"item_id":"rs_1","summary_index":0,"delta":"outside"}`,
				done("0", `{"id":"rs_1","type":"reasoning","summary":[{"type":"summary_text","text":"Look outside"}],"encrypted_content":"`+reasoned+`"}`),
			}, text...),
			output: `[{"id":"rs_1","type":"reasoning","summary":[{"type":"summary_text","text":"Look outside"}],"encrypted_content":"` + reasoned + `"},` + message + `]`,
			want:   `[{"type":"thinking","thinking":"Look outside","signature":""},{"type":"redacted_thinking","data":"` + reasoned + `"},` + answer + `]`,
		},
		// Meta writes the encrypted reasoning only at the item's end.
		"encrypted reasoning that starts with nothing": {
			events: append([]string{
				added("0", `{"id":"rs_1","type":"reasoning","summary":[]}`),
				done("0", `{"id":"rs_1","type":"reasoning","summary":[],"encrypted_content":"`+reasoned+`"}`),
			}, text...),
			output: `[{"id":"rs_1","type":"reasoning","summary":[],"encrypted_content":"` + reasoned + `"},` + message + `]`,
			want:   `[{"type":"redacted_thinking","data":"` + reasoned + `"},` + answer + `]`,
		},
		"reasoning alone": {
			events: []string{
				added("0", `{"id":"rs_1","type":"reasoning","summary":[],"encrypted_content":"`+unfinished+`"}`),
				done("0", `{"id":"rs_1","type":"reasoning","summary":[],"encrypted_content":"`+reasoned+`"}`),
			},
			output: `[{"id":"rs_1","type":"reasoning","summary":[],"encrypted_content":"` + reasoned + `"}]`,
			want:   `[{"type":"redacted_thinking","data":"` + reasoned + `"}]`,
		},
		// A signature that nothing follows, as Gemini writes one, has no use without the model's next step.
		"a signature after the text": {
			events: append(slices.Clone(text),
				added("2", `{"id":"rs_1","type":"reasoning","summary":[],"encrypted_content":"`+reasoned+`"}`),
				done("2", `{"id":"rs_1","type":"reasoning","summary":[],"encrypted_content":"`+reasoned+`"}`),
			),
			output: `[` + message + `,{"id":"rs_1","type":"reasoning","summary":[],"encrypted_content":"` + reasoned + `"}]`,
			want:   `[` + answer + `]`,
		},
		"a call of an MCP server": {
			events: calls("completed", `"output":"21 C","error":null,"status":"completed"`),
			output: `[` + call + `"output":"21 C","error":null,"status":"completed"},` + message + `]`,
			want:   `[` + looked + `,{"type":"mcp_tool_result","tool_use_id":"mcp_1","is_error":false,"content":[{"type":"text","text":"21 C"}]},` + answer + `]`,
		},
		// The model goes on after a call that failed.
		"a failed call of an MCP server": {
			events: calls("failed", `"output":null,"error":{"type":"mcp_tool_execution_error","content":[{"type":"text","text":"No such city"}]},"status":"failed"`),
			output: `[` + call + `"output":null,"error":{"type":"mcp_tool_execution_error","content":[{"type":"text","text":"No such city"}]},"status":"failed"},` + message + `]`,
			want:   `[` + looked + `,{"type":"mcp_tool_result","tool_use_id":"mcp_1","is_error":true,"content":[{"type":"text","text":"No such city"}]},` + answer + `]`,
		},
		// Only a client that names a newer version of Claude's connector knows the block of such a list.
		"the tools of an MCP server": {
			events: append([]string{
				added("0", `{"id":"mcpl_1","type":"mcp_list_tools","server_label":"weather","tools":[]}`),
				`{"type":"response.mcp_list_tools.in_progress","output_index":0,"item_id":"mcpl_1"}`,
				`{"type":"response.mcp_list_tools.completed","output_index":0,"item_id":"mcpl_1"}`,
				done("0", `{"id":"mcpl_1","type":"mcp_list_tools","server_label":"weather","tools":[{"name":"look_up","input_schema":{"type":"object"}}]}`),
			}, text...),
			output: `[{"id":"mcpl_1","type":"mcp_list_tools","server_label":"weather","tools":[{"name":"look_up","input_schema":{"type":"object"}}]},` + message + `]`,
			want:   `[` + answer + `]`,
		},
		"a refusal": {
			events: []string{
				added("0", `{"id":"msg_1","type":"message","role":"assistant","status":"in_progress","content":[]}`),
				`{"type":"response.content_part.added","output_index":0,"item_id":"msg_1","content_index":0,"part":{"type":"refusal","refusal":""}}`,
				`{"type":"response.refusal.delta","output_index":0,"item_id":"msg_1","content_index":0,"delta":"I can't "}`,
				`{"type":"response.refusal.delta","output_index":0,"item_id":"msg_1","content_index":0,"delta":"help."}`,
				`{"type":"response.refusal.done","output_index":0,"item_id":"msg_1","content_index":0,"refusal":"I can't help."}`,
				done("0", `{"id":"msg_1","type":"message","role":"assistant","status":"completed","content":[{"type":"refusal","refusal":"I can't help."}]}`),
			},
			output: `[{"id":"msg_1","type":"message","role":"assistant","status":"completed","content":[{"type":"refusal","refusal":"I can't help."}]}]`,
			want:   `[{"type":"text","text":"I can't help."}]`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			whole, streamed := inClaudesForm(t, test.events, test.output)
			if want := normalJSON(t, test.want); whole != want || streamed != want {
				t.Errorf("the whole reply holds\n%s\nand the stream\n%s\nnot\n%s", whole, streamed, want)
			}
		})
	}
}

// inClaudesForm converts a reply of OpenAI's Responses API, given as its events and its output, and returns the content
// of the whole reply and of the stream, whose blocks open and close one after another.
func inClaudesForm(t *testing.T, events []string, output string) (whole, streamed string) {
	t.Helper()
	end := `{"id":"resp_1","object":"response","status":"completed","model":"gpt","output":` + output + `,"usage":{"input_tokens":3,"output_tokens":5,"total_tokens":8}}`
	var reply schemas.BifrostResponsesResponse
	if err := json.Unmarshal([]byte(end), &reply); err != nil {
		t.Fatal(err)
	}
	message := ToAnthropicResponsesResponse(schemas.NewBifrostContext(t.Context(), schemas.NoDeadline), &reply)
	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	var blocks []AnthropicContentBlock
	partial, open, stopped := "", false, false
	for _, raw := range append(append([]string{`{"type":"response.created","response":{"id":"resp_1","model":"gpt"}}`}, events...), `{"type":"response.completed","response":`+end+`}`) {
		var event schemas.BifrostResponsesStreamResponse
		if err := json.Unmarshal([]byte(raw), &event); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		for _, sent := range ToAnthropicResponsesStreamResponse(ctx, &event) {
			switch sent.Type {
			case AnthropicStreamEventTypeContentBlockStart:
				if open || *sent.Index != len(blocks) || sent.ContentBlock == nil {
					t.Fatalf("block %d opens after %d blocks: %+v", *sent.Index, len(blocks), sent.ContentBlock)
				}
				blocks, partial, open = append(blocks, *sent.ContentBlock), "", true
			case AnthropicStreamEventTypeContentBlockDelta:
				last := &blocks[len(blocks)-1]
				if !open || *sent.Index != len(blocks)-1 {
					t.Fatalf("a delta of block %d after %d blocks", *sent.Index, len(blocks))
				}
				for into, more := range map[**string]*string{&last.Text: sent.Delta.Text, &last.Thinking: sent.Delta.Thinking} {
					if more != nil {
						joined := *more
						if *into != nil {
							joined = **into + *more
						}
						*into = &joined
					}
				}
				if sent.Delta.Citation != nil {
					if last.Citations == nil {
						last.Citations = &AnthropicCitations{}
					}
					last.Citations.TextCitations = append(last.Citations.TextCitations, *sent.Delta.Citation)
				}
				if sent.Delta.PartialJSON != nil {
					partial += *sent.Delta.PartialJSON
				}
			case AnthropicStreamEventTypeContentBlockStop:
				if !open || *sent.Index != len(blocks)-1 {
					t.Fatalf("block %d closes, and %d opened", *sent.Index, len(blocks))
				}
				if open = false; partial != "" {
					blocks[len(blocks)-1].Input = json.RawMessage(partial)
				}
			case AnthropicStreamEventTypeMessageDelta:
				if sent.Delta.StopSequence != nil || *sent.Delta.StopReason != message.StopReason {
					t.Errorf("the stream ends with %q and %v, the whole reply with %q", *sent.Delta.StopReason, sent.Delta.StopSequence, message.StopReason)
				}
			case AnthropicStreamEventTypeMessageStop:
				stopped = true
			case AnthropicStreamEventTypeMessageStart:
			default:
				t.Errorf("the stream holds the event %s", sent.Type)
			}
		}
	}
	if open || !stopped {
		t.Error("the stream has no end")
	}
	return contentJSON(t, message.Content), contentJSON(t, blocks)
}

func contentJSON(t *testing.T, blocks []AnthropicContentBlock) string {
	t.Helper()
	encoded, err := schemas.Marshal(blocks)
	if err != nil {
		t.Fatal(err)
	}
	return normalJSON(t, string(encoded))
}

func normalJSON(t *testing.T, raw string) string {
	t.Helper()
	var value any
	if err := json.Unmarshal([]byte(raw), &value); err != nil {
		t.Fatalf("%s: %v", raw, err)
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}
