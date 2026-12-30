package anthropic

import (
	"encoding/json"
	"testing"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/stretchr/testify/require"
)

// A tool, a field of a tool and a block that core has no field for reach Claude as the client wrote them, in their
// place among the others.
func TestWhatCoreHasNoFieldForReachesClaudeAsWritten(t *testing.T) {
	search := json.RawMessage(`{"type":"scan_20270101","name":"scan","depth":{"b":1,"a":[null,"<x>"]}}`)
	call := json.RawMessage(`{"type":"scan_tool_use","id":"stu_1","input":{"q":"a.b"},"input.q":"x"}`)
	result := json.RawMessage(`{"type":"scan_page","n":1.50}`)
	message := `{"model":"claude","max_tokens":64,"messages":[
		{"role":"user","content":[{"type":"text","text":"one"},{"type":"as_written","as_written":` + string(call) + `},{"type":"text","text":"two"}]},
		{"role":"assistant","content":[{"type":"as_written","as_written":` + string(call) + `},
			{"type":"tool_use","id":"toolu_1","name":"read","input":{},"caller":{"type":"code_execution_20260120","tool_id":"srvtoolu_1"}},
			{"type":"tool_use","id":"toolu_2","name":"read","input":{},"caller":{"type":"direct"}}]},
		{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":[{"type":"text","text":"page"},{"type":"as_written","as_written":` + string(result) + `}]},
			{"type":"tool_result","tool_use_id":"toolu_2","content":"ok"}]}]}`
	var request AnthropicMessageRequest
	require.NoError(t, sonic.UnmarshalString(message, &request))
	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	converted := request.ToBifrostResponsesRequest(ctx)
	// The Responses form is JSON between the two conversions.
	input, err := sonic.Marshal(converted.Input)
	require.NoError(t, err)
	converted.Input = nil
	require.NoError(t, sonic.Unmarshal(input, &converted.Input))
	var tools []schemas.ResponsesTool
	require.NoError(t, sonic.UnmarshalString(`[{"type":"as_written","name":"scan","as_written":`+string(search)+`},
		{"type":"function","name":"read","parameters":{"type":"object","properties":{}},"as_written":{"allowed_callers":["code_execution_20990101"]}},
		{"type":"web_search","max_uses":2,"as_written":{"max_uses":{"per_turn":1}}},
		{"type":"computer_toolset_20260801","configs":{"zoom":{"enabled":true}},"as_written":{"dock":1}}]`, &tools))
	converted.Params.Tools = tools
	converted.Provider, converted.Model = schemas.Anthropic, "claude-opus-5"
	body, err := ToAnthropicResponsesRequest(ctx, converted)
	require.NoError(t, err)
	written, err := body.MarshalJSON()
	require.NoError(t, err)
	var sent struct {
		Tools    []json.RawMessage
		Messages []struct {
			Role    string
			Content []json.RawMessage
		}
	}
	require.NoError(t, json.Unmarshal(written, &sent))
	require.Len(t, sent.Tools, 4)
	require.Equal(t, string(search), string(sent.Tools[0]))
	require.JSONEq(t, `["code_execution_20990101"]`, string(member(t, sent.Tools[1], "allowed_callers")))
	require.JSONEq(t, `{"per_turn":1}`, string(member(t, sent.Tools[2], "max_uses")))
	require.JSONEq(t, `{"type":"computer_toolset_20260801","configs":{"zoom":{"enabled":true}},"dock":1}`, string(sent.Tools[3]))
	require.Len(t, sent.Messages, 3)
	require.Len(t, sent.Messages[0].Content, 3)
	require.Equal(t, string(call), string(sent.Messages[0].Content[1]))
	require.Len(t, sent.Messages[1].Content, 3)
	require.Equal(t, string(call), string(sent.Messages[1].Content[0]))
	require.JSONEq(t, `{"type":"code_execution_20260120","tool_id":"srvtoolu_1"}`, string(member(t, sent.Messages[1].Content[1], "caller")))
	require.Empty(t, member(t, sent.Messages[1].Content[2], "caller"))
	var output []json.RawMessage
	require.NoError(t, json.Unmarshal(member(t, sent.Messages[2].Content[0], "content"), &output))
	require.Equal(t, string(result), string(output[1]))
}

func member(t *testing.T, object json.RawMessage, name string) json.RawMessage {
	t.Helper()
	var members map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(object, &members))
	return members[name]
}
