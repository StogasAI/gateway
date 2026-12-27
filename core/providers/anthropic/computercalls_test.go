package anthropic

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/maximhq/bifrost/core/schemas"
)

const (
	callersComputer   = `{"name":"computer","input_schema":{"type":"object"}}`
	anthropicComputer = `{"type":"computer_20251124","name":"computer","display_width_px":1280,"display_height_px":800}`
)

// A caller's function named computer keeps the arguments that Claude gave it, also after the caller stopped declaring
// it. A conversation with Anthropic's own computer tool still becomes computer actions.
func TestACallersComputerCallKeepsItsArguments(t *testing.T) {
	const arguments = `{"actions":[{"type":"screenshot"}],"display":2}`
	conversation := func(tools, input string) string {
		return `{"model":"claude-opus-4-8","max_tokens":1024,"tools":[` + tools + `],"messages":[
			{"role":"user","content":"Take a screenshot."},
			{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"computer","input":` + input + `}]},
			{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"Done."}]}]}`
	}
	for name, tools := range map[string]string{
		"declared": callersComputer, "no longer declared": `{"name":"other","input_schema":{"type":"object"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			sent := gjson.GetBytes(requestRoundTrip(t, conversation(tools, arguments)), "messages.1.content.0")
			assert.Equal(t, "computer", sent.Get("name").Str)
			assert.JSONEq(t, arguments, sent.Get("input").Raw)
		})
	}
	t.Run("Anthropic's own", func(t *testing.T) {
		var request AnthropicMessageRequest
		require.NoError(t, json.Unmarshal([]byte(conversation(anthropicComputer, `{"action":"screenshot"}`)), &request))
		converted := request.ToBifrostResponsesRequest(schemas.NewBifrostContext(t.Context(), schemas.NoDeadline))
		assert.Equal(t, schemas.ResponsesMessageTypeComputerCall, *converted.Input[1].Type)
	})
}

// Claude's call reaches the caller as a call of the tool that the request declares under the name computer, in a whole
// reply and in a streamed one.
func TestAComputerCallIsOneOfTheDeclaredTool(t *testing.T) {
	const arguments = `{"actions":[{"type":"screenshot"}]}`
	for name, declared := range map[string]struct {
		tool string
		item schemas.ResponsesMessageType
	}{
		"a function": {`{"type":"function","name":"computer","parameters":{"type":"object"}}`, schemas.ResponsesMessageTypeFunctionCall},
		"Anthropic's computer": {
			`{"type":"computer_use_preview","display_width":1280,"display_height":800,"environment":"browser"}`,
			schemas.ResponsesMessageTypeComputerCall,
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
			request := *responsesRequest
			request.Params = &schemas.ResponsesParameters{}
			require.NoError(t, json.Unmarshal([]byte(`{"tools":[`+declared.tool+`]}`), request.Params))
			_, err := ToAnthropicResponsesRequest(ctx, &request)
			require.NoError(t, err)

			var reply AnthropicMessageResponse
			require.NoError(t, json.Unmarshal([]byte(`{"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-4-8",
				"content":[{"type":"tool_use","id":"toolu_1","name":"computer","input":`+arguments+`}],"stop_reason":"tool_use"}`), &reply))
			items := []schemas.ResponsesMessage{reply.ToBifrostResponsesResponse(ctx).Output[0]}

			state := AcquireAnthropicResponsesStreamState()
			delta, _ := json.Marshal(arguments)
			for line := range strings.Lines(`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_1","name":"computer","input":{}}}
{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":` + string(delta) + `}}
{"type":"content_block_stop","index":0}`) {
				var event AnthropicStreamEvent
				require.NoError(t, json.Unmarshal([]byte(line), &event))
				chunks, failure, _ := event.ToBifrostResponsesStream(ctx, 0, state)
				require.Nil(t, failure)
				for _, chunk := range chunks {
					if chunk.Type == schemas.ResponsesStreamResponseTypeOutputItemDone {
						items = append(items, *chunk.Item)
					}
				}
			}
			require.Len(t, items, 2)
			for _, item := range items {
				assert.Equal(t, declared.item, *item.Type)
				assert.Equal(t, "toolu_1", *item.CallID)
				if declared.item == schemas.ResponsesMessageTypeFunctionCall {
					assert.Equal(t, "computer", *item.Name)
					assert.JSONEq(t, arguments, *item.Arguments)
				}
			}
		})
	}
}
