package utils

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// decoded is a request as a client writes it.
func decoded[T any](t *testing.T, body string) *T {
	t.Helper()
	value := new(T)
	require.NoError(t, schemas.Unmarshal([]byte(body), value))
	return value
}

func encoded(t *testing.T, value any) string {
	t.Helper()
	body, err := json.Marshal(value)
	require.NoError(t, err)
	return string(body)
}

func chatRequest(t *testing.T, messages, params string) *schemas.BifrostChatRequest {
	t.Helper()
	return &schemas.BifrostChatRequest{Input: *decoded[[]schemas.ChatMessage](t, messages), Params: decoded[schemas.ChatParameters](t, params)}
}

func responsesRequest(t *testing.T, input, params string) *schemas.BifrostResponsesRequest {
	t.Helper()
	return &schemas.BifrostResponsesRequest{Input: *decoded[[]schemas.ResponsesMessage](t, input), Params: decoded[schemas.ResponsesParameters](t, params)}
}

func TestAliasToolNames(t *testing.T) {
	limit := DefaultToolNameLimit(schemas.OpenAI)
	limit.MaxLength = 16

	t.Run("a request whose names all fit is the caller's own", func(t *testing.T) {
		chat := chatRequest(t, `[{"role":"assistant","tool_calls":[{"id":"1","type":"function","function":{"name":"find","arguments":"{}"}}]}]`, `{"tools":[{"type":"function","function":{"name":"find"}}]}`)
		assert.Same(t, chat, AliasChatToolNames(chat, limit))
		responses := responsesRequest(t, `[{"type":"function_call","call_id":"1","name":"find","arguments":"{}"}]`, `{"tools":[{"type":"function","name":"find"}]}`)
		assert.Same(t, responses, AliasResponsesToolNames(responses, limit))
		assert.Nil(t, AliasChatToolNames(nil, limit))
		assert.Nil(t, AliasResponsesToolNames(nil, limit))
	})

	t.Run("Chat Completions", func(t *testing.T) {
		chat := chatRequest(t, `[{"role":"assistant","tool_calls":[{"id":"1","type":"function","function":{"name":"crm.find","arguments":"{}"}},{"id":"2","type":"custom","custom":{"name":"run it","input":"x"}}]},`+
			`{"role":"tool","tool_call_id":"1","name":"crm.find","content":"ok"}]`,
			`{"tools":[{"type":"function","function":{"name":"crm.find"}},{"type":"custom","custom":{"name":"run it"}},{"type":"function","function":{"name":"look"}}],`+
				`"tool_choice":{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":[{"type":"function","function":{"name":"crm.find"}},{"type":"custom","custom":{"name":"run it"}}]}}}`)
		before := encoded(t, chat.Input) + encoded(t, chat.Params)
		wire := AliasChatToolNames(chat, limit)
		assert.Equal(t, before, encoded(t, chat.Input)+encoded(t, chat.Params), "the caller's request stays")
		sent := encoded(t, wire.Input) + encoded(t, wire.Params)
		assert.Equal(t, strings.NewReplacer("crm.find", "crm_find", "run it", "run_it").Replace(before), sent)
		assert.Equal(t, map[string]string{"crm_find": "crm.find", "run_it": "run it"}, wire.ToolNameAliases)
	})

	t.Run("Responses", func(t *testing.T) {
		responses := responsesRequest(t, `[{"type":"function_call","call_id":"1","name":"crm.find","arguments":"{}"},{"type":"function_call_output","call_id":"1","output":"ok"},`+
			`{"type":"custom_tool_call","call_id":"2","name":"run it","input":"x"},{"type":"mcp_call","id":"m","server_label":"s","name":"crm.find","arguments":"{}"}]`,
			`{"tools":[{"type":"function","name":"crm.find"},{"type":"namespace","name":"a.b","tools":[{"type":"custom","name":"run it"}]}],"tool_choice":{"type":"function","name":"crm.find"}}`)
		before := encoded(t, responses.Input) + encoded(t, responses.Params)
		wire := AliasResponsesToolNames(responses, limit)
		assert.Equal(t, before, encoded(t, responses.Input)+encoded(t, responses.Params), "the caller's request stays")
		assert.Equal(t, "crm_find", *wire.Input[0].Name)
		assert.Equal(t, "run_it", *wire.Input[2].Name)
		assert.Equal(t, "crm.find", *wire.Input[3].Name, "a server's tool is no tool of the client's")
		assert.Equal(t, "crm_find", *wire.Params.Tools[0].Name)
		assert.Equal(t, "a.b", *wire.Params.Tools[1].Name, "a namespace is no tool")
		assert.Equal(t, "run_it", *wire.Params.Tools[1].ResponsesToolNamespace.Tools[0].Name)
		assert.Equal(t, "crm_find", *wire.Params.ToolChoice.ResponsesToolChoiceStruct.Name)
	})

	t.Run("two tools never share a name", func(t *testing.T) {
		wire := AliasChatToolNames(chatRequest(t, `[]`, `{"tools":[{"type":"function","function":{"name":"a.b"}},{"type":"function","function":{"name":"a b"}},`+
			`{"type":"function","function":{"name":"c.d"}},{"type":"function","function":{"name":"c_d"}},{"type":"function","function":{"name":"`+strings.Repeat("e", 17)+`"}},`+
			`{"type":"function","function":{"name":"`+strings.Repeat("e", 18)+`"}}]}`), limit)
		seen := map[string]bool{}
		for _, tool := range wire.Params.Tools {
			name := tool.Function.Name
			assert.False(t, seen[name], "%s stands twice", name)
			assert.LessOrEqual(t, len(name), limit.MaxLength)
			assert.Equal(t, name, limit.Sanitize(name))
			seen[name] = true
		}
		assert.True(t, seen["a_b"] && seen["c_d"], "the first readable alias and the caller's own name stay: %v", seen)
		assert.Len(t, wire.ToolNameAliases, 5)
	})

	t.Run("the tools that a search loaded keep their other bytes", func(t *testing.T) {
		const loaded = `[ {"type":"function", "name":"crm.find", "x":1.50}, {"type":"namespace","name":"n","tools":[{"type":"function","name":"run it"},{"type":"function","name":"look"}]} ]`
		wire := AliasResponsesToolNames(responsesRequest(t, `[{"type":"tool_search_output","call_id":"1","execution":"client","tools":`+loaded+`}]`, `{}`), limit)
		assert.Equal(t, `[{"type":"function", "name":"crm_find", "x":1.50},{"type":"namespace","name":"n","tools":[{"type":"function","name":"run_it"},{"type":"function","name":"look"}]}]`,
			string(wire.Input[0].ToolSearchOutputTools))
	})
}

func TestToolNamesComeBack(t *testing.T) {
	aliases := map[string]string{"crm_find": "crm.find", "run_it": "run it"}
	passes := func(_ *schemas.BifrostContext, result *schemas.BifrostResponse, failure *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError) {
		return result, failure
	}
	const calls = `"tool_calls":[{"index":0,"id":"1","type":"function","function":{"name":"crm_find","arguments":"{}"}},{"index":1,"id":"2","type":"function","function":{"name":"look","arguments":"{}"}}]`

	t.Run("a whole chat reply", func(t *testing.T) {
		reply := decoded[schemas.BifrostChatResponse](t, `{"choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant",`+calls+`}}]}`)
		RestoreChatCustomToolCalls(&schemas.BifrostChatRequest{ToolNameAliases: aliases}, reply)
		made := reply.Choices[0].Message.ToolCalls
		assert.Equal(t, []string{"crm.find", "look"}, []string{*made[0].Function.Name, *made[1].Function.Name})
	})

	t.Run("a chat stream", func(t *testing.T) {
		// A custom tool's call comes back under its own name and as a custom call.
		restore := WrapChatCustomToolRestorePostHookRunner(passes, &schemas.BifrostChatRequest{ToolNameAliases: aliases, CustomToolNames: map[string]struct{}{"run it": {}}})
		chunk := decoded[schemas.BifrostChatResponse](t, `{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"1","type":"function","function":{"name":"crm_find","arguments":""}},`+
			`{"index":1,"id":"2","type":"function","function":{"name":"run_it","arguments":"{\"input\":\"ls\"}"}}]}}]}`)
		result, failure := restore(nil, &schemas.BifrostResponse{ChatResponse: chunk}, nil)
		require.Nil(t, failure)
		made := result.ChatResponse.Choices[0].Delta.ToolCalls
		assert.Equal(t, "crm.find", *made[0].Function.Name)
		assert.Equal(t, "run it", *made[1].Custom.Name)
		assert.Equal(t, "ls", made[1].Custom.Input)
		_, failure = restore(nil, nil, &schemas.BifrostError{})
		assert.NotNil(t, failure, "a failure passes")
	})

	const items = `[{"type":"function_call","call_id":"1","name":"crm_find","arguments":"{}"},{"type":"function_call","call_id":"2","name":"look","arguments":"{}"},{"type":"message","role":"assistant","content":[]}]`
	t.Run("a whole Responses reply", func(t *testing.T) {
		reply := decoded[schemas.BifrostResponsesResponse](t, `{"output":`+items+`}`)
		RestoreResponsesToolCalls(&schemas.BifrostResponsesRequest{ToolNameAliases: aliases}, reply)
		assert.Equal(t, []string{"crm.find", "look"}, []string{*reply.Output[0].Name, *reply.Output[1].Name})
	})

	t.Run("a Responses stream", func(t *testing.T) {
		restore := WrapResponsesToolRestorePostHookRunner(passes, &schemas.BifrostResponsesRequest{ToolNameAliases: aliases})
		for _, event := range []string{
			`{"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","call_id":"1","name":"crm_find","arguments":""}}`,
			`{"type":"response.completed","response":{"output":` + items + `}}`,
		} {
			result, failure := restore(nil, &schemas.BifrostResponse{ResponsesStreamResponse: decoded[schemas.BifrostResponsesStreamResponse](t, event)}, nil)
			require.Nil(t, failure)
			assert.Contains(t, encoded(t, result.ResponsesStreamResponse), `"crm.find"`)
			assert.NotContains(t, encoded(t, result.ResponsesStreamResponse), `crm_find`)
		}
	})

	t.Run("a namespace's function under a flat name", func(t *testing.T) {
		request := responsesRequest(t, `[]`, `{"tools":[{"type":"namespace","name":"a.b","description":"d","tools":[{"type":"function","name":"run it"}]}]}`)
		flat, failure := FlattenResponsesNamespaceTools(nil, request)
		require.Nil(t, failure)
		wire := AliasResponsesToolNames(flat, DefaultToolNameLimit(schemas.OpenAI))
		reply := decoded[schemas.BifrostResponsesResponse](t, `{"output":[{"type":"function_call","call_id":"1","name":"`+*wire.Params.Tools[0].Name+`","arguments":"{}"}]}`)
		RestoreResponsesToolCalls(wire, reply)
		assert.Equal(t, "run it", *reply.Output[0].Name)
		assert.Equal(t, "a.b", *reply.Output[0].Namespace)
	})
}
