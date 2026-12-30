package anthropic

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/tidwall/gjson"
)

// A result says whether its call still runs, and a later one of the same call comes after other turns, as Anthropic's
// async tools write them. Both keep their place and their status through the Responses form and in a copy of it, and so
// does the wait tool, which the request then has to hold.
func TestAnAsyncToolsResultsGoBack(t *testing.T) {
	const wait = `{"type":"wait_20261101","name":"wait","max_wait_seconds":600,"cache_control":{"type":"ephemeral"}}`
	const messages = `[
		{"role":"user","content":[{"type":"text","text":"Run the tests of the api package."}]},
		{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"run_tests","input":{"package":"api"}}]},
		{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"Started job 12.","status":"running"}]},
		{"role":"assistant","content":[{"type":"text","text":"The tests are running."},{"type":"tool_use","id":"toolu_2","name":"wait","input":{"timeout_seconds":120}}]},
		{"role":"user","content":[
			{"type":"tool_result","tool_use_id":"toolu_2","content":"A result arrived."},
			{"type":"tool_result","tool_use_id":"toolu_1","content":[{"type":"text","text":"120 of 228 tests done."}],"status":"running"}]},
		{"role":"assistant","content":[{"type":"tool_use","id":"toolu_3","name":"wait","input":{}}]},
		{"role":"user","content":[
			{"type":"tool_result","tool_use_id":"toolu_3","content":"A result arrived."},
			{"type":"tool_result","tool_use_id":"toolu_1","content":"The machine stopped.","status":"failed"}]}]`
	for _, provider := range []schemas.ModelProvider{schemas.Anthropic, schemas.Azure, schemas.Vertex, schemas.Bedrock} {
		t.Run(string(provider), func(t *testing.T) {
			var request AnthropicMessageRequest
			if err := json.Unmarshal([]byte(`{"model":"`+string(provider)+`/claude-opus-5-5","max_tokens":64,"messages":`+messages+`}`), &request); err != nil {
				t.Fatal(err)
			}
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			converted := request.ToBifrostResponsesRequest(ctx)
			items, err := json.Marshal(converted.Input)
			if err != nil {
				t.Fatal(err)
			}
			converted.Input = nil
			if err := json.Unmarshal(items, &converted.Input); err != nil {
				t.Fatal(err)
			}
			for index, item := range converted.Input {
				converted.Input[index] = schemas.DeepCopyResponsesMessage(item)
			}
			var tool schemas.ResponsesTool
			if err := json.Unmarshal([]byte(wait), &tool); err != nil {
				t.Fatal(err)
			}
			converted.Params.Tools = []schemas.ResponsesTool{tool}
			body, failure := BuildAnthropicResponsesRequestBody(ctx, converted, AnthropicRequestBuildConfig{Provider: provider, Model: "claude-opus-5-5"})
			if failure != nil {
				t.Fatal(failure.Error)
			}
			sameJSON(t, gjson.GetBytes(body, "messages").Raw, messages)
			sameJSON(t, gjson.GetBytes(body, "tools").Raw, "["+wait+"]")
		})
	}
}
