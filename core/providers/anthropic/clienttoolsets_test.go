package anthropic

import (
	"context"
	"encoding/json"
	"regexp"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/tidwall/gjson"
)

// A client toolset reaches each host of Claude as the client wrote it, also for a model that does not take
// it: Anthropic's error tells the client so, and a request without the tool would not.
func TestAClientToolsetGoesAsWritten(t *testing.T) {
	text := "hi"
	for name, entry := range map[string]string{
		"computer":          `{"type":"computer_toolset_20260801"}`,
		"computer settings": `{"type":"computer_toolset_20260801","cache_control":{"type":"ephemeral"},"configs":{"zoom":{"enabled":false}}}`,
		"browser":           `{"type":"browser_toolset_20260801"}`,
		"browser settings":  `{"type":"browser_toolset_20260801","cache_control":{"type":"ephemeral"},"configs":{"javascript_exec":{"enabled":true,"defer_loading":true}}}`,
	} {
		for _, provider := range []schemas.ModelProvider{schemas.Anthropic, schemas.Azure, schemas.Vertex, schemas.Bedrock, schemas.BedrockMantle} {
			for _, model := range []string{"claude-opus-5-5", "claude-opus-4-7"} {
				t.Run(name+" "+string(provider)+" "+model, func(t *testing.T) {
					var tool schemas.ResponsesTool
					if err := json.Unmarshal([]byte(entry), &tool); err != nil {
						t.Fatal(err)
					}
					ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
					body, failure := BuildAnthropicResponsesRequestBody(ctx, &schemas.BifrostResponsesRequest{
						Provider: provider, Model: model,
						Input: []schemas.ResponsesMessage{{
							Role:    schemas.Ptr(schemas.ResponsesInputMessageRoleUser),
							Content: &schemas.ResponsesMessageContent{ContentStr: &text},
						}},
						Params: &schemas.ResponsesParameters{MaxOutputTokens: schemas.Ptr(64), Tools: []schemas.ResponsesTool{tool}},
					}, AnthropicRequestBuildConfig{Provider: provider, Model: model})
					if failure != nil {
						t.Fatal(failure.Error)
					}
					sameJSON(t, gjson.GetBytes(body, "tools.0").Raw, entry)
				})
			}
		}
	}
}

// The state that a browser's result reports keeps its place and its fields, in both readings of a
// conversation, through the Responses form and in a copy of it.
func TestABrowsersStateGoesBack(t *testing.T) {
	const results = `[
		{"type":"tool_result","tool_use_id":"toolu_a","toolset_name":"browser","content":[{"type":"browser_state","tabs":[]}]},
		{"type":"tool_result","tool_use_id":"toolu_b","toolset_name":"browser","content":[
			{"type":"text","text":"Clicked element ref_5."},
			{"type":"browser_state","tabs":[{"tab_id":"t1","title":"Prices \"2026\"","url":"https://example.com/p","active":true}],
				"state_changes":[{"type":"tab_opened","tab_id":"t1"}]}]}]`
	const body = `{"model":"claude-opus-5-5","max_tokens":64,"tools":[{"type":"browser_toolset_20260801"}],"messages":[
		{"role":"user","content":"look"},
		{"role":"assistant","content":[
			{"type":"tool_use","id":"toolu_a","name":"list_tabs","input":{},"toolset_name":"browser"},
			{"type":"tool_use","id":"toolu_b","name":"left_click","input":{"ref":"ref_5"},"toolset_name":"browser"}]},
		{"role":"user","content":` + results + `}]}`
	for _, provider := range []schemas.ModelProvider{schemas.Anthropic, schemas.Bedrock} {
		t.Run(string(provider), func(t *testing.T) {
			var request AnthropicMessageRequest
			if err := json.Unmarshal([]byte(browserState.ReplaceAllString(body, `{"type":"as_written","as_written":$0}`)), &request); err != nil {
				t.Fatal(err)
			}
			request.Model = string(provider) + "/" + request.Model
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
			sent, err := ToAnthropicResponsesRequest(ctx, converted)
			if err != nil {
				t.Fatal(err)
			}
			got, err := json.Marshal(sent.Messages[len(sent.Messages)-1].Content)
			if err != nil {
				t.Fatal(err)
			}
			sameJSON(t, string(got), results)
		})
	}
}

// browserState finds the blocks that core has no fields for.
var browserState = regexp.MustCompile(`(?s)\{"type":"browser_state".*?\](?:,\s*"state_changes":\[[^\]]*\])?\}`)

func sameJSON(t *testing.T, got, want string) {
	t.Helper()
	var values [2]any
	for index, text := range []string{got, want} {
		if err := json.Unmarshal([]byte(text), &values[index]); err != nil {
			t.Fatalf("%v: %s", err, text)
		}
	}
	first, _ := json.Marshal(values[0])
	second, _ := json.Marshal(values[1])
	if string(first) != string(second) {
		t.Errorf("Claude gets  %s\nwant         %s", first, second)
	}
}
