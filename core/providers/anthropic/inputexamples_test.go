package anthropic

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/tidwall/gjson"
)

// Claude gets each example of a tool's input as the client wrote it, from a Messages request through the
// Responses form, and from Chat Completions, whose tools a request can also hold as a copy.
func TestExamplesOfAToolsInputStayAsWritten(t *testing.T) {
	for name, examples := range map[string]string{
		"inputs":                          `[{"city":"Lyon","station":9007199254740993},{"city":"Oslo"}]`,
		"a tool with an input of its own": `[{"input":"Lyon","description":4},{"input":{"city":"Oslo"}}]`,
		"no parameter":                    `[{}]`,
		"upstream's form":                 `[{"input":{"city":"Lyon"},"description":"a city"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			tools := `[{"name":"weather","input_schema":{"type":"object","properties":{}},"input_examples":` + examples + `},
				{"type":"bash_20250124","name":"bash","input_examples":` + examples + `}]`
			var request AnthropicMessageRequest
			if err := json.Unmarshal([]byte(`{"model":"anthropic/claude-opus-5-5","max_tokens":64,"messages":[{"role":"user","content":"hi"}],"tools":`+tools+`}`), &request); err != nil {
				t.Fatal(err)
			}
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			converted := request.ToBifrostResponsesRequest(ctx)
			form, err := json.Marshal(converted.Params.Tools)
			if err != nil {
				t.Fatal(err)
			}
			converted.Params.Tools = nil
			if err := json.Unmarshal(form, &converted.Params.Tools); err != nil {
				t.Fatal(err)
			}
			body, failure := BuildAnthropicResponsesRequestBody(ctx, converted, AnthropicRequestBuildConfig{Provider: schemas.Anthropic, Model: converted.Model})
			if failure != nil {
				t.Fatal(failure.Error)
			}
			for _, tool := range gjson.GetBytes(body, "tools").Array() {
				sameJSON(t, tool.Get("input_examples").Raw, examples)
			}

			var chat []schemas.ChatTool
			if err := json.Unmarshal([]byte(`[{"type":"function","function":{"name":"weather","parameters":{"type":"object","properties":{}}},"input_examples":`+examples+`},
				{"type":"bash_20250124","name":"bash","input_examples":`+examples+`}]`), &chat); err != nil {
				t.Fatal(err)
			}
			for i := range chat {
				chat[i] = schemas.DeepCopyChatTool(chat[i])
			}
			text := "hi"
			sent, err := ToAnthropicChatRequest(ctx, &schemas.BifrostChatRequest{Provider: schemas.Anthropic, Model: "claude-opus-5-5",
				Input:  []schemas.ChatMessage{{Role: schemas.ChatMessageRoleUser, Content: &schemas.ChatMessageContent{ContentStr: &text}}},
				Params: &schemas.ChatParameters{Tools: chat}})
			if err != nil {
				t.Fatal(err)
			}
			written, err := json.Marshal(sent.Tools)
			if err != nil {
				t.Fatal(err)
			}
			for _, tool := range gjson.ParseBytes(written).Array() {
				sameJSON(t, tool.Get("input_examples").Raw, examples)
			}
			if len(sent.Tools) != 2 {
				t.Fatalf("%d tools: %s", len(sent.Tools), written)
			}
		})
	}
}
