package anthropic

import (
	"context"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/tidwall/gjson"
)

// A Chat Completions request can set a task budget beside an output schema, and Claude gets both.
func TestBuildAnthropicChatRequestBody_TaskBudgetBesideASchema(t *testing.T) {
	var format any = map[string]any{"type": "json_schema", "json_schema": map[string]any{
		"name": "answer", "schema": map[string]any{"type": "object", "properties": map[string]any{"word": map[string]any{"type": "string"}}},
	}}
	body, bifrostErr := BuildAnthropicChatRequestBody(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), &schemas.BifrostChatRequest{
		Provider: schemas.Anthropic,
		Model:    "claude-opus-5-5",
		Input:    []schemas.ChatMessage{{Role: schemas.ChatMessageRoleUser, Content: &schemas.ChatMessageContent{ContentStr: new("hi")}}},
		Params:   &schemas.ChatParameters{ResponseFormat: &format, TaskBudget: &schemas.ChatTaskBudget{Type: "tokens", Total: 50000}},
	}, AnthropicRequestBuildConfig{Provider: schemas.Anthropic, Model: "claude-opus-5-5"})
	if bifrostErr != nil {
		t.Fatal(bifrostErr.GetErrorString())
	}
	config := gjson.GetBytes(body, "output_config")
	if config.Get("task_budget.total").Int() != 50000 || config.Get("format.type").String() != "json_schema" {
		t.Errorf("output_config = %s", config)
	}
}
