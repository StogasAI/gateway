package anthropic

import (
	"encoding/json"
	"testing"

	providerUtils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// claudeBody converts a Chat or a Responses request whose input and params are JSON, and returns the body for
// Claude with the types of tools that it goes without.
func claudeBody(t *testing.T, provider schemas.ModelProvider, chat bool, model, input, params string) (string, []string) {
	t.Helper()
	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	written := []byte(`{"input":` + input + `,"params":` + params + `}`)
	var converted *AnthropicMessageRequest
	var err error
	if chat {
		request := schemas.BifrostChatRequest{Provider: provider, Model: model}
		require.NoError(t, json.Unmarshal(written, &request))
		converted, err = ToAnthropicChatRequest(ctx, &request)
	} else {
		request := schemas.BifrostResponsesRequest{Provider: provider, Model: model}
		require.NoError(t, json.Unmarshal(written, &request))
		converted, err = ToAnthropicResponsesRequest(ctx, &request)
	}
	require.NoError(t, err)
	body, err := json.Marshal(converted)
	require.NoError(t, err)
	dropped, _ := ctx.Value(schemas.BifrostContextKeyDroppedUnsupportedTools).([]string)
	return string(body), dropped
}

// Reasoning settings reach each generation of Claude in a form that it takes: adaptive thinking, a budget on
// the models from before it, and no thinking as Claude Sonnet 5.5 writes it, where a record says that the
// model can go without.
func TestThinkingTakesTheFormOfTheModel(t *testing.T) {
	providerUtils.SetCapabilityResolver(func(schemas.ModelProvider, string) *schemas.ModelCapabilities {
		return &schemas.ModelCapabilities{SupportsReasoningDisable: schemas.Ptr(true)}
	})
	t.Cleanup(func() { providerUtils.SetCapabilityResolver(nil) })
	for _, test := range []struct{ model, reasoning, want string }{
		{"claude-sonnet-5-5", `{"effort":"none"}`, `{"type":"between_tools"}`},
		{"claude-sonnet-5-5", `{"enabled":false}`, `{"type":"between_tools"}`},
		{"claude-haiku-5-5", `{"effort":"none"}`, `{"type":"disabled"}`},
		{"claude-sonnet-4-5", `{"effort":"none"}`, `{"type":"disabled"}`},
		{"claude-sonnet-5-5", `{"enabled":true}`, `{"type":"adaptive","display":"summarized"}`},
		{"claude-sonnet-5-5", `{"display":"omitted"}`, `{"type":"adaptive","display":"omitted"}`},
		{"claude-sonnet-4-5", `{"enabled":true}`, `{"type":"enabled","budget_tokens":3276}`},
		{"claude-sonnet-4-5", `{"max_tokens":2000}`, `{"type":"enabled","budget_tokens":2000}`},
	} {
		body, _ := claudeBody(t, schemas.Anthropic, true, test.model, `[{"role":"user","content":"Hi."}]`,
			`{"max_completion_tokens":4096,"reasoning":`+test.reasoning+`}`)
		thinking := gjson.Get(body, "thinking").Raw
		if gjson.Get(test.want, "budget_tokens").Exists() && gjson.Get(test.reasoning, "enabled").Exists() {
			// The budget of the default effort is upstream's to choose. It stays under the output limit.
			budget := gjson.Get(thinking, "budget_tokens").Int()
			assert.Equal(t, "enabled", gjson.Get(thinking, "type").String(), "%s %s", test.model, test.reasoning)
			assert.True(t, budget >= 1024 && budget < 4096, "%s %s: %s", test.model, test.reasoning, thinking)
			continue
		}
		assert.JSONEq(t, test.want, thinking, "%s %s", test.model, test.reasoning)
	}
	body, _ := claudeBody(t, schemas.Anthropic, true, "claude-sonnet-4-5", `[{"role":"user","content":"Hi."}]`,
		`{"max_completion_tokens":100,"reasoning":{"enabled":true}}`)
	assert.False(t, gjson.Get(body, "thinking").Exists(), "no budget fits under 100 tokens: %s", body)
}

// An effort and a reply format share output_config, whichever of them comes first.
func TestEffortStaysBesideAReplyFormat(t *testing.T) {
	const schema = `{"type":"object","properties":{"a":{"type":"string"}},"required":["a"],"additionalProperties":false}`
	body, _ := claudeBody(t, schemas.Anthropic, true, "claude-sonnet-5-5", `[{"role":"user","content":"Hi."}]`,
		`{"max_completion_tokens":4096,"reasoning":{"effort":"low"},"response_format":{"type":"json_schema","json_schema":{"name":"a","schema":`+schema+`}}}`)
	assert.Equal(t, "low", gjson.Get(body, "output_config.effort").String(), body)
	assert.Equal(t, "json_schema", gjson.Get(body, "output_config.format.type").String(), body)
}

// Claude has no refusals, so an earlier one goes back as the text that the assistant wrote.
func TestEarlierRefusalsAreText(t *testing.T) {
	const said = `[{"text":"I can't help with that.","type":"text"}]`
	for _, input := range []string{
		`[{"role":"user","content":"Hi."},{"role":"assistant","refusal":"I can't help with that."},{"role":"user","content":"Why?"}]`,
		`[{"role":"user","content":"Hi."},{"role":"assistant","content":[{"type":"refusal","refusal":"I can't help with that."}]},{"role":"user","content":"Why?"}]`,
	} {
		body, _ := claudeBody(t, schemas.Anthropic, true, "claude-sonnet-5-5", input, `{"max_completion_tokens":9}`)
		assert.JSONEq(t, said, gjson.Get(body, "messages.1.content").Raw, body)
	}
	body, _ := claudeBody(t, schemas.Anthropic, false, "claude-sonnet-5-5", `[{"role":"user","content":"Hi."},
		{"type":"message","role":"assistant","content":[{"type":"refusal","refusal":"I can't help with that."}]},{"role":"user","content":"Why?"}]`,
		`{"max_output_tokens":9}`)
	assert.JSONEq(t, said, gjson.Get(body, "messages.1.content").Raw, body)
}

// The end user that a Chat request names reaches Claude where Anthropic's own requests name one.
func TestTheEndUserReachesClaude(t *testing.T) {
	body, _ := claudeBody(t, schemas.Anthropic, true, "claude-sonnet-5-5", `[{"role":"user","content":"Hi."}]`,
		`{"max_completion_tokens":9,"user":"end-user-1"}`)
	assert.Equal(t, "end-user-1", gjson.Get(body, "metadata.user_id").String(), body)
}
