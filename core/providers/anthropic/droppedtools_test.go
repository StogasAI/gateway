package anthropic

import (
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/stretchr/testify/assert"
	"github.com/tidwall/gjson"
)

// The context names each type of tool that a body for Claude goes without, and none that it carries.
func TestDroppedToolsAreRecorded(t *testing.T) {
	const hello = `[{"role":"user","content":"Hi."}]`
	for _, test := range []struct {
		provider schemas.ModelProvider
		tools    string
		dropped  []string
	}{
		{schemas.Anthropic, `{"type":"function","name":"f","parameters":{"type":"object","properties":{}}},{"type":"web_search"}`, nil},
		{schemas.Anthropic, `{"type":"web_search"},{"type":"code_interpreter","container":{"type":"auto"}}`, nil},
		{schemas.Anthropic, `{"type":"web_search_preview"},{"type":"code_interpreter","container":{"type":"auto"}}`, nil},
		{schemas.Anthropic, `{"type":"web_search_preview"},{"type":"image_generation"}`, []string{"image_generation"}},
	} {
		_, dropped := claudeBody(t, test.provider, false, "claude-sonnet-5-5", hello, `{"max_output_tokens":9,"tools":[`+test.tools+`]}`)
		assert.Equal(t, test.dropped, dropped, test.tools)
	}
}

// OpenAI's first web search is Claude's web search, near the same user and as the tool that a request asks for. Claude has
// no size of a search's context.
func TestClaudeRunsOpenAIsFirstWebSearch(t *testing.T) {
	const place = `"user_location":{"type":"approximate","country":"SE"}`
	for _, kind := range []string{"web_search_preview", "web_search_preview_2025_03_11"} {
		body, dropped := claudeBody(t, schemas.Anthropic, false, "claude-haiku-4-5", `[{"role":"user","content":"Hi."}]`, `{"max_output_tokens":9,
			"tools":[{"type":"`+kind+`","search_context_size":"low",`+place+`}],"tool_choice":{"type":"`+kind+`"}}`)
		assert.Empty(t, dropped, kind)
		assert.JSONEq(t, `[{"type":"web_search_20250305","name":"web_search",`+place+`}]`, gjson.Get(body, "tools").Raw, kind)
		assert.JSONEq(t, `{"type":"tool","name":"web_search"}`, gjson.Get(body, "tool_choice").Raw, kind)
	}
}

// Claude has no function without a schema, which OpenAI's format reads as one without arguments, and gets the
// tools of an allowed_tools list alone.
func TestClaudeGetsToolsThatItReads(t *testing.T) {
	const hello = `[{"role":"user","content":"Hi."}]`
	body, _ := claudeBody(t, schemas.Anthropic, true, "claude-sonnet-5-5", hello, `{"max_completion_tokens":9,
		"tools":[{"type":"function","function":{"name":"a"}},{"type":"function","function":{"name":"b"}}],
		"tool_choice":{"type":"allowed_tools","allowed_tools":{"mode":"required","tools":[{"type":"function","function":{"name":"a"}}]}}}`)
	assert.JSONEq(t, `["a"]`, gjson.Get(body, "tools.#.name").Raw, body)
	assert.JSONEq(t, `{"type":"object","properties":{}}`, gjson.Get(body, "tools.0.input_schema").Raw, body)
	assert.Equal(t, "any", gjson.Get(body, "tool_choice.type").String(), body)
	body, _ = claudeBody(t, schemas.Anthropic, false, "claude-sonnet-5-5", hello, `{"max_output_tokens":9,
		"tools":[{"type":"function","name":"a"},{"type":"web_search"}],
		"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"web_search"}]}}`)
	assert.JSONEq(t, `["web_search"]`, gjson.Get(body, "tools.#.name").Raw, body)
}
