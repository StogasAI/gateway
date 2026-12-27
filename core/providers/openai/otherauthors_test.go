package openai

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// openAIBody converts a request whose input and params are JSON, and returns the body in OpenAI's format.
func openAIBody(t *testing.T, provider schemas.ModelProvider, model, input, params string) string {
	t.Helper()
	request := schemas.BifrostChatRequest{Provider: provider, Model: model}
	written := []byte(`{"input":` + input + `,"params":` + params + `}`)
	require.NoError(t, json.Unmarshal(written, &request))
	body, err := json.Marshal(ToOpenAIChatRequest(nil, &request))
	require.NoError(t, err)
	unchanged := schemas.BifrostChatRequest{Provider: provider, Model: model}
	require.NoError(t, json.Unmarshal(written, &unchanged))
	assert.Equal(t, unchanged, request, "the caller's request changed")
	return string(body)
}

func responsesBody(t *testing.T, provider schemas.ModelProvider, model, input, params string) string {
	t.Helper()
	request := schemas.BifrostResponsesRequest{Provider: provider, Model: model}
	require.NoError(t, json.Unmarshal([]byte(`{"input":`+input+`,"params":`+params+`}`), &request))
	body, err := json.Marshal(ToOpenAIResponsesRequest(schemas.NewBifrostContext(t.Context(), schemas.NoDeadline), &request))
	require.NoError(t, err)
	return string(body)
}

const otherAuthorsHistory = `[{"role":"developer","content":"Be brief.","name":"ops"},{"role":"user","content":"Look.","name":"ada"},
	{"role":"assistant","content":"Yes.","annotations":[{"type":"url_citation"}],
		"tool_calls":[{"id":"functions.look:0","type":"function","function":{"name":"look","arguments":"{}"}},
			{"id":"Ab3dE6gH9","type":"function","function":{"name":"look","arguments":"{}"}}]},
	{"role":"tool","tool_call_id":"functions.look:0","content":"Seen."},{"role":"tool","tool_call_id":"Ab3dE6gH9","content":"Seen."}]`

// Mistral's servers take only their own forms of the output limit, a call's ID, a message's name and the
// developer role, in every family of Mistral's models.
func TestMistralGetsTheFormsThatItTakes(t *testing.T) {
	for _, model := range []string{"mistral-large-3", "ministral-3-8b", "devstral-2512", "magistral-small", "pixtral-large", "voxtral-small"} {
		body := openAIBody(t, schemas.Azure, model, otherAuthorsHistory, `{"max_completion_tokens":9}`)
		assert.Equal(t, `9`, gjson.Get(body, "max_tokens").Raw, body)
		assert.False(t, gjson.Get(body, "max_completion_tokens").Exists(), body)
		assert.Equal(t, `["system","user","assistant","tool","tool"]`, gjson.Get(body, "messages.#.role").Raw)
		assert.Equal(t, `[]`, gjson.Get(body, "messages.#.name").Raw)
		mapped := gjson.Get(body, "messages.2.tool_calls.0.id").String()
		assert.Regexp(t, `^[0-9A-Za-z]{9}$`, mapped)
		assert.Equal(t, mapped, gjson.Get(body, "messages.3.tool_call_id").String())
		assert.Equal(t, "Ab3dE6gH9", gjson.Get(body, "messages.2.tool_calls.1.id").String())
		assert.Equal(t, "Ab3dE6gH9", gjson.Get(body, "messages.4.tool_call_id").String())
	}
	assert.NotEqual(t, mistralToolCallID("functions.look:0"), mistralToolCallID("functions.look:1"))
}

// Other authors' models get none of Mistral's forms, and OpenAI's own models get the request as it is.
func TestOtherAuthorsKeepTheRestOfTheFormat(t *testing.T) {
	for _, test := range []struct {
		provider    schemas.ModelProvider
		model, role string
		annotations bool
	}{
		{schemas.Azure, "kimi-k3.1-pro", "system", false},
		{schemas.Vertex, "meta/muse-ember-1.1", "developer", false},
		{schemas.Vertex, "openai/gpt-oss-120b", "developer", true},
		{schemas.Azure, "gpt-5.4-mini", "developer", true},
		{schemas.OpenAI, "a-new-model", "developer", true},
	} {
		body := openAIBody(t, test.provider, test.model, otherAuthorsHistory, `{"max_completion_tokens":9}`)
		assert.Equal(t, `9`, gjson.Get(body, "max_completion_tokens").Raw, test.model)
		assert.Equal(t, test.role, gjson.Get(body, "messages.0.role").String(), test.model)
		assert.Equal(t, `["ops","ada"]`, gjson.Get(body, "messages.#.name").Raw, test.model)
		assert.Equal(t, "functions.look:0", gjson.Get(body, "messages.3.tool_call_id").String(), test.model)
		assert.Equal(t, test.annotations, gjson.Get(body, "messages.2.annotations").Exists(), test.model)
	}
}

// Only OpenAI's models read a function without parameters as one without arguments, and a list of allowed
// tools. The others get an empty object, and the allowed tools alone with the list's mode.
func TestOtherAuthorsGetToolsThatTheyRead(t *testing.T) {
	const hello = `[{"role":"user","content":"Hi."}]`
	const tools = `"tools":[{"type":"function","function":{"name":"a"}},{"type":"function","function":{"name":"b","parameters":{"type":"object","properties":{"x":{"type":"string"}}}}}]`
	const chatChoice = `"tool_choice":{"type":"allowed_tools","allowed_tools":{"mode":"required","tools":[{"type":"function","function":{"name":"a"}}]}}`
	const itemTools = `"tools":[{"type":"function","name":"a"},{"type":"function","name":"b","parameters":{"type":"object","properties":{"x":{"type":"string"}}}}]`
	const itemChoice = `"tool_choice":{"type":"allowed_tools","mode":"required","tools":[{"type":"function","name":"a"}]}`

	body := openAIBody(t, schemas.Azure, "kimi-k3.1-pro", hello, `{`+tools+`,`+chatChoice+`}`)
	assert.JSONEq(t, `[{"type":"function","function":{"name":"a","parameters":{"type":"object","properties":{}}}}]`, gjson.Get(body, "tools").Raw)
	assert.Equal(t, `"required"`, gjson.Get(body, "tool_choice").Raw)
	body = responsesBody(t, schemas.Azure, "kimi-k3.1-pro", hello, `{`+itemTools+`,`+itemChoice+`}`)
	assert.JSONEq(t, `[{"type":"function","name":"a","parameters":{"type":"object","properties":{}}}]`, gjson.Get(body, "tools").Raw)
	assert.Equal(t, `"required"`, gjson.Get(body, "tool_choice").Raw)

	body = openAIBody(t, schemas.Azure, "gpt-5.4-mini", hello, `{`+tools+`,`+chatChoice+`}`)
	assert.JSONEq(t, `{`+tools+`,`+chatChoice+`}`, `{"tools":`+gjson.Get(body, "tools").Raw+`,"tool_choice":`+gjson.Get(body, "tool_choice").Raw+`}`)
	body = responsesBody(t, schemas.Azure, "gpt-5.4-mini", hello, `{`+itemTools+`,`+itemChoice+`}`)
	assert.JSONEq(t, `{`+itemTools+`,`+itemChoice+`}`, `{"tools":`+gjson.Get(body, "tools").Raw+`,"tool_choice":`+gjson.Get(body, "tool_choice").Raw+`}`)
}

// OpenAI answers for its own limits, so an output limit or a user that it refuses reaches it as written.
func TestLimitsAreLeftToOpenAI(t *testing.T) {
	user := `"` + strings.Repeat("u", 65) + `"`
	body := openAIBody(t, schemas.OpenAI, "gpt-5.4-mini", `[{"role":"user","content":"Hi."}]`, `{"max_completion_tokens":0,"user":`+user+`}`)
	assert.Equal(t, `0`, gjson.Get(body, "max_completion_tokens").Raw)
	assert.Equal(t, user, gjson.Get(body, "user").Raw)
	body = responsesBody(t, schemas.OpenAI, "gpt-5.4-mini", `[{"role":"user","content":"Hi."}]`, `{"max_output_tokens":0,"user":`+user+`}`)
	assert.Equal(t, `0`, gjson.Get(body, "max_output_tokens").Raw)
	assert.Equal(t, user, gjson.Get(body, "user").Raw)
}

// GPT-5 and GPT-6 take sampling settings while they don't reason, which the last effort of the input decides.
func TestSamplingFollowsTheLastEffort(t *testing.T) {
	const hello = `{"role":"user","content":"Hi."}`
	for _, test := range []struct {
		model, input, effort string
		kept                 bool
	}{
		{"gpt-6-luna", `[` + hello + `]`, "none", true},
		{"gpt-6-luna", `[` + hello + `]`, "low", false},
		{"gpt-6-luna", `[` + hello + `,{"type":"configuration_update","reasoning":{"effort":"none"}},` + hello + `]`, "low", true},
		{"gpt-6-luna", `[` + hello + `,{"type":"configuration_update","reasoning":{"effort":"low"}},` + hello + `]`, "none", false},
		{"gpt-5.4-mini", `[` + hello + `]`, "none", true},
		{"o3", `[` + hello + `]`, "low", false},
	} {
		body := responsesBody(t, schemas.OpenAI, test.model, test.input, `{"temperature":0.2,"top_p":0.9,"reasoning":{"effort":"`+test.effort+`"}}`)
		for _, field := range []string{"temperature", "top_p"} {
			assert.Equal(t, test.kept, gjson.Get(body, field).Exists(), "%s %s %s: %s", field, test.model, test.effort, body)
		}
	}
}

// Bedrock documents an effort and a summary by their values alone, and takes an earlier reasoning item only
// with an ID, which a client such as Codex drops.
func TestReasoningOnBedrock(t *testing.T) {
	const history = `[{"type":"reasoning","summary":[],"encrypted_content":"abc"},{"role":"user","content":"Hi."}]`
	body := responsesBody(t, schemas.BedrockMantle, "xai.grok-4.6", history, `{"reasoning":{"effort":"low"}}`)
	assert.JSONEq(t, `{"effort":"low"}`, gjson.Get(body, "reasoning").Raw)
	assert.NotEmpty(t, gjson.Get(body, "input.0.id").String(), body)
	body = responsesBody(t, schemas.BedrockMantle, "xai.grok-4.6", history, `{"reasoning":{"summary":"concise"}}`)
	assert.JSONEq(t, `{"summary":"concise"}`, gjson.Get(body, "reasoning").Raw)
	body = responsesBody(t, schemas.OpenAI, "gpt-5.4-mini", history, `{"reasoning":{"effort":"low","summary":"updates"}}`)
	assert.JSONEq(t, `{"effort":"low","summary":null}`, gjson.Get(body, "reasoning").Raw)
	assert.False(t, gjson.Get(body, "input.0.id").Exists(), body)
}
