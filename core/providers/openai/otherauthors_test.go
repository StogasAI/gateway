package openai

import (
	"encoding/json"
	"strings"
	"testing"

	providerUtils "github.com/maximhq/bifrost/core/providers/utils"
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

// Mistral's servers take only their own forms of the output limit and a call's ID, and no developer role. The
// name of a message goes on as written, for Mistral to refuse.
func TestMistralGetsTheFormsThatItTakes(t *testing.T) {
	for _, model := range []string{"mistral-large-3", "mistral.ministral-3-8b-instruct"} {
		body := openAIBody(t, schemas.Azure, model, otherAuthorsHistory, `{"max_completion_tokens":9}`)
		assert.Equal(t, `9`, gjson.Get(body, "max_tokens").Raw, body)
		assert.False(t, gjson.Get(body, "max_completion_tokens").Exists(), body)
		assert.Equal(t, `["system","user","assistant","tool","tool"]`, gjson.Get(body, "messages.#.role").Raw)
		assert.Equal(t, `["ops","ada"]`, gjson.Get(body, "messages.#.name").Raw)
		mapped := gjson.Get(body, "messages.2.tool_calls.0.id").String()
		assert.Regexp(t, `^[0-9A-Za-z]{9}$`, mapped)
		assert.Equal(t, mapped, gjson.Get(body, "messages.3.tool_call_id").String())
		assert.Equal(t, "Ab3dE6gH9", gjson.Get(body, "messages.2.tool_calls.1.id").String())
		assert.Equal(t, "Ab3dE6gH9", gjson.Get(body, "messages.4.tool_call_id").String())
	}
	assert.NotEqual(t, mistralToolCallID("functions.look:0"), mistralToolCallID("functions.look:1"))
}

// Mistral's models refuse the user right behind the result of a tool, so an assistant message with a space stands
// between them. A conversation that already holds an answer there stays as it is, as does one for another model.
func TestMistralAnswersEachToolBeforeTheUser(t *testing.T) {
	message := func(role, more string) string { return `{"role":"` + role + `",` + more + `}` }
	call := message("assistant", `"content":"","tool_calls":[{"id":"Ab3dE6gH9","type":"function","function":{"name":"look","arguments":"{}"}}]`)
	result, user := message("tool", `"tool_call_id":"Ab3dE6gH9","content":"Seen."`), message("user", `"content":"Look."`)
	system, answer := message("system", `"content":"Be brief."`), message("assistant", `"content":"Yes."`)
	for name, test := range map[string]struct {
		messages []string
		roles    string
	}{
		"a user behind a result":            {[]string{user, call, result, user}, `["user","assistant","tool","assistant","user"]`},
		"a user behind the results of turn": {[]string{user, call, result, result, user, user}, `["user","assistant","tool","tool","assistant","user","user"]`},
		"a system message between them":     {[]string{user, call, result, system, user}, `["user","assistant","tool","system","assistant","user"]`},
		"an answer between them":            {[]string{user, call, result, answer, user}, `["user","assistant","tool","assistant","user"]`},
		"two turns":                         {[]string{user, call, result, user, call, result, user}, `["user","assistant","tool","assistant","user","assistant","tool","assistant","user"]`},
		"a result at the end":               {[]string{user, call, result}, `["user","assistant","tool"]`},
		"a system message at the end":       {[]string{user, call, result, system}, `["user","assistant","tool","system"]`},
	} {
		t.Run(name, func(t *testing.T) {
			input := "[" + strings.Join(test.messages, ",") + "]"
			body := openAIBody(t, schemas.Azure, "mistral-large-3", input, `{}`)
			assert.Equal(t, test.roles, gjson.Get(body, "messages.#.role").Raw)
			added := gjson.Get(body, `messages.#(content==" ")#`).Array()
			assert.Len(t, added, strings.Count(test.roles, `","`)+1-len(test.messages))
			for _, space := range added {
				assert.JSONEq(t, `{"role":"assistant","content":" "}`, space.Raw)
			}
			assert.Equal(t, int64(len(test.messages)), gjson.Get(openAIBody(t, schemas.Azure, "kimi-k3.1-pro", input, `{}`), "messages.#").Int())
		})
	}
}

// Mistral's models read the reasoning of an earlier reply from a part before its text, and refuse the field of
// other open models.
func TestMistralReadsItsReasoningFromAPart(t *testing.T) {
	const call = `"tool_calls":[{"id":"Ab3dE6gH9","type":"function","function":{"name":"look","arguments":"{}"}}]`
	const thought = `{"type":"thinking","thinking":[{"type":"text","text":"Hm."}]}`
	for message, want := range map[string]string{
		`"content":"Yes."`: `[` + thought + `,{"type":"text","text":"Yes."}]`,
		`"content":[{"type":"text","text":"Yes,"},{"type":"text","text":" I do."}]`: `[` + thought + `,{"type":"text","text":"Yes,"},{"type":"text","text":" I do."}]`,
		`"content":null,` + call: `[` + thought + `]`,
		`"content":"",` + call:   `[` + thought + `]`,
	} {
		input := `[{"role":"user","content":"Look."},{"role":"assistant","reasoning_content":"Hm.",` + message + `},{"role":"user","content":"And?"}]`
		body := openAIBody(t, schemas.Azure, "mistral-large-4", input, `{}`)
		assert.JSONEq(t, want, gjson.Get(body, "messages.1.content").Raw)
		assert.NotContains(t, body, "reasoning")
		body = openAIBody(t, schemas.Azure, "deepseek-v4", input, `{}`)
		assert.Equal(t, `"Hm."`, gjson.Get(body, "messages.1.reasoning_content").Raw)
		assert.NotContains(t, body, "thinking")
	}
	body := openAIBody(t, schemas.Azure, "mistral-large-4", `[{"role":"user","content":"Look."},{"role":"assistant","reasoning_content":"","content":"Yes."}]`, `{}`)
	assert.JSONEq(t, `{"role":"assistant","content":"Yes."}`, gjson.Get(body, "messages.1").Raw)
}

// Other authors' models get none of Mistral's forms, and OpenAI's own models get the request as it is.
func TestOtherAuthorsKeepTheRestOfTheFormat(t *testing.T) {
	for _, test := range []struct {
		provider    schemas.ModelProvider
		model, role string
		annotations bool
	}{
		{schemas.Azure, "kimi-k3.1-pro", "system", false},
		{schemas.Vertex, "meta/muse-ember-1.1", "system", false},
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

// The family that a caller states decides the form, so that it does not hang on what a model is called.
func TestTheStatedFamilyDecidesTheForm(t *testing.T) {
	for _, test := range []struct {
		family    schemas.ModelFamily
		role, max string
	}{
		{schemas.ModelFamilyMistral, "system", "max_tokens"},
		{schemas.ModelFamilyOpenAI, "developer", "max_completion_tokens"},
		{"", "system", "max_completion_tokens"},
	} {
		ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		ctx.SetValue(schemas.BifrostContextKeyResolvedAlias, &schemas.ResolvedAlias{Key: "a-new-model", Config: &schemas.AliasConfig{ModelID: "a-new-model", ModelFamily: &test.family}})
		request := schemas.BifrostChatRequest{Provider: schemas.Azure, Model: "a-new-model"}
		require.NoError(t, json.Unmarshal([]byte(`{"input":`+otherAuthorsHistory+`,"params":{"max_completion_tokens":9}}`), &request))
		body, err := json.Marshal(ToOpenAIChatRequest(ctx, &request))
		require.NoError(t, err)
		assert.Equal(t, test.role, gjson.GetBytes(body, "messages.0.role").String(), test.family)
		assert.Equal(t, `9`, gjson.GetBytes(body, test.max).Raw, test.family)
		assert.Equal(t, test.family != schemas.ModelFamilyMistral, gjson.GetBytes(body, "messages.3.tool_call_id").String() == "functions.look:0", test.family)
	}
}

// On Responses every model reads a developer message but Bedrock's models of other authors, for which AWS
// names no such role.
func TestResponsesKeepsTheDeveloperRole(t *testing.T) {
	for _, test := range []struct {
		provider    schemas.ModelProvider
		model, role string
	}{
		{schemas.Vertex, "meta/muse-ember-1.1", "developer"},
		{schemas.BedrockMantle, "openai.gpt-6-luna", "developer"},
		{schemas.BedrockMantle, "xai.grok-4.7", "system"},
		{schemas.BedrockMantle, "google.gemma-4-31b", "system"},
	} {
		body := responsesBody(t, test.provider, test.model, `[{"role":"developer","content":"Be brief."}]`, `{}`)
		assert.Equal(t, test.role, gjson.Get(body, "input.0.role").String(), test.model)
	}
}

// GPT-5.4 and every later model search tools and read earlier reasoning for all turns, whatever stands between
// gpt- and the version.
func TestLaterGPTModelsGetTheFormsOfGPT54(t *testing.T) {
	for model, takes := range map[string]bool{"gpt-5.3-codex": false, "gpt-5.4-mini": true, "gpt-daybreak-blue-6-sol": true, "gpt-7": true} {
		assert.Equal(t, takes, SupportsReasoningContext(schemas.ResolveModelCaps(schemas.OpenAI, model), "all_turns"), model)
		body := responsesBody(t, schemas.OpenAI, model, `[{"role":"user","content":"Hi."}]`, `{"tools":[{"type":"tool_search"},{"type":"function","name":"a","defer_loading":true}]}`)
		assert.Equal(t, takes, gjson.Get(body, "tools.1.defer_loading").Bool(), model)
	}
}

// Only OpenAI's models take a list of allowed tools. The others get the allowed tools alone, with the list's
// mode, and a function without parameters goes to all of them as written.
func TestOtherAuthorsGetToolsThatTheyRead(t *testing.T) {
	const hello = `[{"role":"user","content":"Hi."}]`
	const tools = `"tools":[{"type":"function","function":{"name":"a"}},{"type":"function","function":{"name":"b","parameters":{"type":"object","properties":{"x":{"type":"string"}}}}}]`
	const chatChoice = `"tool_choice":{"type":"allowed_tools","allowed_tools":{"mode":"required","tools":[{"type":"function","function":{"name":"a"}}]}}`
	const itemTools = `"tools":[{"type":"function","name":"a"},{"type":"function","name":"b","parameters":{"type":"object","properties":{"x":{"type":"string"}}}}]`
	const itemChoice = `"tool_choice":{"type":"allowed_tools","mode":"required","tools":[{"type":"function","name":"a"}]}`

	body := openAIBody(t, schemas.Azure, "kimi-k3.1-pro", hello, `{`+tools+`,`+chatChoice+`}`)
	assert.JSONEq(t, `[{"type":"function","function":{"name":"a"}}]`, gjson.Get(body, "tools").Raw)
	assert.Equal(t, `"required"`, gjson.Get(body, "tool_choice").Raw)
	body = responsesBody(t, schemas.Azure, "kimi-k3.1-pro", hello, `{`+itemTools+`,`+itemChoice+`}`)
	assert.JSONEq(t, `[{"type":"function","name":"a"}]`, gjson.Get(body, "tools").Raw)
	assert.Equal(t, `"required"`, gjson.Get(body, "tool_choice").Raw)

	body = openAIBody(t, schemas.Azure, "gpt-5.4-mini", hello, `{`+tools+`,`+chatChoice+`}`)
	assert.JSONEq(t, `{`+tools+`,`+chatChoice+`}`, `{"tools":`+gjson.Get(body, "tools").Raw+`,"tool_choice":`+gjson.Get(body, "tool_choice").Raw+`}`)
	body = responsesBody(t, schemas.Azure, "gpt-5.4-mini", hello, `{`+itemTools+`,`+itemChoice+`}`)
	assert.JSONEq(t, `{`+itemTools+`,`+itemChoice+`}`, `{"tools":`+gjson.Get(body, "tools").Raw+`,"tool_choice":`+gjson.Get(body, "tool_choice").Raw+`}`)
}

// An open model on a server of its own turns reasoning on or off in its chat template, for which OpenAI's
// format has no field, and the template setting that a caller already made stays.
func TestOpenModelsSwitchReasoningInTheirTemplate(t *testing.T) {
	for _, test := range []struct{ provider, params, reasoning string }{
		{"custom", `{"reasoning":{"enabled":false}}`, `{"chat_template_kwargs":{"enable_thinking":false,"thinking":false}}`},
		{"custom", `{"reasoning":{"enabled":true}}`, `{"chat_template_kwargs":{"enable_thinking":true,"thinking":true}}`},
		{"custom", `{"reasoning":{"enabled":true,"effort":"low"}}`, `{"reasoning_effort":"low","chat_template_kwargs":{"enable_thinking":true,"thinking":true}}`},
		{"custom", `{"reasoning":{"enabled":false,"effort":"low"}}`, `{"chat_template_kwargs":{"enable_thinking":false,"thinking":false}}`},
		{"custom", `{"reasoning":{"enabled":false},"chat_template_kwargs":{"thinking":true}}`, `{"chat_template_kwargs":{"thinking":true}}`},
		{"custom", `{"reasoning":{"effort":"low"}}`, `{"reasoning_effort":"low"}`},
		{"azure", `{"reasoning":{"enabled":false}}`, `{}`},
	} {
		request := schemas.BifrostChatRequest{Provider: schemas.ModelProvider(test.provider), Model: "qwen3.6-27b"}
		require.NoError(t, json.Unmarshal([]byte(`{"input":[{"role":"user","content":"Hi."}],"params":`+test.params+`}`), &request))
		if template := gjson.Get(test.params, "chat_template_kwargs"); template.Exists() {
			request.Params.ExtraParams = map[string]any{"chat_template_kwargs": template.Value()}
		}
		written, err := json.Marshal(request.Params)
		require.NoError(t, err)
		ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
		ctx.SetValue(schemas.BifrostContextKeyIsCustomProvider, test.provider == "custom")
		ctx.SetValue(schemas.BifrostContextKeyPassthroughExtraParams, true)
		body, failure := providerUtils.CheckContextAndGetRequestBody(ctx, &request, func() (*OpenAIChatRequest, error) {
			return ToOpenAIChatRequest(ctx, &request), nil
		})
		require.Nil(t, failure)
		got := map[string]json.RawMessage{}
		for _, field := range []string{"reasoning_effort", "chat_template_kwargs", "reasoning"} {
			if value := gjson.GetBytes(body, field); value.Exists() {
				got[field] = json.RawMessage(value.Raw)
			}
		}
		sent, err := json.Marshal(got)
		require.NoError(t, err)
		assert.JSONEq(t, test.reasoning, string(sent), test.params)
		unchanged, err := json.Marshal(request.Params)
		require.NoError(t, err)
		assert.JSONEq(t, string(written), string(unchanged), "the caller's request changed")
	}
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

// Bedrock takes an earlier reasoning item only with an ID, which a client such as Codex drops, and Grok there
// takes each kind of summary.
func TestReasoningOnBedrock(t *testing.T) {
	const history = `[{"type":"reasoning","summary":[],"encrypted_content":"abc"},{"role":"user","content":"Hi."}]`
	body := responsesBody(t, schemas.BedrockMantle, "xai.grok-4.6", history, `{"reasoning":{"effort":"low"}}`)
	assert.JSONEq(t, `{"effort":"low","summary":null}`, gjson.Get(body, "reasoning").Raw)
	assert.NotEmpty(t, gjson.Get(body, "input.0.id").String(), body)
	body = responsesBody(t, schemas.BedrockMantle, "xai.grok-4.6", history, `{"reasoning":{"summary":"concise"}}`)
	assert.JSONEq(t, `{"effort":null,"summary":"concise"}`, gjson.Get(body, "reasoning").Raw)
	body = responsesBody(t, schemas.OpenAI, "gpt-5.4-mini", history, `{"reasoning":{"effort":"low","summary":"updates"}}`)
	assert.JSONEq(t, `{"effort":"low","summary":null}`, gjson.Get(body, "reasoning").Raw)
	assert.False(t, gjson.Get(body, "input.0.id").Exists(), body)
}
