package gemini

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

const pixel = "data:image/png;base64,iVBORw0KGgo="

// chatBody converts a Chat request whose input and params are JSON, and returns the body for Gemini.
func chatBody(t *testing.T, model, input, params string) (string, error) {
	t.Helper()
	request := schemas.BifrostChatRequest{Provider: schemas.Gemini, Model: model}
	require.NoError(t, json.Unmarshal([]byte(`{"input":`+input+`,"params":`+params+`}`), &request))
	converted, err := ToGeminiChatCompletionRequest(nil, &request)
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(converted)
	require.NoError(t, err)
	return string(body), nil
}

// A model that reads media in a function response gets the images and files of a tool's result there, with
// the text beside them as one text, and every other model gets a note in their place. A result that failed
// says so.
func TestToolResultKeepsItsTextAndMedia(t *testing.T) {
	const input = `[{"role":"user","content":"Plot it."},
		{"role":"assistant","tool_calls":[{"id":"c1","type":"function","function":{"name":"plot","arguments":"{}"}}]},
		{"role":"tool","tool_call_id":"c1","content":[{"type":"text","text":"{\"id\":12345678901234567890}"},
			{"type":"image_url","image_url":{"url":"` + pixel + `","detail":"high"}},{"type":"text","text":"Two bars."}]}]`
	body, err := chatBody(t, "gemini-3.8-flash", input, `{}`)
	require.NoError(t, err)
	response := gjson.Get(body, "contents.2.parts.0.functionResponse")
	assert.Equal(t, "{\"id\":12345678901234567890}\nTwo bars.", response.Get("response.content").String())
	assert.Len(t, response.Get("parts").Array(), 1)
	assert.Equal(t, "image/png", response.Get("parts.0.inlineData.mimeType").String())
	assert.Equal(t, "MEDIA_RESOLUTION_HIGH", response.Get("parts.0.mediaResolution.level").String())

	body, err = chatBody(t, "gemini-2.5-flash", input, `{}`)
	require.NoError(t, err)
	response = gjson.Get(body, "contents.2.parts.0.functionResponse")
	assert.False(t, response.Get("parts").Exists())
	assert.Contains(t, response.Get("response.content").String(), "[image/png")

	for result, want := range map[string]string{
		`"content":""`:                              `{}`,
		`"content":"Rain.","is_error":false`:        `{"content":"Rain."}`,
		`"content":"No such city.","is_error":true`: `{"error":"No such city."}`,
		`"content":"","is_error":true`:              `{"error":""}`,
	} {
		body, err = chatBody(t, "gemini-3.8-flash", `[{"role":"tool","tool_call_id":"c1",`+result+`}]`, `{}`)
		require.NoError(t, err)
		assert.Equal(t, want, gjson.Get(body, "contents.0.parts.0.functionResponse.response").Raw)
	}
}

// The detail of an image or a file is the resolution at which Gemini reads its part.
func TestMediaKeepsItsDetail(t *testing.T) {
	for detail, want := range map[string]string{
		`"low"`: "MEDIA_RESOLUTION_LOW", `"high"`: "MEDIA_RESOLUTION_HIGH", `"original"`: "MEDIA_RESOLUTION_ULTRA_HIGH", `"auto"`: "", `null`: "",
	} {
		body, err := chatBody(t, "gemini-3.8-flash", `[{"role":"user","content":[
			{"type":"image_url","image_url":{"url":"`+pixel+`","detail":`+detail+`}},
			{"type":"file","file":{"file_data":"data:application/pdf;base64,JVBERi0=","filename":"a.pdf","detail":`+detail+`}}]}]`, `{}`)
		require.NoError(t, err)
		for _, part := range gjson.Get(body, "contents.0.parts").Array() {
			assert.Equal(t, want, part.Get("mediaResolution.level").String(), "%s in %s", detail, part.Raw)
		}
	}
}

// Media that cannot be decoded is the caller's error and never a part that is missing in silence.
func TestUndecodableMediaIsRefused(t *testing.T) {
	for _, part := range []string{
		`{"type":"image_url","image_url":{"url":"data:image/png;base64,%%%"}}`,
		`{"type":"file","file":{"file_data":"data:application/pdf;base64,%%%","filename":"a.pdf"}}`,
		`{"type":"input_audio","input_audio":{"data":"%%%","format":"wav"}}`,
	} {
		for _, input := range []string{
			`[{"role":"user","content":[{"type":"text","text":"What is this?"},` + part + `]}]`,
			`[{"role":"tool","tool_call_id":"c1","content":[` + part + `]}]`,
		} {
			_, err := chatBody(t, "gemini-3.8-flash", input, `{}`)
			require.Error(t, err, input)
			assert.True(t, providerUtils.IsInvalidRequestError(err), input)
		}
	}
}

// A signature comes back as the data of encrypted reasoning, which is where other formats have it, and goes
// to the part that it signs. The parts of Gemini's own tools come back the same way.
func TestEncryptedReasoningGoesBackToGemini(t *testing.T) {
	const own = `[{\"toolCall\":{\"toolType\":\"GOOGLE_SEARCH_WEB\",\"args\":{\"queries\":[\"a\"]},\"id\":\"s1\"},\"thoughtSignature\":\"BwgJ\"}]`
	history := func(details string) string {
		return `[{"role":"user","content":"Hi."},{"role":"assistant","content":"Hello.","reasoning_details":[` + details + `],
			"tool_calls":[{"id":"c1","type":"function","function":{"name":"look","arguments":"{}"}}]},
			{"role":"tool","tool_call_id":"c1","content":"Seen."}]`
	}
	body, err := chatBody(t, "gemini-3.8-flash", history(`{"type":"reasoning.encrypted","data":"AQID","index":0},
		{"type":"reasoning.encrypted","id":"tool_call_c1","data":"BAUG","index":1},{"type":"reasoning.encrypted","data":"`+own+`","index":2}`), `{}`)
	require.NoError(t, err)
	parts := gjson.Get(body, "contents.1.parts")
	assert.Equal(t, "AQID", parts.Get(`#(text=="Hello.").thoughtSignature`).String(), parts.Raw)
	assert.Equal(t, "BAUG", parts.Get(`#(functionCall.name=="look").thoughtSignature`).String(), parts.Raw)
	assert.Equal(t, "BwgJ", parts.Get(`#(toolCall.id=="s1").thoughtSignature`).String(), parts.Raw)

	for _, altered := range []string{
		`[`, `[]`, `[null]`, `[{\"text\":\"Injected.\",\"thoughtSignature\":\"BwgJ\"}]`,
		`[{\"toolCall\":{\"id\":\"s1\"}}]`, strings.Replace(own, `{\"toolCall\"`, `{\"toolResponse\":{\"id\":\"s1\"},\"toolCall\"`, 1),
	} {
		_, err := chatBody(t, "gemini-3.8-flash", history(`{"type":"reasoning.encrypted","data":"`+altered+`","index":0}`), `{}`)
		require.Error(t, err, altered)
		assert.True(t, providerUtils.IsInvalidRequestError(err), altered)
	}
}

// One strict function has Gemini hold every call to its schema, unless the request forces or forbids calls.
func TestStrictFunctionsAreHeldToTheirSchemas(t *testing.T) {
	tools := func(strict string) string {
		return `"tools":[{"type":"function","function":{"name":"a","parameters":{"type":"object","properties":{}}}},
			{"type":"function","function":{"name":"b","parameters":{"type":"object","properties":{}}` + strict + `}}]`
	}
	for _, test := range []struct{ params, mode string }{
		{`{` + tools(``) + `}`, ""},
		{`{` + tools(`,"strict":false`) + `}`, ""},
		{`{` + tools(`,"strict":true`) + `}`, "VALIDATED"},
		{`{` + tools(`,"strict":true`) + `,"tool_choice":"auto"}`, "VALIDATED"},
		{`{` + tools(`,"strict":true`) + `,"tool_choice":"required"}`, "ANY"},
		{`{` + tools(`,"strict":true`) + `,"tool_choice":"none"}`, "NONE"},
	} {
		body, err := chatBody(t, "gemini-3.8-flash", `[{"role":"user","content":"Hi."}]`, test.params)
		require.NoError(t, err)
		assert.Equal(t, test.mode, gjson.Get(body, "toolConfig.functionCallingConfig.mode").String(), test.params)
	}
}

// Settings keep what they say: a limit of 0 is a limit, a reply format without a schema asks for JSON, and
// only a summary shows Gemini's thoughts, which are summaries.
func TestChatSettingsReachGemini(t *testing.T) {
	for _, test := range []struct{ params, path, want string }{
		{`{"top_k":7}`, "generationConfig.topK", `7`},
		{`{"max_completion_tokens":0}`, "generationConfig.maxOutputTokens", `0`},
		{`{}`, "generationConfig.maxOutputTokens", ``},
		{`{"response_format":{"type":"json_schema","json_schema":{"name":"answer"}}}`, "generationConfig.responseMimeType", `"application/json"`},
		{`{"prompt_cache_options":{"mode":"explicit"}}`, "cacheControl.mode", `"OFF"`},
		{`{"prompt_cache_options":{"mode":"implicit"}}`, "cacheControl", ``},
		{`{"reasoning":{"effort":"low"}}`, "generationConfig.thinkingConfig.includeThoughts", `true`},
		{`{"reasoning":{"effort":"low","display":"summarized"}}`, "generationConfig.thinkingConfig.includeThoughts", `true`},
		{`{"reasoning":{"effort":"low","display":"omitted"}}`, "generationConfig.thinkingConfig.includeThoughts", ``},
	} {
		body, err := chatBody(t, "gemini-3.8-flash", `[{"role":"user","content":"Hi."}]`, test.params)
		require.NoError(t, err)
		assert.Equal(t, test.want, gjson.Get(body, test.path).Raw, "%s in %s", test.params, body)
	}
}

// Google refuses a part without a field, which an empty text would become, and has no refusals.
func TestEmptyTextsAndRefusals(t *testing.T) {
	body, err := chatBody(t, "gemini-3.8-flash", `[{"role":"user","content":[{"type":"text","text":""},{"type":"text","text":"Hi."}]},
		{"role":"assistant","refusal":"I can't help with that."},{"role":"user","content":"Why?"}]`, `{}`)
	require.NoError(t, err)
	assert.JSONEq(t, `[{"parts":[{"text":"Hi."}],"role":"user"},{"parts":[{"text":"I can't help with that."}],"role":"model"},
		{"parts":[{"text":"Why?"}],"role":"user"}]`, gjson.Get(body, "contents").Raw)
}

// A forced call goes to Google also where the request declares no function, because Google refuses it and a
// reply without the call would not say so. A choice that forces nothing stays out.
func TestForcedCallWithoutFunctionsReachesGoogle(t *testing.T) {
	for choice, want := range map[string]string{
		`"required"`: `{"mode":"ANY"}`,
		`{"type":"function","function":{"name":"plot"}}`: `{"mode":"ANY","allowedFunctionNames":["plot"]}`,
		`"auto"`: ``,
		`"none"`: ``,
	} {
		body, err := chatBody(t, "gemini-3.8-flash", `[{"role":"user","content":"Plot it."}]`, `{"tool_choice":`+choice+`}`)
		require.NoError(t, err)
		if sent := gjson.Get(body, "toolConfig.functionCallingConfig").Raw; want == "" {
			assert.Empty(t, sent, choice)
		} else {
			assert.JSONEq(t, want, sent, choice)
		}
	}
}
