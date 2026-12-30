package stogas

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/tidwall/gjson"
)

// TestPoliciesPutTheirInstructionsFirst sends requests with and without a system prompt to a deployment of each wire
// under a policy that adds instructions. They stand in front of the client's own system prompt, behind only the block
// in which Claude Code names itself. A deployment on Chat Completions gets one system message, because the chat
// templates of some open models refuse a second.
func TestPoliciesPutTheirInstructionsFirst(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		chat, responses, messages = "/v1/chat/completions", "/v1/responses", "/v1/messages"
		openai, open, claude      = "openai-gpt-5.5-2026-04-23", "aws-gpt-oss-120b-us", "anthropic-claude-opus-5-6"
		gemini                    = "google-cloud-gemini-3.8-flash"
		hi                        = `{"role":"user","content":"hi"}`
	)
	saved := organizationPolicy(t, `{"plugins":{"instructions":{"text":"Be careful."}}}`)
	for name, test := range map[string]struct {
		api, deployment, request string
		wire                     map[string]string
	}{
		"no system message": {chat, openai, `"messages":[` + hi + `]`, map[string]string{"messages.#.role": `["system","user"]`, "messages.0.content": `"Be careful."`}},
		"a system message": {chat, openai, `"messages":[{"role":"system","content":"Be brief."},` + hi + `]`,
			map[string]string{"messages.#.role": `["system","user"]`, "messages.0.content": `"Be careful.\n\nBe brief."`}},
		"a developer message in parts": {chat, openai, `"messages":[{"role":"developer","content":[{"type":"text","text":"Be brief."}]},` + hi + `]`,
			map[string]string{"messages.#.role": `["developer","user"]`, "messages.0.content.#.text": `["Be careful.\n\n","Be brief."]`}},
		"an empty system message": {chat, open, `"messages":[{"role":"system","content":""},` + hi + `]`, map[string]string{"messages.#.role": `["system","user"]`, "messages.0.content": `"Be careful."`}},
		"a later system message": {chat, open, `"messages":[` + hi + `,{"role":"system","content":"Be brief."},` + hi + `]`,
			map[string]string{"messages.#.role": `["system","user","system","user"]`, "messages.0.content": `"Be careful."`}},
		"tools, which go through Responses": {chat, openai, `"tools":[{"type":"function","function":{"name":"f","parameters":{"type":"object"}}}],"messages":[{"role":"system","content":"Be brief."},` + hi + `]`,
			map[string]string{"input.#.role": `["system","user"]`, "input.0.content": `"Be careful.\n\nBe brief."`}},
		"Claude on Chat Completions": {chat, claude, `"messages":[{"role":"system","content":"Be brief."},` + hi + `]`, map[string]string{"system": `"Be careful.\n\nBe brief."`}},
		"Gemini on Chat Completions": {chat, gemini, `"messages":[` + hi + `]`, map[string]string{"systemInstruction.parts.#.text": `["Be careful."]`}},

		"no instructions":         {responses, openai, `"input":"hi"`, map[string]string{"instructions": `"Be careful."`}},
		"instructions":            {responses, openai, `"instructions":"Be brief.","input":"hi"`, map[string]string{"instructions": `"Be careful.\n\nBe brief."`}},
		"a system item on OpenAI": {responses, openai, `"input":[{"role":"system","content":"Be brief."},` + hi + `]`, map[string]string{"instructions": `"Be careful."`, "input.0.content": `"Be brief."`}},
		"a system item on Chat Completions": {responses, open, `"input":[{"role":"system","content":"Be brief."},` + hi + `]`,
			map[string]string{"messages.#.role": `["system","user"]`, "messages.0.content": `"Be careful.\n\nBe brief."`}},
		"a system item in parts on Chat Completions": {responses, open, `"input":[{"role":"system","content":[{"type":"input_text","text":"Be brief."}]},` + hi + `]`,
			map[string]string{"messages.#.role": `["system","user"]`, "messages.0.content.#.text": `["Be careful.\n\n","Be brief."]`}},
		"instructions on Chat Completions": {responses, open, `"instructions":"Be brief.","input":"hi"`,
			map[string]string{"messages.#.role": `["system","user"]`, "messages.0.content": `"Be careful.\n\nBe brief."`}},
		"Claude on Responses": {responses, claude, `"instructions":"Be brief.","input":[{"role":"system","content":"Be kind."},` + hi + `]`, map[string]string{"system.#.text": `["Be careful.\n\nBe brief.","Be kind."]`}},
		"Gemini on Responses": {responses, gemini, `"input":[{"role":"system","content":"Be brief."},` + hi + `]`, map[string]string{"systemInstruction.parts.#.text": `["Be careful.\n\nBe brief."]`}},

		"no system prompt on Messages": {messages, claude, `"max_tokens":100,"messages":[` + hi + `]`, map[string]string{"system.#.text": `["Be careful."]`}},
		"a system prompt on Messages":  {messages, claude, `"max_tokens":100,"system":"Be brief.","messages":[` + hi + `]`, map[string]string{"system.#.text": `["Be careful.","Be brief."]`}},
		"system blocks with a cache mark": {messages, claude, `"max_tokens":100,"system":[{"type":"text","text":"Be brief.","cache_control":{"type":"ephemeral"}}],"messages":[` + hi + `]`,
			map[string]string{"system.#.text": `["Be careful.","Be brief."]`, "system.1.cache_control": `{"type":"ephemeral"}`}},
		"Claude Code's attribution, which stays first": {messages, claude,
			`"max_tokens":100,"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.358.c55; cc_entrypoint=cli;"},{"type":"text","text":"Be brief.","cache_control":{"type":"ephemeral"}}],"messages":[` + hi + `]`,
			map[string]string{"system.#.text": `["x-anthropic-billing-header: cc_version=2.1.358.c55; cc_entrypoint=cli;","Be careful.","Be brief."]`, "system.2.cache_control": `{"type":"ephemeral"}`}},
		"Claude Code's attribution alone": {messages, claude, `"max_tokens":100,"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.358.c55; cc_entrypoint=cli;"}],"messages":[` + hi + `]`,
			map[string]string{"system.#.text": `["x-anthropic-billing-header: cc_version=2.1.358.c55; cc_entrypoint=cli;","Be careful."]`}},
	} {
		t.Run(name, func(t *testing.T) {
			request := map[string]json.RawMessage{}
			decodeExactly(t, []byte(`{`+test.request+`}`), &request)
			request["model"] = json.RawMessage(encodeJSON(t, "deployment:"+test.deployment))
			state, err := stateUnder(t, test.api, request, saved)
			if err != nil {
				t.Fatal(err)
			}
			_, sent, err := sentFields(t, state)
			if err != nil {
				t.Fatal(err)
			}
			for path, want := range test.wire {
				if got := gjson.Get(sent, path).Raw; got != want {
					t.Errorf("%s is %s instead of %s: %s", path, got, want, sent)
				}
			}
			if metrics := state.pluginMetrics().Instructions; metrics == nil || metrics.Bytes != uint32(len("Be careful.")) {
				t.Errorf("the record holds %+v", metrics)
			}
		})
	}
}

// TestAReplyRepeatsOnlyTheClientsInstructions reads the instructions that a Responses reply repeats, which never show
// what the policies added.
func TestAReplyRepeatsOnlyTheClientsInstructions(t *testing.T) {
	catalogtest.UseFallback(t)
	saved := organizationPolicy(t, `{"plugins":{"instructions":{"text":"Be careful."}}}`)
	for _, deployment := range []string{"openai-gpt-5.5-2026-04-23", "aws-gpt-oss-120b-us", "anthropic-claude-opus-5-6"} {
		for _, test := range []struct{ request, repeated string }{
			{`"input":"hi"`, ""},
			{`"input":"hi","instructions":"Be brief."`, "Be brief."},
			{`"input":"hi","instructions":"Be careful."`, "Be careful."},
			{`"input":[{"role":"system","content":"Be brief."},{"role":"user","content":"hi"}]`, ""},
		} {
			request := map[string]json.RawMessage{"model": json.RawMessage(encodeJSON(t, "deployment:"+deployment))}
			decodeExactly(t, []byte(`{`+test.request+`}`), &request)
			state, err := stateUnder(t, "/v1/responses", request, saved)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := sentFields(t, state); err != nil {
				t.Fatal(err)
			}
			if state.Resolution.Bridged() {
				state = convertedState(state)
			}
			added := "Be careful.\n\n" + test.repeated
			reply := &schemas.BifrostResponsesResponse{Instructions: &schemas.ResponsesResponseInstructions{ResponsesResponseInstructionsStr: &added}}
			if err := echoRequest(state, reply); err != nil {
				t.Fatal(err)
			}
			switch got := reply.Instructions; {
			case test.repeated == "" && got != nil, test.repeated != "" && (got == nil || *got.ResponsesResponseInstructionsStr != test.repeated):
				t.Errorf("%s with %s repeats %s", deployment, test.request, encodeJSON(t, got))
			}
		}
	}
}

// TestPolicyInstructionsStandApartFromTheClientsText covers what reads a request's text: the instructions of a policy
// are held and paid for like the rest of the input, neither a redaction, a check nor a classifier of the client's text
// reads them, and an export and a screening service get them with the rest of what the provider gets.
func TestPolicyInstructionsStandApartFromTheClientsText(t *testing.T) {
	catalogtest.UseFallback(t)
	const text = "Schreibe an ana@contoso.com für die Buchung."
	request := map[string]json.RawMessage{"model": json.RawMessage(`"deployment:openai-gpt-5.5-2026-04-23"`),
		"messages": json.RawMessage(`[{"role":"user","content":"Send the invoice to bob@contoso.com today, please."}]`)}
	resolve := func(document string) (*State, string) {
		t.Helper()
		state, err := stateUnder(t, "/v1/chat/completions", request, organizationPolicy(t, document))
		if err != nil {
			t.Fatal(err)
		}
		_, sent, err := sentFields(t, state)
		if err != nil {
			t.Fatal(err)
		}
		return state, sent
	}
	const others = `"redaction":{"presets":["email_address"]},"classification":["language","hidden_characters"]`
	without, _ := resolve(`{"input":{"asciiOnly":true},"plugins":{` + others + `}}`)
	with, sent := resolve(`{"input":{"asciiOnly":true},"plugins":{` + others + `,"instructions":{"text":` + encodeJSON(t, text) + `}}}`)
	if got := gjson.Get(sent, "messages.0.content").Str; got != text {
		t.Errorf("the provider reads %q", got)
	}
	if got := gjson.Get(sent, "messages.1.content").Str; strings.Contains(got, "bob@contoso.com") {
		t.Errorf("the provider reads %q", got)
	}
	if raw := string(with.Resolution.RawBody()["messages"]); gjson.Get(raw, "0.content").Str != text {
		t.Errorf("an export reads %s", raw)
	}
	bytes := func(state *State) int { count, _ := state.Resolution.InputTextBytes(); return count }
	tokens := func(state *State) int { count, _ := state.Resolution.EstimatedInputTokens(); return count }
	if more := bytes(with) - bytes(without); more != len(text) {
		t.Errorf("the text counts %d bytes instead of %d", more, len(text))
	}
	if tokens(with) <= tokens(without) {
		t.Errorf("the hold covers %d tokens with the text and %d without", tokens(with), tokens(without))
	}
	found := func(state *State) string {
		metrics := state.pluginMetrics()
		return encodeJSON(t, metrics.Classification.Language) + encodeJSON(t, metrics.Classification.HiddenCharacters) + encodeJSON(t, metrics.Redaction.ItemsRedacted)
	}
	if found(with) != found(without) {
		t.Errorf("the plugins found %s with the text and %s without", found(with), found(without))
	}
}
