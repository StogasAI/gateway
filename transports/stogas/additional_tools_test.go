package stogas

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// codexLiteRequest is the request that Codex sends for a model whose metadata selects Responses
// Lite, such as GPT-6.1 Sol: its tools come in an additional_tools item before the instructions,
// none at the top level, and reasoning.context asks for the reasoning of every turn.
func codexLiteRequest(model, tools string) string {
	return `{"model":"` + model + `","stream":true,"input":[` +
		`{"type":"additional_tools","id":"at_0f3c","role":"developer","tools":[` + tools + `]},` +
		`{"type":"message","id":"msg_0f3c","role":"developer","content":[{"type":"input_text","text":"You are Codex."}]},` +
		`{"type":"message","role":"user","content":[{"type":"input_text","text":"List the files."}]}],` +
		`"tool_choice":"auto","parallel_tool_calls":false,"reasoning":{"effort":"medium","summary":"auto","context":"all_turns"},` +
		`"store":false,"include":["reasoning.encrypted_content"],"prompt_cache_key":"thread-1",` +
		`"client_metadata":{"x-codex-installation-id":"install-1"}}`
}

const codexFunctionTools = `{"type":"namespace","name":"functions","description":"Default tools.","tools":[` +
	`{"type":"function","name":"exec_command","description":"Run a command.","parameters":{"type":"object","properties":{"cmd":{"type":"string"}},"required":["cmd"]},"strict":false}]},` +
	`{"type":"namespace","name":"mcp__docs","description":"Docs server.","tools":[{"type":"function","name":"search","parameters":{"type":"object"}}]}`

func TestCodexLiteToolsReachEveryProviderAsTopLevelTools(t *testing.T) {
	for _, tc := range []struct{ name, request string }{
		{"OpenAI wire", codexLiteRequest("provider:openai gpt-5.5", codexFunctionTools+`,{"type":"custom","name":"apply_patch","description":"Patch files.","format":{"type":"grammar","syntax":"lark","definition":"start: \"x\""}}`)},
		// Claude has no reasoning context setting, so a client that sends tools this way to Claude
		// leaves it out.
		{"Anthropic wire", strings.Replace(codexLiteRequest("anthropic-claude-sonnet-4-6", codexFunctionTools), `,"context":"all_turns"`, "", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, _, _ := providerBody(t, "/v1/responses", tc.request)
			encoded, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(encoded), "additional_tools") {
				t.Fatalf("provider body keeps the item: %s", encoded)
			}
			// Claude gets the namespace's tools as functions named mcp__docs__search.
			for _, name := range []string{`"exec_command"`, "search"} {
				if !strings.Contains(string(body["tools"]), name) {
					t.Fatalf("provider tools lack %s: %s", name, body["tools"])
				}
			}
		})
	}
	body, _, _ := providerBody(t, "/v1/responses", codexLiteRequest("provider:openai gpt-5.5", codexFunctionTools))
	if got := string(body["reasoning"]); !strings.Contains(got, `"context":"all_turns"`) {
		t.Fatalf("OpenAI reasoning = %s, want the context", got)
	}
	// Claude has no such setting, so it serves the request without it.
	body, _, _ = providerBody(t, "/v1/responses", codexLiteRequest("anthropic-claude-sonnet-4-6", codexFunctionTools))
	if encoded, _ := json.Marshal(body); strings.Contains(string(encoded), "all_turns") {
		t.Fatalf("Claude got reasoning.context: %s", encoded)
	}
}

// Tool policies and tool_choice read tools declared in additional_tools items as top-level ones.
func TestCodexLiteToolsAreDeclaredTools(t *testing.T) {
	request := strings.Replace(codexLiteRequest("provider:openai gpt-5.5", codexFunctionTools),
		`"tool_choice":"auto"`, `"tool_choice":{"type":"function","name":"exec_command"}`, 1)
	if err := requestCheckError(t, "/v1/responses", request); err != nil {
		t.Fatalf("named choice of a declared tool: %v", err)
	}
	request = strings.Replace(request, `"name":"exec_command"}`, `"name":"missing"}`, 1)
	if err := requestCheckError(t, "/v1/responses", request); err == nil || err.Error() != "tool_choice selects an unknown function tool" {
		t.Fatalf("named choice of an undeclared tool: %v", err)
	}
}

// A refusal counts the items of the client's input, whose checks no longer hold those that only declare
// tools or change settings.
func TestRefusalsCountTheClientsItems(t *testing.T) {
	const (
		tools  = `{"type":"additional_tools","role":"developer","tools":[]},`
		update = `{"type":"configuration_update","reasoning":{"effort":"low"}},`
		hi     = `{"role":"user","content":"hi"},`
		openAI = "provider:openai gpt-5.6-luna"
	)
	const other = `{"role":"robot","content":"hi"}`
	for _, test := range []struct{ name, model, items, want string }{
		{"none taken out", openAI, hi + other, "input[1].role"},
		{"one before", openAI, tools + hi + other, "input[2].role"},
		{"two before, one of them between", openAI, tools + hi + update + other, "input[3].role"},
		{"side by side", openAI, hi + tools + update + tools + other, "input[4].role"},
		{"only after", openAI, hi + other + "," + tools + update + `{"role":"user","content":"hi"}`, "input[1].role"},
		{"a value of another type", openAI, tools + hi + `{"role":"user","content":[{"type":"input_text","text":1}]}`, "input[2].content[0].text"},
		{"a part that Chat Completions lacks", "chutes-glm-5.2", tools + hi + `{"role":"user","content":[{"type":"input_file","file_id":"file-1"}]}`, "input[2].content[0]"},
		{"an approval without its request", openAI, tools + hi + `{"type":"mcp_approval_response","approval_request_id":"mcpr_1","approve":true}`, "input[2]"},
		{"a call of an image that OpenAI keeps", "azure-gpt-5.6-sol", tools + hi + `{"type":"image_generation_call","id":"ig_1","status":"completed"}`, "input[2]"},
		{"an update's format of another type", openAI, tools + hi + `{"type":"configuration_update","text":{"format":{"type":"json_schema","name":"a","schema":1}}},` + hi[:len(hi)-1], "input[2].text.format.schema"},
		{"an update's format without a name", openAI, tools + hi + `{"type":"configuration_update","text":{"format":{"type":"json_schema","schema":{}}}},` + hi[:len(hi)-1], "input[2].text.format"},
		{"a format that a later update replaces", openAI, tools + `{"type":"configuration_update","text":{"format":{"type":"json_schema","schema":{}}}},` + hi + `{"type":"configuration_update","text":{"format":{"type":"text"}}},` + hi[:len(hi)-1], "input[1].text.format"},
		{"the update itself", openAI, tools + hi + `{"type":"configuration_update","reasoning":{"effort":"huge"}},` + hi[:len(hi)-1], "input[2].reasoning.effort"},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := requestCheckError(t, "/v1/responses", `{"model":"`+test.model+`","input":[`+test.items+`]}`)
			if refusal := catalog.PublicError(err); err == nil || !strings.Contains(refusal.Message, test.want) || refusal.Param != "" && !strings.HasPrefix(refusal.Param, test.want) {
				t.Fatalf("refusal = %q of %q, want it to name %s", refusal.Message, refusal.Param, test.want)
			}
		})
	}
}
