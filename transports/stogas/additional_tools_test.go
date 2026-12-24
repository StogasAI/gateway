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

// A refusal of a tool names the place where the client wrote it, in the request's tools or in the input
// item that declares it, however the declarations merge.
func TestRefusalsNameTheToolThatTheClientWrote(t *testing.T) {
	const (
		openAI  = "provider:openai gpt-5.6-luna"
		claude  = "anthropic-claude-sonnet-4-6"
		hi      = `{"role":"user","content":"hi"}`
		read    = `{"type":"function","name":"read"}`
		refused = `{"type":"programmatic_tool_calling"}`
		// numbered is a function whose description has the wrong type.
		numbered = `{"type":"function","name":"read","description":7}`
	)
	declare := func(tools string) string {
		return `{"type":"additional_tools","role":"developer","tools":[` + tools + `]},`
	}
	namespace := func(name, tools string) string {
		return `{"type":"namespace","name":"` + name + `","description":"Tools.","tools":[` + tools + `]}`
	}
	for _, test := range []struct{ name, model, tools, items, param string }{
		{"the request's own", openAI, read + "," + refused, hi, "tools[1]"},
		{"the request's own beside a declared one", openAI, refused, declare(read) + hi, "tools[0]"},
		{"a declared one", openAI, "", declare(read+","+refused) + hi, "input[0].tools[1]"},
		{"a declared one after the request's", openAI, read, hi + "," + declare(`{"type":"function","name":"find"},`+refused) + hi, "input[1].tools[1]"},
		{"one of the second item", openAI, "", declare(read) + hi + "," + declare(refused) + hi, "input[2].tools[0]"},
		{"one that replaces another", openAI, "", declare(read) + hi + "," + declare(numbered) + hi, "input[2].tools[0].description"},
		{"one after another that a later item replaced", openAI, "", declare(numbered+","+refused) + declare(read) + hi, "input[0].tools[1]"},
		{"a member of a namespace", openAI, "", declare(namespace("crm", read+","+refused)) + hi, "input[0].tools[0].tools[1].type"},
		{"a member of the request's namespace", openAI, namespace("crm", read+","+refused), declare(read) + hi, "tools[0].tools[1].type"},
		{"a member that a later item adds", openAI, namespace("crm", read), declare(namespace("crm", refused)) + hi, "input[0].tools[0].tools[0].type"},
		{"a member that replaces another", openAI, namespace("crm", read), declare(namespace("mail", read)+","+namespace("crm", numbered)) + hi, "input[0].tools[1].tools[0].description"},
		{"a function of the functions namespace that replaces the request's", openAI, read, declare(namespace("functions", numbered)) + hi, "input[0].tools[0].tools[0].description"},
		{"one after a namespace whose members all replaced others", openAI, read, declare(namespace("functions", read)+","+refused) + hi, "input[0].tools[1]"},
		{"a namespace itself", openAI, "", declare(read+`,{"type":"namespace","name":"crm","description":7,"tools":[`+read+`]}`) + hi, "input[0].tools[1].description"},
		{"one of Claude's", claude, "", declare(read+`,{"type":"shell"}`) + hi, "input[0].tools[1]"},
		{"one on Chat Completions' wire", "chutes-glm-5.2", "", declare(read+","+refused) + hi, "input[0].tools[1].type"},
	} {
		t.Run(test.name, func(t *testing.T) {
			tools := ""
			if test.tools != "" {
				tools = `"tools":[` + test.tools + `],`
			}
			err := requestCheckError(t, "/v1/responses", `{"model":"`+test.model+`",`+tools+`"input":[`+test.items+`]}`)
			refusal := catalog.PublicError(err)
			if err == nil || refusal.Param != test.param {
				t.Fatalf("refusal = %q of %q, want it to name %s", refusal.Message, refusal.Param, test.param)
			}
			if path, _, _ := strings.Cut(refusal.Message, " "); strings.Contains(path, "[") && strings.TrimSuffix(path, ":") != test.param {
				t.Fatalf("the text %q names another place than %s", refusal.Message, test.param)
			}
		})
	}
}

// A refusal whose text starts with a field of the request names it in param too, as OpenAI's do, and one
// that starts with another word names none.
func TestRefusalsNameTheirField(t *testing.T) {
	const responses, chat, hi = "/v1/responses", "/v1/chat/completions", `"messages":[{"role":"user","content":"hi"}]`
	for _, test := range []struct{ name, path, body, message, param string }{
		{"a field", responses, `"input":"hi","max_tool_calls":2`, "max_tool_calls requires supported tools", "max_tool_calls"},
		{"a field that is missing", chat, `"temperature":1`, "messages is required", "messages"},
		{"a part of a field", chat, hi + `,"response_format":{"type":"yaml"}`, "response_format.type must be text", "response_format.type"},
		{"an element", chat, hi + `,"tools":[{"type":"function","function":{"name":"a"}},{"type":"mcp"}]`, "tools[1].type must be function or custom", "tools[1].type"},
		{"a member of any element", chat, `"messages":[{"role":"robot","content":"hi"}]`, "messages[0].role", "messages[0].role"},
		{"a key of the client's own", chat, hi + `,"metadata":{"user.id-1":7}`, "metadata.user.id-1 must be a string", "metadata.user.id-1"},
		{"a word that is no field of the request", chat, `"messages":[{"role":"user","content":"hi"},{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"a","arguments":"{}"}}]}]`, "assistant tool calls require one matching tool result", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := requestCheckError(t, test.path, `{"model":"provider:openai gpt-5.5",`+test.body+`}`)
			refusal := catalog.PublicError(err)
			if err == nil || !strings.HasPrefix(refusal.Message, test.message) || refusal.Param != test.param {
				t.Fatalf("refusal = %q of %q, want %q of %q", refusal.Message, refusal.Param, test.message, test.param)
			}
		})
	}
}
