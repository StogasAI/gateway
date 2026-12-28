package bridge

import (
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

// A finished run of code, command or MCP call reads as a message of the model with what ran and what came back.
func TestCallAsText(t *testing.T) {
	for _, test := range []struct{ name, item, want string }{
		{"a run", `{"type":"code_interpreter_call","id":"ci_1","status":"completed","container_id":"cntr_1","code":"print(1)\n","outputs":[{"type":"logs","logs":"1\n"},{"type":"image","url":"data:image/png;base64,iVBORw0KGgo="},{"type":"logs","logs":"done"}]}`,
			"```python\nprint(1)\n```\n\n```output\n1\n```\n\n```output\ndone\n```"},
		{"a run that holds a fence", `{"type":"code_interpreter_call","id":"ci_1","container_id":"","code":"print('` + "```" + `')","outputs":null}`,
			"````python\nprint('```')\n````"},
		{"a run without code and output", `{"type":"code_interpreter_call","id":"ci_1","container_id":"","code":null,"outputs":null}`, ""},
		{"an MCP call", `{"type":"mcp_call","id":"mcp_1","approval_request_id":null,"server_label":"wiki","name":"ask","arguments":"{\"q\":\"x\"}","output":"Paris","error":null,"status":"completed"}`,
			"```wiki.ask\n{\"q\":\"x\"}\n```\n\n```output\nParis\n```"},
		{"an MCP call that returned several texts", `{"type":"mcp_call","id":"mcptoolu_1","server_label":"wiki","name":"ask","arguments":"{}","output":[{"type":"output_text","text":"one"},{"type":"output_text","text":"two"}]}`,
			"```wiki.ask\n{}\n```\n\n```output\none\n```\n\n```output\ntwo\n```"},
		{"an MCP call that returned nothing", `{"type":"mcp_call","id":"mcp_1","server_label":"wiki","name":"ask","arguments":"{}","output":""}`, "```wiki.ask\n{}\n```"},
		{"an MCP call that failed", `{"type":"mcp_call","id":"mcp_1","server_label":"wiki","name":"ask","arguments":"{}","output":null,"error":{"type":"http_error","code":500,"message":"down"},"status":"failed"}`,
			"```wiki.ask\n{}\n```\n\n```error\ndown\n```"},
		{"an MCP call that never ran", `{"type":"mcp_call","id":"mcp_1","server_label":"wiki","name":"ask","arguments":"{}","output":null,"error":null}`, ""},
		{"commands of a hosted shell", `{"type":"shell_call","id":"sh_1","call_id":"call_1","status":"completed","action":{"commands":["ls","pwd"]},"environment":{"type":"container_reference","container_id":"cntr_1"}}`,
			"```shell\nls\npwd\n```"},
		{"what they wrote", `{"type":"shell_call_output","id":"sho_1","call_id":"call_1","status":"completed","output":[{"stdout":"a.txt\n","stderr":"","outcome":{"type":"exit","exit_code":0}},{"stdout":"","stderr":"denied","outcome":{"type":"exit","exit_code":1}}]}`,
			"```output\na.txt\n[exit code 0]\ndenied\n[exit code 1]\n```"},
		{"commands that wrote nothing", `{"type":"shell_call_output","id":"sho_1","call_id":"call_1","output":[]}`, ""},
		{"a program", `{"type":"program","id":"cm_1","call_id":"call_1","code":"text(await tools.get_stock({}));\n","fingerprint":"gAAAAA=="}`,
			"```javascript\ntext(await tools.get_stock({}));\n```"},
		{"what a program wrote", `{"type":"program_output","id":"cmo_1","call_id":"call_1","result":"{\"A1\":7}","status":"completed"}`, "```output\n{\"A1\":7}\n```"},
		{"a program that wrote nothing", `{"type":"program_output","id":"cmo_1","call_id":"call_1","result":"","status":"completed"}`, ""},
		{"a search", `{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search","query":"x"}}`, ""},
		{"a message", `{"type":"message","role":"user","content":"hi"}`, ""},
	} {
		var item schemas.ResponsesMessage
		if err := schemas.Unmarshal([]byte(test.item), &item); err != nil {
			t.Fatal(err)
		}
		message, ok := CallAsText(&item)
		if ok != (test.want != "") || ok && (*message.Role != schemas.ResponsesInputMessageRoleAssistant || *message.Content.ContentStr != test.want) {
			t.Errorf("%s reads %q, want %q", test.name, *message.Content.ContentStr, test.want)
		}
	}
}
