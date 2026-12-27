package bridge

import (
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

// A finished run of code or MCP call reads as a message of the model with what ran and what came back.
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
