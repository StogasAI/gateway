package bridge

import (
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

// A finished run of code, command or MCP call reads as a note from the user's side of what an earlier model ran and what
// came back, which says whether the next model can call the tool.
func TestCallAsText(t *testing.T) {
	const fence = "```"
	for _, test := range []struct{ name, item, want string }{
		{"a run", `{"type":"code_interpreter_call","id":"ci_1","status":"completed","container_id":"cntr_1","code":"print(1)\n","outputs":[{"type":"logs","logs":"1\n"},{"type":"image","url":"data:image/png;base64,iVBORw0KGgo="},{"type":"logs","logs":"done"}]}`,
			"An earlier model ran this with code_interpreter, which you cannot call:\n\n```python\nprint(1)\n```\n\nOutput:\n\n```\n1\n```\n\n```\ndone\n```"},
		{"a run that holds a fence", `{"type":"code_interpreter_call","id":"ci_1","container_id":"","code":"print('` + fence + `')","outputs":null}`,
			"An earlier model ran this with code_interpreter, which you cannot call:\n\n````python\nprint('```')\n````"},
		{"a run without its code", `{"type":"code_interpreter_call","id":"ci_1","container_id":"","code":null,"outputs":[{"type":"logs","logs":"1"}]}`,
			"An earlier model ran this with code_interpreter, which you cannot call:\n\nOutput:\n\n```\n1\n```"},
		{"a run without code and output", `{"type":"code_interpreter_call","id":"ci_1","container_id":"","code":null,"outputs":null}`, ""},
		{"a command of Claude's shell", `{"type":"code_interpreter_call","id":"srvtoolu_1","status":"completed","container_id":"container_1","code":"ls /none","outputs":[{"type":"logs","logs":"a.txt\n"}],"code_execution_tool_name":"bash_code_execution","code_execution_input":"{\"command\":\"ls /none\"}","code_execution_stdout":"a.txt\n","code_execution_stderr":"No such directory","code_execution_return_code":2}`,
			"An earlier model ran this with code_interpreter, which you cannot call:\n\n```shell\nls /none\n```\n\nOutput:\n\n```\na.txt\n```\n\nError:\n\n```\nNo such directory\n```"},
		{"a file that Claude read", `{"type":"code_interpreter_call","id":"srvtoolu_1","status":"completed","container_id":"container_1","code":null,"outputs":null,"code_execution_tool_name":"text_editor_code_execution","code_execution_input":"{\"command\":\"view\",\"path\":\"/a.txt\"}","code_execution_file_type":"text","code_execution_file_content":"3 5 7"}`,
			"An earlier model ran this with code_interpreter, which you cannot call:\n\n```json\n{\"command\":\"view\",\"path\":\"/a.txt\"}\n```\n\nOutput:\n\n```\n3 5 7\n```"},
		{"a file that Claude did not find", `{"type":"code_interpreter_call","id":"srvtoolu_1","status":"failed","container_id":"","code":null,"outputs":null,"code_execution_tool_name":"text_editor_code_execution","code_execution_input":"{\"command\":\"view\",\"path\":\"/b.txt\"}","code_execution_error_code":"unavailable","code_execution_error_message":"No such file."}`,
			"An earlier model ran this with code_interpreter, which you cannot call:\n\n```json\n{\"command\":\"view\",\"path\":\"/b.txt\"}\n```\n\nError:\n\n```\nunavailable\n```\n\n```\nNo such file.\n```"},
		{"an MCP call", `{"type":"mcp_call","id":"mcp_1","approval_request_id":null,"server_label":"wiki","name":"ask","arguments":"{\"q\":\"x\"}","output":"Paris","error":null,"status":"completed"}`,
			"An earlier model called ask of the MCP server wiki, which you cannot call:\n\n```\n{\"q\":\"x\"}\n```\n\nOutput:\n\n```\nParis\n```"},
		{"an MCP call that returned several texts", `{"type":"mcp_call","id":"mcptoolu_1","server_label":"wiki","name":"ask","arguments":"{}","output":[{"type":"output_text","text":"one"},{"type":"output_text","text":"two"}]}`,
			"An earlier model called ask of the MCP server wiki, which you cannot call:\n\n```\n{}\n```\n\nOutput:\n\n```\none\n```\n\n```\ntwo\n```"},
		{"an MCP call that returned nothing", `{"type":"mcp_call","id":"mcp_1","server_label":"wiki","name":"ask","arguments":"{}","output":""}`,
			"An earlier model called ask of the MCP server wiki, which you cannot call:\n\n```\n{}\n```"},
		{"an MCP call that failed", `{"type":"mcp_call","id":"mcp_1","server_label":"wiki","name":"ask","arguments":"{}","output":null,"error":{"type":"http_error","code":500,"message":"down"},"status":"failed"}`,
			"An earlier model called ask of the MCP server wiki, which you cannot call:\n\n```\n{}\n```\n\nError:\n\n```\ndown\n```"},
		{"the result alone of an MCP call", `{"type":"mcp_call","id":"mcptoolu_1","output":"Paris"}`,
			"An earlier model called an MCP server, which you cannot call:\n\nOutput:\n\n```\nParis\n```"},
		{"an MCP call that never ran", `{"type":"mcp_call","id":"mcp_1","server_label":"wiki","name":"ask","arguments":"{}","output":null,"error":null}`, ""},
		{"commands of a hosted shell", `{"type":"shell_call","id":"sh_1","call_id":"call_1","status":"completed","action":{"commands":["ls","pwd"]},"environment":{"type":"container_reference","container_id":"cntr_1"}}`,
			"An earlier model ran this with shell, which you cannot call:\n\n```shell\nls\npwd\n```"},
		{"what they wrote", `{"type":"shell_call_output","id":"sho_1","call_id":"call_1","status":"completed","output":[{"stdout":"a.txt\n","stderr":"","outcome":{"type":"exit","exit_code":0}},{"stdout":"","stderr":"denied","outcome":{"type":"exit","exit_code":1}}]}`,
			"Output of shell:\n\n```\na.txt\n[exit code 0]\ndenied\n[exit code 1]\n```"},
		{"commands that wrote nothing", `{"type":"shell_call_output","id":"sho_1","call_id":"call_1","output":[]}`, ""},
		{"a program", `{"type":"program","id":"cm_1","call_id":"call_1","code":"text(await tools.get_stock({}));\n","fingerprint":"gAAAAA=="}`,
			"An earlier model ran this with programmatic_tool_calling, which you cannot call:\n\n```javascript\ntext(await tools.get_stock({}));\n```"},
		{"what a program wrote", `{"type":"program_output","id":"cmo_1","call_id":"call_1","result":"{\"A1\":7}","status":"completed"}`,
			"Output of programmatic_tool_calling:\n\n```\n{\"A1\":7}\n```"},
		{"a program that wrote nothing", `{"type":"program_output","id":"cmo_1","call_id":"call_1","result":"","status":"completed"}`, ""},
		{"a search", `{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search","query":"x"}}`, ""},
		{"a message", `{"type":"message","role":"user","content":"hi"}`, ""},
	} {
		var item schemas.ResponsesMessage
		if err := schemas.Unmarshal([]byte(test.item), &item); err != nil {
			t.Fatal(err)
		}
		for callable, want := range map[bool]string{false: test.want, true: strings.Replace(test.want, ", which you cannot call", "", 1)} {
			note, ok := CallAsText(&item, callable)
			switch {
			case ok != (want != ""):
				t.Errorf("%s has a note: %t", test.name, ok)
			case ok && (*note.Role != schemas.ResponsesInputMessageRoleUser || *note.Content.ContentStr != want):
				t.Errorf("%s reads %s: %q, want %q", test.name, *note.Role, *note.Content.ContentStr, want)
			}
		}
	}
}

// A run of code reads as a text of the turn of the model that ran it, without its files.
func TestOwnCodeAsText(t *testing.T) {
	for run, want := range map[string]string{
		`{"code":"print(1)\n","outputs":[{"type":"logs","logs":"1\n"},{"type":"image","url":"data:image/png;base64,iVBORw0KGgo="}]}`: "```python\nprint(1)\n```\n\n```output\n1\n```",
		`{"code":null,"outputs":[{"type":"logs","logs":"1"}]}`:                                                                       "```output\n1\n```",
		`{"code":"plot()","outputs":null}`:                                                                                           "```python\nplot()\n```",
		`{"code":null,"outputs":null}`:                                                                                               "",
	} {
		var call schemas.ResponsesCodeInterpreterToolCall
		if err := schemas.Unmarshal([]byte(run), &call); err != nil {
			t.Fatal(err)
		}
		text, ran := OwnCodeAsText(&call)
		if ran != (want != "") || *text.Role != schemas.ResponsesInputMessageRoleAssistant || *text.Content.ContentStr != want {
			t.Errorf("%s reads %s: %q, want %q", run, *text.Role, *text.Content.ContentStr, want)
		}
	}
}
