package bridge

import (
	"reflect"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

// A model without Claude's computer and browser toolsets reads their calls and results as those of functions, and the input
// that Claude can still get stays as it is.
func TestToolsetCallsAsFunctions(t *testing.T) {
	const input = `[{"role":"user","content":"Open the report."},
		{"type":"function_call","call_id":"call_1","name":"new_tab","arguments":"{}","toolset_name":"browser"},
		{"type":"function_call_output","call_id":"call_1","toolset_name":"browser","output":[{"type":"input_text","text":"Opened."},{"type":"as_written"}]},
		{"type":"function_call","call_id":"call_2","name":"get_weather","arguments":"{}"},
		{"type":"function_call_output","call_id":"call_2","output":"Sunny."}]`
	const state = `{"type":"browser_state","tabs":[{"tab_id":"tab_1","title":"The report"}]}`
	read := func() []schemas.ResponsesMessage {
		var items []schemas.ResponsesMessage
		if err := schemas.Unmarshal([]byte(input), &items); err != nil {
			t.Fatal(err)
		}
		items[2].Output.ResponsesFunctionToolCallOutputBlocks[1].AsWritten = []byte(state)
		return items
	}
	shared := read()
	functions := ToolsetCallsAsFunctions(shared)
	if !reflect.DeepEqual(shared, read()) {
		t.Error("the shared input changed")
	}
	if functions[1].ToolsetName != nil || functions[2].ToolsetName != nil {
		t.Error("a call still names its toolset")
	}
	if blocks := functions[2].Output.ResponsesFunctionToolCallOutputBlocks; blocks[1].Text == nil || *blocks[1].Text != state || blocks[1].AsWritten != nil {
		t.Errorf("the state of the browser became %#v", blocks[1])
	}
	jsonEqual(t, functions[3:], `[{"type":"function_call","call_id":"call_2","name":"get_weather","arguments":"{}"},{"type":"function_call_output","call_id":"call_2","output":"Sunny."}]`)
}

// A model without OpenAI's shell, apply_patch and computer tools reads their calls and results as those of functions.
func TestCallAsFunction(t *testing.T) {
	for _, test := range []struct{ name, item, want string }{
		{"commands", `{"id":"sh_1","type":"shell_call","status":"completed","action":{"commands":["ls","cat \"a b\""],"max_output_length":null,"timeout_ms":1000},"call_id":"call_1","environment":null}`,
			`{"type":"function_call","call_id":"call_1","name":"shell","arguments":"{\"commands\":[\"ls\",\"cat \\\"a b\\\"\"],\"timeout_ms\":1000}"}`},
		{"what commands wrote", `{"type":"shell_call_output","call_id":"call_1","max_output_length":4096,"status":"completed","output":[{"stdout":"a.txt\nb.txt\n","stderr":"","outcome":{"type":"exit","exit_code":0}},` +
			`{"stdout":"half","stderr":"no such file\n","outcome":{"type":"exit","exit_code":2}},{"stdout":"","stderr":"","outcome":{"type":"timeout"}}]}`,
			`{"type":"function_call_output","call_id":"call_1","output":"a.txt\nb.txt\n[exit code 0]\nhalf\nno such file\n[exit code 2]\n[timeout]"}`},
		{"commands without output", `{"type":"shell_call_output","call_id":"call_1","output":[]}`, `{"type":"function_call_output","call_id":"call_1","output":""}`},
		{"what commands wrote as a text", `{"type":"shell_call_output","call_id":"call_1","output":"a.txt"}`, `{"type":"function_call_output","call_id":"call_1","output":"a.txt"}`},
		{"what commands wrote as parts", `{"type":"shell_call_output","call_id":"call_1","output":[{"type":"input_text","text":"a.txt"}]}`,
			`{"type":"function_call_output","call_id":"call_1","output":[{"type":"input_text","text":"a.txt"}]}`},
		{"a patch", `{"id":"apc_1","type":"apply_patch_call","status":"completed","call_id":"call_1","operation":{"type":"update_file","diff":"@@\n-x\n+z\n","path":"a.txt"}}`,
			`{"type":"function_call","call_id":"call_1","name":"apply_patch","arguments":"{\"operation\":{\"type\":\"update_file\",\"path\":\"a.txt\",\"diff\":\"@@\\n-x\\n+z\\n\"}}"}`},
		{"a patch that failed", `{"type":"apply_patch_call_output","call_id":"call_1","status":"failed","output":"a.txt does not exist"}`,
			`{"type":"function_call_output","call_id":"call_1","output":"failed\na.txt does not exist"}`},
		{"a patch that said nothing", `{"type":"apply_patch_call_output","call_id":"call_1","status":"completed"}`, `{"type":"function_call_output","call_id":"call_1","output":"completed"}`},
		{"actions on a screen", `{"id":"cu_1","type":"computer_call","status":"completed","call_id":"call_1","actions":[{"type":"click","button":"left","x":0,"y":9},{"type":"tap","finger":2}],"pending_safety_checks":[{"id":"sc_1","code":"c","message":"m"}]}`,
			`{"type":"function_call","call_id":"call_1","name":"computer","arguments":"{\"actions\":[{\"type\":\"click\",\"x\":0,\"y\":9,\"button\":\"left\"},{\"type\":\"tap\",\"finger\":2}]}"}`},
		{"the preview's single action", `{"type":"computer_call","call_id":"call_1","action":{"type":"wait"}}`,
			`{"type":"function_call","call_id":"call_1","name":"computer","arguments":"{\"actions\":[{\"type\":\"wait\"}]}"}`},
		{"a screenshot", `{"type":"computer_call_output","call_id":"call_1","output":{"type":"computer_screenshot","image_url":"https://example.com/a.png","detail":"original"},"acknowledged_safety_checks":[{"id":"sc_1"}]}`,
			`{"type":"function_call_output","call_id":"call_1","output":[{"type":"input_image","image_url":"https://example.com/a.png","detail":"original"}]}`},
		{"a screenshot by its ID", `{"type":"computer_call_output","call_id":"call_1","output":{"type":"computer_screenshot","file_id":"file-1"}}`,
			`{"type":"function_call_output","call_id":"call_1","output":[{"type":"input_image","file_id":"file-1"}]}`},
		{"no screenshot", `{"type":"computer_call_output","call_id":"call_1","output":"The screen is off."}`, `{"type":"function_call_output","call_id":"call_1","output":"The screen is off."}`},
		{"a call of a function", `{"type":"function_call","call_id":"call_1","name":"shell","arguments":"{}"}`, ""},
		{"a run of code", `{"type":"code_interpreter_call","id":"ci_1","status":"completed","container_id":"cntr_1","code":"print(1)","outputs":[]}`, ""},
		{"a message", `{"type":"message","role":"user","content":"hi"}`, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			var item schemas.ResponsesMessage
			if err := schemas.Unmarshal([]byte(test.item), &item); err != nil {
				t.Fatal(err)
			}
			switch function, ok := CallAsFunction(&item); {
			case ok != (test.want != ""):
				t.Fatalf("a function is %v", ok)
			case ok:
				jsonEqual(t, function, test.want)
			}
		})
	}
}
