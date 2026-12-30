package bridge

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

// TestApplyToolChanges gives a model the tools that hold at the end of the conversation, with a line of text in the
// place of each change, and leaves what the next attempt of the request reads as it was.
func TestApplyToolChanges(t *testing.T) {
	const (
		user    = `{"type":"message","role":"user","content":"Go on."}`
		clock   = `{"type":"function","name":"get_time","parameters":{"type":"object","properties":{}}}`
		waiting = `{"type":"function","name":"lookup","defer_loading":true,"parameters":{"type":"object","properties":{}}}`
		lookup  = `{"type":"function","name":"lookup","parameters":{"type":"object","properties":{}}}`
		search  = `{"type":"web_search","name":"web_search"}`
		orders  = `{"type":"function","name":"count_orders","description":"Counts.","parameters":{"type":"object","properties":{}}}`
		newer   = `{"type":"function","name":"get_time","description":"The time.","parameters":{"type":"object","properties":{}}}`
	)
	system := func(blocks string) string { return `{"type":"message","role":"system","content":[` + blocks + `]}` }
	change := func(kind, name string) string {
		return `{"type":"` + kind + `","tool":{"type":"tool_reference","name":"` + name + `"}}`
	}
	define := func(tool string) string {
		return `{"type":"tool_addition","tool":{"type":"tool_definition","definition":` + tool + `}}`
	}
	text := func(text string) string { return `{"type":"input_text","text":"` + text + `"}` }
	const now, gone = "Tool now available: ", "Tool no longer available: "
	for _, test := range []struct {
		name, tools, input string
		searched           bool
		wantTools, want    string
	}{
		{"nothing changes", clock, user, false, clock, user},
		{"no tools", ``, user, false, ``, user},
		{"a tool is offered", clock + `,` + waiting, user + `,` + system(text("A server connected.")+`,`+change("tool_addition", "lookup")), false,
			clock + `,` + lookup, user + `,` + system(text("A server connected.")+`,`+text(now+"lookup"))},
		{"a tool is withdrawn", clock + `,` + lookup, system(change("tool_removal", "lookup")) + `,` + user, false, clock, system(text(gone+"lookup")) + `,` + user},
		{"a hosted tool is withdrawn", clock + `,` + search, system(change("tool_removal", "web_search")), false, clock, system(text(gone + "web_search"))},
		{"a tool comes back", clock + `,` + waiting,
			system(change("tool_addition", "lookup")) + `,` + system(change("tool_removal", "lookup")+`,`+change("tool_addition", "lookup")), false,
			clock + `,` + lookup, system(text(now+"lookup")) + `,` + system(text(gone+"lookup")+`,`+text(now+"lookup"))},
		{"a tool is defined", clock, system(define(orders)), false, clock + `,` + orders, system(text(now + "count_orders"))},
		{"tools are defined where none were", ``, system(define(orders) + `,` + define(lookup)), false, orders + `,` + lookup, system(text(now+"count_orders") + `,` + text(now+"lookup"))},
		{"a defined tool is withdrawn", clock, system(define(orders)) + `,` + system(change("tool_removal", "count_orders")), false,
			clock, system(text(now+"count_orders")) + `,` + system(text(gone+"count_orders"))},
		{"a defined tool comes back by its name", clock, system(define(orders)+`,`+change("tool_removal", "count_orders")) + `,` + system(change("tool_addition", "count_orders")), false,
			clock + `,` + orders, system(text(now+"count_orders")+`,`+text(gone+"count_orders")) + `,` + system(text(now+"count_orders"))},
		{"a tool is defined anew", clock + `,` + lookup, system(define(newer)), false, newer + `,` + lookup, system(text(now + "get_time"))},
		{"a tool that no message offers", clock + `,` + waiting, user, false, clock, user},
		{"a tool that a search finds", clock + `,` + waiting, user, true, clock + `,` + waiting, user},
		{"a tool that a search finds, after its withdrawal", clock + `,` + waiting, system(change("tool_removal", "lookup")), true, clock, system(text(gone + "lookup"))},
		{"a name that the request does not know", clock, system(change("tool_removal", "missing")), false, clock, system(text(gone + "missing"))},
		{"a breakpoint of the prompt cache", clock, system(`{"type":"tool_removal","tool":{"type":"tool_reference","name":"missing"},"cache_control":{"type":"ephemeral"}}`), false,
			clock, system(`{"type":"input_text","text":"` + gone + `missing","cache_control":{"type":"ephemeral"}}`)},
	} {
		t.Run(test.name, func(t *testing.T) {
			tools, input := decodeTools(t, test.tools), decodeInput(t, test.input)
			params := schemas.ResponsesParameters{Tools: tools}
			got := ApplyToolChanges(&params, input, test.searched)
			for what, pair := range map[string][2]any{
				"tools":                   {params.Tools, decodeTools(t, test.wantTools)},
				"input":                   {got, decodeInput(t, test.want)},
				"tools of a next attempt": {tools, decodeTools(t, test.tools)},
				"input of a next attempt": {input, decodeInput(t, test.input)},
			} {
				if got, want := decoded(t, pair[0]), decoded(t, pair[1]); !reflect.DeepEqual(got, want) {
					t.Errorf("%s: %v, want %v", what, got, want)
				}
			}
		})
	}

	// OpenAI refuses a choice between no tools.
	withdrawn := system(change("tool_removal", "get_time"))
	for choice, want := range map[string]string{`"auto"`: `null`, `"none"`: `null`, `"required"`: `"required"`, `{"type":"function","name":"get_time"}`: `{"type":"function","name":"get_time"}`} {
		params := schemas.ResponsesParameters{Tools: decodeTools(t, clock), ToolChoice: new(schemas.ResponsesToolChoice), ParallelToolCalls: new(false)}
		if err := schemas.Unmarshal([]byte(choice), params.ToolChoice); err != nil {
			t.Fatal(err)
		}
		ApplyToolChanges(&params, decodeInput(t, withdrawn), false)
		jsonEqual(t, params.ToolChoice, want)
		if len(params.Tools) > 0 || params.ParallelToolCalls != nil {
			t.Errorf("tool_choice %s without a tool: tools %v, parallel_tool_calls %v", choice, params.Tools, params.ParallelToolCalls)
		}
	}
}

func decodeTools(t *testing.T, list string) (tools []schemas.ResponsesTool) {
	t.Helper()
	if err := schemas.Unmarshal([]byte("["+list+"]"), &tools); err != nil {
		t.Fatal(err)
	}
	if len(tools) == 0 {
		return nil
	}
	return tools
}

func decodeInput(t *testing.T, list string) (input []schemas.ResponsesMessage) {
	t.Helper()
	if err := json.Unmarshal([]byte("["+list+"]"), &input); err != nil {
		t.Fatal(err)
	}
	return input
}
