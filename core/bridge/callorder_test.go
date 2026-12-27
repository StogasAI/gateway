package bridge

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

// callOrderItems reads items in short: "call a" and "result a" for a function, "custom a" and "output a" for a
// custom tool, "effort" for Claude's change of the effort, "reasoning", "search" for a hosted tool's call, and
// "user 1", "system 1" or "assistant 1" for a message of the role.
func callOrderItems(t *testing.T, short string) []schemas.ResponsesMessage {
	t.Helper()
	var items []schemas.ResponsesMessage
	for _, entry := range strings.Split(short, ", ") {
		kind, name, _ := strings.Cut(entry, " ")
		source := map[string]string{
			"call":      `{"type":"function_call","call_id":%q,"name":"open","arguments":"{}"}`,
			"result":    `{"type":"function_call_output","call_id":%q,"output":"done"}`,
			"custom":    `{"type":"custom_tool_call","call_id":%q,"name":"run","input":"ls"}`,
			"output":    `{"type":"custom_tool_call_output","call_id":%q,"output":"done"}`,
			"reasoning": `{"type":"reasoning","id":%q,"summary":[]}`,
			"search":    `{"type":"web_search_call","id":%q,"status":"completed"}`,
			"effort":    `{"role":"system","content":[],"output_config":{"effort":"low"}%.0s}`,
		}[kind]
		if source == "" {
			source = `{"role":"` + kind + `","content":%q}`
		}
		var item schemas.ResponsesMessage
		if err := json.Unmarshal([]byte(fmt.Sprintf(source, name)), &item); err != nil {
			t.Fatalf("%s: %v", entry, err)
		}
		items = append(items, item)
	}
	return items
}

// TestResultsGoBehindTheirCalls puts the results of each turn's calls right behind the turn, in the order of the
// input, and what stood between behind them. No item is lost.
func TestResultsGoBehindTheirCalls(t *testing.T) {
	for _, test := range []struct{ name, input, want string }{
		{"no call", "user 1, assistant 1, user 2", "user 1, assistant 1, user 2"},
		{"a result behind its call", "user 1, call a, result a, user 2", "user 1, call a, result a, user 2"},
		{"results in another order than their calls", "call a, call b, result b, result a", "call a, call b, result b, result a"},
		{"what belongs to the turn", "reasoning 1, call a, assistant 1, search 1, call b, result a, result b", "reasoning 1, call a, assistant 1, search 1, call b, result a, result b"},
		{"a message before the result", "call a, user 1, result a", "call a, result a, user 1"},
		{"an instruction before the result", "call a, system 1, result a, assistant 1", "call a, result a, system 1, assistant 1"},
		{"a message between results", "call a, call b, result a, user 1, result b, user 2", "call a, call b, result a, result b, user 1, user 2"},
		{"messages before and between results", "call a, call b, user 1, result a, system 1, result b", "call a, call b, result a, result b, user 1, system 1"},
		{"a result before its call", "user 1, result a, call a, user 2", "user 1, call a, result a, user 2"},
		{"a result before a turn of two calls", "result b, call a, call b, result a", "call a, call b, result b, result a"},
		{"all results first", "result a, result b, user 1, call a, call b", "user 1, call a, call b, result a, result b"},
		{"a call between a message and the results", "call a, user 1, call b, result a, result b", "call a, result a, user 1, call b, result b"},
		{"a call behind a message whose result comes first", "call a, user 1, call b, result b, result a", "call a, result a, user 1, call b, result b"},
		{"several steps", "call a, user 1, result a, call b, user 2, result b, user 3", "call a, result a, user 1, call b, result b, user 2, user 3"},
		{"an ID again", "call a, user 1, result a, call a, user 2, result a", "call a, result a, user 1, call a, result a, user 2"},
		{"an ID again beside a waiting call", "call a, call b, result a, call a, result a, result b, call a, result a", "call a, call b, result a, result b, call a, result a, call a, result a"},
		{"a step before a waiting result", "call a, call b, result a, call c, user 1, result c, result b, call d, result d", "call a, call b, result a, result b, call c, result c, user 1, call d, result d"},
		{"the model's words between two calls", "call a, assistant 1, call b, user 1, result b, result a", "call a, assistant 1, call b, result b, result a, user 1"},
		{"the model's words behind a message", "call a, user 1, assistant 1, result a, user 2", "call a, result a, user 1, assistant 1, user 2"},
		{"custom tools", "custom a, call b, user 1, output a, result b", "custom a, call b, output a, result b, user 1"},
		{"a change of the effort", "call a, effort, result a, effort, user 1", "call a, effort, result a, effort, user 1"},
		{"a change of the effort behind a message", "call a, user 1, effort, result a", "call a, result a, user 1, effort"},
		{"a change of the effort between two results", "call a, call b, result a, effort, result b", "call a, call b, result a, effort, result b"},
		{"the model's words between two results", "call a, call b, result a, assistant 1, result b", "call a, call b, result a, result b, assistant 1"},
		{"a turn behind a message before its results", "call a, user 1, call b, result a, result b", "call a, result a, user 1, call b, result b"},
		// The provider says what is wrong with these, and gets every item.
		{"a result of no call", "user 1, result a, user 2, call b, result b", "user 1, result a, user 2, call b, result b"},
		{"a call without its result", "call a, user 1, assistant 1", "call a, user 1, assistant 1"},
		{"a call without its result beside another", "call a, call b, user 1, result b, user 2", "call a, call b, result b, user 1, user 2"},
		{"a result too many", "call a, user 1, result a, result a, user 2", "call a, result a, user 1, result a, user 2"},
		{"two calls with one ID", "call a, call a, user 1, result a, result a", "call a, call a, result a, result a, user 1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := ResultsBehindCalls(callOrderItems(t, test.input))
			if want := callOrderItems(t, test.want); !reflect.DeepEqual(got, want) {
				sent, _ := json.Marshal(got)
				t.Errorf("%s became %s, want %s", test.input, sent, test.want)
			}
		})
	}
}

// TestAnUnaskedOutputGetsACall puts a call of its function before each output that answers none, under an ID
// that no call of the client has and that stays the same while the conversation grows.
func TestAnUnaskedOutputGetsACall(t *testing.T) {
	const (
		hello = `{"role":"user","content":"Hello."}`
		news  = `{"type":"function_call_output","id":"fco_1","status":"completed","name":"check_inbox","namespace":"mail","output":"New mail."}`
	)
	made := func(id string) string {
		return `{"type":"function_call","call_id":"` + id + `","name":"check_inbox","namespace":"mail","arguments":"{}"},` +
			`{"type":"function_call_output","id":"fco_1","status":"completed","call_id":"` + id + `","output":"New mail."}`
	}
	const client = `{"type":"function_call","call_id":"output_1","name":"open","arguments":"{}"},{"type":"function_call_output","call_id":"output_1","output":"done"}`
	for _, test := range []struct{ name, input, want string }{
		{"alone", news, made("output_1")},
		{"between messages", hello + "," + news + "," + hello, hello + "," + made("output_1") + "," + hello},
		{"several", news + "," + hello + "," + news, made("output_1") + "," + hello + "," + made("output_2")},
		{"an ID that the client uses", news + "," + client, made("output_2") + "," + client},
	} {
		t.Run(test.name, func(t *testing.T) {
			var input, want []schemas.ResponsesMessage
			for text, items := range map[string]*[]schemas.ResponsesMessage{test.input: &input, test.want: &want} {
				if err := json.Unmarshal([]byte("["+text+"]"), items); err != nil {
					t.Fatal(err)
				}
			}
			for range 2 { // The next deployment that a request tries gets the same.
				if got := CallsForOutputs(input); !reflect.DeepEqual(got, want) {
					sent, _ := json.Marshal(got)
					t.Errorf("sent %s, want [%s]", sent, test.want)
				}
			}
		})
	}
	input := callOrderItems(t, "user 1, call a, result a")
	if got := CallsForOutputs(input); &got[0] != &input[0] || len(got) != len(input) {
		t.Error("an input without such an output was copied")
	}
}
