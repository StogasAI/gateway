package bridge

import (
	"reflect"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

// TestWrittenBlocksAsText gives another model the blocks that only Claude's API has as text, in a message and in a
// result, and leaves the input that it shares as it was.
func TestWrittenBlocksAsText(t *testing.T) {
	const passage = `{"type":"search_result","source":"https://example.com/notes","title":"Notes","content":[{"type":"text","text":"It \"rains\"."},{"type":"text","text":"Often."}],"citations":{"enabled":true},"cache_control":{"type":"ephemeral"}}`
	const state = `{"type":"browser_state","tabs":[{"tab_id":"tab_1","title":"The report"}]}`
	const mark = `"cache_control":{"type":"ephemeral"}`
	for sent, want := range map[string]string{
		`{"role":"user","content":[{"type":"as_written","as_written":` + passage + `,` + mark + `},{"type":"input_text","text":"Why?"}]}`:                       `{"role":"user","content":[{"type":"input_text","text":"Title: Notes\nSource: https://example.com/notes\nIt \"rains\".\nOften.",` + mark + `},{"type":"input_text","text":"Why?"}]}`,
		`{"role":"user","content":[{"type":"as_written","as_written":{"type":"search_result","source":"notes/1","content":[]}}]}`:                               `{"role":"user","content":[{"type":"input_text","text":"Source: notes/1"}]}`,
		`{"type":"function_call_output","call_id":"call_1","output":[{"type":"input_text","text":"Opened."},{"type":"as_written","as_written":` + state + `}]}`: `{"type":"function_call_output","call_id":"call_1","output":[{"type":"input_text","text":"Opened."},{"type":"input_text","text":"{\"type\":\"browser_state\",\"tabs\":[{\"tab_id\":\"tab_1\",\"title\":\"The report\"}]}"}]}`,
		`{"role":"user","content":"hi"}`:                                                  `{"role":"user","content":"hi"}`,
		`{"type":"function_call_output","call_id":"call_2","output":"Sunny."}`:            `{"type":"function_call_output","call_id":"call_2","output":"Sunny."}`,
		`{"type":"function_call","call_id":"call_2","name":"get_weather","arguments":""}`: `{"type":"function_call","call_id":"call_2","name":"get_weather","arguments":""}`,
	} {
		read := func() []schemas.ResponsesMessage {
			var input []schemas.ResponsesMessage
			if err := schemas.Unmarshal([]byte("["+sent+"]"), &input); err != nil {
				t.Fatal(err)
			}
			return input
		}
		shared := read()
		jsonEqual(t, WrittenBlocksAsText(shared), "["+want+"]")
		if !reflect.DeepEqual(shared, read()) {
			t.Errorf("the shared input changed: %s", sent)
		}
	}
}
