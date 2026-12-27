package schemas

import (
	"testing"

	"github.com/tidwall/gjson"
)

// What a client writes in these forms of OpenAI's survives decoding and encoding, in any order of its names.
func TestOpenAIFieldsSurvive(t *testing.T) {
	item := func(written string) string { return encodedJSON(t, decodedAs[ResponsesMessage](t, written)) }
	tool := func(written string) string { return encodedJSON(t, decodedAs[ResponsesTool](t, written)) }
	text := func(written string) string { return encodedJSON(t, decodedAs[ResponsesTextConfig](t, written)) }
	choice := func(written string) string { return encodedJSON(t, decodedAs[ChatToolChoice](t, written)) }
	for _, test := range []struct {
		name   string
		encode func(string) string
		sent   string
		kept   map[string]string
	}{
		{"a new action of a computer call", item, `{"type":"computer_call","call_id":"c1","action":{"type":"pinch","scale":0.5,"fingers":[1,2]}}`,
			map[string]string{"action.type": `"pinch"`, "action.scale": `0.5`, "action.fingers": `[1,2]`}},
		{"a known action of a computer call", item, `{"type":"computer_call","call_id":"c1","action":{"type":"click","x":0,"y":3,"button":"left"}}`,
			map[string]string{"action.type": `"click"`, "action.x": `0`, "action.y": `3`}},
		{"a new action of a web search", item, `{"type":"web_search_call","id":"ws_1","action":{"type":"summarize","pages":3}}`,
			map[string]string{"action.type": `"summarize"`, "action.pages": `3`}},
		{"the store of a file search result", item, `{"type":"file_search_call","id":"fs_1","queries":["a"],"results":[{"file_id":"f","vector_store_id":"vs_1","score":0}]}`,
			map[string]string{"results.0.vector_store_id": `"vs_1"`, "results.0.score": `0`}},
		{"an effort update", item, `{"type":"configuration_update","reasoning":{"effort":"none"}}`, map[string]string{"reasoning.effort": `"none"`}},
		{"a pinned search version", tool, `{"type":"web_search_2025_08_26"}`, map[string]string{"type": `"web_search_2025_08_26"`}},
		{"a pinned preview version", tool, `{"type":"web_search_preview_2025_03_11"}`, map[string]string{"type": `"web_search_preview_2025_03_11"`}},
		{"a search without a version", tool, `{"type":"web_search"}`, map[string]string{"type": `"web_search"`}},
		{"a function without strict", tool, `{"type":"function","name":"f","parameters":{"type":"object"}}`, map[string]string{"strict": ``}},
		{"a function whose strict is null", tool, `{"type":"function","name":"f","strict":null}`, map[string]string{"strict": `false`}},
		{"a function that is strict", tool, `{"type":"function","name":"f","strict":true}`, map[string]string{"strict": `true`}},
		{"a format without strict", text, `{"format":{"type":"json_schema","name":"a","schema":{"type":"object"}}}`, map[string]string{"format.strict": ``}},
		{"a format whose strict is null", text, `{"format":{"type":"json_schema","name":"a","schema":{"type":"object"},"strict":null}}`,
			map[string]string{"format.strict": `false`}},
		{"an empty schema", text, `{"format":{"type":"json_schema","name":"a","schema":{}}}`, map[string]string{"format.schema": `{}`}},
		{"a list of allowed tools without a mode", choice, `{"type":"allowed_tools","allowed_tools":{"tools":[{"type":"function","function":{"name":"a"}}]}}`,
			map[string]string{"allowed_tools.mode": ``, "allowed_tools.tools.0.function.name": `"a"`}},
	} {
		encoded := test.encode(test.sent)
		for path, want := range test.kept {
			if got := gjson.Get(encoded, path).Raw; got != want {
				t.Errorf("%s: %s = %q, want %q in %s", test.name, path, got, want, encoded)
			}
		}
	}
}

func TestUpdatedEffort(t *testing.T) {
	for written, want := range map[string]string{
		`{"type":"configuration_update","reasoning":{"effort":"high"}}`:     "high",
		`{"type":"configuration_update","reasoning":{"summary":"concise"}}`: "",
		`{"role":"user","content":"Hi."}`:                                   "",
	} {
		if got := decodedAs[ResponsesMessage](t, written).UpdatedEffort(); got != want {
			t.Errorf("%s sets %q, want %q", written, got, want)
		}
	}
}
