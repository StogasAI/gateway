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
	const listedTool = `{"name":"look_up","title":"Look up","input_schema":{"type":"object","required":["name"],"properties":{"name":{"type":"string"},"account":{"type":"integer","maximum":9223372036854775807}}},"annotations":{"readOnlyHint":true,"destructiveHint":false}}`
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
		{"a large number among the attributes of a file search result", item, `{"type":"file_search_call","id":"fs_1","queries":["a"],"results":[{"file_id":"f","attributes":{"account":9007199254740993,"year":2026.5}}]}`,
			map[string]string{"results.0.attributes.account": `9007199254740993`, "results.0.attributes.year": `2026.5`}},
		{"large numbers in the filters of a file search", tool, `{"type":"file_search","vector_store_ids":["vs_1"],"filters":{"type":"or","filters":[{"type":"eq","key":"account","value":9007199254740993},{"type":"in","key":"account","value":["a",9007199254740993]}]}}`,
			map[string]string{"filters.filters.0.value": `9007199254740993`, "filters.filters.1.value": `["a",9007199254740993]`}},
		{"the tools of an MCP server", item, `{"type":"mcp_list_tools","id":"mcpl_1","server_label":"a","tools":[` + listedTool + `]}`, map[string]string{"tools.0": listedTool}},
		{"the pinned tools of an MCP server", tool, `{"type":"mcp","server_label":"a","pinned_tools":[` + listedTool + `]}`, map[string]string{"pinned_tools.0": listedTool}},
		{"an effort update", item, `{"type":"configuration_update","reasoning":{"effort":"none"}}`, map[string]string{"reasoning.effort": `"none"`}},
		{"a pinned search version", tool, `{"type":"web_search_2025_08_26"}`, map[string]string{"type": `"web_search_2025_08_26"`}},
		{"a pinned preview version", tool, `{"type":"web_search_preview_2025_03_11"}`, map[string]string{"type": `"web_search_preview_2025_03_11"`}},
		{"a search without a version", tool, `{"type":"web_search"}`, map[string]string{"type": `"web_search"`}},
		{"an MCP server whose filters name no tool", tool, `{"type":"mcp","server_label":"a","allowed_tools":{"tool_names":[]},"require_approval":{"never":{"tool_names":[],"read_only":true}}}`,
			map[string]string{"allowed_tools.tool_names": `[]`, "require_approval.never.tool_names": `[]`, "require_approval.never.read_only": `true`}},
		{"an MCP server whose filters leave the names out", tool, `{"type":"mcp","server_label":"a","allowed_tools":{"read_only":true}}`,
			map[string]string{"allowed_tools.tool_names": ``, "allowed_tools.read_only": `true`}},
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

// Azure states what its content filters found in the input and the output of a Responses reply, as it does on Chat
// Completions, and null before it has looked. OpenAI states why the prompt cache held no more of a prompt than it did.
func TestWhatAProviderStatesOfAResponsesReplySurvives(t *testing.T) {
	const bare = `{"id":"resp_1","object":"response","output":[]}`
	for field, values := range map[string][]string{
		"content_filters":          {`[{"blocked":false,"source_type":"prompt","content_filter_results":{"jailbreak":{"detected":false}}}]`, `null`},
		"prompt_cache_diagnostics": {`{"type":"cache_miss","reason":"tools_changed","cache_missed_tokens":1869,"comparison_reusable_tokens":1869}`, `null`},
	} {
		for _, value := range values {
			reply := decodedAs[BifrostResponsesResponse](t, `{"id":"resp_1","object":"response","output":[],"`+field+`":`+value+`}`)
			if got := gjson.Get(encodedJSON(t, reply.WithDefaults()), field).Raw; got != value {
				t.Errorf("%s %s came out as %s", field, value, got)
			}
		}
		if got := encodedJSON(t, decodedAs[BifrostResponsesResponse](t, bare)); gjson.Get(got, field).Exists() {
			t.Errorf("a reply without %s came out as %s", field, got)
		}
	}
}

// OpenAI names each reasoning item that it kept from the model, and Anthropic the place of a thinking block.
func TestInputTransformationsKeepEachProvidersForm(t *testing.T) {
	const transformed = `[{"type":"reasoning","reason":"model_mismatch","action":"removed","id":"rs_1"},{"type":"thinking","path":"messages.1.content.0","reason":"prefix_mismatch"}]`
	reply := decodedAs[BifrostResponsesResponse](t, `{"id":"resp_1","object":"response","output":[],"input_transformations":`+transformed+`}`)
	if got := gjson.Get(encodedJSON(t, reply), "input_transformations").Raw; got != transformed {
		t.Errorf("%s came out as %s", transformed, got)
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
