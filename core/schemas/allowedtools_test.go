package schemas

import (
	"testing"
)

// The narrowed list holds the tools that allowed_tools names, by name, server label or type, with the list's
// mode as the tool choice, and the caller's request stays as it was.
func TestAllowedToolsNarrowACopy(t *testing.T) {
	const chatTools = `[{"type":"function","function":{"name":"a"}},{"type":"function","function":{"name":"b"}},{"type":"custom","custom":{"name":"c"}}]`
	for _, test := range []struct{ allowed, tools, choice string }{
		{`{"mode":"required","tools":[{"type":"function","function":{"name":"b"}},{"type":"custom","custom":{"name":"c"}}]}`,
			`[{"type":"function","function":{"name":"b"}},{"type":"custom","custom":{"name":"c"}}]`, `"required"`},
		{`{"tools":[{"type":"function","function":{"name":"a"}}]}`, `[{"type":"function","function":{"name":"a"}}]`, `"auto"`},
		{`{"mode":"required","tools":[{"type":"function","function":{"name":"undeclared"}}]}`, `null`, `"none"`},
	} {
		written := `{"input":[],"params":{"tools":` + chatTools + `,"tool_choice":{"type":"allowed_tools","allowed_tools":` + test.allowed + `}}}`
		request := decodedAs[BifrostChatRequest](t, written)
		before := encodedJSON(t, request)
		narrowed := OnlyAllowedChatTools(request)
		if got := encodedJSON(t, narrowed.Params.Tools); got != test.tools {
			t.Errorf("%s leaves %s, want %s", test.allowed, got, test.tools)
		}
		if got := encodedJSON(t, narrowed.Params.ToolChoice); got != test.choice {
			t.Errorf("%s leaves the choice %s, want %s", test.allowed, got, test.choice)
		}
		if after := encodedJSON(t, request); after != before {
			t.Errorf("the caller's request changed to %s", after)
		}
	}

	const itemTools = `[{"type":"function","name":"a"},{"type":"namespace","name":"b"},{"type":"function","name":"b"},` +
		`{"type":"mcp","server_label":"docs","server_url":"https://a.example"},{"type":"mcp","server_label":"wiki","server_url":"https://b.example"},` +
		`{"type":"web_search"}]`
	for _, test := range []struct{ allowed, tools, choice string }{
		{`"mode":"auto","tools":[{"type":"function","name":"b"},{"type":"mcp","server_label":"wiki"}]`,
			`["function b","mcp wiki"]`, `"auto"`},
		{`"tools":[{"type":"web_search_2025_08_26"}]`, `["web_search "]`, `"auto"`},
		{`"mode":"required","tools":[]`, `null`, `"none"`},
	} {
		written := `{"input":[],"params":{"tools":` + itemTools + `,"tool_choice":{"type":"allowed_tools",` + test.allowed + `}}}`
		request := decodedAs[BifrostResponsesRequest](t, written)
		before := encodedJSON(t, request)
		narrowed := OnlyAllowedResponsesTools(request)
		var kept []string
		for _, tool := range narrowed.Params.Tools {
			name := ""
			if tool.Name != nil {
				name = *tool.Name
			} else if tool.ResponsesToolMCP != nil {
				name = tool.ResponsesToolMCP.ServerLabel
			}
			kept = append(kept, string(tool.Type)+" "+name)
		}
		if got := encodedJSON(t, kept); got != test.tools {
			t.Errorf("%s leaves %s, want %s", test.allowed, got, test.tools)
		}
		if got := encodedJSON(t, narrowed.Params.ToolChoice); got != test.choice {
			t.Errorf("%s leaves the choice %s, want %s", test.allowed, got, test.choice)
		}
		if after := encodedJSON(t, request); after != before {
			t.Errorf("the caller's request changed to %s", after)
		}
	}
	for _, choice := range []string{``, `,"tool_choice":"auto"`, `,"tool_choice":{"type":"function","function":{"name":"a"}}`} {
		request := decodedAs[BifrostChatRequest](t, `{"input":[],"params":{"tools":`+chatTools+choice+`}}`)
		if OnlyAllowedChatTools(request) != request {
			t.Errorf("a request without a list was copied: %s", choice)
		}
	}
}

func decodedAs[T any](t *testing.T, written string) *T {
	t.Helper()
	value := new(T)
	if err := Unmarshal([]byte(written), value); err != nil {
		t.Fatal(err)
	}
	return value
}

func encodedJSON(t *testing.T, value any) string {
	t.Helper()
	encoded, err := MarshalSorted(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}
