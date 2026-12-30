package bridge

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

// TestToolReferencesAsText names the tools that a result loaded, and leaves the input that it shares as it was.
func TestToolReferencesAsText(t *testing.T) {
	const call = `{"type":"function_call","call_id":"call_1","name":"ToolSearch","arguments":"{}"}`
	output := func(blocks string) string {
		return `{"type":"function_call_output","call_id":"call_1","output":[` + blocks + `]}`
	}
	const text, reference = `{"type":"input_text","text":"Found."}`, `{"type":"tool_reference","tool_name":"get_weather","cache_control":{"type":"ephemeral"}}`
	for sent, want := range map[string]string{
		call + "," + output(text+","+reference): call + "," + output(text+`,{"type":"input_text","text":"Loaded tool: get_weather","cache_control":{"type":"ephemeral"}}`),
		call + "," + output(text):               call + "," + output(text),
		`{"role":"user","content":"hi"}`:        `{"role":"user","content":"hi"}`,
	} {
		var input []schemas.ResponsesMessage
		if err := json.Unmarshal([]byte("["+sent+"]"), &input); err != nil {
			t.Fatal(err)
		}
		jsonEqual(t, ToolReferencesAsText(input), "["+want+"]")
		jsonEqual(t, input, "["+sent+"]")
	}
}

// TestWithLoadedTools declares the tools that the client's own searches loaded, once each, at once or as deferred ones,
// and leaves what the request declares itself as it is.
func TestWithLoadedTools(t *testing.T) {
	const (
		weather = `{"type":"function","name":"get_weather","description":"The weather.","parameters":{"type":"object","properties":{"city":{"type":"string"}}}}`
		note    = `{"type":"custom","name":"note","format":{"type":"text"}}`
	)
	output := func(tools string) string {
		return `{"type":"tool_search_output","call_id":"call_1","execution":"client","status":"completed","tools":` + tools + `}`
	}
	crm := func(members string) string {
		return `{"type":"namespace","name":"crm","description":"CRM.","tools":[` + members + `]}`
	}
	const (
		find = `{"type":"function","name":"find","parameters":{"type":"object","properties":{}}}`
		edit = `{"type":"function","name":"edit","parameters":{"type":"object","properties":{}}}`
	)
	// deferred is a tool that a search finds.
	deferred := func(tool string) string { return tool[:len(tool)-1] + `,"defer_loading":true}` }
	for _, test := range []struct{ name, tools, input, atOnce, waiting string }{
		{"no search", weather, `{"role":"user","content":"hi"}`, weather, weather},
		{"a function", ``, output(`[` + deferred(weather) + `]`), weather, deferred(weather)},
		{"a function without a mark", ``, output(`[` + weather + `]`), weather, deferred(weather)},
		{"a custom tool beside a declared one", weather, output(`[` + note + `]`), weather + `,` + note, weather + `,` + deferred(note)},
		{"a tool that the request declares", weather, output(`[{"type":"function","name":"get_weather","description":"Another."}]`), weather, weather},
		{"a tool that the request defers itself", deferred(weather), output(`[` + weather + `]`), deferred(weather), deferred(weather)},
		{"a tool of two searches", ``, output(`[`+deferred(weather)+`]`) + `,` + output(`[`+deferred(weather)+`,`+deferred(note)+`]`),
			weather + `,` + note, deferred(weather) + `,` + deferred(note)},
		{"a namespace", ``, output(`[` + crm(deferred(find)) + `]`), crm(find), crm(deferred(find))},
		{"members of one namespace from two searches", ``, output(`[`+crm(deferred(find))+`]`) + `,` + output(`[`+crm(deferred(find)+`,`+deferred(edit))+`]`),
			crm(find + `,` + edit), crm(deferred(find) + `,` + deferred(edit))},
		{"a member that joins a declared namespace", crm(find), output(`[` + crm(deferred(edit)) + `]`), crm(find + `,` + edit), crm(find + `,` + deferred(edit))},
		{"a namespace that holds nothing new", crm(find), output(`[` + crm(deferred(find)) + `]`), crm(find), crm(find)},
		{"one name in a namespace and outside", find, output(`[` + crm(deferred(find)) + `]`), find + `,` + crm(find), find + `,` + crm(deferred(find))},
		{"the default namespace", weather, output(`[{"type":"namespace","name":"functions","description":"","tools":[` + weather + `]}]`), weather, weather},
		{"the schema of an output", ``, output(`[{"type":"function","name":"get_weather","description":"The weather.","output_schema":{"type":"object"},"parameters":{"type":"object","properties":{"city":{"type":"string"}}}}]`),
			weather, deferred(weather)},
		{"a search that found nothing", weather, output(`[]`), weather, weather},
		{"a search of the provider", weather, `{"type":"tool_search_output","call_id":null,"execution":"server","status":"completed","tools":[` + note + `]}`, weather, weather},
	} {
		var tools []schemas.ResponsesTool
		var input []schemas.ResponsesMessage
		if err := schemas.Unmarshal([]byte("["+test.tools+"]"), &tools); err != nil {
			t.Fatal(err)
		}
		if err := schemas.Unmarshal([]byte("["+test.input+"]"), &input); err != nil {
			t.Fatal(err)
		}
		for _, form := range []struct {
			deferred bool
			want     string
		}{{false, test.atOnce}, {true, test.waiting}} {
			loaded, err := WithLoadedTools(tools, input, form.deferred)
			if err != nil {
				t.Fatalf("%s: %v", test.name, err)
			}
			if got, want := decoded(t, loaded), decoded(t, json.RawMessage("["+form.want+"]")); !reflect.DeepEqual(got, want) {
				t.Errorf("%s, deferred %t: got %v, want %v", test.name, form.deferred, got, want)
			}
			// The next attempt of a request goes to another deployment with the tools that the client sent.
			if got, want := decoded(t, tools), decoded(t, json.RawMessage("["+test.tools+"]")); !reflect.DeepEqual(got, want) {
				t.Errorf("%s: the client's own tools became %v", test.name, got)
			}
		}
	}

	unread := schemas.ResponsesMessage{
		Type:                  schemas.Ptr(schemas.ResponsesMessageTypeToolSearchOutput),
		ToolSearchOutputTools: json.RawMessage(`{"type":"function"}`),
	}
	unread.ResponsesToolMessage = &schemas.ResponsesToolMessage{Execution: schemas.Ptr("client")}
	if _, err := WithLoadedTools(nil, []schemas.ResponsesMessage{unread}, false); err == nil {
		t.Error("tools that do not decode go on without a word")
	}
}

// decoded is a value as its JSON reads.
func decoded(t *testing.T, value any) any {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var result any
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	return result
}
