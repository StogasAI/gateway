package catalog

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// TestAnUnknownFieldIsLeftOutAndNamed puts a field that no API has into every object of every request of
// testdata/request_fields.json, one at a time, and those requests hold every object that the gateway knows. The
// request goes on as if the client had not sent the field, and the field has a name. It is refused only where the
// request allows others to do something for it, and stays only in JSON that belongs to the client or to the reply
// that it sends back.
func TestAnUnknownFieldIsLeftOutAndNamed(t *testing.T) {
	// Each list holds the starts of places, which name the type or the role of each object on their way. One with a $
	// is a whole place.
	refused := map[string][]string{
		"/v1/chat/completions": {"web_search_options"},
		"/v1/responses": {
			"tools<code_interpreter>", "tools<enterprise_web_search>", "tools<file_search>", "tools<google_maps>", "tools<image_generation>",
			"tools<mcp>", "tools<shell>", "tools<vertex_ai_search>", "tools<web_fetch", "tools<web_search",
		},
		"/v1/messages": {"mcp_servers", "tools<mcp_toolset>", "tools<web_fetch_", "tools<web_search_",
			"tools<browser_toolset_20260801>.configs", "tools<computer_toolset_20260801>.configs"},
	}
	kept := map[string][]string{
		"/v1/chat/completions": {"logit_bias", "metadata", "response_format<json_schema>.json_schema.schema", "tools<function>.function.parameters"},
		"/v1/responses": {
			"client_metadata", "metadata", "text.format<json_schema>.schema", "input<configuration_update>.text.format<json_schema>.schema",
			"tools<function>.parameters", "tools<function>.output_schema", "tools<namespace>.tools<function>.parameters", "tools<tool_search>.parameters", "tools<mcp>.headers",
			"input<tool_search_output>.tools<function>.parameters", "input<tool_search_output>.tools<function>.output_schema",
			"input<tool_search_output>.tools<namespace>.tools<function>.parameters", "input<tool_search_output>.tools<namespace>.tools<function>.output_schema",
			"input<file_search_call>.results.attributes", "input<function_call_output>.output$", "input<image_generation_call>",
			"input<mcp_call>.error<mcp_tool_execution_error>.content", "input<mcp_list_tools>.tools", "input<tool_search_call>.arguments",
		},
		"/v1/messages": {
			"messages<assistant>.content<mcp_tool_listing>.tools.annotations", "messages<assistant>.content<mcp_tool_listing>.tools.input_schema",
			"messages<assistant>.content<mcp_tool_use>.input", "messages<assistant>.content<server_tool_use>.input", "messages<assistant>.content<tool_use>.input",
			"messages<system>.content<tool_addition>.tool<tool_definition>.definition<custom>.input_schema", "output_config.format<json_schema>.schema",
			"tools.input_schema", "tools<custom>.input_schema", "tools<custom>.input_examples", "tools<bash_20250124>.input_examples",
			"tools<text_editor_20250728>.input_examples", "tools<memory_20250818>.input_examples", "tools<mcp_toolset>.tools.input_schema", "tools<mcp_toolset>.tools.annotations",
			"safeguards<dangerous_tool_use>.classifier_context",
		},
	}
	data, err := os.ReadFile("../testdata/request_fields.json")
	if err != nil {
		t.Fatal(err)
	}
	var requests map[string]map[string]map[string]any
	if err := json.Unmarshal(data, &requests); err != nil {
		t.Fatal(err)
	}
	for api, named := range requests {
		used := map[string]bool{}
		starts := func(places []string, place string) bool {
			index := slices.IndexFunc(places, func(start string) bool { return strings.HasPrefix(place+"$", start) })
			if index >= 0 {
				used[places[index]] = true
			}
			return index >= 0
		}
		for name, request := range named {
			for _, object := range objectsOf(request) {
				changed := object.with("future_field", map[string]any{"limit": 1})
				raw := rawFieldsOf(t, changed)
				unknown, err := checkedFields(api, raw)
				switch {
				case starts(kept[api], object.place):
					if err != nil || unknown != nil || !reflect.DeepEqual(raw, rawFieldsOf(t, changed)) {
						t.Errorf("%s changes %s of %s: %v, %v", api, object.place, name, unknown, err)
					}
				case starts(refused[api], object.place):
					if err == nil || !strings.Contains(err.Error(), "future_field") {
						t.Errorf("%s takes a field in %s of %s: %v, %v", api, object.place, name, unknown, err)
					}
				default:
					if want := strings.TrimPrefix(object.path+".future_field", "."); err != nil || !slices.Equal(unknown, []string{want}) {
						t.Errorf("%s names %v for a field in %s of %s, want %s: %v", api, unknown, object.place, name, want, err)
					} else if !reflect.DeepEqual(raw, rawFieldsOf(t, request)) {
						t.Errorf("%s changes more than the field in %s of %s", api, object.place, name)
					}
				}
			}
		}
		for _, start := range slices.Concat(refused[api], kept[api]) {
			if !used[start] {
				t.Errorf("no request of %s holds %s", api, start)
			}
		}
	}
}

// TestWhatARecordHoldsOfUnknownFields covers the names that a request may go on without: each is a plain name, stands
// once however often a list repeats it, and a request holds few of them. A field that is null says nothing.
func TestWhatARecordHoldsOfUnknownFields(t *testing.T) {
	long := strings.Repeat("a", 64)
	many := make([]string, 16)
	for index := range many {
		many[index] = fmt.Sprintf(`"future_%02d":true`, index)
	}
	for name, test := range map[string]struct {
		body, refused string
		header, names []string
	}{
		"in every element of a list": {body: `"messages":[{"role":"user","content":[{"type":"text","text":"a","rank":1},{"type":"text","text":"b","rank":2}]},{"role":"user","content":"c","rank":3}]`,
			names: []string{"messages.content.rank", "messages.rank"}},
		"in an object that nobody knows": {body: `"future_field":{"limit":1,"other":[{"key":2}]}`, names: []string{"future_field"}},
		"null":                           {body: `"future_field":null`},
		"in a header and in the body":    {body: `"zeta":1,"alpha":true`, header: []string{"anthropic-beta.new-2026-12-27"}, names: []string{"alpha", "anthropic-beta.new-2026-12-27", "zeta"}},
		"as many as a record holds":      {body: strings.Join(many, ","), names: strings.Fields(strings.NewReplacer(`"`, "", ":true", "", ",", " ").Replace(strings.Join(many, ",")))},
		"one more":                       {body: strings.Join(append(slices.Clone(many), `"future_16":true`), ","), refused: "future_16"},
		"one more beside a header":       {body: strings.Join(many, ","), header: []string{"anthropic-beta.new"}, refused: "future_15"},
		"the longest name":               {body: `"` + long + `":1`, names: []string{long}},
		"a longer name":                  {body: `"` + long + `a":1`, refused: long + "a"},
		"the longest path":               {body: `"messages":[{"role":"user","content":[{"type":"text","text":"a","` + long[1:] + `":1}]}]`, names: []string{"messages.content." + long[1:]}},
		"a longer path":                  {body: `"messages":[{"role":"user","content":[{"type":"text","text":"a","` + long + `":1}]}]`, refused: "messages.content." + long},
		"a name with a space":            {body: `"what the user said":1`, refused: "what the user said"},
		"a name with a dot":              {body: `"reasoning.level":1`, refused: "reasoning.level"},
		"a name in another script":       {body: `"größe":1`, refused: "größe"},
		"an empty name":                  {body: `"":1`, refused: `'""'`},
	} {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(test.body, `"messages":`) {
				test.body += `,"messages":[{"role":"user","content":"hi"}]`
			}
			resolved, err := ResolveRequest(RequestInput{Method: "POST", Path: "/v1/chat/completions", Body: requestBody("deployment:openai-gpt-5.6-sol", test.body),
				UnknownFields: test.header, AvailableCredentials: map[string][]int{"openai": {0}}})
			if test.refused != "" {
				if err == nil || !strings.Contains(err.Error(), test.refused) {
					t.Fatalf("err = %v, want one that names %s", err, test.refused)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if names := resolved.UnknownFields(); !slices.Equal(names, test.names) || len(resolved.DroppedSettings()) > 0 {
				t.Fatalf("names = %q, want %q; the deployment lacks %q", names, test.names, resolved.DroppedSettings())
			}
		})
	}
}

// checkedFields leaves the fields that nobody knows out of a request, as its route does.
func checkedFields(api string, raw map[string]json.RawMessage) ([]string, error) {
	if api == "/v1/messages" {
		return checkMessagesFields(raw)
	}
	return checkRequestFields(raw, map[string]Route{"/v1/chat/completions": RouteChat, "/v1/responses": RouteResponses}[api])
}

// requestObject is an object of a request: its path without indexes, the same path with the type or the role of each
// object on its way, and the request with one more field in it.
type requestObject struct {
	path, place string
	with        func(name string, value any) map[string]any
}

func objectsOf(request map[string]any) (found []requestObject) {
	var visit func(path, place string, value any, put func(any) map[string]any)
	visit = func(path, place string, value any, put func(any) map[string]any) {
		switch value := value.(type) {
		case map[string]any:
			for _, tag := range []string{"type", "role"} {
				if kind, ok := value[tag].(string); ok {
					place += "<" + kind + ">"
					break
				}
			}
			with := func(name string, inner any) map[string]any {
				changed := maps.Clone(value)
				changed[name] = inner
				return put(changed)
			}
			found = append(found, requestObject{path, place, with})
			for name, inner := range value {
				visit(strings.TrimPrefix(path+"."+name, "."), strings.TrimPrefix(place+"."+name, "."), inner,
					func(changed any) map[string]any { return with(name, changed) })
			}
		case []any:
			for index, item := range value {
				visit(path, place, item, func(inner any) map[string]any {
					changed := slices.Clone(value)
					changed[index] = inner
					return put(changed)
				})
			}
		}
	}
	visit("", "", request, func(changed any) map[string]any { return changed.(map[string]any) })
	return found
}

func rawFieldsOf(t *testing.T, request map[string]any) (raw map[string]json.RawMessage) {
	t.Helper()
	encoded, err := json.Marshal(request)
	if err == nil {
		err = json.Unmarshal(encoded, &raw)
	}
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestAFieldThatARequestNeedsIsRefused covers names that a provider or another gateway documents, that this one does
// not offer, and that say what a request holds, what its reply is, what it costs or where it may run. A request
// without one would get another answer than its client asked for, so none of them is left out as an unknown field is.
// A value that asks for nothing passes, because SDKs send fields with their defaults.
func TestAFieldThatARequestNeedsIsRefused(t *testing.T) {
	check := func(api, members string) ([]string, error) {
		var raw map[string]json.RawMessage
		if err := json.Unmarshal([]byte("{"+members+"}"), &raw); err != nil {
			t.Fatal(err)
		}
		return checkedFields(api, raw)
	}
	base := map[string]string{
		"/v1/chat/completions": `"messages":[{"role":"user","content":"hi"}]`,
		"/v1/responses":        `"input":"hi"`,
		"/v1/messages":         `"max_tokens":16,"messages":[{"role":"user","content":"hi"}]`,
	}
	everywhere := map[string]string{
		"container": `"cntr_1"`, "fallbacks": `["gpt-6-sol"]`, "functions": `[{"name":"f"}]`, "guardrails": `["pii"]`, "inference_geo": `"us"`,
		"models": `["gpt-6-sol"]`, "moderation": `{"model":"omni-moderation-latest"}`, "preset": `"support"`,
		"providerOptions": `{"gateway":{"zeroDataRetention":true}}`, "conversation": `"conv_1"`, "max_tool_calls": `1`, "previous_response_id": `"resp_1"`, "prompt": `{"id":"pmpt_1"}`,
	}
	alone := map[string]map[string]string{
		"/v1/chat/completions": {
			"audio": `{"voice":"alloy","format":"mp3"}`, "function_call": `"auto"`, "input": `"hi"`, "instructions": `"Be brief."`, "max_output_tokens": `16`,
			"mcp_servers": `[{"type":"url"}]`, "modalities": `["audio"]`, "n": `2`, "output_config": `{"effort":"low"}`, "speed": `"fast"`, "system": `"Be brief."`,
			"text": `{"format":{"type":"json_object"}}`,
		},
		"/v1/responses": {
			"background": `true`, "max_completion_tokens": `16`, "max_tokens": `16`, "mcp_servers": `[{"type":"url"}]`, "messages": `[{"role":"user","content":"hi"}]`,
			"output_config": `{"effort":"low"}`, "response_format": `{"type":"json_object"}`, "speed": `"fast"`, "stop": `["a"]`, "storage_routing": `"route_1"`,
			"system": `"Be brief."`, "web_search_options": `{"search_context_size":"low"}`,
		},
		"/v1/messages": {
			"billing_policy": `{"type":"billing_policy","bill_to":"user_profile"}`, "compaction": `{"type":"summarize"}`, "input": `"hi"`, "instructions": `"Be brief."`,
			"max_completion_tokens": `16`, "max_output_tokens": `16`, "output_format": `{"type":"json_schema","schema":{"type":"object"}}`,
			"response_format": `{"type":"json_object"}`, "text": `{"format":{"type":"json_object"}}`, "thread": `{"type":"continue","previous_message_id":"msg_1"}`,
			"web_search_options": `{"search_context_size":"low"}`,
		},
	}
	// Responses take these two themselves.
	taken := map[string][]string{"/v1/responses": {"conversation", "max_tool_calls", "previous_response_id"}}
	for api, names := range alone {
		for _, name := range slices.Sorted(maps.Keys(everywhere)) {
			if !slices.Contains(taken[api], name) {
				names[name] = everywhere[name]
			}
		}
		for name, value := range names {
			unknown, err := check(api, base[api]+`,"`+name+`":`+value)
			if err == nil || unknown != nil || !strings.HasPrefix(strings.ToLower(err.Error()), strings.ToLower(name)) {
				t.Errorf("%s with %s: %v, %v", api, name, unknown, err)
			}
			for _, nothing := range []string{`null`, `[]`, `""`, `false`} {
				if unknown, err := check(api, base[api]+`,"`+name+`":`+nothing); err != nil || unknown != nil {
					t.Errorf("%s with %s %s: %v, %v", api, name, nothing, unknown, err)
				}
			}
		}
	}
	for want, request := range map[string][2]string{
		"audio is not supported; send the text of the reply in content": {"/v1/chat/completions",
			`"messages":[{"role":"user","content":"hi"},{"role":"assistant","audio":{"id":"audio_1"}}]`},
		"function_call is not supported; use tool_calls": {"/v1/chat/completions",
			`"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":null,"audio":null,"function_call":{"name":"f","arguments":"{}"}}]`},
		"messages.0.content.0.document.context: context is not supported; send it in a text block": {"/v1/messages",
			`"max_tokens":16,"messages":[{"role":"user","content":[{"type":"document","context":"From 2024.","source":{"type":"text","media_type":"text/plain","data":"hi"}}]}]`},
		"messages.0.content.0.tool_result.status: status is not supported; use is_error": {"/v1/messages",
			`"max_tokens":16,"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","status":"failed"}]}]`},
	} {
		if _, err := check(request[0], request[1]); err == nil || err.Error() != want {
			t.Errorf("%s: %v, want %s", request[0], err, want)
		}
	}
}
