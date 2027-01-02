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

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// TestAnUnknownFieldIsLeftOutAndNamed puts a field that no API has into every object of every request of
// testdata/request_fields.json, one at a time, and those requests hold every object that the gateway knows. The
// request goes on as if the client had not sent the field, and the field has a name. One in a tool stays beside what the
// gateway knows of the tool, for the providers that get it (keepsToolFields). Any other stays only in JSON that belongs to
// the client or to the reply that it sends back.
func TestAnUnknownFieldIsLeftOutAndNamed(t *testing.T) {
	// Each list holds the starts of places, which name the type or the role of each object on their way. One with a $
	// is a whole place.
	kept := map[string][]string{
		"/v1/chat/completions": {"logit_bias", "metadata", "response_format<json_schema>.json_schema.schema", "tools<function>.function.parameters",
			"messages<system>.tools<function>.function.parameters"},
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
				value := any(map[string]any{"limit": 1})
				if strings.HasSuffix(object.place, "metadata") { // An object of texts.
					value = "new"
				}
				changed := object.with("future_field", value)
				raw := rawFieldsOf(t, changed)
				unknown, err := checkedFields(api, raw)
				left, fields := withoutAsWritten(t, raw)
				switch {
				case starts(kept[api], object.place):
					if err != nil || unknown != nil || fields != nil || !reflect.DeepEqual(left, rawFieldsOf(t, changed)) {
						t.Errorf("%s changes %s of %s: %v, %v", api, object.place, name, unknown, err)
					}
				case strings.HasSuffix(object.place, ".configs"):
					// The client names the members, one for each of its tools, so a path leaves their names out.
					if want := object.path + ".limit"; err != nil || !slices.Equal(unknown, []string{want}) {
						t.Errorf("%s names %v for a tool in %s of %s, want %s: %v", api, unknown, object.place, name, want, err)
					} else if len(fields) != 1 || !strings.HasPrefix(fields[0], `{"configs":{`) {
						t.Errorf("%s keeps %v of a tool in %s of %s", api, fields, object.place, name)
					}
				default:
					if want := strings.TrimPrefix(object.path+".future_field", "."); err != nil || !slices.Equal(unknown, []string{want}) {
						t.Errorf("%s names %v for a field in %s of %s, want %s: %v", api, unknown, object.place, name, want, err)
					} else if !reflect.DeepEqual(left, rawFieldsOf(t, request)) {
						t.Errorf("%s changes more than the field in %s of %s", api, object.place, name)
					} else if inTool := api != "/v1/chat/completions" && (strings.HasPrefix(object.place, "tools<") || strings.HasPrefix(object.place, "input<additional_tools>.tools<") ||
						object.place == "tools"); inTool != (len(fields) == 1 && strings.Contains(fields[0], `"future_field":{"limit":1}`)) {
						t.Errorf("%s keeps %v of a field in %s of %s", api, fields, object.place, name)
					}
				}
			}
		}
		for _, start := range kept[api] {
			if !used[start] {
				t.Errorf("no request of %s holds %s", api, start)
			}
		}
	}
}

// TestUnknownFieldsAreNamedToTheClientAlone covers what an error and a dry run name of the fields that a request goes on
// without: each once however often a list repeats it, the first few in one order, and as much of each as a name needs.
// The record says unknown_fields for all of them. A field that is null says nothing.
func TestUnknownFieldsAreNamedToTheClientAlone(t *testing.T) {
	long := strings.Repeat("a", maxUnknownNameBytes)
	many := make([]string, 0, 3000)
	for index := range cap(many) {
		many = append(many, fmt.Sprintf(`"future_%04d":true`, cap(many)-1-index))
	}
	for name, test := range map[string]struct {
		body  string
		names []string
	}{
		"none": {},
		"in every element of a list": {body: `"messages":[{"role":"user","content":[{"type":"text","text":"a","rank":1},{"type":"text","text":"b","rank":2}]},{"role":"user","content":"c","rank":3}]`,
			names: []string{"messages.content.rank", "messages.rank"}},
		"in an object that nobody knows": {body: `"future_field":{"limit":1,"other":[{"key":2}]}`, names: []string{"future_field"}},
		"null":                           {body: `"future_field":null`},
		"in one order":                   {body: `"zeta":1,"alpha":true`, names: []string{"alpha", "zeta"}},
		"more than an error names":       {body: strings.Join(many, ","), names: strings.Fields("future_0000 future_0001 future_0002 future_0003 future_0004 future_0005 future_0006 future_0007")},
		"the longest name":               {body: `"` + long + `":1`, names: []string{long}},
		"longer names":                   {body: `"` + long + `b":1,"` + long + `c":1`, names: []string{long + "…"}},
		"a cut within a letter":          {body: `"` + long[1:] + `ö":1`, names: []string{long[1:] + "…"}},
		"a text":                         {body: `"what the user said":1,"größe":2`, names: []string{"größe", "what the user said"}},
	} {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(test.body, `"messages":`) {
				test.body = strings.TrimPrefix(test.body+`,"messages":[{"role":"user","content":"hi"}]`, ",")
			}
			input := RequestInput{Path: "/v1/chat/completions", Body: requestBody("deployment:openai-gpt-5.6-sol", test.body),
				AvailableCredentials: map[string][]int{"openai": {0}}}
			resolved, err := ResolveRequest(input)
			if err != nil {
				t.Fatal(err)
			}
			if names := resolved.DroppedFields(); !slices.Equal(names, test.names) {
				t.Errorf("names = %q, want %q", names, test.names)
			}
			var recorded []string
			if test.names != nil {
				recorded = []string{"unknown_fields"}
			}
			if dropped := resolved.DroppedParams(); !slices.Equal(dropped, recorded) {
				t.Errorf("the record holds %q, want %q", dropped, recorded)
			}
			input.Policy = composedPolicy(t, `{"routing":{"dropParameters":false}}`)
			resolved, err = ResolveRequest(input)
			if test.names == nil {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			refusal := PublicError(err)
			for _, name := range test.names {
				if !strings.Contains(refusal.Message, "'"+name+"'") {
					t.Errorf("the refusal of %v leaves %q out: %s", resolved, name, refusal.Message)
				}
			}
			if refusal.Code != "unsupported_parameter" || refusal.Param != test.names[0] || len(refusal.Message) > 2048 {
				t.Errorf("refusal = %+v", refusal)
			}
		})
	}
}

// checkedFields leaves the fields that nobody knows out of a request, as its route does.
func checkedFields(api string, raw map[string]json.RawMessage) ([]string, error) {
	check := checkMessagesFields
	if api != "/v1/messages" {
		check = func(raw map[string]json.RawMessage) (unvetted, error) {
			return checkRequestFields(raw, map[string]Route{"/v1/chat/completions": RouteChat, "/v1/responses": RouteResponses}[api])
		}
	}
	taken, err := check(raw)
	if err == nil {
		err = taken.native
	}
	return taken.lost(true), err
}

// withoutAsWritten returns a request without what its tools hold beside the fields that the gateway knows, and lists that.
// A block that core has no type for is in the form in which core carries it, and returns to its own.
func withoutAsWritten(t *testing.T, raw map[string]json.RawMessage) (map[string]json.RawMessage, []string) {
	t.Helper()
	encoded, err := json.Marshal(raw)
	var request map[string]any
	if err == nil {
		err = json.Unmarshal(encoded, &request)
	}
	if err != nil {
		t.Fatal(err)
	}
	var fields []string
	var visit func(any)
	visit = func(value any) {
		switch value := value.(type) {
		case map[string]any:
			if written, ok := value[asWrittenField].(map[string]any); ok && value["type"] == string(schemas.ResponsesMessageContentBlockTypeAsWritten) {
				clear(value)
				maps.Copy(value, written)
			} else if ok {
				encoded, _ := json.Marshal(written)
				fields = append(fields, string(encoded))
				delete(value, asWrittenField)
			}
			for _, inner := range value {
				visit(inner)
			}
		case []any:
			for _, inner := range value {
				visit(inner)
			}
		}
	}
	visit(request)
	return rawFieldsOf(t, request), fields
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
				at := strings.TrimPrefix(path+"."+name, ".")
				if strings.HasSuffix(place, ".configs") {
					at = path
				}
				visit(at, strings.TrimPrefix(place+"."+name, "."), inner, func(changed any) map[string]any { return with(name, changed) })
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
		"container": `"cntr_1"`, "functions": `[{"name":"f"}]`, "guardrails": `["pii"]`, "inference_geo": `"us"`,
		"moderation": `{"model":"omni-moderation-latest"}`, "preset": `"support"`,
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
	// These interfaces take some of them themselves.
	taken := map[string][]string{"/v1/responses": {"conversation", "max_tool_calls", "previous_response_id"}, "/v1/messages": {"container"}}
	for api, names := range alone {
		for _, name := range slices.Sorted(maps.Keys(everywhere)) {
			if !slices.Contains(taken[api], name) {
				names[name] = everywhere[name]
			}
		}
		for name, value := range names {
			unknown, err := check(api, base[api]+`,"`+name+`":`+value)
			if err == nil || unknown != nil || !strings.Contains(err.Error(), "'"+name+"'") {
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
		"'audio' is not supported in a message. Send the text of the response in 'content'.": {"/v1/chat/completions",
			`"messages":[{"role":"user","content":"hi"},{"role":"assistant","audio":{"id":"audio_1"}}]`},
		"'function_call' is not supported in a message. Use 'tool_calls' instead.": {"/v1/chat/completions",
			`"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":null,"audio":null,"function_call":{"name":"f","arguments":"{}"}}]`},
	} {
		if _, err := check(request[0], request[1]); err == nil || err.Error() != want {
			t.Errorf("%s: %v, want %s", request[0], err, want)
		}
	}
}

// Responses and Messages requests with a tool or a part of the conversation of a type that nobody knows, at deployments
// that could take it.
var unvettedRequests = []struct {
	path, provider, deployment, body string
	// place is that of the type, word the type, and refusal the start of a refusal of it.
	place, word, refusal string
	// tool is the name of a tool, which a request can go without, or empty for a part of the conversation.
	tool string
}{
	{"/v1/responses", "openai", "openai-gpt-5.6-sol", `"input":[{"type":"additional_tools","role":"developer","tools":[{"type":"clock"}]},{"role":"user","content":"hi"}]`,
		"input[0].tools[0].type", "clock", "Invalid value: 'clock'. Supported values are: 'apply_patch', ", "tools.clock"},
	{"/v1/responses", "openai", "openai-gpt-5.6-sol", `"input":[{"type":"additional_tools","role":"developer","tools":[{"type":"clock"}]},{"type":"clock_call","id":"clk_1"},{"role":"user","content":"hi"}]`,
		"input[1].type", "clock_call", "Invalid value: 'clock_call'. Supported values are: 'additional_tools', ", ""},
	{"/v1/messages", "anthropic", "anthropic-claude-haiku-5-5", `"max_tokens":16,"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"oracle_20270101","name":"oracle"}]`,
		"tools.0.type", "oracle_20270101", "tools.0: Input tag 'oracle_20270101' found using 'type' does not match any of the expected tags: ", "tools.oracle_20270101"},
	{"/v1/messages", "anthropic", "anthropic-claude-haiku-5-5", `"max_tokens":16,"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":[{"type":"oracle_use","id":"1"}]},{"role":"user","content":"Go on."}]`,
		"messages.1.content.0.type", "oracle_use", "messages.1.content.0: Input tag 'oracle_use' found using 'type' does not match any of the expected tags: ", ""},
}

// TestOnlyACustomersCredentialSendsWhatTheGatewayDoesNotKnow calls each kind of credential. Stogas pays for what runs on
// its own, so they serve a request without a tool that nobody knows, and never an item, whatever other credential stands
// beside them.
func TestOnlyACustomersCredentialSendsWhatTheGatewayDoesNotKnow(t *testing.T) {
	snap := loadTestCatalog(t)
	for _, request := range unvettedRequests {
		snap.graph.Deployments[request.deployment].StogasManaged = true
		for _, test := range []struct {
			kinds []string
			// served is the credential that sends the tool, or -1.
			served int
		}{
			{[]string{CredentialStored}, 0}, {[]string{"encrypted"}, 0}, {[]string{CredentialManaged}, -1},
			{[]string{CredentialManaged, CredentialManaged}, -1}, {[]string{CredentialManaged, CredentialStored}, 1},
		} {
			indexes := make([]int, len(test.kinds))
			for index := range indexes {
				indexes[index] = index
			}
			input := RequestInput{Path: request.path, Body: requestBody("deployment:"+request.deployment, request.body),
				AvailableCredentials: map[string][]int{request.provider: indexes}, CredentialKind: func(_ schemas.ModelProvider, index int) string { return test.kinds[index] }}
			resolved, err := ResolveRequest(input)
			if test.served >= 0 {
				if err != nil || resolved.CredentialIndex != test.served || len(resolved.DroppedParams()) > 0 {
					t.Errorf("%s with %v: %v, %v", request.path, test.kinds, resolved, err)
				}
				continue
			}
			if request.tool != "" {
				if err != nil || len(resolved.responses.Tools) > 0 || !slices.Equal(resolved.DroppedParams(), []string{"tools"}) || !slices.Equal(resolved.DroppedFields(), []string{request.tool}) {
					t.Errorf("%s with %v: goes without %v, %v", request.path, test.kinds, resolved.DroppedFields(), err)
				}
				continue
			}
			refusal := PublicError(err)
			if err == nil || refusal.StatusCode != 400 || refusal.Type != ErrorTypeInvalidRequest || !strings.HasPrefix(refusal.Message, request.refusal) ||
				!strings.HasSuffix(refusal.Message, ". With your own provider credentials, other values go to the provider unchanged.") {
				t.Errorf("%s with %v: %+v", request.path, test.kinds, refusal)
			}
			// The place is the client's own, although routing took the item out of the input. Anthropic's errors have
			// it in their text alone.
			if request.path == "/v1/responses" && refusal.Param != request.place {
				t.Errorf("%s names %q, want %s", request.path, refusal.Param, request.place)
			}
			// The same credential serves the request without it.
			input.Body = requestBody("deployment:"+request.deployment, map[string]string{"/v1/responses": `"input":"hi"`, "/v1/messages": `"max_tokens":16,"messages":[{"role":"user","content":"hi"}]`}[request.path])
			if _, err := ResolveRequest(input); err != nil {
				t.Errorf("%s without it: %v", request.path, err)
			}
		}
	}
}

// TestPoliciesReadWhatTheGatewayDoesNotKnow: a tool that nobody knows is a hosted tool named unknown, one of the client's
// tools by its name, and the known tool that its type begins with. A new field of an MCP server can reach another server,
// and nothing says where either sends the request's content.
func TestPoliciesReadWhatTheGatewayDoesNotKnow(t *testing.T) {
	loadTestCatalog(t)
	const (
		clock  = `{"type":"clock"}`
		named  = `{"type":"clock","name":"tick"}`
		search = `{"type":"web_search_2027_01_01"}`
		server = `{"type":"mcp","server_label":"s","server_url":"https://a.example/mcp","require_approval":"always","allowed_tools":["look"]%s}`
		zdr    = `deployment.dataHandling.zeroDataRetention`
	)
	known, altered := fmt.Sprintf(server, ""), fmt.Sprintf(server, `,"tunnel":"other"`)
	for _, test := range []struct {
		filter, tool string
		admitted     bool
	}{
		{`!('unknown' in request.hostedTools)`, clock, false},
		{`!('unknown' in request.hostedTools)`, known, true},
		{`!('web_search' in request.hostedTools)`, search, false},
		{`request.hostedTools.all(tool, tool == 'web_search')`, search, false},
		{`request.hostedTools.all(tool, tool in ['web_search', 'unknown'])`, search, true},
		{`request.clientTools.all(tool, tool == 'clock')`, clock, true},
		{`request.clientTools.all(tool, tool == 'clock')`, named, false},
		{`request.clientTools.all(tool, tool == 'tick')`, named, true},
		{`request.mcpServers.all(server, server == 'a.example/mcp')`, known, true},
		{`request.mcpServers.all(server, server == 'a.example/mcp')`, altered, false},
		{`request.mcpTools.all(tool, tool == 'a.example/mcp#look')`, known, true},
		{`request.mcpTools.all(tool, tool == 'a.example/mcp#look')`, altered, false},
		{`size(request.mcpServersWithoutApproval) == 0`, known, true},
		{`size(request.mcpServersWithoutApproval) == 0`, altered, false},
	} {
		filter, err := json.Marshal(test.filter)
		if err != nil {
			t.Fatal(err)
		}
		_, err = ResolveRequest(RequestInput{Path: "/v1/responses", Body: requestBody("deployment:openai-gpt-5.6-sol", `"input":"hi","tools":[`+test.tool+`]`),
			Policy: composedPolicy(t, `{"routing":{"filter":`+string(filter)+`}}`), AvailableCredentials: map[string][]int{"openai": {0}}})
		if (err == nil) != test.admitted || err != nil && PublicError(err).Code != "model_unavailable" {
			t.Errorf("%s with %s: %v", test.filter, test.tool, err)
		}
	}
	for tool, known := range map[string]bool{clock: false, search: false, altered: false, `{"type":"function","name":"look","priority":1}`: true} {
		resolved, err := ResolveRequest(RequestInput{Path: "/v1/responses", Body: requestBody("deployment:openai-gpt-5.6-sol", `"input":"hi","tools":[`+tool+`]`),
			AvailableCredentials: map[string][]int{"openai": {0}}})
		if err != nil {
			t.Fatal(err)
		}
		if handling := resolved.EffectiveDataHandling(); (handling.ProcessingLocation == "unknown") == known {
			t.Errorf("with %s the content goes to %+v", tool, handling)
		}
	}
}

// TestAPolicyThatChecksARequestReadsAllOfIt: a setting that must read what a request says cannot find the text in what the
// gateway does not know. So the request goes without a tool that nobody knows, and a tool without its new fields, also to
// the provider that would get them. A part of the conversation refuses the request, and a tool too under a rule, whose
// condition decides after routing. A screening that gets no content, or that checks only the response, checks none.
func TestAPolicyThatChecksARequestReadsAllOfIt(t *testing.T) {
	loadTestCatalog(t)
	redaction, screening := `{"redaction":{"presets":["ip_address"]}}`, `{"screening":{"services":[{"url":"https://check.example/"%s}]}}`
	for document, setting := range map[string]string{
		`{"input":{"asciiOnly":true}}`:                                "input.asciiOnly",
		redaction:                                                     "redaction",
		`{"rules":{"r":` + redaction + `}}`:                           "redaction",
		fmt.Sprintf(screening, ""):                                    "screening",
		fmt.Sprintf(screening, `,"content":"text"`):                   "screening",
		`{"rules":{"r":` + fmt.Sprintf(screening, "") + `}}`:          "screening",
		fmt.Sprintf(screening, `,"checks":["response","request"]`):    "screening",
		fmt.Sprintf(screening, `,"checks":["response"]`):              "",
		fmt.Sprintf(screening, `,"content":"none"`):                   "",
		`{"textExtraction":{"pdf":"always"}}`:                         "",
		`{"rules":{"r":{"when":"false","input":{"asciiOnly":true}}}}`: "",
	} {
		config := composedPolicy(t, document)
		for _, request := range unvettedRequests {
			resolved, err := ResolveRequest(RequestInput{Path: request.path, Body: requestBody("deployment:"+request.deployment, request.body), Policy: config,
				AvailableCredentials: map[string][]int{request.provider: {0}}})
			if setting != "" && request.tool != "" && !strings.HasPrefix(document, `{"rules"`) {
				if err != nil || len(resolved.responses.Tools) > 0 || !slices.Equal(resolved.DroppedFields(), []string{request.tool}) {
					t.Errorf("%s under %s: goes without %v, %v", request.path, document, resolved.DroppedFields(), err)
				}
				continue
			}
			want := "'" + request.place + "' has the unknown value '" + request.word + "', which " + setting + " cannot check."
			if refusal := PublicError(err); setting == "" && err != nil || setting != "" && (refusal.Message != want || refusal.Param != request.place || refusal.StatusCode != 400 || refusal.RefusedBy.Policy.Scope != "organization") {
				t.Errorf("%s under %s: %+v", request.path, document, refusal)
			}
		}
		for path, request := range map[string][3]string{
			"/v1/responses": {"openai", "deployment:openai-gpt-5.6-sol", `"input":"hi","tools":[{"type":"function","name":"look","priority":"1.2.3.4"}]`},
			"/v1/messages":  {"anthropic", "deployment:anthropic-claude-haiku-5-5", `"max_tokens":16,"messages":[{"role":"user","content":"hi"}],"tools":[{"name":"look","input_schema":{"type":"object"},"priority":"1.2.3.4"}]`},
		} {
			input := RequestInput{Path: path, Body: requestBody(request[1], request[2]), Policy: config, AvailableCredentials: map[string][]int{request[0]: {0}}}
			resolved, err := ResolveRequest(input)
			if err != nil {
				t.Fatal(err)
			}
			tool, err := json.Marshal(resolved.responses.Tools[0])
			if err != nil {
				t.Fatal(err)
			}
			if checked := setting != ""; strings.Contains(string(tool), "1.2.3.4") == checked || slices.Equal(resolved.DroppedFields(), []string{"tools.priority"}) != checked {
				t.Errorf("%s under %s: the provider gets %s, and the request goes without %v", path, document, tool, resolved.DroppedFields())
			}
			// Both settings together leave no way for the field.
			input.Policy = composedPolicies(t, policy.OrganizationScope, document, policy.KeyScope, `{"routing":{"dropParameters":false}}`)
			if _, err := ResolveRequest(input); (err != nil) != (setting != "") || err != nil && !strings.HasPrefix(err.Error(), "Unknown parameter: 'tools.priority'.") {
				t.Errorf("%s under %s without dropping: %v", path, document, err)
			}
		}
	}
}

// A list of media types covers all that can hold a file: an inline skill, which is a ZIP archive, and a part of the
// conversation that the gateway does not know, which can hold a file of any type. An unknown tool is none.
func TestAListOfMediaTypesRefusesWhatItCannotCheck(t *testing.T) {
	loadTestCatalog(t)
	for list, passes := range map[string]struct{ skill, unknown bool }{
		`{"allow":["image/png"]}`:       {},
		`{"allow":[]}`:                  {},
		`{"deny":["application/zip"]}`:  {},
		`{"allow":["application/zip"]}`: {skill: true},
		`{"deny":["image/svg+xml"]}`:    {skill: true},
		`{"deny":[]}`:                   {skill: true, unknown: true},
	} {
		config := composedPolicy(t, `{"input":{"mediaTypes":`+list+`}}`)
		refused := func(path, provider, deployment, body, want string) {
			t.Helper()
			resolved, err := ResolveRequest(RequestInput{Path: path, Body: requestBody("deployment:"+deployment, body), Policy: config, AvailableCredentials: map[string][]int{provider: {0}}})
			if refusal := PublicError(err); (err != nil) != (want != "") || want != "" && (refusal.Message != want || refusal.StatusCode != 400 || refusal.RefusedBy.Policy.Scope != "organization") {
				t.Errorf("%s %s under %s: %+v, want %q", path, body, list, refusal, want)
			} else if err == nil && len(resolved.DroppedFields()) > 0 {
				t.Errorf("%s %s under %s goes without %v", path, body, list, resolved.DroppedFields())
			}
		}
		want := ""
		if !passes.skill {
			want = "'tools[0].environment.skills[1]' is application/zip, which input.mediaTypes does not allow."
		}
		refused("/v1/responses", "openai", "openai-gpt-5.6-sol", `"input":"hi","tools":[{"type":"shell","environment":{"type":"container_auto","skills":[{"type":"skill_reference","skill_id":"skill_1"},`+
			`{"type":"inline","name":"s","description":"d","source":{"type":"base64","media_type":"application/zip","data":"UEsDBBQAAAA="}}]}}]`, want)
		for _, request := range unvettedRequests {
			want = ""
			if request.tool == "" && !passes.unknown {
				want = "'" + request.place + "' has the unknown value '" + request.word + "', which input.mediaTypes cannot check."
			}
			refused(request.path, request.provider, request.deployment, request.body, want)
		}
	}
}

// TestANewFieldOfAToolCanChooseTheDeployment: OpenAI gets a field that Azure would not, so a policy that lets nothing go
// chooses OpenAI, and one that names the parameters that may go decides for unknown fields alone.
func TestANewFieldOfAToolCanChooseTheDeployment(t *testing.T) {
	loadTestCatalog(t)
	const azureFirst = `{"routing":{"sort":[{"by":"provider.id"},{"by":"deployment.id"}]}}`
	for setting, served := range map[string]string{`true`: "azure", `false`: "openai", `{"deny":["unknown_fields"]}`: "openai", `{"allow":["unknown_fields"]}`: "azure"} {
		resolved, err := ResolveRequest(RequestInput{Path: "/v1/responses", Body: requestBody("gpt-5.6-sol", `"input":"hi","tools":[{"type":"function","name":"look","priority":1}]`),
			Policy:               composedPolicies(t, policy.OrganizationScope, azureFirst, policy.KeyScope, `{"routing":{"dropParameters":`+setting+`}}`),
			AvailableCredentials: map[string][]int{"azure": {0}, "openai": {0}}})
		if err != nil || string(resolved.Provider) != served {
			t.Errorf("with %s: %v, %v, want %s", setting, resolved, err, served)
		}
	}
	_, err := ResolveRequest(RequestInput{Path: "/v1/responses", Body: requestBody("deployment:azure-gpt-5.6-sol", `"input":"hi","tools":[{"type":"function","name":"look","priority":1}]`),
		Policy: composedPolicy(t, `{"routing":{"dropParameters":false}}`)})
	if refusal := PublicError(err); refusal.Code != "unsupported_parameter" || refusal.Param != "tools.priority" {
		t.Errorf("Azure alone: %+v", refusal)
	}
}

// TestAnErrorRepeatsLittleOfAClientsText sends the longest texts that a request can hold where an error or a dry run names
// them.
func TestAnErrorRepeatsLittleOfAClientsText(t *testing.T) {
	loadTestCatalog(t)
	long := strings.Repeat("a", 1<<20)
	for _, request := range []struct{ path, model, body string }{
		{"/v1/responses", "deployment:anthropic-claude-haiku-5-5", `"input":"hi","tools":[{"type":"` + long + `"}],"tool_choice":"required"`},
		{"/v1/responses", "deployment:anthropic-claude-haiku-5-5", `"input":"hi","tools":[{"type":"function","name":"f"}],"tool_choice":{"type":"` + long + `"}`},
		{"/v1/responses", "deployment:anthropic-claude-haiku-5-5", `"input":[{"type":"` + long + `"}]`},
		{"/v1/responses", "deployment:openai-gpt-5.6-sol", `"input":[{"role":"` + long + `","content":"hi"}]`},
		{"/v1/chat/completions", "deployment:openai-gpt-5.6-sol", `"messages":[{"role":"` + long + `","content":"hi"}]`},
		{"/v1/messages", "deployment:openai-gpt-5.6-sol", `"max_tokens":16,"messages":[{"role":"user","content":[{"type":"` + long + `"}]}]`},
		{"/v1/messages", "deployment:anthropic-claude-haiku-5-5", `"max_tokens":16,"messages":[{"role":"` + long + `","content":"hi"}]`},
	} {
		_, err := ResolveRequest(RequestInput{Path: request.path, Body: requestBody(request.model, request.body)})
		if refusal := PublicError(err); err == nil || refusal.StatusCode != 400 || len(refusal.Message) > 2048 || len(refusal.Param) > 512 {
			t.Errorf("%s with %.60s: an error of %d bytes about %d bytes: %.200s", request.path, request.body, len(refusal.Message), len(refusal.Param), refusal.Message)
		}
	}
	for body, name := range map[string]string{
		`"tools":[{"type":"` + long + `"}]`: "tools." + long[:maxUnknownNameBytes-len("tools.")],
		`"include":["` + long + `"]`:        "include." + long[:maxUnknownNameBytes-len("include.")],
	} {
		resolved, err := ResolveRequest(RequestInput{Path: "/v1/responses", Body: requestBody("deployment:anthropic-claude-haiku-5-5", `"input":"hi",`+body)})
		if err != nil {
			t.Fatal(err)
		}
		if fields := resolved.DroppedFields(); len(fields) != 1 || fields[0] != name+"…" {
			t.Errorf("a dry run of %.20s names %d bytes: %.200q", body, len(strings.Join(fields, "")), fields)
		}
	}
}
