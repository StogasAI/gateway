package stogas

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/tidwall/gjson"
)

// claudeCalls lists the tools that a recorded Claude reply calls, whole or streamed.
func claudeCalls(t *testing.T, recorded providerExchange) []string {
	t.Helper()
	content := anthropicStreamedContent(t, recorded.Response.Events)
	if len(recorded.Response.Events) == 0 {
		content, _ = decodedJSON(t, recorded.Response.Body)["content"].([]any)
	}
	var names []string
	for _, block := range content {
		if block := block.(map[string]any); block["type"] == "tool_use" || block["type"] == "server_tool_use" {
			names = append(names, block["name"].(string))
		}
	}
	return names
}

// itemCalls lists the tools that a reply's output items call, as Claude names them.
func itemCalls(output []schemas.ResponsesMessage) []string {
	var names []string
	for _, item := range output {
		switch {
		case item.Type == nil:
		case *item.Type == schemas.ResponsesMessageTypeFunctionCall:
			names = append(names, *item.Name)
		case *item.Type == schemas.ResponsesMessageTypeWebFetchCall:
			names = append(names, "web_fetch")
		case *item.Type == schemas.ResponsesMessageTypeWebSearchCall:
			names = append(names, "web_search")
		}
	}
	return names
}

// Each tool_choice that Anthropic took reaches Claude from the Messages route as the client sent
// it, and the client gets every call of Claude's reply, whole and streamed: other calls beside the
// tool that the choice names, and those after the result of a named web tool (capture
// anthropic/tool-choice).
func TestMessagesToolChoiceReachesClaude(t *testing.T) {
	catalogtest.UseFallback(t)
	replayed := 0
	for name, recorded := range providerCapture(t, "anthropic/tool-choice") {
		if recorded.Response.Status != 200 {
			continue
		}
		replayed++
		t.Run(name, func(t *testing.T) {
			var request struct {
				Tools      []any          `json:"tools"`
				ToolChoice map[string]any `json:"tool_choice"`
			}
			if err := json.Unmarshal(recorded.Request.Body, &request); err != nil {
				t.Fatal(err)
			}
			// A choice among no tools says nothing, and a choice allows several calls by default.
			want := request.ToolChoice
			if len(request.Tools) == 0 {
				want = nil
			} else if want["disable_parallel_tool_use"] == false {
				delete(want, "disable_parallel_tool_use")
			}
			hosting, _, ctx, state := claudeMessagesProviderCall(t, claudeCodeRequest{Name: name, Body: recorded.Request.Body}, "anthropic-claude-haiku-5-5")
			sent, _ := hosting["tool_choice"].(map[string]any)
			if sent["disable_parallel_tool_use"] == false {
				delete(sent, "disable_parallel_tool_use")
			}
			var differences []string
			if jsonDifferences("tool_choice", want, sent, &differences); len(differences) > 0 {
				t.Errorf("Claude gets another choice:\n%s", strings.Join(differences, "\n"))
			}
			output, err := claudeMCPReply(t, ctx, state, recorded)
			if err != nil {
				t.Fatalf("recorded reply refused: %v", err)
			}
			if got, want := itemCalls(output), claudeCalls(t, recorded); !slices.Equal(got, want) {
				t.Errorf("the client gets the calls %v, want %v", got, want)
			}
		})
	}
	if replayed < 15 {
		t.Errorf("replayed %d replies", replayed)
	}
}

// A forced tool is a requirement, so the gateway never turns it into a choice of the model's. Where
// Claude takes none, the request is refused before a call, on Messages in the words with which
// Anthropic refused it (capture anthropic/tool-choice).
func TestForcedToolNeedsAModelThatTakesOne(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := exchange(t, providerCapture(t, "anthropic/tool-choice"), "any on a model that takes no forced tool")
	const deployment = "anthropic-claude-opus-5-5"
	const parameters = `{"type":"object","properties":{"city":{"type":"string"}}}`
	for _, test := range []struct{ name, path, body, want string }{
		{"messages", "/v1/messages", `"max_tokens":300,"messages":[{"role":"user","content":"hi"}],"tools":[{"name":"look","input_schema":` + parameters + `}],"tool_choice":{"type":"any"}`,
			gjson.GetBytes(recorded.Response.Body, "error.message").Str},
		{"chat completions", "/v1/chat/completions", `"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"look","parameters":` + parameters + `}}],"tool_choice":"required"`,
			"Deployment " + deployment + " cannot be forced to call a tool. Set `tool_choice` to `auto` and ask for the tool in the prompt, or choose another model."},
		{"a named tool on responses", "/v1/responses", `"input":"hi","tools":[{"type":"function","name":"look","parameters":` + parameters + `}],"tool_choice":{"type":"function","name":"look"}`,
			"Deployment " + deployment + " cannot be forced to call a tool. Set `tool_choice` to `auto` and ask for the tool in the prompt, or choose another model."},
		{"allowed tools on chat completions", "/v1/chat/completions", `"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"look","parameters":` + parameters + `}}],` +
			`"tool_choice":{"type":"allowed_tools","allowed_tools":{"mode":"required","tools":[{"type":"function","function":{"name":"look"}}]}}`,
			"Deployment " + deployment + " cannot be forced to call a tool. Set `tool_choice` to `auto` and ask for the tool in the prompt, or choose another model."},
		{"allowed tools on responses", "/v1/responses", `"input":"hi","tools":[{"type":"function","name":"look","parameters":` + parameters + `}],` +
			`"tool_choice":{"type":"allowed_tools","mode":"required","tools":[{"type":"function","name":"look"}]}`,
			"Deployment " + deployment + " cannot be forced to call a tool. Set `tool_choice` to `auto` and ask for the tool in the prompt, or choose another model."},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := catalog.ResolveRequest(catalog.RequestInput{Body: []byte(`{"model":"deployment:` + deployment + `",` + test.body + `}`), Method: "POST", Path: test.path})
			if refusal := catalog.PublicError(err); err == nil || refusal.StatusCode != 400 || refusal.Param != "tool_choice" || refusal.Message != test.want {
				t.Errorf("%+v, want %q", refusal, test.want)
			}
			// A list that leaves the choice to the model forces none.
			if !strings.Contains(test.body, `"required"`) || !strings.Contains(test.body, "allowed_tools") {
				return
			}
			fields, _, _ := providerBody(t, test.path, `{"model":"deployment:`+deployment+`",`+strings.Replace(test.body, `"required"`, `"auto"`, 1)+`}`)
			if !sameJSON(t, fields["tool_choice"], []byte(`{"type":"auto"}`)) {
				t.Errorf("Claude gets tool_choice %s for the mode auto", fields["tool_choice"])
			}
		})
	}
}

// Nothing makes Gemini call a tool that it runs itself, so routing passes over it where only such a tool
// can meet the request's tool_choice, before it prepares a credential. A simulation does the same.
func TestRoutingPassesOverGeminiForAForcedToolOfItsOwn(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		search   = `{"type":"web_search"}`
		function = `{"type":"function","name":"look","parameters":{"type":"object"}}`
		gpt      = "openai-gpt-5.6-luna"
	)
	credentials := map[string][]int{"google-cloud": {0}, "google-ai-studio": {0}, "openai": {0}}
	for _, test := range []struct {
		name, tools, choice string
		gemini              bool
	}{
		{"a tool that it may call", search, `"auto"`, true},
		{"a named tool", search, search, false},
		{"a named tool beside a function", search + "," + function, search, false},
		{"a call of any tool", search, `"required"`, false},
		{"a call of any tool or function", search + "," + function, `"required"`, true},
		{"a tool that a list allows", search + "," + function, `{"type":"allowed_tools","mode":"auto","tools":[` + search + `]}`, true},
		{"a tool that a list forces", search + "," + function, `{"type":"allowed_tools","mode":"required","tools":[` + search + `]}`, false},
	} {
		for _, gemini := range []string{"google-cloud-gemini-3.8-flash", "google-ai-studio-gemini-3.8-flash"} {
			t.Run(test.name+" "+gemini, func(t *testing.T) {
				want := gpt
				if test.gemini {
					want = gemini
				}
				config := organizationPolicy(t, `{"routing":{"nodes":{"allow":["deployment:`+gemini+`","deployment:`+gpt+`"]},"sort":[{"order":["deployment:`+gemini+`","deployment:`+gpt+`"]}]}}`)
				resolved, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Policy: config, AvailableCredentials: credentials,
					Body: []byte(`{"input":"hi","tools":[` + test.tools + `],"tool_choice":` + test.choice + `}`),
					CheckCandidate: func(_ schemas.ModelProvider, _ int, deployment catalog.Deployment) error {
						if deployment.ID != want {
							t.Errorf("a credential for %s was prepared", deployment.ID)
						}
						return nil
					}})
				if err != nil || resolved.Deployment.ID != want {
					t.Fatalf("got %+v, %v, want %s", resolved, err, want)
				}
				simulation := catalog.SimulateRouting(catalog.RequestInput{Policy: config, AvailableCredentials: credentials,
					Body: []byte(`{"tools":[` + test.tools + `],"tool_choice":` + test.choice + `}`)}, catalog.RouteResponses)
				if simulation.Err != nil || len(simulation.Pairs) == 0 || simulation.Pairs[0].Deployment.ID != want {
					t.Fatalf("simulated %+v, %v, want %s first", simulation.Pairs, simulation.Err, want)
				}
			})
		}
	}
}

// Only OpenAI's models take a tool_choice of type allowed_tools (captures openai/chat-allowed-tools
// and openai/responses-allowed-tools). They get every declared tool and the list as the client sent
// it. Every other model gets only the tools that the list names and the list's mode, on both of
// OpenAI's interfaces.
func TestAllowedToolsReachEachModelAsItTakesThem(t *testing.T) {
	const parameters = `"parameters":{"type":"object","properties":{"city":{"type":"string"}}}`
	requests := map[string]string{
		"/v1/chat/completions": `"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"look",` + parameters + `}},` +
			`{"type":"function","function":{"name":"list",` + parameters + `}},{"type":"function","function":{"name":"save",` + parameters + `}}]`,
		"/v1/responses": `"input":"hi","tools":[{"type":"function","name":"look",` + parameters + `},{"type":"function","name":"list",` + parameters + `},` +
			`{"type":"namespace","name":"functions","description":"","tools":[{"type":"function","name":"save",` + parameters + `}]}]`,
	}
	// A list names its tools in any order.
	choice := func(path, mode string) string {
		if path == "/v1/chat/completions" {
			return `{"type":"allowed_tools","allowed_tools":{"mode":"` + mode + `","tools":[{"type":"function","function":{"name":"save"}},{"type":"function","function":{"name":"look"}}]}}`
		}
		return `{"type":"allowed_tools","mode":"` + mode + `","tools":[{"type":"function","name":"save"},{"type":"function","name":"look"}]}`
	}
	const (
		chatNames   = "tools.#.function.name"
		geminiNames = "tools.0.functionDeclarations.#.name"
	)
	for _, model := range []struct {
		name, names, choice string
		// want gives the tool_choice of each mode, and is nil for a model that gets the list.
		want     map[string]string
		fallback bool
	}{
		{"deployment:anthropic-claude-haiku-5-5", "tools.#.name", "tool_choice", map[string]string{"auto": `{"type":"auto"}`, "required": `{"type":"any"}`}, true},
		{"deployment:azure-claude-haiku-5-5-v2", "tools.#.name", "tool_choice", map[string]string{"auto": `{"type":"auto"}`, "required": `{"type":"any"}`}, true},
		{"deployment:google-cloud-gemini-3.8-flash", geminiNames, "toolConfig.functionCallingConfig", map[string]string{"auto": `{"mode":"AUTO"}`, "required": `{"mode":"ANY"}`}, true},
		{"deployment:google-ai-studio-gemini-3.8-flash", geminiNames, "toolConfig.functionCallingConfig", map[string]string{"auto": `{"mode":"AUTO"}`, "required": `{"mode":"ANY"}`}, true},
		{"deployment:google-cloud-muse-ember-1.1", "tools.#.name", "tool_choice", map[string]string{"auto": `"auto"`, "required": `"required"`}, true},
		{"deployment:google-cloud-deepseek-v4.1-flash-1017", chatNames, "tool_choice", map[string]string{"auto": `"auto"`, "required": `"required"`}, true},
		{"deployment:chutes-glm-5.2", chatNames, "tool_choice", map[string]string{"auto": `"auto"`, "required": `"required"`}, false},
		{"provider:openai gpt-5.5", "tools.#.name", "tool_choice", nil, true},
		{"deployment:azure-gpt-5.6-sol", "tools.#.name", "tool_choice", nil, true},
		{"route:openai-chat-completions gpt-5.5", chatNames, "tool_choice", nil, true},
		{"deployment:azure-gpt-5.6-sol route:azure-chat-completions", chatNames, "tool_choice", nil, true},
	} {
		for path, request := range requests {
			chatRoute := strings.Contains(model.name, "route:")
			if chatRoute && path == "/v1/responses" {
				continue
			}
			t.Run(model.name+" "+path, func(t *testing.T) {
				if model.fallback {
					catalogtest.UseFallback(t)
				}
				for _, mode := range []string{"auto", "required"} {
					fields, _, _ := providerBody(t, path, `{"model":"`+model.name+`",`+request+`,"tool_choice":`+choice(path, mode)+`}`)
					body, err := json.Marshal(fields)
					if err != nil {
						t.Fatal(err)
					}
					wantNames, want := []string{"look", "save"}, model.want[mode]
					if model.want == nil {
						// A Chat request to OpenAI's models goes out in the Responses form, except where the
						// client names the other route.
						wantNames, want = []string{"look", "list", "save"}, choice("/v1/responses", mode)
						if chatRoute {
							want = choice(path, mode)
						}
					}
					var names []string
					for _, name := range gjson.GetBytes(body, model.names).Array() {
						names = append(names, name.Str)
					}
					if sent := gjson.GetBytes(body, model.choice).Raw; !slices.Equal(names, wantNames) || !sameJSON(t, []byte(sent), []byte(want)) {
						t.Errorf("%s: sent the tools %v with %s, want %v with %s", mode, names, sent, wantNames, want)
					}
				}
			})
		}
	}
}

// Beside functions, a list names a custom tool of OpenAI's models, which get it as sent, and one of
// Claude's web tools by its type. Claude gets only the tools and the servers that the list names, and the list
// of a server's tools only with the server, without which Claude refuses it. The name of a function names no
// namespace.
func TestAllowedToolsNameTheOtherKindsOfTools(t *testing.T) {
	catalogtest.UseFallback(t)
	const custom = `{"model":"route:openai-chat-completions gpt-5.5","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"look"}},` +
		`{"type":"custom","custom":{"name":"note"}}],"tool_choice":{"type":"allowed_tools","allowed_tools":{"mode":"required","tools":[{"type":"custom","custom":{"name":"note"}}]}}}`
	fields, _, _ := providerBody(t, "/v1/chat/completions", custom)
	if want := gjson.Get(custom, "tool_choice").Raw; !sameJSON(t, fields["tool_choice"], []byte(want)) {
		t.Errorf("OpenAI gets %s on Chat Completions, want %s", fields["tool_choice"], want)
	}
	fields, _, _ = providerBody(t, "/v1/chat/completions", strings.Replace(custom, "route:openai-chat-completions gpt-5.5", "deployment:azure-gpt-5.6-sol", 1))
	if want := `{"type":"allowed_tools","mode":"required","tools":[{"type":"custom","name":"note"}]}`; !sameJSON(t, fields["tool_choice"], []byte(want)) {
		t.Errorf("Azure gets %s, want %s", fields["tool_choice"], want)
	}
	const claude = `{"model":"deployment:anthropic-claude-haiku-5-5","tools":[{"type":"function","name":"look","parameters":{"type":"object","properties":{"city":{"type":"string"}}}},{"type":"web_search_20250305"},{"type":"web_fetch_20250910"},` +
		`{"type":"namespace","name":"look","description":"Maps.","tools":[{"type":"function","name":"up","parameters":{"type":"object","properties":{}}}]},` +
		`{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","require_approval":"never"}],` +
		`"input":[{"role":"user","content":"hi"},{"type":"mcp_list_tools","id":"mcpl_1","server_label":"wiki","tools":[{"name":"read","input_schema":{"type":"object"}}]},` +
		`{"type":"mcp_call","id":"mcptoolu_1","server_label":"wiki","name":"read","arguments":"{}","output":"1 Overview","status":"completed"},` +
		`{"role":"assistant","content":"One page."},{"role":"user","content":"Thanks"}],"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[`
	for _, test := range []struct{ allowed, want, server, blocks string }{
		{`{"type":"function","name":"look"}`, "look", "", "text mcp_tool_use mcp_tool_result text text"},
		{`{"type":"web_fetch_20250910"}`, "web_fetch", "", "text mcp_tool_use mcp_tool_result text text"},
		{`{"type":"web_fetch_20250910"},{"type":"function","name":"look"},{"type":"web_search_20250305"}`, "look web_search web_fetch", "", "text mcp_tool_use mcp_tool_result text text"},
		{`{"type":"function","name":"look"},{"type":"code_interpreter"}`, "look", "", "text mcp_tool_use mcp_tool_result text text"},
		{`{"type":"mcp","server_label":"wiki"}`, "", "wiki", "text mcp_tool_listing mcp_tool_use mcp_tool_result text text"},
	} {
		fields, ctx, _ := providerBody(t, "/v1/responses", claude+test.allowed+`]}}`)
		body, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		var names, blocks []string
		for _, name := range gjson.GetBytes(body, "tools.#.name").Array() {
			names = append(names, name.Str)
		}
		for _, block := range gjson.GetBytes(body, "messages.#.content.#.type|@flatten").Array() {
			blocks = append(blocks, block.Str)
		}
		if server := gjson.GetBytes(body, "mcp_servers.0.name").Str; strings.Join(names, " ") != test.want || server != test.server {
			t.Errorf("%s: Claude gets the tools %v and the server %q, want %s and %q", test.allowed, names, server, test.want, test.server)
		}
		if strings.Join(blocks, " ") != test.blocks || len(claudeMCPBetas(ctx)) != 1 {
			t.Errorf("%s: Claude gets the blocks %v under %v, want %s", test.allowed, blocks, claudeMCPBetas(ctx), test.blocks)
		}
	}
	namespace := requestCheckError(t, "/v1/responses", claude+`{"type":"namespace","name":"look"}]}}`)
	if want := "tool_choice.tools[0].type is not supported on deployment anthropic-claude-haiku-5-5."; namespace == nil || !strings.Contains(namespace.Error(), want) {
		t.Errorf("a namespace in the list: %v, want %q", namespace, want)
	}
	// A list of nothing that Claude has allows no call.
	if fields, _, _ := providerBody(t, "/v1/responses", claude+`{"type":"computer_20251124"}]}}`); !sameJSON(t, fields["tool_choice"], []byte(`{"type":"none"}`)) {
		t.Errorf("a list of a tool that Claude does not have gives the choice %s", fields["tool_choice"])
	}
	// A choice that forces one tool names a function or a web tool, which is what Claude's own can force.
	for _, other := range []string{`{"type":"mcp","server_label":"wiki"}`, `{"type":"namespace","name":"look"}`} {
		err := requestCheckError(t, "/v1/responses", claude[:strings.Index(claude, `{"type":"allowed_tools"`)]+other+`}`)
		if want := "tool_choice.type is not supported on deployment anthropic-claude-haiku-5-5."; err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", other, err, want)
		}
	}
}

// A model that takes neither a list nor custom tools gets the tools that the list names, as functions.
func TestAllowedCustomToolReachesAModelThatTakesNoList(t *testing.T) {
	fields, _, _ := providerBody(t, "/v1/chat/completions", `{"model":"deployment:azure-grok-4.7-v1","messages":[{"role":"user","content":"hi"}],`+
		`"tools":[{"type":"function","function":{"name":"look"}},{"type":"custom","custom":{"name":"note"}},{"type":"custom","custom":{"name":"draw"}}],`+
		`"tool_choice":{"type":"allowed_tools","allowed_tools":{"mode":"required","tools":[{"type":"custom","custom":{"name":"note"}}]}}}`)
	if string(fields["tool_choice"]) != `"required"` || gjson.GetBytes(fields["tools"], "#.function.name").Raw != `["note"]` {
		t.Errorf("Grok gets the tools %s with %s", fields["tools"], fields["tool_choice"])
	}
}

// allowedToolsRequest is a client's request for a recorded exchange of OpenAI or Azure.
func allowedToolsRequest(t *testing.T, recorded providerExchange) (path, body string) {
	t.Helper()
	if strings.HasSuffix(recorded.Request.Path, "/chat/completions") {
		return "/v1/chat/completions", customToolsChatRequest(t, recorded)
	}
	return "/v1/responses", cutToolCallRequest(t, recorded)
}

// OpenAI and Azure get each list as the client wrote it, also one that names a function twice or one that is
// not declared, which they refuse themselves (captures openai/chat-allowed-tools and
// openai/responses-allowed-tools). The gateway refuses what no model could get in its own words: a mode that is
// none of a list's, and a list without tools.
func TestAllowedToolsAreCheckedAsOpenAITakesThem(t *testing.T) {
	catalogtest.UseFallback(t)
	for _, id := range []string{"openai/chat-allowed-tools", "openai/responses-allowed-tools"} {
		checked := 0
		for name, recorded := range providerCapture(t, id) {
			if recorded.Provider == "google-cloud" {
				continue
			}
			checked++
			_, list, _ := strings.Cut(name, ": ")
			path, body := allowedToolsRequest(t, recorded)
			if refusal := map[string]string{"the mode none": "Invalid value: 'none'. Supported values are: 'auto' and 'required'.", "no tools": "Missing required parameter: "}[list]; refusal != "" {
				if err := requestCheckError(t, path, body); err == nil || !strings.HasPrefix(err.Error(), refusal) || recorded.Response.Status != 400 {
					t.Errorf("%s, %s: the provider answered %d and the checks %v", id, name, recorded.Response.Status, err)
				}
				continue
			}
			fields, _, _ := providerBody(t, path, body)
			for _, field := range []string{"tool_choice", "tools"} {
				if want := gjson.GetBytes(recorded.Request.Body, field).Raw; !sameJSON(t, fields[field], []byte(want)) {
					t.Errorf("%s, %s: sent %s %s, want %s", id, name, field, fields[field], want)
				}
			}
		}
		if checked != 16 {
			t.Errorf("%s: checked %d lists", id, checked)
		}
	}
}

// A malformed list on Chat Completions fails with the member that is wrong, for every model.
func TestMalformedAllowedToolsAreRefused(t *testing.T) {
	catalogtest.UseFallback(t)
	const look = `{"type":"function","function":{"name":"look"}}`
	missing := func(path string) string { return "Missing required parameter: 'tool_choice." + path + "'." }
	mode := func(word string) string {
		return "Invalid value: '" + word + "'. Supported values are: 'auto' and 'required'."
	}
	for _, test := range []struct{ choice, want string }{
		{`{"type":"allowed_tools"}`, missing("allowed_tools")},
		{`{"type":"allowed_tools","allowed_tools":null}`, missing("allowed_tools")},
		{`{"type":"allowed_tools","allowed_tools":["look"]}`, "Invalid type for 'tool_choice.allowed_tools': expected an object, but got an array instead."},
		// The form of the Responses API.
		{`{"type":"allowed_tools","mode":"auto","tools":[{"type":"function","name":"look"}]}`, missing("allowed_tools")},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":[{"type":"function","name":"look"}]}}`, missing("allowed_tools.tools[0].function")},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"none","tools":[` + look + `]}}`, mode("none")},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"validated","tools":[` + look + `]}}`, mode("validated")},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto"}}`, missing("allowed_tools.tools")},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":null}}`, missing("allowed_tools.tools")},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":5}}`, "Invalid type for 'tool_choice.allowed_tools.tools': expected an array, but got an integer instead."},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":[]}}`, missing("allowed_tools.tools")},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":["look"]}}`, "Invalid type for 'tool_choice.allowed_tools.tools[0]': expected an object, but got a string instead."},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":[` + look + `,null]}}`, "Invalid type for 'tool_choice.allowed_tools.tools[1]': expected an object, but got null instead."},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":[{"type":"web_search"}]}}`, "Invalid value: 'web_search'. Supported values are: 'custom' and 'function'."},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":[{"type":"function"}]}}`, missing("allowed_tools.tools[0].function")},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":[{"type":"function","function":{}}]}}`, missing("allowed_tools.tools[0].function.name")},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":[{"type":"function","function":{"name":5}}]}}`, "Invalid type for 'tool_choice.allowed_tools.tools[0].function.name': expected a string, but got an integer instead."},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":[{"type":"custom","function":{"name":"look"}}]}}`, missing("allowed_tools.tools[0].custom")},
	} {
		for _, model := range []string{"provider:openai gpt-5.5", "deployment:anthropic-claude-haiku-5-5", "deployment:google-ai-studio-gemini-3.8-flash", "deployment:google-cloud-deepseek-v4.1-flash-1017"} {
			err := requestCheckError(t, "/v1/chat/completions", `{"model":"`+model+`","messages":[{"role":"user","content":"hi"}],"tools":[`+look+`],"tool_choice":`+test.choice+`}`)
			if err == nil || err.Error() != test.want {
				t.Errorf("%s, %s: %v, want %q", model, test.choice, err, test.want)
			}
		}
	}
	// Without a mode, the model decides whether it calls a tool, and a list whose tools no request declares
	// leaves it none.
	for choice, want := range map[string]string{
		`{"type":"allowed_tools","allowed_tools":{"tools":[` + look + `]}}`:                                                     `{"type":"auto"}`,
		`{"type":"allowed_tools","allowed_tools":{"mode":"required","tools":[{"type":"function","function":{"name":"list"}}]}}`: `{"type":"none"}`,
	} {
		fields, _, _ := providerBody(t, "/v1/chat/completions", `{"model":"deployment:anthropic-claude-haiku-5-5","messages":[{"role":"user","content":"hi"}],"tools":[`+look+`],"tool_choice":`+choice+`}`)
		if !sameJSON(t, fields["tool_choice"], []byte(want)) {
			t.Errorf("%s: Claude gets the choice %s, want %s", choice, fields["tool_choice"], want)
		}
	}
}

// A choice that names a function reaches every model as the client wrote it. OpenAI's models then call that
// function once and nothing else, whatever the prompt asks for, while Claude and Meta's models can call it more
// than once (capture openai/named-tool-choice), which only the client's own parallel_tool_calls rules out.
func TestNamedFunctionReachesEveryModel(t *testing.T) {
	catalogtest.UseFallback(t)
	const parameters = `"parameters":{"type":"object","properties":{"city":{"type":"string"}}}`
	requests := map[string]string{
		"/v1/chat/completions": `"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"look",` + parameters + `}},{"type":"function","function":{"name":"list",` + parameters + `}}]`,
		"/v1/responses":        `"input":"hi","tools":[{"type":"function","name":"look",` + parameters + `},{"type":"function","name":"list",` + parameters + `}]`,
	}
	named := map[string]string{
		"/v1/chat/completions": `{"type":"function","function":{"name":"look"}}`,
		"/v1/responses":        `{"type":"function","name":"look"}`,
	}
	routes := map[string]string{
		"/v1/chat/completions": "route:openai-chat-completions gpt-5.5",
		"/v1/responses":        "route:openai-responses gpt-5.5",
	}
	for path, request := range requests {
		for _, test := range []struct {
			name, model, choice, want string
		}{
			{"Claude", "deployment:anthropic-claude-haiku-5-5", named[path], `{"type":"tool","name":"look"}`},
			{"Claude, several calls allowed", "deployment:anthropic-claude-haiku-5-5", named[path] + `,"parallel_tool_calls":true`, `{"type":"tool","name":"look"}`},
			{"Claude, one call", "deployment:anthropic-claude-haiku-5-5", named[path] + `,"parallel_tool_calls":false`, `{"type":"tool","name":"look","disable_parallel_tool_use":true}`},
			{"Claude, any tool", "deployment:anthropic-claude-haiku-5-5", `"required"`, `{"type":"any"}`},
			{"Claude on Azure", "deployment:azure-claude-haiku-5-5-v2", named[path], `{"type":"tool","name":"look"}`},
			// A Chat request to OpenAI's models goes out in the Responses form, except where the
			// client names the other route.
			{"OpenAI", "provider:openai gpt-5.5", named[path], named["/v1/responses"]},
			{"OpenAI's route of the client", routes[path], named[path], named[path]},
			{"Azure", "deployment:azure-gpt-5.6-sol", named[path], named["/v1/responses"]},
		} {
			t.Run(test.name+" "+path, func(t *testing.T) {
				fields, _, _ := providerBody(t, path, `{"model":"`+test.model+`",`+request+`,"tool_choice":`+test.choice+`}`)
				if !sameJSON(t, fields["tool_choice"], []byte(test.want)) || fields["parallel_tool_calls"] != nil {
					t.Errorf("the provider gets tool_choice %s and parallel_tool_calls %s, want %s alone", fields["tool_choice"], fields["parallel_tool_calls"], test.want)
				}
			})
		}
	}

	capture := providerCapture(t, "openai/named-tool-choice")
	for _, name := range []string{"google-cloud muse", "google-cloud muse, one call"} {
		took := exchange(t, capture, name)
		if sent, _ := museSent(t, "/v1/responses", museClientRequest(t, took)); !sameJSON(t, sent, took.Request.Body) {
			t.Errorf("%s: sent %s, Google took %s", name, sent, took.Request.Body)
		}
	}
}

// Claude's web tools are forced by their type on the Responses route, as OpenAI's are, and Claude
// gets the name of the tool. The model can go on to the client's functions after the result
// (capture anthropic/tool-choice).
func TestResponsesForcesClaudesWebTools(t *testing.T) {
	catalogtest.UseFallback(t)
	const weather = `{"type":"function","name":"get_weather","parameters":{"type":"object","properties":{"city":{"type":"string"}}}}`
	for tool, want := range map[string]string{
		"web_search_20250305": `{"type":"tool","name":"web_search"}`,
		"web_search":          `{"type":"tool","name":"web_search"}`,
		"web_fetch_20250910":  `{"type":"tool","name":"web_fetch"}`,
	} {
		fields, _, _ := providerBody(t, "/v1/responses", `{"model":"deployment:anthropic-claude-haiku-5-5","input":"hi","tools":[{"type":"`+tool+`"},`+weather+`],"tool_choice":{"type":"`+tool+`"}}`)
		if !sameJSON(t, fields["tool_choice"], []byte(want)) {
			t.Errorf("%s: Claude gets tool_choice %s, want %s", tool, fields["tool_choice"], want)
		}
	}
	for _, name := range []string{"web fetch before a client tool", "web fetch before a client tool, streamed"} {
		_, ctx, state := providerBody(t, "/v1/responses", `{"model":"deployment:anthropic-claude-haiku-5-5","input":"hi","tools":[{"type":"web_fetch_20250910"},`+weather+`],"tool_choice":{"type":"web_fetch_20250910"}}`)
		output, err := claudeMCPReply(t, ctx, state, exchange(t, providerCapture(t, "anthropic/tool-choice"), name))
		if err != nil {
			t.Fatalf("%s refused: %v", name, err)
		}
		if got := itemCalls(output); !slices.Equal(got, []string{"web_fetch", "get_weather"}) {
			t.Errorf("%s: the client gets the calls %v", name, got)
		}
	}
}

// A choice of an MCP server binds OpenAI's model to its first call alone. The reply of a model that
// goes on to a function passes, whole and streamed (capture openai/named-tool-choice).
func TestForcedServerLeavesTheFunctionsCallable(t *testing.T) {
	catalogtest.UseFallback(t)
	capture := providerCapture(t, "openai/named-tool-choice")
	state := func(recorded providerExchange) *State {
		t.Helper()
		_, _, state := providerBody(t, "/v1/responses", cutToolCallRequest(t, recorded))
		return state
	}
	whole := exchange(t, capture, "openai MCP server before a function")
	if err := state(whole).reply.readResponses(whole.responsesReply(t)); err != nil {
		t.Errorf("the reply is refused: %v", err)
	}
	streamed := exchange(t, capture, "openai MCP server before a function, streamed")
	checked := state(streamed)
	for _, event := range streamed.responsesStream(t) {
		if err := checked.reply.readEvent(event); err != nil {
			t.Fatalf("%s is refused: %v", event.Type, err)
		}
	}
	if hostedCallsOf(checked) != 1 || checked.reply.responses.clientCalls != 1 {
		t.Errorf("counted %d hosted and %d client calls", hostedCallsOf(checked), checked.reply.responses.clientCalls)
	}
}

// A forced tool that the provider runs leaves every other tool callable after its first call, so
// the hold takes the calls of all of them, as without the choice.
func TestForcedHostedToolHoldsEveryTool(t *testing.T) {
	catalogtest.UseFallback(t)
	for name, request := range map[string]string{
		"Claude": `{"model":"deployment:anthropic-claude-haiku-5-5","max_output_tokens":64,"input":"hi","tools":[{"type":"web_fetch_20250910"},{"type":"web_search_20250305"}]`,
		"OpenAI": `{"model":"provider:openai gpt-5.5","max_output_tokens":64,"input":"hi","tools":[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","require_approval":"never"},{"type":"web_search"}]`,
	} {
		forced := `{"type":"web_fetch_20250910"}`
		if name == "OpenAI" {
			forced = `{"type":"mcp","server_label":"wiki"}`
		}
		free, held := heldMeters(t, request+`}`), heldMeters(t, request+`,"tool_choice":`+forced+`}`)
		if held["web_search_calls"] == "" || !maps.Equal(held, free) {
			t.Errorf("%s: a forced tool holds %v, and no choice %v", name, held, free)
		}
	}
}

// heldMeters gives the quantity of each meter that the hold of a Responses request reserves, the
// web searches of every provider as web_search_calls.
func heldMeters(t *testing.T, body string) map[string]string {
	t.Helper()
	_, state := heldInputTokens(t, body)
	held := map[string]string{}
	for _, meter := range state.Hold.Meters {
		key := meter.MeterKey
		if strings.HasSuffix(key, "web_search_calls") {
			key = "web_search_calls"
		}
		held[key] = meter.Quantity
	}
	return held
}

// A model server can call a named function more than once, and vLLM ends a reply to such a choice with
// finish_reason stop. The client gets every call as the server wrote it, and tool_calls, whole and streamed
// (capture chutes/tool-choice).
func TestCallsOfANamedFunctionReachTheChatClient(t *testing.T) {
	catalogtest.UseFallbackOf(t, "chutes")
	capture := providerCapture(t, "chutes/tool-choice")
	models := map[string]string{"Ergo": "ergo", "Gemma 4": "gemma-4-26b-a4b"}
	// state is that of a client's request for a recorded exchange, with another choice when one is given.
	state := func(model string, recorded providerExchange, choice string) *State {
		t.Helper()
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(recorded.Request.Body, &fields); err != nil {
			t.Fatal(err)
		}
		fields["model"], _ = json.Marshal(models[model])
		if choice != "" {
			fields["tool_choice"] = json.RawMessage(choice)
		}
		body, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return resolveChutesState(t, string(body))
	}
	check := func(t *testing.T, model, reason string, calls map[uint16]string) {
		t.Helper()
		cities := map[string][]string{"Ergo": {"Paris"}, "Gemma 4": {"Paris", "Rome", "Paris"}}[model]
		if reason != "tool_calls" || len(calls) != len(cities) {
			t.Fatalf("the client gets %q after the calls %v", reason, calls)
		}
		for index, city := range cities {
			if got := gjson.Get(calls[uint16(index)], "city").Str; got != city {
				t.Errorf("call %d is for %q, want %q", index, got, city)
			}
		}
	}
	for model := range models {
		t.Run(model, func(t *testing.T) {
			recorded := exchange(t, capture, model)
			reply, state := googleChatReply(t, recorded), state(model, recorded, "")
			if err := state.Adapter.IngestResponse(state, &schemas.BifrostResponse{ChatResponse: reply}, nil); err != nil {
				t.Fatal(err)
			}
			calls := map[uint16]string{}
			for index, call := range reply.Choices[0].Message.ChatAssistantMessage.ToolCalls {
				calls[uint16(index)] = call.Function.Arguments
			}
			check(t, model, *reply.Choices[0].FinishReason, calls)
		})
		t.Run(model+" streamed", func(t *testing.T) {
			recorded := exchange(t, capture, model+", streamed")
			state := state(model, recorded, "")
			reason, calls := "", map[uint16]string{}
			for _, chunk := range chatStreamThroughCore(t, model, recorded.Response.Events) {
				if err := state.Adapter.IngestChunk(state, chunk); err != nil {
					t.Fatal(err)
				}
				for _, choice := range chunk.BifrostChatResponse.Choices {
					if choice.FinishReason != nil {
						reason = *choice.FinishReason
					}
					if choice.ChatStreamResponseChoice != nil && choice.Delta != nil {
						for _, call := range choice.Delta.ToolCalls {
							calls[call.Index] += call.Function.Arguments
						}
					}
				}
			}
			check(t, model, reason, calls)
		})
	}

	// A reply that the output limit cut says so, with the calls before the cut.
	recorded := exchange(t, capture, "Gemma 4")
	reply, cut := googleChatReply(t, recorded), state("Gemma 4", recorded, "")
	reply.Choices[0].FinishReason = new("length")
	calls := reply.Choices[0].Message.ChatAssistantMessage.ToolCalls
	calls[len(calls)-1].Function.Arguments = `{"city":"Par`
	if err := cut.Adapter.IngestResponse(cut, &schemas.BifrostResponse{ChatResponse: reply}, nil); err != nil {
		t.Fatal(err)
	}
	if reason, got := *reply.Choices[0].FinishReason, len(reply.Choices[0].Message.ChatAssistantMessage.ToolCalls); reason != "length" || got != 3 {
		t.Errorf("a cut reply: the client gets %s after %d calls", reason, got)
	}
}
