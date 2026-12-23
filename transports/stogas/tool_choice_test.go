package stogas

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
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
			_, err := catalog.ResolveRequest(catalog.RequestInput{Body: []byte(`{"model":"` + deployment + `",` + test.body + `}`), Method: "POST", Path: test.path})
			if refusal := catalog.PublicError(err); err == nil || refusal.StatusCode != 400 || refusal.Param != "tool_choice" || refusal.Message != test.want {
				t.Errorf("%+v, want %q", refusal, test.want)
			}
			// A list that leaves the choice to the model forces none.
			if !strings.Contains(test.body, `"required"`) || !strings.Contains(test.body, "allowed_tools") {
				return
			}
			fields, _, _ := providerBody(t, test.path, `{"model":"`+deployment+`",`+strings.Replace(test.body, `"required"`, `"auto"`, 1)+`}`)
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
				config := organizationPolicy(t, `{"routing":{"deployments":{"allow":["`+gemini+`","`+gpt+`"]},"sort":[{"deployments":["`+gemini+`","`+gpt+`"]}]}}`)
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
				types := []string{"web_search"}
				if strings.Contains(test.tools, function) {
					types = append(types, "function")
				}
				simulation := catalog.SimulateRouting(catalog.RequestInput{Policy: config, AvailableCredentials: credentials}, catalog.RouteResponses, "", "", "", types, json.RawMessage(test.choice))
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
		{"anthropic-claude-haiku-5-5", "tools.#.name", "tool_choice", map[string]string{"auto": `{"type":"auto"}`, "required": `{"type":"any"}`}, true},
		{"azure-claude-haiku-5-5-v2", "tools.#.name", "tool_choice", map[string]string{"auto": `{"type":"auto"}`, "required": `{"type":"any"}`}, true},
		{"google-cloud-gemini-3.8-flash", geminiNames, "toolConfig.functionCallingConfig", map[string]string{"auto": `{"mode":"AUTO"}`, "required": `{"mode":"ANY"}`}, true},
		{"google-ai-studio-gemini-3.8-flash", geminiNames, "toolConfig.functionCallingConfig", map[string]string{"auto": `{"mode":"AUTO"}`, "required": `{"mode":"ANY"}`}, true},
		{"google-cloud-muse-ember-1.1", "tools.#.name", "tool_choice", map[string]string{"auto": `"auto"`, "required": `"required"`}, true},
		{"google-cloud-deepseek-v4.1-flash-1017", chatNames, "tool_choice", map[string]string{"auto": `"auto"`, "required": `"required"`}, true},
		{"chutes-glm-5.2", chatNames, "tool_choice", map[string]string{"auto": `"auto"`, "required": `"required"`}, false},
		{"provider:openai gpt-5.5", "tools.#.name", "tool_choice", nil, true},
		{"azure-gpt-5.6-sol", "tools.#.name", "tool_choice", nil, true},
		{"route:openai-chat-completions gpt-5.5", chatNames, "tool_choice", nil, true},
		{"azure-gpt-5.6-sol route:azure-chat-completions", chatNames, "tool_choice", nil, true},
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
// Claude's web tools by its type. Claude's tool_choice names no MCP server, so a list keeps every
// server from Claude, with the lists of its tools, which Claude refuses without the server. The name of a
// function names no namespace.
func TestAllowedToolsNameTheOtherKindsOfTools(t *testing.T) {
	catalogtest.UseFallback(t)
	const custom = `{"model":"route:openai-chat-completions gpt-5.5","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"look"}},` +
		`{"type":"custom","custom":{"name":"note"}}],"tool_choice":{"type":"allowed_tools","allowed_tools":{"mode":"required","tools":[{"type":"custom","custom":{"name":"note"}}]}}}`
	fields, _, _ := providerBody(t, "/v1/chat/completions", custom)
	if want := gjson.Get(custom, "tool_choice").Raw; !sameJSON(t, fields["tool_choice"], []byte(want)) {
		t.Errorf("OpenAI gets %s on Chat Completions, want %s", fields["tool_choice"], want)
	}
	fields, _, _ = providerBody(t, "/v1/chat/completions", strings.Replace(custom, "route:openai-chat-completions gpt-5.5", "azure-gpt-5.6-sol", 1))
	if want := `{"type":"allowed_tools","mode":"required","tools":[{"type":"custom","name":"note"}]}`; !sameJSON(t, fields["tool_choice"], []byte(want)) {
		t.Errorf("Azure gets %s, want %s", fields["tool_choice"], want)
	}
	const claude = `{"model":"anthropic-claude-haiku-5-5","tools":[{"type":"function","name":"look","parameters":{"type":"object","properties":{"city":{"type":"string"}}}},{"type":"web_search_20250305"},{"type":"web_fetch_20250910"},` +
		`{"type":"namespace","name":"look","description":"Maps.","tools":[{"type":"function","name":"up","parameters":{"type":"object","properties":{}}}]},` +
		`{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com","require_approval":"never"}],` +
		`"input":[{"role":"user","content":"hi"},{"type":"mcp_list_tools","id":"mcpl_1","server_label":"wiki","tools":[{"name":"read","input_schema":{"type":"object"}}]},` +
		`{"type":"mcp_call","id":"mcptoolu_1","server_label":"wiki","name":"read","arguments":"{}","output":"1 Overview","status":"completed"},` +
		`{"role":"assistant","content":"One page."},{"role":"user","content":"Thanks"}],"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[`
	for _, test := range []struct{ allowed, want string }{
		{`{"type":"function","name":"look"}`, "look"},
		{`{"type":"web_fetch_20250910"}`, "web_fetch"},
		{`{"type":"web_fetch_20250910"},{"type":"function","name":"look"},{"type":"web_search_20250305"}`, "look web_search web_fetch"},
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
		if strings.Join(names, " ") != test.want || fields["mcp_servers"] != nil {
			t.Errorf("%s: Claude gets the tools %v and the servers %s, want %s", test.allowed, names, fields["mcp_servers"], test.want)
		}
		if want := "text mcp_tool_use mcp_tool_result text text"; strings.Join(blocks, " ") != want || !slices.Equal(claudeMCPBetas(ctx), []string{anthropicprovider.AnthropicMCPClientBetaHeader}) {
			t.Errorf("%s: Claude gets the blocks %v under %v, want %s", test.allowed, blocks, claudeMCPBetas(ctx), want)
		}
	}
	for _, other := range []string{`{"type":"code_interpreter"}`, `{"type":"mcp","server_label":"wiki"}`, `{"type":"computer_20251124"}`} {
		err := requestCheckError(t, "/v1/responses", claude+other+`]}}`)
		if want := "tool_choice can select only function, web_search and web_fetch tools on Claude"; err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", other, err, want)
		}
	}
}

// Another model that takes custom tools gets those that a list names, without the list.
func TestAllowedCustomToolReachesAModelThatTakesNoList(t *testing.T) {
	fields, _, _ := providerBody(t, "/v1/chat/completions", `{"model":"azure-grok-4.7-v1","messages":[{"role":"user","content":"hi"}],`+
		`"tools":[{"type":"function","function":{"name":"look"}},{"type":"custom","custom":{"name":"note"}},{"type":"custom","custom":{"name":"draw"}}],`+
		`"tool_choice":{"type":"allowed_tools","allowed_tools":{"mode":"required","tools":[{"type":"custom","custom":{"name":"note"}}]}}}`)
	if string(fields["tool_choice"]) != `"required"` || !sameJSON(t, fields["tools"], []byte(`[{"type":"custom","custom":{"name":"note"}}]`)) {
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

// OpenAI and Azure get each list that they took as the client wrote it (captures
// openai/chat-allowed-tools and openai/responses-allowed-tools). The gateway refuses the lists that
// they refused, except one that names a function twice, which Chat Completions alone refuses. It
// also refuses a list without a mode, which OpenAI documents as required and which says whether the
// reply must hold a call.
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
			err := requestCheckError(t, path, body)
			if taken := recorded.Response.Status == 200 && list != "no mode" || list == "the same function twice"; taken != (err == nil) {
				t.Errorf("%s, %s: the provider answered %d and the checks %v", id, name, recorded.Response.Status, err)
				continue
			}
			if err != nil {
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
	for _, test := range []struct{ choice, want string }{
		{`{"type":"allowed_tools"}`, "tool_choice.allowed_tools must be an object"},
		{`{"type":"allowed_tools","allowed_tools":null}`, "tool_choice.allowed_tools must be an object"},
		{`{"type":"allowed_tools","allowed_tools":["look"]}`, "tool_choice.allowed_tools[0] has an invalid type or value"},
		// The form of the Responses API.
		{`{"type":"allowed_tools","mode":"auto","tools":[{"type":"function","name":"look"}]}`, "tool_choice.mode is not supported"},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":[{"type":"function","name":"look"}]}}`, "tool_choice.allowed_tools.tools[0].name is not supported"},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto","strict":true,"tools":[` + look + `]}}`, "tool_choice.allowed_tools.strict is not supported"},
		{`{"type":"allowed_tools","allowed_tools":{"tools":[` + look + `]}}`, "tool_choice.allowed_tools.mode must be auto or required"},
		{`{"type":"allowed_tools","allowed_tools":{"mode":null,"tools":[` + look + `]}}`, "tool_choice.allowed_tools.mode must be auto or required"},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"none","tools":[` + look + `]}}`, "tool_choice.allowed_tools.mode must be auto or required"},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"validated","tools":[` + look + `]}}`, "tool_choice.allowed_tools.mode must be auto or required"},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto"}}`, "tool_choice.allowed_tools.tools must list at least one tool"},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":null}}`, "tool_choice.allowed_tools.tools must list at least one tool"},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":5}}`, "tool_choice.allowed_tools.tools has an invalid type or value"},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":[]}}`, "tool_choice.allowed_tools.tools must list at least one tool"},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":["look"]}}`, "tool_choice.allowed_tools.tools[0] has an invalid type or value"},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":[` + look + `,null]}}`, "tool_choice.allowed_tools.tools[1].type must be function or custom"},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":[{"type":"web_search"}]}}`, "tool_choice.allowed_tools.tools[0].type must be function or custom"},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":[{"type":"function"}]}}`, "tool_choice.allowed_tools.tools[0].function must be an object"},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":[{"type":"function","function":{}}]}}`, "tool_choice.allowed_tools.tools[0] must name a function tool"},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":[{"type":"function","function":{"name":5}}]}}`, "tool_choice.allowed_tools.tools[0].function.name has an invalid type or value"},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":[{"type":"custom","function":{"name":"look"}}]}}`, "tool_choice.allowed_tools.tools[0].function is not supported"},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":[{"type":"custom","custom":{"name":"look"}}]}}`, "tool_choice.allowed_tools.tools[0] selects an unknown custom tool"},
		{`{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":[` + look + `,{"type":"function","function":{"name":"list"}}]}}`, "tool_choice.allowed_tools.tools[1] selects an unknown function tool"},
	} {
		for _, model := range []string{"provider:openai gpt-5.5", "anthropic-claude-haiku-5-5", "google-ai-studio-gemini-3.8-flash", "google-cloud-deepseek-v4.1-flash-1017"} {
			err := requestCheckError(t, "/v1/chat/completions", `{"model":"`+model+`","messages":[{"role":"user","content":"hi"}],"tools":[`+look+`],"tool_choice":`+test.choice+`}`)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("%s, %s: %v, want %q", model, test.choice, err, test.want)
			}
		}
	}
	const list = `"tool_choice":{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":[` + look + `]}}`
	if err := requestCheckError(t, "/v1/chat/completions", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],`+list+`}`); err == nil || !strings.Contains(err.Error(), "tool_choice requires supported tools") {
		t.Errorf("a list without tools: %v", err)
	}
}

// The client gets a reply that keeps to its list, whole and streamed. One that calls a declared tool
// outside the list fails, whatever the provider got, and so does an answer without a call under the
// mode required.
func TestRepliesKeepToTheAllowedTools(t *testing.T) {
	catalogtest.UseFallback(t)
	for _, id := range []string{"openai/chat-allowed-tools", "openai/responses-allowed-tools"} {
		for name, recorded := range providerCapture(t, id) {
			mode := gjson.GetBytes(recorded.Request.Body, "tool_choice.allowed_tools.mode").Str + gjson.GetBytes(recorded.Request.Body, "tool_choice.mode").Str
			if recorded.Response.Status != 200 || mode == "" {
				continue
			}
			t.Run(id+" "+name, func(t *testing.T) {
				path, body := allowedToolsRequest(t, recorded)
				check := func(reply string) error {
					_, _, state := providerBody(t, path, body)
					replayed := recorded
					replayed.Response.Body = json.RawMessage(reply)
					if path == "/v1/chat/completions" {
						return validateProviderChatResponse(state, recordedChatReply(t, replayed), false)
					}
					return validateProviderResponsesResponse(state, replayed.responsesReply(t))
				}
				reply := string(recorded.Response.Body)
				if err := check(reply); err != nil {
					t.Fatalf("the recorded reply is refused: %v", err)
				}
				// The lists name get_time or note, and leave out get_weather.
				outside := strings.NewReplacer(`"get_time"`, `"get_weather"`, `"note"`, `"get_weather"`).Replace(reply)
				if err := check(outside); outside == reply || !errors.Is(err, ErrProviderResponseMalformed) {
					t.Errorf("a call of a tool outside the list: %v", err)
				}
				text := reply
				var err error
				if path == "/v1/chat/completions" {
					text, _ = sjson.Set(text, "choices.0.finish_reason", "stop")
					text, _ = sjson.SetRaw(text, "choices.0.message", `{"role":"assistant","content":"No."}`)
				} else {
					text, err = sjson.SetRaw(text, "output", `[{"id":"msg_1","type":"message","status":"completed","role":"assistant","content":[{"type":"output_text","text":"No.","annotations":[]}]}]`)
				}
				if err != nil {
					t.Fatal(err)
				}
				if err := check(text); (mode == "required") != errors.Is(err, ErrProviderResponseMalformed) {
					t.Errorf("an answer without a call at mode %s: %v", mode, err)
				}
			})
		}
	}

	// Gemini gets only the named function, whole and streamed, on both interfaces.
	const parameters = `"parameters":{"type":"object","properties":{}}`
	call := func(name string) string {
		return geminiEvent(geminiCandidate("STOP", `{"functionCall":{"name":"`+name+`","args":{}},"thoughtSignature":"c2ln"}`), geminiUsage)
	}
	text := geminiEvent(geminiCandidate("STOP", `{"text":"No."}`), geminiUsage)
	for path, request := range map[string]string{
		geminiChatPath: `"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"look",` + parameters + `}},{"type":"function","function":{"name":"list",` + parameters + `}}],` +
			`"tool_choice":{"type":"allowed_tools","allowed_tools":{"mode":"MODE","tools":[{"type":"function","function":{"name":"look"}}]}}`,
		geminiResponsesPath: `"input":"hi","tools":[{"type":"function","name":"look",` + parameters + `},{"type":"function","name":"list",` + parameters + `}],` +
			`"tool_choice":{"type":"allowed_tools","mode":"MODE","tools":[{"type":"function","name":"look"}]}`,
	} {
		for _, stream := range []string{"false", "true"} {
			for _, test := range []struct {
				mode, event string
				passes      bool
			}{
				{"auto", call("look"), true}, {"required", call("look"), true}, {"auto", call("list"), false}, {"required", call("list"), false},
				{"auto", text, true}, {"required", text, false},
			} {
				body := `{"model":"google-ai-studio-gemini-3.8-flash","stream":` + stream + `,` + strings.Replace(request, "MODE", test.mode, 1) + `}`
				if _, err := runGemini(t, path, body, geminiEvents(test.event)); (err == nil) != test.passes {
					t.Errorf("%s, stream %s, mode %s, reply %s: %v", path, stream, test.mode, test.event, err)
				}
			}
		}
	}
}

// OpenAI's models call a function that tool_choice names once and nothing else, whatever the prompt
// asks for (capture openai/named-tool-choice). Claude and Meta's models can call more, so the
// gateway asks them for one call, on both of OpenAI's interfaces, also for a client that allows
// several calls in a turn.
func TestNamedFunctionIsCalledAlone(t *testing.T) {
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
			{"Claude", "anthropic-claude-haiku-5-5", named[path], `{"type":"tool","name":"look","disable_parallel_tool_use":true}`},
			{"Claude, several calls allowed", "anthropic-claude-haiku-5-5", named[path] + `,"parallel_tool_calls":true`, `{"type":"tool","name":"look","disable_parallel_tool_use":true}`},
			{"Claude, any tool", "anthropic-claude-haiku-5-5", `"required"`, `{"type":"any"}`},
			{"Claude on Azure", "azure-claude-haiku-5-5-v2", named[path], `{"type":"tool","name":"look","disable_parallel_tool_use":true}`},
			// A Chat request to OpenAI's models goes out in the Responses form, except where the
			// client names the other route.
			{"OpenAI", "provider:openai gpt-5.5", named[path], named["/v1/responses"]},
			{"OpenAI's route of the client", routes[path], named[path], named[path]},
			{"Azure", "azure-gpt-5.6-sol", named[path], named["/v1/responses"]},
		} {
			t.Run(test.name+" "+path, func(t *testing.T) {
				fields, _, _ := providerBody(t, path, `{"model":"`+test.model+`",`+request+`,"tool_choice":`+test.choice+`}`)
				if !sameJSON(t, fields["tool_choice"], []byte(test.want)) || fields["parallel_tool_calls"] != nil {
					t.Errorf("the provider gets tool_choice %s and parallel_tool_calls %s, want %s alone", fields["tool_choice"], fields["parallel_tool_calls"], test.want)
				}
			})
		}
	}

	// Google took one call of Muse Ember with the field that the gateway adds.
	capture := providerCapture(t, "openai/named-tool-choice")
	client := museClientRequest(t, exchange(t, capture, "google-cloud muse"))
	alone := exchange(t, capture, "google-cloud muse, one call")
	if sent, _ := museSent(t, "/v1/responses", client); !sameJSON(t, sent, alone.Request.Body) {
		t.Errorf("sent %s, Google took %s", sent, alone.Request.Body)
	}
	if got := museCalls(alone.responsesReply(t)); !slices.Equal(got, []string{"get_weather"}) {
		t.Errorf("Muse Ember called %v", got)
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
		fields, _, _ := providerBody(t, "/v1/responses", `{"model":"anthropic-claude-haiku-5-5","input":"hi","tools":[{"type":"`+tool+`"},`+weather+`],"tool_choice":{"type":"`+tool+`"}}`)
		if !sameJSON(t, fields["tool_choice"], []byte(want)) {
			t.Errorf("%s: Claude gets tool_choice %s, want %s", tool, fields["tool_choice"], want)
		}
	}
	for _, name := range []string{"web fetch before a client tool", "web fetch before a client tool, streamed"} {
		_, ctx, state := providerBody(t, "/v1/responses", `{"model":"anthropic-claude-haiku-5-5","input":"hi","tools":[{"type":"web_fetch_20250910"},`+weather+`],"tool_choice":{"type":"web_fetch_20250910"}}`)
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
// goes on to a function passes, whole and streamed (capture openai/named-tool-choice), and a reply
// to a named function that calls another one still fails.
func TestForcedServerLeavesTheFunctionsCallable(t *testing.T) {
	catalogtest.UseFallback(t)
	capture := providerCapture(t, "openai/named-tool-choice")
	state := func(recorded providerExchange) *State {
		t.Helper()
		_, _, state := providerBody(t, "/v1/responses", cutToolCallRequest(t, recorded))
		return state
	}
	whole := exchange(t, capture, "openai MCP server before a function")
	if err := validateProviderResponsesResponse(state(whole), whole.responsesReply(t)); err != nil {
		t.Errorf("the reply is refused: %v", err)
	}
	streamed := exchange(t, capture, "openai MCP server before a function, streamed")
	checked := state(streamed)
	for _, event := range streamed.responsesStream(t) {
		if err := validateProviderResponsesStream(checked, event); err != nil {
			t.Fatalf("%s is refused: %v", event.Type, err)
		}
	}
	if checked.responsesHostedCalls != 1 || checked.responsesClientCalls != 1 {
		t.Errorf("counted %d hosted and %d client calls", checked.responsesHostedCalls, checked.responsesClientCalls)
	}

	named := exchange(t, capture, "openai responses")
	if err := validateProviderResponsesResponse(state(named), named.responsesReply(t)); err != nil {
		t.Errorf("the named call is refused: %v", err)
	}
	other := named.responsesReply(t)
	for index := range other.Output {
		if call := other.Output[index].ResponsesToolMessage; call != nil && call.Name != nil {
			call.Name = schemas.Ptr("get_time")
		}
	}
	if err := validateProviderResponsesResponse(state(named), other); !errors.Is(err, ErrProviderResponseMalformed) {
		t.Errorf("a call of another function than the named one: %v", err)
	}
}

// A forced tool that the provider runs leaves every other tool callable after its first call, so
// the hold takes the calls of all of them, as without the choice.
func TestForcedHostedToolHoldsEveryTool(t *testing.T) {
	catalogtest.UseFallback(t)
	for name, request := range map[string]string{
		"Claude": `{"model":"anthropic-claude-haiku-5-5","max_output_tokens":64,"input":"hi","tools":[{"type":"web_fetch_20250910"},{"type":"web_search_20250305"}]`,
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

// A model server can repeat the call of a named function, and vLLM ends a reply to one with
// finish_reason stop. The client gets one whole call and tool_calls, whole and streamed, as OpenAI
// answers (capture chutes/tool-choice).
func TestNamedFunctionReachesTheChatClientOnce(t *testing.T) {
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
	check := func(t *testing.T, reason string, calls map[uint16]string) {
		t.Helper()
		var arguments struct{ City string }
		if reason != "tool_calls" || len(calls) != 1 || json.Unmarshal([]byte(calls[0]), &arguments) != nil || arguments.City != "Paris" {
			t.Errorf("the client gets %q after the calls %v", reason, calls)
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
			check(t, *reply.Choices[0].FinishReason, calls)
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
			check(t, reason, calls)
		})
	}

	// The output limit can cut a call that the client does not get. Its reply then ends after the
	// whole first call, while a client that takes every call reads that the limit cut the last.
	for _, test := range []struct {
		choice, want string
		calls        int
	}{
		{"", "tool_calls", 1},
		{`"required"`, "length", 3},
	} {
		recorded := exchange(t, capture, "Gemma 4")
		reply, state := googleChatReply(t, recorded), state("Gemma 4", recorded, test.choice)
		reply.Choices[0].FinishReason = schemas.Ptr("length")
		calls := reply.Choices[0].Message.ChatAssistantMessage.ToolCalls
		calls[len(calls)-1].Function.Arguments = `{"city":"Par`
		if err := state.Adapter.IngestResponse(state, &schemas.BifrostResponse{ChatResponse: reply}, nil); err != nil {
			t.Errorf("a cut reply to tool_choice %q: %v", test.choice, err)
			continue
		}
		if reason, got := *reply.Choices[0].FinishReason, len(reply.Choices[0].Message.ChatAssistantMessage.ToolCalls); reason != test.want || got != test.calls {
			t.Errorf("a cut reply to tool_choice %q: the client gets %s after %d calls, want %s after %d", test.choice, reason, got, test.want, test.calls)
		}
	}
}
