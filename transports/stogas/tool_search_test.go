package stogas

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/tidwall/gjson"
)

// toolSearchExchange returns an exchange of the provider capture openai/tool-search (gpt-5.4-mini,
// November 16, 2026) and its request, sent to an OpenAI deployment of the test catalog.
func toolSearchExchange(t *testing.T, name string) (providerExchange, string) {
	t.Helper()
	return toolSearchExchangeOf(t, "openai", name)
}

// toolSearchExchangeOf returns an exchange of a provider's tool search capture and its request,
// sent to a deployment of that provider in the test catalog. Azure's is capture azure/tool-search
// (gpt-5.6-sol, December 14, 2026).
func toolSearchExchangeOf(t *testing.T, provider, name string) (providerExchange, string) {
	t.Helper()
	recorded := exchange(t, providerCapture(t, provider+"/tool-search"), name)
	var body map[string]json.RawMessage
	if err := json.Unmarshal(recorded.Request.Body, &body); err != nil {
		t.Fatal(err)
	}
	body["model"] = json.RawMessage(`"provider:openai gpt-5.5"`)
	if provider == "azure" {
		body["model"] = json.RawMessage(`"deployment:azure-gpt-5.6-sol"`)
	}
	request, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return recorded, string(request)
}

// changedRequest returns a request with the fields that change replaces.
func changedRequest(t *testing.T, request string, change func(map[string]any)) string {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal([]byte(request), &body); err != nil {
		t.Fatal(err)
	}
	change(body)
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

// changedStream decodes the events of a recorded stream, each after change edits the items that
// it carries.
func changedStream(t *testing.T, recorded providerExchange, change func(item map[string]any)) []*schemas.BifrostResponsesStreamResponse {
	t.Helper()
	changed := recorded
	changed.Response.Events = make([]json.RawMessage, len(recorded.Response.Events))
	for index, data := range recorded.Response.Events {
		var event map[string]any
		if err := json.Unmarshal(data, &event); err != nil {
			t.Fatal(err)
		}
		if item, ok := event["item"].(map[string]any); ok {
			change(item)
		}
		if response, ok := event["response"].(map[string]any); ok {
			output, _ := response["output"].([]any)
			for _, item := range output {
				change(item.(map[string]any))
			}
		}
		encoded, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		changed.Response.Events[index] = encoded
	}
	return changed.responsesStream(t)
}

// completedOutput returns the output items of a recorded stream's last event as the gateway sends
// them on to the client.
func completedOutput(t *testing.T, recorded providerExchange) []json.RawMessage {
	t.Helper()
	events := recorded.responsesStream(t)
	last := events[len(events)-1]
	if last.Type != schemas.ResponsesStreamResponseTypeCompleted || last.Response == nil {
		t.Fatalf("%s ends with %s", recorded.Name, last.Type)
	}
	items := make([]json.RawMessage, 0, len(last.Response.Output))
	for index := range last.Response.Output {
		encoded, err := json.Marshal(&last.Response.Output[index])
		if err != nil {
			t.Fatal(err)
		}
		items = append(items, encoded)
	}
	return items
}

func TestOpenAIToolSearchStreamsAsRecorded(t *testing.T) {
	for _, test := range []struct {
		name           string
		calls          []billing.ToolCallInput
		client, hosted string
	}{
		// The client runs the search, and answers the call by its ID.
		{"client search stream", []billing.ToolCallInput{{Type: "tool_search_call", CallID: "call_XAOoe2DdPwUQcdFr05SX9CAQ"}}, "1", ""},
		// OpenAI runs the search and loads the deferred tool, which the model then calls.
		{"hosted search stream", []billing.ToolCallInput{{Type: "tool_search_call"}, {Type: "function_call", CallID: "call_UYXGSm0QwZPWFufrduf0LvV0"}}, "1", "1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			recorded, request := toolSearchExchange(t, test.name)
			state := resolvedResponseValidationState(t, request)
			if err := replayLocalToolStream(state, recorded.responsesStream(t)); err != nil {
				t.Fatalf("recorded stream refused: %v", err)
			}
			calls := state.loggedToolCalls()
			if len(calls) != len(test.calls) {
				t.Fatalf("logged calls = %+v, want %+v", calls, test.calls)
			}
			for index, call := range calls {
				if misfit := loggedCallMisfit(call); misfit != "" || call.Type != test.calls[index].Type || call.CallID != test.calls[index].CallID || call.DoneAt.Before(call.StartedAt) {
					t.Fatalf("logged call %d = %+v, want %+v", index, call, test.calls[index])
				}
			}
			meters := metersForState(state)
			if got := meters[billing.MeterClientToolCalls].Quantity; got != test.client {
				t.Fatalf("client tool calls = %s, want %s", got, test.client)
			}
			if got := meters[billing.MeterHostedToolCalls].Quantity; got != test.hosted {
				t.Fatalf("hosted tool calls = %s, want %s", got, test.hosted)
			}
		})
	}
}

// Claude's own search has the name of its kind in the reply, which the client sends back. The log keeps a name only for
// a call that names a tool, so it reads the same as OpenAI's search.
func TestClaudesToolSearchIsLogged(t *testing.T) {
	catalogtest.UseFallback(t)
	capture := providerCapture(t, "anthropic/own-tool-search")
	for name, want := range map[string][]string{
		"a regex search":           {"tool_search_call", "function_call get_weather"},
		"a regex search, streamed": {"tool_search_call", "function_call get_weather"},
		"a BM25 search":            {"tool_search_call", "function_call get_weather"},
		"a BM25 search, streamed":  {"tool_search_call", "function_call get_weather"},
	} {
		recorded := exchange(t, capture, name)
		var request map[string]json.RawMessage
		if err := json.Unmarshal(recorded.Request.Body, &request); err != nil {
			t.Fatal(err)
		}
		request["model"] = json.RawMessage(`"deployment:anthropic-claude-haiku-5-5"`)
		state, err := recordedState(t, "/v1/messages", request)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := runCall(t, state, answerWithEventNames(recorded)); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, call := range state.loggedToolCalls() {
			if misfit := loggedCallMisfit(call); misfit != "" {
				t.Errorf("%s: %s", name, misfit)
			}
			got = append(got, strings.TrimSpace(call.Type+" "+call.Name))
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s logs %q, want %q", name, got, want)
		}
	}
}

// What the gateway passes on from a search is what OpenAI took back in the next request, and the
// gateway sends the search items of that request on unchanged.
func TestOpenAIToolSearchRepliesGoBack(t *testing.T) {
	for _, test := range []struct{ provider, stream, replay string }{
		{"openai", "client search stream", "client search replay"},
		{"openai", "hosted search stream", "hosted search replay"},
		{"azure", "client search stream", "client search replay"},
		{"azure", "hosted search stream", "hosted search replay"},
	} {
		t.Run(test.provider+"/"+test.replay, func(t *testing.T) {
			stream, _ := toolSearchExchangeOf(t, test.provider, test.stream)
			recorded, request := toolSearchExchangeOf(t, test.provider, test.replay)
			var fields struct {
				Input []json.RawMessage `json:"input"`
			}
			if err := json.Unmarshal(recorded.Request.Body, &fields); err != nil {
				t.Fatal(err)
			}
			// The recorded replay sends the user's message, the stream's output and the client's
			// answers, in that order.
			output := completedOutput(t, stream)
			for index, item := range output {
				var sent, recordedItem any
				if json.Unmarshal(item, &sent) != nil || json.Unmarshal(fields.Input[1+index], &recordedItem) != nil {
					t.Fatal("items do not decode")
				}
				if !reflect.DeepEqual(sent, recordedItem) {
					t.Fatalf("the gateway passes on %s, and OpenAI took back %s", item, fields.Input[1+index])
				}
			}
			body, _, _ := providerBody(t, "/v1/responses", request)
			var sent []any
			if err := json.Unmarshal(body["input"], &sent); err != nil || len(sent) != len(fields.Input) {
				t.Fatalf("the gateway sends %s", body["input"])
			}
			for index, item := range fields.Input {
				var took any
				if err := json.Unmarshal(item, &took); err != nil {
					t.Fatal(err)
				}
				if itemType, _ := took.(map[string]any)["type"].(string); strings.HasPrefix(itemType, "tool_search") && !reflect.DeepEqual(sent[index], took) {
					t.Fatalf("the gateway sends %v, and OpenAI took %s", sent[index], item)
				}
			}
		})
	}
}

// A tool that the client's search loads is callable like a declared one.
func TestOpenAIToolSearchLoadsCallableTools(t *testing.T) {
	recorded, request := toolSearchExchange(t, "client search replay")
	if err := observeResponsesReply(resolvedResponseValidationState(t, request), recorded.responsesReply(t)); err != nil {
		t.Fatalf("recorded reply refused: %v", err)
	}
}

// Azure's Responses API runs tool search as OpenAI's does (capture azure/tool-search): each
// recorded stream and reply reaches the client with the same counts of calls.
func TestAzureToolSearchPassesAsRecorded(t *testing.T) {
	for _, test := range []struct {
		name           string
		client, hosted string
	}{
		{"client search stream", "1", ""},
		{"client search replay", "1", ""},
		{"hosted search stream", "1", "1"},
		{"hosted search replay", "", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			recorded, request := toolSearchExchangeOf(t, "azure", test.name)
			state := resolvedResponseValidationState(t, request)
			var err error
			if len(recorded.Response.Events) > 0 {
				err = replayLocalToolStream(state, recorded.responsesStream(t))
			} else {
				err = observeResponsesReply(state, recorded.responsesReply(t))
			}
			if err != nil {
				t.Fatalf("recorded reply refused: %v", err)
			}
			meters := metersForState(state)
			if got := meters[billing.MeterClientToolCalls].Quantity; got != test.client {
				t.Fatalf("client tool calls = %s, want %s", got, test.client)
			}
			if got := meters[billing.MeterHostedToolCalls].Quantity; got != test.hosted {
				t.Fatalf("hosted tool calls = %s, want %s", got, test.hosted)
			}
		})
	}
}

func TestToolSearchRequestChecks(t *testing.T) {
	const (
		deferred     = `{"type":"namespace","name":"crm","description":"CRM.","tools":[{"type":"function","name":"find","defer_loading":true}]}`
		clientSearch = `{"type":"tool_search","execution":"client","description":"Finds tools.","parameters":{"type":"object","properties":{"goal":{"type":"string"}}}}`
		clientCall   = `{"type":"tool_search_call","call_id":"call_1","execution":"client","status":"completed","arguments":{"goal":"crm"}}`
		loaded       = `[{"type":"namespace","name":"crm","description":"CRM.","tools":[{"type":"function","name":"find","defer_loading":true,"parameters":{"type":"object"}}]}]`
	)
	request := func(tools, input string) string {
		return `{"model":"provider:openai gpt-5.5","tools":[` + tools + `],"input":[{"role":"user","content":"hi"}` + input + `]}`
	}
	output := func(tools string) string {
		return `,` + clientCall + `,{"type":"tool_search_output","call_id":"call_1","execution":"client","status":"completed","tools":` + tools + `}`
	}
	for _, test := range []struct{ name, body, want string }{
		{"a deferred function", request(`{"type":"function","name":"find","defer_loading":true},{"type":"tool_search"}`, ""), ""},
		{"a deferred custom tool", request(`{"type":"custom","name":"note","defer_loading":true},{"type":"tool_search"}`, ""), ""},
		{"defer_loading that is not a boolean", request(`{"type":"function","name":"find","defer_loading":"yes"},{"type":"tool_search"}`, ""),
			"tools[0].defer_loading has an invalid type or value"},
		{"a search on Azure", strings.Replace(request(`{"type":"tool_search"}`, ""), "provider:openai gpt-5.5", "deployment:azure-gpt-5.5-2026-04-23", 1), ""},
		{"a client search and its output", request(clientSearch, output(loaded)), ""},
		{"a message before the output", request(clientSearch, `,`+clientCall+`,{"role":"user","content":"again"},{"type":"tool_search_output","call_id":"call_1","execution":"client","tools":`+loaded+`}`), ""},
		{"a loaded hosted tool", request(clientSearch, output(`[{"type":"web_search"}]`)), "Invalid value: 'web_search'. Supported values are: 'custom', 'function', 'namespace'."},
		{"a loaded MCP server", request(clientSearch, output(`[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com"}]`)),
			"Invalid value: 'mcp'. Supported values are: 'custom', 'function', 'namespace'."},
		{"search items on Claude", strings.Replace(request(`{"type":"function","name":"find"}`, `,`+clientCall), "provider:openai gpt-5.5", "deployment:anthropic-claude-sonnet-4-6", 1), ""},
		{"image search", request(`{"type":"web_search","search_content_types":["text","image"]}`, ""), ""},
		{"content types on the preview search", request(`{"type":"web_search_preview","search_content_types":["image"]}`, ""),
			"Unknown parameter: 'tools[0].search_content_types'."},
		{"image settings", request(`{"type":"web_search","search_content_types":["image"],"image_settings":{"max_results":3,"caption":true}}`, ""), ""},
		{"empty image settings", request(`{"type":"web_search","image_settings":{}}`, ""), ""},
		{"a fraction of an image", request(`{"type":"web_search","image_settings":{"max_results":1.5}}`, ""), "tools[0].image_settings.max_results has an invalid type or value"},
		{"a caption that is not a boolean", request(`{"type":"web_search","image_settings":{"caption":"short"}}`, ""), "tools[0].image_settings.caption has an invalid type or value"},
		{"an unknown image setting", request(`{"type":"web_search","image_settings":{"size":"large"}}`, ""), "Unknown parameter: 'tools[0].image_settings.size'."},
		{"image settings that are not an object", request(`{"type":"web_search","image_settings":3}`, ""), "tools[0].image_settings has an invalid type or value"},
		{"image settings on the preview search", request(`{"type":"web_search_preview","image_settings":{"max_results":3}}`, ""),
			"Unknown parameter: 'tools[0].image_settings'."},
		{"image settings on Claude", strings.Replace(request(`{"type":"web_search","image_settings":{"max_results":3}}`, ""), "provider:openai gpt-5.5", "deployment:anthropic-claude-sonnet-4-6", 1),
			"tools[0].image_settings is not supported on deployment anthropic-claude-sonnet-4-6. Remove it or choose another deployment."},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := validateResolvedResponses(t, test.body)
			if test.want == "" && err != nil || test.want != "" && (err == nil || err.Error() != test.want) {
				t.Fatalf("error = %v, want %q", err, test.want)
			}
		})
	}
}

// An image search reaches OpenAI with its settings, and the reply's search call keeps the image
// and text results that include asked for.
func TestImageSearchReachesOpenAIAndKeepsItsResults(t *testing.T) {
	const tools = `[{"type":"web_search","search_content_types":["image","text"],"image_settings":{"max_results":3,"caption":true}}]`
	request := `{"model":"provider:openai gpt-5.5","store":false,"include":["web_search_call.results"],"tools":` + tools + `,"input":"Find a picture of a bridge."}`
	body, _, _ := providerBody(t, "/v1/responses", request)
	var sent, want any
	if json.Unmarshal(body["tools"], &sent) != nil || json.Unmarshal([]byte(tools), &want) != nil || !reflect.DeepEqual(sent, want) {
		t.Fatalf("the gateway sends tools %s", body["tools"])
	}
	if include := string(body["include"]); !strings.Contains(include, "web_search_call.results") {
		t.Fatalf("the gateway sends include %s", include)
	}

	const call = `{"id":"ws_68f0c2a1b3d4e5f6","type":"web_search_call","status":"completed","action":{"type":"search","query":"bridge","queries":["bridge"]},` +
		`"results":[{"type":"image_result","image_url":"https://cdn.example/bridge.jpg","thumbnail_url":"https://cdn.example/bridge-thumb.jpg",` +
		`"source_website_url":"https://example.com/bridge","caption":"A bridge","image_width":2400,"image_height":1600,"thumbnail_width":640,"thumbnail_height":427},` +
		`{"type":"text_result","url":"https://example.com/bridge","title":"Bridge","snippet":"A bridge at sunset."}]}`
	reply := `{"id":"resp_1","object":"response","created_at":1,"status":"completed","model":"gpt-5.5","output":[` + call +
		`,{"id":"msg_1","type":"message","status":"completed","role":"assistant","content":[{"type":"output_text","text":"Here is a bridge.","annotations":[]}]}],` +
		`"tools":` + tools + `,"usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}}`
	var response schemas.BifrostResponsesResponse
	if err := sonic.Unmarshal([]byte(reply), &response); err != nil {
		t.Fatal(err)
	}
	if err := observeResponsesReply(resolvedResponseValidationState(t, request), &response); err != nil {
		t.Fatalf("reply refused: %v", err)
	}
	returned, err := sonic.Marshal(response.Output[0])
	if err != nil {
		t.Fatal(err)
	}
	var got, took any
	if json.Unmarshal(returned, &got) != nil || json.Unmarshal([]byte(call), &took) != nil || !reflect.DeepEqual(got, took) {
		t.Fatalf("the gateway returns the search as %s", returned)
	}
}

// Codex 0.169 with gpt-5.5 declares its own tool search and image search, and loads the tools of
// MCP servers through the search, as its source builds them.
func TestCodexToolSearchReachesOpenAI(t *testing.T) {
	const tools = `[{"type":"function","name":"exec_command","description":"Runs a command.","strict":false,"parameters":{"type":"object","properties":{"cmd":{"type":"string"}},"required":["cmd"],"additionalProperties":false}},` +
		`{"type":"tool_search","execution":"client","description":"# Tool discovery\n\nSearches over deferred tool metadata with BM25.","parameters":{"type":"object","properties":{"limit":{"type":"number","description":"Maximum number of tools to return. Defaults to 8."},"query":{"type":"string","description":"Search query for deferred tools."}},"required":["query"],"additionalProperties":false}},` +
		`{"type":"web_search","external_web_access":true,"search_content_types":["text","image"]}]`
	const input = `[{"type":"message","role":"user","content":[{"type":"input_text","text":"Find customer Ada."}]},` +
		`{"type":"tool_search_call","call_id":"call_search","status":"completed","execution":"client","arguments":{"query":"crm customer","limit":8}},` +
		`{"type":"tool_search_output","call_id":"call_search","status":"completed","execution":"client","tools":[{"type":"namespace","name":"mcp__crm__","description":"Tools in the crm MCP server.","tools":[{"type":"function","name":"find_customer","description":"Find a customer by name.","strict":false,"defer_loading":true,"parameters":{"type":"object","properties":{"name":{"type":"string"}},"required":["name"]}}]}]}]`
	request := `{"model":"provider:openai gpt-5.5","stream":true,"store":false,"tool_choice":"auto","parallel_tool_calls":true,"reasoning":{"effort":"medium"},` +
		`"include":["reasoning.encrypted_content"],"text":{"verbosity":"low"},"prompt_cache_key":"00000000-0000-7000-8000-000000000000","tools":` + tools + `,"input":` + input + `}`
	body, _, _ := providerBody(t, "/v1/responses", request)
	for field, want := range map[string]string{"tools": tools, "input": input} {
		var sent, took any
		if json.Unmarshal(body[field], &sent) != nil || json.Unmarshal([]byte(want), &took) != nil {
			t.Fatalf("%s does not decode", field)
		}
		if !reflect.DeepEqual(sent, took) {
			t.Fatalf("the gateway sends %s %s", field, body[field])
		}
	}
}

const (
	codexToolSearch  = `{"type":"tool_search","execution":"client","description":"Finds tools by a query.","parameters":{"type":"object","properties":{"query":{"type":"string"}},"required":["query"]}}`
	codexExecCommand = `{"type":"function","name":"exec_command","description":"Runs a command.","parameters":{"type":"object","properties":{"cmd":{"type":"string"}}}}`
	loadedWeather    = `{"type":"function","name":"get_weather","description":"Gets the weather of a city.","parameters":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]},"defer_loading":true}`
	codexSearched    = `{"type":"tool_search_call","call_id":"call_search","execution":"client","status":"completed","arguments":{"query":"weather"}},` +
		`{"type":"tool_search_output","call_id":"call_search","execution":"client","status":"completed","tools":[` + loadedWeather + `]}`
)

// The provider searches the request's own tools at OpenAI and Azure and for Claude. A search that the client runs needs
// only a model that takes what it loads. The kinds that Claude names run on Claude alone. The catalog says of a model
// whether it takes a search, as the captures openai/tool-search-models and azure/tool-search-models show.
func TestEachToolSearchRunsWhereItCan(t *testing.T) {
	catalogtest.UseFallback(t)
	searches := map[string]string{
		"hosted": `{"type":"tool_search"}`,
		"client": codexToolSearch,
		"regex":  `{"type":"tool_search_tool_regex","name":"tool_search_tool_regex"}`,
		"bm25":   `{"type":"tool_search_tool_bm25_20251119","name":"tool_search_tool_bm25"}`,
	}
	for deployment, runs := range map[string]string{
		"openai-gpt-6-luna":              "hosted client",
		"openai-gpt-5.2-2025-12-11":      "hosted client",
		"openai-gpt-5.3-codex":           "hosted client",
		"openai-gpt-5.4-nano-2026-03-17": "",
		"openai-gpt-5.2-pro-2025-12-11":  "",
		"azure-gpt-5.6-sol":              "hosted client",
		"azure-gpt-5.2-codex":            "hosted client",
		"azure-gpt-5.1-codex-max":        "",
		"aws-gpt-6-luna":                 "client",
		"google-cloud-gpt-6-luna":        "client",
		"anthropic-claude-haiku-5-5":     "hosted client regex bm25",
		"anthropic-claude-opus-4-1":      "",
		"aws-claude-sonnet-4-6":          "hosted client regex bm25",
		"azure-claude-haiku-5-5-v2":      "hosted client regex bm25",
		"google-cloud-claude-haiku-5-5":  "hosted client regex bm25",
		"aws-grok-4.7":                   "",
		"aws-kimi-k3":                    "",
		"azure-deepseek-v4.1-flash-1017": "",
		"google-cloud-gemini-3.8-flash":  "",
		"google-cloud-muse-ember-1.1":    "",
	} {
		for kind, search := range searches {
			_, err := recordedState(t, "/v1/responses", map[string]json.RawMessage{
				"model": json.RawMessage(`"deployment:` + deployment + `"`), "input": json.RawMessage(`"What is the weather in Paris?"`),
				"tools": json.RawMessage(`[` + codexExecCommand + `,` + loadedWeather + `,` + search + `]`),
			})
			if want := slices.Contains(strings.Fields(runs), kind); (err == nil) != want {
				t.Errorf("%s takes a %s search: %t, want %t (%v)", deployment, kind, err == nil, want, err)
			}
		}
	}
}

// TestTheCatalogSaysWhichModelsSearchTools compares the catalog with what OpenAI and Azure answered each model,
// because OpenAI's guide does not say which models take a tool search.
func TestTheCatalogSaysWhichModelsSearchTools(t *testing.T) {
	catalogtest.UseFallback(t)
	deployments := gjson.ParseBytes(activeCatalogRecords(t, "deployments"))
	for _, provider := range []string{"openai", "azure"} {
		for _, asked := range providerCapture(t, provider+"/tool-search-models") {
			compareCapability(t, deployments, provider, asked.model(t), "toolSearch", asked.Response.Status == 200)
		}
	}
}

// compareCapability compares what the catalog says of a model at a provider with whether the provider took a request
// that needs the capability.
func compareCapability(t *testing.T, deployments gjson.Result, provider, model, capability string, took bool) {
	t.Helper()
	compared := 0
	deployments.ForEach(func(id, deployment gjson.Result) bool {
		snapshot, sold := strings.CutPrefix(deployment.Get("modelId").Str, model)
		stated := deployment.Get("routes." + provider + "-responses.capabilities." + capability)
		if !sold || snapshot != "" && !strings.HasPrefix(snapshot, "-20") || !stated.Exists() {
			return true
		}
		compared++
		if stated.Bool() != took {
			t.Errorf("%s: the catalog states %s: %t, and %s takes it: %t", id.Str, capability, stated.Bool(), provider, took)
		}
		return true
	})
	if compared == 0 {
		t.Errorf("no deployment at %s sells %s", provider, model)
	}
}

// TestAConversationWithAClientsSearchGoesOn sends a conversation in which Codex searched for a tool and called it to
// a deployment of each form. A model that takes such a search gets it with what it loaded. Every other one gets the
// loaded tool among the tools of the request, and the record names the search that it goes without. No model loses
// the call of the tool or its result. Codex declares its search only for the models that it knows, and Claude takes
// the search back only when the request declares it.
func TestAConversationWithAClientsSearchGoesOn(t *testing.T) {
	const input = `[{"role":"user","content":"What is the weather in Paris?"},` + codexSearched + `,` +
		`{"type":"function_call","call_id":"call_weather","name":"get_weather","arguments":"{\"city\":\"Paris\"}"},` +
		`{"type":"function_call_output","call_id":"call_weather","output":"Sunny."},{"role":"user","content":"And tomorrow?"}]`
	catalogtest.UseFallback(t)
	openAI := strings.Split(openAIFields, "|")
	for _, deployment := range switchTargets {
		claude := strings.Contains(deployment, "claude")
		for tools, declared := range map[string]bool{codexExecCommand: false, codexExecCommand + `,` + codexToolSearch: true} {
			where := fmt.Sprintf("%s, a declared search: %t", deployment, declared)
			state, err := recordedState(t, "/v1/responses", map[string]json.RawMessage{
				"model": json.RawMessage(`"deployment:` + deployment + `"`), "input": json.RawMessage(input), "tools": json.RawMessage(`[` + tools + `]`),
			})
			if declared && !claude && !slices.Contains(openAI, deployment) {
				if err == nil {
					t.Errorf("%s: no model runs what the client declared", where)
				}
				continue
			}
			if err != nil {
				t.Errorf("%s: %v", where, err)
				continue
			}
			ctx := testCallContext(t, state)
			ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, state.Resolution.WireRequestType())
			prepared, err := state.Resolution.ToBifrost(ctx)
			if err == nil {
				err = PrepareProviderRequest(ctx, state, prepared)
			}
			if err != nil {
				t.Fatalf("%s: %v", where, err)
			}
			body := gjson.ParseBytes(preparedProviderBody(t, ctx))
			// The weather tool among the tools, by what a provider of each form writes about it.
			var weather gjson.Result
			for _, tool := range slices.Concat(body.Get("tools").Array(), body.Get("tools.#.function").Array(), body.Get("tools.0.functionDeclarations").Array()) {
				if tool.Get("name").Str == "get_weather" {
					weather = tool
				}
			}
			reads := slices.Contains(openAI, deployment) || claude && declared
			dropped := strings.Join(state.Resolution.DroppedHistory(), " ")
			switch {
			case reads != (dropped == ""), !reads && dropped != "tool_search":
				t.Errorf("%s: the record names %q", where, dropped)
			case slices.Contains(openAI, deployment):
				// OpenAI's models call the tool from the search's output.
				if weather.Exists() || body.Get(`input.#(type=="tool_search_output").tools.0.name`).Str != "get_weather" {
					t.Errorf("%s: sent %s", where, body.Raw)
				}
			case !weather.Exists():
				t.Errorf("%s: the model does not see the loaded tool: %s", where, body.Get("tools").Raw)
			case weather.Get("defer_loading").Bool() != reads:
				t.Errorf("%s: the loaded tool goes as %s", where, weather.Raw)
			case claude && declared:
				reference := body.Get(`messages.#.content.0`).Array()
				if result := reference[2]; result.Get("tool_use_id").Str != "call_search" || result.Get("content.0.tool_name").Str != "get_weather" {
					t.Errorf("%s: the search went as %s", where, result.Raw)
				}
			case strings.Contains(body.Raw, "call_search"):
				t.Errorf("%s: the model gets a search that it lacks: %s", where, body.Raw)
			}
			if !strings.Contains(body.Raw, "Sunny.") || !strings.Contains(body.Raw, `Paris\"}`) && !strings.Contains(body.Raw, `{"city":"Paris"}`) {
				t.Errorf("%s: the call of the loaded tool or its result is lost: %s", where, body.Raw)
			}
		}
	}
}

// Codex's search reaches Claude as a function that Codex runs, and Claude's call of it comes back as the search that
// Codex knows. What the search loaded goes to Claude as in capture anthropic/tool-search, whose own function searches
// for a client: a reference to a tool that the request defers.
func TestClaudeCallsAClientsSearch(t *testing.T) {
	recorded := providerCapture(t, "anthropic/tool-search")
	asCodex := func(exchange providerExchange, function string) providerExchange {
		encoded := strings.ReplaceAll(encodeJSON(t, exchange), `"name":"`+function+`"`, `"name":"tool_search"`)
		var renamed providerExchange
		decodeExactly(t, []byte(encoded), &renamed)
		return renamed
	}
	const asked = `{"role":"user","content":"What is the weather in Paris? Find a tool for it first."}`
	run := func(t *testing.T, input string, stream bool, answer providerExchange) geminiCall {
		t.Helper()
		state, err := recordedState(t, "/v1/responses", map[string]json.RawMessage{
			"model": json.RawMessage(`"deployment:anthropic-claude-haiku-5-5"`), "stream": json.RawMessage(strconv.FormatBool(stream)),
			"input": json.RawMessage(`[` + input + `]`), "tools": json.RawMessage(`[` + codexToolSearch + `]`),
		})
		if err != nil {
			t.Fatal(err)
		}
		call, err := runCall(t, state, answerWithEventNames(answer))
		if err != nil || call.failure != nil {
			t.Fatalf("reply refused: %v, %+v", err, call.failure)
		}
		return call
	}
	search := asCodex(exchange(t, recorded, "the search call"), "find_tools")
	// The capture streams no call of the function that searches, so the call of the found tool takes its name.
	streamed := asCodex(exchange(t, recorded, "a reference to the deferred tool, streamed"), "get_weather")
	for stream, answer := range map[bool]providerExchange{false: search, true: streamed} {
		t.Run(fmt.Sprintf("the call, streamed %t", stream), func(t *testing.T) {
			call := run(t, asked, stream, answer)
			tool := gjson.GetBytes(call.sent, "tools.0")
			if tool.Get("name").Str != "tool_search" || tool.Get("description").Str != "Finds tools by a query." || !tool.Get("input_schema.properties.query").Exists() {
				t.Errorf("Claude gets the search as %s", tool.Raw)
			}
			want := gjson.GetBytes(answer.Response.Body, "content.0")
			arguments := want.Get("input").Raw
			if stream {
				want = gjson.ParseBytes(answer.Response.Events[1]).Get("content_block")
				arguments = `{"city":"Paris"}`
				for _, chunk := range call.chunks {
					event := chunk.BifrostResponsesStreamResponse
					if strings.HasPrefix(string(event.Type), "response.function_call") {
						t.Errorf("the client gets %s for a search", event.Type)
					}
					if event.Item != nil && *event.Item.Type != schemas.ResponsesMessageTypeToolSearchCall {
						t.Errorf("%s holds a %s", event.Type, *event.Item.Type)
					}
				}
			}
			reply := gjson.Parse(encodeJSON(t, call.responses(t))).Get("output")
			item := reply.Get("0")
			if reply.Get("#").Int() != 1 || item.Get("type").Str != "tool_search_call" || item.Get("execution").Str != "client" ||
				item.Get("status").Str != "completed" || item.Get("call_id").Str != want.Get("id").Str || item.Get("arguments").Raw != arguments {
				t.Errorf("the client gets %s, Claude wrote %s", reply.Raw, want.Raw)
			}
			calls := call.state.loggedToolCalls()
			if len(calls) != 1 || calls[0].Type != "tool_search_call" || calls[0].CallID != want.Get("id").Str {
				t.Errorf("logged calls = %+v", calls)
			}
			meters := metersForState(call.state)
			if client, hosted := meters[billing.MeterClientToolCalls].Quantity, meters[billing.MeterHostedToolCalls].Quantity; client != "1" || strings.Trim(hosted, "0") != "" {
				t.Errorf("%s calls of the client and %s of the provider, want 1 and none", client, hosted)
			}
		})
	}
	t.Run("the output", func(t *testing.T) {
		took := asCodex(exchange(t, recorded, "a reference to the deferred tool"), "find_tools")
		call := run(t, asked+`,{"type":"tool_search_call","call_id":"toolu_01UjVpkQb2LdFQjb75Qk4gWc","execution":"client","status":"completed","arguments":{"query":"weather in Paris"}},`+
			`{"type":"tool_search_output","call_id":"toolu_01UjVpkQb2LdFQjb75Qk4gWc","execution":"client","status":"completed","tools":[`+loadedWeather+`]}`, false, took)
		sent, want := gjson.ParseBytes(call.sent), gjson.ParseBytes(took.Request.Body)
		for _, path := range strings.Fields(`messages.1.content.0.id messages.1.content.0.name messages.1.content.0.input messages.2.content.0.tool_use_id
			messages.2.content.0.content tools.# tools.1.name tools.1.description tools.1.input_schema tools.1.defer_loading`) {
			if got, took := sent.Get(path).Raw, want.Get(path).Raw; !sameJSON(t, []byte(got), []byte(took)) {
				t.Errorf("%s is %s, and Claude took %s", path, got, took)
			}
		}
		if item := call.responses(t).Output[0]; *item.Type != schemas.ResponsesMessageTypeFunctionCall || *item.Name != "get_weather" {
			t.Errorf("the client gets the call of the loaded tool as %s", encodeJSON(t, item))
		}
	})
}
