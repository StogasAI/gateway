package stogas

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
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
				if call.Type != test.calls[index].Type || call.CallID != test.calls[index].CallID || call.DoneAt.Before(call.StartedAt) {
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
		{"a search with an unknown field", request(`{"type":"tool_search","limit":3}`, ""), "Unknown parameter: 'tools[0].limit'."},
		{"a client search and its output", request(clientSearch, output(loaded)), ""},
		{"a message before the output", request(clientSearch, `,`+clientCall+`,{"role":"user","content":"again"},{"type":"tool_search_output","call_id":"call_1","execution":"client","tools":`+loaded+`}`), ""},
		{"a loaded hosted tool", request(clientSearch, output(`[{"type":"web_search"}]`)), "Invalid value: 'web_search'. Supported values are: 'custom', 'function', 'namespace'."},
		{"a loaded MCP server", request(clientSearch, output(`[{"type":"mcp","server_label":"wiki","server_url":"https://mcp.example.com"}]`)),
			"Invalid value: 'mcp'. Supported values are: 'custom', 'function', 'namespace'."},
		{"a loaded tool with cache_control", request(clientSearch, output(`[{"type":"function","name":"find","cache_control":{"type":"ephemeral"}}]`)),
			"Unknown parameter: 'input[2].tools[0].cache_control'."},
		{"search items on Claude", strings.Replace(request(`{"type":"function","name":"find"}`, `,`+clientCall), "provider:openai gpt-5.5", "deployment:anthropic-claude-sonnet-4-6", 1),
			"The tool tool_search with execution client is supported only for OpenAI's models on OpenAI, Azure, AWS and Google Cloud"},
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
