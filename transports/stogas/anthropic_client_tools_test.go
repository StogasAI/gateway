package stogas

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/tidwall/gjson"
)

const (
	anthropicBashTool   = `{"type":"bash_20250124","name":"bash"}`
	anthropicEditorTool = `{"type":"text_editor_20250728","name":"str_replace_based_edit_tool"}`
)

// Anthropic's bash and text editor tools reach every Claude hosting as Anthropic documents them
// (https://platform.claude.com/docs/en/agents-and-tools/tool-use/bash-tool and text-editor-tool):
// the dated type and the fixed name, with no schema, and a forced call by the tool's name.
// Upstream sent bash as a function without schema, and the older text editor to both Haiku models.
func TestAnthropicClientToolsReachClaudeAsNamed(t *testing.T) {
	const tools = `"tools":[` + anthropicBashTool + `,{"type":"text_editor_20250728","name":"str_replace_based_edit_tool","max_characters":10000,"cache_control":{"type":"ephemeral"}},{"type":"function","name":"lookup","description":"Looks a word up."}],`
	const forcedTools = tools + `"tool_choice":{"type":"function","name":"str_replace_based_edit_tool"},`
	const wantTools = `[{"name":"bash","type":"bash_20250124"},{"name":"str_replace_based_edit_tool","type":"text_editor_20250728","cache_control":{"type":"ephemeral"},"max_characters":10000},{"name":"lookup","description":"Looks a word up.","input_schema":{"type":"object","properties":{}},"eager_input_streaming":true}]`
	check := func(t *testing.T, wire []byte, forced bool) {
		t.Helper()
		var sent struct {
			Tools      []map[string]json.RawMessage `json:"tools"`
			ToolChoice json.RawMessage              `json:"tool_choice"`
		}
		if err := json.Unmarshal(wire, &sent); err != nil {
			t.Fatalf("decode %s: %v", wire, err)
		}
		// The gateway marks function tools for input streaming; nothing may mark Anthropic's own.
		for _, tool := range sent.Tools[:min(2, len(sent.Tools))] {
			delete(tool, "cache_control")
			delete(tool, "max_characters")
			if len(tool) != 2 {
				t.Errorf("Anthropic tool got other fields: %s", wire)
			}
		}
		var want []map[string]json.RawMessage
		if err := json.Unmarshal([]byte(wantTools), &want); err != nil {
			t.Fatal(err)
		}
		if len(sent.Tools) != 3 || string(sent.Tools[0]["type"]) != `"bash_20250124"` || string(sent.Tools[0]["name"]) != `"bash"` ||
			string(sent.Tools[1]["type"]) != `"text_editor_20250728"` || string(sent.Tools[1]["name"]) != `"str_replace_based_edit_tool"` ||
			string(sent.Tools[2]["name"]) != `"lookup"` || sent.Tools[2]["type"] != nil {
			t.Errorf("tools changed on Anthropic wire: %s", wire)
		}
		if forced && (sent.ToolChoice == nil || !sameJSON(t, sent.ToolChoice, []byte(`{"type":"tool","name":"str_replace_based_edit_tool"}`))) {
			t.Errorf("tool_choice changed on Anthropic wire: %s", sent.ToolChoice)
		}
		// Neither tool needs a beta header; only computer use does.
		if strings.Contains(string(wire), "computer-use") {
			t.Errorf("unneeded beta: %s", wire)
		}
	}
	for _, model := range []string{"anthropic-claude-sonnet-4-6", "anthropic-claude-haiku-4-5", "anthropic-claude-haiku-5-5", "anthropic-claude-opus-4-5", "anthropic-claude-opus-5", "azure-claude-opus-4-8-v1-anthropic-hosted"} {
		t.Run(model, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(`{"input":"hi",` + forcedTools + `"model":"deployment:` + model + `"}`)})
			if err != nil {
				t.Fatal(err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := ValidateRequest(state); err != nil {
				t.Fatal(err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatal(err)
			}
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolution.RequestType)
			request, err := resolution.ToBifrost(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := PrepareProviderRequest(ctx, state, request); err != nil {
				t.Fatal(err)
			}
			wire := preparedProviderBody(t, ctx)
			check(t, wire, true)
			if model == "anthropic-claude-haiku-4-5" {
				var sent struct {
					Tools json.RawMessage `json:"tools"`
				}
				if err := json.Unmarshal(wire, &sent); err != nil || !sameJSON(t, sent.Tools, []byte(wantTools)) {
					t.Errorf("tools = %s, want %s", sent.Tools, wantTools)
				}
			}
		})
	}
	for _, deployment := range []string{"aws-claude-fable-5-1", "aws-claude-fable-5-1-us", "google-cloud-claude-fable-5-1", "aws-claude-fable-5-1-anthropic-hosted", "google-cloud-claude-fable-5-1-anthropic-hosted"} {
		for _, streaming := range []bool{false, true} {
			t.Run(deployment, func(t *testing.T) {
				state := resolveCloudState(t, "/v1/responses", deployment, `"input":"hi",`+tools)
				if err := ValidateRequest(state); err != nil {
					t.Fatal(err)
				}
				if err := state.Adapter.SanitizeRequest(state); err != nil {
					t.Fatal(err)
				}
				ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				request, err := state.Resolution.ToBifrost(ctx)
				if err != nil {
					t.Fatal(err)
				}
				wire, bifrostErr := prepareResponsesProviderBody(ctx, state.Resolution, request.ResponsesRequest, streaming)
				if bifrostErr != nil {
					t.Fatal(bifrostErr.Error)
				}
				check(t, wire, false)
			})
		}
	}
}

func TestResponsesPolicyChecksAnthropicClientTools(t *testing.T) {
	const claude = `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi",`
	for name, test := range map[string]struct{ body, want string }{
		"both tools":            {claude + `"tools":[` + anthropicBashTool + `,` + anthropicEditorTool + `]}`, ""},
		"beside a function":     {claude + `"tools":[` + anthropicBashTool + `,{"type":"function","name":"lookup"}],"tool_choice":"required","parallel_tool_calls":false}`, ""},
		"a forced call by name": {claude + `"tools":[` + anthropicBashTool + `],"tool_choice":{"type":"function","name":"bash"}}`, ""},
		"view limit and cache":  {claude + `"tools":[{"type":"text_editor_20250728","name":"str_replace_based_edit_tool","max_characters":1,"cache_control":{"type":"ephemeral"}}]}`, ""},
		"Azure-hosted Claude":   {`{"model":"deployment:azure-claude-opus-4-8-v1-anthropic-hosted","input":"hi","tools":[` + anthropicBashTool + `]}`, ""},
		"a call and its result": {`{"model":"deployment:anthropic-claude-sonnet-4-6","input":[{"role":"user","content":"list"},{"type":"function_call","call_id":"toolu_1","name":"bash","arguments":"{\"command\":\"ls\"}"},{"type":"function_call_output","call_id":"toolu_1","output":"a.txt"}],"tools":[` + anthropicBashTool + `]}`, ""},

		"a description":              {claude + `"tools":[{"type":"bash_20250124","name":"bash","description":"Runs commands"}]}`, "Unknown parameter: 'tools[0].description'."},
		"parameters":                 {claude + `"tools":[{"type":"bash_20250124","name":"bash","parameters":{"type":"object"}}]}`, "Unknown parameter: 'tools[0].parameters'."},
		"a view limit on bash":       {claude + `"tools":[{"type":"bash_20250124","name":"bash","max_characters":10}]}`, "Unknown parameter: 'tools[0].max_characters'."},
		"an older bash":              {claude + `"tools":[{"type":"bash_20241022","name":"bash"}]}`, "Invalid value: 'bash_20241022'. Supported values are:"},
		"an older editor":            {claude + `"tools":[{"type":"text_editor_20250124","name":"str_replace_editor"}]}`, "Invalid value: 'text_editor_20250124'. Supported values are:"},
		"computer use":               {claude + `"tools":[{"type":"computer_20250124","name":"computer","display_width_px":1024,"display_height_px":768}]}`, "Invalid value: 'computer_20250124'. Supported values are:"},
		"memory":                     {claude + `"tools":[{"type":"memory_20250818","name":"memory"}]}`, "Invalid value: 'memory_20250818'. Supported values are:"},
		"a selector by type":         {claude + `"tools":[` + anthropicBashTool + `],"tool_choice":{"type":"bash_20250124"}}`, "Invalid value: 'bash_20250124'. Supported values are:"},
		"OpenAI":                     {`{"model":"provider:openai gpt-5.5","input":"hi","tools":[` + anthropicBashTool + `]}`, "tools[0].type is not supported on deployment openai-gpt-5.5-2026-04-23. Remove it or choose another deployment."},
		"Azure OpenAI":               {`{"model":"deployment:azure-gpt-5.6-sol","input":"hi","tools":[` + anthropicEditorTool + `]}`, "tools[0].type is not supported on deployment azure-gpt-5.6-sol. Remove it or choose another deployment."},
		"OpenAI's shell on Claude":   {claude + `"tools":[{"type":"shell"}]}`, "tools[0].type is not supported on deployment anthropic-claude-sonnet-4-6. Remove it or choose another deployment."},
		"OpenAI's patch on Claude":   {claude + `"tools":[{"type":"apply_patch"}]}`, "tools[0].type is not supported on deployment anthropic-claude-sonnet-4-6. Remove it or choose another deployment."},
		"a shell call in history":    {`{"model":"deployment:anthropic-claude-sonnet-4-6","input":[{"type":"shell_call","call_id":"call_1","action":{"commands":["ls"]}},{"type":"shell_call_output","call_id":"call_1","output":[]}]}`, "input[0].type is not supported on deployment anthropic-claude-sonnet-4-6. Remove it or choose another deployment."},
		"Chat Completions on Claude": {"chat", "Invalid value: 'bash_20250124'. Supported values are: 'custom', 'function'."},
	} {
		t.Run(name, func(t *testing.T) {
			path, body := "/v1/responses", test.body
			if body == "chat" {
				path, body = "/v1/chat/completions", `{"model":"deployment:anthropic-claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}],"tools":[`+anthropicBashTool+`]}`
			}
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: path, Body: []byte(body)})
			if err == nil {
				state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
				err = ValidateRequest(state)
			}
			if test.want == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %v, want %q", err, test.want)
			}
		})
	}
}

// Claude calls Anthropic's tools as it calls a function, so the client gets each call as a function's.
func TestAnthropicClientToolCallsAreFunctionCalls(t *testing.T) {
	const claude = `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi",`
	call := func(name, arguments string) *schemas.BifrostResponsesResponse {
		response := validUnaryResponsesProviderResponse("resp_bash")
		itemType := schemas.ResponsesMessageTypeFunctionCall
		response.Output = []schemas.ResponsesMessage{{
			ID: schemas.Ptr("fc_1"), Type: &itemType, Status: schemas.Ptr("completed"),
			ResponsesToolMessage: &schemas.ResponsesToolMessage{CallID: schemas.Ptr("toolu_1"), Name: &name, Arguments: &arguments},
		}}
		return response
	}
	both := claude + `"tools":[` + anthropicBashTool + `,` + anthropicEditorTool + `]}`
	for name, test := range map[string]struct {
		request  string
		response *schemas.BifrostResponsesResponse
	}{
		"bash":               {both, call("bash", `{"command":"ls -la"}`)},
		"bash restart":       {both, call("bash", `{"restart":true}`)},
		"text editor":        {both, call("str_replace_based_edit_tool", `{"command":"view","path":"/repo/a.txt"}`)},
		"an undeclared tool": {claude + `"tools":[` + anthropicBashTool + `]}`, call("str_replace_based_edit_tool", `{"command":"view","path":"a"}`)},
		"arguments not JSON": {both, call("bash", `ls -la`)},
	} {
		t.Run(name, func(t *testing.T) {
			state := resolvedResponseValidationState(t, test.request)
			if err := observeResponsesReply(state, test.response); err != nil {
				t.Fatalf("reply refused: %v", err)
			}
			if calls := state.loggedToolCalls(); len(calls) != 1 || calls[0].Type != "function_call" || calls[0].CallID != "toolu_1" {
				t.Fatalf("logged calls = %+v, want the function call", calls)
			}
		})
	}
}

// A client's function may have the name of Anthropic's own computer tool. A call of it keeps its arguments in the
// conversation that Claude gets, and in Claude's reply.
func TestAFunctionNamedComputerKeepsItsArguments(t *testing.T) {
	const (
		arguments = `{"actions":[{"type":"screenshot"}]}`
		tool      = `"name":"computer","description":"Runs actions.",`
		start     = `{"id":"msg_1","type":"message","role":"assistant","model":"claude-haiku-5-5","usage":{"input_tokens":12,"output_tokens":9},`
	)
	reply := providerAnswer(start + `"content":[{"type":"tool_use","id":"toolu_2","name":"computer","input":` + arguments + `}],"stop_reason":"tool_use"}`)
	stream := providerAnswer("",
		`{"type":"message_start","message":`+start+`"content":[],"stop_reason":null}}`,
		`{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_2","name":"computer","input":{}}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":`+encodeJSON(t, arguments)+`}}`,
		`{"type":"content_block_stop","index":0}`,
		`{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":9}}`,
		`{"type":"message_stop"}`)
	for path, request := range map[string]string{
		"/v1/responses": `"tools":[{"type":"function",` + tool + `"parameters":{"type":"object"}}],"input":[{"role":"user","content":"hi"},
			{"type":"function_call","call_id":"toolu_1","name":"computer","arguments":` + encodeJSON(t, arguments) + `},
			{"type":"function_call_output","call_id":"toolu_1","output":"Done."}]`,
		"/v1/messages": `"max_tokens":64,"tools":[{` + tool + `"input_schema":{"type":"object"}}],"messages":[{"role":"user","content":"hi"},
			{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"computer","input":` + arguments + `}]},
			{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"Done."}]}]`,
	} {
		for form, answer := range map[string]providerExchange{`"stream":false,`: reply, `"stream":true,`: stream} {
			t.Run(path+" "+form, func(t *testing.T) {
				var fields map[string]json.RawMessage
				if err := json.Unmarshal([]byte(`{"model":"deployment:anthropic-claude-haiku-5-5",`+form+request+`}`), &fields); err != nil {
					t.Fatal(err)
				}
				state, err := recordedState(t, path, fields)
				if err != nil {
					t.Fatal(err)
				}
				call, err := runCall(t, state, answerWithEventNames(answer))
				if err != nil || call.failure != nil {
					t.Fatalf("reply refused: %v, %+v", err, call.failure)
				}
				if sent := gjson.GetBytes(call.sent, "messages.1.content.0.input").Raw; sent != arguments {
					t.Errorf("Claude got %s", sent)
				}
				if calls := state.loggedToolCalls(); len(calls) != 1 || calls[0].Type != "function_call" || calls[0].Name != "computer" {
					t.Errorf("logged calls = %+v", calls)
				}
				if path != "/v1/responses" {
					return
				}
				item := call.responses(t).Output[0]
				if *item.Type != schemas.ResponsesMessageTypeFunctionCall || *item.Name != "computer" || *item.Arguments != arguments {
					t.Errorf("the client got %s", encodeJSON(t, item))
				}
			})
		}
	}
}

// Anthropic documents what each tool adds to the input, which the request does not show: 325
// tokens for bash and 974 for the text editor on Claude Opus 4.7 and later, and less before.
func TestHoldCoversAnthropicClientToolInstructions(t *testing.T) {
	const claude = `{"model":"deployment:anthropic-claude-sonnet-4-6","input":"hi"`
	plain, _ := heldInputTokens(t, claude+`}`)
	for _, test := range []struct {
		name, tools string
		added       int64
	}{
		{"bash", anthropicBashTool, 325},
		{"text editor", anthropicEditorTool, 974},
		{"both", anthropicBashTool + `,` + anthropicEditorTool, 325 + 974},
	} {
		if held, _ := heldInputTokens(t, claude+`,"tools":[`+test.tools+`]}`); held-plain < test.added {
			t.Errorf("%s: held %d more input tokens, Anthropic adds %d", test.name, held-plain, test.added)
		}
	}
}
