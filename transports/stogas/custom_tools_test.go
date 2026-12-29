package stogas

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/bytedance/sonic"
	"github.com/tidwall/gjson"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// OpenAI's GPT models take custom tools on Chat Completions and on Responses, on OpenAI's API and
// on Azure, and keep each call's input to the tool's grammar (capture openai/custom-tools).

// dialInput is the grammar of the capture's dial tool.
var dialInput = regexp.MustCompile(`^[0-9]{3}-[0-9]{4}$`)

// dialTool is the capture's custom tool as a Chat Completions client declares it.
const dialTool = `"tools":[{"type":"custom","custom":{"name":"dial","description":"Dials a phone number.","format":{"type":"grammar","grammar":{"syntax":"regex","definition":"^[0-9]{3}-[0-9]{4}$"}}}}]`

// customToolsChatRequest is a recorded Chat Completions request as a client sends it to the
// gateway, for a deployment of the provider that took it that keeps Chat Completions.
func customToolsChatRequest(t *testing.T, recorded providerExchange) string {
	t.Helper()
	model := `"route:openai-chat-completions gpt-5.5"`
	if recorded.Provider == "azure" {
		model = `"deployment:azure-gpt-5.6-sol route:azure-chat-completions"`
	}
	var body map[string]json.RawMessage
	if err := json.Unmarshal(recorded.Request.Body, &body); err != nil {
		t.Fatal(err)
	}
	body["model"] = json.RawMessage(model)
	request, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return string(request)
}

func recordedChatReply(t *testing.T, recorded providerExchange) *schemas.BifrostChatResponse {
	t.Helper()
	reply := &schemas.BifrostChatResponse{}
	if err := sonic.Unmarshal(recorded.Response.Body, reply); err != nil {
		t.Fatal(err)
	}
	return reply
}

func TestChatCustomToolCallsPassTheReplyChecks(t *testing.T) {
	capture := providerCapture(t, "openai/custom-tools")
	for _, provider := range []string{"openai", "azure"} {
		t.Run(provider+" whole", func(t *testing.T) {
			recorded := exchange(t, capture, provider+" chat")
			state := resolvedChatValidationState(t, customToolsChatRequest(t, recorded))
			reply := recordedChatReply(t, recorded)
			if err := observeChatReply(state, reply, false); err != nil {
				t.Fatalf("recorded reply refused: %v", err)
			}
			requireDialCall(t, state)
			// The provider keeps the input to the grammar, so the output checks read no call.
			state.Response = &schemas.BifrostResponse{ChatResponse: reply}
			if checks := state.checkOutputs(); checks.toolCalls != 0 {
				t.Fatalf("checked %d calls", checks.toolCalls)
			}
		})
		t.Run(provider+" stream", func(t *testing.T) {
			recorded := exchange(t, capture, provider+" chat stream")
			state := resolvedChatValidationState(t, customToolsChatRequest(t, recorded))
			for _, data := range recorded.Response.Events {
				chunk := &schemas.BifrostChatResponse{}
				if err := sonic.Unmarshal(data, chunk); err != nil {
					t.Fatal(err)
				}
				// Core passes on no chunk without a choice or usage, such as Azure's first, which
				// holds the results of its content filter for the prompt.
				if len(chunk.Choices) == 0 && chunk.Usage == nil {
					continue
				}
				if err := observeChatReply(state, chunk, true); err != nil {
					t.Fatalf("recorded chunk %s refused: %v", data, err)
				}
			}
			requireDialCall(t, state)
		})
		t.Run(provider+" call sent back", func(t *testing.T) {
			recorded := exchange(t, capture, provider+" chat result")
			if err := validateResolvedChat(t, customToolsChatRequest(t, recorded)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// requireDialCall checks that a reply holds one call, a custom call of dial, which the request log
// names as a custom tool's call.
func requireDialCall(t *testing.T, state *State) {
	t.Helper()
	if state.chatFinishReason != "tool_calls" || len(state.chatToolCalls) != 1 {
		t.Fatalf("finish %q, calls %+v", state.chatFinishReason, state.chatToolCalls)
	}
	call := &state.chatToolCalls[0]
	if !call.custom || call.name != "dial" || call.id == "" || !dialInput.MatchString(call.arguments.String()) {
		t.Fatalf("call %+v", call)
	}
	logged := state.loggedToolCalls()
	if len(logged) != 1 || logged[0].Type != string(schemas.ResponsesMessageTypeCustomToolCall) ||
		logged[0].Name != "dial" || logged[0].CallID != call.id {
		t.Fatalf("logged calls %+v", logged)
	}
}

// A Chat Completions request that keeps Chat Completions reaches the provider with its custom
// tools, its tool choice and its earlier custom calls as the client wrote them.
func TestChatCustomToolsReachTheChatWireUnchanged(t *testing.T) {
	capture := providerCapture(t, "openai/custom-tools")
	for _, name := range []string{"openai chat", "openai chat result", "azure chat result"} {
		t.Run(name, func(t *testing.T) {
			recorded := exchange(t, capture, name)
			body, _, _ := providerBody(t, "/v1/chat/completions", customToolsChatRequest(t, recorded))
			var sent struct {
				Tools      json.RawMessage `json:"tools"`
				ToolChoice json.RawMessage `json:"tool_choice"`
				Messages   []struct {
					ToolCalls  json.RawMessage `json:"tool_calls"`
					ToolCallID string          `json:"tool_call_id"`
				} `json:"messages"`
			}
			if err := json.Unmarshal(recorded.Request.Body, &sent); err != nil {
				t.Fatal(err)
			}
			var got []struct {
				ToolCalls  json.RawMessage `json:"tool_calls"`
				ToolCallID string          `json:"tool_call_id"`
			}
			if err := json.Unmarshal(body["messages"], &got); err != nil {
				t.Fatal(err)
			}
			if !sameJSON(t, body["tools"], sent.Tools) || !sameJSON(t, body["tool_choice"], sent.ToolChoice) {
				t.Fatalf("tools %s and tool_choice %s, want %s and %s", body["tools"], body["tool_choice"], sent.Tools, sent.ToolChoice)
			}
			if len(got) != len(sent.Messages) {
				t.Fatalf("messages %s", body["messages"])
			}
			for index, message := range sent.Messages {
				if message.ToolCalls != nil && !sameChatJSON(t, got[index].ToolCalls, message.ToolCalls) ||
					got[index].ToolCallID != message.ToolCallID {
					t.Fatalf("messages %s", body["messages"])
				}
			}
		})
	}
}

func customToolCallItem(id, callID, name, input string) schemas.ResponsesMessage {
	return schemas.ResponsesMessage{
		ID: schemas.Ptr(id), Type: schemas.Ptr(schemas.ResponsesMessageTypeCustomToolCall), Status: schemas.Ptr("completed"),
		ResponsesToolMessage: &schemas.ResponsesToolMessage{
			CallID: schemas.Ptr(callID), Name: schemas.Ptr(name),
			ResponsesCustomToolCall: &schemas.ResponsesCustomToolCall{Input: input},
		},
	}
}

// A Chat Completions request with tools and reasoning reaches OpenAI through Responses. Its custom
// tools, its tool choice, its custom calls and their results reach the provider in their Responses
// form, and a reply's custom calls reach the client as Chat Completions custom calls.
func TestChatCustomToolsGoThroughResponses(t *testing.T) {
	const history = `"messages":[{"role":"user","content":"Call five five five, one two three four."},` +
		`{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"custom","custom":{"name":"dial","input":"555-1234"}}]},` +
		`{"role":"tool","tool_call_id":"call_1","content":"Busy."},{"role":"user","content":"Again."}]`
	state := chatBridgeState(t, `{"model":"provider:openai gpt-5.5","reasoning_effort":"low",`+history+`,`+dialTool+
		`,"tool_choice":{"type":"custom","custom":{"name":"dial"}}}`)
	body := chatBridgeProviderBody(t, state)
	if !sameJSON(t, body["tools"], []byte(`[{"type":"custom","name":"dial","description":"Dials a phone number.","format":{"type":"grammar","syntax":"regex","definition":"^[0-9]{3}-[0-9]{4}$"}}]`)) ||
		!sameJSON(t, body["tool_choice"], []byte(`{"type":"custom","name":"dial"}`)) {
		t.Fatalf("tools %s and tool_choice %s", body["tools"], body["tool_choice"])
	}
	var input []map[string]any
	if err := json.Unmarshal(body["input"], &input); err != nil {
		t.Fatal(err)
	}
	if len(input) != 4 ||
		input[1]["type"] != "custom_tool_call" || input[1]["call_id"] != "call_1" || input[1]["name"] != "dial" || input[1]["input"] != "555-1234" ||
		input[2]["type"] != "custom_tool_call_output" || input[2]["call_id"] != "call_1" || input[2]["output"] != "Busy." {
		t.Fatalf("input %s", body["input"])
	}

	response := chatBridgeReply(customToolCallItem("ctc_1", "call_2", "dial", "555-1234"))
	if err := state.Adapter.IngestResponse(state, response, nil); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCompletedExecution(state); err != nil {
		t.Fatal(err)
	}
	converted, err := BridgedResponse(state, response)
	if err != nil {
		t.Fatal(err)
	}
	choice := converted.ChatResponse.Choices[0]
	message, err := json.Marshal(choice.ChatNonStreamResponseChoice.Message)
	if err != nil {
		t.Fatal(err)
	}
	const call = `"tool_calls":[{"index":0,"type":"custom","id":"call_2","custom":{"name":"dial","input":"555-1234"}}]`
	if *choice.FinishReason != "tool_calls" || !strings.Contains(string(message), call) {
		t.Fatalf("finish reason %s, message %s", *choice.FinishReason, message)
	}
}

func TestChatCustomToolStreamGoesThroughResponses(t *testing.T) {
	s := newChatBridgeStream(t, `{"model":"provider:openai gpt-5.5","reasoning_effort":"low","stream":true,`+
		`"messages":[{"role":"user","content":"Call five five five, one two three four."}],`+dialTool+`}`)
	added := customToolCallItem("ctc_1", "call_1", "dial", "")
	added.Status = schemas.Ptr("in_progress")
	s.item(added, customToolCallItem("ctc_1", "call_1", "dial", "555-1234"), func(output int, id *string) {
		for _, delta := range []string{"555", "-1234"} {
			s.send(&schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeCustomToolCallInputDelta, OutputIndex: &output, ItemID: id, Delta: schemas.Ptr(delta)})
		}
		s.send(&schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeCustomToolCallInputDone, OutputIndex: &output, ItemID: id, Input: schemas.Ptr("555-1234")})
	})
	s.end(schemas.ResponsesStreamResponseTypeCompleted)
	// The deltas take the form of OpenAI's own Chat Completions stream (capture openai/custom-tools).
	want := strings.Join([]string{
		`{"role":"assistant"}`,
		`{"tool_calls":[{"index":0,"type":"custom","id":"call_1","custom":{"name":"dial","input":""}}]}`,
		`{"tool_calls":[{"index":0,"custom":{"input":"555"}}]}`,
		`{"tool_calls":[{"index":0,"custom":{"input":"-1234"}}]}`,
		`{} tool_calls`,
		`usage`,
	}, "\n")
	if got := s.deltas(); got != want {
		t.Fatalf("chunks =\n%s\nwant\n%s", got, want)
	}
	requireDialCall(t, s.stream.converted)
}

// dialRequests are a client's requests with the capture's custom tool after an earlier call to it, by interface.
var dialRequests = map[string]string{
	"/v1/chat/completions": `"messages":[{"role":"user","content":"Call the phone number five five five, one two three four."},` +
		`{"role":"assistant","content":null,"tool_calls":[{"id":"call00001","type":"custom","custom":{"name":"dial","input":"555-1234"}}]},` +
		`{"role":"tool","tool_call_id":"call00001","content":"Busy."},{"role":"user","content":"Now call five five five, nine eight seven six."}],` + dialTool,
	"/v1/responses": `"input":[{"role":"user","content":"Call the phone number five five five, one two three four."},` +
		`{"type":"custom_tool_call","id":"ctc_1","call_id":"call00001","name":"dial","input":"555-1234","status":"completed"},` +
		`{"type":"custom_tool_call_output","call_id":"call00001","output":"Busy."},{"role":"user","content":"Now call five five five, nine eight seven six."}],` +
		`"tools":[{"type":"custom","name":"dial","description":"Dials a phone number.","format":{"type":"grammar","syntax":"regex","definition":"^[0-9]{3}-[0-9]{4}$"}}]`,
}

// eachCustomToolReply runs a client's request on both interfaces for every model that answered a custom tool as a
// function (capture openai/custom-tools-as-functions), with the client's fields for it and what the model answered.
func eachCustomToolReply(t *testing.T, run func(t *testing.T, path, model string, answer providerExchange)) {
	t.Helper()
	recorded := providerCapture(t, "openai/custom-tools-as-functions")
	each := func(t *testing.T, onChutes bool) {
		for name, answer := range recorded {
			api, _ := strings.CutSuffix(name, ", streamed")
			model := conversationModels[api]
			switch {
			case strings.HasSuffix(api, "on Chutes") != onChutes:
				continue
			case onChutes:
				model = "deployment:chutes-glm-5.2"
			case strings.HasPrefix(api, "gemini"):
				model = "deployment:google-cloud-gemini-3.1-flash-lite"
			}
			for path := range clientInterfaces {
				t.Run(name+" "+path, func(t *testing.T) { run(t, path, model, answer) })
			}
		}
	}
	each(t, true)
	catalogtest.UseFallback(t)
	each(t, false)
}

// clientRequest is a client's request to a model, streamed when the recorded answer is.
func clientRequest(model, fields string, answer providerExchange) string {
	request := `{"model":"` + model + `",` + fields + `}`
	if answer.Response.Events != nil {
		request = `{"stream":true,` + request[1:]
	}
	return request
}

// answeredCall runs a client's request, which its provider answers with a recorded reply.
func answeredCall(t *testing.T, path, request string, answer providerExchange) geminiCall {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(request), &fields); err != nil {
		t.Fatal(err)
	}
	state, err := recordedState(t, path, fields)
	if err != nil {
		t.Fatal(err)
	}
	call, err := runCall(t, state, answerWithEventNames(answer))
	if err != nil {
		t.Fatal(err)
	}
	return call
}

// declaredFunctions are the functions that a provider's body declares, each as its name, description and parameters.
func declaredFunctions(body []byte) []string {
	var functions []string
	for _, tool := range gjson.GetBytes(body, "tools").Array() {
		list := []gjson.Result{tool}
		if declared := tool.Get("functionDeclarations"); declared.Exists() {
			list = declared.Array()
		} else if function := tool.Get("function"); function.Exists() {
			list = []gjson.Result{function}
		}
		for _, function := range list {
			parameters := function.Get("parameters").Raw + function.Get("input_schema").Raw + function.Get("parametersJsonSchema").Raw
			functions = append(functions, function.Get("name").Str+": "+function.Get("description").Str+" "+compactJSON(parameters))
		}
	}
	return functions
}

func compactJSON(text string) string {
	var value any
	if json.Unmarshal([]byte(text), &value) != nil {
		return text
	}
	compact, _ := json.Marshal(value)
	return string(compact)
}

// TestEveryModelCallsACustomTool gives a custom tool to models that know only functions. Each gets the request that it
// took in the capture, and its reply, whole or streamed, reaches the client as a call of the custom tool on both
// interfaces. A Responses stream has the events of OpenAI's custom tools, numbered without a gap.
func TestEveryModelCallsACustomTool(t *testing.T) {
	calls := 0
	eachCustomToolReply(t, func(t *testing.T, path, model string, answer providerExchange) {
		call := answeredCall(t, path, clientRequest(model, dialRequests[path], answer), answer)
		if got, want := toolLoop(t, call.sent), toolLoop(t, answer.Request.Body); got != want {
			t.Errorf("the model gets\n%s\nwant\n%s", got, want)
		}
		if got, want := declaredFunctions(call.sent), declaredFunctions(answer.Request.Body); !slices.Equal(got, want) {
			t.Errorf("the model gets the tools %q, want %q", got, want)
		}
		if got := call.customCalls(t); !slices.Equal(got, []string{"dial(555-9876)"}) {
			t.Fatalf("the client gets %q", got)
		}
		logged := call.state.loggedToolCalls()
		if len(logged) != 1 || logged[0].Type != string(schemas.ResponsesMessageTypeCustomToolCall) || logged[0].Name != "dial" {
			t.Errorf("logged %+v", logged)
		}
		// Nothing holds the model to the grammar, so the record names it.
		grammar := map[string]string{"/v1/chat/completions": "tools.custom.format", "/v1/responses": "tools.format"}[path]
		if got := call.state.Resolution.DroppedParams(); !slices.Equal(got, []string{grammar}) {
			t.Errorf("the record names %q, want %q", got, grammar)
		}
		calls++
	})
	if calls != 36 {
		t.Errorf("ran %d calls", calls)
	}
}

// customCalls lists the custom calls of a client's reply, whole or streamed, each as its tool and input. It fails for a
// call of any other kind, and for a Responses stream whose events or numbers a client cannot follow.
func (c geminiCall) customCalls(t *testing.T) []string {
	t.Helper()
	var calls []string
	item := func(message schemas.ResponsesMessage) {
		if message.ResponsesToolMessage == nil {
			return
		}
		if *message.Type != schemas.ResponsesMessageTypeCustomToolCall || message.ResponsesCustomToolCall == nil || message.CallID == nil || message.Arguments != nil {
			t.Fatalf("the client gets the call %s", encodeJSON(t, message))
		}
		calls = append(calls, *message.Name+"("+message.ResponsesCustomToolCall.Input+")")
	}
	switch {
	case c.reply != nil && c.reply.ChatResponse != nil:
		choice := c.reply.ChatResponse.Choices[0]
		if *choice.FinishReason != "tool_calls" {
			t.Fatalf("the reply ends with %s", *choice.FinishReason)
		}
		for _, call := range choice.Message.ToolCalls {
			if *call.Type != "custom" || call.ID == nil || call.Custom == nil || call.Function.Name != nil {
				t.Fatalf("the client gets the call %s", encodeJSON(t, call))
			}
			calls = append(calls, *call.Custom.Name+"("+call.Custom.Input+")")
		}
	case c.reply != nil:
		for _, message := range c.reply.ResponsesResponse.Output {
			item(message)
		}
	case c.chunks[0].BifrostChatResponse != nil:
		name, input, finish := "", "", ""
		for _, chunk := range c.chunks {
			for _, choice := range chunk.BifrostChatResponse.Choices {
				if choice.FinishReason != nil {
					finish = *choice.FinishReason
				}
				if choice.ChatStreamResponseChoice == nil || choice.Delta == nil {
					continue
				}
				for _, call := range choice.Delta.ToolCalls {
					if call.Custom == nil || call.Function.Name != nil || call.Function.Arguments != "" {
						t.Fatalf("the client gets the piece %s", encodeJSON(t, call))
					}
					if call.Custom.Name != nil {
						name += *call.Custom.Name
					}
					input += call.Custom.Input
				}
			}
		}
		if finish != "tool_calls" {
			t.Fatalf("the stream ends with %q", finish)
		}
		calls = append(calls, name+"("+input+")")
	default:
		streamed, done, number := "", "", 0
		for _, chunk := range c.chunks {
			event := chunk.BifrostResponsesStreamResponse
			if eventWithoutResponsesForm(c.state, event) {
				continue
			}
			if event.SequenceNumber != number {
				t.Fatalf("event %d, %s, has the number %d", number, event.Type, event.SequenceNumber)
			}
			number++
			switch event.Type {
			case schemas.ResponsesStreamResponseTypeCustomToolCallInputDelta:
				streamed += *event.Delta
			case schemas.ResponsesStreamResponseTypeCustomToolCallInputDone:
				done = *event.Input
			case schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta, schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDone:
				t.Fatalf("the client gets the event %s", event.Type)
			case schemas.ResponsesStreamResponseTypeOutputItemDone:
				item(*event.Item)
			}
		}
		for _, message := range c.responses(t).Output {
			item(message)
		}
		if len(calls) != 2 || calls[0] != calls[1] || streamed != done || !strings.Contains(calls[0], "("+done+")") {
			t.Fatalf("the client gets the calls %q, the pieces %q and the input %q", calls, streamed, done)
		}
		calls = calls[:1]
	}
	return calls
}

// The call that a model without custom tools made goes on to a model that has them, as OpenAI takes it: the item has no
// ID, because the model's own begins with fc_ and OpenAI takes only one that begins with ctc_.
func TestACustomCallOfAnotherModelGoesOnWithOpenAI(t *testing.T) {
	eachCustomToolReply(t, func(t *testing.T, path, model string, answer providerExchange) {
		if path != "/v1/responses" || answer.Response.Events != nil || !strings.HasSuffix(model, "muse-ember-1.1") {
			return
		}
		call := answeredCall(t, path, clientRequest(model, dialRequests[path], answer), answer)
		output := gjson.Get(encodeJSON(t, call.responses(t)), "output").Raw
		body, _, _ := providerBody(t, path, `{"model":"provider:openai gpt-5.5",`+strings.Replace(dialRequests[path], `],"tools"`, ","+output[1:len(output)-1]+
			`,{"type":"custom_tool_call_output","call_id":"`+gjson.Get(output, "#(type==custom_tool_call).call_id").Str+`","output":"Rings."}],"tools"`, 1)+`}`)
		made := gjson.GetBytes(body["input"], `#(input=="555-9876")`)
		if made.Get("type").Str != "custom_tool_call" || made.Get("id").Exists() || made.Get("name").Str != "dial" {
			t.Errorf("OpenAI gets the call %s of %s", made.Raw, body["input"])
		}
	})
}

// What a custom tool can hold and where a request can name one: a namespace, a choice that forces it, a list of allowed
// tools and no grammar. Models without custom tools get functions everywhere, and OpenAI's what the client wrote.
func TestCustomToolsBecomeFunctionsWhereverTheyStand(t *testing.T) {
	catalogtest.UseFallback(t)
	const ask, chatAsk = `"input":"hi",`, `"messages":[{"role":"user","content":"hi"}],`
	const plain = `Raw input for the tool, passed as a plain string.`
	for name, test := range map[string]struct{ path, fields, tools, choice string }{
		"in a namespace": {"/v1/responses", ask + `"tools":[{"type":"namespace","name":"phone","description":"Phone.","tools":[{"type":"custom","name":"dial"}]}]`,
			`phone__dial: Phone. {"additionalProperties":false,"properties":{"input":{"description":"` + plain + `","type":"string"}},"required":["input"],"type":"object"}`, ""},
		"that must be called": {"/v1/responses", ask + `"tools":[{"type":"custom","name":"dial"},{"type":"function","name":"look"}],"tool_choice":{"type":"custom","name":"dial"}`,
			"", `{"type":"tool","name":"dial"}`},
		"that must be called on Chat Completions": {"/v1/chat/completions", chatAsk + `"tools":[{"type":"custom","custom":{"name":"dial"}}],"tool_choice":{"type":"custom","custom":{"name":"dial"}}`,
			"", `{"type":"tool","name":"dial"}`},
		"that a list allows": {"/v1/responses", ask + `"tools":[{"type":"custom","name":"dial"},{"type":"custom","name":"look"}],"tool_choice":{"type":"allowed_tools","mode":"required","tools":[{"type":"custom","name":"dial"}]}`,
			`dial:  {"additionalProperties":false,"properties":{"input":{"description":"` + plain + `","type":"string"}},"required":["input"],"type":"object"}`, `{"type":"any"}`},
	} {
		t.Run(name, func(t *testing.T) {
			body, _, _ := providerBody(t, test.path, `{"model":"deployment:anthropic-claude-haiku-5-5",`+test.fields+`}`)
			if tools := declaredFunctions([]byte(encodeJSON(t, body))); test.tools != "" && !slices.Equal(tools, []string{test.tools}) {
				t.Errorf("Claude gets the tools %q, want %q", tools, test.tools)
			}
			if test.choice != "" && !sameJSON(t, body["tool_choice"], []byte(test.choice)) {
				t.Errorf("Claude gets the choice %s, want %s", body["tool_choice"], test.choice)
			}
		})
	}
	// OpenAI's interfaces differ in the tools that they take, and a route for the other one that a client names
	// translates custom tools as functions too.
	state := bridgedState(t, `{"model":"route:azure-chat-completions deployment:azure-gpt-5.6-sol",`+dialRequests["/v1/responses"]+`}`)
	if tools, dropped := gjson.GetBytes(state.Resolution.WireView().RawBody()["tools"], "#.type").Raw, state.Resolution.DroppedParams(); tools != `["function"]` || !slices.Equal(dropped, []string{"tools.format"}) {
		t.Errorf("Azure's Chat Completions gets the tools %s without %q", tools, dropped)
	}
}
