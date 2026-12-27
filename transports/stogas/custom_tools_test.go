package stogas

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/schemas"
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
