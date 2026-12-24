package stogas

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// The replies in this file are written by hand in the form that Bedrock's Responses API answered in at
// bedrock-mantle, which pydantic-ai recorded (tests/models/cassettes/test_bedrock_mantle in
// github.com/pydantic/pydantic-ai).

const (
	bedrockGrok  = "aws-grok-4.7"
	bedrockGemma = "aws-gemma-4-31b-us"

	bedrockWeatherTool = `{"type":"function","name":"get_weather","description":"Returns the weather.","parameters":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]}}`
	bedrockChatTool    = `{"type":"function","function":{"name":"get_weather","parameters":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]}}}`
)

// bedrockReplyBody is a whole reply to a request for an upstream model.
func bedrockReplyBody(id, model string, output ...string) string {
	return `{"background":false,"billing":{"payer":"developer"},"completed_at":1784247618,"created_at":1784247617,"error":null,"frequency_penalty":0.0,` +
		`"id":"` + id + `","incomplete_details":null,"instructions":null,"max_output_tokens":null,"max_tool_calls":null,"metadata":{},"model":"` + model + `",` +
		`"object":"response","output":[` + strings.Join(output, ",") + `],"parallel_tool_calls":true,"presence_penalty":0.0,"previous_response_id":null,` +
		`"prompt_cache_key":null,"prompt_cache_retention":"in_memory","reasoning":{"summary":"detailed","effort":"high","context":"all_turns"},` +
		`"safety_identifier":null,"service_tier":"default","status":"completed","store":false,"temperature":1.0,` +
		`"text":{"format":{"type":"text"},"verbosity":"medium"},"tool_choice":"auto","tools":[],"top_logprobs":0,"top_p":0.98,"truncation":"disabled",` +
		`"usage":{"input_tokens":88,"input_tokens_details":{"cache_write_tokens":0,"cached_tokens":64},"output_tokens":34,"output_tokens_details":{"reasoning_tokens":20},"total_tokens":122},` +
		`"user":null,"moderation":null}`
}

// bedrockCutShort is a whole reply that the output limit cut in its last item.
func bedrockCutShort(t *testing.T, reply string) string {
	t.Helper()
	last := fmt.Sprintf("output.%d.status", len(gjson.Get(reply, "output").Array())-1)
	for path, value := range map[string]string{
		"status": `"incomplete"`, "incomplete_details": `{"reason":"max_output_tokens"}`, "completed_at": `null`, last: `"incomplete"`,
	} {
		reply = setJSON(t, reply, path, value)
	}
	return reply
}

func setJSON(t *testing.T, document, path, value string) string {
	t.Helper()
	document, err := sjson.SetRaw(document, path, value)
	if err != nil {
		t.Fatal(err)
	}
	return document
}

// bedrockCall is a function call. Bedrock numbers the calls of each reply from call_0.
func bedrockCall(number int, item, city string) string {
	return fmt.Sprintf(`{"arguments":"{\"city\":\"%s\"}","call_id":"call_%d","id":"%s","name":"get_weather","status":"completed","type":"function_call"}`, city, number, item)
}

func bedrockText(item, text string) string {
	return `{"content":[{"annotations":[],"logprobs":[],"text":"` + text + `","type":"output_text"}],"id":"` + item + `","role":"assistant","status":"completed","type":"message"}`
}

// bedrockGrokThoughts is Grok's reasoning: a summary to show and the encrypted reasoning to send back.
func bedrockGrokThoughts(item, encrypted string) string {
	return `{"id":"` + item + `","summary":[{"text":"I look it up.","type":"summary_text"}],"encrypted_content":"` + encrypted + `","type":"reasoning"}`
}

// bedrockGemmaThoughts is Gemma's reasoning, which comes as text.
func bedrockGemmaThoughts(item, text string) string {
	return `{"content":[{"text":"` + text + `","type":"reasoning_text"}],"id":"` + item + `","status":"completed","summary":[],"type":"reasoning"}`
}

// bedrockEvents writes a whole reply as the events of a stream, each with its data line before the line
// that names it, as Bedrock sends them.
func bedrockEvents(t *testing.T, reply string) string {
	t.Helper()
	var body strings.Builder
	sequence := 0
	send := func(kind, fields string) {
		fmt.Fprintf(&body, "data: {%s,\"sequence_number\":%d,\"type\":%q}\nevent: %s\n\n", fields, sequence, kind, kind)
		sequence++
	}
	started := reply
	for path, value := range map[string]string{
		"output": `[]`, "status": `"in_progress"`, "completed_at": `null`, "incomplete_details": `null`, "usage": `null`, "service_tier": `"auto"`,
	} {
		started = setJSON(t, started, path, value)
	}
	send("response.created", `"response":`+started)
	send("response.in_progress", `"response":`+started)
	for index, item := range gjson.Get(reply, "output").Array() {
		output := fmt.Sprintf(`"output_index":%d`, index)
		at := `"item_id":"` + item.Get("id").String() + `",` + output
		added := setJSON(t, item.Raw, "status", `"in_progress"`)
		switch kind := item.Get("type").String(); {
		case kind == "function_call":
			send("response.output_item.added", `"item":`+setJSON(t, added, "arguments", `""`)+`,`+output)
			send("response.function_call_arguments.delta", `"delta":`+item.Get("arguments").Raw+`,"obfuscation":"",`+at)
			send("response.function_call_arguments.done", `"arguments":`+item.Get("arguments").Raw+`,`+at)
		case kind == "custom_tool_call":
			send("response.output_item.added", `"item":`+setJSON(t, added, "input", `""`)+`,`+output)
			send("response.custom_tool_call_input.delta", `"delta":`+item.Get("input").Raw+`,"obfuscation":"",`+at)
			send("response.custom_tool_call_input.done", `"input":`+item.Get("input").Raw+`,`+at)
		case kind != "message" && !item.Get("content.0").Exists() && !item.Get("summary.0").Exists():
			// A tool search, a computer call, a compaction and reasoning without text come whole.
			send("response.output_item.added", `"item":`+item.Raw+`,`+output)
		case kind == "message":
			part, text := item.Get("content.0").Raw, item.Get("content.0.text").Raw
			send("response.output_item.added", `"item":`+setJSON(t, added, "content", `[]`)+`,`+output)
			send("response.content_part.added", `"content_index":0,"part":`+setJSON(t, part, "text", `""`)+`,`+at)
			send("response.output_text.delta", `"content_index":0,"delta":`+text+`,"logprobs":[],"obfuscation":"",`+at)
			send("response.output_text.done", `"content_index":0,"logprobs":[],"text":`+text+`,`+at)
			send("response.content_part.done", `"content_index":0,"part":`+part+`,`+at)
		case item.Get("content").Exists():
			part, text := item.Get("content.0").Raw, item.Get("content.0.text").Raw
			send("response.output_item.added", `"item":`+setJSON(t, added, "content", `[]`)+`,`+output)
			send("response.content_part.added", `"content_index":0,"part":`+setJSON(t, part, "text", `""`)+`,`+at)
			send("response.reasoning_text.delta", `"content_index":0,"delta":`+text+`,`+at)
			send("response.reasoning_text.done", `"content_index":0,"text":`+text+`,`+at)
			send("response.content_part.done", `"content_index":0,"part":`+part+`,`+at)
		default:
			part, text := item.Get("summary.0").Raw, item.Get("summary.0.text").Raw
			send("response.output_item.added", `"item":`+setJSON(t, item.Raw, "summary", `[]`)+`,`+output)
			send("response.reasoning_summary_part.added", `"part":`+setJSON(t, part, "text", `""`)+`,"summary_index":0,`+at)
			send("response.reasoning_summary_text.delta", `"delta":`+text+`,"obfuscation":"","summary_index":0,`+at)
			send("response.reasoning_summary_text.done", `"summary_index":0,"text":`+text+`,`+at)
			send("response.reasoning_summary_part.done", `"part":`+part+`,"summary_index":0,`+at)
		}
		send("response.output_item.done", `"item":`+item.Raw+`,`+output)
	}
	send("response."+gjson.Get(reply, "status").String(), `"response":`+reply)
	return body.String()
}

// bedrockTurn is one request to Bedrock's Responses API and its reply.
type bedrockTurn struct {
	// sent is the body that Bedrock got.
	sent string
	// history is what the client sends back in its next request: the items of a Responses reply, or
	// the message of a Chat Completions reply.
	history []json.RawMessage
	calls   []streamedToolCall
	text    string
	// end is the status of a Responses reply or the finish reason of a Chat Completions reply.
	end   string
	state *State
	// events are the Responses events that a client gets.
	events []*schemas.BifrostResponsesStreamResponse
}

// runBedrockTurn takes a client's request through the gateway to a server that answers as Bedrock, with a
// whole reply or its events, and the answer back through the gateway to the client.
func runBedrockTurn(t *testing.T, account, client, reply string) bedrockTurn {
	t.Helper()
	turn := bedrockTurn{}
	path := "/v1/responses"
	if gjson.Get(client, "messages").Exists() {
		path = "/v1/chat/completions"
	}
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: http.MethodPost, Path: path, Body: []byte(client)})
	if err != nil {
		t.Fatal(err)
	}
	resolution.SetAccountTag(account)
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	_, state.PreparedCredential = customerOpenAICredential(t)
	if err := state.Adapter.ValidateRequest(state); err != nil {
		t.Fatal(err)
	}
	if err := state.Adapter.SanitizeRequest(state); err != nil {
		t.Fatal(err)
	}
	turn.state = state
	streaming := gjson.Get(client, "stream").Bool()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		turn.sent = string(body)
		if streaming {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, bedrockEvents(t, reply))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, reply)
	}))
	t.Cleanup(server.Close)
	core := resolution.CoreProvider()
	implementation, err := newCoreProvider(core, schemas.OpenAI, server.URL, &providerTransport{newProviderClients(nil, false, true)})
	if err != nil {
		t.Fatal(err)
	}
	gateway := providers{core: {implementation, schemas.Key{Value: literalSecret("test-key")}}}
	ctx := testCallContext(t, state)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolution.WireRequestType())
	request, err := resolution.ToBifrost(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := PrepareProviderRequest(ctx, state, request); err != nil {
		t.Fatal(err)
	}
	if streaming {
		turn.stream(t, gateway, ctx, request)
	} else {
		turn.whole(t, gateway, ctx, request)
	}
	if err := ValidateCompletedExecution(state); err != nil {
		t.Fatal(err)
	}
	return turn
}

func (turn *bedrockTurn) whole(t *testing.T, gateway providers, ctx *schemas.BifrostContext, request *schemas.BifrostRequest) {
	t.Helper()
	response, failure := gateway.Call(ctx, request)
	if failure != nil {
		t.Fatalf("call: %+v", failure.Error)
	}
	if err := turn.state.Adapter.IngestResponse(turn.state, response, nil); err != nil {
		t.Fatal(err)
	}
	response, err := BridgedResponse(turn.state, response)
	if err != nil {
		t.Fatal(err)
	}
	if reply := response.ResponsesResponse; reply != nil {
		turn.items(t, reply)
		return
	}
	choice := response.ChatResponse.Choices[0]
	turn.end = *choice.FinishReason
	message := choice.Message
	turn.history = []json.RawMessage{marshalled(t, message)}
	if message.Content != nil && message.Content.ContentStr != nil {
		turn.text = *message.Content.ContentStr
	}
	for _, call := range message.ChatAssistantMessage.ToolCalls {
		turn.calls = append(turn.calls, streamedToolCall{*call.ID, *call.Function.Name, call.Function.Arguments})
	}
}

// items takes the output of a Responses reply.
func (turn *bedrockTurn) items(t *testing.T, reply *schemas.BifrostResponsesResponse) {
	t.Helper()
	turn.end = *reply.Status
	for _, item := range reply.Output {
		turn.history = append(turn.history, marshalled(t, item))
		switch *item.Type {
		case schemas.ResponsesMessageTypeFunctionCall:
			turn.calls = append(turn.calls, streamedToolCall{*item.CallID, *item.Name, *item.Arguments})
		case schemas.ResponsesMessageTypeMessage:
			turn.text += *item.Content.ContentBlocks[0].Text
		}
	}
}

func (turn *bedrockTurn) stream(t *testing.T, gateway providers, ctx *schemas.BifrostContext, request *schemas.BifrostRequest) {
	t.Helper()
	stream, failure := gateway.Stream(ctx, request)
	if failure != nil {
		t.Fatalf("stream: %+v", failure.Error)
	}
	bridged := NewBridgedStream(turn.state)
	message := map[string]any{"role": "assistant", "content": nil}
	var details []schemas.ChatReasoningDetails
	var toolCalls []map[string]any
	for _, chunk := range streamChunks(t, stream) {
		if err := turn.state.Adapter.IngestChunk(turn.state, chunk); err != nil {
			t.Fatalf("%s: %v", chunk.BifrostResponsesStreamResponse.Type, err)
		}
		if bridged == nil {
			// The transport writes no event for a ping.
			if event := chunk.BifrostResponsesStreamResponse; event.WithDefaults() != nil {
				turn.events = append(turn.events, event)
			}
			continue
		}
		converted, err := bridged.Convert(chunk)
		if err != nil {
			t.Fatal(err)
		}
		for _, chunk := range converted {
			for _, choice := range chunk.BifrostChatResponse.Choices {
				if choice.FinishReason != nil {
					turn.end = *choice.FinishReason
				}
				delta := choice.Delta
				if delta.Content != nil {
					turn.text += *delta.Content
				}
				details = append(details, delta.ReasoningDetails...)
				for _, call := range delta.ToolCalls {
					if int(call.Index) == len(turn.calls) {
						turn.calls = append(turn.calls, streamedToolCall{id: *call.ID, name: *call.Function.Name})
					}
					turn.calls[call.Index].arguments += call.Function.Arguments
				}
			}
		}
	}
	if bridged == nil {
		turn.items(t, turn.events[len(turn.events)-1].Response)
		return
	}
	for _, call := range turn.calls {
		toolCalls = append(toolCalls, map[string]any{"id": call.id, "type": "function", "function": map[string]string{"name": call.name, "arguments": call.arguments}})
	}
	if turn.text != "" {
		message["content"] = turn.text
	}
	if details != nil {
		message["reasoning_details"] = details
	}
	if toolCalls != nil {
		message["tool_calls"] = toolCalls
	}
	turn.history = []json.RawMessage{marshalled(t, message)}
}

func marshalled(t *testing.T, value any) json.RawMessage {
	t.Helper()
	encoded, err := schemas.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// bedrockClients are the four ways in which a client reads a reply.
var bedrockClients = []struct {
	name         string
	chat, stream bool
}{
	{"Responses", false, false}, {"Responses stream", false, true},
	{"Chat Completions", true, false}, {"Chat Completions stream", true, true},
}

// bedrockRequest is a client's request with a conversation so far, whose first item is the question.
func bedrockRequest(model string, chat, stream bool, history []json.RawMessage, fields string) string {
	conversation, tool := `"input"`, bedrockWeatherTool
	if chat {
		conversation, tool = `"messages"`, bedrockChatTool
	}
	items := `{"role":"user","content":"What is the weather in Paris and Rome?"}`
	for _, item := range history {
		items += `,` + string(item)
	}
	return fmt.Sprintf(`{"model":%q,"stream":%t,%s:[%s],"tools":[%s]%s}`, model, stream, conversation, items, tool, fields)
}

// answered adds a reply and the outputs of its calls to a conversation, as an agent does.
func (turn bedrockTurn) answered(t *testing.T, chat bool, history []json.RawMessage) []json.RawMessage {
	t.Helper()
	history = append(slices.Clone(history), turn.history...)
	for _, call := range turn.calls {
		output := map[string]string{"type": "function_call_output", "call_id": call.id, "output": "Sunny in " + call.city(t)}
		if chat {
			output = map[string]string{"role": "tool", "tool_call_id": call.id, "content": "Sunny in " + call.city(t)}
		}
		history = append(history, marshalled(t, output))
	}
	return history
}

// TestBedrockResponsesSendsWhatAWSDocuments prepares clients' requests on both interfaces for Grok and
// Gemma. Bedrock stores no reply. Grok returns its encrypted reasoning, which only its requests ask for,
// and takes each summary, and Gemma only auto. Every instruction reaches both as a system message, and a
// request for reasoning on or off as an effort: Gemma has only high and none, and Grok's lowest effort is
// its nearest to none. The fields that AWS documents for neither model stay out: the client's user, cache
// key, cache marks and labels, and the settings that have no meaning on Responses.
func TestBedrockResponsesSendsWhatAWSDocuments(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		responses = "/v1/responses"
		chat      = "/v1/chat/completions"
		ask       = `"input":"hi"`
		chatAsk   = `"messages":[{"role":"user","content":"hi"}]`
		sentAsk   = `"input":[{"role":"user","content":"hi"}]`
		sentChat  = `"input":[{"type":"message","role":"user","content":"hi"}]`
		grok      = `"model":"global.xai.grok-4.7","store":false,"include":["reasoning.encrypted_content"],`
		gemma     = `"model":"google.gemma-4-31b","store":false,`
	)
	for _, test := range []struct{ name, deployment, path, client, want string }{
		{"Grok", bedrockGrok, responses, ask, grok + sentAsk},
		{"Grok on Chat Completions", bedrockGrok, chat, chatAsk, grok + sentChat},
		{"Gemma", bedrockGemma, responses, ask, gemma + sentAsk},
		{"Gemma on Chat Completions", bedrockGemma, chat, chatAsk, gemma + sentChat},

		{"every field of a Responses client", bedrockGrok, responses,
			`"instructions":"Be brief.","input":[{"role":"developer","content":"Answer in one word."},{"role":"user","content":[{"type":"input_text","text":"hi","cache_control":{"type":"ephemeral"}}]}],` +
				`"reasoning":{"effort":"high"},"max_output_tokens":2048,"temperature":0.5,"top_p":0.9,"metadata":{"run":"1"},"user":"user-1","safety_identifier":"hash",` +
				`"prompt_cache_key":"thread-1","service_tier":"auto","truncation":"disabled","store":false,"include":["reasoning.encrypted_content"],"tool_choice":"auto","tools":[` + bedrockWeatherTool + `]`,
			grok + `"instructions":"Be brief.","input":[{"role":"system","content":"Answer in one word."},{"role":"user","content":[{"type":"input_text","text":"hi"}]}],` +
				`"reasoning":{"effort":"high"},"max_output_tokens":2048,"temperature":0.5,"top_p":0.9,"tool_choice":"auto","tools":[` + bedrockWeatherTool + `]`},
		{"every field of a Chat Completions client", bedrockGemma, chat,
			`"messages":[{"role":"system","content":"Be brief."},{"role":"developer","content":"Answer in one word."},{"role":"user","content":[{"type":"text","text":"hi","cache_control":{"type":"ephemeral"}}]}],` +
				`"reasoning_effort":"high","max_completion_tokens":2048,"temperature":0.5,"top_p":0.9,"metadata":{"run":"1"},"user":"user-1","safety_identifier":"hash",` +
				`"prompt_cache_key":"thread-1","store":false,"seed":7,"frequency_penalty":0.5,"presence_penalty":0.5,"logprobs":false,"n":1`,
			gemma + `"input":[{"type":"message","role":"system","content":"Be brief."},{"type":"message","role":"system","content":"Answer in one word."},{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]}],` +
				`"reasoning":{"effort":"high"},"max_output_tokens":2048,"temperature":0.5,"top_p":0.9`},

		{"Grok's detailed summary", bedrockGrok, responses, ask + `,"reasoning":{"summary":"detailed"}`, grok + sentAsk + `,"reasoning":{"summary":"detailed"}`},
		{"Grok's concise summary", bedrockGrok, responses, ask + `,"reasoning":{"effort":"low","summary":"concise"}`, grok + sentAsk + `,"reasoning":{"effort":"low","summary":"concise"}`},
		{"Gemma's detailed summary", bedrockGemma, responses, ask + `,"reasoning":{"effort":"high","summary":"detailed"}`, gemma + sentAsk + `,"reasoning":{"effort":"high","summary":"auto"}`},
		{"no summary", bedrockGrok, responses, ask + `,"reasoning":{"effort":"low","summary":null}`, grok + sentAsk + `,"reasoning":{"effort":"low"}`},

		{"Grok without reasoning", bedrockGrok, responses, ask + `,"reasoning":{"effort":"none"}`, grok + sentAsk + `,"reasoning":{"effort":"low"}`},
		{"Grok with reasoning off", bedrockGrok, chat, chatAsk + `,"reasoning":{"enabled":false}`, grok + sentChat + `,"reasoning":{"effort":"low"}`},
		{"Gemma without reasoning", bedrockGemma, responses, ask + `,"reasoning":{"effort":"none"}`, gemma + sentAsk + `,"reasoning":{"effort":"none"}`},
		{"Gemma with reasoning off", bedrockGemma, chat, chatAsk + `,"reasoning":{"enabled":false}`, gemma + sentChat + `,"reasoning":{"effort":"none"}`},
		{"Gemma with reasoning on", bedrockGemma, chat, chatAsk + `,"reasoning":{"enabled":true}`, gemma + sentChat + `,"reasoning":{"effort":"high"}`},
		{"Gemma at its lowest effort", bedrockGemma, responses, ask + `,"reasoning":{"effort":"minimal"}`, gemma + sentAsk + `,"reasoning":{"effort":"high"}`},

		{"Grok held to a JSON schema", bedrockGrok, chat,
			chatAsk + `,"response_format":{"type":"json_schema","json_schema":{"name":"answer","strict":true,"schema":{"type":"object","properties":{},"additionalProperties":false}}}`,
			grok + sentChat + `,"text":{"format":{"type":"json_schema","name":"answer","strict":true,"schema":{"type":"object","properties":{},"additionalProperties":false}}}`},
		{"Gemma asked for JSON", bedrockGemma, responses, ask + `,"text":{"format":{"type":"json_object"}}`, gemma + sentAsk + `,"text":{"format":{"type":"json_object"}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			sent := awsCustomerBody(t, test.path, `{"model":"`+test.deployment+`",`+test.client+`}`)
			if !sameJSON(t, sent, json.RawMessage(`{`+test.want+`}`)) {
				t.Fatalf("sent %s, want {%s}", sent, test.want)
			}
		})
	}
}

// Bedrock refuses a whole request to Gemma for one keyword in the schema of a tool, while Grok gets the
// schema as the client wrote it. A tool inside a namespace, which Bedrock gets under a flat name, loses
// the keyword too.
func TestGemmaOnBedrockGetsNoKeywordThatItRefuses(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		written = `{"type":"object","properties":{"answers":{"type":"object","propertyNames":{"type":"string"},"additionalProperties":{"type":"string"}},"options":{"type":"array","items":{"type":"string"},"uniqueItems":true}},"required":["answers"]}`
		taken   = `{"type":"object","properties":{"answers":{"type":"object","additionalProperties":{"type":"string"}},"options":{"type":"array","items":{"type":"string"}}},"required":["answers"]}`
	)
	for path, fields := range map[string]string{
		"/v1/chat/completions": `"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"ask","parameters":` + written + `}}]`,
		"/v1/responses": `"input":"hi","tools":[{"type":"function","name":"ask","parameters":` + written + `},` +
			`{"type":"namespace","name":"crm","description":"CRM","tools":[{"type":"function","name":"find","parameters":` + written + `}]}]`,
	} {
		for deployment, want := range map[string]string{bedrockGemma: taken, bedrockGrok: written} {
			sent := awsCustomerBody(t, path, `{"model":"`+deployment+`",`+fields+`}`)
			tools := gjson.GetBytes(sent, "tools").Array()
			if len(tools) == 0 || path == "/v1/responses" && len(tools) != 2 {
				t.Fatalf("%s on %s gets %s", deployment, path, sent)
			}
			for _, tool := range tools {
				if schema := tool.Get("parameters").Raw; !sameJSON(t, []byte(schema), []byte(want)) {
					t.Errorf("%s on %s gets %s for %s, want %s", deployment, path, schema, tool.Get("name"), want)
				}
			}
		}
	}
}

// TestBedrockResponsesRefusesWhatBedrockLacks refuses, before it holds funds, what AWS documents for
// neither model or refuses: log probabilities under the name that the client used, tools other than
// functions, stored replies and background work, files by ID, and for Gemma output held to a schema.
func TestBedrockResponsesRefusesWhatBedrockLacks(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		ask     = `"input":"hi",`
		chatAsk = `"messages":[{"role":"user","content":"hi"}],`
	)
	for _, test := range []struct{ name, fields, want string }{
		{"log probabilities", ask + `"top_logprobs":2`, "top_logprobs is not supported"},
		{"log probabilities to include", ask + `"include":["message.output_text.logprobs"]`, "include value message.output_text.logprobs is not supported"},
		{"log probabilities on Chat Completions", chatAsk + `"logprobs":true`, "logprobs is not supported"},
		{"likeliest tokens on Chat Completions", chatAsk + `"logprobs":true,"top_logprobs":2`, "logprobs is not supported"},
		{"a custom tool", ask + `"tools":[{"type":"custom","name":"run"}]`, "does not take custom tools"},
		{"web search", ask + `"tools":[{"type":"web_search"}]`, "web_search"},
		{"a remote MCP server", ask + `"tools":[{"type":"mcp","server_label":"docs","server_url":"https://mcp.example.com"}]`, "mcp"},
		{"tool search", ask + `"tools":[{"type":"tool_search"}]`, "The tool tool_search with execution server is supported only for OpenAI's models on OpenAI and Azure"},
		{"a shell", ask + `"tools":[{"type":"shell"}]`, "The tool shell is supported only for OpenAI's models on OpenAI and Google Cloud"},
		{"the computer tool", ask + `"tools":[{"type":"computer"}]`, "The tool computer is supported only for OpenAI's models on OpenAI and AWS"},
		{"a compaction", `"input":[{"role":"user","content":"hi"},{"type":"compaction_trigger"}]`, "OpenAI's compaction is supported only for OpenAI's models on OpenAI, Azure, AWS and Google Cloud"},
		{"no tool call although tools are listed", ask + `"tool_choice":"none","tools":[` + bedrockWeatherTool + `]`, "can call a tool even when `tool_choice` is `none`"},
		{"a stored reply", ask + `"store":true`, "store needs one of OpenAI's models"},
		{"an earlier reply", ask + `"previous_response_id":"resp_1"`, "previous_response_id needs one of OpenAI's models"},
		{"a conversation", ask + `"conversation":"conv_1"`, "conversation needs one of OpenAI's models"},
		{"background work", ask + `"background":true`, "background is not supported"},
		{"an image by its ID", `"input":[{"role":"user","content":[{"type":"input_image","file_id":"file_1"}]}]`, "file IDs are not supported"},
		{"stop sequences", chatAsk + `"stop":["END"]`, "do not support stop sequences"},
		{"several choices", chatAsk + `"n":2`, "do not support several choices"},
	} {
		path := "/v1/responses"
		if strings.HasPrefix(test.fields, `"messages"`) {
			path = "/v1/chat/completions"
		}
		for _, deployment := range []string{bedrockGrok, bedrockGemma} {
			t.Run(test.name+" on "+deployment, func(t *testing.T) {
				if _, err := resolveAWSState(t, path, `{"model":"`+deployment+`",`+test.fields+`}`); err == nil || !strings.Contains(err.Error(), test.want) {
					t.Fatalf("error %v, want %q", err, test.want)
				}
			})
		}
	}
	schema := `{"model":"` + bedrockGemma + `",` + ask + `"text":{"format":{"type":"json_schema","name":"answer","strict":true,"schema":{"type":"object","properties":{},"additionalProperties":false}}}}`
	if _, err := resolveAWSState(t, "/v1/responses", schema); err == nil || !strings.Contains(err.Error(), "does not hold its output to a JSON schema") {
		t.Fatalf("a JSON schema for Gemma gets the error %v", err)
	}
}

// TestBedrockToolCallsKeepIDsOfTheirOwn runs an agent's turn of three requests, whose replies each
// number their calls from call_0, as Bedrock's do. A client gets each call under an ID that no other
// call of the conversation has, so its next request is accepted, and Bedrock gets each call back with
// its own output. A reply has the same IDs in both of its forms.
func TestBedrockToolCallsKeepIDsOfTheirOwn(t *testing.T) {
	catalogtest.UseFallback(t)
	replies := func(model string) []string {
		return []string{
			bedrockReplyBody("resp_first", model, bedrockCall(0, "fc_1", "Paris"), bedrockCall(1, "fc_2", "Rome")),
			// Bedrock also returns a call without the ID of its item.
			bedrockReplyBody("resp_second", model, setJSON(t, bedrockCall(0, "fc_3", "Oslo"), "id", `null`)),
			bedrockReplyBody("resp_third", model, bedrockText("msg_1", "Sunny everywhere.")),
		}
	}
	for _, model := range []struct{ deployment, upstream string }{{bedrockGrok, "global.xai.grok-4.7"}, {bedrockGemma, "google.gemma-4-31b"}} {
		var names [][]string
		for _, client := range bedrockClients {
			t.Run(model.deployment+" "+client.name, func(t *testing.T) {
				var history []json.RawMessage
				var ids []string
				for number, reply := range replies(model.upstream) {
					turn := runBedrockTurn(t, "acct-1", bedrockRequest(model.deployment, client.chat, client.stream, history, ""), reply)
					// Bedrock gets every earlier call and its output under the same ID.
					calls := map[string]string{}
					for _, item := range gjson.Get(turn.sent, "input").Array() {
						id := item.Get("call_id").String()
						switch item.Get("type").String() {
						case "function_call":
							if _, open := calls[id]; open {
								t.Fatalf("request %d sends two calls as %s", number+1, id)
							}
							calls[id] = gjson.Get(item.Get("arguments").String(), "city").String()
						case "function_call_output":
							if want := "Sunny in " + calls[id]; item.Get("output").String() != want {
								t.Fatalf("request %d sends the output %s, want %q", number+1, item.Raw, want)
							}
							delete(calls, id)
							ids = append(ids, "answered "+id)
						}
					}
					if len(calls) != 0 {
						t.Fatalf("request %d leaves the calls %v open", number+1, calls)
					}
					for _, call := range turn.calls {
						ids = append(ids, call.id)
					}
					history = turn.answered(t, client.chat, history)
				}
				names = append(names, ids)
			})
		}
		for _, ids := range names {
			if !slices.Equal(ids, names[0]) || len(ids) != 8 || ids[0] == ids[1] || ids[0] == ids[4] {
				t.Errorf("%s: the clients got the calls %q", model.deployment, names)
			}
		}
	}
}

// TestBedrockDeliversOneToolCall gives a reply with two calls, reasoning before them and text after them
// to clients that asked for one call at most, or that named the function to call. They get the first call
// and everything else, and the events of a stream number the items and themselves as if the second call
// had never been there. Where the output limit cut the second call, the client has the whole reply that
// it asked for, and where it cut the text, the reply stays cut short. Every other client gets both calls.
func TestBedrockDeliversOneToolCall(t *testing.T) {
	catalogtest.UseFallback(t)
	const upstream = "global.xai.grok-4.7"
	whole := bedrockReplyBody("resp_1", upstream, bedrockGrokThoughts("rs_1", "opaque"),
		bedrockCall(0, "fc_1", "Paris"), bedrockCall(1, "fc_2", "Rome"), bedrockText("msg_1", "Looking."))
	for _, client := range bedrockClients {
		named := `,"tool_choice":{"type":"function","name":"get_weather"}`
		ended := map[string]string{"completed": "completed", "cut": "incomplete"}
		if client.chat {
			named = `,"tool_choice":{"type":"function","function":{"name":"get_weather"}}`
			ended = map[string]string{"completed": "tool_calls", "cut": "length"}
		}
		for _, test := range []struct {
			name, fields, reply string
			cities              []string
			text, end           string
		}{
			{"any number", ``, whole, []string{"Paris", "Rome"}, "Looking.", "completed"},
			{"one", `,"parallel_tool_calls":false`, whole, []string{"Paris"}, "Looking.", "completed"},
			{"a named function", named, whole, []string{"Paris"}, "Looking.", "completed"},
			{"any number, cut in the second call", ``, bedrockCutShort(t, bedrockReplyBody("resp_1", upstream, bedrockCall(0, "fc_1", "Paris"), bedrockCall(1, "fc_2", "Rome"))), []string{"Paris", "Rome"}, "", "cut"},
			{"one, cut in the second call", `,"parallel_tool_calls":false`, bedrockCutShort(t, bedrockReplyBody("resp_1", upstream, bedrockCall(0, "fc_1", "Paris"), bedrockCall(1, "fc_2", "Rome"))), []string{"Paris"}, "", "completed"},
			{"one, cut in the text after it", `,"parallel_tool_calls":false`, bedrockCutShort(t, whole), []string{"Paris"}, "Looking.", "cut"},
			{"one, of three", `,"parallel_tool_calls":false`, bedrockReplyBody("resp_1", upstream, bedrockCall(0, "fc_1", "Paris"), bedrockCall(1, "fc_2", "Rome"), bedrockText("msg_1", "Looking."), bedrockCall(2, "fc_3", "Oslo")), []string{"Paris"}, "Looking.", "completed"},
			{"one, and the reply has one", `,"parallel_tool_calls":false`, bedrockReplyBody("resp_1", upstream, bedrockText("msg_1", "Looking."), bedrockCall(0, "fc_1", "Paris")), []string{"Paris"}, "Looking.", "completed"},
			{"one, and the reply has none", `,"parallel_tool_calls":false`, bedrockCutShort(t, bedrockReplyBody("resp_1", upstream, bedrockText("msg_1", "Looking."))), nil, "Looking.", "cut"},
		} {
			t.Run(client.name+" "+test.name, func(t *testing.T) {
				turn := runBedrockTurn(t, "acct-1", bedrockRequest(bedrockGrok, client.chat, client.stream, nil, test.fields), test.reply)
				var cities []string
				for _, call := range turn.calls {
					cities = append(cities, call.city(t))
				}
				if !slices.Equal(cities, test.cities) || turn.text != test.text || turn.end != ended[test.end] {
					t.Fatalf("the client gets calls for %v, %q and %s, want %v, %q and %s", cities, turn.text, turn.end, test.cities, test.text, ended[test.end])
				}
				output := -1
				for number, event := range turn.events {
					if event.SequenceNumber != number {
						t.Fatalf("event %d has the number %d", number, event.SequenceNumber)
					}
					if event.Type == schemas.ResponsesStreamResponseTypeOutputItemAdded {
						output++
					}
					if event.OutputIndex != nil && *event.OutputIndex != output {
						t.Fatalf("event %d, %s, is of item %d after %d items", number, event.Type, *event.OutputIndex, output+1)
					}
				}
			})
		}
	}
}

// TestGrokOnBedrockTakesBackOnlyItsOwnReasoning sends a reply of Grok back in the next request of the
// conversation. Its encrypted reasoning reaches the model and the account that wrote it as Bedrock
// returned it, with an ID, which Bedrock requires. Another account, another model and another inference
// profile of the same model get the conversation without it, because Bedrock refuses reasoning that
// another account or model wrote.
func TestGrokOnBedrockTakesBackOnlyItsOwnReasoning(t *testing.T) {
	catalogtest.UseFallback(t)
	reply := bedrockReplyBody("resp_1", "global.xai.grok-4.7", bedrockGrokThoughts("rs_1", "opaque"), bedrockCall(0, "fc_1", "Paris"))
	for _, client := range bedrockClients {
		first := runBedrockTurn(t, "acct-1", bedrockRequest(bedrockGrok, client.chat, client.stream, nil, ""), reply)
		if shown := string(first.history[0]); strings.Contains(shown, `"opaque"`) || !strings.Contains(shown, "I look it up.") {
			t.Fatalf("%s: the client gets %s", client.name, shown)
		}
		history := first.answered(t, client.chat, nil)
		if client.chat {
			// Clients of Chat Completions drop the ID that only this format has.
			history[0] = json.RawMessage(strings.ReplaceAll(string(history[0]), `"id":"rs_1",`, ""))
		}
		for _, next := range []struct {
			account, deployment, upstream string
			takes                         bool
		}{
			{"acct-1", bedrockGrok, "global.xai.grok-4.7", true},
			{"acct-2", bedrockGrok, "global.xai.grok-4.7", false},
			{"acct-1", "aws-grok-4.7-us", "us.xai.grok-4.7", false},
			{"acct-1", "aws-grok-4.6", "global.xai.grok-4.6", false},
			{"acct-1", "aws-grok-4.6-us-west-2", "xai.grok-4.6", false},
			{"acct-1", bedrockGemma, "google.gemma-4-31b", false},
		} {
			t.Run(client.name+" to "+next.deployment+" at "+next.account, func(t *testing.T) {
				request := bedrockRequest(next.deployment, client.chat, client.stream, history, "")
				sent := runBedrockTurn(t, next.account, request, bedrockReplyBody("resp_2", next.upstream, bedrockText("msg_1", "Sunny."))).sent
				reasoning := gjson.Get(sent, `input.#(type=="reasoning")`)
				if reasoning.Exists() != next.takes || strings.Contains(sent, "acct-1") || strings.Contains(sent, "opaque") != next.takes {
					t.Fatalf("Bedrock gets %s", sent)
				}
				if next.takes && (reasoning.Get("encrypted_content").String() != "opaque" || reasoning.Get("id").String() == "") {
					t.Fatalf("Bedrock gets the reasoning %s", reasoning.Raw)
				}
				if calls := gjson.Get(sent, `input.#(type=="function_call")#`).Array(); len(calls) != 1 {
					t.Fatalf("Bedrock gets %d calls", len(calls))
				}
			})
		}
	}
}

// TestGemmaOnBedrockStartsWithoutItsEarlierReasoning returns Gemma's reasoning to the client as text and
// leaves it out of the next request, as AWS asks, whichever model on Bedrock's Responses API gets it. A
// reply that held nothing else, which the output limit cut, goes with it.
func TestGemmaOnBedrockStartsWithoutItsEarlierReasoning(t *testing.T) {
	catalogtest.UseFallback(t)
	reply := bedrockReplyBody("resp_1", "google.gemma-4-31b", bedrockGemmaThoughts("msg_0", "I look it up."), bedrockCall(0, "fc_1", "Paris"))
	for _, client := range bedrockClients {
		first := runBedrockTurn(t, "acct-1", bedrockRequest(bedrockGemma, client.chat, client.stream, nil, `,"reasoning":{"effort":"high"}`), reply)
		if !strings.Contains(string(first.history[0]), "I look it up.") {
			t.Fatalf("%s: the client gets %s", client.name, first.history[0])
		}
		for deployment, upstream := range map[string]string{bedrockGemma: "google.gemma-4-31b", bedrockGrok: "global.xai.grok-4.7"} {
			t.Run(client.name+" to "+deployment, func(t *testing.T) {
				request := bedrockRequest(deployment, client.chat, client.stream, first.answered(t, client.chat, nil), "")
				sent := runBedrockTurn(t, "acct-1", request, bedrockReplyBody("resp_2", upstream, bedrockText("msg_1", "Sunny."))).sent
				if strings.Contains(sent, "I look it up.") || gjson.Get(sent, `input.#(type=="reasoning")`).Exists() || len(gjson.Get(sent, "input").Array()) != 3 {
					t.Fatalf("Bedrock gets %s", sent)
				}
			})
		}
	}
	for chat, thoughts := range map[bool]string{
		false: `{"type":"reasoning","id":"msg_0","summary":[],"content":[{"type":"reasoning_text","text":"I look it up."}]}`,
		true:  `{"role":"assistant","content":null,"reasoning":"I look it up.","reasoning_details":[{"index":0,"type":"reasoning.text","id":"msg_0","text":"I look it up."}]}`,
	} {
		history := []json.RawMessage{json.RawMessage(thoughts), json.RawMessage(`{"role":"user","content":"Go on."}`)}
		sent := runBedrockTurn(t, "acct-1", bedrockRequest(bedrockGemma, chat, false, history, ""), bedrockReplyBody("resp_2", "google.gemma-4-31b", bedrockText("msg_1", "Sunny."))).sent
		if gjson.Get(sent, "input.#.role").Raw != `["user","user"]` {
			t.Errorf("Bedrock gets %s", sent)
		}
	}
}

// TestBedrockCallsToolsOfNamespacesByFlatNames sends the functions of a namespace under flat names,
// because AWS documents only function tools for these models, and returns a call to one under its
// namespace and name, which the next request sends flat again.
func TestBedrockCallsToolsOfNamespacesByFlatNames(t *testing.T) {
	catalogtest.UseFallback(t)
	const tools = `"tools":[{"type":"namespace","name":"crm","description":"CRM tools","tools":[{"type":"function","name":"find","parameters":{"type":"object","properties":{}}}]}]`
	call := `{"arguments":"{}","call_id":"call_0","id":"fc_1","name":"crm__find","status":"completed","type":"function_call"}`
	for _, stream := range []bool{false, true} {
		request := func(history string) string {
			return fmt.Sprintf(`{"model":%q,"stream":%t,"input":[{"role":"user","content":"Find it."}%s],%s}`, bedrockGrok, stream, history, tools)
		}
		first := runBedrockTurn(t, "acct-1", request(""), bedrockReplyBody("resp_1", "global.xai.grok-4.7", call))
		if tool := gjson.Get(first.sent, "tools.0"); tool.Get("type").String() != "function" || tool.Get("name").String() != "crm__find" {
			t.Fatalf("stream %t: Bedrock gets the tool %s", stream, tool.Raw)
		}
		returned := string(first.history[0])
		if gjson.Get(returned, "namespace").String() != "crm" || gjson.Get(returned, "name").String() != "find" {
			t.Fatalf("stream %t: the client gets the call %s", stream, returned)
		}
		output := `{"type":"function_call_output","call_id":"` + first.calls[0].id + `","output":"none"}`
		next := runBedrockTurn(t, "acct-1", request(`,`+returned+`,`+output), bedrockReplyBody("resp_2", "global.xai.grok-4.7", bedrockText("msg_1", "None.")))
		if sent := gjson.Get(next.sent, "input.1"); sent.Get("name").String() != "crm__find" || sent.Get("namespace").Exists() {
			t.Fatalf("stream %t: Bedrock gets the call back as %s", stream, sent.Raw)
		}
	}
}
