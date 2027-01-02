package stogas

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	verifier "github.com/StogasAI/stogas/go"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
	"github.com/maximhq/bifrost/transports/stogas/replybody"
)

// TestRecordedRepliesReachTheOtherInterfaces answers a question on one interface with each recorded reply that a
// provider wrote for another one. The client gets every text, the reasoning, each call with its arguments, and the
// reason why the reply ended, whole and streamed. A Messages client also gets every field that Anthropic's API always
// states, and the events of a stream in the order in which Claude sends them, which make the message of the whole
// reply. A receipt can sign every stream, and it signs the reply that an export holds. TestRecordedExchangesPassThrough does the same for the interface that a
// reply was written for.
func TestRecordedRepliesReachTheOtherInterfaces(t *testing.T) {
	const weather = `"name":"get_weather","parameters":{"type":"object","properties":{}}`
	questions := map[string]string{
		// OpenAI's reasoning models get a request with a function on Responses.
		"/v1/chat/completions": `{"messages":[{"role":"user","content":"Hi"}],"tools":[{"type":"function","function":{` + weather + `}}]}`,
		"/v1/responses":        `{"input":"Hi"}`,
		"/v1/messages":         `{"max_tokens":1024,"messages":[{"role":"user","content":"Hi"}]}`,
	}
	replayed := map[string]int{}
	replay := func(t *testing.T, serves func(id string) bool) {
		deployments := deploymentsByModel(t)
		for id, exchanges := range providerCaptures(t) {
			if !serves(id) {
				continue
			}
			for name, recorded := range exchanges {
				// The body of a 200 can also be an error.
				wrote, body := recordedInterface(recorded.Request.Path), gjson.ParseBytes(recorded.Response.Body)
				if recorded.Response.Status != http.StatusOK || wrote == "" || recorded.Response.Events == nil &&
					!body.Get("choices").Exists() && !body.Get("output").Exists() && !body.Get("content").Exists() {
					continue
				}
				deployment := deployments[strings.TrimSuffix(recorded.Provider, "-claude")+" "+recorded.model(t)]
				// streamed is the message that a stream makes, and whole a function that converts the reply at its end.
				var streamed json.RawMessage
				var whole func(*schemas.BifrostResponsesResponse) json.RawMessage
				var ended *schemas.BifrostResponsesResponse
				for api, question := range questions {
					// A Messages request can name none of the tools that make such calls.
					if api == wrote || deployment == "" || api == "/v1/messages" && callsNotOnMessages.Match(
						append(slices.Clone(recorded.Response.Body), bytes.Join(rawEvents(recorded.Response.Events), nil)...)) {
						continue
					}
					var request map[string]json.RawMessage
					if err := json.Unmarshal([]byte(question), &request); err != nil {
						t.Fatal(err)
					}
					request["model"] = json.RawMessage(encodeJSON(t, "deployment:"+deployment))
					if recorded.Response.Events != nil {
						request["stream"] = json.RawMessage("true")
					}
					state, err := recordedState(t, api, request)
					if err != nil || wireInterface(state) != wrote {
						continue
					}
					replayed[wrote+" on "+api]++
					want := wordsOf(wrote, recorded.Response.Body, recorded.Response.Events)
					call, err := runCall(t, state, answerWithEventNames(recorded))
					if err != nil || call.failure != nil {
						t.Errorf("%s, %s, on %s: %v, %+v", id, name, api, err, call.failure)
						continue
					}
					var body json.RawMessage
					events := clientEvents(t, api, call)
					if call.reply != nil {
						body = json.RawMessage(encodeJSON(t, clientReply(api, call)))
					} else if fault := receiptFault(state, events); fault != nil {
						t.Errorf("%s, %s, on %s: %v", id, name, api, fault)
					}
					if api == "/v1/messages" && body != nil {
						if fault := messageFault(body); fault != "" {
							t.Errorf("%s, %s, on %s: %s", id, name, api, fault)
						}
					}
					if api == "/v1/messages" && body == nil {
						streamed = assembledMessage(t, events)
						if fault := cmp.Or(messagesStreamFault(events), messageFault(streamed)); fault != "" {
							t.Errorf("%s, %s, on %s: %s", id, name, api, fault)
						}
						if call.ended != nil {
							ended = call.ended
						}
						whole = func(reply *schemas.BifrostResponsesResponse) json.RawMessage {
							return messageParts(t, json.RawMessage(encodeJSON(t, ClaudeReply(state, reply))))
						}
					}
					if api == "/v1/responses" && body == nil {
						ended = call.responses(t)
					}
					// Azure's Mistral models can end a reply with an error, for which Claude has no word.
					if api == "/v1/messages" && strings.HasSuffix(want, "end: ") {
						want += endings["end_turn"]
					}
					if got := wordsOf(api, body, events); got != want {
						t.Errorf("%s, %s, on %s reads\n%s\nnot\n%s", id, name, api, got, want)
					}
				}
				if whole != nil && ended != nil {
					if want := whole(ended); string(streamed) != string(want) {
						t.Errorf("%s, %s: the stream makes\n%s\nand the whole reply\n%s", id, name, streamed, want)
					}
				}
			}
		}
	}
	// The catalog in the gateway leaves Chutes out, and the test catalog holds its deployments.
	t.Run("Chutes", func(t *testing.T) {
		replay(t, func(id string) bool { return strings.HasPrefix(id, "chutes/") })
	})
	t.Run("the other providers", func(t *testing.T) {
		catalogtest.UseFallback(t)
		replay(t, func(id string) bool { return !strings.HasPrefix(id, "chutes/") })
	})
	for way, count := range map[string]int{
		"/v1/messages on /v1/chat/completions": 250, "/v1/messages on /v1/responses": 250,
		"/v1/chat/completions on /v1/responses": 1700, "/v1/responses on /v1/chat/completions": 650,
		"/v1/chat/completions on /v1/messages": 1700, "/v1/responses on /v1/messages": 650,
	} {
		if replayed[way] < count {
			t.Errorf("only %d recorded replies of %s", replayed[way], way)
		}
	}
}

// TestGeminiRepliesReachMessagesClients answers a Messages request with each recorded reply of Gemini's. The client gets
// its text, its thoughts and its calls, and each search, page and run of code in Claude's form.
func TestGeminiRepliesReachMessagesClients(t *testing.T) {
	catalogtest.UseFallback(t)
	deployments, parts := deploymentsByModel(t), map[string]int{}
	for id, exchanges := range providerCaptures(t) {
		for name, recorded := range exchanges {
			// A Messages request cannot ask for several answers or name the search of files. Other tests cover the replies
			// that Google broke off.
			if !strings.Contains(recorded.Request.Path, "enerateContent") || recorded.Response.Status != http.StatusOK ||
				gjson.GetBytes(recorded.Request.Body, "generationConfig.candidateCount").Int() > 1 || bytes.Contains(recorded.Request.Body, []byte(`"fileSearch"`)) ||
				strings.HasSuffix(id, "/generate-content-malformed-calls") || strings.HasSuffix(id, "/generate-content-server-timeout") {
				continue
			}
			deployment := deployments[recorded.Provider+" "+recorded.model(t)]
			if deployment == "" {
				continue
			}
			request := map[string]json.RawMessage{
				"model": json.RawMessage(encodeJSON(t, "deployment:"+deployment)), "max_tokens": json.RawMessage(`1024`), "messages": json.RawMessage(`[{"role":"user","content":"Hi"}]`),
				"tools": json.RawMessage(`[{"type":"web_search_20250305","name":"web_search"},{"type":"web_fetch_20250910","name":"web_fetch"},{"type":"code_execution_20250825","name":"code_execution"}]`),
			}
			if recorded.Response.Events != nil {
				request["stream"] = json.RawMessage("true")
			}
			state, err := recordedState(t, "/v1/messages", request)
			if err != nil {
				t.Fatalf("%s, %s: %v", id, name, err)
			}
			call, err := runCall(t, state, answerAsGoogle(recorded))
			if err != nil || call.failure != nil {
				t.Errorf("%s, %s: %v, %+v", id, name, err, call.failure)
				continue
			}
			var message json.RawMessage
			fault := ""
			if call.reply != nil {
				message = json.RawMessage(encodeJSON(t, clientReply("/v1/messages", call)))
			} else {
				events := clientEvents(t, "/v1/messages", call)
				message, fault = assembledMessage(t, events), messagesStreamFault(events)
				if unsigned := receiptFault(state, events); unsigned != nil {
					fault = cmp.Or(fault, unsigned.Error())
				}
			}
			if fault = cmp.Or(fault, messageFault(message)); fault != "" {
				t.Errorf("%s, %s: %s", id, name, fault)
			}
			var text, thoughts, wantText, wantThoughts string
			var calls, wantCalls []string
			for _, block := range gjson.GetBytes(message, "content").Array() {
				parts[block.Get("type").Str]++
				text += block.Get("text").Str
				thoughts += block.Get("thinking").Str
				if block.Get("type").Str == "tool_use" {
					calls = append(calls, block.Get("name").Str)
				}
			}
			said, _ := geminiRecordedReply(t, recorded)
			for _, part := range said {
				switch {
				case part.FunctionCall != nil:
					wantCalls = append(wantCalls, part.FunctionCall.Name)
				case part.Thought:
					wantThoughts += part.Text
				default:
					wantText += part.Text
				}
			}
			if text != wantText || strings.Join(strings.Fields(thoughts), "") != strings.Join(strings.Fields(wantThoughts), "") || !slices.Equal(calls, wantCalls) {
				t.Errorf("%s, %s reads %q, %q and %v, and Gemini wrote %q, %q and %v", id, name, text, thoughts, calls, wantText, wantThoughts, wantCalls)
			}
		}
	}
	for kind, count := range map[string]int{"text": 250, "thinking": 100, "redacted_thinking": 300, "tool_use": 80, "server_tool_use": 50,
		"web_search_tool_result": 15, "web_fetch_tool_result": 5, "code_execution_tool_result": 15} {
		if parts[kind] < count {
			t.Errorf("only %d blocks of the type %s", parts[kind], kind)
		}
	}
}

// callsNotOnMessages matches the calls of tools that only OpenAI's interfaces have.
var callsNotOnMessages = regexp.MustCompile(`"type": ?"(custom_tool_call|file_search_call|image_generation_call|shell_call|computer_call)"|"namespace": ?"`)

func rawEvents(events []json.RawMessage) [][]byte {
	raw := make([][]byte, len(events))
	for index, event := range events {
		raw[index] = event
	}
	return raw
}

// clientEvents are the events of a stream as its client gets them.
func clientEvents(t *testing.T, api string, call geminiCall) (events []json.RawMessage) {
	t.Helper()
	for _, chunk := range call.chunks {
		event := ""
		switch api {
		case "/v1/responses":
			event = encodeJSON(t, chunk.BifrostResponsesStreamResponse)
		case "/v1/messages":
			if event, _ = chunk.BifrostResponsesStreamResponse.ExtraFields.RawResponse.(string); event == "" {
				continue
			}
		default:
			event = encodeJSON(t, chunk.BifrostChatResponse)
		}
		// Core's own fields, which the public encoding leaves out.
		event, _ = sjson.Delete(event, "extra_fields")
		event, _ = sjson.Delete(event, "response.extra_fields")
		events = append(events, json.RawMessage(event))
	}
	return events
}

// receiptFault says why no receipt can sign a stream, or that it signs another reply than an export holds.
func receiptFault(state *State, events []json.RawMessage) error {
	format := replyFormat(state.Resolution)
	content, joined := verifier.NewStreamContent(), replybody.NewStream(format, true)
	defer content.Close()
	for _, event := range events {
		if _, err := joined.Add(event); err != nil {
			return fmt.Errorf("no export: %w: %s", err, event)
		}
		name := ""
		if format != redaction.ReplyChat {
			name = "event: " + gjson.GetBytes(event, "type").Str + "\n"
		}
		if err := content.Push(fmt.Appendf(nil, "%sdata: %s\n\n", name, event)); err != nil {
			return fmt.Errorf("no receipt: %w: %s", err, event)
		}
	}
	if format == redaction.ReplyChat {
		_ = content.Push([]byte("data: [DONE]\n\n"))
	}
	signed, err := content.Digest()
	if err != nil {
		return fmt.Errorf("no receipt: %w", err)
	}
	reply, _ := joined.End()
	if exported, err := verifier.ResponseDigest(reply); err != nil || !bytes.Equal(exported, signed[:len(exported)]) {
		return fmt.Errorf("the receipt signs another reply than %s", reply)
	}
	return nil
}

// assembledMessage joins the events of a Messages stream as Anthropic's SDKs do.
func assembledMessage(t *testing.T, events []json.RawMessage) json.RawMessage {
	t.Helper()
	message := map[string]any{"stop_reason": nil, "stop_sequence": nil}
	content := []map[string]any{}
	partial := ""
	for _, raw := range events {
		var event struct {
			Type         string         `json:"type"`
			ContentBlock map[string]any `json:"content_block"`
			Delta        map[string]any `json:"delta"`
			Usage        map[string]any `json:"usage"`
		}
		decodeExactly(t, raw, &event)
		switch event.Type {
		case "content_block_start":
			content, partial = append(content, event.ContentBlock), ""
		case "content_block_delta":
			block := content[len(content)-1]
			for _, name := range []string{"text", "thinking"} {
				if more, ok := event.Delta[name].(string); ok {
					earlier, _ := block[name].(string)
					block[name] = earlier + more
				}
			}
			if signature, ok := event.Delta["signature"]; ok {
				block["signature"] = signature
			}
			if citation, ok := event.Delta["citation"]; ok {
				earlier, _ := block["citations"].([]any)
				block["citations"] = append(earlier, citation)
			}
			more, _ := event.Delta["partial_json"].(string)
			partial += more
		case "content_block_stop":
			if partial != "" {
				var input any
				if json.Unmarshal([]byte(partial), &input) != nil {
					input = map[string]any{"INVALID_JSON": partial}
				}
				content[len(content)-1]["input"] = input
			}
		case "message_delta":
			message["stop_reason"], message["stop_sequence"], message["usage"] = event.Delta["stop_reason"], event.Delta["stop_sequence"], event.Usage
		}
	}
	message["content"] = content
	return messageParts(t, json.RawMessage(encodeJSON(t, message)))
}

// messageParts is what a client reads of a message: its content, why it ended and its usage. Only a whole message
// names the tier that served it at its end, and only a stream can hold the pages of a search after the text.
func messageParts(t *testing.T, message json.RawMessage) json.RawMessage {
	t.Helper()
	var parts struct {
		Content      []map[string]any `json:"content"`
		StopReason   any              `json:"stop_reason"`
		StopSequence any              `json:"stop_sequence"`
		Usage        map[string]any   `json:"usage"`
	}
	if err := json.Unmarshal(message, &parts); err != nil {
		t.Fatal(err)
	}
	delete(parts.Usage, "service_tier")
	results := map[any]map[string]any{}
	for _, block := range parts.Content {
		if call := block["tool_use_id"]; call != nil {
			results[call] = block
		}
	}
	content := []map[string]any{}
	for _, block := range parts.Content {
		if block["tool_use_id"] != nil {
			continue
		}
		content = append(content, block)
		if result := results[block["id"]]; result != nil {
			content = append(content, result)
		}
	}
	parts.Content = content
	// OpenAI encrypts a reply's reasoning anew for the event that holds the whole reply.
	return encryptedReasoning.ReplaceAll(json.RawMessage(encodeJSON(t, parts)), []byte("$1"))
}

var encryptedReasoning = regexp.MustCompile(`("data":"brid_[^:]+:openai:[^:]+:)[\w=-]+`)

// wireInterface is the path of the interface that a request reaches its provider on.
func wireInterface(state *State) string {
	switch {
	case state.Resolution.UsesClaudeWire():
		return "/v1/messages"
	case state.Resolution.WireRoute() == catalog.RouteChat:
		return "/v1/chat/completions"
	}
	return "/v1/responses"
}

// messagesStreamFault names what is wrong in the order or the form of the events of a Messages stream, or is empty. The
// message starts once. Each block opens at the next index with a type, takes only deltas of its kind and closes before
// the next one opens. The reason for the end comes with the usage, and message_stop is last. Anthropic's SDKs and Claude
// Code fail on a stream that breaks one of these rules.
func messagesStreamFault(events []json.RawMessage) string {
	deltas := map[string]string{"text_delta": "text", "citations_delta": "text", "thinking_delta": "thinking", "signature_delta": "thinking"}
	next, open, stage := int64(0), "", "message_start"
	for at, raw := range events {
		event := gjson.ParseBytes(raw)
		kind := event.Get("type").Str
		fault := func(what string) string { return fmt.Sprintf("event %d, %s: %s", at, raw, what) }
		switch kind {
		case "message_start":
			if stage != "message_start" || event.Get("message.usage.input_tokens").Type != gjson.Number || event.Get("message.id").Str == "" ||
				!event.Get("message.content").IsArray() || event.Get("message.role").Str != "assistant" {
				return fault("a message starts once, with its ID, role, content and usage")
			}
			stage = "blocks"
		case "content_block_start":
			block := event.Get("content_block")
			if stage != "blocks" || open != "" || event.Get("index").Int() != next || !event.Get("index").Exists() || block.Get("type").Str == "" {
				return fault("a block opens after the last one closed, at the next index, with a type")
			}
			if open = block.Get("type").Str; open == "tool_use" && (block.Get("id").Str == "" || block.Get("name").Str == "" || !block.Get("input").IsObject()) {
				return fault("a call has an ID, a name and an input")
			}
		case "content_block_delta":
			delta := event.Get("delta.type").Str
			if fits := deltas[delta]; open == "" || event.Get("index").Int() != next || fits != "" && fits != open ||
				delta == "input_json_delta" && !strings.HasSuffix(open, "tool_use") || fits == "" && delta != "input_json_delta" {
				return fault("a delta fits the block that is open")
			}
		case "content_block_stop":
			if open == "" || event.Get("index").Int() != next {
				return fault("only an open block closes")
			}
			open = ""
			next++
		case "message_delta":
			if stage != "blocks" || open != "" || event.Get("delta.stop_reason").Str == "" || event.Get("usage.output_tokens").Type != gjson.Number {
				return fault("the reason for the end comes with the usage after the last block closed")
			}
			stage = "message_stop"
		case "message_stop":
			if stage != "message_stop" || at != len(events)-1 {
				return fault("the message stops last")
			}
			stage = "stopped"
		case "ping":
		default:
			return fault("Claude has no such event")
		}
	}
	if stage != "stopped" {
		return "the stream has no end"
	}
	return ""
}

// statedFields are the fields that Anthropic's API states in each reply (https://platform.claude.com/docs/en/api/messages),
// by the type of the block, the citation or the result that has them. Vercel's AI SDK refuses a reply without them.
var statedFields = map[string][]string{
	"text": {"text"}, "thinking": {"thinking", "signature"}, "redacted_thinking": {"data"},
	"tool_use": {"id", "name", "input"}, "server_tool_use": {"id", "name", "input"}, "mcp_tool_use": {"id", "name", "input", "server_name"},
	"mcp_tool_result": {"tool_use_id", "is_error", "content"}, "tool_search_tool_result": {"tool_use_id", "content"},
	"web_search_tool_result": {"tool_use_id", "content"}, "web_search_result": {"url", "title", "encrypted_content"}, "web_search_tool_result_error": {"error_code"},
	"web_fetch_tool_result": {"tool_use_id", "content"}, "web_fetch_result": {"url", "content"}, "web_fetch_tool_result_error": {"error_code"},
	"code_execution_tool_result": {"tool_use_id", "content"}, "code_execution_result": {"stdout", "stderr", "return_code", "content"},
	"web_search_result_location":     {"url", "title", "cited_text", "encrypted_index"},
	"tool_search_tool_search_result": {"tool_references"}, "tool_search_tool_result_error": {"error_code"}, "tool_reference": {"tool_name"},
}

// messageFault names a part of a message that Claude has no form for, or that lacks a stated field, or is empty.
func messageFault(message json.RawMessage) string {
	var fault func(part gjson.Result) string
	fault = func(part gjson.Result) string {
		fields, known := statedFields[part.Get("type").Str]
		if !known {
			return "Claude has no such part: " + part.Raw
		}
		for _, name := range fields {
			if field := part.Get(name); !field.Exists() || field.Type == gjson.Null {
				return "no " + name + " in " + part.Raw
			}
		}
		inner := part.Get("citations").Array()
		if content := part.Get("content"); content.IsArray() || content.IsObject() {
			inner = append(inner, content.Array()...)
		}
		for _, part := range append(inner, part.Get("tool_references").Array()...) {
			if wrong := fault(part); wrong != "" {
				return wrong
			}
		}
		return ""
	}
	if container := gjson.GetBytes(message, "container"); container.IsObject() && container.Get("expires_at").Type != gjson.String {
		return "a container without its end: " + container.Raw
	}
	for _, block := range gjson.GetBytes(message, "content").Array() {
		if wrong := fault(block); wrong != "" {
			return wrong
		}
	}
	return ""
}

// wordsOf reads what a reply says, whole or streamed, in the words of its interface: its text without the space around
// it, its reasoning without any, since a client sees some between two parts, its refusal, its calls, and how it ended.
func wordsOf(api string, body json.RawMessage, events []json.RawMessage) string {
	var text, reasoning, refusal, end string
	var calls []string
	call := func(name, arguments string) {
		if arguments == "" {
			arguments = "{}"
		}
		// A whole Messages reply holds an input that is no JSON as Anthropic writes one.
		if invalid := gjson.Get(arguments, "INVALID_JSON"); invalid.Exists() {
			arguments = invalid.Str
		}
		var parsed map[string]any
		if json.Unmarshal([]byte(arguments), &parsed) == nil {
			exact, _ := json.Marshal(parsed)
			arguments = string(exact)
		}
		calls = append(calls, name+arguments)
	}
	switch api {
	case "/v1/chat/completions":
		for _, choice := range gjson.GetBytes(body, "choices").Array() {
			events = append(events, json.RawMessage(`{"choices":[{"delta":`+choice.Get("message").Raw+`,"finish_reason":"`+choice.Get("finish_reason").Str+`"}]}`))
		}
		stream := joinedChat(events)
		text, reasoning, refusal, end = stream.Text, stream.Reasoning, stream.Refusal, strings.Join(stream.Finished, " ")
		// Bedrock writes the reasoning of open models into the text, and leaves the start of DeepSeek's calls there.
		text = strings.TrimSuffix(text, "<｜DSML｜function_calls")
		text = taggedReasoning.ReplaceAllStringFunc(text, func(tagged string) string {
			reasoning += taggedReasoning.FindStringSubmatch(tagged)[1]
			return ""
		})
		for _, index := range slices.Sorted(maps.Keys(stream.Calls)) {
			call(stream.Calls[index].Name, stream.Calls[index].Arguments)
		}
	case "/v1/responses":
		reply := gjson.ParseBytes(body)
		var deltas string
		for _, event := range events {
			switch gjson.GetBytes(event, "type").Str {
			case "response.output_text.delta":
				deltas += gjson.GetBytes(event, "delta").Str
			case "response.completed", "response.incomplete":
				reply = gjson.GetBytes(event, "response")
			}
		}
		for _, item := range reply.Get("output").Array() {
			switch item.Get("type").Str {
			case "message":
				for _, part := range item.Get("content").Array() {
					text += part.Get("text").Str
					refusal += part.Get("refusal").Str
				}
			case "reasoning":
				for _, part := range append(item.Get("content").Array(), item.Get("summary").Array()...) {
					reasoning += part.Get("text").Str
				}
			case "function_call", "custom_tool_call":
				call(item.Get("name").Str, item.Get("arguments").Str+item.Get("input").Str)
			}
		}
		if end = reply.Get("status").Str; end == "incomplete" {
			end = reply.Get("incomplete_details.reason").Str
		}
		if events != nil && deltas != text {
			text = fmt.Sprintf("%s, and in its deltas %s", text, deltas)
		}
	default:
		blocks := gjson.GetBytes(body, "content").Array()
		end = gjson.GetBytes(body, "stop_reason").Str
		inputs := map[int64]string{}
		for _, event := range events {
			switch gjson.GetBytes(event, "type").Str {
			case "content_block_start":
				blocks = append(blocks, gjson.GetBytes(event, "content_block"))
			case "content_block_delta":
				delta := gjson.GetBytes(event, "delta")
				text += delta.Get("text").Str
				reasoning += delta.Get("thinking").Str
				inputs[gjson.GetBytes(event, "index").Int()] += delta.Get("partial_json").Str
			case "message_delta":
				end = gjson.GetBytes(event, "delta.stop_reason").Str
			}
		}
		for index, block := range blocks {
			switch block.Get("type").Str {
			case "text":
				text += block.Get("text").Str
			case "thinking":
				reasoning += block.Get("thinking").Str
			case "tool_use":
				// The model called OpenAI's own tool search.
				if block.Get("name").Str == "tool_search" {
					continue
				}
				input := inputs[int64(index)]
				if events == nil {
					input = block.Get("input").Raw
				}
				call(block.Get("name").Str, input)
			}
		}
	}
	return fmt.Sprintf("text: %s\nreasoning: %s\nrefusal: %s\ncalls: %s\nend: %s",
		strings.TrimSpace(text), strings.Join(strings.Fields(reasoning), ""), refusal, strings.Join(calls, " "), endings[end])
}

var taggedReasoning = regexp.MustCompile(`(?s)<reasoning>(.*?)</reasoning>`)

// endings are the ways in which a reply ends, by the word of each interface for it.
var endings = map[string]string{
	"stop": "done", "tool_calls": "done", "completed": "done", "end_turn": "done", "stop_sequence": "done", "tool_use": "done",
	"pause_turn": "done", "compaction": "done",
	"length": "cut short", "max_output_tokens": "cut short", "max_tokens": "cut short", "schema_enforcement_failed": "cut short",
	"content_filter": "filtered", "refusal": "filtered",
}
