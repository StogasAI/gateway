package stogas

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/tidwall/gjson"

	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// TestRecordedRepliesReachTheOtherInterfaces answers a question on one interface with each recorded reply that a
// provider wrote for another one. The client gets every text, the reasoning, each call with its arguments, and the
// reason why the reply ended, whole and streamed. TestRecordedExchangesPassThrough does the same for the interface that
// a reply was written for.
func TestRecordedRepliesReachTheOtherInterfaces(t *testing.T) {
	const weather = `"name":"get_weather","parameters":{"type":"object","properties":{}}`
	questions := map[string]string{
		// OpenAI's reasoning models get a request with a function on Responses.
		"/v1/chat/completions": `{"messages":[{"role":"user","content":"Hi"}],"tools":[{"type":"function","function":{` + weather + `}}]}`,
		"/v1/responses":        `{"input":"Hi"}`,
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
				for api, question := range questions {
					if api == wrote || deployment == "" {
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
					if err != nil || state.Resolution.UsesClaudeWire() != (wrote == "/v1/messages") ||
						wrote != "/v1/messages" && !state.Resolution.Bridged() {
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
					var events []json.RawMessage
					if call.reply != nil {
						body = json.RawMessage(encodeJSON(t, clientReply(api, call)))
					}
					for _, chunk := range call.chunks {
						if api == "/v1/responses" {
							events = append(events, json.RawMessage(encodeJSON(t, chunk.BifrostResponsesStreamResponse)))
						} else {
							events = append(events, json.RawMessage(encodeJSON(t, chunk.BifrostChatResponse)))
						}
					}
					if got := wordsOf(api, body, events); got != want {
						t.Errorf("%s, %s, on %s reads\n%s\nnot\n%s", id, name, api, got, want)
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
	} {
		if replayed[way] < count {
			t.Errorf("only %d recorded replies of %s", replayed[way], way)
		}
	}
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
		if parsed := gjson.Parse(arguments); parsed.IsObject() {
			arguments = parsed.Get("@ugly").Raw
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
