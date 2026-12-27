package stogas

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
)

// A provider can write a value that its API does not have, such as an object for a text. Such a reply never ends as a
// whole one: the client gets what came before and an error, or Claude's own event as it is. On Responses the last event
// repeats the whole reply, so a delta that does not decode costs the client nothing.
func TestAReplyThatDoesNotDecodeDoesNotEndAsAWholeOne(t *testing.T) {
	catalogtest.UseFallback(t)
	chunk := func(rest string) string {
		return `{"id":"c","object":"chat.completion.chunk","created":1,"model":"zai-org/glm-5.2-maas",` + rest + `}`
	}
	response := func(status, text string) string {
		return `{"id":"resp_1","object":"response","created_at":1,"status":"` + status + `","model":"gpt-6-luna","output":[{"id":"msg_1","type":"message","status":"completed","role":"assistant","content":[{"type":"output_text","text":` + text + `,"annotations":[]}]}],"tools":[],"usage":{"input_tokens":5,"output_tokens":5,"total_tokens":10}}`
	}
	claude := []string{
		`{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[],"stop_reason":null,"usage":{"input_tokens":5,"output_tokens":1}}}`,
		`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"one"}}`,
		`{"type":"weather_update","index":"north"}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":{"new":"two"}}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"three"}}`,
		`{"type":"content_block_stop","index":0}`,
		`{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"input_tokens":5,"output_tokens":5}}`, `{"type":"message_stop"}`,
	}
	const chat, responses, messages = "/v1/chat/completions", "/v1/responses", "/v1/messages"
	for _, test := range []struct {
		name, api, deployment string
		events                []string
		body                  string
		outcome               outcome.Outcome
		has, lacks            []string
	}{
		{name: "a chat stream", api: chat, deployment: "google-cloud-glm-5.2", events: []string{
			chunk(`"choices":[{"index":0,"delta":{"role":"assistant","content":"one"}}]`),
			chunk(`"choices":[{"index":0,"delta":{"content":{"new":"two"}}}]`),
			chunk(`"choices":[{"index":0,"delta":{"content":"three"},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":5,"total_tokens":10}`),
		}, outcome: outcome.InvalidResponse, has: []string{"one"}, lacks: []string{"three", "stop"}},
		{name: "a Gemini stream", api: chat, deployment: "google-cloud-gemini-3.8-flash", events: []string{
			geminiEvent(geminiCandidate("", `{"text":"one"}`)), geminiEvent(geminiCandidate("", `{"text":{"new":"two"}}`)), geminiEvent(geminiCandidate("STOP", `{"text":"three"}`), geminiUsage),
		}, outcome: outcome.InvalidResponse, has: []string{"one"}, lacks: []string{"three", "stop"}},
		{name: "a Claude stream on Chat Completions", api: chat, deployment: "anthropic-claude-sonnet-4-6", events: claude, outcome: outcome.InvalidResponse, has: []string{"one"}, lacks: []string{"three", "stop"}},
		{name: "a Claude stream on Responses", api: responses, deployment: "anthropic-claude-sonnet-4-6", events: claude, outcome: outcome.InvalidResponse, has: []string{"one"}, lacks: []string{"three", "response.completed"}},
		{name: "a Claude stream on Messages", api: messages, deployment: "anthropic-claude-sonnet-4-6", events: claude, outcome: outcome.Success, has: []string{"one", `\"text\":{\"new\":\"two\"}`, "three", "end_turn"}},
		{name: "a Responses stream", api: responses, deployment: "openai-gpt-6-luna", events: []string{
			`{"type":"response.created","sequence_number":0,"response":` + strings.Replace(response("in_progress", `""`), `"completed"`, `"in_progress"`, 1) + `}`,
			`{"type":"response.output_text.delta","sequence_number":1,"output_index":"zero","item_id":"msg_1","content_index":0,"delta":"one"}`,
			`{"type":"response.completed","sequence_number":2,"response":` + response("completed", `"one two"`) + `}`,
		}, outcome: outcome.Success, has: []string{"one two"}},
		{name: "a chat reply", api: chat, deployment: "google-cloud-glm-5.2", outcome: outcome.InvalidResponse,
			body: `{"id":"c","object":"chat.completion","created":1,"model":"zai-org/glm-5.2-maas","choices":[{"index":0,"message":{"role":"assistant","content":{"new":"one"}},"finish_reason":"stop"}]}`},
		{name: "a Gemini reply", api: chat, deployment: "google-cloud-gemini-3.8-flash", outcome: outcome.InvalidResponse, body: geminiEvent(geminiCandidate("STOP", `{"text":{"new":"one"}}`), geminiUsage)},
		{name: "a Claude reply", api: messages, deployment: "anthropic-claude-sonnet-4-6", outcome: outcome.InvalidResponse,
			body: `{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[{"type":"text","text":{"new":"one"}}],"stop_reason":"end_turn","usage":{"input_tokens":5,"output_tokens":1}}`},
		{name: "a Responses reply", api: responses, deployment: "openai-gpt-6-luna", outcome: outcome.InvalidResponse, body: response("completed", `{"new":"one"}`)},
	} {
		t.Run(test.name, func(t *testing.T) {
			var recorded providerExchange
			recorded.Request.Path, recorded.Response.Status = test.api, 200
			for _, event := range test.events {
				recorded.Response.Events = append(recorded.Response.Events, json.RawMessage(event))
			}
			if test.body != "" {
				recorded.Response.Body = json.RawMessage(test.body)
			}
			var request map[string]json.RawMessage
			if err := json.Unmarshal([]byte(map[string]string{
				chat:      `{"messages":[{"role":"user","content":"hi"}]}`,
				responses: `{"input":"hi"}`,
				messages:  `{"max_tokens":1024,"messages":[{"role":"user","content":"hi"}]}`,
			}[test.api]), &request); err != nil {
				t.Fatal(err)
			}
			request["model"] = json.RawMessage(`"deployment:` + test.deployment + `"`)
			if test.events != nil {
				request["stream"] = json.RawMessage(`true`)
			}
			state, err := recordedState(t, test.api, request)
			if err != nil {
				t.Fatal(err)
			}
			call, err := runCall(t, state, answerWithEventNames(recorded))
			if err != nil {
				t.Fatal(err)
			}
			if got := outcome.Of(call.failure); got != test.outcome {
				t.Errorf("the reply ends as %q, want %q", got, test.outcome)
			}
			reply := encodeJSON(t, call.chunks) + encodeJSON(t, call.reply)
			for _, text := range test.has {
				if !strings.Contains(reply, text) {
					t.Errorf("the client did not get %s: %s", text, reply)
				}
			}
			for _, text := range test.lacks {
				if strings.Contains(reply, `"`+text) {
					t.Errorf("the client got %s after the hole: %s", text, reply)
				}
			}
		})
	}
}

// A connection that breaks in the middle of an event is a lost one. The provider wrote nothing wrong, and the client
// keeps what came before and never gets half an event.
func TestAnEventThatALostConnectionCutsOffIsNotUnreadable(t *testing.T) {
	catalogtest.UseFallback(t)
	const chat, responses, messages = "/v1/chat/completions", "/v1/responses", "/v1/messages"
	const claudeStart = `event: message_start
data: {"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"claude-sonnet-4-6","content":[],"stop_reason":null,"usage":{"input_tokens":5,"output_tokens":1}}}

event: content_block_start
data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}

`
	const claude = "event: content_block_delta\n" + `data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"`
	for _, test := range []struct{ name, api, deployment, start, event, end string }{
		{"a chat stream", chat, "google-cloud-glm-5.2", "",
			`data: {"id":"c","object":"chat.completion.chunk","created":1,"model":"zai-org/glm-5.2-maas","choices":[{"index":0,"delta":{"role":"assistant","content":"`, `"}}]}`},
		{"a Gemini stream", chat, "google-cloud-gemini-3.8-flash", "", `data: {"candidates":[{"index":0,"content":{"role":"model","parts":[{"text":"`, `"}]}}]}`},
		{"a Claude stream on Chat Completions", chat, "anthropic-claude-sonnet-4-6", claudeStart, claude, `"}}`},
		{"a Claude stream on Responses", responses, "anthropic-claude-sonnet-4-6", claudeStart, claude, `"}}`},
		{"a Claude stream on Messages", messages, "anthropic-claude-sonnet-4-6", claudeStart, claude, `"}}`},
		{"a Responses stream", responses, "openai-gpt-6-luna", "",
			`data: {"type":"response.output_text.delta","sequence_number":1,"output_index":0,"item_id":"msg_1","content_index":0,"delta":"`, `"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			var request map[string]json.RawMessage
			if err := json.Unmarshal([]byte(`{"model":"deployment:`+test.deployment+`","stream":true,`+map[string]string{
				chat:      `"messages":[{"role":"user","content":"hi"}]}`,
				responses: `"input":"hi"}`,
				messages:  `"max_tokens":1024,"messages":[{"role":"user","content":"hi"}]}`,
			}[test.api]), &request); err != nil {
				t.Fatal(err)
			}
			state, err := recordedState(t, test.api, request)
			if err != nil {
				t.Fatal(err)
			}
			call, err := runCall(t, state, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, test.start+test.event+"whole"+test.end+"\n\n"+test.event+"half")
				w.(http.Flusher).Flush()
				panic(http.ErrAbortHandler)
			})
			if err != nil {
				t.Fatal(err)
			}
			if got := outcome.Of(call.failure); got != outcome.ConnectionError {
				t.Errorf("the reply ends as %q, want %q", got, outcome.ConnectionError)
			}
			if reply := encodeJSON(t, call.chunks); !strings.Contains(reply, "whole") || strings.Contains(reply, "half") {
				t.Errorf("the client got: %s", reply)
			}
		})
	}
}
