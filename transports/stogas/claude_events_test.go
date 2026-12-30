package stogas

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/tidwall/gjson"
)

// Claude's stream holds events that OpenAI's interfaces have none for, and Anthropic adds event and
// delta types without a new version of its API. A Responses client gets the rest of the reply with
// its events numbered without a gap, and a Messages client gets every event as Claude sent it. With
// a policy that redacts the reply it gets none of a type that the gateway cannot read, because no
// check saw the text in it.
func TestEventsThatOnlyClaudeHasLeaveTheReplyWhole(t *testing.T) {
	const (
		start  = `{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"claude-haiku-5-5","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":12,"output_tokens":1}}}`
		ping   = `{"type":"ping"}`
		safe   = `{"type":"safeguards_update","safeguard_results":[{"type":"auto_mode","verdict":"allow"}]}`
		text   = `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`
		word   = `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hello."}}`
		piece  = `{"type":"content_block_delta","index":0,"delta":{"type":"future_delta","text":"+44 20 7123 4567"}}`
		future = `{"type":"future_event","text":"+44 20 7123 4567"}`
		stop   = `{"type":"content_block_stop","index":0}`
		end    = `{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":5}}`
		last   = `{"type":"message_stop"}`
	)
	sent := []string{start, ping, safe, text, word, piece, ping, future, stop, end, last}
	events := make([]json.RawMessage, len(sent))
	for i, event := range sent {
		events[i] = json.RawMessage(event)
	}
	stream := func(t *testing.T, path, body string) []*schemas.BifrostStreamChunk {
		_, ctx, state := providerBody(t, path, body)
		chunks := claudeStreamChunks(t, ctx, events, true)
		for _, chunk := range chunks {
			if err := state.Adapter.IngestChunk(state, chunk); err != nil {
				t.Fatalf("%s: %v", encodeJSON(t, chunk), err)
			}
		}
		return chunks
	}

	t.Run("Responses", func(t *testing.T) {
		chunks := stream(t, "/v1/responses", `{"model":"deployment:anthropic-claude-haiku-5-5","input":"hi","stream":true}`)
		var reply string
		next := 0
		for _, chunk := range chunks {
			event := chunk.BifrostResponsesStreamResponse.WithDefaults()
			if event == nil {
				continue
			}
			if event.SequenceNumber != next {
				t.Fatalf("event %d is numbered %d: %s", next, event.SequenceNumber, encodeJSON(t, event))
			}
			next++
			if event.Type == schemas.ResponsesStreamResponseTypeOutputTextDelta {
				reply += *event.Delta
			}
		}
		if reply != "Hello." {
			t.Fatalf("the client read %q", reply)
		}
	})

	messages := func(t *testing.T, redaction *ReplyRedaction) []string {
		chunks := stream(t, "/v1/messages", `{"model":"deployment:anthropic-claude-haiku-5-5","max_tokens":64,"messages":[{"role":"user","content":"hi"}],"stream":true}`)
		for _, chunk := range chunks {
			if _, err := redaction.Add([]*schemas.BifrostStreamChunk{chunk}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := redaction.End(); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, chunk := range chunks {
			if raw, ok := chunk.BifrostResponsesStreamResponse.ExtraFields.RawResponse.(string); ok {
				got = append(got, raw)
			}
		}
		return got
	}
	t.Run("Messages", func(t *testing.T) {
		if got := messages(t, nil); !slices.Equal(got, sent) {
			t.Fatalf("the client got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(sent, "\n"))
		}
	})
	t.Run("Messages with a redacted reply", func(t *testing.T) {
		redaction := replyRedactionOf(t, "Call me.", replacePhones)
		redaction.state.Resolution.Messages = true
		want := slices.DeleteFunc(slices.Clone(sent), func(event string) bool {
			return event == safe || gjson.Get(event, "type").String() == "future_event" || gjson.Get(event, "delta.type").String() == "future_delta"
		})
		if got := messages(t, redaction); !slices.Equal(got, want) {
			t.Fatalf("the client got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	})
}
