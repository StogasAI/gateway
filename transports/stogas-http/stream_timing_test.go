package stogashttp

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/providers/anthropic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/tidwall/gjson"
)

// recordedChunks are the chunks that core makes of each event of a recorded stream, for a client
// of the path. Core attaches Claude's own event to one of them, and gives it a chunk of its own
// when it makes no other, for a Messages client to read.
func recordedChunks(t *testing.T, recorded recordedExchange, path string) [][]*schemas.BifrostStreamChunk {
	t.Helper()
	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	claude, sequence := anthropic.AcquireAnthropicResponsesStreamState(), 0
	events := make([][]*schemas.BifrostStreamChunk, len(recorded.Response.Events))
	for index, data := range recorded.Response.Events {
		decode := func(into any) {
			if err := sonic.Unmarshal(data, into); err != nil {
				t.Fatalf("decode %s: %v", data, err)
			}
		}
		add := func(chunk *schemas.BifrostStreamChunk) { events[index] = append(events[index], chunk) }
		switch {
		case strings.HasSuffix(recorded.Request.Path, "/messages"):
			event := &anthropic.AnthropicStreamEvent{}
			decode(event)
			chunks, failure, _ := event.ToBifrostResponsesStream(ctx, sequence, claude)
			if failure != nil {
				t.Fatal(failure.GetErrorString())
			}
			chunks = slices.DeleteFunc(chunks, func(chunk *schemas.BifrostResponsesStreamResponse) bool { return chunk == nil })
			if path == "/v1/messages" {
				if len(chunks) == 0 {
					chunks = []*schemas.BifrostResponsesStreamResponse{{Type: schemas.ResponsesStreamResponseTypeProviderRawEvent, SequenceNumber: sequence}}
				}
				own := chunks[len(chunks)-1]
				if chunks[0].Type == schemas.ResponsesStreamResponseTypeCreated {
					own = chunks[0]
				}
				own.ExtraFields.RawResponse = string(data)
			}
			sequence += len(chunks)
			for _, chunk := range chunks {
				add(&schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: chunk})
			}
		case strings.HasSuffix(recorded.Request.Path, "/chat/completions"):
			chunk := &schemas.BifrostChatResponse{}
			decode(chunk)
			add(&schemas.BifrostStreamChunk{BifrostChatResponse: chunk})
		default:
			chunk := &schemas.BifrostResponsesStreamResponse{}
			decode(chunk)
			add(&schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: chunk})
		}
	}
	return events
}

// replayStream gives the client of a request a recorded stream, one of the provider's events a
// second, under an output idle limit, and returns what the client read and when its stream ended.
// The provider's stream ends there too, as a stopped call's does, and the request's state is read
// only after the call has ended, because the call writes it until then. It runs in a synctest
// bubble.
func replayStream(t *testing.T, state *stogas.State, events [][]*schemas.BifrostStreamChunk, idle time.Duration) (string, time.Duration) {
	t.Helper()
	ctx := newTestRequest(t)
	request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	defer cancel()
	ctx.responseWait = newResponseDeadline(time.Now(), time.Hour)
	startCall(ctx.responseWait, idle)
	state.StartedAt = time.Now()
	stream := make(chan *schemas.BifrostStreamChunk)
	ended := make(chan struct{})
	reader := startTestStream(&Server{}, ctx, request, state, stream, cancel, func() { close(ended) })
	defer reader.Close()
	go func() {
		defer close(stream)
		for _, chunks := range events {
			select {
			case <-time.After(time.Second):
			case <-request.Done():
				return
			}
			for _, chunk := range chunks {
				select {
				case stream <- chunk:
				case <-request.Done():
					return
				}
			}
		}
	}()
	body := readResponseBodyStream(t, reader)
	took := time.Since(state.StartedAt)
	cancel()
	<-ended
	return body, took
}

// Each event of a Responses stream that Claude's reply makes has the fields of OpenAI's, whose SDKs append
// each delta without looking, and the numbers run on without the events that only core reads. The reasoning
// item holds the signature that core also sends in an event of its own.
func TestAResponsesStreamOfClaudesThinkingHasOpenAIsEvents(t *testing.T) {
	for capture, exchange := range map[string]string{
		"anthropic/thinking-titles":        "with the beta",
		"anthropic/prompt-cache-lifetimes": "read again streamed",
	} {
		recorded := readExchange(t, capture, exchange)
		state := preparedState(t, "/v1/responses", `{"model":"deployment:anthropic-claude-haiku-5-5","input":"Think.","stream":true}`)
		events := recordedChunks(t, recorded, "/v1/responses")
		synctest.Test(t, func(t *testing.T) {
			reply, _ := replayStream(t, state, events, time.Minute)
			var sent []gjson.Result
			for line := range strings.Lines(reply) {
				if data, ok := strings.CutPrefix(line, "data: "); ok {
					sent = append(sent, gjson.Parse(data))
				}
			}
			signed := false
			for number, event := range sent {
				if event.Get("sequence_number").Int() != int64(number) {
					t.Errorf("%s: event %d is %s", capture, number, event.Raw)
				}
				if strings.HasSuffix(event.Get("type").String(), ".delta") && event.Get("delta").Type != gjson.String {
					t.Errorf("%s: an event without a delta: %s", capture, event.Raw)
				}
				signed = signed || event.Get("type").String() == "response.output_item.done" && event.Get("item.encrypted_content").String() != ""
			}
			if len(sent) < 5 || !signed {
				t.Errorf("%s: %d events, signed %t:\n%s", capture, len(sent), signed, reply)
			}
		})
	}
}

// recordedRequest is the body that the provider received, for the deployment.
func recordedRequest(t *testing.T, recorded recordedExchange, deployment string) string {
	t.Helper()
	body := map[string]json.RawMessage{}
	if err := json.Unmarshal(recorded.Request.Body, &body); err != nil {
		t.Fatal(err)
	}
	body["model"], _ = json.Marshal("deployment:" + deployment)
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

// TestAStreamTimesItsFirstOutputAndItsFirstToken replays recorded streams, one of the provider's
// events a second, to the clients of every interface. The first output is the first that the
// provider sent, the time to first token ends with the first that the model generated, and the time
// to first answer token with the first text or client's call after its reasoning and hosted tools.
func TestAStreamTimesItsFirstOutputTokenAndAnswer(t *testing.T) {
	catalogtest.UseFallback(t)
	second := func(count uint32) *uint32 { return new(1000 * count) }
	for name, test := range map[string]struct {
		capture, exchange string
		path, deployment  string
		body              string // the client's request, when it is not on the provider's interface
		output            time.Duration
		token, answer     *uint32
	}{
		"encrypted reasoning before a call": {
			capture: "openai/encrypted-reasoning-stream", exchange: "stream",
			path: "/v1/responses", deployment: "openai-gpt-6-luna", output: 4 * time.Second, token: second(5), answer: second(5),
		},
		"a call after empty chunks": {
			capture: "aws/chat-completions-in-region-fields", exchange: "openai.gpt-oss-120b-1:0 streamed tool call",
			path: "/v1/chat/completions", deployment: "aws-gpt-oss-120b-us", output: 5 * time.Second, token: second(5), answer: second(23),
		},
		"a Chat Completions reply to a Responses client": {
			capture: "aws/chat-completions-in-region-reasoning", exchange: "qwen.qwen3-32b-v1:0 stream at high",
			path: "/v1/responses", body: `{"model":"deployment:aws-qwen3-32b-us","input":"Is 391 a prime number?","stream":true}`,
			output: 3 * time.Second, token: second(3), answer: second(21),
		},
		"thinking that Claude leaves out": {
			capture: "anthropic/prompt-cache-lifetimes", exchange: "read again streamed",
			path: "/v1/messages", deployment: "anthropic-claude-haiku-5-5", output: 6 * time.Second,
		},
		"a web search, to a Messages client": {
			capture: "anthropic/web-search-call-replay", exchange: "search streamed",
			path: "/v1/messages", deployment: "anthropic-claude-haiku-5-5", output: 2 * time.Second, token: second(2), answer: second(19),
		},
		"a web search, to a Responses client": {
			capture: "anthropic/web-search-call-replay", exchange: "search streamed",
			path:   "/v1/responses",
			body:   `{"model":"deployment:anthropic-claude-haiku-5-5","input":"Search the web once.","tools":[{"type":"web_search"}],"stream":true}`,
			output: 2 * time.Second, token: second(2), answer: second(19),
		},
	} {
		t.Run(name, func(t *testing.T) {
			recorded := readExchange(t, test.capture, test.exchange)
			body := test.body
			if body == "" {
				body = recordedRequest(t, recorded, test.deployment)
			}
			state, events := preparedState(t, test.path, body), recordedChunks(t, recorded, test.path)
			synctest.Test(t, func(t *testing.T) {
				reply, _ := replayStream(t, state, events, time.Minute)
				if failure := state.ResponseError(); failure != nil || state.BifrostError != nil {
					t.Fatalf("failure = %+v, %+v after %s", failure, state.BifrostError, reply)
				}
				if got := state.FirstOutputAt.Sub(state.StartedAt); got != test.output {
					t.Errorf("the first output took %v, want %v", got, test.output)
				}
				for _, time := range []struct {
					name      string
					got, want *uint32
				}{{"first token", state.TTFTMS, test.token}, {"first answer token", state.TTFATMS, test.answer}} {
					switch {
					case time.want == nil:
						if time.got != nil {
							t.Errorf("time to %s = %d ms without one", time.name, *time.got)
						}
					case time.got == nil:
						t.Errorf("no time to %s, want %d ms", time.name, *time.want)
					case *time.got != *time.want:
						t.Errorf("time to %s = %d ms, want %d", time.name, *time.got, *time.want)
					}
				}
				if !state.ProviderOutputObserved {
					t.Error("the record lacks the output that the client got")
				}
			})
		})
	}
}

// TestClaudesHeldEventsRestartTheIdleLimit replays a filtered web search, for which Claude writes
// code for twenty seconds. Core makes no chunk of that code until its block ends, but a Messages
// client gets each of Claude's events, so the output idle limit starts again with each. It ends a
// stream that only sends pings: the client gets the timeout, which stays the gateway's failure in
// the record whatever the provider's call ends with afterwards.
func TestClaudesHeldEventsRestartTheIdleLimit(t *testing.T) {
	recorded := readExchange(t, "anthropic/web-search-dynamic-filtering", "filtered streamed")
	body := recordedRequest(t, recorded, "anthropic-claude-haiku-5-5")
	const idle = 5 * time.Second
	t.Run("code", func(t *testing.T) {
		state, events := preparedState(t, "/v1/messages", body), recordedChunks(t, recorded, "/v1/messages")
		synctest.Test(t, func(t *testing.T) {
			reply, ended := replayStream(t, state, events, idle)
			if failure := state.ResponseError(); failure != nil || !strings.Contains(reply, "event: message_stop") {
				t.Fatalf("the stream ended after %v with %+v: %s", ended, failure, reply)
			}
		})
	})
	t.Run("pings", func(t *testing.T) {
		// After the event that starts the call.
		recorded.Response.Events = recorded.Response.Events[:2]
		for range 20 {
			recorded.Response.Events = append(recorded.Response.Events, json.RawMessage(`{"type": "ping"}`))
		}
		state, events := preparedState(t, "/v1/messages", body), recordedChunks(t, recorded, "/v1/messages")
		synctest.Test(t, func(t *testing.T) {
			reply, ended := replayStream(t, state, events, idle)
			failure := state.ProcessingError
			if failure == nil || *failure.Error.Code != "request_timeout" || !strings.Contains(reply, "request_timeout") || ended != 2*time.Second+idle {
				t.Fatalf("the stream ended after %v with %+v: %s", ended, failure, reply)
			}
		})
	})
}
