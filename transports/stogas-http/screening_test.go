package stogashttp

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/providers/anthropic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/maximhq/bifrost/transports/stogas/confidential/channel"
	"github.com/maximhq/bifrost/transports/stogas/ingress"
	"github.com/maximhq/bifrost/transports/stogas/processing"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
	"github.com/maximhq/bifrost/transports/stogas/processing/screening/screeningconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient/webhooktest"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// inMemory has the calls of a client reach handle without a network, so that a test in a synctest bubble can wait
// for them.
func inMemory(t *testing.T, handle http.HandlerFunc) webhookclient.Options {
	t.Helper()
	listener := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
	server := &http.Server{Handler: handle}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return webhookclient.Options{Local: true, Gateway: webhooktest.Gateway{Connect: func(ctx context.Context, _ string) (net.Conn, error) {
		client, conn := net.Pipe()
		select {
		case listener.conns <- conn:
			return client, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}}
}

// question is what a service of a test was asked, and after what time of the request.
type question struct {
	Type     string          `json:"type"`
	Complete bool            `json:"complete"`
	Request  json.RawMessage `json:"request"`
	Response json.RawMessage `json:"response"`
	after    time.Duration
}

// checkedReply is a request in a synctest bubble whose reply a service checks. left ends its client's connection, and
// expired its lifetime in the gateway. every is the time between two of the provider's events, a second when it is zero.
type checkedReply struct {
	every         time.Duration
	server        *Server
	state         *stogas.State
	client        *requestContext
	call          *schemas.BifrostContext
	left, expired context.CancelFunc
	// lock guards asked, because a question can end while the next one starts.
	lock  sync.Mutex
	asked []question
}

// question is the latest question that the service got.
func (c *checkedReply) question() question {
	c.lock.Lock()
	defer c.lock.Unlock()
	return c.asked[len(c.asked)-1]
}

// checkReply prepares a request whose response the service of its policy checks, which answers as answer says.
func checkReply(t *testing.T, state *stogas.State, service screeningconfig.Service, answer http.HandlerFunc) *checkedReply {
	t.Helper()
	c := &checkedReply{state: state}
	screening := webhookclient.New(inMemory(t, func(w http.ResponseWriter, r *http.Request) {
		var asked question
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return // The stream ended while the question about a part of it was on its way.
		}
		if err := json.Unmarshal(body, &asked); err != nil {
			t.Errorf("a service got %q: %v", body, err)
		}
		asked.after = time.Since(state.StartedAt)
		c.lock.Lock()
		c.asked = append(c.asked, asked)
		c.lock.Unlock()
		answer(w, r)
	}))
	t.Cleanup(screening.Close)
	c.server = &Server{memory: &requestMemoryAdmission{budget: 128 << 20}, screening: screening, requests: newRequestDrain()}
	service.URL, service.Checks = "http://service.example/check", []string{screeningconfig.CheckResponse}
	state.Resolution.ScreeningConfig = &screeningconfig.Config{Services: []screeningconfig.Service{service}}
	state.Authorization = &billing.Authorization{OrganizationID: "organization"}
	state.StartedAt, state.BillingFinalized = time.Now(), true
	c.prepare(t, 128<<20)
	return c
}

// prepare gives the request a client whose memory has the budget.
func (c *checkedReply) prepare(t *testing.T, budget int64) {
	t.Helper()
	c.server.memory = &requestMemoryAdmission{budget: budget}
	c.client = newTestRequest(t)
	c.client.memory, _ = c.server.memory.acquire(0)
	client, left := context.WithCancel(t.Context())
	c.client.request, c.left = c.client.request.WithContext(client), left
	c.client.responseWait = newResponseDeadline(time.Now(), time.Hour)
	c.call, c.expired = schemas.NewBifrostContextWithCancel(t.Context())
	t.Cleanup(func() { c.left(); c.expired(); c.client.responseWait.stop() })
}

// stream has the provider send its events to the client of a stream. It returns what the client has got so far, and
// what is closed when the stream has ended for the client and for the gateway.
func (c *checkedReply) stream(t *testing.T, events [][]*schemas.BifrostStreamChunk) (sent func() string, ended, finished <-chan struct{}) {
	t.Helper()
	startCall(c.client.responseWait, time.Minute)
	stream, done := make(chan *schemas.BifrostStreamChunk), make(chan struct{})
	reader := startTestStream(c.server, c.client, c.call, c.state, stream, c.expired, func() {
		c.client.memory.release()
		close(done)
	})
	t.Cleanup(func() { _ = reader.Close() })
	context.AfterFunc(c.client.request.Context(), func() { _ = reader.Close() })
	go func() {
		defer close(stream)
		for _, chunks := range events {
			time.Sleep(cmp.Or(c.every, time.Second))
			for _, chunk := range chunks {
				select {
				case stream <- chunk:
				case <-c.call.Done():
					return
				}
			}
		}
	}()
	sent, ended = readHeldReply(reader)
	return sent, ended, done
}

// whole has the provider give a whole reply after a second, and returns what the client gets. A call that goes on
// after its client left ends the request itself.
func (c *checkedReply) whole(t *testing.T, response *schemas.BifrostResponse) *httptest.ResponseRecorder {
	t.Helper()
	c.server.requests.begin()
	run := testRun(c.server, c.client, c.call, c.state, c.expired)
	goesOn := c.server.serveReply(c.client, run, func(*schemas.BifrostContext, *schemas.BifrostRequest) (*schemas.BifrostResponse, *schemas.BifrostError) {
		time.Sleep(time.Second)
		return response, nil
	})
	if goesOn {
		<-c.server.requests.close()
	} else {
		c.client.memory.release()
	}
	return testResponse(c.client)
}

// requireFreed requires that a request that has ended holds nothing any more.
func (c *checkedReply) requireFreed(t *testing.T) {
	t.Helper()
	synctest.Wait()
	if held := c.server.memory.reserved.Load(); held != 0 {
		t.Errorf("the request left %d bytes reserved", held)
	}
}

func says(answer string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, answer) }
}

// checkedStreams are recorded streams, each to a client of an interface.
var checkedStreams = map[string]struct {
	capture, exchange string
	path, deployment  string
	body              string // the client's request, when it is not on the provider's interface
	text              string // of the reply
}{
	"Responses": {"openai/encrypted-reasoning-stream", "stream", "/v1/responses", "openai-gpt-6-luna", "", "function_call"},
	"an image":  {"azure/image-generation", "a streamed image", "/v1/responses", "", `{"model":"deployment:openai-gpt-5.6-sol","input":"Draw a red circle.","tools":[{"type":"image_generation"}],"stream":true}`, "image_generation_call"},
	"Chat Completions": {"aws/chat-completions-in-region-fields", "openai.gpt-oss-120b-1:0 streamed tool call", "/v1/chat/completions",
		"aws-gpt-oss-120b-us", "", "get_weather"},
	"a Chat Completions reply to a Responses client": {"aws/chat-completions-in-region-reasoning", "qwen.qwen3-32b-v1:0 stream at high", "/v1/responses", "",
		`{"model":"deployment:aws-qwen3-32b-us","input":"Is 391 a prime number?","stream":true}`, "391"},
	"Messages": {"anthropic/web-search-call-replay", "search streamed", "/v1/messages", "anthropic-claude-haiku-5-5", "", "web_search_tool_result"},
	"a Messages reply to a Responses client": {"anthropic/web-search-call-replay", "search streamed", "/v1/responses", "",
		`{"model":"deployment:anthropic-claude-haiku-5-5","input":"Search the web once.","tools":[{"type":"web_search"}],"stream":true}`, "web_search_call"},
}

// eventsOf are the types and the deltas of the events that a client got.
func eventsOf(body string) (events []string) {
	for line := range strings.Lines(body) {
		if data, ok := strings.CutPrefix(line, "data: "); ok {
			event := gjson.Parse(data)
			events = append(events, event.Get("type").Str+event.Get("delta").Raw+event.Get("choices.#.delta").Raw)
		}
	}
	return events
}

// The client of a stream gets nothing of the reply before the services have it whole and allow it, and then every event
// that it would have got without them. The services get the reply as its interface writes one that is no stream. One
// that they refuse stays in the gateway, and its client gets that failure alone. Keepalives tell the client all the
// while that its request still runs, and the time of the services counts for the screening and not for the provider.
func TestServicesCheckTheWholeReplyOfAStream(t *testing.T) {
	catalogtest.UseFallback(t)
	const wait = 20 * time.Second
	for name, test := range checkedStreams {
		recorded := readExchange(t, test.capture, test.exchange)
		body := test.body
		if body == "" {
			body = recordedRequest(t, recorded, test.deployment)
		}
		var unchecked string
		synctest.Test(t, func(t *testing.T) {
			unchecked, _ = replayStream(t, preparedState(t, test.path, body), recordedChunks(t, recorded, test.path), time.Minute)
		})
		if !strings.Contains(unchecked, test.text) {
			t.Fatalf("%s: the reply misses %s", name, test.text)
		}
		for _, answer := range []string{`{"allowed":true}`, `{"allowed":false,"reason":"It names a customer."}`} {
			t.Run(name+" "+answer, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					var sent func() string
					c := checkReply(t, preparedState(t, test.path, body), screeningconfig.Service{TimeoutSeconds: new(30)}, func(w http.ResponseWriter, _ *http.Request) {
						time.Sleep(wait)
						synctest.Wait()
						if got := sent(); strings.Contains(got, "data:") || !strings.Contains(got, keepaliveComment) {
							t.Errorf("before the services allowed the reply, the client got %.300q", got)
						}
						_, _ = io.WriteString(w, answer)
					})
					events := recordedChunks(t, recorded, test.path)
					reads, ended, finished := c.stream(t, events)
					sent = reads
					<-ended
					<-finished
					c.requireFreed(t)
					if len(c.asked) != 1 || c.asked[0].Type != "response.screening" || !c.asked[0].Complete {
						t.Fatalf("the service was asked %+v", c.asked)
					}
					var request, reply map[string]json.RawMessage
					if err := errors.Join(json.Unmarshal(c.asked[0].Request, &request), json.Unmarshal(c.asked[0].Response, &reply)); err != nil {
						t.Fatal(err)
					}
					if (request["input"] == nil) == (request["messages"] == nil) || !strings.Contains(string(c.asked[0].Response), test.text) || reply["error"] != nil && string(reply["error"]) != "null" {
						t.Errorf("the service got the request %s with the reply %s", c.asked[0].Request, c.asked[0].Response)
					}
					clock := c.state.Resolution.ProcessingClock()
					if took := clock.Took(processing.ResponseScreening); took != wait || clock.Took(processing.Screening) != 0 {
						t.Errorf("screening the reply took %v, want %v", took, wait)
					}
					failure := c.state.ResponseError()
					if strings.Contains(answer, "true") {
						if got := eventsOf(sent()); failure != nil || !reflect.DeepEqual(got, eventsOf(unchecked)) {
							t.Errorf("failure %+v, and the client got %q, want %q", failure, got, eventsOf(unchecked))
						}
						return
					}
					if got := sent(); strings.Contains(got, test.text) || !strings.Contains(got, "A screening service blocked this response: It names a customer.") {
						t.Errorf("the client of a refused reply got %q", got)
					}
					if failure == nil || *failure.StatusCode != http.StatusBadRequest || *failure.Error.Code != "screening_blocked" || c.state.BifrostError != nil {
						t.Errorf("failure %+v", failure)
					}
				})
			})
		}
	}
}

// The client of a whole reply waits for the services too, and gets the reply that it would have got without them, or
// their refusal.
func TestServicesCheckAWholeReply(t *testing.T) {
	catalogtest.UseFallback(t)
	for name, test := range map[string]struct {
		capture, exchange string
		path, body        string
	}{
		"Chat Completions": {"azure/prompt-cache-key-other-models", "deepseek-v4-pro chat with a key", "/v1/chat/completions", `{"model":"deployment:openai-gpt-5.6-sol","messages":[{"role":"user","content":"Hi"}]}`},
		"Responses":        {"openai/computer-use", "a call", "/v1/responses", `{"model":"deployment:openai-gpt-5.6-sol","input":"Hi"}`},
		"Messages":         {"anthropic/sampling", "claude-haiku-4-5 temperature", "/v1/messages", `{"model":"deployment:anthropic-claude-haiku-5-5","max_tokens":16,"messages":[{"role":"user","content":"Hi"}]}`},
		"a Chat Completions reply to a Responses client": {"azure/prompt-cache-key-other-models", "deepseek-v4-pro chat with a key", "/v1/responses", `{"model":"deployment:aws-qwen3-32b-us","input":"Hi"}`},
	} {
		recorded := readExchange(t, test.capture, test.exchange)
		reply := func(t *testing.T) *schemas.BifrostResponse {
			t.Helper()
			response, err := &schemas.BifrostResponse{}, error(nil)
			switch path := recorded.Request.Path; {
			case strings.HasSuffix(path, "/chat/completions"):
				response.ChatResponse = &schemas.BifrostChatResponse{}
				err = sonic.Unmarshal(recorded.Response.Body, response.ChatResponse)
			case strings.HasSuffix(path, "/responses"):
				response.ResponsesResponse = &schemas.BifrostResponsesResponse{}
				err = sonic.Unmarshal(recorded.Response.Body, response.ResponsesResponse)
			default:
				claude := &anthropic.AnthropicMessageResponse{}
				err = sonic.Unmarshal(recorded.Response.Body, claude)
				response.ResponsesResponse = claude.ToBifrostResponsesResponse(schemas.NewBifrostContext(t.Context(), schemas.NoDeadline))
				response.ResponsesResponse.ExtraFields.RawResponse = recorded.Response.Body
			}
			if err != nil {
				t.Fatal(err)
			}
			return response
		}
		// The reply without the gateway's own ID and times, and without the padding of its size.
		plain := func(body []byte) string {
			for _, path := range []string{"id", "created", "created_at", "completed_at", "output.0.id"} {
				body, _ = sjson.DeleteBytes(body, path)
			}
			return string(bytes.TrimSpace(body))
		}
		var unchecked string
		synctest.Test(t, func(t *testing.T) {
			c := checkReply(t, preparedState(t, test.path, test.body), screeningconfig.Service{}, says(``))
			c.state.Resolution.ScreeningConfig = nil
			unchecked = plain(c.whole(t, reply(t)).Body.Bytes())
		})
		for _, answer := range []string{`{"allowed":true}`, `{"allowed":false}`} {
			t.Run(name+" "+answer, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					c := checkReply(t, preparedState(t, test.path, test.body), screeningconfig.Service{}, says(answer))
					got := c.whole(t, reply(t))
					c.requireFreed(t)
					if len(c.asked) != 1 || !c.asked[0].Complete || plain(c.asked[0].Response) != unchecked {
						t.Fatalf("the service was asked %+v, want the reply %s", c.asked, unchecked)
					}
					if got.Header().Get("X-Should-Retry") != "false" {
						t.Error("SDKs send a request again that was paid for")
					}
					failure := c.state.ResponseError()
					if strings.Contains(answer, "true") {
						if failure != nil || got.Code != http.StatusOK || plain(got.Body.Bytes()) != unchecked {
							t.Errorf("failure %+v, and the client got %d %s, want %s", failure, got.Code, got.Body, unchecked)
						}
						return
					}
					if message := gjson.GetBytes(got.Body.Bytes(), "error.message").Str; got.Code != http.StatusBadRequest || message != "A screening service blocked this response." {
						t.Errorf("the client got %d %s", got.Code, got.Body)
					}
					if failure == nil || *failure.Error.Code != "screening_blocked" || c.state.BifrostError != nil {
						t.Errorf("failure %+v", failure)
					}
				})
			})
		}
	}
}

// What the client gets when a service does not answer about its response within three seconds, and when its
// answer says neither yes nor no.
const (
	unanswered = "A required screening service did not respond within 3 seconds, so the response was blocked. It is still billed. Check the service before you retry."
	undecided  = "A required screening service sent an invalid response, so the response was blocked. It is still billed. Check the service before you retry."
)

// What ends the check of a reply, streamed or whole. A client that is still there learns why it gets no reply, and one
// that left costs its services no more time. The gateway's own lack of room lets no reply pass.
func TestWhatEndsTheCheckOfAReply(t *testing.T) {
	chunks := func() [][]*schemas.BifrostStreamChunk {
		return [][]*schemas.BifrostStreamChunk{{heldReplyChunk("Dial +44 20 ", false)}, {heldReplyChunk("7123 4567", true)}, {heldReplyUsage()}}
	}
	reply := &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{
		ID: "chatcmpl_held", Object: "chat.completion", Model: "gpt-5.6-sol", Usage: &schemas.BifrostLLMUsage{PromptTokens: 7, CompletionTokens: 3, TotalTokens: 10},
		Choices: []schemas.BifrostResponseChoice{{FinishReason: new("stop"), ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{
			Message: &schemas.ChatMessage{Role: schemas.ChatMessageRoleAssistant, Content: &schemas.ChatMessageContent{ContentStr: new("Dial +44 20 7123 4567")}},
		}}},
	}}
	silent := func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
	full := fmt.Errorf("%w: full", webhookclient.ErrCapacity)
	for name, test := range map[string]struct {
		service screeningconfig.Service
		answer  func(c *checkedReply) http.HandlerFunc
		change  func(c *checkedReply)
		status  int    // 0 for a client that gets nothing, and 200 for one that gets the reply
		code    string // of the failure in the record
		message string
		asked   int
		took    time.Duration // from the provider's last event to the end
	}{
		"no answer": {service: screeningconfig.Service{TimeoutSeconds: new(3)}, answer: func(*checkedReply) http.HandlerFunc { return silent },
			status: 503, code: "screening_unavailable", message: unanswered, asked: 1, took: 3 * time.Second},
		"no answer twice": {answer: func(*checkedReply) http.HandlerFunc { return says(``) },
			status: 503, code: "screening_unavailable", message: undecided, asked: 2, took: 250 * time.Millisecond},
		"no answer from a service that may fail": {service: screeningconfig.Service{TimeoutSeconds: new(3), OnFailure: screeningconfig.FailureAllow},
			answer: func(*checkedReply) http.HandlerFunc { return silent }, status: 200, asked: 1, took: 3 * time.Second},
		"a client that leaves": {service: screeningconfig.Service{TimeoutSeconds: new(30)}, answer: func(c *checkedReply) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) { time.Sleep(time.Second); c.left(); silent(w, r) }
		}, asked: 1, took: time.Second},
		"a client that left before the reply": {answer: func(*checkedReply) http.HandlerFunc { return says(`{"allowed":true}`) },
			change: func(c *checkedReply) { time.AfterFunc(500*time.Millisecond, c.left) }},
		"the request's own time limit": {service: screeningconfig.Service{TimeoutSeconds: new(30)}, answer: func(*checkedReply) http.HandlerFunc { return silent },
			change: func(c *checkedReply) { c.client.responseWait = newResponseDeadline(time.Now(), 10*time.Second) },
			status: 504, code: "request_timeout", message: "The request timed out. The provider may still finish it and bill for it.", asked: 1},
		"no room on the network": {service: screeningconfig.Service{OnFailure: screeningconfig.FailureAllow}, answer: func(*checkedReply) http.HandlerFunc { return says(`{"allowed":true}`) },
			change: func(c *checkedReply) {
				c.server.screening = webhookclient.New(webhookclient.Options{Local: true, Gateway: crowded{refusal: full}})
			}, status: 503, code: "gateway_capacity_exceeded"},
	} {
		for _, streamed := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, streamed %t", name, streamed), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					body := `{"model":"deployment:openai-gpt-5.6-sol","stream":` + fmt.Sprint(streamed) + `,"messages":[{"role":"user","content":"Hi"}]}`
					var c *checkedReply
					c = checkReply(t, preparedState(t, "/v1/chat/completions", body), test.service, func(w http.ResponseWriter, r *http.Request) { test.answer(c)(w, r) })
					if test.change != nil {
						test.change(c)
						t.Cleanup(c.server.screening.Close)
					}
					start, got, replied := time.Now(), "", time.Second
					if streamed {
						replied = 3 * time.Second
						sent, ended, finished := c.stream(t, chunks())
						<-ended
						<-finished
						got = sent()
					} else {
						recorder := c.whole(t, reply)
						got = recorder.Body.String()
						if test.status != 0 && recorder.Code != test.status {
							t.Errorf("status %d, want %d", recorder.Code, test.status)
						}
						if test.status != 0 && recorder.Header().Get("X-Should-Retry") != "false" {
							t.Error("SDKs send a request again that was paid for")
						}
					}
					if took := time.Since(start) - replied; test.took != 0 && took != test.took {
						t.Errorf("the check took %v, want %v", took, test.took)
					}
					c.requireFreed(t)
					if len(c.asked) != test.asked {
						t.Errorf("%d questions, want %d", len(c.asked), test.asked)
					}
					if passed := strings.Contains(got, "7123"); passed != (test.status == 200) {
						t.Errorf("the client got %q", got)
					}
					failure := c.state.ResponseError()
					if (failure == nil) != (test.code == "") || failure != nil && *failure.Error.Code != test.code {
						t.Errorf("failure %+v, want %s", failure, test.code)
					}
					if test.code != "" && (!strings.Contains(got, `"`+test.code+`"`) || !strings.Contains(got, test.message)) || test.status == 0 && strings.Contains(got, "data:") {
						t.Errorf("the client got %q", got)
					}
					if stopped := !c.state.ClientStopped().IsZero(); stopped != (test.status == 0) {
						t.Errorf("the client stopped the request: %t", stopped)
					}
					// The provider served the request, so its usage is billed whatever the services said.
					if signals, ok := c.state.Signals.(*stogas.StandardSignals); !ok || signals.PromptTokens() != 7 || signals.CompletionTokens() != 3 || c.state.BifrostError != nil {
						t.Errorf("usage %+v, failure of the provider %+v", c.state.Signals, c.state.BifrostError)
					}
				})
			})
		}
	}
}

// crowded is a gateway whose network has no room for a question.
type crowded struct {
	webhooktest.Gateway
	refusal error
}

func (g crowded) Send(context.Context, string, int64, bool) error { return g.refusal }

// A gateway that ends the request's lifetime ends its check. The client gets the timeout.
func TestTheLifetimeOfARequestEndsTheCheckOfItsReply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := checkReply(t, heldReplyState(t), screeningconfig.Service{TimeoutSeconds: new(30)}, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
		lifetime, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		c.call = schemas.NewBifrostContext(lifetime, schemas.NoDeadline)
		sent, ended, finished := c.stream(t, [][]*schemas.BifrostStreamChunk{{heldReplyChunk("Dial +44 20 7123 4567", true)}, {heldReplyUsage()}})
		<-ended
		<-finished
		c.requireFreed(t)
		if got := sent(); strings.Contains(got, "7123") || !strings.Contains(got, `"request_timeout"`) || time.Since(c.state.StartedAt) != 10*time.Second {
			t.Errorf("after %v the client got %q", time.Since(c.state.StartedAt), got)
		}
	})
}

// A service judges what a redaction leaves of the reply: placeholders in place of the values, also of those that the
// client gets back. A reply that a redaction refuses reaches no service.
func TestServicesGetARedactedReply(t *testing.T) {
	const phone, email = "+44 20 7123 4567", "ana@contoso.com"
	reply := func() [][]*schemas.BifrostStreamChunk {
		return [][]*schemas.BifrostStreamChunk{{heldReplyChunk("Dial +44 20 ", false)}, {heldReplyChunk("7123 4567 or <EMAIL_ADDRESS_1>", true)}, {heldReplyUsage()}}
	}
	for name, test := range map[string]struct {
		redactions      []redaction.Options
		prompt, checked string
		client          string
		code            string
	}{
		"replaced":     {[]redaction.Options{replacePhones}, "I am " + email, "Dial <PHONE_NUMBER> or <EMAIL_ADDRESS_1>", "Dial <PHONE_NUMBER> or <EMAIL_ADDRESS_1>", ""},
		"restored":     {[]redaction.Options{restoreEmails}, "I am <EMAIL_ADDRESS_1>", "Dial " + phone + " or <EMAIL_ADDRESS_1>", "Dial " + phone + " or " + email, ""},
		"both":         {[]redaction.Options{restoreEmails, replacePhones}, "I am <EMAIL_ADDRESS_1>", "Dial <PHONE_NUMBER> or <EMAIL_ADDRESS_1>", "Dial <PHONE_NUMBER> or " + email, ""},
		"only counted": {[]redaction.Options{recordPhones}, "I am " + email, "Dial " + phone + " or <EMAIL_ADDRESS_1>", "Dial " + phone + " or <EMAIL_ADDRESS_1>", ""},
		"refused":      {[]redaction.Options{refusePhones}, "", "", "", "redaction_blocked"},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := checkReply(t, heldReplyState(t, test.redactions...), screeningconfig.Service{}, says(`{"allowed":true}`))
				sent, ended, finished := c.stream(t, reply())
				<-ended
				<-finished
				c.requireFreed(t)
				if test.code != "" {
					if failure := c.state.ResponseError(); len(c.asked) != 0 || failure == nil || *failure.Error.Code != test.code || strings.Contains(sent(), "Dial") {
						t.Errorf("asked %+v, failure %+v, and the client got %q", c.asked, failure, sent())
					}
					return
				}
				if len(c.asked) != 1 {
					t.Fatalf("the service was asked %+v", c.asked)
				}
				prompt, checked := gjson.GetBytes(c.asked[0].Request, "messages.0.content").Str, gjson.GetBytes(c.asked[0].Response, "choices.0.message.content").Str
				if client := strings.Join(heldReplyContents(t, sent()), ""); prompt != test.prompt || checked != test.checked || client != test.client {
					t.Errorf("the service got %q with %q, and the client %q", prompt, checked, client)
				}
			})
		})
	}
}

// A stream that broke off is no reply that a service could judge, so its client gets the failure and none of the text.
func TestNoServiceChecksAReplyThatBrokeOff(t *testing.T) {
	failure := &schemas.BifrostStreamChunk{BifrostError: &schemas.BifrostError{StatusCode: new(http.StatusBadGateway), Error: &schemas.ErrorField{Message: "upstream closed the stream"}}}
	for name, last := range map[string][]*schemas.BifrostStreamChunk{"with an error": {failure}, "without its end": nil} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := checkReply(t, heldReplyState(t), screeningconfig.Service{}, says(`{"allowed":true}`))
				sent, ended, finished := c.stream(t, [][]*schemas.BifrostStreamChunk{{heldReplyChunk("Dial +44 20 7123", false)}, last})
				<-ended
				<-finished
				c.requireFreed(t)
				if payload := requireSSEErrorPayload(t, sent()); len(c.asked) != 0 || strings.Contains(sent(), "7123") || payload["type"] != "upstream_error" {
					t.Errorf("asked %+v, and the client got %q", c.asked, sent())
				}
			})
		})
	}
}

// What the check needs beside the reply counts toward the request's memory: the copy of the request from before the
// call, and the reply from its first event on. A reply without room for it fails as the gateway's own failure.
func TestTheCheckOfAReplyIsBoundByTheRequestsMemory(t *testing.T) {
	text := strings.Repeat("a", 256<<10)
	body := `{"model":"deployment:openai-gpt-5.6-sol","stream":true,"messages":[{"role":"user","content":"` + text + `"}]}`
	reply := [][]*schemas.BifrostStreamChunk{{heldReplyChunk(text, false)}, {heldReplyChunk(text, true)}, {heldReplyUsage()}}
	var held requestHolding
	var needed int64 // until the service is asked
	check := func(t *testing.T, budget int64) (c *checkedReply, got string) {
		t.Helper()
		c = checkReply(t, preparedState(t, "/v1/chat/completions", body), screeningconfig.Service{}, func(w http.ResponseWriter, _ *http.Request) {
			c.client.memory.mu.Lock()
			held, needed = c.client.memory.holding, c.server.memory.peakReserved.Load()
			c.client.memory.mu.Unlock()
			_, _ = io.WriteString(w, `{"allowed":true}`)
		})
		c.prepare(t, budget)
		sent, ended, finished := c.stream(t, reply)
		<-ended
		<-finished
		c.requireFreed(t)
		return c, sent()
	}
	synctest.Test(t, func(t *testing.T) {
		c, got := check(t, 128<<20)
		if got := strings.Join(heldReplyContents(t, got), ""); got != text+text {
			t.Errorf("the client got %d bytes", len(got))
		}
		// The copy of the request, and the reply in the pieces and written whole.
		if held.held < heldByteCost*int64(len(text)) || held.screened < 2*heldByteCost*int64(2*len(text)) {
			t.Errorf("while the service was asked, the request held %+v", held)
		}
		if after := c.client.memory.holding; after.screened != 0 || after.held >= heldByteCost*int64(len(text)) {
			t.Errorf("after the check the request holds %+v", after)
		}
	})
	for _, budget := range []int64{needed / 2, needed - 1} {
		synctest.Test(t, func(t *testing.T) {
			c, got := check(t, budget)
			if payload := requireSSEErrorPayload(t, got); payload["code"] != "gateway_capacity_exceeded" || len(c.asked) != 0 || strings.Contains(got, "aaa") {
				t.Errorf("with %d of %d bytes the client got %.300q after %d questions", budget, needed, got, len(c.asked))
			}
		})
	}
}

// A whole reply commits its status last, so only an encrypted session can show its client that the request still runs.
func TestAnEncryptedSessionStaysOpenWhileServicesCheckItsReply(t *testing.T) {
	for _, answer := range []string{`{"allowed":true}`, `{"allowed":false,"reason":"No."}`} {
		fixture := newSessionHTTPFixture(t, func(*requestContext) { t.Fatal("unexpected inference") }, true)
		wire, decoder := fixture.request([]byte(`{"method":"POST","path":"/v1/chat/completions","headers":{}}`), []byte(`{}`))
		input, _, err := channel.Accept(t.Context(), fixture.server.sessions, ingress.Caller{}, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, input); err != nil {
			t.Fatal(err)
		}
		synctest.Test(t, func(t *testing.T) {
			outer := &providerWaitRecorder{sessionDeadlineRecorder: &sessionDeadlineRecorder{httptest.NewRecorder()}}
			writer := newSessionResponse(outer, input.State)
			if err := writer.acknowledge(); err != nil {
				t.Fatal(err)
			}
			c := checkReply(t, preparedState(t, "/v1/chat/completions", `{"model":"deployment:openai-gpt-5.6-sol","messages":[{"role":"user","content":"Hi"}]}`),
				screeningconfig.Service{TimeoutSeconds: new(30)}, func(w http.ResponseWriter, _ *http.Request) {
					time.Sleep(responseKeepaliveInterval + time.Second)
					_, _ = io.WriteString(w, answer)
				})
			c.client.writer = writer
			run := testRun(c.server, c.client, c.call, c.state, c.expired)
			c.server.serveReply(c.client, run, func(*schemas.BifrostContext, *schemas.BifrostRequest) (*schemas.BifrostResponse, *schemas.BifrostError) {
				return &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{ID: "chatcmpl_1", Object: "chat.completion", Usage: &schemas.BifrostLLMUsage{PromptTokens: 1, CompletionTokens: 1, TotalTokens: 2},
					Choices: []schemas.BifrostResponseChoice{{FinishReason: new("stop"), ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{
						Message: &schemas.ChatMessage{Role: schemas.ChatMessageRoleAssistant, Content: &schemas.ChatMessageContent{ContentStr: new("Hello")}},
					}}}}}, nil
			})
			_ = writer.finish()
			c.client.memory.release()
			c.requireFreed(t)
			// The record that acknowledges the request, and one keepalive.
			for range 2 {
				if kind, payload, err := decoder.Read(outer.Body); err != nil || channel.Kind(kind) != channel.Padding || len(payload) != 0 {
					t.Fatalf("keepalive = %v %q, %v", kind, payload, err)
				}
			}
			metadata, body := readSessionResponse(t, outer.Result(), decoder)
			if allowed := strings.Contains(answer, "true"); allowed && (metadata.Status != http.StatusOK || !bytes.Contains(body, []byte("Hello"))) ||
				!allowed && (metadata.Status != http.StatusBadRequest || !bytes.Contains(body, []byte("A screening service blocked this response: No."))) {
				t.Errorf("the client got %d %s", metadata.Status, body)
			}
		})
		input.Close()
	}
}
