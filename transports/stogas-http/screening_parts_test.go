package stogashttp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/maximhq/bifrost/transports/stogas/processing"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
	"github.com/maximhq/bifrost/transports/stogas/processing/screening/screeningconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient"
	"github.com/maximhq/bifrost/transports/stogas/replybody"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// refuseNothing can refuse a reply, which holds it, and never does in these tests.
var refuseNothing = redaction.Options{Literals: []redaction.Literal{{Text: "Aurora"}}, Parts: redaction.PartsOf(redaction.PartResponse), Action: redaction.ActionBlock}

// inParts is a service that checks a stream while it arrives.
func inParts(service screeningconfig.Service) screeningconfig.Service {
	service.Streams = screeningconfig.StreamsChunked
	return service
}

// joinedEvents is the reply that the events of a client make so far, without the usage, which a client of Chat
// Completions gets only when it asks for it.
func joinedEvents(t *testing.T, state *stogas.State, body string) string {
	t.Helper()
	format := redaction.ReplyChat
	switch {
	case state.Resolution.Messages:
		format = redaction.ReplyMessages
	case state.Resolution.Route == catalog.RouteResponses:
		format = redaction.ReplyResponses
	}
	reply := replybody.NewStream(format, true)
	for line := range strings.Lines(body) {
		if data, ok := strings.CutPrefix(line, "data: "); ok && json.Valid([]byte(data)) {
			if _, err := reply.Add([]byte(data)); err != nil {
				t.Errorf("join %s: %v", data, err)
			}
		}
	}
	joined, _ := reply.SoFar()
	return withoutUsage(joined)
}

// withoutUsage also leaves out the line breaks that a recorded event has between its tokens.
func withoutUsage(reply []byte) string {
	reply, _ = sjson.DeleteBytes(reply, "usage")
	var compact bytes.Buffer
	_ = json.Compact(&compact, reply)
	return compact.String()
}

// requireOnlyAllowed requires that what the client has got makes the reply that the service has allowed.
func (c *checkedReply) requireOnlyAllowed(t *testing.T, got string, allowed []byte) {
	t.Helper()
	if joined, allowed := joinedEvents(t, c.state, got), withoutUsage(allowed); joined != allowed {
		t.Errorf("the client has the reply %s, but the service allowed %s", joined, allowed)
	}
}

// The client of a stream that is checked in parts gets every event that it would have got without the check, and at no
// moment more than the service has allowed. Each question holds all of the reply until then, in the form of one that is
// no stream, and the last one is about the complete reply with its request.
func TestServicesCheckAStreamInParts(t *testing.T) {
	catalogtest.UseFallback(t)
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
		for _, takes := range []time.Duration{0, 700 * time.Millisecond, 3700 * time.Millisecond} {
			t.Run(fmt.Sprintf("%s, answers after %v", name, takes), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					var sent func() string
					var allowed []byte
					var c *checkedReply
					c = checkReply(t, preparedState(t, test.path, body), inParts(screeningconfig.Service{TimeoutSeconds: new(30)}), func(w http.ResponseWriter, r *http.Request) {
						asked := c.question()
						select {
						case <-r.Context().Done(): // The stream ended, and the question about all of it follows.
							return
						case <-time.After(takes):
						}
						synctest.Wait()
						c.requireOnlyAllowed(t, sent(), allowed)
						allowed = asked.Response
						_, _ = io.WriteString(w, `{"allowed":true}`)
					})
					reads, ended, finished := c.stream(t, recordedChunks(t, recorded, test.path))
					sent = reads
					<-ended
					<-finished
					c.requireFreed(t)
					if got := eventsOf(sent()); c.state.ResponseError() != nil || !reflect.DeepEqual(got, eventsOf(unchecked)) {
						t.Errorf("failure %+v, and the client got %q, want %q", c.state.ResponseError(), got, eventsOf(unchecked))
					}
					c.requireOnlyAllowed(t, sent(), allowed)
					last := len(c.asked) - 1
					if last < 1 {
						t.Fatalf("the service was asked %+v", c.asked)
					}
					for index, asked := range c.asked {
						if asked.Type != "response.screening" || asked.Complete != (index == last) || (asked.Request != nil) != (index == last) {
							t.Errorf("question %d of %d is %+v", index+1, last+1, asked)
						}
					}
					if !strings.Contains(string(c.asked[last].Response), test.text) {
						t.Errorf("the last question holds %s", c.asked[last].Response)
					}
					// The provider goes on while a part is checked, so only the last question holds the response.
					if took := c.state.Resolution.ProcessingClock().Took(processing.ResponseScreening); took != takes {
						t.Errorf("screening the reply took %v, want %v", took, takes)
					}
				})
			})
		}
	}
}

// words are the events of a Chat Completions stream that writes a word with each, and ends.
func words(count int) (events [][]*schemas.BifrostStreamChunk) {
	for word := range count {
		events = append(events, []*schemas.BifrostStreamChunk{heldReplyChunk(fmt.Sprintf("word%d ", word), word == count-1)})
	}
	return append(events, []*schemas.BifrostStreamChunk{heldReplyUsage()})
}

// The questions follow each other at a pace that a reader does not notice at first, and that keeps their number and
// their bytes small for a long reply.
func TestThePartsOfALongStreamGrow(t *testing.T) {
	for _, test := range []struct {
		takes, every time.Duration
		answer       time.Duration
		questions    int
		first        []time.Duration // after the first
		times        float64         // the bytes of all questions, for each of the reply
	}{
		{takes: 2900 * time.Millisecond, every: 100 * time.Millisecond, questions: 4, first: []time.Duration{time.Second, 2 * time.Second}, times: 3},
		{takes: 20 * time.Second, every: 100 * time.Millisecond, questions: 17, first: []time.Duration{time.Second, 2 * time.Second, 3 * time.Second}, times: 8},
		{takes: time.Minute, every: 100 * time.Millisecond, questions: 27, times: 10},
		{takes: 10 * time.Minute, every: time.Second, questions: 81, times: 33},
		{takes: time.Hour, every: 10 * time.Second, questions: 361, times: 186},
		// A service that takes its time gets fewer questions about longer parts.
		{takes: time.Minute, every: 100 * time.Millisecond, answer: 4 * time.Second, questions: 15, first: []time.Duration{4 * time.Second, 8 * time.Second}, times: 9},
	} {
		t.Run(fmt.Sprintf("%v, answers after %v", test.takes, test.answer), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := checkReply(t, heldReplyState(t), inParts(screeningconfig.Service{TimeoutSeconds: new(30)}), func(w http.ResponseWriter, _ *http.Request) {
					time.Sleep(test.answer)
					_, _ = io.WriteString(w, `{"allowed":true}`)
				})
				c.every, c.client.responseWait = test.every, newResponseDeadline(time.Now(), 2*time.Hour)
				sent, ended, finished := c.stream(t, words(int(test.takes/test.every)))
				<-ended
				<-finished
				c.requireFreed(t)
				if got := strings.Count(sent(), "word"); got != int(test.takes/test.every) {
					t.Errorf("the client got %d words", got)
				}
				bytes, before := 0, time.Duration(0)
				for index, asked := range c.asked {
					bytes += len(asked.Response)
					if wait := asked.after - before; index > 0 && !asked.Complete && (wait < minPartInterval || wait > maxPartInterval+test.every+test.answer) {
						t.Errorf("question %d follows after %v", index, wait)
					}
					if index > 0 && index <= len(test.first) && asked.after-c.asked[0].after != test.first[index-1] {
						t.Errorf("question %d comes %v after the first", index+1, asked.after-c.asked[0].after)
					}
					before = asked.after
				}
				times := float64(bytes) / float64(len(c.asked[len(c.asked)-1].Response))
				if len(c.asked) != test.questions || times > test.times || c.asked[0].after != test.every {
					t.Errorf("%d questions held %.1f times the reply, the first after %v", len(c.asked), times, c.asked[0].after)
				}
			})
		})
	}
}

// A client waits for the first token and for the first answer, so each of the two is asked about at once. What it cannot
// read is no token, and gives the next text no reason to wait.
func TestThePartsOfAStreamStartWithWhatItsClientWaitsFor(t *testing.T) {
	delta := func(change func(*schemas.ChatStreamResponseChoiceDelta)) []*schemas.BifrostStreamChunk {
		chunk := heldReplyChunk("", false)
		change(chunk.BifrostChatResponse.Choices[0].Delta)
		return []*schemas.BifrostStreamChunk{chunk}
	}
	role := delta(func(d *schemas.ChatStreamResponseChoiceDelta) { d.Role = new("assistant") })
	sealed := delta(func(d *schemas.ChatStreamResponseChoiceDelta) {
		d.ReasoningDetails = []schemas.ChatReasoningDetails{{Type: schemas.BifrostReasoningDetailsTypeEncrypted, Data: new("c2VhbGVk")}}
	})
	thought := delta(func(d *schemas.ChatStreamResponseChoiceDelta) { d.Reasoning = new("Hm. ") })
	word := []*schemas.BifrostStreamChunk{heldReplyChunk("Hello ", false)}
	last := []*schemas.BifrostStreamChunk{heldReplyChunk("you.", true)}
	usage := []*schemas.BifrostStreamChunk{heldReplyUsage()}
	const tick = 100 * time.Millisecond
	for name, test := range map[string]struct {
		events [][]*schemas.BifrostStreamChunk
		asked  []int // the events after which the parts were asked about
	}{
		"an answer":                       {[][]*schemas.BifrostStreamChunk{role, word, word, last, usage}, []int{2}},
		"reasoning, then an answer":       {[][]*schemas.BifrostStreamChunk{role, thought, thought, word, word, last, usage}, []int{2, 4}},
		"encrypted, then an answer":       {[][]*schemas.BifrostStreamChunk{role, sealed, word, word, last, usage}, []int{3}},
		"reasoning that is encrypted too": {[][]*schemas.BifrostStreamChunk{sealed, thought, sealed, word, last, usage}, []int{2, 4}},
		"nothing that a client can read":  {[][]*schemas.BifrostStreamChunk{role, sealed, {heldReplyChunk("", true)}, usage}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := checkReply(t, heldReplyState(t), inParts(screeningconfig.Service{}), says(`{"allowed":true}`))
				c.every = tick
				_, ended, finished := c.stream(t, test.events)
				<-ended
				<-finished
				c.requireFreed(t)
				var asked []int
				for _, question := range c.asked {
					if !question.Complete {
						asked = append(asked, int(question.after/tick))
					}
				}
				if !reflect.DeepEqual(asked, test.asked) || len(c.asked) != len(test.asked)+1 {
					t.Errorf("asked after the events %d, want %d, of %d questions", asked, test.asked, len(c.asked))
				}
			})
		})
	}
}

// What ends or delays the check of a stream in parts. Its client keeps what the service has allowed, and gets nothing
// that the service refused or never judged.
func TestWhatEndsTheCheckOfAPart(t *testing.T) {
	const seconds = 10
	silent := func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
	// nth gives the question with the number the answer, and the others a yes.
	nth := func(number int, answer http.HandlerFunc) func(*checkedReply) http.HandlerFunc {
		return func(c *checkedReply) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				if len(c.asked) == number {
					answer(w, r)
					return
				}
				says(`{"allowed":true}`)(w, r)
			}
		}
	}
	always := func(answer http.HandlerFunc) func(*checkedReply) http.HandlerFunc {
		return func(*checkedReply) http.HandlerFunc { return answer }
	}
	failure := &schemas.BifrostStreamChunk{BifrostError: &schemas.BifrostError{StatusCode: new(http.StatusBadGateway), Error: &schemas.ErrorField{Message: "upstream closed the stream"}}}
	for name, test := range map[string]struct {
		service screeningconfig.Service
		answer  func(c *checkedReply) http.HandlerFunc
		change  func(c *checkedReply)
		events  func([][]*schemas.BifrostStreamChunk) [][]*schemas.BifrostStreamChunk
		words   int // that the client gets
		code    string
		message string
		asked   int
		ends    time.Duration // when the client's stream does
		stopped bool          // by the client
	}{
		"a no": {answer: nth(3, says(`{"allowed":false,"reason":"It names a customer."}`)),
			words: 2, code: "screening_blocked", message: "A screening service blocked this response: It names a customer.", asked: 3, ends: 3 * time.Second},
		"a no to the first part": {answer: nth(1, says(`{"allowed":false}`)), code: "screening_blocked", message: "A screening service blocked this response.", asked: 1, ends: time.Second},
		"a no to the whole":      {answer: nth(11, says(`{"allowed":false}`)), words: 10, code: "screening_blocked", asked: 11, ends: (seconds + 1) * time.Second},
		// The next part holds the one that nobody judged.
		"one part without an answer":      {answer: nth(3, says(`oops`)), words: seconds, asked: 11, ends: (seconds + 1) * time.Second},
		"one part whose answer is late":   {service: screeningconfig.Service{TimeoutSeconds: new(3)}, answer: nth(3, silent), words: seconds, asked: 9, ends: (seconds + 1) * time.Second},
		"no answer to any part":           {answer: always(says(`oops`)), code: "screening_unavailable", message: unanswered, asked: 12, ends: (seconds+1)*time.Second + 250*time.Millisecond},
		"no answer in time":               {service: screeningconfig.Service{TimeoutSeconds: new(3)}, answer: always(silent), code: "screening_unavailable", message: unanswered, asked: 5, ends: (seconds + 1 + 3) * time.Second},
		"no answer, which may be skipped": {service: screeningconfig.Service{TimeoutSeconds: new(3), OnFailure: screeningconfig.FailureAllow}, answer: always(silent), words: seconds, asked: 5, ends: (seconds + 1 + 3) * time.Second},
		"a client that leaves": {answer: func(c *checkedReply) http.HandlerFunc {
			return nth(4, func(w http.ResponseWriter, r *http.Request) { time.Sleep(time.Second / 2); c.left(); silent(w, r) })(c)
		}, words: 3, asked: 4, ends: 4500 * time.Millisecond, stopped: true},
		"a client that left between two parts": {answer: always(says(`{"allowed":true}`)), change: func(c *checkedReply) { time.AfterFunc(3500*time.Millisecond, c.left) },
			words: 3, asked: 3, ends: 3500 * time.Millisecond, stopped: true},
		"the request's own time limit": {service: screeningconfig.Service{TimeoutSeconds: new(30)}, answer: nth(4, silent),
			change: func(c *checkedReply) { c.client.responseWait = newResponseDeadline(time.Now(), 6*time.Second) },
			words:  3, code: "request_timeout", message: "The request timed out.", asked: 4, ends: 6 * time.Second},
		"the end of the request's lifetime": {service: screeningconfig.Service{TimeoutSeconds: new(30)}, answer: nth(4, silent),
			change: func(c *checkedReply) {
				lifetime, cancel := context.WithTimeout(context.Background(), 6*time.Second)
				context.AfterFunc(lifetime, cancel)
				c.call = schemas.NewBifrostContext(lifetime, schemas.NoDeadline)
			}, words: 3, code: "request_timeout", asked: 4, ends: 6 * time.Second},
		"a provider that fails while a part is checked": {service: screeningconfig.Service{TimeoutSeconds: new(30)}, answer: nth(4, silent),
			events: func(events [][]*schemas.BifrostStreamChunk) [][]*schemas.BifrostStreamChunk {
				return append(events[:5], []*schemas.BifrostStreamChunk{failure})
			}, words: 3, code: "upstream_error", asked: 4, ends: 6 * time.Second},
		"a provider that stops without an end": {answer: always(says(`{"allowed":true}`)),
			events: func(events [][]*schemas.BifrostStreamChunk) [][]*schemas.BifrostStreamChunk {
				return append(events[:5], nil)
			},
			words: 5, code: "upstream_error", asked: 5, ends: 6 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var c *checkedReply
				c = checkReply(t, heldReplyState(t), inParts(test.service), func(w http.ResponseWriter, r *http.Request) { test.answer(c)(w, r) })
				if test.change != nil {
					test.change(c)
				}
				events := words(seconds)
				if test.events != nil {
					events = test.events(events)
				}
				sent, ended, finished := c.stream(t, events)
				<-ended
				if took := time.Since(c.state.StartedAt); took != test.ends {
					t.Errorf("the client's stream ended after %v, want %v", took, test.ends)
				}
				<-finished
				c.requireFreed(t)
				got := sent()
				if count := strings.Count(got, "word"); count != test.words {
					t.Errorf("the client got %d words, want %d: %q", count, test.words, got)
				}
				if len(c.asked) != test.asked {
					t.Errorf("%d questions, want %d", len(c.asked), test.asked)
				}
				if test.code != "" && (!strings.Contains(got, `"`+test.code+`"`) || !strings.Contains(got, test.message) || strings.Contains(got, "[DONE]")) ||
					test.code == "" && !test.stopped && !strings.Contains(got, "[DONE]") {
					t.Errorf("the client got %q", got)
				}
				if stopped := !c.state.ClientStopped().IsZero(); stopped != test.stopped {
					t.Errorf("the client stopped the request: %t", stopped)
				}
				if test.events != nil || c.call.Err() != nil {
					return
				}
				// The provider served the request, so its usage is billed whatever the service said.
				if signals, ok := c.state.Signals.(*stogas.StandardSignals); !ok || signals.PromptTokens() != 7 || signals.CompletionTokens() != 3 {
					t.Errorf("usage %+v", c.state.Signals)
				}
			})
		})
	}
}

// A gateway without room for a question about a part lets it wait for the next one, and never pass unchecked. One without
// room for the last question fails the response, whatever the service's onFailure says.
func TestAPartWaitsForRoomToAskAboutIt(t *testing.T) {
	for name, refused := range map[string]int{"for some parts": 4, "for any": 1000} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := checkReply(t, heldReplyState(t), inParts(screeningconfig.Service{OnFailure: screeningconfig.FailureAllow}), nil)
				options := inMemory(t, func(w http.ResponseWriter, r *http.Request) {
					var asked question
					if err := json.NewDecoder(r.Body).Decode(&asked); err != nil {
						t.Error(err)
					}
					c.asked = append(c.asked, asked)
					_, _ = io.WriteString(w, `{"allowed":true}`)
				})
				full := &fullFor{Gateway: options.Gateway, questions: refused}
				options.Gateway = full
				c.server.screening = webhookclient.New(options)
				t.Cleanup(c.server.screening.Close)
				c.every = 650 * time.Millisecond
				sent, ended, finished := c.stream(t, words(10))
				time.Sleep(4*time.Second + 500*time.Millisecond)
				if got := sent(); strings.Contains(got, "word") {
					t.Errorf("without room to ask, the client got %q", got)
				}
				<-ended
				<-finished
				c.requireFreed(t)
				got := sent()
				if refused == 4 {
					if strings.Count(got, "word") != 10 || c.state.ResponseError() != nil || len(c.asked) != 4 || strings.Count(string(c.asked[0].Response), "word") != 7 {
						t.Errorf("after %d questions, the first with %s, the client got %q", len(c.asked), c.asked[0].Response, got)
					}
					return
				}
				if failure := c.state.ResponseError(); strings.Contains(got, "word") || len(c.asked) != 0 || failure == nil || *failure.Error.Code != "gateway_capacity_exceeded" {
					t.Errorf("failure %+v, and the client got %q", failure, got)
				}
			})
		})
	}
}

// fullFor is a gateway whose network has no room for the first questions.
type fullFor struct {
	webhookclient.Gateway
	questions int
}

func (g *fullFor) Send(ctx context.Context, organization string, bytes int64, refusable bool) error {
	if g.questions--; g.questions >= 0 {
		return fmt.Errorf("%w: full", webhookclient.ErrCapacity)
	}
	return g.Gateway.Send(ctx, organization, bytes, refusable)
}

// A service judges a part after redaction, and never one that ends inside a value: half a phone number means nothing to
// it, and the client's own redaction still holds it back. A redaction that can refuse the response holds all of it.
func TestThePartsOfARedactedStream(t *testing.T) {
	const phone, email = "+44 20 7123 4567", "ana@contoso.com"
	pieces := []string{"Dial ", "+44 20 ", "7123 ", "4567 ", "or ", "<EMAIL_", "ADDRESS_1> ", "today"}
	for name, test := range map[string]struct {
		redactions []redaction.Options
		prompt     string
		checked    string
		client     string
		whole      []string // what no question may end inside of
		code       string
	}{
		"nothing": {nil, "I am " + email, "Dial " + phone + " or <EMAIL_ADDRESS_1> today", "Dial " + phone + " or <EMAIL_ADDRESS_1> today", nil, ""},
		"replaced": {[]redaction.Options{replacePhones}, "I am " + email, "Dial <PHONE_NUMBER> or <EMAIL_ADDRESS_1> today", "Dial <PHONE_NUMBER> or <EMAIL_ADDRESS_1> today",
			[]string{"<PHONE_NUMBER>"}, ""},
		"restored": {[]redaction.Options{restoreEmails}, "I am <EMAIL_ADDRESS_1>", "Dial " + phone + " or <EMAIL_ADDRESS_1> today", "Dial " + phone + " or " + email + " today",
			[]string{"<EMAIL_ADDRESS_1>"}, ""},
		"both": {[]redaction.Options{restoreEmails, replacePhones}, "I am <EMAIL_ADDRESS_1>", "Dial <PHONE_NUMBER> or <EMAIL_ADDRESS_1> today", "Dial <PHONE_NUMBER> or " + email + " today",
			[]string{"<PHONE_NUMBER>", "<EMAIL_ADDRESS_1>"}, ""},
		"only counted": {[]redaction.Options{recordPhones}, "I am " + email, "Dial " + phone + " or <EMAIL_ADDRESS_1> today", "Dial " + phone + " or <EMAIL_ADDRESS_1> today", nil, ""},
		"refused":      {[]redaction.Options{refusePhones}, "", "", "", nil, "redaction_blocked"},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := checkReply(t, heldReplyState(t, test.redactions...), inParts(screeningconfig.Service{}), says(`{"allowed":true}`))
				var events [][]*schemas.BifrostStreamChunk
				for index, piece := range pieces {
					events = append(events, []*schemas.BifrostStreamChunk{heldReplyChunk(piece, index == len(pieces)-1)})
				}
				sent, ended, finished := c.stream(t, append(events, []*schemas.BifrostStreamChunk{heldReplyUsage()}))
				<-ended
				<-finished
				c.requireFreed(t)
				if test.code != "" {
					if failure := c.state.ResponseError(); len(c.asked) != 0 || failure == nil || *failure.Error.Code != test.code || strings.Contains(sent(), "Dial") {
						t.Errorf("asked %+v, failure %+v, and the client got %q", c.asked, failure, sent())
					}
					return
				}
				if len(c.asked) < 4 {
					t.Fatalf("the service was asked %+v", c.asked)
				}
				complete := slices.IndexFunc(c.asked, func(asked question) bool { return asked.Complete })
				if complete < 0 || gjson.GetBytes(c.asked[complete].Request, "messages.0.content").Str != test.prompt {
					t.Errorf("no question about the whole response holds the request %q: %+v", test.prompt, c.asked)
				}
				for index, asked := range c.asked {
					checked := gjson.GetBytes(asked.Response, "choices.0.message.content").Str
					if !strings.HasPrefix(test.checked, checked) || asked.Complete && checked != test.checked {
						t.Errorf("question %d is about %q, want the start of %q", index+1, checked, test.checked)
					}
					for _, value := range test.whole {
						for length := 1; length < len(value); length++ {
							if strings.HasSuffix(checked, value[:length]) {
								t.Errorf("question %d ends inside a value: %q", index+1, checked)
							}
						}
					}
				}
				if client := strings.Join(heldReplyContents(t, sent()), ""); client != test.client {
					t.Errorf("the client got %q, want %q", client, test.client)
				}
			})
		})
	}
}

// A stream goes out in parts only when every service that checks it says so. One that checks it whole holds all of it,
// and then each is asked once. A service that checks only requests has no say.
func TestOneServiceThatChecksWholeHoldsTheStream(t *testing.T) {
	for name, test := range map[string]struct {
		other screeningconfig.Service
		whole bool
	}{
		"another in parts": {screeningconfig.Service{Checks: []string{screeningconfig.CheckResponse}, Streams: screeningconfig.StreamsChunked}, false},
		"another whole":    {screeningconfig.Service{Checks: []string{screeningconfig.CheckResponse}}, true},
		"of requests":      {screeningconfig.Service{}, false},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var sent func() string
				started := make(chan struct{})
				c := checkReply(t, heldReplyState(t), inParts(screeningconfig.Service{}), func(w http.ResponseWriter, _ *http.Request) {
					<-started
					if test.whole && strings.Contains(sent(), "word") {
						t.Errorf("the client has got %q", sent())
					}
					_, _ = io.WriteString(w, `{"allowed":true}`)
				})
				test.other.URL = "http://other.example/check"
				config := c.state.Resolution.ScreeningConfig
				config.Services = append(config.Services, test.other)
				reads, ended, finished := c.stream(t, words(5))
				sent = reads
				close(started)
				<-ended
				<-finished
				c.requireFreed(t)
				want := map[string]int{"another in parts": 12, "another whole": 2, "of requests": 6}[name]
				if len(c.asked) != want || strings.Count(sent(), "word") != 5 {
					t.Errorf("%d questions, want %d, and the client got %q", len(c.asked), want, sent())
				}
			})
		})
	}
}

// What a check in parts takes counts toward the request's memory, and a reply without room for it fails as the gateway's
// own failure, after the parts that the service had allowed.
func TestTheCheckOfPartsIsBoundByTheRequestsMemory(t *testing.T) {
	text := strings.Repeat("a", 64<<10)
	body := `{"model":"deployment:openai-gpt-5.6-sol","stream":true,"messages":[{"role":"user","content":"` + text + `"}]}`
	var events [][]*schemas.BifrostStreamChunk
	for range 7 {
		events = append(events, []*schemas.BifrostStreamChunk{heldReplyChunk(text, false)})
	}
	events = append(events, []*schemas.BifrostStreamChunk{heldReplyChunk(text, true)}, []*schemas.BifrostStreamChunk{heldReplyUsage()})
	var needed int64
	check := func(t *testing.T, budget int64) (c *checkedReply, got int) {
		t.Helper()
		allowed := 0
		c = checkReply(t, preparedState(t, "/v1/chat/completions", body), inParts(screeningconfig.Service{}), func(w http.ResponseWriter, _ *http.Request) {
			c.client.memory.mu.Lock()
			held := c.client.memory.holding
			c.client.memory.mu.Unlock()
			asked := string(c.question().Response)
			if held.screened < 2*heldByteCost*int64(len(asked)) {
				t.Errorf("while a part of %d bytes is checked, the request holds %+v", len(asked), held)
			}
			time.Sleep(500 * time.Millisecond)
			allowed = strings.Count(asked, text)
			_, _ = io.WriteString(w, `{"allowed":true}`)
		})
		c.prepare(t, budget)
		sent, ended, finished := c.stream(t, events)
		<-ended
		<-finished
		c.requireFreed(t)
		if got = strings.Count(sent(), text); got != allowed {
			t.Errorf("with %d bytes the client got %d texts, and the service allowed %d", budget, got, allowed)
		}
		return c, got
	}
	synctest.Test(t, func(t *testing.T) {
		c, got := check(t, 128<<20)
		if needed = c.server.memory.peakReserved.Load(); got != 8 || c.state.ResponseError() != nil {
			t.Errorf("the client got %d of 8 texts, failure %+v", got, c.state.ResponseError())
		}
	})
	for _, budget := range []int64{needed / 2, needed - 1} {
		synctest.Test(t, func(t *testing.T) {
			c, got := check(t, budget)
			if failure := c.state.ResponseError(); failure == nil || *failure.Error.Code != "gateway_capacity_exceeded" {
				t.Errorf("with %d of %d bytes the client got %d texts, failure %+v", budget, needed, got, failure)
			}
		})
	}
}

// The record states how long each section held the first token of a stream: the redactions until no later text could
// change it, and after them the services that check the response. Without the two, the client would have got it when it
// arrived.
func TestTheRecordStatesWhatHeldTheFirstToken(t *testing.T) {
	// A piece comes each second. The fourth shows that the number ends with the third.
	pieces := []string{"+44 20 ", "7123 ", "4567 ", "is ", "her ", "number"}
	const arrives, complete = time.Second, 7 * time.Second
	checks := screeningconfig.Service{TimeoutSeconds: new(30)}
	requests := redaction.Options{Patterns: phoneNumbers}
	for name, test := range map[string]struct {
		redactions          []redaction.Options
		service             *screeningconfig.Service
		refused             bool
		redacted, screened  time.Duration
		redaction, services bool // whether the record has an entry
	}{
		"nothing":                          {},
		"a redaction of the request":       {redactions: []redaction.Options{requests}, redaction: true},
		"a redaction":                      {redactions: []redaction.Options{replacePhones}, redacted: 3 * time.Second, redaction: true},
		"a redaction that can refuse":      {redactions: []redaction.Options{refuseNothing}, redacted: complete - arrives, redaction: true},
		"a check of the whole":             {service: &checks, screened: complete - arrives + time.Second/2, services: true},
		"a check in parts":                 {service: new(inParts(checks)), screened: time.Second / 2, services: true},
		"a redaction and a whole check":    {redactions: []redaction.Options{replacePhones}, service: &checks, redacted: 3 * time.Second, screened: complete - arrives - 3*time.Second + time.Second/2, redaction: true, services: true},
		"a redaction and a check in parts": {redactions: []redaction.Options{replacePhones}, service: new(inParts(checks)), redacted: 3 * time.Second, screened: time.Second / 2, redaction: true, services: true},
		"a request's and a check in parts": {redactions: []redaction.Options{requests}, service: new(inParts(checks)), screened: time.Second / 2, redaction: true, services: true},
		"a check that refuses":             {service: &checks, refused: true, services: true},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				service := checks
				if test.service != nil {
					service = *test.service
				}
				c := checkReply(t, heldReplyState(t, test.redactions...), service, func(w http.ResponseWriter, _ *http.Request) {
					time.Sleep(time.Second / 2)
					_, _ = fmt.Fprintf(w, `{"allowed":%t}`, !test.refused)
				})
				if test.service == nil {
					c.state.Resolution.ScreeningConfig = nil
				}
				var events [][]*schemas.BifrostStreamChunk
				for index, piece := range pieces {
					events = append(events, []*schemas.BifrostStreamChunk{heldReplyChunk(piece, index == len(pieces)-1)})
				}
				_, ended, finished := c.stream(t, append(events, []*schemas.BifrostStreamChunk{heldReplyUsage()}))
				<-ended
				<-finished
				c.requireFreed(t)
				record := stogas.PrepareFinalState(c.state)
				redacted, screened := record.Processing.Redaction, record.Processing.Screening
				if (redacted != nil) != test.redaction || (screened != nil) != test.services {
					t.Fatalf("the record has the redaction %+v and the screening %+v", redacted, screened)
				}
				if redacted != nil && redacted.FirstTokenDelayUS != processing.Microseconds(test.redacted) {
					t.Errorf("the redactions held the first token for %d µs, want %v", redacted.FirstTokenDelayUS, test.redacted)
				}
				if screened != nil && screened.FirstTokenDelayUS != processing.Microseconds(test.screened) {
					t.Errorf("the services held the first token for %d µs, want %v", screened.FirstTokenDelayUS, test.screened)
				}
				if ttft := record.Performance.TTFTMS; test.refused != (ttft == nil) || ttft != nil && time.Duration(*ttft)*time.Millisecond != arrives+test.redacted+test.screened {
					t.Errorf("the client got the first token after %v ms, want %v", ttft, arrives+test.redacted+test.screened)
				}
			})
		})
	}
}
