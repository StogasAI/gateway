package screening

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/maximhq/bifrost/transports/stogas/processing"
	"github.com/maximhq/bifrost/transports/stogas/processing/screening/screeningconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient/webhooktest"
)

func testClient(t *testing.T, local bool, gateway webhookclient.Gateway) *webhookclient.Client {
	t.Helper()
	client := webhookclient.New(webhookclient.Options{Gateway: gateway, Local: local, UserAgent: "stogas-gateway/test"})
	t.Cleanup(client.Close)
	return client
}

// refusing is a gateway that refuses what it has an error for.
type refusing struct {
	webhooktest.Gateway
	dial, send, work error
}

func (g refusing) Dial(ctx context.Context, organization, address string) (net.Conn, error) {
	if g.dial != nil {
		return nil, g.dial
	}
	return g.Gateway.Dial(ctx, organization, address)
}
func (g refusing) Send(context.Context, string, int64, bool) error { return g.send }
func (g refusing) Work(ctx context.Context, organization string, bytes int, do func(webhookclient.Place) error) error {
	if g.work != nil {
		return g.work
	}
	return g.Gateway.Work(ctx, organization, bytes, do)
}

// ask has the services of a request answer.
func ask(ctx context.Context, run *Run, client *webhookclient.Client, services []screeningconfig.Service, message *Message) error {
	questions, err := run.Prepare(services, message, func() error { return ctx.Err() })
	if err != nil {
		return err
	}
	return run.Ask(ctx, client, "organization", questions)
}

// service answers each question as handle says, once it has read the question.
func service(t *testing.T, handle http.HandlerFunc) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		handle(w, r)
	}))
	t.Cleanup(server.Close)
	return server.URL
}

func says(answer string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, answer) }
}

func testMessage(t *testing.T, body string) *Message {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &fields); err != nil {
		t.Fatal(err)
	}
	message, err := AboutRequest(Facts{RequestID: "request", Model: "gpt-5.6-sol"}, fields, false)
	if err != nil {
		t.Fatal(err)
	}
	return message
}

// What a service that must allow a request refuses with when its call fails.
var (
	noAnswer   = Refusal{Reason: "A required screening service did not respond within 1 second"}
	noDecision = Refusal{Reason: "A required screening service sent an invalid response"}
	noWay      = Refusal{Reason: "The connection to a required screening service failed"}
)

func status(code string) Refusal {
	return Refusal{Reason: "A required screening service responded with HTTP " + code}
}

// by returns the refusal with the service that it names, or another want as it is.
func by(service screeningconfig.Service, want error) error {
	return byCheck(service, screeningconfig.CheckRequest, want)
}

func byCheck(service screeningconfig.Service, check string, want error) error {
	if refusal, ok := want.(Refusal); ok {
		refusal.Service = service.Identity(check)
		return refusal
	}
	return want
}

const chat = `{"model":"gpt-5.6-sol","messages":[{"role":"user","content":"Hello"}]}`

// Every service must allow a request. A no always refuses it, and where a service gives no answer
// that decides, its setting does.
func TestWhatAnAnswerDecides(t *testing.T) {
	client := testClient(t, true, webhooktest.Gateway{})
	elsewhere := service(t, says(`{"allowed":true}`))
	for _, tc := range []struct {
		name   string
		status int
		body   string
		// want is the error of a service with the default settings, and passes whether the request
		// goes on when the service may fail.
		want   error
		passes bool
	}{
		{"yes", 200, `{"allowed":true}`, nil, true},
		{"yes with another success", 202, `{"allowed":true,"reason":"fine","score":0.1}`, nil, true},
		{"no", 200, `{"allowed":false}`, Refusal{Answered: true}, false},
		{"no with a reason", 200, `{"allowed":false,"reason":"It names a customer."}`, Refusal{Answered: true, Reason: "It names a customer."}, false},
		{"no with a reason that is no text", 200, `{"allowed":false,"reason":{"code":7}}`, Refusal{Answered: true}, false},
		{"no as 403", 403, `{"allowed":false,"reason":"Blocked"}`, Refusal{Answered: true, Reason: "Blocked"}, false},
		{"no as 500", 500, `{"allowed":false}`, Refusal{Answered: true}, false},
		{"yes as 500", 500, `{"allowed":true}`, status("500"), true},
		{"yes after a redirect", 307, `{"allowed":true}`, status("307"), true},
		{"an error page", 502, `<html>Bad gateway</html>`, status("502"), true},
		{"a message that is too large for it", 413, strings.Repeat("x", 2*webhookclient.AnswerLimit), status("413"), true},
		{"nothing", 204, ``, noDecision, true},
		{"no boolean", 200, `{"allowed":"true"}`, noDecision, true},
		{"null", 200, `{"allowed":null}`, noDecision, true},
		{"another answer", 200, `{"verdict":true}`, noDecision, true},
		{"a bare boolean", 200, `true`, noDecision, true},
		{"an unfinished answer", 200, `{"allowed":true`, noDecision, true},
		{"a yes after a no", 200, `{"allowed":false,"reason":"Blocked","allowed":true}`, Refusal{Answered: true, Reason: "Blocked"}, false},
		{"a no after a yes", 200, `{"allowed":true,"allowed":false}`, Refusal{Answered: true}, false},
		{"a yes twice", 200, `{"allowed":true,"allowed":true}`, nil, true},
		{"a yes with more after it", 200, `{"allowed":true} {"allowed":true}`, noDecision, true},
		{"a no with more after it", 200, `{"allowed":false}x`, noDecision, true},
		{"an answer over the limit", 200, `{"allowed":true,"note":"` + strings.Repeat("x", webhookclient.AnswerLimit) + `"}`, noDecision, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			url := service(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Location", elsewhere)
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			})
			for onFailure, want := range map[string]error{"": tc.want, screeningconfig.FailureBlock: tc.want, screeningconfig.FailureAllow: tc.want} {
				if onFailure == screeningconfig.FailureAllow && tc.passes {
					want = nil
				}
				run, asked := &Run{}, screeningconfig.Service{URL: url, OnFailure: onFailure}
				err := ask(t.Context(), run, client, []screeningconfig.Service{asked}, testMessage(t, chat))
				if want = by(asked, want); err != want {
					t.Errorf("on failure %q: %#v, want %#v", onFailure, err, want)
				}
				metrics := processing.ScreeningMetrics{Calls: 1}
				if refusal, ok := tc.want.(Refusal); ok && !refusal.Answered {
					metrics.FailedCalls, metrics.LastFailure = 1, &processing.ScreeningFailure{Reason: processing.InvalidAnswer}
					if tc.want != noDecision {
						metrics.LastFailure = &processing.ScreeningFailure{Reason: webhookclient.FailedStatus, Status: tc.status}
					}
				}
				if got := run.Metrics(); !reflect.DeepEqual(got, &metrics) {
					t.Errorf("on failure %q: metrics %+v, want %+v", onFailure, got, metrics)
				}
			}
		})
	}
}

// A service that the gateway cannot reach is one that gives no answer, whether it is down, answers
// too late or has an address that the gateway does not call.
func TestServicesThatCannotBeReached(t *testing.T) {
	client := testClient(t, true, webhooktest.Gateway{})
	hosted := testClient(t, false, refusing{dial: fmt.Errorf("%w: localhost", webhookclient.ErrAddress)})
	closed := httptest.NewServer(http.NotFoundHandler())
	closed.Close()
	silent := service(t, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	started := service(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"allowed":`)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	aborted := service(t, func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
	for name, tc := range map[string]struct {
		client *webhookclient.Client
		url    string
		want   error
		reason string // in the record
	}{
		"down":                          {client, closed.URL, noWay, webhookclient.FailedConnection},
		"silent":                        {client, silent, noAnswer, webhookclient.FailedTimeout},
		"silent after it starts":        {client, started, noAnswer, webhookclient.FailedTimeout},
		"closes without an answer":      {client, aborted, noWay, webhookclient.FailedConnection},
		"plain HTTP outside a test":     {hosted, silent, noWay, webhookclient.FailedAddress},
		"an address inside the network": {hosted, "https://localhost:1/", noWay, webhookclient.FailedAddress},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			at := time.Now()
			services, run := []screeningconfig.Service{{URL: tc.url, TimeoutSeconds: new(1)}}, &Run{}
			if err := ask(t.Context(), run, tc.client, services, testMessage(t, chat)); err != by(services[0], tc.want) {
				t.Errorf("required: %#v", err)
			}
			if failure := run.Metrics().LastFailure; *failure != (processing.ScreeningFailure{Reason: tc.reason}) {
				t.Errorf("the record says %+v, want %s", failure, tc.reason)
			}
			if took := time.Since(at); took > 5*time.Second {
				t.Errorf("the question took %s", took)
			}
			services[0].OnFailure = screeningconfig.FailureAllow
			if err := ask(t.Context(), &Run{}, tc.client, services, testMessage(t, chat)); err != nil {
				t.Errorf("optional: %v", err)
			}
		})
	}
}

// All services get their question at the same time, and the first answer that decides against the
// request ends the others'.
func TestServicesAreAskedTogether(t *testing.T) {
	client := testClient(t, true, webhooktest.Gateway{})
	var waiting sync.WaitGroup
	waiting.Add(3)
	together := func(answer string) screeningconfig.Service {
		return screeningconfig.Service{URL: service(t, func(w http.ResponseWriter, _ *http.Request) {
			waiting.Done()
			waiting.Wait()
			io.WriteString(w, answer)
		})}
	}
	run := &Run{}
	if err := ask(t.Context(), run, client, []screeningconfig.Service{together(`{"allowed":true}`), together(`{"allowed":true}`), together(`{"allowed":true}`)}, testMessage(t, chat)); err != nil {
		t.Fatalf("three services allow the request: %v", err)
	}
	if metrics := run.Metrics(); metrics.Calls != 3 || metrics.FailedCalls != 0 {
		t.Fatalf("metrics %+v", metrics)
	}
	asked, ended := make(chan struct{}), make(chan struct{})
	slow := service(t, func(_ http.ResponseWriter, r *http.Request) { close(asked); <-r.Context().Done(); close(ended) })
	refuses := service(t, func(w http.ResponseWriter, _ *http.Request) { <-asked; io.WriteString(w, `{"allowed":false}`) })
	services := []screeningconfig.Service{{URL: slow, TimeoutSeconds: new(30)}, {URL: refuses}}
	if err := ask(t.Context(), &Run{}, client, services, testMessage(t, chat)); err != by(services[1], Refusal{Answered: true}) {
		t.Fatalf("a refusal waited for the other service: %#v", err)
	}
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("the other service's question did not end")
	}
}

// A caller that leaves or runs out of time ends the question, and no setting turns that into a yes.
func TestACallerEndsTheQuestion(t *testing.T) {
	client := testClient(t, true, webhooktest.Gateway{})
	asked := make(chan struct{}, 1)
	silent := service(t, func(_ http.ResponseWriter, r *http.Request) { asked <- struct{}{}; <-r.Context().Done() })
	services := []screeningconfig.Service{{URL: silent, OnFailure: screeningconfig.FailureAllow, TimeoutSeconds: new(30)}}
	leaving, leave := context.WithCancel(t.Context())
	go func() { <-asked; leave() }()
	if err := ask(leaving, &Run{}, client, services, testMessage(t, chat)); err != context.Canceled {
		t.Errorf("a caller that left: %v", err)
	}
	late, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := ask(late, &Run{}, client, services, testMessage(t, chat)); err != context.DeadlineExceeded {
		t.Errorf("a caller out of time: %v", err)
	}
}

// The gateway's own lack of room is no answer of the service, so it never lets a request pass.
func TestAGatewayWithoutRoomLetsNoRequestPass(t *testing.T) {
	plain, secured := service(t, says(`{"allowed":true}`)), httptest.NewTLSServer(says(`{"allowed":true}`))
	defer secured.Close()
	refusal := fmt.Errorf("%w: %w", webhookclient.ErrCapacity, errors.New("full"))
	for name, tc := range map[string]struct {
		gateway refusing
		url     string
	}{
		"for a connection": {refusing{dial: refusal}, plain},
		"on the network":   {refusing{send: refusal}, plain},
		"for a handshake":  {refusing{work: refusal}, secured.URL},
	} {
		run, services := &Run{}, []screeningconfig.Service{{URL: tc.url, OnFailure: screeningconfig.FailureAllow}}
		if err := ask(t.Context(), run, testClient(t, true, tc.gateway), services, testMessage(t, chat)); err != refusal {
			t.Errorf("no room %s: %v", name, err)
		}
		// A lack of room says nothing about the service, so the next pair may ask it.
		if err := ask(t.Context(), run, testClient(t, true, webhooktest.Gateway{}), []screeningconfig.Service{{URL: plain, OnFailure: screeningconfig.FailureAllow}}, testMessage(t, chat)); err != nil {
			t.Errorf("room again %s: %v", name, err)
		}
	}
}

// slowNetwork has room for a question only after a while.
type slowNetwork struct{ webhooktest.Gateway }

func (slowNetwork) Send(ctx context.Context, organization string, bytes int64, _ bool) error {
	if organization != "organization" || bytes < int64(len(chat)) {
		return fmt.Errorf("%d bytes for %q", bytes, organization)
	}
	select {
	case <-time.After(1200 * time.Millisecond):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Others can keep the network busy, so a service has its whole time from when its question leaves. A
// caller that does not wait as long ends it.
func TestAWaitForTheNetworkTakesNoTimeOfAService(t *testing.T) {
	client := testClient(t, true, slowNetwork{})
	services := []screeningconfig.Service{{URL: service(t, says(`{"allowed":true}`)), TimeoutSeconds: new(1)}}
	if err := ask(t.Context(), &Run{}, client, services, testMessage(t, chat)); err != nil {
		t.Errorf("a service that answers at once: %v", err)
	}
	late, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	run := &Run{}
	if err := ask(late, run, client, services, testMessage(t, chat)); err != context.DeadlineExceeded || run.Metrics() != nil {
		t.Errorf("a caller out of time: %v, %+v", err, run.Metrics())
	}
}

// Hashing and signing a large request for many services takes a processor for seconds, so others go
// first between the steps, and a caller that leaves ends the work.
func TestPreparingQuestionsLetsOthersGoFirst(t *testing.T) {
	const secret = "whsec_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	services := []screeningconfig.Service{
		{URL: "https://a.example/", SigningSecret: secret}, {URL: "https://b.example/", Content: screeningconfig.ContentNone}, {URL: "https://c.example/", SigningSecret: secret},
	}
	steps := 0
	questions, err := (&Run{}).Prepare(services, testMessage(t, chat), func() error { steps++; return nil })
	if err != nil || len(questions) != len(services) || steps != 2*len(services) {
		t.Fatalf("%d questions in %d steps: %v", len(questions), steps, err)
	}
	for last := range steps {
		left := errors.New("the caller left")
		step := 0
		questions, err := (&Run{}).Prepare(services, testMessage(t, chat), func() error {
			if step++; step > last {
				return left
			}
			return nil
		})
		if err != left || questions != nil || step != last+1 {
			t.Errorf("a caller that left after %d steps: %v after %d", last, err, step)
		}
	}
}

// A fallback asks a service again only when the service would get something else, so a service that
// is down holds a request once, and one that refused it is not asked to change its mind.
func TestAnswersLastForTheRequest(t *testing.T) {
	client := testClient(t, true, webhooktest.Gateway{})
	var calls atomic.Int32
	counted := func(answer string) string {
		return service(t, func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); io.WriteString(w, answer) })
	}
	other := `{"model":"gpt-5.6-sol","messages":[{"role":"user","content":"Hello [redacted]"}]}`
	for _, tc := range []struct {
		name    string
		service screeningconfig.Service
		want    error
		// calls are those for one body, and then for a second one.
		first, second int32
	}{
		{"yes", screeningconfig.Service{URL: counted(`{"allowed":true}`)}, nil, 1, 2},
		{"no", screeningconfig.Service{URL: counted(`{"allowed":false,"reason":"No."}`)}, Refusal{Answered: true, Reason: "No."}, 1, 2},
		{"no answer", screeningconfig.Service{URL: counted(``)}, noDecision, 1, 2},
		{"a service that gets no content", screeningconfig.Service{URL: counted(`{"allowed":true}`), Content: screeningconfig.ContentNone}, nil, 1, 1},
	} {
		calls.Store(0)
		run := &Run{}
		for range 3 {
			if err := ask(t.Context(), run, client, []screeningconfig.Service{tc.service}, testMessage(t, chat)); err != by(tc.service, tc.want) {
				t.Fatalf("%s: %#v, want %#v", tc.name, err, tc.want)
			}
		}
		if calls.Load() != tc.first {
			t.Errorf("%s: %d calls for one body", tc.name, calls.Load())
		}
		if err := ask(t.Context(), run, client, []screeningconfig.Service{tc.service}, testMessage(t, other)); err != by(tc.service, tc.want) {
			t.Fatalf("%s: %#v, want %#v", tc.name, err, tc.want)
		}
		if calls.Load() != tc.second || run.Metrics().Calls != uint32(tc.second) {
			t.Errorf("%s: %d calls for two bodies, metrics %+v", tc.name, calls.Load(), run.Metrics())
		}
		// The same URL with another setting is a check of its own.
		stricter := tc.service
		stricter.TimeoutSeconds = new(9)
		if err := ask(t.Context(), run, client, []screeningconfig.Service{stricter}, testMessage(t, other)); err != by(stricter, tc.want) || calls.Load() != tc.second+1 {
			t.Errorf("%s: another setting took the other check's answer: %v", tc.name, err)
		}
	}
	if (&Run{}).Metrics() != nil || (*Run)(nil).Metrics() != nil {
		t.Error("a request that asked nothing has metrics")
	}
}

// A service gets the facts of the record, and the request in one of three forms, over a message
// that it can verify.
func TestWhatAServiceGets(t *testing.T) {
	client := testClient(t, true, webhooktest.Gateway{})
	const (
		secret = "whsec_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
		// A rotation signs with the previous secret too, which writes 32 bytes of 0x10.
		previous = "whsec_EBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBA="
		image    = "iVBORw0KGgo="
	)
	body := `{"model":"gpt-5.6-sol","input":[{"role":"user","content":[{"type":"input_text","text":"What is this?"},{"type":"input_image","image_url":"data:image/png;base64,` + image + `"}]}],` +
		`"tools":[{"type":"mcp","server_label":"crm","server_url":"https://crm.example/mcp?token=secret","authorization":"secret"}]}`
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &fields); err != nil {
		t.Fatal(err)
	}
	folder := "folder"
	facts := Facts{RequestID: "request", OrganizationID: "organization", MemberFolderID: &folder, Interface: "responses", Model: "gpt-5.6-sol", Stream: true, ClientCountry: "DE"}
	for _, tc := range []struct {
		content       string
		holds, misses []string
	}{
		{"", []string{"What is this?", image}, nil},
		{screeningconfig.ContentAll, []string{"What is this?", image}, nil},
		{screeningconfig.ContentText, []string{"What is this?", "image/png"}, []string{image}},
		{screeningconfig.ContentNone, nil, []string{"What is this?", image, `"request":`}},
	} {
		t.Run("content "+tc.content, func(t *testing.T) {
			var got []byte
			url := service(t, func(w http.ResponseWriter, r *http.Request) {
				got, _ = io.ReadAll(r.Body)
				if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("User-Agent") != "stogas-gateway/test" || r.Header.Get("Authorization") != "Bearer gateway" || r.ContentLength != int64(len(got)) {
					t.Errorf("%s with headers %v for %d bytes", r.Method, r.Header, len(got))
				}
				id, at := r.Header.Get("Webhook-Id"), r.Header.Get("Webhook-Timestamp")
				var signatures []string
				for _, key := range [][]byte{make([]byte, 32), bytes.Repeat([]byte{0x10}, 32)} {
					mac := hmac.New(sha256.New, key)
					fmt.Fprintf(mac, "%s.%s.%s", id, at, got)
					signatures = append(signatures, "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)))
				}
				if want := strings.Join(signatures, " "); r.Header.Get("Webhook-Signature") != want || id == "" || r.Header.Get("Idempotency-Key") != id {
					t.Errorf("signature %q of %q, want %q", r.Header.Get("Webhook-Signature"), id, want)
				}
				io.WriteString(w, `{"allowed":true}`)
			})
			message, err := AboutRequest(facts, fields, true)
			if err != nil {
				t.Fatal(err)
			}
			if err := ask(t.Context(), &Run{}, client, []screeningconfig.Service{{URL: url, Content: tc.content, SigningSecret: secret, PreviousSigningSecret: previous, Headers: map[string]string{"authorization": "Bearer gateway"}}}, message); err != nil {
				t.Fatal(err)
			}
			var said Facts
			if err := json.Unmarshal(got, &said); err != nil {
				t.Fatalf("%v: %s", err, got)
			}
			want := facts
			want.SchemaVersion, want.Type, want.Metadata = 1, "request.screening", map[string]string{}
			if !reflect.DeepEqual(said, want) {
				t.Errorf("facts %+v, want %+v", said, want)
			}
			for _, text := range tc.holds {
				if !bytes.Contains(got, []byte(text)) {
					t.Errorf("misses %s: %s", text, got)
				}
			}
			for _, text := range append(tc.misses, "secret") {
				if bytes.Contains(got, []byte(text)) {
					t.Errorf("holds %s: %s", text, got)
				}
			}
		})
	}
	// The provider still gets what the services did not.
	if !bytes.Contains(fields["tools"], []byte("token=secret")) {
		t.Error("the message changed the request")
	}
}

var responses = []string{screeningconfig.CheckResponse}

// A check of a response gets the facts and the request of the check before the call, and the response, so
// that a service needs to remember nothing. The gateway lets go of the request before that, so the message
// holds a copy, of no more than what the services take.
func TestWhatAServiceGetsOfAResponse(t *testing.T) {
	const (
		image     = "iVBORw0KGgo="
		described = `"size":8,"sha512":"`
		body      = `{"model":"gpt-5.6-sol","input":[{"role":"user","content":[{"type":"input_text","text":"What is this?"},{"type":"input_image","image_url":"data:image/png;base64,` + image + `"},` +
			`{"type":"as_written","as_written":{"type":"search_result","rank":[2,1]}}]}],"tools":[{"type":"mcp","server_label":"crm","server_url":"https://crm.example/mcp?token=secret","authorization":"secret"}]}`
		reply = `{"id":"resp_1","output":[{"type":"image_generation_call","id":"ig_1","status":"completed","result":"` + image + `"},{"type":"message","content":[{"type":"output_text","text":"A dot."}]}]}`
	)
	folder := "folder"
	facts := Facts{RequestID: "request", OrganizationID: "organization", MemberFolderID: &folder, Interface: "responses", Model: "gpt-5.6-sol", Stream: true, Metadata: map[string]string{"case": "7"}}
	for _, tc := range []struct {
		name string
		// contents are those of the services, of which the first is asked, and checks is what the others check.
		contents      []string
		checks        []string
		files         bool
		holds, misses []string
	}{
		{"with its files", []string{""}, responses, true, []string{image}, []string{described}},
		{"without its files", []string{screeningconfig.ContentText}, responses, false, []string{described}, []string{image}},
		{"beside a service that takes more", []string{screeningconfig.ContentText, screeningconfig.ContentAll}, responses, true, []string{described}, []string{image}},
		// What a service gets that checks only the request takes no copy.
		{"beside a check of the request", []string{screeningconfig.ContentText, screeningconfig.ContentAll}, nil, false, []string{described}, []string{image}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var asked, answered struct {
				Facts
				Request, Response json.RawMessage
			}
			url := service(t, func(w http.ResponseWriter, r *http.Request) {
				got := &answered
				if asked.Type == "" {
					got = &asked
				}
				body, _ := io.ReadAll(r.Body)
				if err := json.Unmarshal(body, got); err != nil {
					t.Errorf("%v: %s", err, body)
				}
				io.WriteString(w, `{"allowed":true}`)
			})
			config := &screeningconfig.Config{Services: []screeningconfig.Service{{URL: url, Content: tc.contents[0], Checks: []string{screeningconfig.CheckRequest, screeningconfig.CheckResponse}}}}
			for _, content := range tc.contents[1:] {
				config.Services = append(config.Services, screeningconfig.Service{URL: service(t, says(`{"allowed":true}`)), Content: content, Checks: tc.checks})
			}
			var fields map[string]json.RawMessage
			held := []byte(body)
			if err := json.Unmarshal(held, &fields); err != nil {
				t.Fatal(err)
			}
			client, run := testClient(t, true, webhooktest.Gateway{}), &Run{}
			message, err := AboutRequest(facts, fields, true)
			if err != nil {
				t.Fatal(err)
			}
			if err := ask(t.Context(), run, client, config.Services, message); err != nil {
				t.Fatal(err)
			}
			kept, err := KeepRequest(config, fields, true)
			if err != nil {
				t.Fatal(err)
			}
			if kept.Files() != tc.files || kept.Bytes() < len(asked.Request) || (len(tc.contents) == 1 || !tc.files) && kept.Bytes() != len(asked.Request) {
				t.Errorf("a copy of %d bytes with files %t, of a request with %d", kept.Bytes(), kept.Files(), len(asked.Request))
			}
			for _, value := range fields {
				clear(value)
			}
			if message, err = AboutResponse(facts, kept, []byte(reply)); err != nil {
				t.Fatal(err)
			}
			if err := ask(t.Context(), run, client, config.Services, message); err != nil {
				t.Fatal(err)
			}
			if want := uint32(1 + len(tc.contents)); run.Metrics().Calls != want {
				t.Errorf("%d calls, want %d", run.Metrics().Calls, want)
			}
			want := facts
			want.SchemaVersion, want.Type = 1, "request.screening"
			if !reflect.DeepEqual(asked.Facts, want) || asked.Response != nil {
				t.Errorf("the check of the request got %+v with the response %s", asked.Facts, asked.Response)
			}
			if want.Type = "response.screening"; !reflect.DeepEqual(answered.Facts, want) || string(answered.Request) != string(asked.Request) {
				t.Errorf("the check of the response got %+v with the request %s, want %s", answered.Facts, answered.Request, asked.Request)
			}
			for part, text := range map[string]string{"request": string(answered.Request), "response": string(answered.Response)} {
				for _, held := range tc.holds {
					if !strings.Contains(text, held) {
						t.Errorf("the %s misses %s: %s", part, held, text)
					}
				}
				for _, missed := range append([]string{"secret", "as_written"}, tc.misses...) {
					if strings.Contains(text, missed) {
						t.Errorf("the %s holds %s: %s", part, missed, text)
					}
				}
			}
			if !strings.Contains(string(answered.Request), `{"type":"search_result","rank":[2,1]}`) || !strings.Contains(string(answered.Response), `"A dot."`) {
				t.Errorf("the message lost a part: %s %s", answered.Request, answered.Response)
			}
		})
	}
	if kept, err := KeepRequest(&screeningconfig.Config{Services: []screeningconfig.Service{{URL: "https://a.example/"}}}, nil, true); kept != nil || kept.Bytes() != 0 || err != nil {
		t.Errorf("a request whose response nothing checks is copied: %+v, %v", kept, err)
	}
}

// onceSent is a gateway that sends one question and then refuses with an error.
type onceSent struct {
	webhooktest.Gateway
	sent   atomic.Int32
	refuse error
}

func (g *onceSent) Send(context.Context, string, int64, bool) error {
	if g.sent.Add(1) == 1 {
		return nil
	}
	return g.refuse
}

// A response is paid for when its services are asked about it, so one that gives no answer is asked once more
// within its time. A request that fails costs nothing, so its caller sends it again.
func TestAServiceWithoutAnAnswerIsAskedAgainAboutAResponse(t *testing.T) {
	full := fmt.Errorf("%w: %w", webhookclient.ErrCapacity, errors.New("full"))
	for _, tc := range []struct {
		name string
		// answers are what the service says in turn. It says nothing after them until its caller leaves.
		answers []string
		allows  bool
		gateway webhookclient.Gateway
		// request and response are the results of each check, and calls how often the service was asked about
		// the response.
		request, response error
		calls             int32
	}{
		{"an answer at once", []string{`{"allowed":true}`}, false, nil, nil, nil, 1},
		{"a no at once", []string{`{"allowed":false,"reason":"No."}`}, false, nil, Refusal{Answered: true, Reason: "No."}, Refusal{Answered: true, Reason: "No."}, 1},
		{"a yes at the second try", []string{``, `{"allowed":true}`}, false, nil, noDecision, nil, 2},
		{"a no at the second try", []string{``, `{"allowed":false}`}, true, nil, nil, Refusal{Answered: true}, 2},
		{"no answer twice", []string{``, ``, `{"allowed":true}`}, false, nil, noDecision, noDecision, 2},
		{"no answer twice from a service that may fail", []string{``, ``, `{"allowed":false}`}, true, nil, nil, nil, 2},
		{"a second try that takes too long", []string{``}, false, nil, noDecision, noAnswer, 2},
		{"no room for the second try", []string{``, `{"allowed":true}`}, true, &onceSent{refuse: full}, nil, full, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for check, want := range map[string]error{screeningconfig.CheckRequest: tc.request, screeningconfig.CheckResponse: tc.response} {
				var calls atomic.Int32
				var ids sync.Map
				asked := screeningconfig.Service{TimeoutSeconds: new(1), Checks: []string{check}, URL: service(t, func(w http.ResponseWriter, r *http.Request) {
					call := calls.Add(1)
					ids.Store(r.Header.Get("Idempotency-Key"), true)
					if int(call) > len(tc.answers) {
						<-r.Context().Done()
						return
					}
					io.WriteString(w, tc.answers[call-1])
				})}
				if tc.allows {
					asked.OnFailure = screeningconfig.FailureAllow
				}
				gateway := tc.gateway
				if once, ok := gateway.(*onceSent); ok {
					gateway = &onceSent{refuse: once.refuse}
				} else {
					gateway = webhooktest.Gateway{}
				}
				message := testMessage(t, chat)
				if check == screeningconfig.CheckResponse {
					var err error
					if message, err = AboutResponse(Facts{}, &Request{all: []byte(chat)}, []byte(`{"id":"1"}`)); err != nil {
						t.Fatal(err)
					}
				}
				run, start := &Run{}, time.Now()
				if err := ask(t.Context(), run, testClient(t, true, gateway), []screeningconfig.Service{asked}, message); err != byCheck(asked, check, want) {
					t.Errorf("the check of a %s: %#v, want %#v", check, err, want)
				}
				if spent := time.Since(start); spent > 2*time.Second || calls.Load() > 1 && spent < secondTry {
					t.Errorf("%d tries took %s", calls.Load(), spent)
				}
				wantCalls := tc.calls
				if check == screeningconfig.CheckRequest {
					wantCalls = 1
				}
				if calls.Load() != wantCalls {
					t.Errorf("the check of a %s asked %d times, want %d", check, calls.Load(), wantCalls)
				}
				// Both tries are one question, whose key lets the service tell them from two.
				keys := 0
				ids.Range(func(any, any) bool { keys++; return true })
				if run.Metrics().Calls != 1 || keys != 1 {
					t.Errorf("%d calls with %d keys", run.Metrics().Calls, keys)
				}
			}
		})
	}
}

// busyNetwork notes which questions it may refuse.
type busyNetwork struct {
	webhooktest.Gateway
	refusable []bool
}

func (g *busyNetwork) Send(ctx context.Context, organization string, bytes int64, refusable bool) error {
	g.refusable = append(g.refusable, refusable)
	return g.Gateway.Send(ctx, organization, bytes, refusable)
}

// A busy gateway may refuse a request before its provider gets it. A response costs as much however its
// check ends, so the questions about it wait.
func TestAGatewayRefusesNoQuestionAboutAResponse(t *testing.T) {
	about := func(message *Message, err error) *Message {
		if err != nil {
			t.Fatal(err)
		}
		return message
	}
	for _, tc := range []struct {
		name    string
		message *Message
		answers []string
		want    []bool
	}{
		{"a request", testMessage(t, chat), []string{`{"allowed":true}`}, []bool{true}},
		{"a response", about(AboutResponse(Facts{}, &Request{all: []byte(chat)}, []byte(`{}`))), []string{`{"allowed":true}`}, []bool{false}},
		{"a response at the second try", about(AboutResponse(Facts{}, &Request{all: []byte(chat)}, []byte(`{}`))), []string{``, `{"allowed":true}`}, []bool{false, false}},
		{"a part of a response", about(AboutPart(Facts{}, []byte(`{}`))), []string{`{"allowed":true}`}, []bool{false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			services := []screeningconfig.Service{{Checks: []string{tc.message.check}, URL: service(t, func(w http.ResponseWriter, _ *http.Request) {
				io.WriteString(w, tc.answers[calls.Add(1)-1])
			})}}
			network := &busyNetwork{}
			if err := ask(t.Context(), &Run{}, testClient(t, true, network), services, tc.message); err != nil || !slices.Equal(network.refusable, tc.want) {
				t.Errorf("%v with %v instead of %v", err, network.refusable, tc.want)
			}
		})
	}
}

// A caller that leaves between the two tries ends the question.
func TestACallerEndsTheWaitForTheSecondTry(t *testing.T) {
	leaving, leave := context.WithCancel(t.Context())
	defer leave()
	var calls atomic.Int32
	services := []screeningconfig.Service{{Checks: responses, URL: service(t, func(http.ResponseWriter, *http.Request) {
		calls.Add(1)
		time.AfterFunc(secondTry/5, leave)
	})}}
	message, err := AboutResponse(Facts{}, &Request{all: []byte(chat)}, []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := ask(leaving, &Run{}, testClient(t, true, webhooktest.Gateway{}), services, message); err != context.Canceled || calls.Load() != 1 {
		t.Errorf("a caller that left: %v after %d tries", err, calls.Load())
	}
}

// Another service's answer can end a question whose message is still to be sent. The gateway reuses the
// request's memory then, so nothing may read it.
func TestNothingReadsTheRequestOnceTheQuestionEnds(t *testing.T) {
	source, parts := &source{}, [][]byte{[]byte(`{"a":`), []byte(`1}`)}
	sending, chunk := source.body(parts), make([]byte, 3)
	if n, err := sending.Read(chunk); n != 3 || err != nil {
		t.Fatalf("a question under way read %d bytes: %v", n, err)
	}
	source.stop()
	for name, body := range map[string]io.Reader{"a message half sent": sending, "a message sent again": source.body(parts)} {
		if n, err := body.Read(chunk); n != 0 || err == nil || err == io.EOF {
			t.Errorf("%s read %d bytes: %v", name, n, err)
		}
	}
	// The race detector checks the same of whole questions.
	client := testClient(t, true, webhooktest.Gateway{})
	refuses := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// It answers before it has read the message.
		io.ReadFull(r.Body, make([]byte, 16))
		io.WriteString(w, `{"allowed":false}`)
	}))
	defer refuses.Close()
	// A server sees that its caller left only once it has read the message, so this one needs a signal.
	done := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		io.ReadFull(r.Body, make([]byte, 16))
		<-done
	}))
	defer slow.Close()
	defer close(done)
	for range 20 {
		text := bytes.Repeat([]byte("x"), 4<<20)
		text[0], text[len(text)-1] = '"', '"'
		message, err := AboutRequest(Facts{}, map[string]json.RawMessage{"input": text}, true)
		if err != nil {
			t.Fatal(err)
		}
		services := []screeningconfig.Service{{URL: refuses.URL}, {URL: slow.URL}, {URL: slow.URL + "/signed", SigningSecret: "whsec_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}
		if err := ask(t.Context(), &Run{}, client, services, message); err != by(services[0], Refusal{Answered: true}) {
			t.Fatal(err)
		}
		clear(text)
	}
}

// What a service says goes into an error message of the gateway, on one line and within bounds.
func TestReasonsStayOnOneLine(t *testing.T) {
	for reason, want := range map[string]string{
		"It names a customer.":          "It names a customer.",
		"  two\r\n\tlines\u0000 ":       "two lines",
		"":                              "",
		" \n ":                          "",
		strings.Repeat("a", 500):        strings.Repeat("a", 500),
		strings.Repeat("a", 501):        strings.Repeat("a", 497) + "…",
		strings.Repeat("a", 496) + "日本": strings.Repeat("a", 496) + "…",
	} {
		got := cleanReason(reason)
		if got != want || len(got) > maxReasonBytes || !utf8.ValidString(got) {
			t.Errorf("%.40q: %.40q of %d bytes, want %.40q", reason, got, len(got), want)
		}
	}
}
