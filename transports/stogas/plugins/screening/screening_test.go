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
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/maximhq/bifrost/transports/stogas/plugins/screening/screeningconfig"
	"github.com/maximhq/bifrost/transports/stogas/plugins/webhook/webhookclient"
)

// lease counts the connection memory of a test's client.
type lease struct {
	spent, budget *atomic.Int64
	held          int64
}

func (l *lease) Grow(n int) bool {
	if l.spent.Add(int64(n)) > l.budget.Load() {
		l.spent.Add(-int64(n))
		return false
	}
	l.held += int64(n)
	return true
}
func (l *lease) Release() { l.spent.Add(-l.held); l.held = 0 }

func testClient(t *testing.T, local bool) (*webhookclient.Client, *atomic.Int64) {
	t.Helper()
	spent, budget := new(atomic.Int64), new(atomic.Int64)
	budget.Store(64 << 20)
	client := webhookclient.New(webhookclient.Options{Local: local, UserAgent: "stogas-gateway/test", NewLease: func() webhookclient.Lease { return &lease{spent: spent, budget: budget} }})
	t.Cleanup(client.Close)
	return client, budget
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
	message, err := NewMessage(Facts{RequestID: "request", Model: "gpt-5.6-sol"}, fields, false)
	if err != nil {
		t.Fatal(err)
	}
	return message
}

const chat = `{"model":"gpt-5.6-sol","messages":[{"role":"user","content":"Hello"}]}`

// Every service must allow a request. A no always refuses it, and where a service gives no answer
// that decides, its setting does.
func TestWhatAnAnswerDecides(t *testing.T) {
	client, _ := testClient(t, true)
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
		{"no", 200, `{"allowed":false}`, Refusal{}, false},
		{"no with a reason", 200, `{"allowed":false,"reason":"It names a customer."}`, Refusal{"It names a customer."}, false},
		{"no with a reason that is no text", 200, `{"allowed":false,"reason":{"code":7}}`, Refusal{}, false},
		{"no as 403", 403, `{"allowed":false,"reason":"Blocked"}`, Refusal{"Blocked"}, false},
		{"no as 500", 500, `{"allowed":false}`, Refusal{}, false},
		{"yes as 500", 500, `{"allowed":true}`, ErrUnavailable, true},
		{"yes after a redirect", 307, `{"allowed":true}`, ErrUnavailable, true},
		{"an error page", 502, `<html>Bad gateway</html>`, ErrUnavailable, true},
		{"nothing", 204, ``, ErrUnavailable, true},
		{"no boolean", 200, `{"allowed":"true"}`, ErrUnavailable, true},
		{"null", 200, `{"allowed":null}`, ErrUnavailable, true},
		{"another answer", 200, `{"verdict":true}`, ErrUnavailable, true},
		{"a bare boolean", 200, `true`, ErrUnavailable, true},
		{"an unfinished answer", 200, `{"allowed":true`, ErrUnavailable, true},
		{"an answer over the limit", 200, `{"allowed":true,"note":"` + strings.Repeat("x", webhookclient.AnswerLimit) + `"}`, ErrUnavailable, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			url := service(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Location", elsewhere)
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			})
			for onFailure, want := range map[string]error{"": tc.want, screeningconfig.FailureRefuse: tc.want, screeningconfig.FailureAllow: tc.want} {
				if onFailure == screeningconfig.FailureAllow && tc.passes {
					want = nil
				}
				run := &Run{}
				err := run.Ask(t.Context(), client, []screeningconfig.Service{{URL: url, OnFailure: onFailure}}, testMessage(t, chat))
				if err != want {
					t.Errorf("on failure %q: %v, want %v", onFailure, err, want)
				}
				unanswered := uint32(0)
				if tc.want == ErrUnavailable {
					unanswered = 1
				}
				if metrics := run.Metrics(); metrics == nil || metrics.Asked != 1 || metrics.Unanswered != unanswered || metrics.DurationUS == 0 {
					t.Errorf("on failure %q: metrics %+v", onFailure, metrics)
				}
			}
		})
	}
}

// A service that the gateway cannot reach is one that gives no answer, whether it is down, answers
// too late or has an address that the gateway does not call.
func TestServicesThatCannotBeReached(t *testing.T) {
	client, _ := testClient(t, true)
	hosted, _ := testClient(t, false)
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
		client  *webhookclient.Client
		url     string
		failure string
	}{
		"down":                          {client, closed.URL, webhookclient.FailureConnection},
		"silent":                        {client, silent, webhookclient.FailureTimeout},
		"silent after it starts":        {client, started, webhookclient.FailureTimeout},
		"closes without an answer":      {client, aborted, webhookclient.FailureConnection},
		"plain HTTP outside a test":     {hosted, silent, webhookclient.FailureAddress},
		"an address inside the network": {hosted, "https://localhost:1/", webhookclient.FailureAddress},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			at := time.Now()
			services := []screeningconfig.Service{{URL: tc.url, TimeoutSeconds: new(1)}}
			if err := (&Run{}).Ask(t.Context(), tc.client, services, testMessage(t, chat)); err != ErrUnavailable {
				t.Errorf("required: %v", err)
			}
			if took := time.Since(at); took > 5*time.Second {
				t.Errorf("the question took %s", took)
			}
			services[0].OnFailure = screeningconfig.FailureAllow
			if err := (&Run{}).Ask(t.Context(), tc.client, services, testMessage(t, chat)); err != nil {
				t.Errorf("optional: %v", err)
			}
			results, err := Test(t.Context(), tc.client, services, Facts{}, []byte(chat))
			if want := []TestResult{{Error: tc.failure}}; err != nil || !reflect.DeepEqual(results, want) {
				t.Errorf("a test says %+v, %v, want %+v", results, err, want)
			}
		})
	}
}

// All services get their question at the same time, and the first answer that decides against the
// request ends the others'.
func TestServicesAreAskedTogether(t *testing.T) {
	client, _ := testClient(t, true)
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
	if err := run.Ask(t.Context(), client, []screeningconfig.Service{together(`{"allowed":true}`), together(`{"allowed":true}`), together(`{"allowed":true}`)}, testMessage(t, chat)); err != nil {
		t.Fatalf("three services allow the request: %v", err)
	}
	if metrics := run.Metrics(); metrics.Asked != 3 || metrics.Unanswered != 0 {
		t.Fatalf("metrics %+v", metrics)
	}
	asked, ended := make(chan struct{}), make(chan struct{})
	slow := service(t, func(_ http.ResponseWriter, r *http.Request) { close(asked); <-r.Context().Done(); close(ended) })
	refuses := service(t, func(w http.ResponseWriter, _ *http.Request) { <-asked; io.WriteString(w, `{"allowed":false}`) })
	err := (&Run{}).Ask(t.Context(), client, []screeningconfig.Service{{URL: slow, TimeoutSeconds: new(30)}, {URL: refuses}}, testMessage(t, chat))
	if !errors.As(err, &Refusal{}) {
		t.Fatalf("a refusal waited for the other service: %v", err)
	}
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("the other service's question did not end")
	}
}

// A caller that leaves or runs out of time ends the question, and no setting turns that into a yes.
func TestACallerEndsTheQuestion(t *testing.T) {
	client, _ := testClient(t, true)
	asked := make(chan struct{}, 1)
	silent := service(t, func(_ http.ResponseWriter, r *http.Request) { asked <- struct{}{}; <-r.Context().Done() })
	services := []screeningconfig.Service{{URL: silent, OnFailure: screeningconfig.FailureAllow, TimeoutSeconds: new(30)}}
	leaving, leave := context.WithCancel(t.Context())
	go func() { <-asked; leave() }()
	if err := (&Run{}).Ask(leaving, client, services, testMessage(t, chat)); err != context.Canceled {
		t.Errorf("a caller that left: %v", err)
	}
	late, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := (&Run{}).Ask(late, client, services, testMessage(t, chat)); err != context.DeadlineExceeded {
		t.Errorf("a caller out of time: %v", err)
	}
}

// The gateway's own lack of memory is no answer of the service, so it never lets a request pass.
func TestQuestionsNeedMemory(t *testing.T) {
	client, budget := testClient(t, true)
	budget.Store(webhookclient.ConnectionBytes - 1)
	services := []screeningconfig.Service{{URL: service(t, says(`{"allowed":true}`)), OnFailure: screeningconfig.FailureAllow}}
	if err := (&Run{}).Ask(t.Context(), client, services, testMessage(t, chat)); err != webhookclient.ErrMemory {
		t.Errorf("a question without memory: %v", err)
	}
	if _, err := Test(t.Context(), client, services, Facts{}, []byte(chat)); !errors.Is(err, webhookclient.ErrMemory) {
		t.Errorf("a test without memory: %v", err)
	}
}

// A fallback asks a service again only when the service would get something else, so a service that
// is down holds a request once, and one that refused it is not asked to change its mind.
func TestAnswersLastForTheRequest(t *testing.T) {
	client, _ := testClient(t, true)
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
		{"no", screeningconfig.Service{URL: counted(`{"allowed":false,"reason":"No."}`)}, Refusal{"No."}, 1, 2},
		{"no answer", screeningconfig.Service{URL: counted(``)}, ErrUnavailable, 1, 2},
		{"a service that gets no content", screeningconfig.Service{URL: counted(`{"allowed":true}`), Content: screeningconfig.ContentNone}, nil, 1, 1},
	} {
		calls.Store(0)
		run := &Run{}
		for range 3 {
			if err := run.Ask(t.Context(), client, []screeningconfig.Service{tc.service}, testMessage(t, chat)); err != tc.want {
				t.Fatalf("%s: %v, want %v", tc.name, err, tc.want)
			}
		}
		if calls.Load() != tc.first {
			t.Errorf("%s: %d calls for one body", tc.name, calls.Load())
		}
		if err := run.Ask(t.Context(), client, []screeningconfig.Service{tc.service}, testMessage(t, other)); err != tc.want {
			t.Fatalf("%s: %v, want %v", tc.name, err, tc.want)
		}
		if calls.Load() != tc.second || run.Metrics().Asked != uint32(tc.second) {
			t.Errorf("%s: %d calls for two bodies, metrics %+v", tc.name, calls.Load(), run.Metrics())
		}
		// The same URL with another setting is a check of its own.
		stricter := tc.service
		stricter.TimeoutSeconds = new(9)
		if err := run.Ask(t.Context(), client, []screeningconfig.Service{stricter}, testMessage(t, other)); err != tc.want || calls.Load() != tc.second+1 {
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
	client, _ := testClient(t, true)
	const (
		secret = "whsec_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
		image  = "iVBORw0KGgo="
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
				mac := hmac.New(sha256.New, make([]byte, 32))
				fmt.Fprintf(mac, "%s.%s.%s", id, at, got)
				if want := "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil)); r.Header.Get("Webhook-Signature") != want || id == "" || r.Header.Get("Idempotency-Key") != id {
					t.Errorf("signature %q of %q, want %q", r.Header.Get("Webhook-Signature"), id, want)
				}
				io.WriteString(w, `{"allowed":true}`)
			})
			message, err := NewMessage(facts, fields, true)
			if err != nil {
				t.Fatal(err)
			}
			if err := (&Run{}).Ask(t.Context(), client, []screeningconfig.Service{{URL: url, Content: tc.content, SigningSecret: secret, Headers: map[string]string{"authorization": "Bearer gateway"}}}, message); err != nil {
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

// Another service's answer can end a question whose message is still to be signed or sent. The
// gateway reuses the request's memory then, so nothing may read it.
func TestNothingReadsTheRequestOnceTheQuestionEnds(t *testing.T) {
	source, parts := &source{}, [][]byte{[]byte(`{"a":`), []byte(`1}`)}
	sending, chunk := source.body(parts), make([]byte, 3)
	if n, err := sending.Read(chunk); n != 3 || err != nil || source.sign([][]byte{{1}}, "id", parts) == nil {
		t.Fatalf("a question under way read %d bytes: %v", n, err)
	}
	source.stop()
	for name, body := range map[string]io.Reader{"a message half sent": sending, "a message sent again": source.body(parts)} {
		if n, err := body.Read(chunk); n != 0 || err == nil || err == io.EOF {
			t.Errorf("%s read %d bytes: %v", name, n, err)
		}
	}
	if source.sign([][]byte{{1}}, "id", parts) != nil {
		t.Error("a question that ended was signed")
	}
	// The race detector checks the same of whole questions.
	client, _ := testClient(t, true)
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
		message, err := NewMessage(Facts{}, map[string]json.RawMessage{"input": text}, true)
		if err != nil {
			t.Fatal(err)
		}
		services := []screeningconfig.Service{{URL: refuses.URL}, {URL: slow.URL}, {URL: slow.URL + "/signed", SigningSecret: "whsec_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}
		if err := (&Run{}).Ask(t.Context(), client, services, message); !errors.As(err, &Refusal{}) {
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

// A test asks every service, marks its question as a test, and says what each did in their order.
func TestATestReportsEveryService(t *testing.T) {
	client, _ := testClient(t, true)
	marked := func(answer string, status int) screeningconfig.Service {
		return screeningconfig.Service{URL: service(t, func(w http.ResponseWriter, r *http.Request) {
			var message struct {
				Test    bool            `json:"test"`
				Request json.RawMessage `json:"request"`
			}
			if json.NewDecoder(r.Body).Decode(&message) != nil || !message.Test || string(message.Request) != `{"messages":[{"role":"user","content":"Hello"}],"model":"gpt-5.6-sol"}` {
				t.Errorf("a test sent %+v", message)
			}
			w.WriteHeader(status)
			io.WriteString(w, answer)
		})}
	}
	results, err := Test(t.Context(), client, []screeningconfig.Service{
		marked(`{"allowed":true}`, 200), marked(`{"allowed":false,"reason":"No tests."}`, 200), marked(`{"ok":true}`, 200), marked(`{"error":"key"}`, 401),
	}, Facts{Model: "stogas-test"}, []byte(chat))
	if want := []TestResult{{Status: 200, Allowed: new(true)}, {Status: 200, Allowed: new(false)}, {Status: 200}, {Status: 401}}; err != nil || !reflect.DeepEqual(results, want) {
		t.Fatalf("results %+v, %v", results, err)
	}
}
