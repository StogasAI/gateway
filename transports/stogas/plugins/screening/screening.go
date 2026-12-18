// Package screening asks services outside the gateway whether a request may go to a provider.
package screening

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/maximhq/bifrost/transports/stogas/inputfiles"
	"github.com/maximhq/bifrost/transports/stogas/plugins"
	"github.com/maximhq/bifrost/transports/stogas/plugins/screening/screeningconfig"
	"github.com/maximhq/bifrost/transports/stogas/plugins/webhook"
	"github.com/maximhq/bifrost/transports/stogas/plugins/webhook/webhookclient"
)

const (
	// SchemaVersion and messageType name what a service gets, so that it can tell this message from
	// another that a later release may send.
	SchemaVersion uint8 = 1
	messageType         = "request.screening"
	// maxReasonBytes bounds what a service tells the caller, which an error message holds.
	maxReasonBytes = 500
)

// ErrUnavailable is a service that must allow a request and gave no answer.
var ErrUnavailable = errors.New("a screening service gave no answer")

// Refusal is a service's no. Reason is what it tells the caller, or empty.
type Refusal struct{ Reason string }

func (r Refusal) Error() string { return "a screening service refused the request" }

// Facts are what every service gets about a request, with the names and values of its request
// record. Model is the catalog's ID of the model that the request goes to.
type Facts struct {
	SchemaVersion      uint8             `json:"schema_version"`
	Type               string            `json:"type"`
	Test               bool              `json:"test,omitempty"`
	RequestID          string            `json:"request_id"`
	CreatedAt          string            `json:"created_at"`
	OrganizationID     string            `json:"organization_id"`
	APIKeyID           string            `json:"api_key_id"`
	MemberFolderID     *string           `json:"member_folder_id"`
	MemberID           string            `json:"member_id"`
	Authentication     string            `json:"authentication"`
	WorkloadIdentityID string            `json:"workload_identity_id"`
	Interface          string            `json:"interface"`
	Model              string            `json:"model"`
	Stream             bool              `json:"stream"`
	SessionID          string            `json:"session_id"`
	TraceID            string            `json:"trace_id"`
	Metadata           map[string]string `json:"metadata"`
	AppTitle           string            `json:"app_title"`
	AppURL             string            `json:"app_url"`
	AgentID            string            `json:"agent_id"`
	ParentAgentID      string            `json:"parent_agent_id"`
	AgentName          string            `json:"agent_name"`
	Transport          string            `json:"transport"`
	KeyExchange        string            `json:"key_exchange"`
	ClientCountry      string            `json:"client_country"`
}

// Message is what the services of one request get: its facts and its processed body, a Chat
// Completions or a Responses request. The body is borrowed until the question ends.
type Message struct {
	facts     []byte
	body      map[string]json.RawMessage
	responses bool
	// payloads holds the message for each kind of content that a service takes.
	payloads map[string]payload
}

// payload is a message as one kind of service gets it: parts that follow each other, and the hash
// of them all.
type payload struct {
	parts [][]byte
	hash  [32]byte
	size  int64
}

func NewMessage(facts Facts, body map[string]json.RawMessage, responses bool) (*Message, error) {
	facts.SchemaVersion, facts.Type = SchemaVersion, messageType
	if facts.Metadata == nil {
		facts.Metadata = map[string]string{}
	}
	encoded, err := json.Marshal(facts)
	if err != nil {
		return nil, err
	}
	body = maps.Clone(body)
	if responses {
		webhookclient.OmitToolCredentials(body)
	}
	return &Message{facts: encoded, body: body, responses: responses, payloads: map[string]payload{}}, nil
}

// payload returns the message as a service gets it.
func (m *Message) payload(service screeningconfig.Service) (payload, error) {
	content, files := service.SendsContent()
	kind := screeningconfig.ContentNone
	switch {
	case content && files:
		kind = screeningconfig.ContentAll
	case content:
		kind = screeningconfig.ContentText
	}
	if known, ok := m.payloads[kind]; ok {
		return known, nil
	}
	parts := [][]byte{m.facts}
	if content {
		body := m.body
		if !files {
			var err error
			if body, err = inputfiles.Describe(body, m.responses); err != nil {
				return payload{}, err
			}
		}
		parts = [][]byte{m.facts[:len(m.facts)-1], []byte(`,"request":{`)}
		// Sorted names make one request one message.
		for i, name := range slices.Sorted(maps.Keys(body)) {
			quoted, err := json.Marshal(name)
			if err != nil {
				return payload{}, err
			}
			if i > 0 {
				quoted = append([]byte{','}, quoted...)
			}
			parts = append(parts, append(quoted, ':'), body[name])
		}
		parts = append(parts, []byte(`}}`))
	}
	built, hash := payload{parts: parts}, sha256.New()
	for _, part := range parts {
		hash.Write(part)
		built.size += int64(len(part))
	}
	hash.Sum(built.hash[:0])
	m.payloads[kind] = built
	return built, nil
}

// answer is what a service said. One that is not decided said nothing that the gateway can use.
type answer struct {
	decided, allowed bool
	reason           string
}

// verdict is what the answer means for the request.
func (a answer) verdict(service screeningconfig.Service) error {
	switch {
	case a.decided && !a.allowed:
		return Refusal{Reason: a.reason}
	case !a.decided && !service.AllowsFailure():
		return ErrUnavailable
	}
	return nil
}

// Run asks the services of one request, for each pair that it may go to. It keeps every answer, so
// that a fallback asks a service again only when the service would get something else.
type Run struct {
	answers           map[questionKey]answer
	asked, unanswered uint32
	took              time.Duration
}

// questionKey names a question: the service with its settings, and all that it gets.
type questionKey struct{ service, message [32]byte }

// Metrics is nil for a request that asked no service.
func (r *Run) Metrics() *plugins.ScreeningMetrics {
	if r == nil || r.asked == 0 {
		return nil
	}
	return &plugins.ScreeningMetrics{Asked: r.asked, Unanswered: r.unanswered, DurationUS: plugins.Microseconds(r.took)}
}

// Ask asks every service at once and returns nil when all of them allow the request. The first
// answer that decides against it ends the question. A refusal is a Refusal, and a service that must
// allow the request and gives no answer is ErrUnavailable. When ctx ends first, the error is the
// context's. webhookclient.ErrMemory is the gateway's own lack of memory, which lets no request
// pass unchecked.
func (r *Run) Ask(ctx context.Context, client *webhookclient.Client, services []screeningconfig.Service, message *Message) error {
	if len(services) == 0 {
		return nil
	}
	started := time.Now()
	defer func() { r.took += time.Since(started) }()
	type question struct {
		service screeningconfig.Service
		payload payload
		key     questionKey
	}
	var questions []question
	for _, service := range services {
		payload, err := message.payload(service)
		if err != nil {
			return err
		}
		q := question{service: service, payload: payload, key: questionKey{service.Identity(), payload.hash}}
		known, asked := r.answers[q.key]
		if !asked {
			questions = append(questions, q)
		} else if err := known.verdict(service); err != nil {
			return err
		}
	}
	if len(questions) == 0 {
		return nil
	}
	asking, cancel := context.WithCancel(ctx)
	defer cancel()
	source := &source{}
	defer source.stop()
	type result struct {
		question
		answer
		err error
	}
	results := make(chan result, len(questions))
	for _, q := range questions {
		go func() {
			call, err := ask(asking, client, q.service, source, q.payload)
			results <- result{q, call.answer, err}
		}()
	}
	r.asked += uint32(len(questions))
	if r.answers == nil {
		r.answers = map[questionKey]answer{}
	}
	for range questions {
		got := <-results
		if err := ctx.Err(); err != nil {
			return err
		}
		if got.err != nil {
			return got.err
		}
		r.answers[got.key] = got.answer
		if !got.decided {
			r.unanswered++
		}
		if err := got.verdict(got.service); err != nil {
			return err
		}
	}
	return nil
}

// call is one question's outcome: the status that the service sent and its answer, or why it sent
// none.
type call struct {
	answer
	status  int
	failure string
}

// ask sends a service its message once. A caller whose request fails sends it again, so a question
// is never repeated here, beyond what net/http does when a reused connection has closed.
func ask(ctx context.Context, client *webhookclient.Client, service screeningconfig.Service, source *source, message payload) (call, error) {
	ctx, cancel := context.WithTimeout(ctx, service.Timeout())
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, service.URL, source.body(message.parts))
	if err != nil {
		return call{failure: webhookclient.FailureAddress}, nil
	}
	request.GetBody = func() (io.ReadCloser, error) { return source.body(message.parts), nil }
	request.ContentLength = message.size
	for name, value := range service.Headers {
		request.Header.Set(name, value)
	}
	request.Header.Set("Content-Type", "application/json")
	// The key lets net/http send a question again when a reused connection closed before the
	// service saw it, and lets the service tell the two apart from two questions.
	id := "msg_" + rand.Text()
	request.Header.Set("Idempotency-Key", id)
	if keys := webhook.SigningKeys(service.SigningSecret, service.PreviousSigningSecret); keys != nil {
		maps.Copy(request.Header, source.sign(keys, id, message.parts))
	}
	response, failure, err := client.Try(request)
	if err != nil || failure != "" {
		return call{failure: failure}, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, webhookclient.AnswerLimit+1))
	switch {
	case ctx.Err() != nil:
		return call{failure: webhookclient.FailureTimeout}, nil
	case err != nil:
		return call{failure: webhookclient.FailureConnection}, nil
	}
	result := call{status: response.StatusCode}
	if len(body) > webhookclient.AnswerLimit {
		return result, nil
	}
	// A no holds with every status, because a service may well send it as 403, and a yes only with
	// a successful one.
	if said := readAnswer(body); !said.allowed || result.status >= 200 && result.status < 300 {
		result.answer = said
	}
	return result, nil
}

// readAnswer reads {"allowed": true} or {"allowed": false, "reason": "…"}. A no counts whatever
// else the answer holds, and an answer without a boolean decides nothing.
func readAnswer(body []byte) answer {
	var fields map[string]json.RawMessage
	var allowed *bool
	if json.Unmarshal(body, &fields) != nil || json.Unmarshal(fields["allowed"], &allowed) != nil || allowed == nil {
		return answer{}
	}
	var reason string
	if !*allowed {
		_ = json.Unmarshal(fields["reason"], &reason)
	}
	return answer{decided: true, allowed: *allowed, reason: cleanReason(reason)}
}

// cleanReason puts a reason on one line of at most maxReasonBytes.
func cleanReason(reason string) string {
	reason = strings.Join(strings.FieldsFunc(reason, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }), " ")
	if len(reason) <= maxReasonBytes {
		return reason
	}
	cut := maxReasonBytes - len("…")
	for !utf8.RuneStart(reason[cut]) {
		cut--
	}
	return reason[:cut] + "…"
}

// source lends a message's parts to the questions that send them. A question that no longer
// matters, and an HTTP transport whose call returned, may still read them, and the gateway reuses
// the memory that they borrow. So each reader holds the lock, and none reads after stop.
type source struct {
	mu      sync.RWMutex
	stopped bool
}

func (s *source) stop() {
	s.mu.Lock()
	s.stopped = true
	s.mu.Unlock()
}

// sign returns the signature headers of a message, or none when its question has ended.
func (s *source) sign(keys [][]byte, id string, parts [][]byte) map[string][]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.stopped {
		return nil
	}
	return webhook.Sign(keys, id, time.Now(), parts...)
}

func (s *source) body(parts [][]byte) io.ReadCloser { return &body{source: s, parts: parts} }

type body struct {
	source *source
	parts  [][]byte
	offset int
}

func (b *body) Read(dst []byte) (int, error) {
	b.source.mu.RLock()
	defer b.source.mu.RUnlock()
	if b.source.stopped {
		return 0, context.Canceled
	}
	n := 0
	for len(b.parts) > 0 && n < len(dst) {
		copied := copy(dst[n:], b.parts[0][b.offset:])
		n += copied
		if b.offset += copied; b.offset == len(b.parts[0]) {
			b.parts, b.offset = b.parts[1:], 0
		}
	}
	if n == 0 && len(b.parts) == 0 {
		return 0, io.EOF
	}
	return n, nil
}

func (b *body) Close() error { return nil }

// TestResult is what a service did with a test message: its status and whether it allowed the
// request, or why it gave no answer. Allowed is nil for an answer that decides nothing.
type TestResult struct {
	Status  int
	Error   string
	Allowed *bool
}

// Test asks each service about a sample request, as a request would, and returns the results in
// the order of the services. The message holds "test": true.
func Test(ctx context.Context, client *webhookclient.Client, services []screeningconfig.Service, facts Facts, request []byte) ([]TestResult, error) {
	facts.Test = true
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(bytes.Clone(request), &fields); err != nil {
		return nil, err
	}
	message, err := NewMessage(facts, fields, false)
	if err != nil {
		return nil, err
	}
	results, errs := make([]TestResult, len(services)), make([]error, len(services))
	source := &source{}
	defer source.stop()
	var wait sync.WaitGroup
	for i, service := range services {
		payload, err := message.payload(service)
		if err != nil {
			return nil, err
		}
		wait.Go(func() {
			var got call
			got, errs[i] = ask(ctx, client, service, source, payload)
			results[i] = TestResult{Status: got.status, Error: got.failure}
			if got.decided {
				results[i].Allowed = &got.allowed
			}
		})
	}
	wait.Wait()
	return results, errors.Join(errs...)
}
