// Package screening asks services outside the gateway whether a request may go to a provider.
package screening

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha512"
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
	// QuestionBytes is the memory that a question takes until it has its answer, beside the message that
	// it shares with others. Go 1.27 measured 13 KiB, mostly goroutine stacks.
	QuestionBytes = 20 << 10
)

// Refusal is a service's no, or the lack of an answer from one that must allow the request.
type Refusal struct {
	// Service is the identity of the service (screeningconfig.Service).
	Service [64]byte
	// Answered is false for a service that gave no answer.
	Answered bool
	// Reason is what the service tells the caller, or empty.
	Reason string
}

func (r Refusal) Error() string {
	if !r.Answered {
		return "a screening service gave no answer"
	}
	return "a screening service refused the request"
}

// Facts are what every service gets about a request, with the names and values of its request
// record. Model is the catalog's ID of the model that the request goes to.
type Facts struct {
	SchemaVersion      uint8             `json:"schema_version"`
	Type               string            `json:"type"`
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
	hash  [64]byte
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
	built, hash := payload{parts: parts}, sha512.New()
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
	if a.decided && a.allowed || !a.decided && service.AllowsFailure() {
		return nil
	}
	return Refusal{Service: service.Identity(), Answered: a.decided, Reason: a.reason}
}

// Run asks the services of one request, for each pair that it may go to. It keeps every answer, so
// that a fallback asks a service again only when the service would get something else.
type Run struct {
	answers           map[questionKey]answer
	asked, unanswered uint32
}

// questionKey names a question: the service with its settings, and all that it gets.
type questionKey struct{ service, message [64]byte }

// Metrics is nil for a request that asked no service. The caller times the questions.
func (r *Run) Metrics() *plugins.ScreeningMetrics {
	if r == nil || r.asked == 0 {
		return nil
	}
	return &plugins.ScreeningMetrics{Asked: r.asked, Unanswered: r.unanswered}
}

// Questions are what the services of a pair still have to answer about a request.
type Questions []question

type question struct {
	service screeningconfig.Service
	payload payload
	key     questionKey
	header  http.Header
}

// Prepare readies the questions, which hashes and signs the message for each service. That is work for
// a processor, so pause lets others go first between its steps, and ends it with an error. An answer
// that the request has already can refuse it, with a Refusal.
func (r *Run) Prepare(services []screeningconfig.Service, message *Message, pause func() error) (Questions, error) {
	var questions Questions
	for _, service := range services {
		payload, err := message.payload(service)
		if err != nil {
			return nil, err
		}
		q := question{service: service, payload: payload, key: questionKey{service.Identity(), payload.hash}}
		known, asked := r.answers[q.key]
		if !asked {
			questions = append(questions, q)
		} else if err := known.verdict(service); err != nil {
			return nil, err
		}
		if err := pause(); err != nil {
			return nil, err
		}
	}
	for i := range questions {
		questions[i].sign()
		if err := pause(); err != nil {
			return nil, err
		}
	}
	return questions, nil
}

// sign sets the headers that a service gets with its message.
func (q *question) sign() {
	q.header = make(http.Header, len(q.service.Headers)+5)
	for name, value := range q.service.Headers {
		q.header.Set(name, value)
	}
	q.header.Set("Content-Type", "application/json")
	// The key lets net/http send a question again when a reused connection closed before the
	// service saw it, and lets the service tell the two apart from two questions.
	id := "msg_" + rand.Text()
	q.header.Set("Idempotency-Key", id)
	if keys := webhook.SigningKeys(q.service.SigningSecret, q.service.PreviousSigningSecret); keys != nil {
		maps.Copy(q.header, webhook.Sign(keys, id, time.Now(), q.payload.parts...))
	}
}

// Ask asks every service at once and returns nil when all of them allow the request. The first
// answer that decides against it ends the questions with a Refusal, as does a service that must allow
// the request and gives no answer. When ctx ends first, the error is the context's.
// webhookclient.ErrCapacity is the gateway's own lack of room, which lets no request pass unchecked.
func (r *Run) Ask(ctx context.Context, client *webhookclient.Client, organization string, questions Questions) error {
	if len(questions) == 0 {
		return nil
	}
	var bytes int64
	for _, q := range questions {
		bytes += q.payload.size
	}
	// The network belongs to all organizations, so waiting for it takes nothing of a service's time.
	if err := client.Send(ctx, organization, bytes); err != nil {
		return err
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
			said, err := q.ask(asking, client, organization, source)
			results <- result{q, said, err}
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

// ask sends a service its message once. A caller whose request fails sends it again, so a question
// is never repeated here, beyond what net/http does when a reused connection has closed. A service
// that gives no answer decides nothing, and the error is webhookclient.ErrCapacity alone, which is
// the gateway's failure and not the service's.
func (q question) ask(ctx context.Context, client *webhookclient.Client, organization string, source *source) (answer, error) {
	ctx, cancel := context.WithTimeout(ctx, q.service.Timeout())
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, q.service.URL, source.body(q.payload.parts))
	if err != nil {
		return answer{}, nil
	}
	request.GetBody = func() (io.ReadCloser, error) { return source.body(q.payload.parts), nil }
	request.ContentLength, request.Header = q.payload.size, q.header
	response, err := client.Do(organization, request)
	switch {
	case errors.Is(err, webhookclient.ErrCapacity):
		return answer{}, err
	case err != nil:
		return answer{}, nil
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, webhookclient.AnswerLimit+1))
	if err != nil || len(body) > webhookclient.AnswerLimit {
		return answer{}, nil
	}
	// A no holds with every status, because a service may well send it as 403, and a yes only with
	// a successful one.
	if said := readAnswer(body); !said.allowed || response.StatusCode >= 200 && response.StatusCode < 300 {
		return said, nil
	}
	return answer{}, nil
}

// readAnswer reads {"allowed": true} or {"allowed": false, "reason": "…"}. A no counts whatever
// else the answer holds, a yes under the same name included, where a JSON decoder would keep the
// last. An answer that is not one JSON object with a boolean "allowed" decides nothing.
func readAnswer(body []byte) answer {
	decoder := json.NewDecoder(bytes.NewReader(body))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return answer{}
	}
	said := answer{allowed: true}
	var reason string
	for decoder.More() {
		name, err := decoder.Token()
		var value json.RawMessage
		if err != nil || decoder.Decode(&value) != nil {
			return answer{}
		}
		switch name {
		case "allowed":
			var allowed *bool
			if json.Unmarshal(value, &allowed) != nil || allowed == nil {
				return answer{}
			}
			said.decided, said.allowed = true, said.allowed && *allowed
		case "reason":
			_ = json.Unmarshal(value, &reason)
		}
	}
	if _, err := decoder.Token(); err != nil || !said.decided {
		return answer{}
	}
	if _, err := decoder.Token(); err != io.EOF {
		return answer{}
	}
	if !said.allowed {
		said.reason = cleanReason(reason)
	}
	return said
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
