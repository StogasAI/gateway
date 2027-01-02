// Package screening asks services outside the gateway whether a request may go to a provider, and
// whether the client may get the response.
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
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/maximhq/bifrost/transports/stogas/inputfiles"
	"github.com/maximhq/bifrost/transports/stogas/processing"
	"github.com/maximhq/bifrost/transports/stogas/processing/screening/screeningconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient"
)

const (
	// SchemaVersion and the type of a message, the check and typeSuffix, name what a service gets, so
	// that it can tell this message from another that a later release may send.
	SchemaVersion uint8 = 1
	typeSuffix          = ".screening"
	// maxReasonBytes bounds what a service tells the caller, which an error message holds.
	maxReasonBytes = 500
	// QuestionBytes is the memory that a question takes until it has its answer, beside the message that
	// it shares with others. Go 1.27 measured 13 KiB, mostly goroutine stacks.
	QuestionBytes = 20 << 10
	// secondTry is the wait before a service that gave no answer about a response is asked again.
	secondTry = 250 * time.Millisecond
)

// Refusal is a service's no, or the lack of an answer from one that must allow what it checks.
type Refusal struct {
	// Service is the identity of the service's check (screeningconfig.Service).
	Service [64]byte
	// Answered is false for a service whose call failed.
	Answered bool
	// Reason is what the service tells the caller, or empty. For a call that failed, it says how, such as
	// "A required screening service responded with HTTP 500".
	Reason string
}

func (r Refusal) Error() string {
	if !r.Answered {
		return "a screening service gave no answer"
	}
	return "a screening service refused"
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

// Message is what the services of one request get: its facts, and the content of the request or of
// its response. The content is borrowed until the questions end.
type Message struct {
	facts []byte
	// check is what the services judge, and part says that more of it follows.
	check string
	part  bool
	// content writes the members that follow the facts, whose files descriptions replace unless files
	// is set.
	content func(files bool) ([][]byte, error)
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

// AboutRequest returns the message for a check of a request, whose processed body is a Chat
// Completions or a Responses request.
func AboutRequest(facts Facts, body map[string]json.RawMessage, responses bool) (*Message, error) {
	return newMessage(facts, screeningconfig.CheckRequest, func(files bool) ([][]byte, error) {
		request, err := requestParts(body, responses, files)
		return append([][]byte{[]byte(`,"request":`)}, request...), err
	})
}

// AboutResponse returns the message for a check of a response, in the JSON of the interface that the
// client called. It holds the request too, so a service need not remember the one that it follows.
func AboutResponse(facts Facts, request *Request, response []byte) (*Message, error) {
	return newMessage(facts, screeningconfig.CheckResponse, func(files bool) ([][]byte, error) {
		asked, response, err := request.all, response, error(nil)
		if !files {
			asked = request.text
			response, err = inputfiles.DescribeReply(response)
		}
		return [][]byte{[]byte(`,"complete":true,"request":`), asked, []byte(`,"response":`), response}, err
	})
}

// AboutPart returns the message for a check of a stream that still arrives, with the response so far. It
// leaves out the request, which would travel again with every part of a response that is often far shorter.
func AboutPart(facts Facts, response []byte) (*Message, error) {
	message, err := newMessage(facts, screeningconfig.CheckResponse, func(files bool) ([][]byte, error) {
		response, err := response, error(nil)
		if !files {
			response, err = inputfiles.DescribeReply(response)
		}
		return [][]byte{[]byte(`,"complete":false,"response":`), response}, err
	})
	if err != nil {
		return nil, err
	}
	message.part = true
	return message, nil
}

func newMessage(facts Facts, check string, content func(files bool) ([][]byte, error)) (*Message, error) {
	facts.SchemaVersion, facts.Type = SchemaVersion, check+typeSuffix
	if facts.Metadata == nil {
		facts.Metadata = map[string]string{}
	}
	encoded, err := json.Marshal(facts)
	if err != nil {
		return nil, err
	}
	return &Message{facts: encoded, check: check, content: content, payloads: map[string]payload{}}, nil
}

// Request is a copy of a request for the check of its response, which comes once the request has let
// go of its body. Each kind of content is nil without a service that takes it.
type Request struct{ all, text []byte }

// KeepRequest copies what the services that check responses get of a request, or returns nil when none
// does.
func KeepRequest(config *screeningconfig.Config, body map[string]json.RawMessage, responses bool) (*Request, error) {
	if !config.Performs(screeningconfig.CheckResponse) {
		return nil, nil
	}
	kept := &Request{}
	for _, service := range config.Services {
		_, files := service.SendsContent()
		content := &kept.text
		if files {
			content = &kept.all
		}
		if *content != nil || !service.Performs(screeningconfig.CheckResponse) {
			continue
		}
		parts, err := requestParts(body, responses, files)
		if err != nil {
			return nil, err
		}
		*content = bytes.Join(parts, nil)
	}
	return kept, nil
}

// Files reports whether a service gets the request with its files, and so the response with its own.
func (r *Request) Files() bool { return r.all != nil }

// Bytes is the size of the copy.
func (r *Request) Bytes() int {
	if r == nil {
		return 0
	}
	return len(r.all) + len(r.text)
}

// requestParts writes a request as a service gets it, without its tools' credentials and with every
// part as the client wrote it. Sorted names make one request one message.
func requestParts(body map[string]json.RawMessage, responses, files bool) (parts [][]byte, err error) {
	if files {
		body = maps.Clone(body)
	} else if body, err = inputfiles.Describe(body, responses); err != nil {
		return nil, err
	}
	if responses {
		webhookclient.OmitToolCredentials(body)
		if err := inputfiles.AsWritten(body); err != nil {
			return nil, err
		}
	}
	separator := byte('{')
	for _, name := range slices.Sorted(maps.Keys(body)) {
		quoted, err := json.Marshal(name)
		if err != nil {
			return nil, err
		}
		parts = append(parts, append(append([]byte{separator}, quoted...), ':'), body[name])
		separator = ','
	}
	if len(parts) == 0 {
		return [][]byte{[]byte(`{}`)}, nil
	}
	return append(parts, []byte(`}`)), nil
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
		members, err := m.content(files)
		if err != nil {
			return payload{}, err
		}
		parts = append(append([][]byte{m.facts[:len(m.facts)-1]}, members...), []byte(`}`))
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

// answer is what a service said. One that is not decided said nothing that the gateway can use, which
// failure explains.
type answer struct {
	decided, allowed bool
	reason           string
	failure          processing.ScreeningFailure
}

// verdict is what the answer to a question means for the request.
func (a answer) verdict(q question) error {
	if a.decided && a.allowed || !a.decided && q.service.AllowsFailure() {
		return nil
	}
	if !a.decided {
		a.reason = q.failureText(a.failure)
	}
	return Refusal{Service: q.key.service, Answered: a.decided, Reason: a.reason}
}

// failureText says how a call failed.
func (q question) failureText(failure processing.ScreeningFailure) string {
	const service = "A required screening service "
	switch failure.Reason {
	case webhookclient.FailedTimeout:
		seconds := "1 second"
		if wait := int(q.service.Timeout() / time.Second); wait != 1 {
			seconds = strconv.Itoa(wait) + " seconds"
		}
		return service + "did not respond within " + seconds
	case webhookclient.FailedStatus:
		return service + "responded with HTTP " + strconv.Itoa(failure.Status)
	case processing.InvalidAnswer:
		return service + "sent an invalid response"
	}
	return "The connection to a required screening service failed"
}

// Run asks the services of one request: about the request for each pair that it may go to, and about
// the response of the pair that served it, one question to each service at a time. It keeps the answers
// about whole messages, so that a fallback asks a service again only when the service would get something
// else. A part of a stream is asked about once.
type Run struct {
	answers       map[questionKey]answer
	calls, failed uint32
	lastFailure   *processing.ScreeningFailure
}

// questionKey names a question: the service's check with its settings, and all that it gets.
type questionKey struct{ service, message [64]byte }

// Metrics is nil for a request that asked no service. The caller times the questions.
func (r *Run) Metrics() *processing.ScreeningMetrics {
	if r == nil || r.calls == 0 {
		return nil
	}
	return &processing.ScreeningMetrics{Calls: r.calls, FailedCalls: r.failed, LastFailure: r.lastFailure}
}

// Questions are what the services of a pair still have to answer about a request or its response.
type Questions []question

type question struct {
	service screeningconfig.Service
	payload payload
	key     questionKey
	header  http.Header
	// again lets a service that gave no answer be asked once more, and part says that the question is about
	// a part of a stream.
	again, part bool
}

// Prepare readies the questions to the services that make the message's check, which hashes and signs
// the message for each. That is work for a processor, so pause lets others go first between its steps,
// and ends it with an error. An answer that the request has already can refuse it, with a Refusal.
func (r *Run) Prepare(services []screeningconfig.Service, message *Message, pause func() error) (Questions, error) {
	var questions Questions
	for _, service := range services {
		if !service.Performs(message.check) {
			continue
		}
		payload, err := message.payload(service)
		if err != nil {
			return nil, err
		}
		q := question{
			service: service, payload: payload, key: questionKey{service.Identity(message.check), payload.hash}, part: message.part,
			// The next question about a stream covers a part that nobody answered for.
			again: message.check == screeningconfig.CheckResponse && !message.part,
		}
		known, asked := r.answers[q.key]
		if !asked {
			questions = append(questions, q)
		} else if err := known.verdict(q); err != nil {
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

// answered is whether the provider has answered the request already, which then costs as much however it ends.
func (q question) answered() bool { return q.again || q.part }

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

// Ask asks every service at once and returns nil when all of them allow what they check. The first
// answer that decides against it ends the questions with a Refusal, as does a service that must allow
// it and gives no answer. When ctx ends first, the error is the context's. webhookclient.ErrCapacity is
// the gateway's own lack of room, which lets nothing pass unchecked.
func (r *Run) Ask(ctx context.Context, client *webhookclient.Client, organization string, questions Questions) error {
	if len(questions) == 0 {
		return nil
	}
	var bytes int64
	for _, q := range questions {
		bytes += q.payload.size
	}
	// The network belongs to all organizations, so waiting for it takes nothing of a service's time.
	if err := client.Send(ctx, organization, bytes, !questions[0].answered()); err != nil {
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
	r.calls += uint32(len(questions))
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
		if !got.part {
			r.answers[got.key] = got.answer
		}
		if !got.decided {
			r.failed++
			r.lastFailure = &got.failure
		}
		if err := got.verdict(got.question); err != nil {
			return err
		}
	}
	return nil
}

// ask gets a service's answer within its time. A caller whose request fails sends it again, so a
// question about a request is asked once. The provider has run it and is paid by the time of the question
// about the whole response, so a service that gives no answer to that one is asked a second time.
func (q question) ask(ctx context.Context, client *webhookclient.Client, organization string, source *source) (answer, error) {
	ctx, cancel := context.WithTimeout(ctx, q.service.Timeout())
	defer cancel()
	said, err := q.send(ctx, client, organization, source)
	if err != nil || said.decided || !q.again {
		return said, err
	}
	wait := time.NewTimer(secondTry)
	defer wait.Stop()
	select {
	case <-ctx.Done():
		return said, nil
	case <-wait.C:
	}
	if err := client.Send(ctx, organization, q.payload.size, false); err != nil {
		if errors.Is(err, webhookclient.ErrCapacity) {
			return said, err
		}
		return said, nil
	}
	return q.send(ctx, client, organization, source)
}

// send sends a service its message, which net/http repeats when a reused connection has closed. A
// service that gives no answer decides nothing, and the error is webhookclient.ErrCapacity alone, which
// is the gateway's failure and not the service's.
func (q question) send(ctx context.Context, client *webhookclient.Client, organization string, source *source) (answer, error) {
	failed := func(err error) answer {
		return answer{failure: processing.ScreeningFailure{Reason: webhookclient.FailureReason(err)}}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, q.service.URL, source.body(q.payload.parts))
	if err != nil {
		return failed(err), nil
	}
	request.GetBody = func() (io.ReadCloser, error) { return source.body(q.payload.parts), nil }
	request.ContentLength, request.Header = q.payload.size, q.header
	response, err := client.Do(organization, request)
	switch {
	case errors.Is(err, webhookclient.ErrCapacity):
		return answer{}, err
	case err != nil:
		return failed(err), nil
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, webhookclient.AnswerLimit+1))
	if err != nil {
		return failed(err), nil
	}
	successful := response.StatusCode >= 200 && response.StatusCode < 300
	if len(body) <= webhookclient.AnswerLimit {
		// A no holds with every status, because a service may well send it as 403, and a yes only with
		// a successful one.
		if said := readAnswer(body); said.decided && (!said.allowed || successful) {
			return said, nil
		}
	}
	if !successful {
		return answer{failure: processing.ScreeningFailure{Reason: webhookclient.FailedStatus, Status: response.StatusCode}}, nil
	}
	return answer{failure: processing.ScreeningFailure{Reason: processing.InvalidAnswer}}, nil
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
