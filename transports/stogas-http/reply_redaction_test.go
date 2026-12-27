package stogashttp

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/plugins/redaction"
)

var (
	phoneNumbers  = []redaction.Pattern{redaction.PatternPhoneNumber}
	replacePhones = redaction.Options{Patterns: phoneNumbers, Parts: redaction.PartsOf(redaction.PartResponse)}
	recordPhones  = redaction.Options{Patterns: phoneNumbers, Parts: redaction.PartsOf(redaction.PartResponse), Action: redaction.ActionRecord}
	refusePhones  = redaction.Options{Patterns: phoneNumbers, Parts: redaction.PartsOf(redaction.PartResponse), Action: redaction.ActionRefuse}
	restoreEmails = redaction.Options{Patterns: []redaction.Pattern{redaction.PatternEmailAddress}, Action: redaction.ActionRestore}
	// replaceSecrets replaces secrets, whose values have no longest length, and phone numbers.
	replaceSecrets = redaction.Options{Patterns: append([]redaction.Pattern{redaction.PatternAPIKeysAndSecrets}, phoneNumbers...), Parts: redaction.PartsOf(redaction.PartResponse)}
)

// heldReplyState is a streamed Chat Completions request from ana@contoso.com with the redactions.
func heldReplyState(t *testing.T, options ...redaction.Options) *stogas.State {
	t.Helper()
	return heldReplyStateTo(t, "I am ana@contoso.com", options...)
}

func heldReplyStateTo(t *testing.T, text string, options ...redaction.Options) *stogas.State {
	t.Helper()
	return heldReplyStateFor(t, `{"model":"deployment:openai-gpt-5.6-sol","stream":true,"messages":[{"role":"user","content":"`+text+`"}]}`, options...)
}

// heldReplyStateFor is a streamed Chat Completions request with the body and the redactions.
func heldReplyStateFor(t *testing.T, body string, options ...redaction.Options) *stogas.State {
	t.Helper()
	var policies []*redaction.Policy
	for _, option := range options {
		policy, err := redaction.CompilePolicy(option)
		if err != nil {
			t.Fatal(err)
		}
		policies = append(policies, policy)
	}
	policy, err := redaction.CombinePolicies(policies)
	if err != nil {
		t.Fatal(err)
	}
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: http.MethodPost, Path: mustCatalogPath(t, catalog.RouteChat), RedactionPolicy: policy, Body: []byte(body),
	})
	if err != nil {
		t.Fatal(err)
	}
	return &stogas.State{Pair: stogas.Pair{Adapter: stogas.DefaultAdapter{}, Resolution: resolution}, StartedAt: time.Now()}
}

// readHeldReply reads what the client of a stream gets, and gives what it has got so far.
func readHeldReply(reader *sseStreamReader) (sent func() string, ended <-chan struct{}) {
	var body receivedBody
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = reader.writeTo(plainEvents{&body})
	}()
	return body.String, done
}

type receivedBody struct {
	lock  sync.Mutex
	bytes strings.Builder
}

func (b *receivedBody) Write(data []byte) (int, error) {
	b.lock.Lock()
	defer b.lock.Unlock()
	return b.bytes.Write(data)
}

func (b *receivedBody) String() string {
	b.lock.Lock()
	defer b.lock.Unlock()
	return b.bytes.String()
}

// heldReplyContents are the content deltas of the frames that the client got.
func heldReplyContents(t *testing.T, body string) []string {
	t.Helper()
	_, reply, found := strings.Cut(body, "data: ")
	if !found {
		return nil
	}
	var contents []string
	for _, frame := range requireSSEDataFrames(t, "data: "+reply, "chatcmpl_held") {
		contents = append(contents, heldReplyContent(t, frame))
	}
	return contents
}

func heldReplyChunk(content string, finish bool) *schemas.BifrostStreamChunk {
	response := &schemas.BifrostChatResponse{ID: "chatcmpl_held", Object: "chat.completion.chunk", Model: "gpt-5.6-sol", Choices: []schemas.BifrostResponseChoice{{
		ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr(content)}},
	}}}
	if finish {
		response.Choices[0].FinishReason = schemas.Ptr("stop")
	}
	return &schemas.BifrostStreamChunk{BifrostChatResponse: response}
}

// heldReplyUsage is the chunk that ends the provider's stream.
func heldReplyUsage() *schemas.BifrostStreamChunk {
	return &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{
		ID: "chatcmpl_held", Object: "chat.completion.chunk", Model: "gpt-5.6-sol",
		Usage: &schemas.BifrostLLMUsage{PromptTokens: 7, CompletionTokens: 3, TotalTokens: 10},
	}}
}

// heldReplyContent is the content delta of one frame that the client got.
func heldReplyContent(t *testing.T, frame string) string {
	t.Helper()
	var chunk struct {
		Choices []struct {
			Delta struct {
				Content string `json:"content"`
			} `json:"delta"`
		} `json:"choices"`
	}
	if err := json.Unmarshal([]byte(frame), &chunk); err != nil || len(chunk.Choices) != 1 {
		t.Fatalf("frame %q: %v", frame, err)
	}
	return chunk.Choices[0].Delta.Content
}

const heldReplyFiller = "The quarterly review covers shipping, returns and the support queue in plain words. "

// The client of a reply that a redaction replaces in gets the reply behind the provider: a
// value that spans two chunks is replaced whole, and the text that later chunks can still change
// waits for them. Secrets, which have no longest length, wait only while they can go on.
func TestStreamGivesARedactedReplyBehindTheProvider(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := newTestRequest(t)
		request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
		defer cancel()
		state := heldReplyState(t, replaceSecrets)
		stream := make(chan *schemas.BifrostStreamChunk)
		reader := startTestStream(&Server{}, ctx, request, state, stream, cancel, nil)
		defer reader.Close()
		sent, ended := readHeldReply(reader)

		stream <- heldReplyChunk("Call +44 20 ", false)
		synctest.Wait()
		if contents := heldReplyContents(t, sent()); len(contents) != 0 {
			t.Fatalf("the client got %q before a later chunk could no longer change it", contents)
		}
		stream <- heldReplyChunk("7123 4567 today. ", false)
		synctest.Wait()
		if contents := heldReplyContents(t, sent()); !slices.Equal(contents, []string{"Call <PHONE_NUMBER>", " today. "}) {
			t.Fatalf("the client got %q once no later chunk could change it", contents)
		}
		for range 12 {
			stream <- heldReplyChunk(heldReplyFiller, false)
		}
		stream <- heldReplyChunk("Last words +44 20 ", false)
		synctest.Wait()
		early := strings.Join(heldReplyContents(t, sent()), "|")
		if !strings.HasPrefix(early, "Call <PHONE_NUMBER>| today. |"+heldReplyFiller) || strings.Contains(early, "Last words") {
			t.Fatalf("the client got %q before the provider's stream ended", early)
		}
		select {
		case <-ended:
			t.Fatal("the stream ended before the provider's stream did")
		default:
		}
		stream <- heldReplyChunk("7123 4567.", true)
		stream <- heldReplyUsage()
		close(stream)
		<-ended

		body := sent()
		contents := heldReplyContents(t, body)
		if got, want := strings.Join(contents, ""), "Call <PHONE_NUMBER> today. "+strings.Repeat(heldReplyFiller, 12)+"Last words <PHONE_NUMBER>."; got != want {
			t.Fatalf("contents = %q, want %q", got, want)
		}
		// Every event that the provider sent arrives.
		if len(contents) != 16 || strings.Contains(body, "7123") || !strings.Contains(body, "data: [DONE]") {
			t.Fatalf("%d events in %q", len(contents), body)
		}
		if metrics := state.PluginMetrics.Redaction; metrics == nil || metrics.ResponseItemsRedacted != 2 {
			t.Fatalf("metrics = %+v", metrics)
		}
		if state.ResponseError() != nil {
			t.Fatalf("failure = %+v", state.ResponseError())
		}
	})
}

// A client that asks for no usage gets a chunk that carries usage beside its choices without the
// usage, and redacted as the export gets it: a citation in that chunk passes no reply redaction by.
func TestStreamWithoutUsageKeepsReplyRedaction(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := newTestRequest(t)
		request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
		defer cancel()
		// Citations come only with web search.
		state := heldReplyStateFor(t, `{"model":"gpt-5-search-api","stream":true,"web_search_options":{},"messages":[{"role":"user","content":"Who answers support calls?"}]}`, replacePhones)
		stream := make(chan *schemas.BifrostStreamChunk)
		reader := startTestStream(&Server{}, ctx, request, state, stream, cancel, nil)
		defer reader.Close()
		sent, ended := readHeldReply(reader)

		last := heldReplyChunk("Done.", true)
		last.BifrostChatResponse.Model = state.Resolution.ReportedModel()
		last.BifrostChatResponse.Choices[0].Delta.Annotations = []schemas.ChatAssistantMessageAnnotation{{
			Type:        "url_citation",
			URLCitation: schemas.ChatAssistantMessageAnnotationCitation{Title: "Call +44 20 7123 4567", URL: schemas.Ptr("https://example.com/")},
		}}
		last.BifrostChatResponse.Usage = &schemas.BifrostLLMUsage{PromptTokens: 7, CompletionTokens: 3, TotalTokens: 10}
		stream <- last
		close(stream)
		<-ended

		body := sent()
		if strings.Contains(body, "7123") || strings.Contains(body, "prompt_tokens") || !strings.Contains(body, `"usage":null`) ||
			!strings.Contains(body, "Call <PHONE_NUMBER>") || !strings.Contains(body, "data: [DONE]") {
			t.Fatalf("the client got %q", body)
		}
	})
}

// The client of a reply that a redaction can refuse gets keepalives and no text until the provider's
// stream ends, and then every event that the provider sent.
func TestStreamHoldsAReplyThatARedactionCanRefuse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := newTestRequest(t)
		request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
		defer cancel()
		state := heldReplyState(t, refusePhones)
		stream := make(chan *schemas.BifrostStreamChunk)
		reader := startTestStream(&Server{}, ctx, request, state, stream, cancel, nil)
		defer reader.Close()
		sent, ended := readHeldReply(reader)

		stream <- heldReplyChunk("Call the office ", false)
		stream <- heldReplyChunk("today", false)
		for range 12 {
			stream <- heldReplyChunk(heldReplyFiller, false)
		}
		// Longer than the keepalive interval: the client waits and gets only keepalives.
		time.Sleep(2 * responseKeepaliveInterval)
		synctest.Wait()
		if waiting := sent(); !strings.Contains(waiting, "STOGAS PROCESSING") || strings.Contains(waiting, "chatcmpl_held") {
			t.Fatalf("the client got %q before the provider's stream ended", waiting)
		}
		stream <- heldReplyChunk(".", true)
		stream <- heldReplyUsage()
		close(stream)
		<-ended

		body := sent()
		contents := heldReplyContents(t, body)
		if len(contents) != 15 || contents[0] != "Call the office " || strings.Join(contents, "") != "Call the office today"+strings.Repeat(heldReplyFiller, 12)+"." {
			t.Fatalf("contents = %q", contents)
		}
		if !strings.Contains(body, "data: [DONE]") {
			t.Fatalf("body = %q", body)
		}
		if metrics := state.PluginMetrics.Redaction; metrics == nil || metrics.ResponseItemsRedacted != 0 {
			t.Fatalf("metrics = %+v", metrics)
		}
	})
}

// A reply that a redaction refuses gives the client the refusal and none of its text.
func TestStreamRefusesAHeldReply(t *testing.T) {
	ctx := newTestRequest(t)
	request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	defer cancel()
	state := heldReplyState(t, refusePhones)
	stream := make(chan *schemas.BifrostStreamChunk)
	reader := startTestStream(&Server{}, ctx, request, state, stream, cancel, nil)
	defer reader.Close()
	go func() {
		stream <- heldReplyChunk("Call +44 20 ", false)
		stream <- heldReplyChunk("7123 4567", true)
		stream <- heldReplyUsage()
		close(stream)
	}()
	body := readResponseBodyStream(t, reader)
	if payload := requireSSEErrorPayload(t, body); payload["code"] != "redaction_refused" {
		t.Fatalf("error = %v", payload)
	}
	if strings.Contains(body, "Call") || strings.Contains(body, "chatcmpl_held") {
		t.Fatalf("the refused reply reached the client: %q", body)
	}
	if failure := state.ResponseError(); failure == nil || failure.Error == nil || failure.Error.Code == nil || *failure.Error.Code != "redaction_refused" {
		t.Fatalf("failure = %+v", failure)
	}
}

// A provider's stream that fails gives the client the failure and none of the text that it had
// not got: the redaction cannot tell yet whether that text ends inside a value.
func TestStreamThatFailsWhileHeldSendsOnlyTheFailure(t *testing.T) {
	ctx := newTestRequest(t)
	request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	defer cancel()
	state := heldReplyState(t, replacePhones)
	stream := make(chan *schemas.BifrostStreamChunk)
	reader := startTestStream(&Server{}, ctx, request, state, stream, cancel, nil)
	defer reader.Close()
	go func() {
		stream <- heldReplyChunk("Call +44 20 7123 4567 or +44 20", false)
		status, kind := http.StatusBadGateway, "upstream_error"
		stream <- &schemas.BifrostStreamChunk{BifrostError: &schemas.BifrostError{StatusCode: &status, Type: &kind, Error: &schemas.ErrorField{Type: &kind, Message: "upstream closed the stream"}}}
		close(stream)
	}()
	body := readResponseBodyStream(t, reader)
	requireSSEErrorPayload(t, body)
	if strings.Contains(body, "Call") || strings.Contains(body, "PHONE_NUMBER") || strings.Contains(body, "chatcmpl_held") {
		t.Fatalf("held text reached the client: %q", body)
	}
}

// A request whose client already got its timeout keeps that failure in its record when the reply
// that was held is refused afterwards.
func TestStreamKeepsTheTimeoutWhenTheHeldReplyIsRefusedLater(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := newTestRequest(t)
		request, cancelRequest := schemas.NewBifrostContextWithTimeout(t.Context(), time.Hour)
		ctx.responseWait = newResponseDeadline(time.Now(), time.Minute)
		startCall(ctx.responseWait, 5*time.Minute)
		cancel := func() { ctx.responseWait.stop(); cancelRequest() }
		defer cancel()
		state := heldReplyState(t, refusePhones)
		stream := make(chan *schemas.BifrostStreamChunk)
		finished := make(chan struct{})
		reader := startTestStream(&Server{}, ctx, request, state, stream, cancel, func() { close(finished) })
		defer reader.Close()

		stream <- heldReplyChunk("Call +44 20 7123 4567", false)
		body := readResponseBodyStream(t, reader)
		if payload := requireSSEErrorPayload(t, body); payload["code"] != "request_timeout" {
			t.Fatalf("error = %v in %q", payload, body)
		}
		stream <- heldReplyChunk(".", true)
		stream <- heldReplyUsage()
		close(stream)
		<-finished
		if failure := state.ResponseError(); failure == nil || failure.Error == nil || failure.Error.Code == nil || *failure.Error.Code != "request_timeout" {
			t.Fatalf("the refusal replaced the timeout: %+v", failure)
		}
		if strings.Contains(body, "Call") {
			t.Fatalf("held text reached the client: %q", body)
		}
	})
}

// A reply to a request that asked for JSON output is a JSON document, so a restored value with a
// quote goes back escaped. The reply streams, and a chunk waits only while its text ends in what
// may become a placeholder.
func TestStreamRestoresIntoAJSONReply(t *testing.T) {
	policy, err := redaction.CompilePolicy(redaction.Options{CustomPatterns: []redaction.CustomPattern{{Expression: `"draft"`}}, Action: redaction.ActionRestore})
	if err != nil {
		t.Fatal(err)
	}
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: http.MethodPost, Path: mustCatalogPath(t, catalog.RouteChat), RedactionPolicy: policy,
		Body: []byte(`{"model":"deployment:openai-gpt-5.6-sol","stream":true,"response_format":{"type":"json_object"},"messages":[{"role":"user","content":"Reply in JSON and call it \"draft\" for now"}]}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := newTestRequest(t)
	request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	defer cancel()
	state := &stogas.State{Pair: stogas.Pair{Adapter: stogas.DefaultAdapter{}, Resolution: resolution}, StartedAt: time.Now()}
	stream := make(chan *schemas.BifrostStreamChunk)
	reader := startTestStream(&Server{}, ctx, request, state, stream, cancel, nil)
	defer reader.Close()
	go func() {
		stream <- heldReplyChunk(`{"note":"<CUSTOM_`, false)
		stream <- heldReplyChunk(`PII_1>"}`, true)
		stream <- heldReplyUsage()
		close(stream)
	}()
	body := readResponseBodyStream(t, reader)
	var document strings.Builder
	for _, frame := range requireSSEDataFrames(t, body, "chatcmpl_held") {
		document.WriteString(heldReplyContent(t, frame))
	}
	if got := document.String(); got != `{"note":"\"draft\""}` {
		t.Fatalf("document = %s in %q", got, body)
	}
	if metrics := state.PluginMetrics.Redaction; metrics == nil || metrics.ItemsRestored != 1 {
		t.Fatalf("metrics = %+v", metrics)
	}
}

// JSON repair runs before the redaction of a reply, so a value put back into a repaired reply is
// escaped as JSON, and the client gets one valid document.
func TestARepairedReplyRestoresValuesAsJSON(t *testing.T) {
	policy, err := redaction.CompilePolicy(redaction.Options{CustomPatterns: []redaction.CustomPattern{{Expression: `"draft"`}}, Action: redaction.ActionRestore})
	if err != nil {
		t.Fatal(err)
	}
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: http.MethodPost, Path: mustCatalogPath(t, catalog.RouteChat), RedactionPolicy: policy,
		Body: []byte(`{"model":"deployment:openai-gpt-5.6-sol","response_format":{"type":"json_object"},"plugins":[{"id":"response-healing"}],"messages":[{"role":"user","content":"Reply in JSON and call it \"draft\" for now"}]}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	state := &stogas.State{Pair: stogas.Pair{Adapter: stogas.DefaultAdapter{}, Resolution: resolution}, StartedAt: time.Now()}
	reply := &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{
		ID: "chatcmpl_repaired", Object: "chat.completion", Created: 1_700_000_000, Model: resolution.Model,
		Choices: []schemas.BifrostResponseChoice{{
			FinishReason: schemas.Ptr("stop"),
			ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{Message: &schemas.ChatMessage{
				Role:    schemas.ChatMessageRoleAssistant,
				Content: &schemas.ChatMessageContent{ContentStr: schemas.Ptr("```json\n{\"note\": \"<CUSTOM_PII_1>\",}\n```")},
			}},
		}},
	}}
	payload, failure := unaryReplyPayload(state, nil, reply)
	if failure != nil {
		t.Fatalf("failure = %v", failure)
	}
	encoded, err := marshalPayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	var sent struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(encoded, &sent); err != nil || len(sent.Choices) != 1 || sent.Choices[0].Message.Content != `{"note":"\"draft\""}` {
		t.Fatalf("payload = %s (%v)", encoded, err)
	}
	if metrics := state.PluginMetrics; metrics.ResponseHealing == nil || metrics.ResponseHealing.Repaired != 1 ||
		metrics.Redaction == nil || metrics.Redaction.ItemsRestored != 1 {
		t.Fatalf("healing = %+v, redaction = %+v", metrics.ResponseHealing, metrics.Redaction)
	}
}

// What the client waits for sets the time to the first token of a request, and when the provider's
// first output arrived does not depend on the redactions of the reply.
func TestARedactedStreamTimesWhatTheClientGets(t *testing.T) {
	answer := strings.Repeat(heldReplyFiller, 10)
	for name, test := range map[string]struct {
		options    []redaction.Options
		first      string
		firstToken uint32
		refused    bool
	}{
		"no redaction of the reply":  {nil, answer, 1000, false},
		"record":                     {[]redaction.Options{recordPhones}, answer, 1000, false},
		"restore":                    {[]redaction.Options{restoreEmails}, "Dear <EMAIL_ADDRESS_1>, " + answer, 1000, false},
		"restore, cut in a value":    {[]redaction.Options{restoreEmails}, "<EMAIL_ADD", 2000, false},
		"replace":                    {[]redaction.Options{replacePhones}, answer, 1000, false},
		"replace secrets":            {[]redaction.Options{replaceSecrets}, answer, 1000, false},
		"replace, cut in a value":    {[]redaction.Options{replacePhones}, "Call +44 20 ", 2000, false},
		"refuse":                     {[]redaction.Options{refusePhones}, answer, 5000, false},
		"refused":                    {[]redaction.Options{refusePhones}, "Call +44 20 7123 4567.", 0, true},
		"every action without a hit": {[]redaction.Options{restoreEmails, recordPhones, replaceSecrets, refusePhones}, answer, 5000, false},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := newTestRequest(t)
				request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
				defer cancel()
				state := heldReplyState(t, test.options...)
				stream := make(chan *schemas.BifrostStreamChunk)
				reader := startTestStream(&Server{}, ctx, request, state, stream, cancel, nil)
				defer reader.Close()
				_, ended := readHeldReply(reader)
				for index, content := range []string{test.first, "RESS_1> " + answer, answer, answer, ""} {
					time.Sleep(time.Second)
					stream <- heldReplyChunk(content, index == 4)
					synctest.Wait()
				}
				stream <- heldReplyUsage()
				close(stream)
				<-ended
				synctest.Wait()
				if got := state.FirstOutputAt.Sub(state.StartedAt); got != time.Second {
					t.Errorf("the provider's first output took %v, want 1s", got)
				}
				switch {
				case test.refused:
					if state.TTFTMS != nil || state.ResponseError() == nil {
						t.Errorf("time to first token = %v and failure %v of a refused reply", state.TTFTMS, state.ResponseError())
					}
				case state.TTFTMS == nil || *state.TTFTMS != test.firstToken:
					t.Errorf("time to first token = %v, want %d", state.TTFTMS, test.firstToken)
				case state.ResponseError() != nil:
					t.Errorf("failure = %+v", state.ResponseError())
				}
			})
		})
	}
}

// heldReplyRun runs a held reply with the request's memory accounted, as far as the test lets the
// provider's stream go. cancelled says that the gateway ended the provider's call.
type heldReplyRun struct {
	state               *stogas.State
	reader              *sseStreamReader
	stream              chan *schemas.BifrostStreamChunk
	memory              *requestMemoryAdmission
	cancelled, finished chan struct{}
}

func startHeldReply(t *testing.T, budget int64, options ...redaction.Options) *heldReplyRun {
	t.Helper()
	return startHeldReplyTo(t, "I am ana@contoso.com", budget, options...)
}

func startHeldReplyTo(t *testing.T, text string, budget int64, options ...redaction.Options) *heldReplyRun {
	t.Helper()
	run := &heldReplyRun{
		state: heldReplyStateTo(t, text, options...), stream: make(chan *schemas.BifrostStreamChunk),
		memory: &requestMemoryAdmission{budget: budget}, cancelled: make(chan struct{}), finished: make(chan struct{}),
	}
	lease, ok := run.memory.acquire(0)
	if !ok {
		t.Fatal("the request was not admitted")
	}
	ctx := newTestRequest(t)
	ctx.memory = lease
	request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	t.Cleanup(cancel)
	end := sync.OnceFunc(func() { cancel(); close(run.cancelled) })
	run.reader = startTestStream(&Server{memory: run.memory}, ctx, request, run.state, run.stream, end, func() {
		lease.release()
		close(run.finished)
	})
	t.Cleanup(func() { _ = run.reader.Close() })
	return run
}

// requireFinished requires that the provider's last chunk ended its call, although its connection is
// still open, and that the request has ended with its memory free and that chunk's usage recorded.
func (r *heldReplyRun) requireFinished(t *testing.T) {
	t.Helper()
	select {
	case <-r.cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("the request went on after the provider's last chunk")
	}
	close(r.stream)
	<-r.finished
	if held := r.memory.reserved.Load(); held != 0 {
		t.Errorf("the request left %d bytes reserved", held)
	}
	signals, ok := r.state.Signals.(*stogas.StandardSignals)
	if !ok || signals.PromptTokens() != 7 || signals.CompletionTokens() != 3 {
		t.Errorf("usage = %#v", r.state.Signals)
	}
}

func (r *heldReplyRun) requireFailure(t *testing.T, code string) {
	t.Helper()
	failure := r.state.ResponseError()
	if failure == nil || failure.Error == nil || failure.Error.Code == nil || *failure.Error.Code != code {
		t.Errorf("failure = %+v, want %s", failure, code)
	}
}

// A reply that fails at the provider's last chunk ends there, also when the provider leaves its
// connection open.
func TestAReplyRefusedAtItsEndFinishesTheRequest(t *testing.T) {
	run := startHeldReply(t, 2*minimumRequestWeightBytes, refusePhones)
	go func() {
		run.stream <- heldReplyChunk("Call +44 20 ", false)
		run.stream <- heldReplyChunk("7123 4567", true)
		run.stream <- heldReplyUsage()
	}()
	if payload := requireSSEErrorPayload(t, readResponseBodyStream(t, run.reader)); payload["code"] != "redaction_refused" {
		t.Fatalf("error = %v", payload)
	}
	run.requireFinished(t)
	run.requireFailure(t, "redaction_refused")
}

// A client that leaves while its reply is held ends only the delivery: the provider's stream goes on
// to its usage, and the record keeps what the redaction found, also a refusal.
func TestAClientThatLeavesAHeldReply(t *testing.T) {
	for name, test := range map[string]struct {
		redaction redaction.Options
		code      string
	}{"replaced": {replaceSecrets, ""}, "refused": {refusePhones, "redaction_refused"}} {
		t.Run(name, func(t *testing.T) {
			run := startHeldReply(t, 2*minimumRequestWeightBytes, test.redaction)
			run.stream <- heldReplyChunk("Call +44 20 7123 4567. ", false)
			if err := run.reader.Close(); err != nil {
				t.Fatal(err)
			}
			run.stream <- heldReplyChunk(heldReplyFiller, true)
			run.stream <- heldReplyUsage()
			run.requireFinished(t)
			if run.state.TTFTMS != nil {
				t.Errorf("a client that left got its first token after %d ms", *run.state.TTFTMS)
			}
			if test.code != "" {
				run.requireFailure(t, test.code)
			} else if metrics := run.state.PluginMetrics.Redaction; metrics == nil || metrics.ResponseItemsRedacted != 1 || run.state.ResponseError() != nil {
				t.Errorf("metrics = %+v, failure = %+v", metrics, run.state.ResponseError())
			}
		})
	}
}

// A provider can close its stream without a chunk that ends it. The client then gets what was held.
func TestAHeldReplyEndsWithTheProvidersConnection(t *testing.T) {
	for name, options := range map[string]redaction.Options{"replace": replacePhones, "secrets": replaceSecrets, "refuse": refusePhones} {
		t.Run(name, func(t *testing.T) {
			run := startHeldReply(t, 2*minimumRequestWeightBytes, options)
			go func() {
				run.stream <- heldReplyChunk("Ask for the invoice", false)
				run.stream <- heldReplyChunk(" and call back.", false)
				close(run.stream)
			}()
			body := readResponseBodyStream(t, run.reader)
			if got := strings.Join(heldReplyContents(t, body), ""); got != "Ask for the invoice and call back." {
				t.Fatalf("contents = %q in %q", got, body)
			}
			<-run.finished
			if held := run.memory.reserved.Load(); held != 0 {
				t.Errorf("the request left %d bytes reserved", held)
			}
		})
	}
}

// A provider's failure ends a reply of which the client has the start. The client keeps that start,
// and gets the failure and none of the text that a redaction could still change.
func TestAProviderFailureKeepsTheHeldEndOfAReply(t *testing.T) {
	run := startHeldReply(t, 2*minimumRequestWeightBytes, replacePhones)
	go func() {
		for range 12 {
			run.stream <- heldReplyChunk(heldReplyFiller, false)
		}
		run.stream <- heldReplyChunk("Last words: call +44 20 7123", false)
		status, kind := http.StatusBadGateway, "upstream_error"
		run.stream <- &schemas.BifrostStreamChunk{BifrostError: &schemas.BifrostError{StatusCode: &status, Type: &kind, Error: &schemas.ErrorField{Type: &kind, Message: "upstream closed the stream"}}}
		close(run.stream)
	}()
	body := readResponseBodyStream(t, run.reader)
	if !strings.Contains(body, heldReplyFiller) || strings.Contains(body, "Last words") || !strings.Contains(body, `"error"`) {
		t.Fatalf("body = %q", body)
	}
	<-run.finished
	if held := run.memory.reserved.Load(); held != 0 {
		t.Errorf("the request left %d bytes reserved", held)
	}
}

// A reply that is larger than the request's memory while it is held fails with the gateway's own
// failure, and frees what it took.
func TestAHeldReplyIsBoundByTheRequestsMemory(t *testing.T) {
	run := startHeldReply(t, minimumRequestWeightBytes+1<<20, replaceSecrets)
	go func() {
		for range 64 {
			run.stream <- heldReplyChunk(strings.Repeat("a", 64<<10), false)
		}
		run.stream <- heldReplyChunk(".", true)
		run.stream <- heldReplyUsage()
	}()
	if payload := requireSSEErrorPayload(t, readResponseBodyStream(t, run.reader)); payload["code"] != "gateway_capacity_exceeded" {
		t.Fatalf("error = %v", payload)
	}
	run.requireFinished(t)
	run.requireFailure(t, "gateway_capacity_exceeded")
}

// A model that repeats the placeholder of a long value makes the reply grow by that value each time.
// The growth counts toward the request's memory before it is made.
func TestARepeatedLongValueIsBoundByTheRequestsMemory(t *testing.T) {
	address := "ana." + strings.Repeat("b", 48) + "@" + strings.Repeat(strings.Repeat("c", 60)+".", 3) + "contoso.com"
	run := startHeldReplyTo(t, "I am "+address, minimumRequestWeightBytes+1<<20, restoreEmails)
	go func() {
		run.stream <- heldReplyChunk("Mail <EMAIL_ADDRESS_1> now. ", false)
		run.stream <- heldReplyChunk(strings.Repeat("<EMAIL_ADDRESS_1>", 16<<10), true)
		run.stream <- heldReplyUsage()
	}()
	body := readResponseBodyStream(t, run.reader)
	if !strings.Contains(body, "Mail "+address+" now. ") || !strings.Contains(body, "gateway_capacity_exceeded") || len(body) > 4096 {
		t.Fatalf("the client got %d bytes: %.600q", len(body), body)
	}
	run.requireFinished(t)
	run.requireFailure(t, "gateway_capacity_exceeded")
}
