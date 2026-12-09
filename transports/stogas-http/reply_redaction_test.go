package stogashttp

import (
	"encoding/json"
	"net/http"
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

// heldReplyState is a streamed Chat Completions request whose policy reads the reply for phone
// numbers, and for secrets too when asked. The detectors of secrets have no bound on the text
// that decides a match, so they hold the reply until the provider's stream ends.
func heldReplyState(t *testing.T, action redaction.Action, secrets bool) *stogas.State {
	t.Helper()
	presets := []redaction.Pattern{redaction.PatternPhoneNumber}
	if secrets {
		presets = append(presets, redaction.PatternAPIKeysAndSecrets)
	}
	policy, err := redaction.CompilePolicy(redaction.Options{Patterns: presets, Parts: redaction.PartsOf(redaction.PartResponse), Action: action})
	if err != nil {
		t.Fatal(err)
	}
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		Method: http.MethodPost, Path: mustCatalogPath(t, catalog.RouteChat), RedactionPolicy: policy,
		Body: []byte(`{"model":"openai-gpt-5.6-sol","stream":true,"messages":[{"role":"user","content":"hello"}]}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	return &stogas.State{Pair: stogas.Pair{Adapter: stogas.DefaultAdapter{}, Resolution: resolution}, StartedAt: time.Now()}
}

// readHeldReply reads what the client of a stream gets, and gives what it has got so far.
func readHeldReply(reader *sseStreamReader) (sent func() string, ended <-chan struct{}) {
	var lock sync.Mutex
	var body strings.Builder
	done := make(chan struct{})
	go func() {
		defer close(done)
		buffer := make([]byte, 4096)
		for {
			n, err := reader.Read(buffer)
			lock.Lock()
			body.Write(buffer[:n])
			lock.Unlock()
			if err != nil {
				return
			}
		}
	}()
	return func() string {
		lock.Lock()
		defer lock.Unlock()
		return body.String()
	}, done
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
		response.Usage = &schemas.BifrostLLMUsage{PromptTokens: 7, CompletionTokens: 3, TotalTokens: 10}
	}
	return &schemas.BifrostStreamChunk{BifrostChatResponse: response}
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
// waits for them.
func TestStreamGivesARedactedReplyBehindTheProvider(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := newTestRequest(t)
		request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
		defer cancel()
		state := heldReplyState(t, redaction.ActionReplace, false)
		stream := make(chan *schemas.BifrostStreamChunk)
		reader := startTestStream(&Server{}, ctx, request, state, stream, cancel, nil)
		defer reader.Close()
		sent, ended := readHeldReply(reader)

		stream <- heldReplyChunk("Call +44 20 ", false)
		stream <- heldReplyChunk("7123 4567 today. ", false)
		synctest.Wait()
		if contents := heldReplyContents(t, sent()); len(contents) != 0 {
			t.Fatalf("the client got %q before a later chunk could no longer change it", contents)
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

// The client of a reply whose detectors have no bound gets no text until the provider's stream
// ends, and then every event that the provider sent, with each text changed whole.
func TestStreamHoldsAReplyWhoseDetectorsHaveNoBound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := newTestRequest(t)
		request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
		defer cancel()
		state := heldReplyState(t, redaction.ActionReplace, true)
		stream := make(chan *schemas.BifrostStreamChunk)
		reader := startTestStream(&Server{}, ctx, request, state, stream, cancel, nil)
		defer reader.Close()
		sent, ended := readHeldReply(reader)

		stream <- heldReplyChunk("Call +44 20 ", false)
		stream <- heldReplyChunk("7123 4567 today", false)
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
		close(stream)
		<-ended

		body := sent()
		contents := heldReplyContents(t, body)
		if len(contents) != 15 || contents[0] != "Call <PHONE_NUMBER> today"+strings.Repeat(heldReplyFiller, 12)+"." || strings.Join(contents[1:], "") != "" {
			t.Fatalf("contents = %q", contents)
		}
		if strings.Contains(body, "7123") || !strings.Contains(body, "data: [DONE]") {
			t.Fatalf("body = %q", body)
		}
		if metrics := state.PluginMetrics.Redaction; metrics == nil || metrics.ResponseItemsRedacted != 1 {
			t.Fatalf("metrics = %+v", metrics)
		}
	})
}

// A reply that a redaction refuses gives the client the refusal and none of its text.
func TestStreamRefusesAHeldReply(t *testing.T) {
	ctx := newTestRequest(t)
	request, cancel := schemas.NewBifrostContextWithCancel(t.Context())
	defer cancel()
	state := heldReplyState(t, redaction.ActionRefuse, false)
	stream := make(chan *schemas.BifrostStreamChunk)
	reader := startTestStream(&Server{}, ctx, request, state, stream, cancel, nil)
	defer reader.Close()
	go func() {
		stream <- heldReplyChunk("Call +44 20 ", false)
		stream <- heldReplyChunk("7123 4567", true)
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
	state := heldReplyState(t, redaction.ActionReplace, false)
	stream := make(chan *schemas.BifrostStreamChunk)
	reader := startTestStream(&Server{}, ctx, request, state, stream, cancel, nil)
	defer reader.Close()
	go func() {
		stream <- heldReplyChunk("Call +44 20 7123 4567 or ask", false)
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
		state := heldReplyState(t, redaction.ActionRefuse, false)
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
		Body: []byte(`{"model":"openai-gpt-5.6-sol","stream":true,"response_format":{"type":"json_object"},"messages":[{"role":"user","content":"Reply in JSON and call it \"draft\" for now"}]}`),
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
