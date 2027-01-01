package stogas

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
	"github.com/maximhq/bifrost/transports/stogas/replybody"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

var (
	responsePart  = redaction.PartsOf(redaction.PartResponse)
	restoreEmails = redaction.Options{Patterns: []redaction.Pattern{redaction.PatternEmailAddress}, Action: redaction.ActionRestore}
	restoreQuotes = redaction.Options{CustomPatterns: []redaction.CustomPattern{{Expression: `"draft"`}}, Action: redaction.ActionRestore}
	replacePhones = redaction.Options{Patterns: []redaction.Pattern{redaction.PatternPhoneNumber}, Parts: responsePart}
	recordPhones  = redaction.Options{Patterns: []redaction.Pattern{redaction.PatternPhoneNumber}, Parts: responsePart, Action: redaction.ActionRecord}
	refusePhones  = redaction.Options{Patterns: []redaction.Pattern{redaction.PatternPhoneNumber}, Parts: responsePart, Action: redaction.ActionRefuse}
	// replaceOpen has a pattern whose match has no longest length.
	replaceOpen = redaction.Options{CustomPatterns: []redaction.CustomPattern{{Expression: `case [0-9]+`}}, Parts: responsePart}
)

// redactionPolicyOf returns the policy of the redactions given together.
func redactionPolicyOf(t testing.TB, options ...redaction.Options) *redaction.Policy {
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
	return policy
}

// replyRedactionOf returns the redaction of a reply to a request that held the text, under the
// redactions given.
func replyRedactionOf(t testing.TB, requestText string, options ...redaction.Options) *ReplyRedaction {
	t.Helper()
	policy := redactionPolicyOf(t, options...)
	values := restoredValues(t, policy, requestText)
	// A resolved request has the clock that the record takes the redaction's time from.
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Path: "/v1/chat/completions", Body: []byte(`{"model":"deployment:anthropic-claude-haiku-5-5","messages":[{"role":"user","content":"hi"}]}`)})
	if err != nil {
		t.Fatal(err)
	}
	state := testState(&State{Resolution: resolution})
	return newReplyRedaction(state, func() *redaction.Redactor { return redaction.NewReply(policy, values) }, nil)
}

// restoredValues are the values that the reply to a request with the text gets back.
func restoredValues(t testing.TB, policy *redaction.Policy, requestText string) *redaction.Restorer {
	t.Helper()
	messages, err := json.Marshal([]any{map[string]string{"role": "user", "content": requestText}})
	if err != nil {
		t.Fatal(err)
	}
	request := redaction.NewWithPolicy(policy)
	if err := request.RedactRequestFields(map[string]json.RawMessage{"messages": messages}, redaction.SurfaceChat, nil); err != nil {
		t.Fatal(err)
	}
	return request.Restorer()
}

// streamReply gives the chunks of a stream to its redaction one after the other, and returns how many
// of them the client had when the stream ended.
func streamReply(reply *ReplyRedaction, chunks []*schemas.BifrostStreamChunk) (early int, err error) {
	for _, chunk := range chunks {
		ready, err := reply.Add([]*schemas.BifrostStreamChunk{chunk})
		if err != nil {
			return early, err
		}
		early += ready
	}
	rest, err := reply.End()
	if err == nil && early+rest != len(chunks) {
		err = fmt.Errorf("the client got %d of %d chunks", early+rest, len(chunks))
	}
	return early, err
}

func chatDelta(choice int, delta schemas.ChatStreamResponseChoiceDelta) *schemas.BifrostStreamChunk {
	return &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
		Index: choice, ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &delta},
	}}}}
}

func chatText(choice int, content string) *schemas.BifrostStreamChunk {
	return chatDelta(choice, schemas.ChatStreamResponseChoiceDelta{Content: &content})
}

func chatReasoning(text string, details ...schemas.ChatReasoningDetails) *schemas.BifrostStreamChunk {
	return chatDelta(0, schemas.ChatStreamResponseChoiceDelta{Reasoning: &text, ReasoningDetails: details})
}

func chatArguments(index uint16, arguments string) *schemas.BifrostStreamChunk {
	return chatDelta(0, schemas.ChatStreamResponseChoiceDelta{ToolCalls: []schemas.ChatAssistantMessageToolCall{
		{Index: index, Function: schemas.ChatAssistantMessageToolCallFunction{Arguments: arguments}},
	}})
}

func chatCustomInput(index uint16, input string) *schemas.BifrostStreamChunk {
	return chatDelta(0, schemas.ChatStreamResponseChoiceDelta{ToolCalls: []schemas.ChatAssistantMessageToolCall{
		{Index: index, Type: new("custom"), Custom: &schemas.ChatAssistantMessageToolCallCustom{Input: input}},
	}})
}

func responsesChunk(event schemas.BifrostResponsesStreamResponse) *schemas.BifrostStreamChunk {
	return &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: &event}
}

func responsesDelta(eventType schemas.ResponsesStreamResponseType, output, content int, delta string) *schemas.BifrostStreamChunk {
	return responsesChunk(schemas.BifrostResponsesStreamResponse{Type: eventType, OutputIndex: &output, ContentIndex: &content, Delta: &delta})
}

// shellDelta is what a command of a hosted shell's call wrote, as a Responses stream gives it.
func shellDelta(output, command int, stdout, stderr *string) *schemas.BifrostStreamChunk {
	return responsesChunk(schemas.BifrostResponsesStreamResponse{
		Type: schemas.ResponsesStreamResponseTypeShellCallOutputContentDelta, OutputIndex: &output, CommandIndex: &command,
		ShellOutputDelta: &schemas.ResponsesShellCallOutputDelta{Stdout: stdout, Stderr: stderr},
	})
}

func itemDone(output int) *schemas.BifrostStreamChunk {
	return responsesChunk(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputItemDone, OutputIndex: &output})
}

// claudeEvent is a chunk of a Messages stream that carries one of Claude's events.
func claudeEvent(raw string) *schemas.BifrostStreamChunk {
	event := schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeProviderRawEvent}
	event.ExtraFields.RawResponse = raw
	return responsesChunk(event)
}

func claudeEventText(chunk *schemas.BifrostStreamChunk) string {
	raw, _ := chunk.BifrostResponsesStreamResponse.ExtraFields.RawResponse.(string)
	return raw
}

func claudeDelta(block int, kind, field, text string) *schemas.BifrostStreamChunk {
	raw, _ := json.Marshal(map[string]any{"type": "content_block_delta", "index": block, "delta": map[string]string{"type": kind, field: text}})
	return claudeEvent(string(raw))
}

// A value that spans chunks is replaced where it starts, and the rest of it leaves the chunks after
// it. A text without a match keeps its deltas.
func TestReplyRedactionChangesAStreamedChatReply(t *testing.T) {
	t.Parallel()
	reply := replyRedactionOf(t, "I am a@corp.io", restoreEmails, replacePhones)
	chunks := []*schemas.BifrostStreamChunk{
		chatText(0, "Call +44 20 "),
		chatText(1, "Second "),
		chatText(0, "7123 4567 or <EMAIL_ADD"),
		chatText(1, "choice"),
		chatText(0, "RESS_1>."),
		chatArguments(0, `{"to":"<EMAIL_`),
		chatArguments(1, `{"n":1}`),
		chatArguments(0, `ADDRESS_1>"}`),
		chatCustomInput(2, "dial +44 20 7123"),
		chatCustomInput(2, " 4567 for <EMAIL_ADDRESS_1>"),
		chatDelta(0, schemas.ChatStreamResponseChoiceDelta{Refusal: new("Not +44 20 7123 4567")}),
		chatReasoning("+44 20 7123 4567 <EMAIL_ADDRESS_1>", schemas.ChatReasoningDetails{Text: new("+44 20 7123 4567")}),
	}
	if _, err := streamReply(reply, chunks); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, chunk := range chunks {
		replyDeltasWithEmpty(chunk, func(text string) { got = append(got, text) })
	}
	want := []string{
		"Call <PHONE_NUMBER>", "Second ", " or ", "choice", "a@corp.io.",
		// JSON changes as a whole, in its first chunk.
		`{"to":"a@corp.io"}`, `{"n":1}`, "",
		"dial <PHONE_NUMBER>", " for a@corp.io",
		"Not <PHONE_NUMBER>",
		// Reasoning gets no value back.
		"<PHONE_NUMBER> <EMAIL_ADDRESS_1>", "<PHONE_NUMBER>",
	}
	if !slices.Equal(got, want) {
		t.Errorf("deltas\n  got %q\n want %q", got, want)
	}
	if metrics := reply.state.ProcessingMetrics.Redaction; metrics == nil || metrics.ResponseItemsRedacted != 5 || metrics.ItemsRestored != 3 {
		t.Errorf("metrics = %+v", metrics)
	}
}

// replyDeltasWithEmpty visits the texts of a Chat Completions chunk, also one that a change emptied.
func replyDeltasWithEmpty(chunk *schemas.BifrostStreamChunk, visit func(string)) {
	delta := chunk.BifrostChatResponse.Choices[0].Delta
	for _, text := range []*string{delta.Content, delta.Refusal, delta.Reasoning} {
		if text != nil {
			visit(*text)
		}
	}
	for _, call := range delta.ToolCalls {
		if call.Custom != nil {
			visit(call.Custom.Input)
		} else {
			visit(call.Function.Arguments)
		}
	}
	for _, detail := range delta.ReasoningDetails {
		visit(stringValue(detail.Text))
	}
}

// A hosted shell streams what a command wrote as an object of two texts, and each is changed as any
// other text of the reply.
func TestReplyRedactionChangesAStreamedShellOutput(t *testing.T) {
	t.Parallel()
	chunks := func() []*schemas.BifrostStreamChunk {
		return []*schemas.BifrostStreamChunk{
			shellDelta(0, 0, new("Call +44 20 "), new("dial +44 20 7123")),
			shellDelta(0, 1, new("other command 4567"), nil),
			shellDelta(0, 0, new("7123 4567"), new(" 4567 failed")),
		}
	}
	replaced := chunks()
	reply := replyRedactionOf(t, "hello", replacePhones)
	if _, err := streamReply(reply, replaced); err != nil {
		t.Fatal(err)
	}
	for i, want := range [][2]string{{"Call <PHONE_NUMBER>", "dial <PHONE_NUMBER>"}, {"other command 4567", ""}, {"", " failed"}} {
		delta := replaced[i].BifrostResponsesStreamResponse.ShellOutputDelta
		if got := [2]string{stringValue(delta.Stdout), stringValue(delta.Stderr)}; got != want {
			t.Errorf("delta %d = %q, want %q", i, got, want)
		}
	}
	// The event of a delta is not read again alone, where a value that spans deltas has no match.
	encoded := []byte(`{"delta":{"stdout":"+44 20 7123 4567"}}`)
	if out, err := reply.Event(replaced[0].BifrostResponsesStreamResponse, encoded); err != nil || string(out) != string(encoded) {
		t.Errorf("a delta was read twice: %s err=%v", out, err)
	}
	var refused *redaction.RefusedError
	if _, err := streamReply(replyRedactionOf(t, "hello", refusePhones), chunks()); !errors.As(err, &refused) {
		t.Fatalf("a value that spans the deltas of a shell's output was not refused: %v", err)
	}
}

// A reply that a redaction refuses gives no chunk before its end. The failure names the kind of
// value, and the record the first policy that refuses it.
func TestReplyRedactionRefusesAStreamedReply(t *testing.T) {
	t.Parallel()
	redacts := func(preset, action string) string {
		return `"redaction":{"presets":["` + preset + `"],"parts":["response"],"action":"` + action + `"}`
	}
	sources := []policy.ScopedSource{{Scope: policy.OrganizationScope}, {Scope: policy.FolderScope}, {Scope: policy.FolderScope}, {Scope: policy.KeyScope}}
	versions := billing.PolicyVersions{{ID: "organization"}, {ID: "outer"}, {ID: "inner"}, {ID: "key"}}
	for i, settings := range []string{redacts("email_address", "refuse"), redacts("phone_number", "record"), `"rules":{"calls":{` + redacts("phone_number", "refuse") + `}}`, redacts("phone_number", "refuse")} {
		var err error
		if sources[i].Value, err = policy.CompileSource([]byte("{" + settings + "}")); err != nil {
			t.Fatal(err)
		}
	}
	config, err := policy.ComposeSources(sources)
	if err != nil {
		t.Fatal(err)
	}
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{Path: "/v1/chat/completions", Policy: config, PolicyVersions: &versions,
		Body: []byte(`{"model":"deployment:anthropic-claude-haiku-5-5","messages":[{"role":"user","content":"hi"}]}`)})
	if err != nil {
		t.Fatal(err)
	}
	state := testState(&State{Resolution: resolution, Authorization: &billing.Authorization{AuthorizedBilledCostUSD: mustMoney("0")}, UpstreamCostUSD: "0", StartedAt: time.Now()})
	_, err = streamReply(NewReplyRedaction(state, nil), []*schemas.BifrostStreamChunk{chatText(0, "Call +44 20 "), chatText(0, "7123 4567")})
	failure := ReplyRedactionError(resolution, err)
	if *failure.StatusCode != 400 || *failure.Error.Code != "redaction_refused" || failure.Error.Message != "Policy refuses a response that matches <PHONE_NUMBER>" {
		t.Fatalf("failure=%+v %+v", failure, failure.Error)
	}
	state.ProcessingError = failure
	want := billing.EventError{Code: "redaction_refused", Status: 400, Policy: billing.PolicyName{Scope: policy.FolderScope, ID: "inner"}, Rule: "calls"}
	if event := PrepareFinalState(state); event == nil || event.GatewayError == nil || *event.GatewayError != want {
		t.Fatalf("event=%+v, want %+v", event, want)
	}
}

// What a stream holds whole, such as a citation or the result of a hosted tool, is refused before the
// client gets anything of the reply, and a piece of a text waits for the end of its text.
func TestCheckRefusesWhatAnEventHoldsWhole(t *testing.T) {
	t.Parallel()
	piece := "+44 20 7123 4567"
	for _, test := range []struct {
		name    string
		event   *schemas.BifrostResponsesStreamResponse
		encoded string
		refuses bool
	}{
		{"citation of a chat chunk", nil, `{"choices":[{"delta":{"annotations":[{"type":"url_citation","url_citation":{"title":"+44 20 7123 4567"}}]}}]}`, true},
		{"piece of a chat text", nil, `{"choices":[{"delta":{"content":"+44 20 7123 4567"}}]}`, false},
		{"result of a hosted tool", &schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputItemDone},
			`{"type":"response.output_item.done","item":{"type":"mcp_call","output":"{\"phone\":\"+44 20 7123 4567\"}"}}`, true},
		{"annotation", &schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputTextAnnotationAdded},
			`{"type":"response.output_text.annotation.added","annotation":{"type":"url_citation","url":"https://x.test","title":"+44 20 7123 4567"}}`, true},
		{"piece of a Responses text", &schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputTextDelta, Delta: &piece},
			`{"type":"response.output_text.delta","delta":"+44 20 7123 4567"}`, false},
	} {
		var refused *redaction.RefusedError
		if err := replyRedactionOf(t, "hello", refusePhones).Check(test.event, []byte(test.encoded)); errors.As(err, &refused) != test.refuses || err != nil && !test.refuses {
			t.Errorf("%s: err = %v", test.name, err)
		}
		// Only a refusal needs the check: every other change is made when the client gets the event.
		if err := replyRedactionOf(t, "hello", replacePhones).Check(test.event, []byte(test.encoded)); err != nil {
			t.Errorf("%s: a reply that nothing refuses was checked: %v", test.name, err)
		}
	}
}

// Google's search suggestions are HTML that shows the searches that the model wrote, which no item of the
// reply holds, and Google allows them only unchanged. One that shows a value which a redaction replaces is
// left out, whole and at the end of a stream, and the others stay. Their styles and links match nothing.
func TestReplyRedactionLeavesOutASearchSuggestionThatShowsAMatch(t *testing.T) {
	t.Parallel()
	suggestion := func(capture, name string) string {
		_, grounding := geminiRecordedReply(t, exchange(t, providerCapture(t, "google-cloud/generate-content-"+capture), name))
		return grounding.SearchEntryPoint.RenderedContent
	}
	moons := suggestion("several-searches", "one search after another in a stream")
	football := suggestion("grounding-tools", "Web Grounding for Enterprise")
	if strings.Count(moons, "&quot;moons of Saturn&quot; &quot;most recently") != 1 || !strings.Contains(football, ">winner of 2022 FIFA World Cup<") {
		t.Fatal("the recorded suggestions show other searches")
	}
	// Google writes the placeholder of a value that a redaction restores as any other text of a search.
	restored := strings.ReplaceAll(moons, "&quot;moons of Saturn&quot;", "&lt;CUSTOM_PII_1&gt;")
	pattern := func(expression string, action redaction.Action, parts redaction.Parts) redaction.Options {
		return redaction.Options{CustomPatterns: []redaction.CustomPattern{{Expression: expression}}, Action: action, Parts: parts}
	}
	for _, test := range []struct {
		name              string
		option            redaction.Options
		suggestions, want []string
		summary           redaction.Summary
		refused           bool
	}{
		{"replaced", pattern(`"moons of Saturn" "most|confirmed moons`, redaction.ActionReplace, responsePart),
			[]string{moons, football}, []string{football}, redaction.Summary{ItemsRedacted: 2}, false},
		{"replaced in the only one", pattern(`FIFA`, redaction.ActionReplace, responsePart),
			[]string{football}, []string{}, redaction.Summary{ItemsRedacted: 1}, false},
		{"after the styles", pattern(`FIFA`, redaction.ActionReplace, responsePart),
			[]string{"<style>.chip{}</style>FIFA"}, []string{}, redaction.Summary{ItemsRedacted: 1}, false},
		{"in what the page hides", pattern(`carousel|logo-light|grounding-api-redirect|4285F4`, redaction.ActionReplace, responsePart),
			[]string{moons, football}, []string{moons, football}, redaction.Summary{}, false},
		{"recorded", pattern(`FIFA`, redaction.ActionRecord, responsePart),
			[]string{moons, football}, []string{moons, football}, redaction.Summary{ItemsRecorded: 1}, false},
		{"restored", pattern(`"moons of Saturn"`, redaction.ActionRestore, 0),
			[]string{restored}, []string{restored}, redaction.Summary{}, false},
		{"refused", pattern(`FIFA`, redaction.ActionRefuse, responsePart),
			[]string{moons, football}, nil, redaction.Summary{}, true},
	} {
		body, err := json.Marshal(map[string]any{"id": "resp_1", "output": []any{}, "provider_extra_fields": map[string]any{"search_suggestions": test.suggestions}})
		if err != nil {
			t.Fatal(err)
		}
		// The whole reply, and the event that ends a stream, by the names of their views.
		for view, change := range map[string]func(*ReplyRedaction) ([]byte, error){
			"": func(reply *ReplyRedaction) ([]byte, error) {
				reply.state.Resolution.Route = catalog.RouteResponses
				return reply.Response(body)
			},
			"response.completed": func(reply *ReplyRedaction) ([]byte, error) {
				event, err := reply.Event(&schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeCompleted},
					[]byte(`{"type":"response.completed","response":`+string(body)+`}`))
				return []byte(gjson.GetBytes(event, "response").Raw), err
			},
		} {
			reply := replyRedactionOf(t, `Who found the "moons of Saturn"?`, test.option)
			changed, err := change(reply)
			var refused *redaction.RefusedError
			if errors.As(err, &refused) != test.refused || err != nil && !test.refused {
				t.Errorf("%s, %q: %v", test.name, view, err)
			}
			if err != nil {
				continue
			}
			var shown struct {
				Extra struct {
					Suggestions []string `json:"search_suggestions"`
				} `json:"provider_extra_fields"`
			}
			if err := json.Unmarshal(changed, &shown); err != nil {
				t.Fatalf("%s, %q: %v in %s", test.name, view, err, changed)
			}
			if !slices.Equal(shown.Extra.Suggestions, test.want) {
				t.Errorf("%s, %q: the client got %d suggestions, want %d", test.name, view, len(shown.Extra.Suggestions), len(test.want))
			}
			summary := *reply.view(view).redactor.Summary()
			summary.DurationUS = 0
			if summary != test.summary {
				t.Errorf("%s, %q: the record counts %+v, want %+v", test.name, view, summary, test.summary)
			}
		}
	}
}

// A reply that only gets values back streams as it arrives. A chunk waits only while its text ends in
// what may become a placeholder, and so do the chunks after it.
func TestReplyRedactionStreamsAReplyThatOnlyRestores(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		messages bool
		steps    []restoreStep
	}{
		"chat": {steps: []restoreStep{
			{chatReasoning("think <EMAIL_ADDRESS_1> and <EMAIL"), 1, "think <EMAIL_ADDRESS_1> and <EMAIL"},
			{chatText(0, "Mail "), 2, "Mail "},
			{chatText(0, "a < b and <EMAIL"), 2, "a < b and "},
			{chatText(1, "other choice"), 2, "other choice"},
			{chatText(0, "_ADDRESS_1> now"), 5, "a@corp.io now"},
			{chatArguments(0, `{"to":"<`), 5, `{"to":"`},
			{chatArguments(0, `EMAIL_ADDRESS_1>"}`), 7, `a@corp.io"}`},
			{chatText(0, "<EMAIL_ADDRESS_2> ends in <"), 7, "<EMAIL_ADDRESS_2> ends in <"},
		}},
		"messages": {messages: true, steps: []restoreStep{
			{claudeDelta(0, "thinking_delta", "thinking", "see <EMAIL"), 1, "see <EMAIL"},
			{claudeDelta(1, "text_delta", "text", "Mail <EMAIL"), 1, "Mail "},
			{claudeDelta(1, "text_delta", "text", "_ADDRESS_1> now, "), 3, "a@corp.io now, "},
			{claudeDelta(1, "text_delta", "text", "a < b and <"), 3, "a < b and <"},
			{claudeEvent(`{"type":"content_block_stop","index":1}`), 5, ""},
			{claudeEvent(`{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":5}}`), 6, ""},
		}},
	} {
		reply := replyRedactionOf(t, "I am a@corp.io", restoreEmails)
		reply.state.Resolution.Messages = test.messages
		sent := 0
		for index, step := range test.steps {
			ready, err := reply.Add([]*schemas.BifrostStreamChunk{step.chunk})
			if err != nil {
				t.Fatal(err)
			}
			if sent += ready; sent != step.sent {
				t.Errorf("%s: the client has %d chunks after chunk %d, want %d", name, sent, index, step.sent)
			}
		}
		if _, err := reply.End(); err != nil {
			t.Fatal(err)
		}
		for index, step := range test.steps {
			got := ""
			if test.messages {
				delta := gjson.Get(claudeEventText(step.chunk), "delta")
				got = delta.Get("text").String() + delta.Get("thinking").String()
			} else {
				replyDeltas(step.chunk, func(_ any, delta *string, _ bool) { got += *delta })
			}
			if got != step.want {
				t.Errorf("%s: chunk %d = %q, want %q", name, index, got, step.want)
			}
		}
		if metrics := reply.state.ProcessingMetrics.Redaction; metrics == nil || metrics.ItemsRestored == 0 || metrics.ItemsRestored > 2 {
			t.Errorf("%s: metrics = %+v", name, metrics)
		}
	}
}

// restoreStep is a chunk of a stream, how many chunks the client has once it arrived, and what the
// chunk's text becomes.
type restoreStep struct {
	chunk *schemas.BifrostStreamChunk
	sent  int
	want  string
}

// The first delta of a text that starts with a placeholder gets its value, so the first token that
// the client gets has text.
func TestTheFirstChunkOfAStreamHasText(t *testing.T) {
	t.Parallel()
	reply := replyRedactionOf(t, "I am a@corp.io", restoreEmails)
	chunks := []*schemas.BifrostStreamChunk{chatText(0, "<EMA"), chatText(0, "IL_ADDRE"), chatText(0, "SS_1>"), chatText(0, ", hello")}
	for index, want := range []int{0, 0, 3, 1} {
		if ready, err := reply.Add([]*schemas.BifrostStreamChunk{chunks[index]}); err != nil || ready != want {
			t.Fatalf("chunk %d: ready = %d, err = %v, want %d", index, ready, err, want)
		}
	}
	for index, want := range []string{"a@corp.io", "", "", ", hello"} {
		if got := *chunks[index].BifrostChatResponse.Choices[0].Delta.Content; got != want {
			t.Errorf("chunk %d = %q, want %q", index, got, want)
		}
	}
}

// Claude signs its reasoning after the text, and refuses it changed in a later turn. A text that the
// policy replaces values in therefore waits for its signature, which lets it go out as Claude wrote
// it. Reasoning without a signature changes when the stream ends.
func TestClaudesSignedReasoningStaysInAChatStream(t *testing.T) {
	t.Parallel()
	const thought = "They gave +44 20 7123 4567."
	signature := chatDelta(0, schemas.ChatStreamResponseChoiceDelta{ReasoningDetails: []schemas.ChatReasoningDetails{{Index: 0, Signature: new("sig")}}})
	thinking := func() *schemas.BifrostStreamChunk {
		return chatReasoning(thought, schemas.ChatReasoningDetails{Index: 0, Text: schemas.Ptr(thought)})
	}
	for name, test := range map[string]struct {
		signs, signed bool
		sent          []int
		want          string
	}{
		"signed":               {true, true, []int{0, 2}, thought},
		"without a signature":  {true, false, []int{0, 0}, "They gave <PHONE_NUMBER>."},
		"model without a sign": {false, false, []int{0, 0}, "They gave <PHONE_NUMBER>."},
	} {
		reply := replyRedactionOf(t, "hello", replacePhones)
		reply.signs = test.signs
		chunks := []*schemas.BifrostStreamChunk{thinking(), chatText(0, "Noted.")}
		if test.signed {
			chunks[1] = signature
		}
		for index, want := range test.sent {
			if ready, err := reply.Add([]*schemas.BifrostStreamChunk{chunks[index]}); err != nil || ready != want {
				t.Fatalf("%s: chunk %d: ready = %d, err = %v, want %d", name, index, ready, err, want)
			}
		}
		if _, err := reply.End(); err != nil {
			t.Fatal(err)
		}
		delta := chunks[0].BifrostChatResponse.Choices[0].Delta
		if *delta.Reasoning != test.want || *delta.ReasoningDetails[0].Text != test.want {
			t.Errorf("%s: reasoning = %q, detail = %q, want %q", name, *delta.Reasoning, *delta.ReasoningDetails[0].Text, test.want)
		}
	}
	// The reasoning of a model that signs none streams: the client has it before the stream ends. So
	// does Claude's when no redaction replaces in it, because restoring leaves reasoning as it is.
	long := strings.Repeat("The quarterly review covers shipping and returns. ", 40)
	for _, test := range []struct {
		signs, waits bool
		options      redaction.Options
	}{{false, false, replacePhones}, {true, true, replacePhones}, {true, false, restoreEmails}} {
		reply := replyRedactionOf(t, "I am a@corp.io", test.options)
		reply.signs = test.signs
		var chunks []*schemas.BifrostStreamChunk
		for _, piece := range pieces(long, 50) {
			chunks = append(chunks, chatReasoning(piece))
		}
		if early, err := streamReply(reply, chunks); err != nil || test.waits == (early > 0) {
			t.Errorf("signs = %t, %v: the client had %d of %d chunks, err = %v", test.signs, test.options.Action, early, len(chunks), err)
		}
	}
}

// Thinking keeps its text in the events and the message that a Messages client gets, as Claude signed
// it, and so do identifiers and encrypted values. Every other text changes, citations too.
func TestReplyRedactionChangesClaudesEventsAndMessage(t *testing.T) {
	t.Parallel()
	reply := replyRedactionOf(t, "I am a@corp.io", restoreEmails, replacePhones)
	reply.state.Resolution.Messages = true
	for _, test := range []struct{ event, want string }{
		{`{"type":"content_block_start","index":1,"content_block":{"type":"text","text":"<EMAIL_ADDRESS_1> +44 20 7123 4567"}}`,
			`{"type":"content_block_start","index":1,"content_block":{"type":"text","text":"a@corp.io <PHONE_NUMBER>"}}`},
		{`{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"<EMAIL_ADDRESS_1> +44 20 7123 4567","signature":"sig"}}`, ""},
		{`{"type":"content_block_start","index":0,"content_block":{"type":"redacted_thinking","data":"+44 20 7123 4567"}}`, ""},
		{`{"type":"content_block_start","index":3,"content_block":{"type":"web_search_tool_result","tool_use_id":"srvtoolu_1","content":[{"type":"web_search_result","title":"+44 20 7123 4567","encrypted_content":"+44 20 7123 4567"}]}}`,
			`{"type":"content_block_start","index":3,"content_block":{"type":"web_search_tool_result","tool_use_id":"srvtoolu_1","content":[{"type":"web_search_result","title":"<PHONE_NUMBER>","encrypted_content":"+44 20 7123 4567"}]}}`},
		{`{"type":"content_block_delta","index":1,"delta":{"type":"citations_delta","citation":{"type":"web_search_result_location","cited_text":"dial +44 20 7123 4567","encrypted_index":"+44 20 7123 4567"}}}`,
			`{"type":"content_block_delta","index":1,"delta":{"type":"citations_delta","citation":{"type":"web_search_result_location","cited_text":"dial <PHONE_NUMBER>","encrypted_index":"+44 20 7123 4567"}}}`},
		// The stop sequence that ended the message is the request's, which Claude got redacted.
		{`{"type":"message_delta","delta":{"stop_reason":"stop_sequence","stop_sequence":"<EMAIL_ADDRESS_1>"},"usage":{"output_tokens":5}}`,
			`{"type":"message_delta","delta":{"stop_reason":"stop_sequence","stop_sequence":"a@corp.io"},"usage":{"output_tokens":5}}`},
		// The pieces of texts changed when they arrived.
		{`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"<EMAIL_ADDRESS_1>"}}`, ""},
		{`{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"+44 20 7123 4567"}}`, ""},
		{`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"+44 20 7123 4567"}}`, ""},
		{`{"type":"content_block_delta","index":3,"delta":{"type":"compaction_delta","content":"+44 20 7123 4567"}}`, ""},
		{`{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`, ""},
	} {
		want := test.want
		if want == "" {
			want = test.event
		}
		if got, err := reply.Event(nil, []byte(test.event)); err != nil || string(got) != want {
			t.Errorf("event %s = %s, err %v, want %s", test.event, got, err, want)
		}
	}
	message := `{"id":"msg_1","type":"message","role":"assistant","model":"claude-haiku-4-5","content":[` +
		`{"type":"thinking","thinking":"+44 20 7123 4567 <EMAIL_ADDRESS_1>","signature":"sig"},` +
		`{"type":"text","text":"Call +44 20 7123 4567 <EMAIL_ADDRESS_1>","citations":[{"type":"char_location","cited_text":"+44 20 7123 4567","document_index":0}]},` +
		`{"type":"tool_use","id":"toolu_1","name":"send","input":{"name":"<EMAIL_ADDRESS_1>","id":"+44 20 7123 4567","nested":{"type":"<EMAIL_ADDRESS_1>"}}}` +
		`],"stop_reason":"tool_use","stop_sequence":null,"usage":{"input_tokens":10,"output_tokens":5}}`
	want := strings.NewReplacer(
		`"text":"Call +44 20 7123 4567 <EMAIL_ADDRESS_1>"`, `"text":"Call <PHONE_NUMBER> a@corp.io"`,
		`"cited_text":"+44 20 7123 4567"`, `"cited_text":"<PHONE_NUMBER>"`,
		`"input":{"name":"<EMAIL_ADDRESS_1>","id":"+44 20 7123 4567","nested":{"type":"<EMAIL_ADDRESS_1>"}}`,
		`"input":{"name":"a@corp.io","id":"<PHONE_NUMBER>","nested":{"type":"a@corp.io"}}`,
	).Replace(message)
	if got, err := reply.Response([]byte(message)); err != nil || string(got) != want {
		t.Fatalf("message = %s, err %v\nwant %s", got, err, want)
	}
}

// pieces cuts a text into pieces of at least size bytes. A provider never cuts a character.
func pieces(text string, size int) []string {
	var out []string
	for len(text) > size {
		cut := size
		for cut < len(text) && !utf8.RuneStart(text[cut]) {
			cut++
		}
		out, text = append(out, text[:cut]), text[cut:]
	}
	return append(out, text)
}

// scriptedText is one text of a reply: its place in the whole reply, the chunk that gives a piece of
// it, and the events of the stream that end it.
type scriptedText struct {
	path  string
	text  string
	chunk func(piece string) *schemas.BifrostStreamChunk
	ends  []*schemas.BifrostStreamChunk
	// document marks a text that stands in the whole reply as the JSON that it is, and undivided one that its
	// provider sends in one piece.
	document, undivided bool
}

// scriptedReply is a reply in both forms.
type scriptedReply struct {
	messages bool
	// whole is the reply that is no stream, without its texts.
	whole string
	texts []scriptedText
	// parallel says that the stream gives the pieces of all texts in turn.
	parallel bool
	last     *schemas.BifrostStreamChunk
}

func (s scriptedReply) wholeReply(t testing.TB) []byte {
	t.Helper()
	whole := s.whole
	for _, text := range s.texts {
		var err error
		if text.document {
			whole, err = sjson.SetRaw(whole, text.path, text.text)
		} else {
			whole, err = sjson.Set(whole, text.path, text.text)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return []byte(whole)
}

func (s scriptedReply) stream(size int) []*schemas.BifrostStreamChunk {
	var chunks []*schemas.BifrostStreamChunk
	var cut [][]string
	longest := 0
	for _, text := range s.texts {
		if text.undivided {
			cut = append(cut, []string{text.text})
		} else {
			cut = append(cut, pieces(text.text, size))
		}
		longest = max(longest, len(cut[len(cut)-1]))
	}
	if s.parallel {
		for index := range longest {
			for which, text := range s.texts {
				if index < len(cut[which]) {
					chunks = append(chunks, text.chunk(cut[which][index]))
				}
			}
		}
	} else {
		for which, text := range s.texts {
			for _, piece := range cut[which] {
				chunks = append(chunks, text.chunk(piece))
			}
			chunks = append(chunks, text.ends...)
		}
	}
	if s.last != nil {
		chunks = append(chunks, s.last)
	}
	return chunks
}

// scriptedReplies returns a reply on each interface that holds every kind of text, with prose in the
// free texts and JSON in the others. content is the reply's own text.
func scriptedReplies(t testing.TB, prose, document, content string) map[string]scriptedReply {
	t.Helper()
	responses := func() scriptedReply {
		type item struct {
			kind, base string
			texts      []scriptedText
		}
		delta := func(eventType schemas.ResponsesStreamResponseType, output int) func(string) *schemas.BifrostStreamChunk {
			return func(piece string) *schemas.BifrostStreamChunk { return responsesDelta(eventType, output, 0, piece) }
		}
		shell := func(stderr bool) func(string) *schemas.BifrostStreamChunk {
			return func(piece string) *schemas.BifrostStreamChunk {
				if stderr {
					return shellDelta(5, 0, nil, &piece)
				}
				return shellDelta(5, 0, &piece, nil)
			}
		}
		items := []item{
			{"reasoning", `{"type":"reasoning","summary":[{"type":"summary_text"}]}`, []scriptedText{{path: "summary.0.text", text: prose, chunk: delta(schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta, 0)}}},
			{"message", `{"type":"message","role":"assistant","content":[{"type":"output_text"}]}`, []scriptedText{{path: "content.0.text", text: content, chunk: delta(schemas.ResponsesStreamResponseTypeOutputTextDelta, 1)}}},
			{"function_call", `{"type":"function_call","name":"send"}`, []scriptedText{{path: "arguments", text: document, chunk: delta(schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta, 2)}}},
			{"custom_tool_call", `{"type":"custom_tool_call","name":"run"}`, []scriptedText{{path: "input", text: prose, chunk: delta(schemas.ResponsesStreamResponseTypeCustomToolCallInputDelta, 3)}}},
			{"mcp_call", `{"type":"mcp_call","name":"find","server_label":"crm"}`, []scriptedText{{path: "arguments", text: document, chunk: delta(schemas.ResponsesStreamResponseTypeMCPCallArgumentsDelta, 4)}}},
			{"shell_call_output", `{"type":"shell_call_output","output":[{}]}`, []scriptedText{
				{path: "output.0.stdout", text: prose, chunk: shell(false)}, {path: "output.0.stderr", text: prose, chunk: shell(true)},
			}},
			{"code_interpreter_call", `{"type":"code_interpreter_call"}`, []scriptedText{{path: "code", text: prose, chunk: delta(schemas.ResponsesStreamResponseTypeCodeInterpreterCallCodeDelta, 6)}}},
			{"refusal", `{"type":"message","role":"assistant","content":[{"type":"refusal"}]}`, []scriptedText{{path: "content.0.refusal", text: prose, chunk: delta(schemas.ResponsesStreamResponseTypeRefusalDelta, 7)}}},
		}
		script := scriptedReply{whole: `{"id":"resp_1","object":"response","output":[]}`}
		for index, item := range items {
			script.whole, _ = sjson.SetRaw(script.whole, "output.-1", item.base)
			for which, text := range item.texts {
				text.path = fmt.Sprintf("output.%d.%s", index, text.path)
				if which == len(item.texts)-1 {
					text.ends = []*schemas.BifrostStreamChunk{itemDone(index)}
				}
				script.texts = append(script.texts, text)
			}
		}
		script.last = responsesChunk(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeCompleted})
		return script
	}
	stop := func(block int) []*schemas.BifrostStreamChunk {
		return []*schemas.BifrostStreamChunk{claudeEvent(fmt.Sprintf(`{"type":"content_block_stop","index":%d}`, block))}
	}
	return map[string]scriptedReply{
		"chat": {
			whole: `{"choices":[{"index":0,"message":{"role":"assistant","tool_calls":[{"index":0,"type":"function","function":{"name":"send"}},{"index":1,"type":"custom","custom":{"name":"run"}}],` +
				`"reasoning_details":[{"index":0,"type":"reasoning.text"},{"index":1,"type":"reasoning.summary"}]}},{"index":1,"message":{"role":"assistant"}}]}`,
			parallel: true,
			texts: []scriptedText{
				{path: "choices.0.message.content", text: content, chunk: func(piece string) *schemas.BifrostStreamChunk { return chatText(0, piece) }},
				{path: "choices.1.message.content", text: content, chunk: func(piece string) *schemas.BifrostStreamChunk { return chatText(1, piece) }},
				{path: "choices.0.message.refusal", text: prose, chunk: func(piece string) *schemas.BifrostStreamChunk {
					return chatDelta(0, schemas.ChatStreamResponseChoiceDelta{Refusal: &piece})
				}},
				{path: "choices.0.message.reasoning", text: prose, chunk: func(piece string) *schemas.BifrostStreamChunk { return chatReasoning(piece) }},
				{path: "choices.0.message.reasoning_details.0.text", text: prose, chunk: func(piece string) *schemas.BifrostStreamChunk {
					return chatDelta(0, schemas.ChatStreamResponseChoiceDelta{ReasoningDetails: []schemas.ChatReasoningDetails{{Index: 0, Text: &piece}}})
				}},
				{path: "choices.0.message.reasoning_details.1.summary", text: prose, chunk: func(piece string) *schemas.BifrostStreamChunk {
					return chatDelta(0, schemas.ChatStreamResponseChoiceDelta{ReasoningDetails: []schemas.ChatReasoningDetails{{Index: 1, Summary: &piece}}})
				}},
				{path: "choices.0.message.tool_calls.0.function.arguments", text: document, chunk: func(piece string) *schemas.BifrostStreamChunk { return chatArguments(0, piece) }},
				{path: "choices.0.message.tool_calls.1.custom.input", text: prose, chunk: func(piece string) *schemas.BifrostStreamChunk { return chatCustomInput(1, piece) }},
				{path: "choices.0.message.audio.transcript", text: prose, chunk: func(piece string) *schemas.BifrostStreamChunk {
					return chatDelta(0, schemas.ChatStreamResponseChoiceDelta{Audio: &schemas.ChatAudioMessageAudio{Transcript: piece}})
				}},
			},
		},
		"responses": responses(),
		"messages": {
			messages: true,
			whole:    `{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"thinking","signature":"sig"},{"type":"text"},{"type":"tool_use","id":"toolu_1","name":"send"},{"type":"compaction"}]}`,
			texts: []scriptedText{
				{path: "content.0.thinking", text: prose, ends: stop(0), chunk: func(piece string) *schemas.BifrostStreamChunk {
					return claudeDelta(0, "thinking_delta", "thinking", piece)
				}},
				{path: "content.1.text", text: content, ends: stop(1), chunk: func(piece string) *schemas.BifrostStreamChunk { return claudeDelta(1, "text_delta", "text", piece) }},
				{path: "content.2.input", text: document, ends: stop(2), document: true, chunk: func(piece string) *schemas.BifrostStreamChunk {
					return claudeDelta(2, "input_json_delta", "partial_json", piece)
				}},
				{path: "content.3.content", text: prose, ends: stop(3), undivided: true, chunk: func(piece string) *schemas.BifrostStreamChunk {
					return claudeDelta(3, "compaction_delta", "content", piece)
				}},
			},
		},
	}
}

// deliver gives the client the next chunks of a stream, and adds the texts that it gets to got.
func (s scriptedReply) deliver(t testing.TB, reply *ReplyRedaction, chunks []*schemas.BifrostStreamChunk, got map[string]string) {
	t.Helper()
	for _, chunk := range chunks {
		out, err := reply.Event(chunk.BifrostResponsesStreamResponse, s.encode(t, chunk))
		if err != nil {
			t.Fatal(err)
		}
		s.collect(chunk.BifrostResponsesStreamResponse, out, got)
	}
}

// encode returns the event of a chunk on the client's interface.
func (s scriptedReply) encode(t testing.TB, chunk *schemas.BifrostStreamChunk) (encoded []byte) {
	t.Helper()
	switch event := chunk.BifrostResponsesStreamResponse; {
	case s.messages:
		return []byte(claudeEventText(chunk))
	case event != nil && event.Type == schemas.ResponsesStreamResponseTypeCompleted:
		encoded, _ = sjson.SetRawBytes([]byte(`{"type":"response.completed"}`), "response", s.wholeReply(t))
	case event != nil && event.Type == schemas.ResponsesStreamResponseTypeOutputItemDone:
		encoded, _ = sjson.SetRawBytes([]byte(fmt.Sprintf(`{"type":"response.output_item.done","output_index":%d}`, *event.OutputIndex)),
			"item", []byte(gjson.GetBytes(s.wholeReply(t), fmt.Sprintf("output.%d", *event.OutputIndex)).Raw))
	default:
		return marshalChunk(t, chunk)
	}
	return encoded
}

// collect adds the texts of an event to got under the place that each has in the whole reply. event is
// the event of a Responses stream, whose encoding is out.
func (s scriptedReply) collect(event *schemas.BifrostResponsesStreamResponse, out []byte, got map[string]string) {
	switch {
	case s.messages:
		delta := gjson.GetBytes(out, "delta")
		for path, field := range map[string]string{"content.%d.thinking": "thinking", "content.%d.text": "text", "content.%d.input": "partial_json", "content.%d.content": "content"} {
			if value := delta.Get(field); value.Exists() {
				got[fmt.Sprintf(path, gjson.GetBytes(out, "index").Int())] += value.String()
			}
		}
	case event == nil:
		choice := gjson.GetBytes(out, "choices.0")
		base := fmt.Sprintf("choices.%d.message.", choice.Get("index").Int())
		for _, field := range []string{"content", "refusal", "reasoning", "audio.transcript"} {
			got[base+field] += choice.Get("delta." + field).String()
		}
		for _, call := range choice.Get("delta.tool_calls").Array() {
			index := call.Get("index").Int()
			got[fmt.Sprintf(base+"tool_calls.%d.function.arguments", index)] += call.Get("function.arguments").String()
			got[fmt.Sprintf(base+"tool_calls.%d.custom.input", index)] += call.Get("custom.input").String()
		}
		for _, detail := range choice.Get("delta.reasoning_details").Array() {
			index := detail.Get("index").Int()
			got[fmt.Sprintf(base+"reasoning_details.%d.text", index)] += detail.Get("text").String()
			got[fmt.Sprintf(base+"reasoning_details.%d.summary", index)] += detail.Get("summary").String()
		}
	case event.Type == schemas.ResponsesStreamResponseTypeCompleted:
		got["response"] = gjson.GetBytes(out, "response").Raw
	case event.Type == schemas.ResponsesStreamResponseTypeOutputItemDone:
		got[fmt.Sprintf("output.%d", *event.OutputIndex)] = gjson.GetBytes(out, "item").Raw
	case event.ShellOutputDelta != nil:
		got[fmt.Sprintf("output.%d.output.0.stdout", *event.OutputIndex)] += gjson.GetBytes(out, "delta.stdout").String()
		got[fmt.Sprintf("output.%d.output.0.stderr", *event.OutputIndex)] += gjson.GetBytes(out, "delta.stderr").String()
	default:
		for _, text := range s.texts {
			if strings.HasPrefix(text.path, fmt.Sprintf("output.%d.", *event.OutputIndex)) {
				got[text.path] += gjson.GetBytes(out, "delta").String()
			}
		}
	}
}

func marshalChunk(t testing.TB, chunk *schemas.BifrostStreamChunk) []byte {
	t.Helper()
	var value any = chunk.BifrostChatResponse
	if chunk.BifrostResponsesStreamResponse != nil {
		value = chunk.BifrostResponsesStreamResponse
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// scriptedPolicies are the redactions that a reply can meet, alone and together, with how far each
// lets a stream go before its end.
var scriptedPolicies = map[string]struct {
	options []redaction.Options
	waits   streamWait
}{
	"restore":                       {[]redaction.Options{restoreEmails}, waitsForNothing},
	"restore quotes":                {[]redaction.Options{restoreEmails, restoreQuotes}, waitsForJSON},
	"replace":                       {[]redaction.Options{replacePhones}, waitsForJSON},
	"replace and restore":           {[]redaction.Options{restoreEmails, restoreQuotes, replacePhones}, waitsForJSON},
	"replace with an open pattern":  {[]redaction.Options{restoreEmails, replaceOpen}, waitsForJSON},
	"record":                        {[]redaction.Options{recordPhones}, waitsForNothing},
	"record and restore":            {[]redaction.Options{restoreEmails, restoreQuotes, recordPhones}, waitsForJSON},
	"replace, record and restore":   {[]redaction.Options{restoreEmails, restoreQuotes, recordPhones, replaceOpen}, waitsForJSON},
	"refuse what the reply has not": {[]redaction.Options{restoreEmails, restoreQuotes, replacePhones, {Literals: []redaction.Literal{{Text: "Nightjar"}}, Parts: responsePart, Action: redaction.ActionRefuse}}, waitsForReply},
	"every detector":                {[]redaction.Options{everyDetector(redaction.ActionReplace, responsePart), everyDetector(redaction.ActionRestore, 0)}, waitsForJSON},
}

// streamWait says what has to end before the client of a stream gets it.
type streamWait uint8

const (
	waitsForNothing streamWait = iota
	waitsForJSON
	waitsForReply
)

func everyDetector(action redaction.Action, parts redaction.Parts) redaction.Options {
	return redaction.Options{
		Patterns: []redaction.Pattern{redaction.PatternEmailAddress, redaction.PatternPhoneNumber, redaction.PatternIPAddress, redaction.PatternAPIKeysAndSecrets, redaction.PatternHiddenCharacters},
		Literals: []redaction.Literal{{Text: "Müller", IgnoreCase: true}}, CustomPatterns: []redaction.CustomPattern{{Expression: `EMP-\d{6}`}},
		Action: action, Parts: parts,
	}
}

// scriptedRequest holds the values behind the placeholders of a scripted reply.
const scriptedRequest = `I am a@corp.io, or ana@contoso.com. Call it "draft" and ask Müller about EMP-004417.`

// scriptedTexts are the free texts and the JSON of a scripted reply.
func scriptedTexts() (prose, document string) {
	prose = "Call +44 20 7123 4567 or <EMAIL_ADDRESS_1>. <EMAIL_ADDRESS_2> calls it <CUSTOM_PII_1>, a < b, <EMAIL_ADDRESS_9>, case 4417.\n" +
		strings.Repeat("The quarterly review covers shipping, returns and the support queue in plain words. ", 12) +
		"Ask Müller — dial +44 20 7123 4567 from 198.51.100.24 <EMAIL_ADDRESS_2> case 12 <EMAIL_ADD"
	document = `{"to":"<EMAIL_ADDRESS_1>","cc":["<EMAIL_ADDRESS_2>","+44 20 7123 4567"],"title":"<CUSTOM_PII_1>","note":"line\nMüller +44 20 7123 4567 \"case 9\" <EMAIL_ADDRESS_1>",` +
		`"phone":442071234567,"nested":"{\"to\":\"<EMAIL_ADDRESS_2>\",\"title\":\"<CUSTOM_PII_1>\"}","body":"` + strings.Repeat("plain words, ", 60) + `","n":4417}`
	return prose, document
}

// The client of a stream gets, in its deltas and in the events that repeat a text whole, exactly what
// the client of the whole reply gets: on each interface, in each kind of text, under each combination
// of redactions, and wherever the stream cuts the text. Both count the same matches.
func TestAStreamSaysWhatTheWholeReplySays(t *testing.T) {
	t.Parallel()
	prose, document := scriptedTexts()
	for policyName, policy := range scriptedPolicies {
		t.Run(policyName, func(t *testing.T) {
			t.Parallel()
			for _, jsonOutput := range []bool{false, true} {
				content := prose
				if jsonOutput {
					content = document
				}
				for name, script := range scriptedReplies(t, prose, document, content) {
					start := func() *ReplyRedaction {
						reply := replyRedactionOf(t, scriptedRequest, policy.options...)
						reply.state.Resolution.Messages, reply.jsonOutput = script.messages, jsonOutput
						if name == "responses" {
							// The route decides the shape of a whole reply.
							reply.state.Resolution.Route = catalog.RouteResponses
						}
						return reply
					}
					whole := start()
					encoded := script.wholeReply(t)
					out, err := whole.Response(encoded)
					if err != nil {
						t.Fatalf("%s, JSON output %t: %v", name, jsonOutput, err)
					}
					if policyName != "record" && bytes.Equal(out, encoded) {
						t.Fatalf("%s, JSON output %t: nothing changed", name, jsonOutput)
					}
					for _, size := range []int{1, 7, 64, 1 << 20} {
						label := fmt.Sprintf("%s, JSON output %t, pieces of %d", name, jsonOutput, size)
						reply := start()
						got, early := script.streamed(t, label, reply, script.stream(size))
						script.compare(t, label, got, out)
						// The texts of a Chat Completions stream end only with the stream, and the one here gives
						// the reply's own text first.
						held := policy.waits == waitsForReply || name == "chat" && policy.waits == waitsForJSON && jsonOutput
						if size < 64 && held == (early > 0) {
							t.Errorf("%s: the client had %d chunks when the stream ended", label, early)
						}
						streamed, unstreamed := *reply.state.processingMetrics().Redaction, *whole.state.processingMetrics().Redaction
						if streamed.ResponseDurationUS == 0 || unstreamed.ResponseDurationUS == 0 {
							t.Errorf("%s: metrics = %+v and %+v, want the time of each", label, streamed, unstreamed)
						}
						streamed.ResponseDurationUS, unstreamed.ResponseDurationUS = 0, 0
						if streamed != unstreamed {
							t.Errorf("%s: metrics = %+v, want %+v", label, streamed, unstreamed)
						}
						if t.Failed() {
							return
						}
					}
				}
			}
		})
	}
}

// compare checks the texts of a stream against those of the whole reply.
func (s scriptedReply) compare(t *testing.T, label string, got map[string]string, whole []byte) {
	t.Helper()
	for _, text := range s.texts {
		want := gjson.GetBytes(whole, text.path)
		if text.document {
			if !sameJSON(t, []byte(got[text.path]), []byte(want.Raw)) {
				t.Errorf("%s: %s\n  got %s\n want %s", label, text.path, got[text.path], want.Raw)
			}
		} else if got[text.path] != want.String() {
			t.Errorf("%s: %s\n  got %q\n want %q", label, text.path, got[text.path], want.String())
		}
	}
	// A Responses stream repeats each item and the response whole.
	items := gjson.GetBytes(whole, "output")
	if !items.Exists() {
		return
	}
	for index, item := range items.Array() {
		if path := fmt.Sprintf("output.%d", index); !sameJSON(t, []byte(got[path]), []byte(item.Raw)) {
			t.Errorf("%s: the event that ends %s\n  got %s\n want %s", label, path, got[path], item.Raw)
		}
	}
	if !sameJSON(t, []byte(got["response"]), whole) {
		t.Errorf("%s: the response that ends the stream\n  got %s\n want %s", label, got["response"], whole)
	}
}

// joined is the reply that the events of a stream make for an export, by the places of its texts. size is that of
// the pieces.
func (s scriptedReply) joined(t testing.TB, format redaction.ReplyShape, size int) []byte {
	t.Helper()
	stream := replybody.NewStream(format, true)
	add := func(event []byte) {
		if _, err := stream.Add(event); err != nil {
			t.Fatalf("%s: %v", event, err)
		}
	}
	// The first events of a stream hold what its texts belong to.
	switch format {
	case redaction.ReplyChat:
		add([]byte(strings.ReplaceAll(s.whole, `"message":`, `"delta":`)))
	case redaction.ReplyMessages:
		add([]byte(`{"type":"message_start","message":` + s.whole + `}`))
		for index, block := range gjson.Get(s.whole, "content").Array() {
			add(fmt.Appendf(nil, `{"type":"content_block_start","index":%d,"content_block":%s}`, index, block.Raw))
		}
	}
	for _, chunk := range s.stream(size) {
		add(s.encode(t, chunk))
	}
	reply, _ := stream.End()
	return reply
}

// An export holds what the client of the reply gets, but no value of the request: the placeholders that
// the provider wrote stay. That holds for a whole reply and for the one that a stream makes, on each
// interface, in each kind of text, under each combination of redactions, and wherever the stream cuts the
// text. Claude's signed thinking stays for the client, which sends it back, and is redacted in an export,
// which nobody sends back.
func TestAnExportSaysWhatTheClientGetsWithoutTheRequestsValues(t *testing.T) {
	t.Parallel()
	for name, policy := range scriptedPolicies {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// This request holds no value that its client could get back.
			exportSaysWhatTheClientGets(t, redactionPolicyOf(t, policy.options...).ForExports(), nil, "hello", policy.options)
		})
	}
}

// An export that keeps what the redactions replaced holds what the provider wrote, with the values back that the
// client gets, which is what the client of a request gets whose redactions only restore.
func TestAnExportThatKeepsValuesSaysWhatTheyWere(t *testing.T) {
	t.Parallel()
	for name, policy := range scriptedPolicies {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var keeping, restoring []redaction.Options
			for _, options := range policy.options {
				options.ExportsKeep = options.Action == redaction.ActionReplace || options.Action == redaction.ActionRestore
				if keeping = append(keeping, options); options.Action == redaction.ActionRestore {
					restoring = append(restoring, options)
				}
			}
			kept := redactionPolicyOf(t, keeping...)
			exportSaysWhatTheClientGets(t, kept.ForExports(), restoredValues(t, kept, scriptedRequest).ForExports(), scriptedRequest, restoring)
		})
	}
}

// exportSaysWhatTheClientGets compares the exports of the scripted replies, under a policy and with the values that it
// puts back, with what the client of a request with the text gets under the options.
func exportSaysWhatTheClientGets(t *testing.T, exports *redaction.Policy, values *redaction.Restorer, request string, options []redaction.Options) {
	t.Helper()
	formats := map[string]redaction.ReplyShape{"chat": redaction.ReplyChat, "responses": redaction.ReplyResponses, "messages": redaction.ReplyMessages}
	prose, document := scriptedTexts()
	for _, jsonOutput := range []bool{false, true} {
		content := prose
		if jsonOutput {
			content = document
		}
		for name, script := range scriptedReplies(t, prose, document, content) {
			want, format := script.wholeReply(t), formats[name]
			if client := replyRedactionOf(t, request, options...); client != nil {
				client.state.Resolution.Messages, client.jsonOutput = script.messages, jsonOutput
				if name == "responses" {
					client.state.Resolution.Route = catalog.RouteResponses
				}
				var err error
				if want, err = client.Response(want); err != nil {
					t.Fatal(err)
				}
			}
			if script.messages {
				thinking, _ := sjson.SetBytes(want, "content.0.thinking", gjson.GetBytes(want, "content.3.content").String())
				want = thinking
			}
			redact := func(label string, reply []byte) []byte {
				t.Helper()
				exchange := redaction.Exchange{Response: reply, Format: format, JSONOutput: jsonOutput, Values: values}
				if err := exchange.Redact(exports, false, func(int) error { return nil }, func() error { return nil }); err != nil {
					t.Fatalf("%s: %v", label, err)
				}
				return exchange.Response
			}
			label := fmt.Sprintf("%s, JSON output %t", name, jsonOutput)
			if got := redact(label, script.wholeReply(t)); !sameJSON(t, got, want) {
				t.Fatalf("%s: the whole reply\n  got %s\n want %s", label, got, want)
			}
			for _, size := range []int{1, 7, 64, 1 << 20} {
				label, got := fmt.Sprintf("%s, pieces of %d", label, size), map[string]string{}
				reply := gjson.ParseBytes(redact(label, script.joined(t, format, size)))
				for _, text := range script.texts {
					got[text.path] = reply.Get(text.path).String()
				}
				for index, item := range reply.Get("output").Array() {
					got[fmt.Sprintf("output.%d", index)] = item.Raw
				}
				got["response"] = reply.Raw
				if script.compare(t, label, got, want); t.Failed() {
					return
				}
			}
		}
	}
}

// streamed gives a stream's chunks to its redaction, and returns the texts that the client gets and how
// many chunks it had when the stream ended.
func (s scriptedReply) streamed(t testing.TB, label string, reply *ReplyRedaction, chunks []*schemas.BifrostStreamChunk) (got map[string]string, early int) {
	t.Helper()
	got = map[string]string{}
	for _, chunk := range chunks {
		ready, err := reply.Add([]*schemas.BifrostStreamChunk{chunk})
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		s.deliver(t, reply, chunks[early:early+ready], got)
		early += ready
	}
	rest, err := reply.End()
	if err != nil || early+rest != len(chunks) {
		t.Fatalf("%s: %d and %d of %d chunks, %v", label, early, rest, len(chunks), err)
	}
	s.deliver(t, reply, chunks[early:], got)
	return got, early
}

// A provider chunk that gives the client no chunk, as a stream on another interface than the
// client's has, counts as one of the chunks that Add and End report.
func TestReplyRedactionCountsAProviderChunkWithoutClientChunks(t *testing.T) {
	t.Parallel()
	reply := replyRedactionOf(t, "hello", replacePhones)
	sent := 0
	for _, chunks := range [][]*schemas.BifrostStreamChunk{{chatText(0, "Call +44 20 ")}, nil, {chatText(0, "7123 4567.")}, {}} {
		ready, err := reply.Add(chunks)
		if err != nil {
			t.Fatal(err)
		}
		sent += ready
	}
	rest, err := reply.End()
	if err != nil || sent+rest != 4 {
		t.Fatalf("%d and %d of 4 chunks, %v", sent, rest, err)
	}
}

// Every byte that the redaction adds to a reply is admitted before it is made, and once over all the
// readings of a stream, so a reply cannot grow past what the request may hold.
func TestReplyRedactionBoundsTheGrowthOfAReply(t *testing.T) {
	t.Parallel()
	failure := errors.New("no room")
	value := "a." + strings.Repeat("b", 60) + "@corp.io"
	for name, stream := range map[string]func(*ReplyRedaction) error{
		"stream": func(reply *ReplyRedaction) error {
			var chunks []*schemas.BifrostStreamChunk
			for range 1000 {
				chunks = append(chunks, chatText(0, "<EMAIL_ADDRESS_1> "))
			}
			_, err := streamReply(reply, chunks)
			return err
		},
		"one event": func(reply *ReplyRedaction) error {
			_, err := reply.Event(&schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputItemDone},
				[]byte(`{"item":{"type":"message","content":[{"type":"output_text","text":"`+strings.Repeat("<EMAIL_ADDRESS_1> ", 1000)+`"}]}}`))
			return err
		},
	} {
		highest := 0
		reply := replyRedactionOf(t, "I am "+value, restoreEmails)
		reply.reserve = func(total int) error {
			if total > 16*1024 {
				return failure
			}
			highest = max(highest, total)
			return nil
		}
		if err := stream(reply); !errors.Is(err, failure) {
			t.Errorf("%s: err = %v, want the failure of the reservation", name, err)
		}
		if highest < 15*1024 {
			t.Errorf("%s: the reply failed after %d bytes", name, highest)
		}
	}
	// The readings of a stream add up.
	reply, totals := replyRedactionOf(t, "I am "+value, restoreEmails), []int{}
	reply.reserve = func(total int) error { totals = append(totals, total); return nil }
	if _, err := streamReply(reply, []*schemas.BifrostStreamChunk{responsesDelta(schemas.ResponsesStreamResponseTypeOutputTextDelta, 0, 0, "<EMAIL_ADDRESS_1>")}); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []schemas.ResponsesStreamResponseType{schemas.ResponsesStreamResponseTypeOutputTextDone, schemas.ResponsesStreamResponseTypeCompleted} {
		event := `{"text":"<EMAIL_ADDRESS_1>","response":{"output":[{"type":"message","content":[{"type":"output_text","text":"<EMAIL_ADDRESS_1>"}]}]}}`
		if _, err := reply.Event(&schemas.BifrostResponsesStreamResponse{Type: kind}, []byte(event)); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.IsSorted(totals) || totals[len(totals)-1] <= 3*(len(value)-len("<EMAIL_ADDRESS_1>")) {
		t.Errorf("totals = %v", totals)
	}
}

// The failure that a client gets for a reply that its redaction could not change.
func TestReplyRedactionErrors(t *testing.T) {
	t.Parallel()
	got := map[string]string{}
	for name, err := range map[string]error{
		"work": redaction.ErrWorkLimit, "nesting": redaction.ErrNestingLimit, "other": errors.New("broken"), "size": ErrProviderResponseTooLarge,
	} {
		failure := ReplyRedactionError(nil, fmt.Errorf("wrapped: %w", err))
		got[name] = fmt.Sprintf("%d %s", *failure.StatusCode, *failure.Error.Code)
	}
	want := map[string]string{
		"work": "502 upstream_response_too_large", "nesting": "502 upstream_response_too_large",
		"other": "500 response_encoding_failed", "size": "502 upstream_response_too_large",
	}
	if !maps.Equal(got, want) {
		t.Errorf("failures = %v, want %v", got, want)
	}
}
