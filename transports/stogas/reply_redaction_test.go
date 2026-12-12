package stogas

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/plugins/redaction"
)

// replyRedactionFor returns the redaction of a reply to a request that held the text, under a
// redaction that restores email addresses and one that replaces phone numbers in responses.
func replyRedactionFor(t *testing.T, action redaction.Action, requestText string) *ReplyRedaction {
	t.Helper()
	return replyRedactionOf(t, requestText, redaction.Options{Patterns: []redaction.Pattern{redaction.PatternPhoneNumber}, Parts: redaction.PartsOf(redaction.PartResponse), Action: action})
}

// replyRedactionOf returns the redaction of a reply to a request that held the text, under a
// redaction that restores email addresses and the others given.
func replyRedactionOf(t *testing.T, requestText string, others ...redaction.Options) *ReplyRedaction {
	t.Helper()
	compile := func(options redaction.Options) *redaction.Policy {
		policy, err := redaction.CompilePolicy(options)
		if err != nil {
			t.Fatal(err)
		}
		return policy
	}
	policies := []*redaction.Policy{compile(redaction.Options{Patterns: []redaction.Pattern{redaction.PatternEmailAddress}, Action: redaction.ActionRestore})}
	for _, options := range others {
		policies = append(policies, compile(options))
	}
	policy, err := redaction.CombinePolicies(policies)
	if err != nil {
		t.Fatal(err)
	}
	request := redaction.NewWithPolicy(policy)
	encoded, _ := json.Marshal(requestText)
	fields := map[string]json.RawMessage{"messages": json.RawMessage(`[{"role":"user","content":` + string(encoded) + `}]`)}
	if err := request.RedactRequestFields(fields, redaction.SurfaceChat, nil); err != nil {
		t.Fatal(err)
	}
	return &ReplyRedaction{state: &State{}, redactor: redaction.NewReply(policy, request.Restorer())}
}

func chatDelta(choice int, delta schemas.ChatStreamResponseChoiceDelta) *schemas.BifrostStreamChunk {
	return &schemas.BifrostStreamChunk{BifrostChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
		Index: choice, ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &delta},
	}}}}
}

func toolDelta(index uint16, arguments string) schemas.ChatStreamResponseChoiceDelta {
	return schemas.ChatStreamResponseChoiceDelta{ToolCalls: []schemas.ChatAssistantMessageToolCall{{Index: index, Function: schemas.ChatAssistantMessageToolCallFunction{Arguments: arguments}}}}
}

// A value that spans chunks is changed whole: the first delta of its text gets the text and
// the later ones get none. A text without a match keeps its deltas.
func TestReplyRedactionChangesAStreamedChatReply(t *testing.T) {
	t.Parallel()
	reply := replyRedactionFor(t, redaction.ActionReplace, "I am a@corp.io")
	chunks := []*schemas.BifrostStreamChunk{
		chatDelta(0, schemas.ChatStreamResponseChoiceDelta{Role: schemas.Ptr("assistant"), Content: schemas.Ptr("Call +44 20 ")}),
		chatDelta(1, schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr("Second ")}),
		chatDelta(0, schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr("7123 4567 or <EMAIL_ADD")}),
		chatDelta(1, schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr("choice")}),
		chatDelta(0, schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr("RESS_1>.")}),
		chatDelta(0, toolDelta(0, `{"to":"<EMAIL_`)),
		chatDelta(0, toolDelta(1, `{"n":1}`)),
		chatDelta(0, toolDelta(0, `ADDRESS_1>"}`)),
		chatDelta(0, schemas.ChatStreamResponseChoiceDelta{Reasoning: schemas.Ptr("+44 20 7123 4567"), ReasoningDetails: []schemas.ChatReasoningDetails{
			{Index: 0, Text: schemas.Ptr("+44 20 7123 4567")}, {Index: 1, Text: schemas.Ptr("+44 20 7123 4567")},
		}}),
		chatDelta(0, schemas.ChatStreamResponseChoiceDelta{ReasoningDetails: []schemas.ChatReasoningDetails{{Index: 0, Signature: schemas.Ptr("sig")}}}),
	}
	if err := reply.Stream(chunks, true); err != nil {
		t.Fatal(err)
	}
	delta := func(i int) *schemas.ChatStreamResponseChoiceDelta {
		return chunks[i].BifrostChatResponse.Choices[0].Delta
	}
	for i, want := range map[int]string{0: "Call <PHONE_NUMBER> or a@corp.io.", 1: "Second ", 2: "", 3: "choice", 4: ""} {
		if got := *delta(i).Content; got != want {
			t.Errorf("content %d = %q, want %q", i, got, want)
		}
	}
	for i, want := range map[int]string{5: `{"to":"a@corp.io"}`, 6: `{"n":1}`, 7: ""} {
		if got := delta(i).ToolCalls[0].Function.Arguments; got != want {
			t.Errorf("arguments %d = %q, want %q", i, got, want)
		}
	}
	// The signed detail and the reasoning text of its message stay, and the unsigned detail
	// is text like any other.
	details := delta(8).ReasoningDetails
	if *delta(8).Reasoning != "+44 20 7123 4567" || *details[0].Text != "+44 20 7123 4567" || *details[1].Text != "<PHONE_NUMBER>" {
		t.Errorf("reasoning=%q details=%q %q", *delta(8).Reasoning, *details[0].Text, *details[1].Text)
	}
	if metrics := reply.state.PluginMetrics.Redaction; metrics == nil || metrics.ResponseItemsRedacted != 2 || metrics.ItemsRestored != 2 {
		t.Errorf("metrics=%+v", metrics)
	}
}

func responsesDelta(eventType schemas.ResponsesStreamResponseType, output, content int, delta string) *schemas.BifrostStreamChunk {
	return &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
		Type: eventType, OutputIndex: &output, ContentIndex: &content, Delta: &delta,
	}}
}

// shellDelta is what a command of a hosted shell's call wrote, as a Responses stream gives it.
func shellDelta(output, command int, stdout, stderr *string) *schemas.BifrostStreamChunk {
	return &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
		Type: schemas.ResponsesStreamResponseTypeShellCallOutputContentDelta, OutputIndex: &output, CommandIndex: &command,
		ShellOutputDelta: &schemas.ResponsesShellCallOutputDelta{Stdout: stdout, Stderr: stderr},
	}}
}

func TestReplyRedactionChangesAStreamedResponsesReply(t *testing.T) {
	t.Parallel()
	reply := replyRedactionFor(t, redaction.ActionReplace, "I am a@corp.io")
	reasoning := schemas.ResponsesMessageTypeReasoning
	sealedIndex := 0
	chunks := []*schemas.BifrostStreamChunk{
		responsesDelta(schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta, 0, 0, "+44 20 7123 4567"),
		responsesDelta(schemas.ResponsesStreamResponseTypeOutputTextDelta, 1, 0, "Call +44 20 7123"),
		responsesDelta(schemas.ResponsesStreamResponseTypeOutputTextDelta, 1, 1, "other part 4567"),
		responsesDelta(schemas.ResponsesStreamResponseTypeOutputTextDelta, 1, 0, " 4567 <EMAIL_ADDRESS_1>"),
		responsesDelta(schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta, 2, 0, `{"to":"<EMAIL_ADDRESS`),
		responsesDelta(schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta, 2, 0, `_1>"}`),
		{BifrostResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
			Type: schemas.ResponsesStreamResponseTypeOutputItemDone, OutputIndex: &sealedIndex,
			Item: &schemas.ResponsesMessage{Type: &reasoning, ResponsesReasoning: &schemas.ResponsesReasoning{EncryptedContent: schemas.Ptr("abc")}},
		}},
	}
	err := reply.Stream(chunks, true)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"+44 20 7123 4567", "Call <PHONE_NUMBER> a@corp.io", "other part 4567", "", `{"to":"a@corp.io"}`, ""} {
		if got := *chunks[i].BifrostResponsesStreamResponse.Delta; got != want {
			t.Errorf("delta %d = %q, want %q", i, got, want)
		}
	}
	// The events of the encrypted reasoning item stay, and the text of a finished part
	// changes as its deltas did.
	done := func(output int, text string) (*schemas.BifrostResponsesStreamResponse, []byte) {
		event := &schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputTextDone, OutputIndex: &output, Text: &text}
		encoded, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		return event, encoded
	}
	event, encoded := done(0, "+44 20 7123 4567")
	if out, err := reply.Event(event, encoded); err != nil || string(out) != string(encoded) {
		t.Errorf("sealed event=%s err=%v", out, err)
	}
	event, encoded = done(1, "Call +44 20 7123 4567 <EMAIL_ADDRESS_1>")
	if out, err := reply.Event(event, encoded); err != nil || !strings.Contains(string(out), `"text":"Call <PHONE_NUMBER> a@corp.io"`) {
		t.Errorf("event=%s err=%v", out, err)
	}
	if out, err := reply.Event(chunks[1].BifrostResponsesStreamResponse, []byte(`{"delta":"+44 20 7123 4567"}`)); err != nil || string(out) != `{"delta":"+44 20 7123 4567"}` {
		t.Errorf("a delta was read twice: %s err=%v", out, err)
	}
	// The stream repeats the texts in the response that ends it, and the record counts them
	// once.
	completed := &schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeCompleted}
	whole := []byte(`{"type":"response.completed","response":{"output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Call +44 20 7123 4567 <EMAIL_ADDRESS_1>"}]},{"type":"function_call","arguments":"{\"to\":\"<EMAIL_ADDRESS_1>\"}"}]}}`)
	if out, err := reply.Event(completed, whole); err != nil || !strings.Contains(string(out), `Call <PHONE_NUMBER> a@corp.io`) {
		t.Errorf("completed=%s err=%v", out, err)
	}
	if metrics := reply.state.PluginMetrics.Redaction; metrics == nil || metrics.ResponseItemsRedacted != 1 || metrics.ItemsRestored != 2 {
		t.Errorf("metrics=%+v", metrics)
	}
}

// A hosted shell streams what a command wrote as an object of two texts, and each is changed
// whole as any other text of the reply.
func TestReplyRedactionChangesAStreamedShellOutput(t *testing.T) {
	t.Parallel()
	chunks := func() []*schemas.BifrostStreamChunk {
		return []*schemas.BifrostStreamChunk{
			shellDelta(0, 0, schemas.Ptr("Call +44 20 "), schemas.Ptr("dial +44 20 7123")),
			shellDelta(0, 1, schemas.Ptr("other command 4567"), nil),
			shellDelta(0, 0, schemas.Ptr("7123 4567"), schemas.Ptr(" 4567 failed")),
		}
	}
	replaced := chunks()
	reply := replyRedactionFor(t, redaction.ActionReplace, "hello")
	if err := reply.Stream(replaced, true); err != nil {
		t.Fatal(err)
	}
	for i, want := range [][2]string{{"Call <PHONE_NUMBER>", "dial <PHONE_NUMBER> failed"}, {"other command 4567", ""}, {"", ""}} {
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
	if err := replyRedactionFor(t, redaction.ActionRefuse, "hello").Stream(chunks(), true); !errors.As(err, &refused) {
		t.Fatalf("a value that spans the deltas of a shell's output was not refused: %v", err)
	}
}

func TestReplyRedactionRefusesAStreamedReply(t *testing.T) {
	t.Parallel()
	reply := replyRedactionFor(t, redaction.ActionRefuse, "hello")
	chunks := []*schemas.BifrostStreamChunk{
		chatDelta(0, schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr("Call +44 20 ")}),
		chatDelta(0, schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr("7123 4567")}),
	}
	err := reply.Stream(chunks, true)
	var refused *redaction.RefusedError
	if !errors.As(err, &refused) {
		t.Fatalf("err=%v", err)
	}
	failure := ReplyRedactionError(err)
	if *failure.StatusCode != 400 || *failure.Error.Code != "redaction_refused" || failure.Error.Message != "Policy refuses a response that matches <PHONE_NUMBER>" {
		t.Fatalf("failure=%+v %+v", failure, failure.Error)
	}
}

// A reply that only gets values back streams as it arrives. A chunk waits only while its text
// ends in what may become a placeholder, and reasoning keeps its placeholders, since its
// signature can arrive after its text.
func TestReplyRedactionStreamsAReplyThatOnlyRestores(t *testing.T) {
	t.Parallel()
	reply := replyRedactionOf(t, "I am a@corp.io")
	type step struct {
		chunk *schemas.BifrostStreamChunk
		holds bool
	}
	finish := "stop"
	ended := chatDelta(0, schemas.ChatStreamResponseChoiceDelta{})
	ended.BifrostChatResponse.Choices[0].FinishReason = &finish
	steps := []step{
		{chatDelta(0, schemas.ChatStreamResponseChoiceDelta{Reasoning: schemas.Ptr("think <EMAIL_ADDRESS_1> and <EMAIL")}), false},
		{chatDelta(0, schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr("Mail ")}), false},
		{chatDelta(0, schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr("a < b and <EMAIL")}), true},
		{chatDelta(1, schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr("other choice")}), true},
		{chatDelta(0, schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr("_ADDRESS_1> now")}), false},
		{chatDelta(0, toolDelta(0, `{"to":"<`)), true},
		{chatDelta(0, toolDelta(0, `EMAIL_ADDRESS_1>"}`)), false},
		{chatDelta(0, schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr("ends in <")}), true},
		{ended, false},
	}
	var held []*schemas.BifrostStreamChunk
	var windows [][]*schemas.BifrostStreamChunk
	for index, step := range steps {
		held = append(held, step.chunk)
		holds := reply.Holds([]*schemas.BifrostStreamChunk{step.chunk})
		if holds != step.holds {
			t.Errorf("step %d holds=%t, want %t", index, holds, step.holds)
		}
		if !holds {
			if err := reply.Stream(held, false); err != nil {
				t.Fatal(err)
			}
			windows, held = append(windows, held), nil
		}
	}
	delta := func(index int) *schemas.ChatStreamResponseChoiceDelta {
		return steps[index].chunk.BifrostChatResponse.Choices[0].Delta
	}
	if got := *delta(0).Reasoning; got != "think <EMAIL_ADDRESS_1> and <EMAIL" {
		t.Errorf("reasoning = %q", got)
	}
	for index, want := range map[int]string{1: "Mail ", 2: "a < b and a@corp.io now", 3: "other choice", 4: "", 7: "ends in <"} {
		if got := *delta(index).Content; got != want {
			t.Errorf("content %d = %q, want %q", index, got, want)
		}
	}
	if first, rest := delta(5).ToolCalls[0].Function.Arguments, delta(6).ToolCalls[0].Function.Arguments; first != `{"to":"a@corp.io"}` || rest != "" {
		t.Errorf("arguments = %q %q", first, rest)
	}
	if len(windows) != 5 {
		t.Errorf("windows = %d, want 5", len(windows))
	}
	if metrics := reply.state.PluginMetrics.Redaction; metrics == nil || metrics.ItemsRestored != 2 {
		t.Errorf("metrics=%+v", metrics)
	}
	// A Responses reasoning event and a reasoning item keep their placeholders too.
	text := "see <EMAIL_ADDRESS_1>"
	event := &schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeReasoningSummaryTextDone, Text: &text}
	encoded, _ := json.Marshal(event)
	if out, err := reply.Event(event, encoded); err != nil || !strings.Contains(string(out), `"text":"see <EMAIL_ADDRESS_1>"`) {
		t.Errorf("reasoning event=%s err=%v", out, err)
	}
	item := []byte(`{"type":"response.output_item.done","item":{"summary":[{"type":"summary_text","text":"see <EMAIL_ADDRESS_1>"}],"type":"reasoning"}}`)
	if out, err := reply.Event(&schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputItemDone}, item); err != nil || string(out) != string(item) {
		t.Errorf("reasoning item=%s err=%v", out, err)
	}
}

// A redaction that records the matches of a response holds no chunk: the client gets each text
// as it arrives, and a match that spans chunks is counted once when the stream ends.
func TestReplyRedactionRecordsAStreamedChatReplyWithoutHoldingIt(t *testing.T) {
	t.Parallel()
	reply := replyRedactionOf(t, "I am a@corp.io", redaction.Options{Patterns: []redaction.Pattern{redaction.PatternPhoneNumber},
		Parts: redaction.PartsOf(redaction.PartResponse), Action: redaction.ActionRecord})
	finish := "stop"
	ended := chatDelta(0, schemas.ChatStreamResponseChoiceDelta{})
	ended.BifrostChatResponse.Choices[0].FinishReason = &finish
	chunks := []*schemas.BifrostStreamChunk{
		chatDelta(0, schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr("Call +44 20 ")}),
		chatDelta(0, schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr("7123 4567 or <EMAIL_ADDRESS_1>")}),
		chatDelta(1, schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr("+44 20 7123 4567")}),
		chatDelta(0, toolDelta(0, `{"n":"+44 20 7123`)),
		chatDelta(0, toolDelta(0, ` 4567"}`)),
		// Signed reasoning stays out of the count, although its signature arrives after its text.
		chatDelta(0, schemas.ChatStreamResponseChoiceDelta{Reasoning: schemas.Ptr("+44 20 7123 4567")}),
		chatDelta(0, schemas.ChatStreamResponseChoiceDelta{ReasoningDetails: []schemas.ChatReasoningDetails{{Index: 0, Signature: schemas.Ptr("sig")}}}),
		ended,
	}
	for index, chunk := range chunks {
		if reply.Holds([]*schemas.BifrostStreamChunk{chunk}) {
			t.Fatalf("chunk %d is held", index)
		}
		if err := reply.Stream([]*schemas.BifrostStreamChunk{chunk}, index == len(chunks)-1); err != nil {
			t.Fatal(err)
		}
		if recorded := reply.state.PluginMetrics.Redaction; index < len(chunks)-1 && recorded != nil && recorded.ResponseItemsRecorded != 0 {
			t.Fatalf("chunk %d recorded %d matches before the stream ended", index, recorded.ResponseItemsRecorded)
		}
	}
	content := func(index int) string { return *chunks[index].BifrostChatResponse.Choices[0].Delta.Content }
	if content(0) != "Call +44 20 " || content(1) != "7123 4567 or a@corp.io" {
		t.Fatalf("content = %q %q", content(0), content(1))
	}
	metrics := reply.state.PluginMetrics.Redaction
	if metrics == nil || metrics.ResponseItemsRecorded != 3 || metrics.ResponseItemsRedacted != 0 || metrics.ItemsRestored != 1 {
		t.Fatalf("metrics = %+v", metrics)
	}
}

// The text of a reply that the request asked for as JSON is a JSON document, so a value with a
// quote goes back as the inside of a JSON string, on each interface. Reasoning and a reply in
// plain text are no documents.
func TestReplyRedactionRestoresIntoAStreamedJSONReply(t *testing.T) {
	t.Parallel()
	quoted := redaction.Options{CustomPatterns: []redaction.CustomPattern{{Expression: `"draft"`}}, Action: redaction.ActionRestore}
	pieces := []string{`{"note":"<CUSTOM_`, `PII_1>"}`}
	claudeDelta := func(text string) *schemas.BifrostStreamChunk {
		raw, _ := json.Marshal(map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]string{"type": "text_delta", "text": text}})
		return claudeEvent(string(raw))
	}
	for name, stream := range map[string]struct {
		chunk func(string) *schemas.BifrostStreamChunk
		text  func(*schemas.BifrostStreamChunk) string
	}{
		"chat": {
			func(text string) *schemas.BifrostStreamChunk {
				return chatDelta(0, schemas.ChatStreamResponseChoiceDelta{Content: &text})
			},
			func(chunk *schemas.BifrostStreamChunk) string {
				return *chunk.BifrostChatResponse.Choices[0].Delta.Content
			},
		},
		"responses": {
			func(text string) *schemas.BifrostStreamChunk {
				return responsesDelta(schemas.ResponsesStreamResponseTypeOutputTextDelta, 0, 0, text)
			},
			func(chunk *schemas.BifrostStreamChunk) string { return *chunk.BifrostResponsesStreamResponse.Delta },
		},
		"messages": {claudeDelta, func(chunk *schemas.BifrostStreamChunk) string {
			var event struct{ Delta struct{ Text string } }
			_ = json.Unmarshal([]byte(claudeEventText(chunk)), &event)
			return event.Delta.Text
		}},
	} {
		for _, test := range []struct {
			json bool
			want string
		}{{true, `{"note":"\"draft\""}`}, {false, `{"note":""draft""}`}} {
			reply := replyRedactionOf(t, `Call it "draft" for now`, quoted)
			reply.messages = name == "messages"
			if test.json {
				reply.jsonOutput = true
				reply.redactor.JSONOutput()
			}
			chunks := []*schemas.BifrostStreamChunk{stream.chunk(pieces[0]), stream.chunk(pieces[1])}
			if err := reply.Stream(chunks, true); err != nil {
				t.Fatal(err)
			}
			got := stream.text(chunks[0]) + stream.text(chunks[1])
			if got != test.want || json.Valid([]byte(got)) != test.json {
				t.Errorf("%s, JSON output %t: reply = %s, want %s", name, test.json, got, test.want)
			}
		}
	}
}

// claudeEvent is a chunk of a Messages stream that carries one of Claude's events.
func claudeEvent(raw string) *schemas.BifrostStreamChunk {
	event := &schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeProviderRawEvent}
	event.ExtraFields.RawResponse = raw
	return &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: event}
}

func claudeEventText(chunk *schemas.BifrostStreamChunk) string {
	raw, _ := chunk.BifrostResponsesStreamResponse.ExtraFields.RawResponse.(string)
	return raw
}

// A Messages client gets Claude's own events, which get the changed texts: a value that spans
// deltas goes whole into the first delta of its block, a tool call's input changes as JSON, and
// thinking, which Claude signs, keeps its text.
func TestReplyRedactionChangesClaudesStreamedEvents(t *testing.T) {
	t.Parallel()
	reply := replyRedactionFor(t, redaction.ActionReplace, "I am a@corp.io")
	reply.messages = true
	chunks := []*schemas.BifrostStreamChunk{
		claudeEvent(`{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}`),
		claudeEvent(`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"+44 20 7123 4567 <EMAIL_ADDRESS_1>"}}`),
		claudeEvent(`{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"sig"}}`),
		claudeEvent(`{"type":"content_block_stop","index":0}`),
		claudeEvent(`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Call +44 20 "}}`),
		claudeEvent(`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"7123 4567 or <EMAIL_ADD"}}`),
		claudeEvent(`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"RESS_1>."}}`),
		claudeEvent(`{"type":"content_block_stop","index":1}`),
		claudeEvent(`{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"to\":\"<EMAIL_"}}`),
		claudeEvent(`{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"ADDRESS_1>\"}"}}`),
		claudeEvent(`{"type":"content_block_stop","index":2}`),
	}
	want := make([]string, len(chunks))
	for i, chunk := range chunks {
		want[i] = claudeEventText(chunk)
	}
	want[4] = `{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Call <PHONE_NUMBER> or a@corp.io."}}`
	want[5] = `{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":""}}`
	want[6] = `{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":""}}`
	want[8] = `{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"to\":\"a@corp.io\"}"}}`
	want[9] = `{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":""}}`
	if err := reply.Stream(chunks, true); err != nil {
		t.Fatal(err)
	}
	for i, chunk := range chunks {
		if got := claudeEventText(chunk); got != want[i] {
			t.Errorf("event %d = %s, want %s", i, got, want[i])
		}
	}

	// The events that hold whole values change as Claude's message does, apart from thinking and
	// the encrypted results of a web search.
	for _, test := range []struct{ event, want string }{
		{`{"type":"content_block_start","index":1,"content_block":{"type":"text","text":"<EMAIL_ADDRESS_1> +44 20 7123 4567"}}`,
			`{"type":"content_block_start","index":1,"content_block":{"type":"text","text":"a@corp.io <PHONE_NUMBER>"}}`},
		{`{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"<EMAIL_ADDRESS_1>","signature":"sig"}}`, ""},
		{`{"type":"content_block_start","index":3,"content_block":{"type":"web_search_tool_result","tool_use_id":"srvtoolu_1","content":[{"type":"web_search_result","title":"+44 20 7123 4567","encrypted_content":"abc"}]}}`, ""},
		// The stop sequence that ended the message is the request's, which Claude got redacted.
		{`{"type":"message_delta","delta":{"stop_reason":"stop_sequence","stop_sequence":"<EMAIL_ADDRESS_1>"},"usage":{"output_tokens":5}}`,
			`{"type":"message_delta","delta":{"stop_reason":"stop_sequence","stop_sequence":"a@corp.io"},"usage":{"output_tokens":5}}`},
		{`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"<EMAIL_ADDRESS_1>"}}`, ""},
	} {
		want := test.want
		if want == "" {
			want = test.event
		}
		if got, err := reply.Event(nil, []byte(test.event)); err != nil || string(got) != want {
			t.Errorf("event %s = %s, err %v, want %s", test.event, got, err, want)
		}
	}
}

// Claude's whole reply changes as its stream does: its text and the input of its tool call, with
// thinking, citations and the identifiers left as Claude wrote them.
func TestReplyRedactionChangesClaudesMessage(t *testing.T) {
	t.Parallel()
	reply := replyRedactionFor(t, redaction.ActionReplace, "I am a@corp.io")
	reply.messages = true
	message := `{"id":"msg_1","type":"message","role":"assistant","model":"claude-haiku-4-5","content":[` +
		`{"type":"thinking","thinking":"+44 20 7123 4567 <EMAIL_ADDRESS_1>","signature":"sig"},` +
		`{"type":"text","text":"Call +44 20 7123 4567 <EMAIL_ADDRESS_1>","citations":[{"type":"char_location","cited_text":"+44 20 7123 4567","document_index":0}]},` +
		`{"type":"tool_use","id":"toolu_1","name":"send","input":{"name":"<EMAIL_ADDRESS_1>","id":"+44 20 7123 4567","nested":{"type":"<EMAIL_ADDRESS_1>"}}}` +
		`],"stop_reason":"tool_use","stop_sequence":null,"usage":{"input_tokens":10,"output_tokens":5}}`
	want := strings.NewReplacer(
		`"text":"Call +44 20 7123 4567 <EMAIL_ADDRESS_1>"`, `"text":"Call <PHONE_NUMBER> a@corp.io"`,
		`"input":{"name":"<EMAIL_ADDRESS_1>","id":"+44 20 7123 4567","nested":{"type":"<EMAIL_ADDRESS_1>"}}`,
		`"input":{"name":"a@corp.io","id":"<PHONE_NUMBER>","nested":{"type":"a@corp.io"}}`,
	).Replace(message)
	if got, err := reply.Response([]byte(message)); err != nil || string(got) != want {
		t.Fatalf("message = %s, err %v\nwant %s", got, err, want)
	}
}

// A Messages reply that only gets values back holds an event only while its text ends in what
// may become a placeholder, and the end of the block lets it pass.
func TestReplyRedactionHoldsClaudesEventsOnlyForAPlaceholder(t *testing.T) {
	t.Parallel()
	reply := replyRedactionOf(t, "I am a@corp.io")
	reply.messages = true
	steps := []struct {
		chunk *schemas.BifrostStreamChunk
		holds bool
	}{
		{claudeEvent(`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"see <EMAIL"}}`), false},
		{claudeEvent(`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Mail <EMAIL"}}`), true},
		{claudeEvent(`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"_ADDRESS_1> now, "}}`), false},
		{claudeEvent(`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"a < b and <"}}`), true},
		{claudeEvent(`{"type":"content_block_stop","index":1}`), false},
		{claudeEvent(`{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":5}}`), false},
	}
	var held []*schemas.BifrostStreamChunk
	for index, step := range steps {
		held = append(held, step.chunk)
		holds := reply.Holds([]*schemas.BifrostStreamChunk{step.chunk})
		if holds != step.holds {
			t.Errorf("step %d holds = %t, want %t", index, holds, step.holds)
		}
		if !holds {
			if err := reply.Stream(held, index == len(steps)-1); err != nil {
				t.Fatal(err)
			}
			held = nil
		}
	}
	for index, want := range map[int]string{
		0: `{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"see <EMAIL"}}`,
		1: `{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Mail a@corp.io now, "}}`,
		2: `{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":""}}`,
		3: `{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"a < b and <"}}`,
	} {
		if got := claudeEventText(steps[index].chunk); got != want {
			t.Errorf("event %d = %s, want %s", index, got, want)
		}
	}
	if metrics := reply.state.PluginMetrics.Redaction; metrics == nil || metrics.ItemsRestored != 1 {
		t.Errorf("metrics = %+v", metrics)
	}
}

// streamedReplyText is a long text of a reply whose values the pieces of a stream split.
var streamedReplyText = "Call +44 20 7123 4567 or write to <EMAIL_ADDRESS_1>. " +
	strings.Repeat("The quarterly review covers shipping, returns and the support queue in plain words. ", 12) +
	"Then call +44 20 7123 4567 again, <EMAIL_ADDRESS_1>."

func pieces(text string, size int) []string {
	var out []string
	for len(text) > size {
		out, text = append(out, text[:size]), text[size:]
	}
	return append(out, text)
}

// replyTexts joins the deltas of each text that chunks hold.
func replyTexts(t *testing.T, messages bool, chunks []*schemas.BifrostStreamChunk) map[any]string {
	t.Helper()
	texts := map[any]string{}
	for _, chunk := range chunks {
		if messages {
			delta, key, _, err := readMessagesDelta(chunk)
			if err != nil {
				t.Fatal(err)
			}
			if delta != nil {
				texts[key] += delta.text
			}
			continue
		}
		replyDeltas(chunk, func(key any, delta *string, _ bool) { texts[key] += *delta })
	}
	return texts
}

// The client of a stream gets each text behind the provider, and in the end exactly what the
// reply changed whole holds: on each interface, with values that the chunks split, a tool
// call's arguments, and reasoning.
func TestReplyRedactionStreamsWhatTheWholeReplyHolds(t *testing.T) {
	t.Parallel()
	reasoning := schemas.ResponsesMessageTypeReasoning
	itemDone := func(output int, item *schemas.ResponsesMessage) *schemas.BifrostStreamChunk {
		return &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{
			Type: schemas.ResponsesStreamResponseTypeOutputItemDone, OutputIndex: &output, Item: item,
		}}
	}
	claudeDelta := func(index int, kind, field, text string) *schemas.BifrostStreamChunk {
		raw, _ := json.Marshal(map[string]any{"type": "content_block_delta", "index": index, "delta": map[string]string{"type": kind, field: text}})
		return claudeEvent(string(raw))
	}
	for name, test := range map[string]struct {
		messages bool
		// early is the least number of chunks that the client gets before the stream ends.
		early bool
		build func() []*schemas.BifrostStreamChunk
	}{
		"chat": {early: true, build: func() (chunks []*schemas.BifrostStreamChunk) {
			// Two choices grow together, and each one's chunks wait for the other's.
			second := pieces("Second "+streamedReplyText, 31)
			for i, piece := range pieces(streamedReplyText, 23) {
				chunks = append(chunks, chatDelta(0, schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr(piece)}))
				if i < len(second) {
					chunks = append(chunks, chatDelta(1, schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr(second[i])}))
				}
			}
			chunks = append(chunks, chatDelta(0, toolDelta(0, `{"to":"<EMAIL_`)), chatDelta(0, toolDelta(0, `ADDRESS_1>","n":"+44 20 7123 4567"}`)))
			return chunks
		}},
		// The reasoning of a Chat Completions stream can be signed after any chunk, so it and
		// every chunk after it wait for the end of the stream.
		"chat with reasoning": {build: func() (chunks []*schemas.BifrostStreamChunk) {
			chunks = append(chunks, chatDelta(0, schemas.ChatStreamResponseChoiceDelta{Reasoning: schemas.Ptr("They gave +44 20 7123 4567.")}))
			for _, piece := range pieces(streamedReplyText, 23) {
				chunks = append(chunks, chatDelta(0, schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr(piece)}))
			}
			return chunks
		}},
		"responses": {early: true, build: func() (chunks []*schemas.BifrostStreamChunk) {
			chunks = append(chunks,
				responsesDelta(schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta, 0, 0, "They gave +44 20 "),
				responsesDelta(schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta, 0, 0, "7123 4567 <EMAIL_ADDRESS_1>."),
				itemDone(0, &schemas.ResponsesMessage{Type: &reasoning}),
				responsesDelta(schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta, 1, 0, "+44 20 7123 4567"),
				itemDone(1, &schemas.ResponsesMessage{Type: &reasoning, ResponsesReasoning: &schemas.ResponsesReasoning{EncryptedContent: schemas.Ptr("abc")}}),
			)
			for _, piece := range pieces(streamedReplyText, 23) {
				chunks = append(chunks, responsesDelta(schemas.ResponsesStreamResponseTypeOutputTextDelta, 2, 0, piece))
			}
			return append(chunks, itemDone(2, nil),
				responsesDelta(schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta, 3, 0, `{"to":"<EMAIL_ADDRESS`),
				responsesDelta(schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta, 3, 0, `_1>","n":"+44 20 7123 4567"}`),
				itemDone(3, nil),
				shellDelta(5, 0, schemas.Ptr("ran for +44 20 "), schemas.Ptr("failed for +44 20 7123")),
				shellDelta(5, 0, schemas.Ptr("7123 4567"), schemas.Ptr(" 4567")),
				itemDone(5, nil),
				responsesDelta(schemas.ResponsesStreamResponseTypeOutputTextDelta, 4, 0, "Last +44 20 7123 4567 <EMAIL_ADD"),
			)
		}},
		"messages": {messages: true, early: true, build: func() (chunks []*schemas.BifrostStreamChunk) {
			chunks = append(chunks,
				claudeDelta(0, "thinking_delta", "thinking", "+44 20 7123 4567 <EMAIL_ADDRESS_1>"),
				claudeEvent(`{"type":"content_block_stop","index":0}`),
			)
			for _, piece := range pieces(streamedReplyText, 23) {
				chunks = append(chunks, claudeDelta(1, "text_delta", "text", piece))
			}
			return append(chunks, claudeEvent(`{"type":"content_block_stop","index":1}`),
				claudeDelta(2, "input_json_delta", "partial_json", `{"to":"<EMAIL_`),
				claudeDelta(2, "input_json_delta", "partial_json", `ADDRESS_1>","n":"+44 20 7123 4567"}`),
				claudeEvent(`{"type":"content_block_stop","index":2}`),
			)
		}},
	} {
		whole := replyRedactionFor(t, redaction.ActionReplace, "I am a@corp.io")
		whole.messages = test.messages
		held := test.build()
		if err := whole.Stream(held, true); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := replyTexts(t, test.messages, held)

		reply := replyRedactionFor(t, redaction.ActionReplace, "I am a@corp.io")
		reply.messages = test.messages
		chunks := test.build()
		sent := 0
		for i, chunk := range chunks {
			ready, err := reply.Add([]*schemas.BifrostStreamChunk{chunk})
			if err != nil {
				t.Fatalf("%s: chunk %d: %v", name, i, err)
			}
			sent += ready
			// What the client has got is the start of what it gets in the end.
			for key, text := range replyTexts(t, test.messages, chunks[:sent]) {
				if !strings.HasPrefix(want[key], text) && !reasoningText(key) {
					t.Fatalf("%s: after chunk %d the client has %q of %q", name, i, text, want[key])
				}
			}
		}
		if test.early != (sent > 0) || test.early && sent < len(chunks)/3 {
			t.Errorf("%s: the client got %d of %d chunks before the stream ended", name, sent, len(chunks))
		}
		rest, err := reply.End()
		if err != nil || sent+rest != len(chunks) {
			t.Fatalf("%s: %d and %d of %d chunks, %v", name, sent, rest, len(chunks), err)
		}
		got := replyTexts(t, test.messages, chunks)
		for key, text := range want {
			if got[key] != text {
				t.Errorf("%s: text %+v\n  got %q\n want %q", name, key, got[key], text)
			}
		}
		// Both records state the time of their response's scan, which differs between runs.
		streamed, unstreamed := reply.state.PluginMetrics.Redaction, whole.state.PluginMetrics.Redaction
		if streamed == nil || streamed.ResponseDurationUS == 0 || unstreamed.ResponseDurationUS == 0 {
			t.Errorf("%s: metrics = %+v and %+v, want the time of each response's scan", name, streamed, unstreamed)
			continue
		}
		untimed, wanted := *streamed, *unstreamed
		untimed.ResponseDurationUS, wanted.ResponseDurationUS = 0, 0
		if untimed != wanted || wanted.ResponseItemsRedacted == 0 || wanted.ItemsRestored == 0 {
			t.Errorf("%s: metrics = %+v, want %+v", name, streamed, unstreamed)
		}
	}
}

// A provider chunk that gives the client no chunk, as a stream on another interface than the
// client's has, counts as one of the chunks that Add and End report.
func TestReplyRedactionCountsAProviderChunkWithoutClientChunks(t *testing.T) {
	t.Parallel()
	reply := replyRedactionFor(t, redaction.ActionReplace, "hello")
	sent := 0
	for _, chunks := range [][]*schemas.BifrostStreamChunk{
		{chatDelta(0, schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr("Call +44 20 ")})},
		nil,
		{chatDelta(0, schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr("7123 4567.")})},
		{},
	} {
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

// A redaction that refuses, or a detector without a bound on what decides its match, holds every
// chunk until the stream ends.
func TestReplyRedactionHoldsAStreamThatItCannotChangeEarly(t *testing.T) {
	t.Parallel()
	for name, reply := range map[string]*ReplyRedaction{
		"refuse": replyRedactionFor(t, redaction.ActionRefuse, "hello"),
		"secrets": replyRedactionOf(t, "hello", redaction.Options{
			Patterns: []redaction.Pattern{redaction.PatternAPIKeysAndSecrets}, Parts: redaction.PartsOf(redaction.PartResponse),
		}),
		"open pattern": replyRedactionOf(t, "hello", redaction.Options{
			CustomPatterns: []redaction.CustomPattern{{Expression: `BEGIN.*END`}}, Parts: redaction.PartsOf(redaction.PartResponse),
		}),
	} {
		chunks := 0
		for _, piece := range pieces(strings.Repeat("The quarterly review covers shipping and returns. ", 40), 50) {
			ready, err := reply.Add([]*schemas.BifrostStreamChunk{chatDelta(0, schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr(piece)})})
			if err != nil || ready != 0 {
				t.Fatalf("%s: ready = %d, err = %v", name, ready, err)
			}
			chunks++
		}
		if ready, err := reply.End(); err != nil || ready != chunks {
			t.Fatalf("%s: ready = %d of %d, err = %v", name, ready, chunks, err)
		}
	}
}
