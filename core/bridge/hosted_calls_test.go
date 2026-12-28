package bridge

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/maximhq/bifrost/core/schemas"
)

// hostedItem is a call that a provider ran, with the status that it has.
func hostedItem(kind schemas.ResponsesMessageType, status string) *schemas.ResponsesMessage {
	call := &schemas.ResponsesMessage{Type: &kind, Status: &status, ResponsesToolMessage: &schemas.ResponsesToolMessage{}}
	switch kind {
	case schemas.ResponsesMessageTypeWebSearchCall:
		call.Action = &schemas.ResponsesToolMessageActionStruct{ResponsesWebSearchToolCallAction: &schemas.ResponsesWebSearchToolCallAction{Type: "search", Queries: []string{"q"}}}
	case schemas.ResponsesMessageTypeWebFetchCall:
		call.Action = &schemas.ResponsesToolMessageActionStruct{ResponsesWebFetchToolCallAction: &schemas.ResponsesWebFetchToolCallAction{Type: "fetch", URL: "https://example.com"}}
	case schemas.ResponsesMessageTypeCodeInterpreterCall:
		call.ResponsesCodeInterpreterToolCall = &schemas.ResponsesCodeInterpreterToolCall{Code: schemas.Ptr("print(1)"), Outputs: []schemas.ResponsesCodeInterpreterOutput{
			{ResponsesCodeInterpreterOutputLogs: &schemas.ResponsesCodeInterpreterOutputLogs{Type: "logs", Logs: "1"}},
		}}
	case schemas.ResponsesMessageTypeFileSearchCall:
		call.ResponsesFileSearchToolCall = &schemas.ResponsesFileSearchToolCall{Queries: []string{}}
	}
	return call
}

// hostedItems shows the output of a reply: the text of each message with what its citations mark, each call by
// its kind or its name, and the status of an item that is not completed. Each item has an ID of its kind.
func hostedItems(t *testing.T, output []schemas.ResponsesMessage) string {
	t.Helper()
	prefixes := map[schemas.ResponsesMessageType]string{
		schemas.ResponsesMessageTypeMessage: "msg_", schemas.ResponsesMessageTypeFunctionCall: "fc_", schemas.ResponsesMessageTypeWebSearchCall: "ws_",
		schemas.ResponsesMessageTypeWebFetchCall: "wf_", schemas.ResponsesMessageTypeCodeInterpreterCall: "ci_", schemas.ResponsesMessageTypeFileSearchCall: "fs_",
	}
	var items []string
	for index, item := range output {
		if want := prefixes[*item.Type] + "c_" + strconv.Itoa(index); *item.ID != want {
			t.Fatalf("item %d has the ID %s, want %s", index, *item.ID, want)
		}
		shown := strings.TrimSuffix(string(*item.Type), "_call")
		switch *item.Type {
		case schemas.ResponsesMessageTypeFunctionCall:
			shown = *item.Name + *item.Arguments
		case schemas.ResponsesMessageTypeMessage:
			shown = ""
			for _, block := range item.Content.ContentBlocks {
				if refusal := block.ResponsesOutputMessageContentRefusal; refusal != nil {
					shown += "!" + refusal.Refusal
					continue
				}
				shown += *block.Text
				for _, citation := range block.ResponsesOutputMessageContentText.Annotations {
					source := citation.URL
					if citation.Type == "file_citation" {
						// OpenAI gives a file's name and the place where the cited words end.
						if source = citation.Filename; citation.URL != nil || citation.Title != nil || citation.Index == nil || *citation.Index != *citation.EndIndex {
							t.Fatalf("a file is cited with %+v", citation)
						}
					}
					if source == nil || *source != "https://example.com" {
						t.Fatalf("a citation without its source: %+v", citation)
					}
					shown += "[" + string([]rune(*block.Text)[*citation.StartIndex:*citation.EndIndex]) + "]"
				}
			}
		}
		if *item.Status != schemas.ResponsesResponseStatusCompleted {
			shown += " (" + *item.Status + ")"
		}
		items = append(items, shown)
	}
	return strings.Join(items, " | ")
}

// TestHostedCallsSplitTheTextWhereTheyStand gives each call that the provider ran an item between the texts
// that it wrote before and after it, whole and in a stream of any pieces alike. Citations keep the words that
// they mark, those of a file too. A reply that its limit cut leaves only what the model wrote last incomplete.
func TestHostedCallsSplitTheTextWhereTheyStand(t *testing.T) {
	const search, code, files = schemas.ResponsesMessageTypeWebSearchCall, schemas.ResponsesMessageTypeCodeInterpreterCall, schemas.ResponsesMessageTypeFileSearchCall
	type cited [2]int
	for _, test := range []struct {
		name string
		// text has a mark where each of the calls stands.
		text  string
		calls []schemas.ResponsesMessageType
		// cited are the words that cite pages, or files where a file search found them.
		cited           []cited
		refusal, finish string
		function        bool
		want            string
		// late is what a stream gives when the end of a citation's words comes after the call that they surround.
		late string
	}{
		{name: "before the text", text: "^Paris.", calls: []schemas.ResponsesMessageType{search}, want: "web_search | Paris."},
		{name: "within the text", text: "Let me look. ^It is Paris.", calls: []schemas.ResponsesMessageType{code}, want: "Let me look.  | code_interpreter | It is Paris."},
		{name: "after the text", text: "Paris.^", calls: []schemas.ResponsesMessageType{search}, want: "Paris. | web_search"},
		{name: "without text", text: "^", calls: []schemas.ResponsesMessageType{search}, want: "web_search"},
		{name: "several", text: "A^^B^C", calls: []schemas.ResponsesMessageType{search, code, search}, want: "A | web_search | code_interpreter | B | web_search | C"},
		{name: "beside a refusal and a function call", text: "A^", calls: []schemas.ResponsesMessageType{search}, refusal: "No.", function: true, want: "A | web_search | !No. | look{}"},
		{name: "between a text and a refusal", text: "^A", calls: []schemas.ResponsesMessageType{search}, refusal: "No.", want: "web_search | A!No."},
		{name: "beside a function call alone", text: "^", calls: []schemas.ResponsesMessageType{search}, function: true, want: "web_search | look{}"},

		{name: "citations on both sides", text: "Zürich. ^Bern.", calls: []schemas.ResponsesMessageType{search}, cited: []cited{{0, 6}, {8, 12}}, want: "Zürich. [Zürich] | web_search | Bern.[Bern]"},
		{name: "a citation of the words up to the call", text: "Zürich.^Bern.", calls: []schemas.ResponsesMessageType{search}, cited: []cited{{0, 7}, {7, 12}}, want: "Zürich.[Zürich.] | web_search | Bern.[Bern.]"},
		{name: "a citation across a call", text: "Zürich. ^Bern.", calls: []schemas.ResponsesMessageType{search}, cited: []cited{{4, 11}}, want: "Zürich. [ch. ] | web_search | Bern.",
			late: "Zürich.  | web_search | Bern.[Ber]"},
		{name: "a citation before a call that ends the reply", text: "Bern.^", calls: []schemas.ResponsesMessageType{search}, cited: []cited{{0, 4}, {5, 5}}, want: "Bern.[Bern][] | web_search"},
		{name: "citations of files", text: "Zürich. ^Bern.", calls: []schemas.ResponsesMessageType{files}, cited: []cited{{0, 6}, {8, 12}}, want: "Zürich. [Zürich] | file_search | Bern.[Bern]"},
		{name: "a citation of a file across a call", text: "Zürich. ^Bern.", calls: []schemas.ResponsesMessageType{files}, cited: []cited{{4, 11}}, want: "Zürich. [ch. ] | file_search | Bern.",
			late: "Zürich.  | file_search | Bern.[Ber]"},
		{name: "citations between two calls", text: "A^Bern.^C", calls: []schemas.ResponsesMessageType{search, search}, cited: []cited{{1, 5}, {6, 7}}, want: "A | web_search | Bern.[Bern] | web_search | C[C]"},

		{name: "a cut text", text: "A^B", calls: []schemas.ResponsesMessageType{search}, finish: "length", want: "A | web_search | B (incomplete)"},
		{name: "a cut behind a call", text: "A^", calls: []schemas.ResponsesMessageType{search}, finish: "length", want: "A | web_search"},
		{name: "a cut function call", text: "A^", calls: []schemas.ResponsesMessageType{search}, finish: "length", function: true, want: "A | web_search | look{} (incomplete)"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.finish == "" {
				test.finish = "stop"
			}
			pieces := strings.Split(test.text, "^")
			text := strings.Join(pieces, "")
			var annotations []schemas.ChatAssistantMessageAnnotation
			for _, words := range test.cited {
				annotation := schemas.ChatAssistantMessageAnnotation{Type: "url_citation", URLCitation: schemas.ChatAssistantMessageAnnotationCitation{
					StartIndex: words[0], EndIndex: words[1], URL: schemas.Ptr("https://example.com"),
				}}
				if test.calls[0] == files {
					annotation.Type, annotation.URLCitation.URL, annotation.URLCitation.Title = "file_citation", nil, "https://example.com"
				}
				annotations = append(annotations, annotation)
			}
			var functions []schemas.ChatAssistantMessageToolCall
			if test.function {
				functions = []schemas.ChatAssistantMessageToolCall{{ID: schemas.Ptr("c1"), Function: schemas.ChatAssistantMessageToolCallFunction{Name: schemas.Ptr("look"), Arguments: "{}"}}}
			}
			var refusal *string
			if test.refusal != "" {
				refusal = &test.refusal
			}
			calls := func(status string) []HostedCall {
				at, made := 0, make([]HostedCall, len(test.calls))
				for index, kind := range test.calls {
					at += len(pieces[index])
					made[index] = HostedCall{At: at, Item: hostedItem(kind, status)}
				}
				return made
			}
			whole := ResponsesReply(&schemas.BifrostChatResponse{ID: "c", Choices: []schemas.BifrostResponseChoice{{
				FinishReason: &test.finish,
				ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{Message: &schemas.ChatMessage{
					Role: schemas.ChatMessageRoleAssistant, Content: &schemas.ChatMessageContent{ContentStr: &text},
					ChatAssistantMessage: &schemas.ChatAssistantMessage{Refusal: refusal, Annotations: annotations, ToolCalls: functions},
				}},
			}}}, calls(schemas.ResponsesResponseStatusCompleted)...)
			if got := hostedItems(t, whole.Output); got != test.want {
				t.Fatalf("a whole reply gives %q, want %q", got, test.want)
			}
			// The stream gives the text in pieces of size bytes, a call with the piece that it stands in, and a citation with
			// the last piece of its words. Each call ends some chunks after it starts.
			for size := 1; size <= len(text)+1; size++ {
				for _, runs := range []int{0, 1, 3} {
					hosted := calls(schemas.ResponsesResponseStatusInProgress)
					waiting, running := slices.Clone(hosted), map[*schemas.ResponsesMessage]int{}
					var state ResponsesStream
					var events []*schemas.BifrostResponsesStreamResponse
					finish := func() {
						for call, left := range running {
							if running[call] = left - 1; left <= 0 {
								call.Status = schemas.Ptr(schemas.ResponsesResponseStatusCompleted)
								delete(running, call)
							}
						}
					}
					for from, characters := 0, 0; from == 0 || from < len(text); {
						to := min(from+size, len(text))
						for to < len(text) && !utf8.RuneStart(text[to]) {
							to++
						}
						finish()
						delta := schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr(text[from:to])}
						ended := characters + utf8.RuneCountInString(text[from:to])
						for _, annotation := range annotations {
							if at := annotation.URLCitation.EndIndex; at > characters && at <= ended {
								delta.Annotations = append(delta.Annotations, annotation)
							}
						}
						var started []HostedCall
						for len(waiting) > 0 && (waiting[0].At < to || to == len(text)) {
							started = append(started, HostedCall{At: waiting[0].At - from, Item: waiting[0].Item})
							running[waiting[0].Item] = runs
							waiting = waiting[1:]
						}
						events = append(events, state.Events(&schemas.BifrostChatResponse{ID: "c", Choices: []schemas.BifrostResponseChoice{{
							ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &delta},
						}}}, started...)...)
						if from, characters = to, ended; len(text) == 0 {
							break
						}
					}
					for call := range running {
						call.Status = schemas.Ptr(schemas.ResponsesResponseStatusCompleted)
					}
					events = append(events, state.Events(&schemas.BifrostChatResponse{ID: "c", Choices: []schemas.BifrostResponseChoice{{
						FinishReason: &test.finish, ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{Refusal: refusal, ToolCalls: functions}},
					}}})...)
					ended := events[len(events)-1].Response
					if ended == nil || *ended.Status != *whole.Status {
						t.Fatalf("a stream of %d bytes a chunk ends with %+v", size, events[len(events)-1])
					}
					if got := hostedItems(t, ended.Output); got != test.want && (got != test.late || test.late == "") {
						t.Fatalf("a stream of %d bytes a chunk with calls of %d chunks gives %q, want %q", size, runs, got, test.want)
					}
					wholeEvents(t, events)
				}
			}
		})
	}
}

// wholeEvents checks that the events of a stream are in order: each item starts once and ends once, every other
// event of an item comes between the two, the items start in the order of the output, only calls that the
// provider runs are open beside another item, and each ends as the reply's output holds it.
func wholeEvents(t *testing.T, events []*schemas.BifrostResponsesStreamResponse) {
	t.Helper()
	output := events[len(events)-1].Response.Output
	open, started := map[int]bool{}, 0
	for number, event := range events {
		if event.SequenceNumber != number {
			t.Fatalf("event %d has the sequence number %d", number, event.SequenceNumber)
		}
		if event.OutputIndex == nil {
			continue
		}
		index := *event.OutputIndex
		switch event.Type {
		case schemas.ResponsesStreamResponseTypeOutputItemAdded:
			if index != started || *event.Item.Status != schemas.ResponsesResponseStatusInProgress {
				t.Fatalf("event %d starts item %d with the status %s, after %d items", number, index, *event.Item.Status, started)
			}
			for other := range open {
				if _, hosted := hostedCallEvents[*output[other].Type]; !hosted {
					t.Fatalf("event %d starts item %d while item %d is open", number, index, other)
				}
			}
			open[index] = true
			started++
		case schemas.ResponsesStreamResponseTypeOutputItemDone:
			got, _ := json.Marshal(event.Item)
			want, _ := json.Marshal(output[index])
			if !open[index] || string(got) != string(want) {
				t.Fatalf("event %d ends item %d as %s, and the output holds %s", number, index, got, want)
			}
			delete(open, index)
		default:
			if !open[index] {
				t.Fatalf("event %d (%s) is about item %d, which is not open", number, event.Type, index)
			}
		}
	}
	if len(open) > 0 || started != len(output) {
		t.Fatalf("the items %v stay open, and %d of %d items started", open, started, len(output))
	}
}

// TestStreamShowsHostedCallsAsTheyRun gives the events of each kind of call as OpenAI and Claude's items have
// them, from its start to its end, while the text goes on beside it. Code comes behind the start of its item
// and its output with the end. A call that failed or was cut ends with that status, and one without code has none.
// A call whose result the same chunk holds starts and ends before the text goes on.
func TestStreamShowsHostedCallsAsTheyRun(t *testing.T) {
	text := func(content string, finish *string) *schemas.BifrostChatResponse {
		return &schemas.BifrostChatResponse{ID: "c", Choices: []schemas.BifrostResponseChoice{{FinishReason: finish,
			ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{Content: &content}}}}}
	}
	for _, test := range []struct {
		name, status string
		kind         schemas.ResponsesMessageType
		withoutCode  bool
		want         string
		// ended reports a call that ran before the stream shows it.
		ended bool
	}{
		{"a search that has run", "completed", schemas.ResponsesMessageTypeWebSearchCall, false, "0 output_item.added in_progress, 0 web_search_call.in_progress, 0 web_search_call.searching, " +
			"0 web_search_call.completed, 0 output_item.done completed / 1 output_item.added in_progress, 1 content_part.added, 1 output_text.delta Hi / 1 output_text.delta Hi", true},
		{"a search", "completed", schemas.ResponsesMessageTypeWebSearchCall, false, "0 output_item.added in_progress, 0 web_search_call.in_progress, 0 web_search_call.searching / " +
			"1 output_item.added in_progress, 1 content_part.added, 1 output_text.delta Hi / 0 web_search_call.completed, 0 output_item.done completed, 1 output_text.delta Hi", false},
		{"a failed fetch", "failed", schemas.ResponsesMessageTypeWebFetchCall, false, "0 output_item.added in_progress, 0 web_fetch_call.in_progress, 0 web_fetch_call.fetching / " +
			"1 output_item.added in_progress, 1 content_part.added, 1 output_text.delta Hi / 0 web_fetch_call.completed, 0 output_item.done failed, 1 output_text.delta Hi", false},
		{"a run", "completed", schemas.ResponsesMessageTypeCodeInterpreterCall, false, `0 output_item.added in_progress code "" and 0 outputs, 0 code_interpreter_call.in_progress, 0 code_interpreter_call_code.delta print(1), ` +
			"0 code_interpreter_call_code.done print(1), 0 code_interpreter_call.interpreting / 1 output_item.added in_progress, 1 content_part.added, 1 output_text.delta Hi / " +
			`0 code_interpreter_call.completed, 0 output_item.done completed code "print(1)" and 1 outputs, 1 output_text.delta Hi`, false},
		{"a file search", "completed", schemas.ResponsesMessageTypeFileSearchCall, false, "0 output_item.added in_progress, 0 file_search_call.in_progress, 0 file_search_call.searching / " +
			"1 output_item.added in_progress, 1 content_part.added, 1 output_text.delta Hi / 0 file_search_call.completed, 0 output_item.done completed, 1 output_text.delta Hi", false},
		{"a cut run", "incomplete", schemas.ResponsesMessageTypeCodeInterpreterCall, false, `0 output_item.added in_progress code "" and 0 outputs, 0 code_interpreter_call.in_progress, 0 code_interpreter_call_code.delta print(1), ` +
			"0 code_interpreter_call_code.done print(1), 0 code_interpreter_call.interpreting / 1 output_item.added in_progress, 1 content_part.added, 1 output_text.delta Hi / " +
			`0 output_item.done incomplete code "print(1)" and 1 outputs, 1 output_text.delta Hi`, false},
		{"a run without its code", "completed", schemas.ResponsesMessageTypeCodeInterpreterCall, true, `0 output_item.added in_progress code "" and 0 outputs, 0 code_interpreter_call.in_progress, 0 code_interpreter_call.interpreting / ` +
			"1 output_item.added in_progress, 1 content_part.added, 1 output_text.delta Hi / 0 code_interpreter_call.completed, 0 output_item.done completed code \"\" and 1 outputs, 1 output_text.delta Hi", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			call := hostedItem(test.kind, schemas.ResponsesResponseStatusInProgress)
			if test.ended {
				call.Status = &test.status
			}
			if test.withoutCode {
				call.ResponsesCodeInterpreterToolCall.Code = nil
			}
			var state ResponsesStream
			var chunks []string
			take := func(events []*schemas.BifrostResponsesStreamResponse) {
				var shown []string
				for _, event := range events {
					if event.OutputIndex == nil {
						continue
					}
					words := strconv.Itoa(*event.OutputIndex) + " " + strings.TrimPrefix(string(event.Type), "response.")
					if event.Item != nil {
						words += " " + *event.Item.Status
						if message := event.Item.ResponsesToolMessage; message != nil && message.ResponsesCodeInterpreterToolCall != nil {
							written := ""
							if message.ResponsesCodeInterpreterToolCall.Code != nil {
								written = *message.ResponsesCodeInterpreterToolCall.Code
							}
							words += " code " + strconv.Quote(written) + " and " + strconv.Itoa(len(message.ResponsesCodeInterpreterToolCall.Outputs)) + " outputs"
						}
					}
					for _, written := range []*string{event.Delta, event.Code} {
						if written != nil {
							words += " " + *written
						}
					}
					shown = append(shown, words)
				}
				chunks = append(chunks, strings.Join(shown, ", "))
			}
			take(state.Events(text("", nil), HostedCall{Item: call}))
			take(state.Events(text("Hi", nil)))
			call.Status = &test.status
			take(state.Events(text("Hi", nil)))
			if got := strings.Join(chunks, " / "); got != test.want {
				t.Fatalf("the client gets\n%s\nwant\n%s", got, test.want)
			}
			if events := state.Events(text("", schemas.Ptr("stop"))); hostedItems(t, events[len(events)-1].Response.Output) != strings.TrimSuffix(string(test.kind), "_call")+
				strings.TrimSuffix(" ("+test.status+")", " (completed)")+" | HiHi" {
				t.Fatalf("the reply ends with %s", hostedItems(t, events[len(events)-1].Response.Output))
			}
		})
	}
	// What a provider runs after the end of its reply has no place in it.
	var state ResponsesStream
	state.Events(text("Hi", schemas.Ptr("stop")))
	if events := state.Events(text("", nil), HostedCall{Item: hostedItem(schemas.ResponsesMessageTypeWebSearchCall, schemas.ResponsesResponseStatusInProgress)}); events[len(events)-1].Type != schemas.ResponsesStreamResponseTypeError {
		t.Fatalf("a call after the end gives %+v", events[len(events)-1])
	}
}
