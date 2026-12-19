package stogas

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/plugins"
	"github.com/maximhq/bifrost/transports/stogas/plugins/redaction"
	"github.com/tidwall/sjson"
)

// ReplyRedaction changes the response of one request as the redactions of its policies say. It
// puts back the values that the request's restoring redactions replaced, and it replaces or
// refuses what the redactions that read responses match. Reasoning keeps its placeholders.
//
// A match can span two chunks of a stream, and text that the client has can not be taken back.
// The client therefore gets each text of a stream only as far as no later chunk can change it
// (redaction.ReplyText). A reply that a redaction can refuse waits until it ends.
type ReplyRedaction struct {
	state    *State
	redactor func() *redaction.Redactor
	reserve  func(int) error
	// jsonOutput marks a reply whose text is a JSON document, as the request asked.
	jsonOutput bool
	// messages marks Claude's own reply to a Messages request, whose events the client gets.
	messages bool
	// signs marks a Chat Completions reply of Claude, which signs its reasoning.
	signs bool
	// refuses holds the stream until it ends.
	refuses bool
	// request is what the request's own redaction recorded.
	request *plugins.RedactionMetrics
	// views are the readings of the reply, and grown the bytes that all of them added to it.
	views map[string]*replyView
	grown int
	// counted is the time of the views that the request's plugin clock has.
	counted time.Duration
	// signedChoices and signedDetails are the reasoning of a Chat Completions stream that its
	// provider signed.
	signedChoices map[int]bool
	signedDetails map[chatReplyText]bool
	// held are the chunks of a stream that the client has not got yet, oldest first, and live
	// the texts of those chunks that have not ended, in the order that they started.
	held      []*heldReply
	live      map[any]*liveText
	liveOrder []any
}

// replyView is one reading of a reply that holds each of its texts once, with limits of its own. A
// Responses stream holds every text several times: in its deltas, in the events that end a text, its
// part and its item, and in the response that ends the stream. Each kind of event is a view, and
// every other reply has one. The record takes the view that found the most.
type replyView struct {
	redactor *redaction.Redactor
	grown    int
}

// heldReply is what the client gets for one provider chunk, and the number of its deltas whose
// text can still change.
type heldReply struct {
	chunks  []*schemas.BifrostStreamChunk
	pending int
}

// liveText is one text of a stream that has not ended, with the deltas that the client has not got.
type liveText struct {
	stream *redaction.ReplyText
	deltas []liveDelta
}

// liveDelta is a delta that the client has not got: its text, where the text ends in the text
// that stream measures, the chunk that holds it, and Claude's event when it is in one.
type liveDelta struct {
	text   *string
	end    int
	held   *heldReply
	claude *messagesDelta
}

// NewReplyRedaction returns the redaction of the reply of the pair that serves the request, or
// nil when no policy changes the reply. reserve admits the bytes that the reply has grown by.
func NewReplyRedaction(state *State, reserve func(int) error) *ReplyRedaction {
	if state == nil {
		return nil
	}
	resolution := state.Resolution
	reply := newReplyRedaction(state, resolution.ReplyRedactor, reserve)
	if reply != nil {
		reply.jsonOutput = state.structuredOutput().json
		reply.messages = resolution.Messages
		reply.signs = resolution.ReadsReasoning(catalog.ClaudeReasoning)
	}
	return reply
}

// newReplyRedaction returns the redaction of a reply that the redactors of redactor change.
func newReplyRedaction(state *State, redactor func() *redaction.Redactor, reserve func(int) error) *ReplyRedaction {
	first := redactor()
	if first == nil {
		return nil
	}
	return &ReplyRedaction{state: state, redactor: redactor, reserve: reserve, request: state.PluginMetrics.Redaction, refuses: first.Refuses()}
}

// view returns the view of the reply with a name.
func (r *ReplyRedaction) view(name string) *replyView {
	view := r.views[name]
	if view == nil {
		view = &replyView{redactor: r.redactor()}
		if r.jsonOutput {
			view.redactor.JSONOutput()
		}
		if r.views == nil {
			r.views = map[string]*replyView{}
		}
		r.views[name] = view
	}
	return view
}

// grow returns what admits the bytes that a view adds to the reply, beside those of the others.
func (r *ReplyRedaction) grow(view *replyView) func(int) error {
	if r.reserve == nil {
		return nil
	}
	return func(total int) error {
		r.grown += total - view.grown
		view.grown = total
		return r.reserve(r.grown)
	}
}

// change returns an encoded part of the reply, changed as a view of it.
func (r *ReplyRedaction) change(name string, encoded []byte, shape redaction.ReplyShape) ([]byte, error) {
	view := r.view(name)
	defer r.record()
	return view.redactor.RedactReply(encoded, shape, r.grow(view))
}

// Response returns an encoded response that is no stream, changed.
func (r *ReplyRedaction) Response(encoded []byte) ([]byte, error) {
	if r == nil {
		return encoded, nil
	}
	shape := redaction.ReplyChat
	switch {
	case r.messages:
		shape = redaction.ReplyMessages
	case r.state.Resolution.Route == catalog.RouteResponses:
		shape = redaction.ReplyResponses
	}
	return r.change("", encoded, shape)
}

// Event returns an encoded event of a stream, changed. Add and End have already changed the pieces
// of texts that it holds.
func (r *ReplyRedaction) Event(event *schemas.BifrostResponsesStreamResponse, encoded []byte) ([]byte, error) {
	if r == nil {
		return encoded, nil
	}
	return r.event("", event, encoded)
}

// Check reads an event of a stream that waits for a redaction that can refuse the reply, before the
// client gets anything of it. The pieces of texts that the event holds are checked when they end.
func (r *ReplyRedaction) Check(event *schemas.BifrostResponsesStreamResponse, encoded []byte) error {
	if r == nil || !r.refuses {
		return nil
	}
	_, err := r.event("check ", event, encoded)
	return err
}

func (r *ReplyRedaction) event(view string, event *schemas.BifrostResponsesStreamResponse, encoded []byte) ([]byte, error) {
	if r.messages {
		return r.change(view, encoded, redaction.ReplyMessagesEvent)
	}
	if event == nil {
		return r.change(view, encoded, redaction.ReplyChatEvent)
	}
	if event.Delta != nil || event.ShellOutputDelta != nil {
		return r.change(view, encoded, redaction.ReplyResponsesDelta)
	}
	shape := redaction.ReplyResponsesEvent
	if strings.HasPrefix(string(event.Type), "response.reasoning") {
		shape = redaction.ReplyResponsesReasoningEvent
	}
	return r.change(view+string(event.Type), encoded, shape)
}

// chatReplyText names one text of a streamed Chat Completions reply.
type chatReplyText struct {
	choice, index int
	kind          uint8
}

const (
	chatTextContent = iota
	chatTextRefusal
	chatTextReasoning
	chatTextArguments
	chatTextCustomInput
	chatTextDetail
	chatTextDetailSummary
	chatTextTranscript
)

// responsesReplyText names one text of a streamed Responses reply. A command of a hosted shell
// writes two texts, and stderr names the second.
type responsesReplyText struct {
	event                           schemas.ResponsesStreamResponseType
	output, content, summary, shell int
	stderr                          bool
}

// messagesReplyText names one text of a streamed Messages reply: the text of a content block,
// the input of its tool call, or the summary of a compaction.
type messagesReplyText struct {
	block int
	kind  uint8
}

const (
	messagesTextBlock = iota
	messagesToolInputBlock
	messagesCompactionBlock
)

// messagesDelta is the text of a content block delta of a Messages stream that reply redaction
// reads: the chunk that carries Claude's event, and the path of the text in it.
type messagesDelta struct {
	chunk          *schemas.BifrostResponsesStreamResponse
	path           string
	text, original string
}

// readMessagesDelta reads Claude's event on a chunk of a Messages stream. It returns the delta of
// a content block's text or tool input, or the block that a content_block_stop ends. Thinking
// keeps its text, and citations are Claude's own.
func readMessagesDelta(chunk *schemas.BifrostStreamChunk) (delta *messagesDelta, key messagesReplyText, stopped int, err error) {
	stopped = -1
	event := chunk.BifrostResponsesStreamResponse
	if event == nil {
		return nil, key, stopped, nil
	}
	raw, _ := event.ExtraFields.RawResponse.(string)
	if raw == "" {
		return nil, key, stopped, nil
	}
	var claude struct {
		Type  string `json:"type"`
		Index int    `json:"index"`
		Delta struct {
			Type        string  `json:"type"`
			Text        *string `json:"text"`
			PartialJSON *string `json:"partial_json"`
			Content     *string `json:"content"`
		} `json:"delta"`
	}
	if err := sonic.UnmarshalString(raw, &claude); err != nil {
		return nil, key, stopped, err
	}
	switch claude.Type {
	case "content_block_stop":
		return nil, key, claude.Index, nil
	case "content_block_delta":
	default:
		return nil, key, stopped, nil
	}
	key.block = claude.Index
	var path string
	var text *string
	switch claude.Delta.Type {
	case "text_delta":
		path, text, key.kind = "delta.text", claude.Delta.Text, messagesTextBlock
	case "input_json_delta":
		path, text, key.kind = "delta.partial_json", claude.Delta.PartialJSON, messagesToolInputBlock
	case "compaction_delta":
		path, text, key.kind = "delta.content", claude.Delta.Content, messagesCompactionBlock
	}
	if text == nil || *text == "" {
		return nil, key, stopped, nil
	}
	return &messagesDelta{chunk: event, path: path, text: *text, original: *text}, key, stopped, nil
}

// write puts a changed text back into Claude's event.
func (d *messagesDelta) write() error {
	if d.text == d.original {
		return nil
	}
	raw, _ := d.chunk.ExtraFields.RawResponse.(string)
	changed, err := sjson.Set(raw, d.path, d.text)
	if err != nil {
		return err
	}
	d.chunk.ExtraFields.RawResponse = changed
	return nil
}

// Add takes what the client gets for the next provider chunk of a stream, and returns how many
// of the provider chunks taken so far the client gets now, oldest first, with their texts
// changed.
func (r *ReplyRedaction) Add(chunks []*schemas.BifrostStreamChunk) (int, error) {
	if r == nil {
		return 1, nil
	}
	defer r.record()
	held := &heldReply{chunks: chunks}
	r.held = append(r.held, held)
	for _, chunk := range chunks {
		if err := r.read(chunk, held); err != nil {
			return 0, err
		}
	}
	for _, key := range r.liveOrder {
		text := r.live[key]
		final, err := text.stream.Final(r.grow(r.view("")))
		if err != nil {
			return 0, err
		}
		if err := r.give(text, final, false); err != nil {
			return 0, err
		}
	}
	ready := 0
	for !r.refuses && ready < len(r.held) && r.held[ready].pending == 0 {
		r.held[ready] = nil
		ready++
	}
	r.held = r.held[ready:]
	return ready, nil
}

// End says that the stream has no more chunks, and returns how many provider chunks the client
// still gets, with their texts changed.
func (r *ReplyRedaction) End() (int, error) {
	if r == nil {
		return 0, nil
	}
	defer r.record()
	if err := r.finish(func(any) bool { return true }); err != nil {
		return 0, err
	}
	ready := len(r.held)
	r.held = nil
	return ready, nil
}

// read adds the deltas of a chunk to their texts, and ends the texts that the chunk ends.
func (r *ReplyRedaction) read(chunk *schemas.BifrostStreamChunk, held *heldReply) error {
	if r.messages {
		delta, key, stopped, err := readMessagesDelta(chunk)
		if err != nil {
			return err
		}
		if delta != nil {
			if err := r.add(key, key.kind == messagesToolInputBlock, liveDelta{text: &delta.text, held: held, claude: delta}); err != nil {
				return err
			}
		}
		if stopped < 0 {
			return nil
		}
		return r.finish(func(key any) bool { text, ok := key.(messagesReplyText); return ok && text.block == stopped })
	}
	var failure error
	replyDeltas(chunk, func(key any, delta *string, arguments bool) {
		if failure == nil {
			failure = r.add(key, arguments, liveDelta{text: delta, held: held})
		}
	})
	if failure != nil {
		return failure
	}
	if chunk.BifrostChatResponse != nil {
		// A Chat Completions stream ends its other texts only where it ends: some providers send more
		// text after a choice's finish reason.
		if !r.signs || !r.noteSignatures(chunk.BifrostChatResponse) {
			return nil
		}
		return r.finish(r.signedText)
	}
	if event := chunk.BifrostResponsesStreamResponse; event != nil && event.OutputIndex != nil && event.Type == schemas.ResponsesStreamResponseTypeOutputItemDone {
		return r.finish(func(key any) bool {
			text, ok := key.(responsesReplyText)
			return ok && text.output == *event.OutputIndex
		})
	}
	return nil
}

// add adds a delta to its text. Reasoning that its provider signed stays as it is.
func (r *ReplyRedaction) add(key any, arguments bool, delta liveDelta) error {
	if r.signedText(key) {
		return nil
	}
	view := r.view("")
	text := r.live[key]
	if text == nil {
		text = &liveText{stream: view.redactor.NewReplyText(redaction.TextKind{
			Reasoning: reasoningText(key),
			JSON:      arguments || r.jsonOutput && outputText(key),
			Signable:  r.signs && signableText(key),
		})}
		if r.live == nil {
			r.live = map[any]*liveText{}
		}
		r.live[key], r.liveOrder = text, append(r.liveOrder, key)
	}
	var err error
	if delta.end, err = text.stream.Write(*delta.text, r.grow(view)); err != nil {
		return err
	}
	text.deltas = append(text.deltas, delta)
	delta.held.pending++
	return nil
}

// give changes the deltas of a text that end in its final part. The newest delta waits while it ends
// in what may become a placeholder: when none follows, the end of the text goes out with it.
func (r *ReplyRedaction) give(text *liveText, final int, ended bool) error {
	for len(text.deltas) > 0 {
		delta := text.deltas[0]
		if !ended {
			if len(text.deltas) == 1 && text.stream.Unfinished() {
				return nil
			}
			if delta.end == 0 {
				// The text starts with a placeholder that a later delta ends. The first delta gets its
				// value, so that the client's first token has text.
				for _, later := range text.deltas[1:] {
					if delta.end = later.end; delta.end > 0 {
						break
					}
				}
			}
			if delta.end == 0 || delta.end > final {
				return nil
			}
		}
		changed, err := text.stream.Take(delta.end, r.grow(r.view("")))
		if err != nil {
			return err
		}
		if changed != *delta.text {
			*delta.text = changed
		}
		if err := delta.done(); err != nil {
			return err
		}
		text.deltas[0] = liveDelta{}
		text.deltas = text.deltas[1:]
	}
	return nil
}

// done says that the delta has its final text.
func (d liveDelta) done() error {
	d.held.pending--
	if d.claude != nil {
		return d.claude.write()
	}
	return nil
}

// finish ends the live texts that ended names and changes the deltas that the client has not got.
func (r *ReplyRedaction) finish(ended func(key any) bool) error {
	open := r.liveOrder[:0]
	for _, key := range r.liveOrder {
		if !ended(key) {
			open = append(open, key)
			continue
		}
		text := r.live[key]
		delete(r.live, key)
		if r.signedText(key) {
			for _, delta := range text.deltas {
				delta.held.pending--
			}
			continue
		}
		rewritten, err := text.stream.End(r.grow(r.view("")))
		if err != nil {
			return err
		}
		if len(text.deltas) > 0 {
			// The last delta ends where the text ends, after a placeholder that never ended. A text that
			// was changed as a whole goes into its first delta.
			last := len(text.deltas) - 1
			if rewritten {
				last = 0
			}
			text.deltas[last].end = text.stream.Len()
		}
		if err := r.give(text, text.stream.Len(), true); err != nil {
			return err
		}
	}
	clear(r.liveOrder[len(open):])
	r.liveOrder = open
	return nil
}

// noteSignatures notes the reasoning that a chunk of Claude's reply shows to be signed, and reports
// whether it holds any. A signature follows the text that it signs. Such a detail keeps its text,
// and so does the reasoning text of its message, as in a request (redaction.RedactRequestFields).
func (r *ReplyRedaction) noteSignatures(chat *schemas.BifrostChatResponse) bool {
	signed := false
	for i := range chat.Choices {
		choice := &chat.Choices[i]
		if choice.ChatStreamResponseChoice == nil || choice.Delta == nil {
			continue
		}
		for j := range choice.Delta.ReasoningDetails {
			detail := &choice.Delta.ReasoningDetails[j]
			if stringValue(detail.Signature) == "" {
				continue
			}
			if r.signedChoices == nil {
				r.signedChoices, r.signedDetails = map[int]bool{}, map[chatReplyText]bool{}
			}
			signed = true
			r.signedChoices[choice.Index] = true
			r.signedDetails[chatReplyText{choice: choice.Index, index: detail.Index, kind: chatTextDetail}] = true
		}
	}
	return signed
}

// signableText reports whether Claude can sign a text of a Chat Completions stream, which it does
// after the text.
func signableText(key any) bool {
	text, chat := key.(chatReplyText)
	return chat && (text.kind == chatTextReasoning || text.kind == chatTextDetail)
}

// signedText reports whether a text is reasoning that Claude signed, or the reasoning text of a
// message that holds some.
func (r *ReplyRedaction) signedText(key any) bool {
	text, chat := key.(chatReplyText)
	return chat && (text.kind == chatTextReasoning && r.signedChoices[text.choice] || r.signedDetails[text])
}

// reasoningText reports whether a streamed text is the model's reasoning, which keeps its
// placeholders: a provider signs reasoning, and the signature can arrive after the text.
func reasoningText(key any) bool {
	switch key := key.(type) {
	case chatReplyText:
		return key.kind == chatTextReasoning || key.kind == chatTextDetail || key.kind == chatTextDetailSummary
	case responsesReplyText:
		return strings.HasPrefix(string(key.event), "response.reasoning")
	}
	return false
}

// outputText reports whether a streamed text is the reply's own text, which is a JSON document
// when the request asked for JSON output.
func outputText(key any) bool {
	switch key := key.(type) {
	case chatReplyText:
		return key.kind == chatTextContent
	case responsesReplyText:
		return key.event == schemas.ResponsesStreamResponseTypeOutputTextDelta
	case messagesReplyText:
		return key.kind == messagesTextBlock
	}
	return false
}

// replyDeltas visits the texts that a chunk of a stream continues, each with the name of its
// text. arguments marks the JSON document of a tool call's arguments.
func replyDeltas(chunk *schemas.BifrostStreamChunk, visit func(key any, delta *string, arguments bool)) {
	add := func(key any, delta *string, arguments bool) {
		if delta != nil && *delta != "" {
			visit(key, delta, arguments)
		}
	}
	if chat := chunk.BifrostChatResponse; chat != nil {
		for i := range chat.Choices {
			choice := &chat.Choices[i]
			if choice.ChatStreamResponseChoice == nil || choice.Delta == nil {
				continue
			}
			delta := choice.Delta
			add(chatReplyText{choice: choice.Index, kind: chatTextContent}, delta.Content, false)
			add(chatReplyText{choice: choice.Index, kind: chatTextRefusal}, delta.Refusal, false)
			add(chatReplyText{choice: choice.Index, kind: chatTextReasoning}, delta.Reasoning, false)
			if delta.Audio != nil {
				add(chatReplyText{choice: choice.Index, kind: chatTextTranscript}, &delta.Audio.Transcript, false)
			}
			for j := range delta.ToolCalls {
				call := &delta.ToolCalls[j]
				add(chatReplyText{choice: choice.Index, index: int(call.Index), kind: chatTextArguments}, &call.Function.Arguments, true)
				if call.Custom != nil {
					add(chatReplyText{choice: choice.Index, index: int(call.Index), kind: chatTextCustomInput}, &call.Custom.Input, false)
				}
			}
			for j := range delta.ReasoningDetails {
				detail := &delta.ReasoningDetails[j]
				add(chatReplyText{choice: choice.Index, index: detail.Index, kind: chatTextDetail}, detail.Text, false)
				add(chatReplyText{choice: choice.Index, index: detail.Index, kind: chatTextDetailSummary}, detail.Summary, false)
			}
		}
	}
	if event := chunk.BifrostResponsesStreamResponse; event != nil {
		index := func(value *int) int {
			if value == nil {
				return -1
			}
			return *value
		}
		arguments := event.Type == schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta || event.Type == schemas.ResponsesStreamResponseTypeMCPCallArgumentsDelta
		key := responsesReplyText{event: event.Type, output: index(event.OutputIndex), content: index(event.ContentIndex), summary: index(event.SummaryIndex), shell: index(event.CommandIndex)}
		add(key, event.Delta, arguments)
		// The delta of a hosted shell's output is an object of two texts.
		if shell := event.ShellOutputDelta; shell != nil {
			add(key, shell.Stdout, false)
			key.stderr = true
			add(key, shell.Stderr, false)
		}
	}
}

// record puts what the views of the reply found beside what the request's redaction recorded.
func (r *ReplyRedaction) record() {
	metrics := plugins.RedactionMetrics{}
	if r.request != nil {
		metrics = *r.request
	}
	var took time.Duration
	for _, view := range r.views {
		found := view.redactor.Summary()
		if found == nil {
			continue
		}
		metrics.ResponseItemsRedacted = max(metrics.ResponseItemsRedacted, found.ItemsRedacted)
		metrics.ItemsRestored = max(metrics.ItemsRestored, found.ItemsRestored)
		metrics.ResponseItemsRecorded = max(metrics.ResponseItemsRecorded, found.ItemsRecorded)
		took += time.Duration(found.DurationUS) * time.Microsecond
	}
	// The record states what redaction took on the request, for every pair.
	clock := r.state.Resolution.PluginClock()
	clock.Add(plugins.ResponseRedaction, took-r.counted)
	r.counted = took
	metrics.DurationUS = plugins.Microseconds(clock.Took(plugins.Redaction))
	metrics.ResponseDurationUS = plugins.Microseconds(clock.Took(plugins.ResponseRedaction))
	r.state.PluginMetrics.Redaction = &metrics
	if event := r.state.FinalEvent; event != nil {
		event.Plugins.Redaction = &metrics
	}
}

// ReplyRedactionError is the failure of a request whose reply its redaction could not change
// or refused. The provider served the request, so its usage is billed.
func ReplyRedactionError(err error) *schemas.BifrostError {
	status, errorType, code, message := http.StatusInternalServerError, "internal_error", "response_encoding_failed", "Failed to encode response"
	var refused *redaction.RefusedError
	switch {
	case errors.As(err, &refused):
		status, errorType, code, message = http.StatusBadRequest, "invalid_request_error", "redaction_refused", "Policy refuses a response that matches "+refused.Placeholder()
	case errors.Is(err, ErrProviderResponseTooLarge):
		return UpstreamProtocolError(err)
	case errors.Is(err, redaction.ErrWorkLimit), errors.Is(err, redaction.ErrNestingLimit):
		status, errorType, code, message = http.StatusBadGateway, "upstream_protocol_error", "upstream_response_too_large", "The response has too much text for the policy's redactions to scan"
	}
	allowFallbacks := false
	return &schemas.BifrostError{
		IsBifrostError: true,
		StatusCode:     &status,
		Type:           &errorType,
		AllowFallbacks: &allowFallbacks,
		Error:          &schemas.ErrorField{Type: &errorType, Code: &code, Message: message},
	}
}
