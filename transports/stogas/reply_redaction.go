package stogas

import (
	"bytes"
	"errors"
	"net/http"
	"strings"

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
// (redaction.ReplyText), which is some hundred bytes behind the provider. A redaction that
// refuses, and detectors without a bound on what decides a match, hold the stream until the
// provider's stream ends. A reply that only gets values back, or whose matches are only
// recorded, streams as it arrives and waits only where Holds says.
type ReplyRedaction struct {
	state    *State
	redactor *redaction.Redactor
	reserve  func(int) error
	// jsonOutput marks a reply whose text is a JSON document, as the request asked.
	jsonOutput bool
	// messages marks Claude's own reply to a Messages request, whose events the client gets.
	messages bool
	// request is what the request's own redaction recorded.
	request *plugins.RedactionMetrics
	// views count what each view of the reply found.
	views [replyViews]replyCount
	// sealed are the outputs of a Responses stream that hold signed or encrypted reasoning, and
	// sealedChoices and sealedDetails the reasoning of a Chat Completions stream that does.
	sealed        map[int]bool
	sealedChoices map[int]bool
	sealedDetails map[chatReplyText]bool
	// passed holds each text of a Chat Completions or Messages stream that has passed to the
	// client and that a redaction records, until the stream ends. A Responses stream repeats its
	// texts whole.
	passed      map[any]*bytes.Buffer
	passedOrder []any
	// tails are the ends of the streamed texts that may become placeholders.
	tails map[any]string
	// held are the chunks of a stream that the client has not got yet, oldest first, and live
	// the texts of those chunks that have not ended, in the order that they started.
	held      []*heldReply
	live      map[any]*liveText
	liveOrder []any
}

// heldReply is what the client gets for one provider chunk, and the number of its deltas whose
// text can still change.
type heldReply struct {
	chunks  []*schemas.BifrostStreamChunk
	pending int
}

// liveText is one text of a stream that has not ended. stream changes the text while it
// arrives, and is nil for a text that is changed whole when it ends: a JSON document, whose
// values end inside its strings, and reasoning, whose signature can arrive after its text.
type liveText struct {
	stream    *redaction.ReplyText
	arguments bool
	deltas    []liveDelta
}

// liveDelta is a delta that the client has not got: its text, where the text ends in the text
// that stream measures, the chunk that holds it, and Claude's event when it is in one.
type liveDelta struct {
	text   *string
	end    int
	held   *heldReply
	claude *messagesDelta
}

// A Responses stream repeats one text in its deltas, in the item that ends it and in the
// response that ends the stream. Each is one view of the reply and holds a text once, so the
// record takes the view that found the most. The events that repeat a part are not counted.
const (
	replyViewWhole = iota
	replyViewDeltas
	replyViewItems
	replyViews
	replyViewRepeat = -1
)

type replyCount struct{ redacted, restored, recorded uint32 }

// NewReplyRedaction returns the redaction of the reply of the pair that serves the request, or
// nil when no policy changes the reply. reserve admits the bytes that the reply has grown by.
func NewReplyRedaction(state *State, reserve func(int) error) *ReplyRedaction {
	if state == nil {
		return nil
	}
	redactor := state.Resolution.ReplyRedactor()
	if redactor == nil {
		return nil
	}
	reply := &ReplyRedaction{state: state, redactor: redactor, reserve: reserve, request: state.PluginMetrics.Redaction, messages: state.Resolution.Messages}
	if state.structuredOutput().json {
		reply.jsonOutput = true
		redactor.JSONOutput()
	}
	return reply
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
	defer r.count(replyViewWhole)()
	return r.redactor.RedactReply(encoded, shape, r.reserve)
}

// Event returns an encoded event of a held Responses stream, or Claude's event of a Messages
// stream, changed. Stream has already changed the event's delta, and the events of signed or
// encrypted reasoning stay as they are.
func (r *ReplyRedaction) Event(event *schemas.BifrostResponsesStreamResponse, encoded []byte) ([]byte, error) {
	if r != nil && r.messages {
		return r.messagesEvent(encoded)
	}
	if r == nil || event == nil || event.Delta != nil || event.ShellOutputDelta != nil || event.OutputIndex != nil && r.sealed[*event.OutputIndex] {
		return encoded, nil
	}
	view := replyViewRepeat
	switch event.Type {
	case schemas.ResponsesStreamResponseTypeOutputItemDone:
		view = replyViewItems
	case schemas.ResponsesStreamResponseTypeCompleted, schemas.ResponsesStreamResponseTypeIncomplete, schemas.ResponsesStreamResponseTypeFailed:
		view = replyViewWhole
	}
	shape := redaction.ReplyResponsesEvent
	switch {
	case strings.HasPrefix(string(event.Type), "response.reasoning"):
		shape = redaction.ReplyResponsesReasoningEvent
	case event.Type == schemas.ResponsesStreamResponseTypeOutputTextDone || event.Type == schemas.ResponsesStreamResponseTypeContentPartDone:
		shape = redaction.ReplyResponsesTextEvent
	}
	defer r.count(view)()
	return r.redactor.RedactReply(encoded, shape, r.reserve)
}

// replyText is one text of a streamed reply: the deltas that continue it, in order.
type replyText struct {
	deltas    []*string
	arguments bool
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

// messagesEvent returns Claude's event of a Messages stream, changed. Stream has already changed
// the deltas of a content block, and the other events hold whole values.
func (r *ReplyRedaction) messagesEvent(encoded []byte) ([]byte, error) {
	var event struct {
		Type string `json:"type"`
	}
	if err := sonic.Unmarshal(encoded, &event); err != nil {
		return nil, err
	}
	switch event.Type {
	case "message_start", "content_block_start", "message_delta":
		defer r.count(replyViewDeltas)()
		return r.redactor.RedactReply(encoded, redaction.ReplyMessagesEvent, r.reserve)
	}
	return encoded, nil
}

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
	held := &heldReply{chunks: chunks}
	r.held = append(r.held, held)
	if r.redactor.StreamsReply() {
		defer r.count(replyViewDeltas)()
		if err := r.addLive(held); err != nil {
			return 0, err
		}
		ready := 0
		for ready < len(r.held) && r.held[ready].pending == 0 {
			ready++
		}
		r.held = r.held[ready:]
		return ready, nil
	}
	if r.Holds(chunks) {
		return 0, nil
	}
	return r.release(false)
}

// End says that the stream has no more chunks, and returns how many provider chunks the client
// still gets, with their texts changed.
func (r *ReplyRedaction) End() (int, error) {
	if r == nil {
		return 0, nil
	}
	if !r.redactor.StreamsReply() {
		return r.release(true)
	}
	defer r.count(replyViewDeltas)()
	for _, key := range r.liveOrder {
		if err := r.finish(key); err != nil {
			return 0, err
		}
	}
	ready := len(r.held)
	r.held, r.liveOrder = nil, nil
	return ready, nil
}

// release changes the held chunks together and gives them all to the client.
func (r *ReplyRedaction) release(ended bool) (int, error) {
	var all []*schemas.BifrostStreamChunk
	for _, held := range r.held {
		all = append(all, held.chunks...)
	}
	ready := len(r.held)
	r.held = nil
	return ready, r.Stream(all, ended)
}

// addLive reads the deltas of a held chunk into their texts, ends the texts that the chunk ends,
// and changes the deltas that no later chunk can change.
func (r *ReplyRedaction) addLive(held *heldReply) error {
	if r.live == nil {
		r.live = map[any]*liveText{}
	}
	var failure error
	take := func(key any, delta *string, arguments bool, claude *messagesDelta) {
		if failure != nil {
			return
		}
		text := r.live[key]
		if text == nil {
			text = &liveText{arguments: arguments || r.jsonOutput && outputText(key)}
			if !text.arguments && !reasoningText(key) {
				text.stream = r.redactor.NewReplyText(true)
			}
			r.live[key], r.liveOrder = text, append(r.liveOrder, key)
		}
		end := 0
		if text.stream != nil {
			end, failure = text.stream.Write(*delta, r.reserve)
		}
		text.deltas = append(text.deltas, liveDelta{text: delta, end: end, held: held, claude: claude})
		held.pending++
	}
	for _, chunk := range held.chunks {
		ended := func(any) bool { return false }
		if r.messages {
			delta, key, stopped, err := readMessagesDelta(chunk)
			if err != nil {
				return err
			}
			if delta != nil {
				take(key, &delta.text, key.kind == messagesToolInputBlock, delta)
			}
			if stopped >= 0 {
				ended = func(key any) bool { text, ok := key.(messagesReplyText); return ok && text.block == stopped }
			}
		} else {
			replyDeltas(chunk, func(key any, delta *string, arguments bool) { take(key, delta, arguments, nil) })
			r.seal(chunk)
			// A Chat Completions stream ends its texts only where it ends, because the signature
			// of a choice's reasoning can follow its finish reason.
			if event := chunk.BifrostResponsesStreamResponse; event != nil && event.OutputIndex != nil && event.Type == schemas.ResponsesStreamResponseTypeOutputItemDone {
				ended = func(key any) bool {
					text, ok := key.(responsesReplyText)
					return ok && text.output == *event.OutputIndex
				}
			}
		}
		if failure != nil {
			return failure
		}
		for _, key := range r.liveOrder {
			if ended(key) {
				if err := r.finish(key); err != nil {
					return err
				}
			}
		}
	}
	order := r.liveOrder[:0]
	for _, key := range r.liveOrder {
		text := r.live[key]
		if text == nil {
			continue
		}
		order = append(order, key)
		if text.stream == nil {
			continue
		}
		final, err := text.stream.Final()
		if err != nil {
			return err
		}
		if err := r.give(text, final, false); err != nil {
			return err
		}
	}
	r.liveOrder = order
	return nil
}

// give changes the deltas of a text that end in its final part. The newest delta of a text that
// has not ended waits, because the end of it can be the start of a placeholder, which goes out
// with the delta after it.
func (r *ReplyRedaction) give(text *liveText, final int, ended bool) error {
	for len(text.deltas) > 0 && text.deltas[0].end <= final && (ended || len(text.deltas) > 1) {
		delta := text.deltas[0]
		changed, err := text.stream.Take(delta.end, r.reserve)
		if err != nil {
			return err
		}
		if changed != *delta.text {
			*delta.text = changed
		}
		if err := delta.done(); err != nil {
			return err
		}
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

// finish ends a live text and changes the deltas that the client has not got.
func (r *ReplyRedaction) finish(key any) error {
	text := r.live[key]
	if text == nil {
		return nil
	}
	delete(r.live, key)
	if text.stream != nil {
		if err := text.stream.End(r.reserve); err != nil {
			return err
		}
		// The last delta ends where the text ends, after a placeholder that never ended.
		if last := len(text.deltas) - 1; last >= 0 {
			text.deltas[last].end = text.stream.Len()
		}
		return r.give(text, text.stream.Len(), true)
	}
	if !r.sealedText(key) {
		deltas := make([]*string, len(text.deltas))
		for i, delta := range text.deltas {
			deltas[i] = delta.text
		}
		if _, err := r.changeWhole(key, deltas, text.arguments, false); err != nil {
			return err
		}
	}
	for _, delta := range text.deltas {
		if err := delta.done(); err != nil {
			return err
		}
	}
	return nil
}

// changeWhole changes one text whole: its deltas are joined and changed, the first delta gets the
// text and the later ones get none. A text that does not change keeps its deltas. pieces says
// that the deltas are a piece of a text that goes on. It returns the changed text.
func (r *ReplyRedaction) changeWhole(key any, deltas []*string, arguments, pieces bool) (string, error) {
	size := 0
	for _, delta := range deltas {
		size += len(*delta)
	}
	joined := make([]byte, 0, size)
	for _, delta := range deltas {
		joined = append(joined, *delta...)
	}
	changed, err := r.redactor.RedactReplyText(string(joined), arguments, !reasoningText(key), pieces, r.reserve)
	if err != nil || changed == string(joined) {
		return changed, err
	}
	*deltas[0] = changed
	for _, delta := range deltas[1:] {
		*delta = ""
	}
	return changed, nil
}

// seal notes the reasoning that a chunk shows to be signed or encrypted: the outputs of a
// Responses stream, and the details and choices of a Chat Completions stream. Such a detail
// keeps its text, and so does the reasoning text of the message that holds one, as in a request
// (redaction.RedactRequestFields).
func (r *ReplyRedaction) seal(chunk *schemas.BifrostStreamChunk) {
	if r.sealed == nil {
		r.sealed, r.sealedChoices, r.sealedDetails = map[int]bool{}, map[int]bool{}, map[chatReplyText]bool{}
	}
	if chat := chunk.BifrostChatResponse; chat != nil {
		for i := range chat.Choices {
			choice := &chat.Choices[i]
			if choice.ChatStreamResponseChoice == nil || choice.Delta == nil {
				continue
			}
			for j := range choice.Delta.ReasoningDetails {
				detail := &choice.Delta.ReasoningDetails[j]
				if stringValue(detail.Signature) != "" || stringValue(detail.Data) != "" {
					r.sealedChoices[choice.Index] = true
					r.sealedDetails[chatReplyText{choice: choice.Index, index: detail.Index}] = true
				}
			}
		}
	}
	if event := chunk.BifrostResponsesStreamResponse; event != nil && event.OutputIndex != nil {
		if item := event.Item; item != nil && item.Type != nil && *item.Type == schemas.ResponsesMessageTypeReasoning {
			if reasoning := item.ResponsesReasoning; reasoning != nil && stringValue(reasoning.EncryptedContent) != "" {
				r.sealed[*event.OutputIndex] = true
			}
		}
		if stringValue(event.Signature) != "" {
			r.sealed[*event.OutputIndex] = true
		}
	}
}

// sealedText reports whether a text is signed or encrypted reasoning, or the reasoning text of a
// message that holds some.
func (r *ReplyRedaction) sealedText(key any) bool {
	switch key := key.(type) {
	case chatReplyText:
		return key.kind == chatTextReasoning && r.sealedChoices[key.choice] ||
			(key.kind == chatTextDetail || key.kind == chatTextDetailSummary) && r.sealedDetails[chatReplyText{choice: key.choice, index: key.index}]
	case responsesReplyText:
		return r.sealed[key.output]
	}
	return false
}

// Holds takes the next chunks of a stream and reports whether the client waits for more
// before it gets the chunks held so far. A redaction that changes the response holds every
// chunk. Any other reply is held only while a text ends in what may become a placeholder.
func (r *ReplyRedaction) Holds(chunks []*schemas.BifrostStreamChunk) bool {
	if r == nil {
		return false
	}
	if r.redactor.ChangesResponse() {
		return true
	}
	if r.tails == nil {
		r.tails = map[any]string{}
	}
	ended := func(owns func(key any) bool) {
		for key := range r.tails {
			if owns(key) {
				delete(r.tails, key)
			}
		}
	}
	observe := func(key any, delta *string, _ bool) {
		if reasoningText(key) {
			return
		}
		if tail := redaction.UnfinishedPlaceholder(r.tails[key] + *delta); tail != "" {
			r.tails[key] = tail
		} else {
			delete(r.tails, key)
		}
	}
	for _, chunk := range chunks {
		if r.messages {
			// Stream reports an event that it cannot read.
			delta, key, stopped, _ := readMessagesDelta(chunk)
			if delta != nil {
				observe(key, &delta.text, false)
			}
			if stopped >= 0 {
				ended(func(key any) bool { text, ok := key.(messagesReplyText); return ok && text.block == stopped })
			}
			continue
		}
		replyDeltas(chunk, observe)
		// No text of an ended choice or item continues.
		if chat := chunk.BifrostChatResponse; chat != nil {
			for i := range chat.Choices {
				if choice := &chat.Choices[i]; choice.FinishReason != nil {
					ended(func(key any) bool { text, ok := key.(chatReplyText); return ok && text.choice == choice.Index })
				}
			}
		}
		if event := chunk.BifrostResponsesStreamResponse; event != nil && event.OutputIndex != nil && event.Type == schemas.ResponsesStreamResponseTypeOutputItemDone {
			ended(func(key any) bool {
				text, ok := key.(responsesReplyText)
				return ok && text.output == *event.OutputIndex
			})
		}
	}
	return len(r.tails) > 0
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

// Stream changes the texts of held chunks in place and notes the outputs of a Responses
// stream that hold signed or encrypted reasoning. The first delta of a changed text gets the
// whole text and the later ones get none, so the other fields of every chunk stay where the
// provider put them. A text that does not change keeps its deltas. ended says that the chunks
// end the stream, so the texts that passed to the client are whole and their matches recorded.
func (r *ReplyRedaction) Stream(chunks []*schemas.BifrostStreamChunk, ended bool) error {
	if r == nil {
		return nil
	}
	defer r.count(replyViewDeltas)()
	var order []any
	texts := map[any]*replyText{}
	// The held chunks of a reply that a redaction changes hold every text whole.
	pieces := !r.redactor.ChangesResponse()
	collect := func(key any, delta *string, arguments bool) {
		text := texts[key]
		if text == nil {
			text = &replyText{arguments: arguments}
			texts[key] = text
			order = append(order, key)
		}
		text.deltas = append(text.deltas, delta)
	}
	// A Messages client gets Claude's events, which get the changed texts back.
	var claude []*messagesDelta
	for _, chunk := range chunks {
		if r.messages {
			delta, key, _, err := readMessagesDelta(chunk)
			if err != nil {
				return err
			}
			if delta != nil {
				claude = append(claude, delta)
				collect(key, &delta.text, key.kind == messagesToolInputBlock)
			}
			continue
		}
		replyDeltas(chunk, collect)
		r.seal(chunk)
	}
	for _, key := range order {
		if r.sealedText(key) {
			continue
		}
		text := texts[key]
		changed, err := r.changeWhole(key, text.deltas, text.arguments || r.jsonOutput && outputText(key), pieces)
		if err != nil {
			return err
		}
		if _, responses := key.(responsesReplyText); !responses && pieces && r.redactor.RecordsResponse() {
			if err := r.pass(key, changed); err != nil {
				return err
			}
		}
	}
	for _, delta := range claude {
		if err := delta.write(); err != nil {
			return err
		}
	}
	if !ended {
		return nil
	}
	for _, key := range r.passedOrder {
		// The signature of a reasoning text can arrive after the text.
		if r.sealedText(key) {
			continue
		}
		if err := r.redactor.RecordReplyText(r.passed[key].Bytes()); err != nil {
			return err
		}
	}
	r.passed, r.passedOrder = nil, nil
	return nil
}

// pass keeps a piece of a text that has passed to the client, within the reply's memory.
func (r *ReplyRedaction) pass(key any, piece string) error {
	if err := r.redactor.ReserveGrowth(len(piece), r.reserve); err != nil {
		return err
	}
	if r.passed == nil {
		r.passed = map[any]*bytes.Buffer{}
	}
	text := r.passed[key]
	if text == nil {
		text = &bytes.Buffer{}
		r.passed[key], r.passedOrder = text, append(r.passedOrder, key)
	}
	text.WriteString(piece)
	return nil
}

// count adds what one call found to its view, and puts the reply's counts beside what the
// request's redaction recorded.
func (r *ReplyRedaction) count(view int) func() {
	before := r.redactor.Summary()
	return func() {
		after := r.redactor.Summary()
		if before == nil || after == nil {
			return
		}
		if view != replyViewRepeat {
			r.views[view].redacted += after.ItemsRedacted - before.ItemsRedacted
			r.views[view].restored += after.ItemsRestored - before.ItemsRestored
			r.views[view].recorded += after.ItemsRecorded - before.ItemsRecorded
		}
		metrics := plugins.RedactionMetrics{}
		if r.request != nil {
			metrics = *r.request
		}
		for _, found := range r.views {
			metrics.ResponseItemsRedacted = max(metrics.ResponseItemsRedacted, found.redacted)
			metrics.ItemsRestored = max(metrics.ItemsRestored, found.restored)
			metrics.ResponseItemsRecorded = max(metrics.ResponseItemsRecorded, found.recorded)
		}
		// The reply's redactor times every call of every view.
		metrics.ResponseDurationUS = after.DurationUS
		r.state.PluginMetrics.Redaction = &metrics
		if event := r.state.FinalEvent; event != nil {
			event.Plugins.Redaction = &metrics
		}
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
	case errors.Is(err, redaction.ErrWorkLimit), errors.Is(err, redaction.ErrMatchLimit), errors.Is(err, redaction.ErrNestingLimit):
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
