package redaction

import (
	"encoding/json"
	"strconv"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// Exchange is what an export keeps of a request and its reply: the request as its provider got it, and
// the reply as its provider wrote it, in the JSON of the interface that the client called.
type Exchange struct {
	Request, Response []byte
	// Events are those of a stream, in place of Response.
	Events [][]byte
	// Format is ReplyChat, ReplyResponses or ReplyMessages, whose request is a Responses request.
	Format ReplyShape
	// JSONOutput marks a reply whose text is a JSON document, because its request asked for JSON output.
	JSONOutput bool
	// Failed says that Response, or the last of Events, is an error.
	Failed bool
}

// exchangePieceBytes is what a piece of a streamed text takes beside its event.
const exchangePieceBytes = 128

// Redact replaces what a policy that ForExports made matches in the reply, and with request set in the
// request too, whose text its own redaction has read before. An error counts as every part, because it
// can quote any. Each text of a stream is read whole, and one that a failure cut off ends where later
// text could still have changed it, because it can end inside a value. reserve admits the bytes that the
// work needs beside the exchange, and pause runs between its steps. A failure leaves some of the exchange
// as it was, so nothing of it may leave the gateway.
func (x *Exchange) Redact(policy *Policy, request bool, reserve func(bytes int) error, pause func() error) (err error) {
	if !policy.Enabled() {
		return nil
	}
	w := &exchangeWalk{Exchange: x, policy: policy, reserve: reserve, views: map[string]*exchangeView{}, texts: map[string]*exchangeText{}, ended: map[string]bool{}}
	if request && len(x.Request) > 0 {
		surface := SurfaceResponses
		if x.Format == ReplyChat {
			surface = SurfaceChat
		}
		if x.Request, err = w.fields(x.Request, surface); err != nil {
			return err
		}
	}
	events := x.Events
	switch failed := &x.Response; {
	case len(x.Response) == 0 && len(events) == 0:
		return nil
	case x.Failed:
		if len(events) > 0 {
			failed, events = &events[len(events)-1], events[:len(events)-1]
		}
		if *failed, err = w.failure(*failed); err != nil {
			return err
		}
	case len(events) == 0:
		x.Response, err = w.reply("", x.Response, x.Format)
		return err
	}
	if policy.ReadsResponse() {
		if err := reserve(len(events) * exchangePieceBytes); err != nil {
			return err
		}
		for index := range events {
			if err := pause(); err != nil {
				return err
			}
			if err := w.read(index); err != nil {
				return err
			}
		}
		for _, text := range w.order {
			if err := pause(); err != nil {
				return err
			}
			if err := w.write(text); err != nil {
				return err
			}
		}
	}
	known := x.Events[:0]
	for _, event := range events {
		if err := pause(); err != nil {
			return err
		}
		if x.Format == ReplyMessages && policy.ReadsResponse() {
			if kind := gjson.GetManyBytes(event, "type", "delta.type"); !KnownMessagesEvent(kind[0].Str, kind[1].Str) {
				continue
			}
		}
		if event, err = w.event(event); err != nil {
			return err
		}
		known = append(known, event)
	}
	x.Events = append(known, x.Events[len(events):]...)
	return nil
}

type exchangeWalk struct {
	*Exchange
	policy  *Policy
	reserve func(bytes int) error
	// views are the readings of the reply. A Responses stream holds each text several times: in its deltas,
	// and in the events that end a text, a part, an item and the response. Every kind of event is a reading
	// with a budget of its own.
	views map[string]*exchangeView
	// texts are those of a stream by their names, order has them as they started, and ended names the
	// items of the reply whose texts are whole.
	texts map[string]*exchangeText
	order []*exchangeText
	ended map[string]bool
}

// exchangeView is a reading with what admits the bytes that it adds.
type exchangeView struct {
	*Redactor
	grow func(total int) error
}

type exchangeText struct {
	*ReplyText
	item   string
	pieces []exchangePiece
}

// exchangePiece is where a piece of a text stands: its event, its path there and its end in the text.
type exchangePiece struct {
	event int
	path  string
	end   int
}

// newView starts a reading of a part.
func (w *exchangeWalk) newView(part Part) *exchangeView {
	reply, reserved := part == PartResponse, 0
	return &exchangeView{
		Redactor: &Redactor{policy: w.policy, part: part, reply: reply, exports: true, jsonOutput: reply && w.JSONOutput},
		grow: func(total int) error {
			more := total - reserved
			if more <= 0 {
				return nil
			}
			reserved = total
			return w.reserve(more)
		},
	}
}

// view returns the reading of the reply that has a name.
func (w *exchangeWalk) view(name string) *exchangeView {
	if w.views[name] == nil {
		w.views[name] = w.newView(PartResponse)
	}
	return w.views[name]
}

// fields changes what an object holds of a request: the request, or a Responses reply, which repeats the
// request's settings.
func (w *exchangeWalk) fields(object []byte, surface Surface) ([]byte, error) {
	members, err := jsonMembers(object)
	if err != nil {
		return nil, err
	}
	raw := make(map[string]json.RawMessage, len(members))
	for _, member := range members {
		raw[member.name] = member.value
	}
	view := w.newView(partUnknown)
	if err := view.RedactRequestFields(raw, surface, view.grow); err != nil {
		return nil, err
	}
	if err := view.RedactIdentifiers(raw); err != nil {
		return nil, err
	}
	if view.items == 0 {
		return object, nil
	}
	changed := append(make([]byte, 0, len(object)), '{')
	for _, member := range members {
		value, kept := raw[member.name]
		if !kept {
			continue
		}
		if len(changed) > 1 {
			changed = append(changed, ',')
		}
		changed = append(append(append(changed, encodeJSONString([]byte(member.name))...), ':'), value...)
	}
	return append(changed, '}'), nil
}

type jsonMember struct {
	name  string
	value []byte
}

// jsonMembers returns the members of an object, whose values are slices of it.
func jsonMembers(object []byte) (members []jsonMember, err error) {
	position := skipJSONSpace(object, 0)
	if position == len(object) || object[position] != '{' {
		return nil, errInvalidJSON
	}
	for position = skipJSONSpace(object, position+1); position < len(object) && object[position] != '}'; {
		end, _, err := jsonStringEnd(object, position)
		if err != nil {
			return nil, err
		}
		name, err := decodeJSONString(object[position:end])
		if err != nil {
			return nil, err
		}
		if position = skipJSONSpace(object, end); position == len(object) || object[position] != ':' {
			return nil, errInvalidJSON
		}
		position = skipJSONSpace(object, position+1)
		end, valid := jsonValueEnd(object, position, 1)
		if !valid {
			return nil, errInvalidJSON
		}
		members = append(members, jsonMember{name, object[position:end]})
		if position = skipJSONSpace(object, end); position < len(object) && object[position] == ',' {
			position = skipJSONSpace(object, position+1)
		}
	}
	return members, nil
}

// failure changes an error.
func (w *exchangeWalk) failure(source []byte) (_ []byte, err error) {
	for _, part := range []Part{partUnknown, PartResponse} {
		view := w.newView(part)
		view.reply, view.reserveExpansion = false, view.grow
		if source, _, err = view.redactJSONContext(source, jsonContextGeneral); err != nil {
			return nil, err
		}
	}
	return source, nil
}

// reply changes a response, or an event of a stream whose pieces of texts have been changed.
func (w *exchangeWalk) reply(name string, source []byte, shape ReplyShape) (_ []byte, err error) {
	if w.policy.ReadsResponse() {
		view := w.view(name)
		if source, err = view.RedactReply(source, shape, view.grow); err != nil {
			return nil, err
		}
	}
	switch shape {
	case ReplyResponses:
		return w.repeated(source)
	case ReplyResponsesEvent:
		response := gjson.GetBytes(source, "response")
		if !response.IsObject() {
			return source, nil
		}
		changed, err := w.repeated([]byte(response.Raw))
		if err != nil {
			return nil, err
		}
		return sjson.SetRawBytes(source, "response", changed)
	}
	return source, nil
}

// repeated changes what a Responses reply holds beside its output: the settings that it repeats, and the
// error of one that failed.
func (w *exchangeWalk) repeated(response []byte) (_ []byte, err error) {
	if failure := gjson.GetBytes(response, "error"); failure.IsObject() {
		changed, err := w.failure([]byte(failure.Raw))
		if err != nil {
			return nil, err
		}
		if response, err = sjson.SetRawBytes(response, "error", changed); err != nil {
			return nil, err
		}
	}
	return w.fields(response, SurfaceResponses)
}

// event changes what an event of a stream holds whole.
func (w *exchangeWalk) event(event []byte) ([]byte, error) {
	switch w.Format {
	case ReplyChat:
		return w.reply("", event, ReplyChatEvent)
	case ReplyMessages:
		return w.reply("", event, ReplyMessagesEvent)
	}
	if gjson.GetBytes(event, "delta").Exists() {
		return w.reply("", event, ReplyResponsesDelta)
	}
	return w.reply(gjson.GetBytes(event, "type").Str, event, ReplyResponsesEvent)
}

// read adds the pieces of an event to their texts.
func (w *exchangeWalk) read(index int) error {
	event := w.Events[index]
	pieces, ended := w.pieces(event)
	if ended != "" {
		w.ended[ended] = true
	}
	view := w.view("")
	for _, piece := range pieces {
		value := gjson.GetBytes(event, piece.path)
		if value.Type != gjson.String || value.Str == "" {
			continue
		}
		name := piece.item + " " + piece.text
		text := w.texts[name]
		if text == nil {
			text = &exchangeText{ReplyText: view.NewReplyText(TextKind{JSON: piece.json}), item: piece.item}
			w.texts[name], w.order = text, append(w.order, text)
		}
		end, err := text.Write(value.Str, view.grow)
		if err != nil {
			return err
		}
		text.pieces = append(text.pieces, exchangePiece{event: index, path: piece.path, end: end})
	}
	return nil
}

// write puts the changed text back into its pieces.
func (w *exchangeWalk) write(text *exchangeText) (err error) {
	view, final := w.view(""), 0
	if w.Failed && !w.ended[text.item] {
		final, err = text.Final(view.grow)
	} else {
		var rewritten bool
		rewritten, err = text.End(view.grow)
		final = text.Len()
		if rewritten {
			// A text that was changed as a whole goes into its first piece.
			text.pieces[0].end = final
		}
	}
	if err != nil {
		return err
	}
	for _, piece := range text.pieces {
		changed, err := text.Take(min(piece.end, final), view.grow)
		if err != nil {
			return err
		}
		event := &w.Events[piece.event]
		if gjson.GetBytes(*event, piece.path).Str == changed {
			continue
		}
		if *event, err = sjson.SetRawBytes(*event, piece.path, encodeJSONString([]byte(changed))); err != nil {
			return err
		}
	}
	return nil
}

// KnownMessagesEvent reports whether the redaction of a reply knows where an event of a Messages stream
// holds text. A match in any other event could span the next one, so neither the client of a reply that a
// redaction changes nor an export gets it. delta is the type of the event's delta.
func KnownMessagesEvent(kind, delta string) bool {
	switch kind {
	case "message_start", "message_delta", "message_stop", "content_block_start", "content_block_stop", "ping", "error":
		return true
	case "content_block_delta":
		switch delta {
		case "text_delta", "input_json_delta", "compaction_delta", "thinking_delta", "signature_delta", "citations_delta":
			return true
		}
	}
	return false
}

// eventPiece is a place for a piece of a text in an event of a stream. item and text name the text: the
// item of the reply that holds it, and which of the item's texts it is.
type eventPiece struct {
	item, text, path string
	json             bool
}

// pieces returns the places for pieces of texts in an event, and the item whose texts the event ends.
func (x *Exchange) pieces(event []byte) (pieces []eventPiece, ended string) {
	parsed := gjson.ParseBytes(event)
	switch x.Format {
	case ReplyChat:
		for i, choice := range parsed.Get("choices").Array() {
			item, delta, path := choice.Get("index").Raw, choice.Get("delta"), "choices."+strconv.Itoa(i)+".delta."
			add := func(text, at string, json bool) {
				pieces = append(pieces, eventPiece{item: item, text: text, path: path + at, json: json})
			}
			delta.ForEach(func(key, value gjson.Result) bool {
				// The other texts of a delta, such as its reasoning under both of its names.
				if value.Type == gjson.String && key.Str != "role" {
					add(key.Str, key.Str, x.JSONOutput && key.Str == "content")
				}
				return true
			})
			add("transcript", "audio.transcript", false)
			for j, call := range delta.Get("tool_calls").Array() {
				text, at := "call "+call.Get("index").Raw, "tool_calls."+strconv.Itoa(j)
				add(text, at+".function.arguments", true)
				add(text+" input", at+".custom.input", false)
			}
			for j, detail := range delta.Get("reasoning_details").Array() {
				text, at := "detail "+detail.Get("index").Raw, "reasoning_details."+strconv.Itoa(j)
				add(text, at+".text", false)
				add(text+" summary", at+".summary", false)
			}
		}
	case ReplyResponses:
		kind, item := parsed.Get("type").Str, parsed.Get("output_index").Raw
		if kind == "response.output_item.done" {
			return nil, item
		}
		text := kind
		for _, place := range []string{"content_index", "summary_index", "command_index"} {
			text += " " + parsed.Get(place).Raw
		}
		json := kind == "response.function_call_arguments.delta" || kind == "response.mcp_call_arguments.delta" ||
			x.JSONOutput && kind == "response.output_text.delta"
		pieces = []eventPiece{{item, text, "delta", json}, {item, text, "delta.stdout", false}, {item, text + " stderr", "delta.stderr", false}}
	case ReplyMessages:
		switch item := parsed.Get("index").Raw; parsed.Get("type").Str {
		case "content_block_stop":
			return nil, item
		case "content_block_delta":
			pieces = []eventPiece{{item, "text", "delta.text", x.JSONOutput}, {item, "input", "delta.partial_json", true},
				{item, "content", "delta.content", false}, {item, "thinking", "delta.thinking", false}}
		}
	}
	return pieces, ""
}
