package redaction

import (
	"encoding/json"
	"strings"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// Exchange is what an export keeps of a request and its reply: the request as its provider got it, and
// the reply as its provider wrote it, in the JSON of the interface that the client called. The reply of a
// stream is the one that its events make.
type Exchange struct {
	Request, Response []byte
	// Format is ReplyChat, ReplyResponses or ReplyMessages, whose request is a Responses request.
	Format ReplyShape
	// JSONOutput marks a reply whose text is a JSON document, because its request asked for JSON output.
	JSONOutput bool
	// Values are those of the request that exports keep (Restorer.ForExports), or nil where Request is as
	// the provider got it. They go back into the reply.
	Values *Restorer
	// Unfinished are the places, as gjson writes them, of the texts in Response that have not ended, because the
	// reply failed or still arrives.
	Unfinished []string
	// Cut is set by Redact when it left out the end of such a text.
	Cut bool
}

// Redact replaces what a policy that ForExports or ForServices made matches in the reply, and with request
// set in the request too. An error counts as every part, because it can quote any. A text that has not
// ended ends where later text could still change it, because it can end inside a value. reserve admits the bytes that the work needs beside the exchange, and pause
// runs between its steps. A failure leaves some of the exchange as it was, so nothing of it may leave the
// gateway.
func (x *Exchange) Redact(policy *Policy, request bool, reserve func(bytes int) error, pause func() error) (err error) {
	values := x.Values.restores()
	if !policy.Enabled() && values == nil {
		return nil
	}
	w := &exchangeWalk{Exchange: x, policy: policy, reserve: reserve}
	if request && len(x.Request) > 0 {
		surface := SurfaceResponses
		if x.Format == ReplyChat {
			surface = SurfaceChat
		}
		if x.Request, err = w.fields(x.Request, surface); err != nil {
			return err
		}
	}
	if len(x.Response) == 0 {
		return nil
	}
	if err := pause(); err != nil {
		return err
	}
	if failure := gjson.GetBytes(x.Response, "error"); failure.Type != gjson.Null {
		changed, err := w.failure([]byte(failure.Raw))
		if err != nil {
			return err
		}
		if x.Response, err = sjson.SetRawBytes(x.Response, "error", changed); err != nil {
			return err
		}
	}
	if policy.ReadsResponse() || values != nil {
		view := w.newView(PartResponse)
		view.values = values
		for _, path := range x.Unfinished {
			if err := pause(); err != nil {
				return err
			}
			if err := w.cut(view, path); err != nil {
				return err
			}
		}
		if x.Response, err = view.RedactReply(x.Response, x.Format, view.grow); err != nil {
			return err
		}
	}
	if x.Format == ReplyResponses {
		// It repeats the settings of its request.
		x.Response, err = w.fields(x.Response, SurfaceResponses)
	}
	return err
}

type exchangeWalk struct {
	*Exchange
	policy  *Policy
	reserve func(bytes int) error
}

// exchangeView is a reading with what admits the bytes that it adds.
type exchangeView struct {
	*Redactor
	grow func(total int) error
}

// newView starts a reading of a part.
func (w *exchangeWalk) newView(part Part) *exchangeView {
	reply, reserved := part == PartResponse, 0
	return &exchangeView{
		Redactor: &Redactor{policy: w.policy, part: part, reply: reply, exports: true, restorer: w.Values, jsonOutput: reply && w.JSONOutput},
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

// cut ends an unfinished text where later text could still have changed it. JSON is read as a whole, so nothing of
// it stays.
func (w *exchangeWalk) cut(view *exchangeView, path string) error {
	name := path[strings.LastIndexByte(path, '.')+1:]
	text := view.NewReplyText(TextKind{JSON: name == "arguments" || name == "input" && w.Format == ReplyMessages ||
		w.JSONOutput && (name == "content" || name == "text")})
	source := gjson.GetBytes(w.Response, path).Str
	if _, err := text.Write(source, view.grow); err != nil {
		return err
	}
	final, err := text.Final(view.grow)
	if err != nil {
		return err
	}
	w.Cut = w.Cut || final < text.Len()
	changed, err := text.Take(final, view.grow)
	if err != nil || changed == source {
		return err
	}
	w.Response, err = sjson.SetRawBytes(w.Response, path, encodeJSONString([]byte(changed)))
	return err
}

// KnownMessagesEvent reports whether the redaction of a reply knows where an event of a Messages stream
// holds text. A match in any other event could span the next one, so the client of a reply that a redaction
// changes does not get it. delta is the type of the event's delta.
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
