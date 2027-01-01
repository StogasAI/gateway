// Package replybody joins the events of a stream into one reply.
package replybody

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/maximhq/bifrost/transports/stogas/inputfiles"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// valueBytes is about what a value that is built up takes beside its text.
const valueBytes = 192

// Stream joins the events of a streamed reply, each as it arrives, into the reply that a receipt of the stream
// signs, by the rules of the receipt format. Unlike a receipt, it also keeps a field without a rule there, and
// what came before an error. It holds each text once, where the events repeat what surrounds a text for every
// piece of it, and it copies what it keeps. The events are JSON that the gateway wrote.
type Stream struct {
	format redaction.ReplyShape
	// files says that files stay in the reply. Otherwise descriptions stand for them, as inputfiles.DescribeReply
	// writes them.
	files bool
	// parts are the choices of a Chat Completions reply, the output items of a Responses reply or the content
	// blocks of Claude's by their index, and reply is what the reply holds beside them.
	parts map[string]*part
	reply value
	// failure is the error that ended the stream.
	failure json.RawMessage
	// size is about how many bytes the stream takes, and most the most that it has taken.
	size, most int
}

type part struct {
	value
	// input is the JSON text of a tool's input, which Claude sends in pieces.
	input []byte
	ended bool
}

// NewStream returns the join of a stream in one of the formats of a whole reply.
func NewStream(format redaction.ReplyShape, files bool) *Stream {
	return &Stream{format: format, files: files, parts: map[string]*part{}}
}

// Add joins an event, and returns how many more bytes the stream needs than it ever has.
func (s *Stream) Add(event []byte) (grown int, err error) {
	if !s.files {
		if event, err = inputfiles.DescribeReply(event); err != nil {
			return 0, err
		}
	}
	fields, err := rawjson.Object(event)
	if err != nil {
		return 0, err
	}
	switch kind, _ := rawjson.String(fields["type"]); {
	case (kind == "" || kind == "error") && rawjson.Kind(fields["error"]) == '{':
		s.failure = bytes.Clone(fields["error"])
		s.size += len(s.failure)
	case s.format == redaction.ReplyResponses:
		s.addResponses(kind, fields)
	case s.format == redaction.ReplyMessages:
		s.addMessages(kind, event, fields)
	default:
		s.addChat(event)
	}
	grown = max(s.size-s.most, 0)
	s.most += grown
	return grown, nil
}

// addChat joins a chunk of a Chat Completions stream. An ID, a time, a model and a fingerprint are those of the
// first chunk that states them, where an empty text or a zero states nothing, and any other field is that of the
// last one.
func (s *Stream) addChat(chunk []byte) {
	for name, stated := range rawjson.Fields(chunk) {
		switch name {
		case "object":
			s.member(&s.reply, name)
		case "choices":
			s.member(&s.reply, name)
			for _, choice := range rawjson.Items(stated) {
				s.addChoice(choice)
			}
		case "id", "created", "model", "system_fingerprint":
			if s.reply.members[name] == nil && string(stated) != `""` && string(stated) != "0" {
				s.state(&s.reply, name, stated)
			}
		default:
			s.state(&s.reply, name, stated)
		}
	}
}

// addChoice joins a choice of a chunk, whose deltas make its message.
func (s *Stream) addChoice(choice []byte) {
	current := s.part(memberOf(choice, "index"))
	for name, stated := range rawjson.Fields(choice) {
		switch {
		case name == "delta":
			s.addDelta(s.member(&current.value, "message"), stated)
		case rawjson.Kind(stated) == 'n':
		case name == "logprobs":
			logprobs := s.member(&current.value, name)
			s.object(logprobs)
			for list, tokens := range rawjson.Fields(stated) {
				if rawjson.Kind(tokens) == '[' {
					s.extend(s.member(logprobs, list), inside(tokens))
				}
			}
		case name == "content_filter_results":
			s.extend(s.member(&current.value, name), stated)
		default:
			s.state(&current.value, name, stated)
			current.ended = current.ended || name == "finish_reason"
		}
	}
}

// inPieces are the members of a Chat Completions delta whose strings are pieces of a text. Any other string, such
// as an ID, a name or a type, comes whole, and some providers repeat it empty.
var inPieces = [...]string{"arguments", "content", "data", "input", "reasoning", "reasoning_content", "refusal", "signature", "summary", "text", "transcript"}

// addDelta joins an object of a delta to the one that the deltas before it made. The elements of its calls and of
// its reasoning have an index, and any other list brings new elements.
func (s *Stream) addDelta(to *value, delta []byte) {
	s.object(to)
	for name, piece := range rawjson.Fields(delta) {
		switch kind := rawjson.Kind(piece); {
		case kind == 'n' || string(piece) == `""` && to.members[name] != nil:
		case name == "tool_calls" || name == "reasoning_details":
			for _, element := range rawjson.Items(piece) {
				s.addDelta(s.element(s.member(to, name), memberOf(element, "index")), element)
			}
		case kind == '{':
			s.addDelta(s.member(to, name), piece)
		case kind == '[':
			s.extend(s.member(to, name), inside(piece))
		case kind == '"' && slices.Contains(inPieces[:], name):
			s.join(s.member(to, name), piece)
		default:
			s.set(s.member(to, name), piece)
		}
	}
}

// addMessages joins an event of Claude's stream.
func (s *Stream) addMessages(kind string, event []byte, fields map[string]json.RawMessage) {
	switch kind {
	case "message_start":
		s.set(&s.reply, fields["message"])
		for index, block := range rawjson.Items(memberOf(fields["message"], "content")) {
			s.set(&s.part(strconv.AppendInt(nil, int64(index), 10)).value, block)
		}
	case "content_block_start":
		s.set(&s.part(fields["index"]).value, fields["content_block"])
	case "content_block_delta":
		s.addBlockDelta(s.part(fields["index"]), fields["delta"])
	case "content_block_stop":
		s.part(fields["index"]).ended = true
	case "message_delta", "message_stop":
		for name, stated := range rawjson.Fields(event) {
			to := &s.reply
			switch name {
			case "type":
				continue
			case "usage":
				to = s.member(to, name)
				fallthrough
			case "delta":
				for name, stated := range rawjson.Fields(stated) {
					s.state(to, name, stated)
				}
			default:
				s.state(to, name, stated)
			}
		}
	}
}

// addBlockDelta joins a delta of a block, whose texts come in pieces under the names that they have in the block.
// A citation is one more of them, the input of a tool comes as JSON text, and a signature or a summary whole. A
// delta that this release does not know counts as pieces, because that is what deltas are for.
func (s *Stream) addBlockDelta(block *part, delta []byte) {
	kind, _ := rawjson.String(memberOf(delta, "type"))
	for name, piece := range rawjson.Fields(delta) {
		switch {
		case name == "type":
		case name == "partial_json":
			block.input = append(block.input, inside(piece)...)
			s.size += len(piece)
		case name == "citation":
			s.extend(s.member(&block.value, "citations"), piece)
		case rawjson.Kind(piece) == '"' && kind != "signature_delta" && kind != "compaction_delta":
			s.join(s.member(&block.value, name), piece)
		default:
			s.set(s.member(&block.value, name), piece)
		}
	}
}

// responsesPieces says where the pieces of an item's texts belong: under a name in the item itself, in an object
// of the item, or in the element of a list that an index of the event names, which has a type of its own or is the
// text itself. The pieces of a command's output are objects of texts.
var responsesPieces = map[string]struct{ object, list, index, kind, name string }{
	"response.output_text.delta":                     {list: "content", index: "content_index", kind: `"output_text"`, name: "text"},
	"response.refusal.delta":                         {list: "content", index: "content_index", kind: `"refusal"`, name: "refusal"},
	"response.reasoning_text.delta":                  {list: "content", index: "content_index", kind: `"reasoning_text"`, name: "text"},
	"response.reasoning_summary_text.delta":          {list: "summary", index: "summary_index", kind: `"summary_text"`, name: "text"},
	"response.function_call_arguments.delta":         {name: "arguments"},
	"response.mcp_call_arguments.delta":              {name: "arguments"},
	"response.custom_tool_call_input.delta":          {name: "input"},
	"response.code_interpreter_call_code.delta":      {name: "code"},
	"response.shell_call_command.delta":              {object: "action", list: "commands", index: "command_index"},
	"response.shell_call_output_content.delta":       {list: "output", index: "command_index"},
	"response.apply_patch_call_operation_diff.delta": {object: "operation", name: "diff"},
}

// addResponses joins an event of a Responses stream. The last one holds the whole response. Until it comes, an
// item that has ended stands as it ended, and one that has started with the pieces of its texts.
func (s *Stream) addResponses(kind string, event map[string]json.RawMessage) {
	switch kind {
	case "response.completed", "response.incomplete", "response.failed":
		if gjson.GetBytes(event["response"], "output.0").Exists() {
			for index, item := range s.parts {
				s.size -= valueBytes + item.bytes()
				delete(s.parts, index)
			}
		}
		s.set(&s.reply, event["response"])
		return
	case "response.created", "response.in_progress", "response.queued":
		s.set(&s.reply, event["response"])
		return
	case "response.output_item.added", "response.output_item.done":
		item := s.part(event["output_index"])
		s.set(&item.value, event["item"])
		item.ended = kind == "response.output_item.done"
		return
	}
	place, known := responsesPieces[kind]
	if !known {
		return
	}
	to := &s.part(event["output_index"]).value
	if place.object != "" {
		to = s.member(to, place.object)
	}
	if place.list != "" {
		if to = s.element(s.member(to, place.list), event[place.index]); place.kind != "" {
			s.set(s.member(to, "type"), []byte(place.kind))
		}
	}
	if place.name != "" {
		to = s.member(to, place.name)
	}
	if piece := event["delta"]; rawjson.Kind(piece) == '"' {
		s.join(to, piece)
	} else {
		for name, piece := range rawjson.Fields(piece) {
			s.join(s.member(to, name), piece)
		}
	}
}

// part returns the part of the reply at an index.
func (s *Stream) part(index []byte) *part {
	current := s.parts[string(index)]
	if current == nil {
		current = &part{}
		s.parts[string(index)] = current
		s.size += valueBytes
	}
	return current
}

// End returns the reply that the events made, or nil without any. A reply that failed holds the error beside what
// came before it, and unfinished names the texts that later pieces could have continued, by their paths as gjson
// writes them.
func (s *Stream) End() (reply json.RawMessage, unfinished []string) {
	if s.failure == nil {
		reply, _ = s.SoFar()
		return reply, nil
	}
	started := s.started()
	switch {
	case !started && s.format == redaction.ReplyMessages:
		s.set(s.member(&s.reply, "type"), []byte(`"error"`))
	case started && s.format == redaction.ReplyResponses:
		s.set(s.member(&s.reply, "status"), []byte(`"failed"`))
	}
	s.set(s.member(&s.reply, "error"), s.failure)
	return s.write(started), s.unfinished()
}

// SoFar returns the reply that the events have made until now, or nil without any, with the texts that later
// events can continue as End names them. More events can follow it.
func (s *Stream) SoFar() (reply json.RawMessage, unfinished []string) {
	started := s.started()
	if !started && len(s.parts) == 0 {
		return nil, nil
	}
	return s.write(started), s.unfinished()
}

// started reports whether the reply holds more than its parts and its error. One of Chat Completions then says what
// it is.
func (s *Stream) started() bool {
	started := s.reply.raw != nil || s.reply.kind != 0
	if started && s.format == redaction.ReplyChat {
		s.set(s.member(&s.reply, "object"), []byte(`"chat.completion"`))
	}
	return started
}

// partsName is the name of the reply's parts in it.
func (s *Stream) partsName() string {
	switch s.format {
	case redaction.ReplyResponses:
		return "output"
	case redaction.ReplyMessages:
		return "content"
	}
	return "choices"
}

// unfinished names the texts of the parts that have not ended.
func (s *Stream) unfinished() (paths []string) {
	for at, index := range sortedIndexes(s.parts) {
		if current := s.parts[index]; !current.ended {
			paths = current.texts(paths, s.partsName()+"."+strconv.Itoa(at))
		}
	}
	return paths
}

// write writes the reply with its parts in it, which leave it again, because each counts on its own.
func (s *Stream) write(started bool) json.RawMessage {
	if len(s.parts) > 0 || started && s.format != redaction.ReplyResponses {
		parts := value{kind: '[', elements: map[string]*value{}}
		for index, current := range s.parts {
			if len(current.input) > 0 {
				*s.member(&current.value, "input") = input(current.input)
			}
			parts.elements[index] = &current.value
		}
		stated := s.member(&s.reply, s.partsName())
		before := *stated
		*stated = parts
		defer func() { *stated = before }()
	}
	return s.reply.append(make([]byte, 0, s.size))
}

// Failed returns a whole reply that the client did not get with the error of what it got instead, as End returns
// the reply of a stream that failed.
func Failed(reply []byte, format redaction.ReplyShape, answer []byte) (failed []byte, err error) {
	if format == redaction.ReplyResponses {
		if reply, err = sjson.SetRawBytes(reply, "status", []byte(`"failed"`)); err != nil {
			return nil, err
		}
	}
	return sjson.SetRawBytes(reply, "error", []byte(gjson.GetBytes(answer, "error").Raw))
}

// input is the input of a tool that the JSON text of its pieces holds. A stream that stopped early leaves the text
// incomplete, and it then stays text, as any other that is no object.
func input(pieces []byte) value {
	var text string
	quoted := value{kind: '"', text: pieces}
	if json.Unmarshal(quoted.append(nil), &text) == nil && strings.HasPrefix(strings.TrimSpace(text), "{") && json.Valid([]byte(text)) {
		return value{raw: json.RawMessage(text)}
	}
	return quoted
}

// value is JSON that a stream builds up. It is raw until a piece changes something in it.
type value struct {
	raw json.RawMessage
	// kind is the first character of the JSON that the pieces made: that of a text, of an object or of a list.
	kind byte
	// text is the text, still escaped, or the elements of a list that only grows.
	text []byte
	// members are those of an object, whose order names keeps, and elements those of a list by their index.
	names    []string
	members  map[string]*value
	elements map[string]*value
}

// bytes is about how many bytes a value takes beside the value itself.
func (v *value) bytes() int {
	size := len(v.raw) + len(v.text)
	for name, member := range v.members {
		size += valueBytes + len(name) + member.bytes()
	}
	for _, element := range v.elements {
		size += valueBytes + element.bytes()
	}
	return size
}

// set replaces a value.
func (s *Stream) set(v *value, raw []byte) {
	if !bytes.Equal(v.raw, raw) {
		s.replace(v, value{raw: bytes.Clone(raw)})
	}
}

func (s *Stream) replace(v *value, by value) {
	s.size += by.bytes() - v.bytes()
	*v = by
}

// state sets a member of an object. A null states nothing.
func (s *Stream) state(object *value, name string, stated []byte) {
	if rawjson.Kind(stated) != 'n' {
		s.set(s.member(object, name), stated)
	}
}

// object makes a value an object whose members can change, which is empty if the value was none.
func (s *Stream) object(v *value) {
	if v.members != nil {
		return
	}
	object := value{kind: '{', members: map[string]*value{}}
	for name, member := range rawjson.Fields(v.raw) {
		if object.members[name] == nil {
			object.names = append(object.names, name)
		}
		object.members[name] = &value{raw: member}
	}
	s.replace(v, object)
}

// member returns the member of an object under a name, which it adds.
func (s *Stream) member(v *value, name string) *value {
	s.object(v)
	member := v.members[name]
	if member == nil {
		member = &value{}
		v.members[name], v.names = member, append(v.names, name)
		s.size += valueBytes + len(name)
	}
	return member
}

// element returns the element of a list at an index, which it adds.
func (s *Stream) element(v *value, index []byte) *value {
	if v.elements == nil {
		list := value{kind: '[', elements: map[string]*value{}}
		for at, element := range rawjson.Items(v.raw) {
			list.elements[strconv.Itoa(at)] = &value{raw: element}
		}
		s.replace(v, list)
	}
	element := v.elements[string(index)]
	if element == nil {
		element = &value{}
		v.elements[string(index)] = element
		s.size += valueBytes
	}
	return element
}

// extend adds elements, with commas between them, to a list that only grows.
func (s *Stream) extend(v *value, elements []byte) {
	if v.kind != '[' {
		list := value{kind: '['}
		if rawjson.Kind(v.raw) == '[' {
			list.text = bytes.Clone(bytes.TrimSpace(inside(v.raw)))
		}
		s.replace(v, list)
	}
	if elements = bytes.TrimSpace(elements); len(elements) == 0 {
		return
	}
	before := len(v.text)
	if before > 0 {
		v.text = append(v.text, ',')
	}
	v.text = append(v.text, elements...)
	s.size += len(v.text) - before
}

// join adds a piece to a text. The escaped pieces of a text make one string as they are.
func (s *Stream) join(v *value, piece []byte) {
	if v.kind != '"' {
		text := value{kind: '"'}
		if rawjson.Kind(v.raw) == '"' {
			text.text = bytes.Clone(inside(v.raw))
		}
		s.replace(v, text)
	}
	v.text = append(v.text, inside(piece)...)
	s.size += len(inside(piece))
}

// append writes the value as JSON.
func (v *value) append(to []byte) []byte {
	switch v.kind {
	case '"':
		return append(append(append(to, '"'), v.text...), '"')
	case '{':
		to = append(to, '{')
		for _, name := range v.names {
			quoted, _ := json.Marshal(name)
			to = v.members[name].append(append(append(separated(to), quoted...), ':'))
		}
		return append(to, '}')
	case '[':
		to = append(append(to, '['), v.text...)
		for _, index := range sortedIndexes(v.elements) {
			to = v.elements[index].append(separated(to))
		}
		return append(to, ']')
	}
	if v.raw == nil {
		return append(to, "null"...)
	}
	return append(to, v.raw...)
}

// texts adds the paths of the texts that arrived in pieces to paths.
func (v *value) texts(paths []string, path string) []string {
	if v.kind == '"' {
		return append(paths, path)
	}
	for _, name := range v.names {
		paths = v.members[name].texts(paths, path+"."+gjson.Escape(name))
	}
	for at, index := range sortedIndexes(v.elements) {
		paths = v.elements[index].texts(paths, path+"."+strconv.Itoa(at))
	}
	return paths
}

// separated ends an element of the JSON container that is being written, unless it is still empty.
func separated(to []byte) []byte {
	if last := to[len(to)-1]; last != '[' && last != '{' {
		return append(to, ',')
	}
	return to
}

// memberOf returns the value that an object holds under a name.
func memberOf(object []byte, name string) json.RawMessage {
	for member, value := range rawjson.Fields(object) {
		if member == name {
			return value
		}
	}
	return nil
}

// inside is what stands between the quotes or the brackets of a JSON value, and nil for one without any.
func inside(raw []byte) []byte {
	if kind := rawjson.Kind(raw); kind != '"' && kind != '[' {
		return nil
	}
	return raw[1 : len(raw)-1]
}

// sortedIndexes orders the keys, which are the digits of each index.
func sortedIndexes[V any](values map[string]V) []string {
	indexes := make([]string, 0, len(values))
	for index := range values {
		indexes = append(indexes, index)
	}
	slices.SortFunc(indexes, func(a, b string) int {
		if len(a) != len(b) {
			return len(a) - len(b)
		}
		return strings.Compare(a, b)
	})
	return indexes
}
