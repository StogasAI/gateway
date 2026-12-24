package exporter

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// The captured bodies become the conventions' messages, each part named by its
// type: JSON text on a span under the 1.41 conventions, and a structured value
// decoded from that text under 0.1. The writers below copy the bodies' own
// JSON values into the text and never decode them, so a body of any shape
// takes little memory beside the trace. A part or item that the conventions
// have no type for stays as the caller or the provider wrote it, which their
// schemas allow for any object with a type. A part that they do have a type
// for keeps the other members of the object that it came from (others), so
// the messages hold everything that the bodies held.

type fields = map[string]json.RawMessage

func members(raw []byte) fields {
	object, _ := rawjson.Object(raw)
	return object
}

func elements(raw []byte) []json.RawMessage {
	list, _ := rawjson.Array(raw)
	return list
}

// inner is the text of a JSON string between its quotes, still escaped, and
// nil for any other value.
func inner(raw []byte) []byte {
	if len(raw) < 2 || raw[0] != '"' {
		return nil
	}
	return raw[1 : len(raw)-1]
}

// word reads a short string such as a type or a role.
func word(raw []byte) string {
	text := inner(raw)
	if bytes.IndexByte(text, '\\') < 0 {
		return string(text)
	}
	var decoded string
	_ = json.Unmarshal(raw, &decoded)
	return decoded
}

func (p *protobuf) put(text string) { p.data = append(p.data, text...) }

// value writes a JSON value, null for an absent one.
func (p *protobuf) value(raw []byte) {
	if len(raw) == 0 {
		p.put("null")
		return
	}
	p.data = append(p.data, raw...)
}

// next starts an element of the list being written.
func (p *protobuf) next() {
	if p.data[len(p.data)-1] != '[' {
		p.put(",")
	}
}

// jsonList is an attribute whose value is a JSON list, as text or, when the
// list is written apart in the text buffer, as a structured value.
type jsonList struct {
	key                     string
	start, pair, item, text int
}

func (p *protobuf) beginList(key string) jsonList {
	list := jsonList{key: key, start: len(p.data)}
	if p.text != nil {
		p.data, p.text = p.text[:0], p.data
		p.put("[")
		return list
	}
	list.pair = p.open(9)
	p.string(1, key)
	list.item = p.open(2)
	list.text = p.open(1)
	p.put("[")
	return list
}

// endList closes the attribute, and leaves none when the list is empty.
func (p *protobuf) endList(list jsonList) {
	empty := p.data[len(p.data)-1] == '['
	if list.pair == 0 {
		text := append(p.data, ']')
		p.data, p.text = p.text, text
		if !empty {
			p.structuredAttribute(9, list.key, text)
		}
		return
	}
	if empty {
		p.data = p.data[:list.start]
		return
	}
	p.put("]")
	p.close(list.text)
	p.close(list.item)
	p.close(list.pair)
}

// contentAttributes writes the messages. Under the 1.41 conventions, each
// output message names its finish reason, which 0.1 left to the span's. A
// Messages request runs as a Responses request, whose form the capture keeps,
// and its reply is Claude's, as the client received it.
func (p *protobuf) contentAttributes(requestInterface, reason string, bodies *traceBodies) {
	claude := requestInterface == "messages"
	responses := claude || requestInterface == "responses"
	var finish []byte
	if p.conventions == conventions141 {
		finish, _ = json.Marshal(reason)
	}
	if request := members(bodies.request); request != nil {
		if instructions := inner(request["instructions"]); len(instructions) > 0 {
			list := p.beginList("gen_ai.system_instructions")
			p.textPart("text", instructions, nil)
			p.endList(list)
		}
		list := p.beginList("gen_ai.input.messages")
		switch input := request["input"]; {
		case !responses:
			for _, message := range elements(request["messages"]) {
				if message := members(message); message != nil {
					p.chatMessage(message, nil, nil)
				}
			}
		case len(inner(input)) > 0:
			p.put(`{"role":"user","parts":[`)
			p.textPart("text", inner(input), nil)
			p.put("]}")
		default:
			p.responsesMessages(elements(input), nil)
		}
		p.endList(list)
		list = p.beginList("gen_ai.tool.definitions")
		for _, tool := range elements(request["tools"]) {
			p.toolDefinition(members(tool))
		}
		p.endList(list)
	}
	list := p.beginList("gen_ai.output.messages")
	switch {
	case bodies.events != nil && claude:
		p.claudeStream(bodies.events, finish)
	case claude:
		p.claudeMessage(members(bodies.response), finish)
	case bodies.events != nil && responses:
		p.responsesMessages(responsesStreamItems(bodies.events), finish)
	case bodies.events != nil:
		p.chatStream(bodies.events, finish)
	case responses:
		p.responsesMessages(elements(members(bodies.response)["output"]), finish)
	default:
		for _, choice := range elements(members(bodies.response)["choices"]) {
			choice := members(choice)
			if message := members(choice["message"]); message != nil {
				p.chatMessage(message, choiceFinish(choice["finish_reason"], finish), choice)
			}
		}
	}
	p.endList(list)
}

// choiceFinish is a choice's own finish reason as JSON, or else the record's,
// and nil when messages name none.
func choiceFinish(raw, finish []byte) []byte {
	if reason := word(raw); reason != "" && finish != nil {
		finish, _ = json.Marshal(finishReason(reason))
	}
	return finish
}

// beginMessage starts a message and its parts. An output message has a finish
// reason.
func (p *protobuf) beginMessage(role, name, finish []byte) {
	p.next()
	p.put(`{"role":`)
	p.value(role)
	if len(inner(name)) > 0 {
		p.put(`,"name":`)
		p.value(name)
	}
	if finish != nil {
		p.put(`,"finish_reason":`)
		p.value(finish)
	}
	p.put(`,"parts":[`)
}

// withoutContent are the members of an object that no part repeats: what the
// object is, which the part names in the conventions' words, and its ID, state
// and position, which hold no content.
var withoutContent = [...]string{"type", "role", "status", "index", "id", "object"}

// others writes the members of the object that a part or message came from,
// after the part's own: every member that the part did not read, under its own
// name and in the order of the names, so that a trace repeats its bytes. The
// citations of a text, the signature of reasoning and the audio of a message
// reach a trace this way, and so does a member that a provider adds later. The
// conventions' schemas take other members on every message and part. An empty
// member says nothing and is left out. read names the members that the part
// read and the names that it wrote itself.
func (p *protobuf) others(source fields, read ...string) {
	var keys []string
	for key, value := range source {
		if slices.Contains(read, key) || slices.Contains(withoutContent[:], key) {
			continue
		}
		switch string(bytes.TrimSpace(value)) {
		case "", "null", `""`, "[]", "{}":
			continue
		}
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		p.put(",")
		p.data = append(p.data, quote(key)...)
		p.put(":")
		p.data = append(p.data, source[key]...)
	}
}

// with is the object's members and those of shared that it lacks.
func with(object, shared fields) fields {
	if len(shared) == 0 {
		return object
	}
	joined := make(fields, len(object)+len(shared))
	for key, value := range shared {
		joined[key] = value
	}
	for key, value := range object {
		joined[key] = value
	}
	return joined
}

// textPart writes a part that holds text under "content": text, reasoning or
// a refusal. source is the object that held the text under the read name.
func (p *protobuf) textPart(kind string, content []byte, source fields, read ...string) {
	p.next()
	p.put(`{"type":"` + kind + `","content":"`)
	p.data = append(p.data, content...)
	p.put(`"`)
	p.others(source, append(read, "content")...)
	p.put("}")
}

// toolCall writes a call of a client tool. A function's arguments arrive as
// JSON text, and a trace tool reads them as the value itself.
func (p *protobuf) toolCall(id, name, arguments []byte, parse bool, source fields, read ...string) {
	p.next()
	p.put(`{"type":"tool_call","id":`)
	p.value(id)
	p.put(`,"name":`)
	if inner(name) == nil {
		name = []byte(`""`)
	}
	p.value(name)
	p.put(`,"arguments":`)
	var decoded string
	if parse && json.Unmarshal(arguments, &decoded) == nil && json.Valid([]byte(decoded)) {
		p.put(decoded)
	} else {
		p.value(arguments)
	}
	p.others(source, append(read, "name", "arguments")...)
	p.put("}")
}

func (p *protobuf) toolResponse(id, response []byte, source fields, read ...string) {
	p.next()
	p.put(`{"type":"tool_call_response"`)
	if id != nil {
		p.put(`,"id":`)
		p.value(id)
	}
	p.put(`,"response":`)
	p.value(response)
	p.others(source, append(read, "response")...)
	p.put("}")
}

// fileSource returns the data or the URL of a file part, and the name of the
// member that holds it.
func fileSource(file fields) ([]byte, string) {
	if data := file["file_data"]; data != nil {
		return data, "file_data"
	}
	return file["file_url"], "file_url"
}

// attachment names an attachment by where its data is: a URL, inline data,
// which the capture replaced by its media type, size and SHA-512, or a
// provider file ID. The conventions require a modality: the part's own, such
// as document for a file, unless the media type names another. It reports
// false for a part that names none. source is the part, with the members of
// the object that held the data, and read the names of the data and the file ID.
func (p *protobuf) attachment(data, fileID []byte, modality string, source fields, read ...string) bool {
	description, mediaType := members(data), source["file_type"]
	switch {
	case inner(data) != nil:
		p.next()
		p.put(`{"type":"uri","uri":`)
		p.value(data)
	case description != nil:
		p.next()
		p.put(`{"type":"blob","size":`)
		p.value(description["size"])
		p.put(`,"sha512":`)
		p.value(description["sha512"])
		mediaType = description["media_type"]
	case len(inner(fileID)) > 0:
		p.next()
		p.put(`{"type":"file","file_id":`)
		p.value(fileID)
	default:
		return false
	}
	if len(inner(mediaType)) > 0 {
		p.put(`,"mime_type":`)
		p.value(mediaType)
		if kind, _, _ := strings.Cut(word(mediaType), "/"); kind == "image" || kind == "audio" || kind == "video" {
			modality = kind
		}
	}
	p.put(`,"modality":`)
	p.data = append(p.data, quote(modality)...)
	p.others(source, append(read, "uri", "size", "sha512", "mime_type", "file_type", "file_id", "modality")...)
	p.put("}")
	return true
}

// contentParts writes the content of a message of either interface: text, or
// a list of typed parts. shared holds the members of a Responses item that its
// message cannot hold, because one message holds the items of a whole turn, so
// each part of the item keeps them.
func (p *protobuf) contentParts(content []byte, shared fields) {
	if text := inner(content); len(text) > 0 {
		p.textPart("text", text, shared)
		return
	}
	for _, raw := range elements(content) {
		part := with(members(raw), shared)
		kind := word(part["type"])
		written := false
		switch kind {
		case "text", "input_text", "output_text":
			p.textPart("text", inner(part["text"]), part, "text")
			written = true
		case "image_url":
			image := members(part["image_url"])
			written = p.attachment(image["url"], nil, "image", with(image, part), "url", "image_url")
		case "input_audio":
			// Chat holds the audio in an object, and Responses as a data URL or a file ID.
			if audio := members(part["input_audio"]); audio != nil {
				written = p.attachment(audio["data"], nil, "audio", with(audio, part), "data", "input_audio")
			} else {
				written = p.attachment(part["audio_url"], part["file_id"], "audio", part, "audio_url")
			}
		case "file":
			file := members(part["file"])
			data, name := fileSource(file)
			written = p.attachment(data, file["file_id"], "document", with(file, part), name, "file")
		case "input_image":
			written = p.attachment(part["image_url"], part["file_id"], "image", part, "image_url")
		case "input_file":
			data, name := fileSource(part)
			written = p.attachment(data, part["file_id"], "document", part, name)
		case "refusal":
			p.textPart("refusal", inner(part["refusal"]), part, "refusal")
			written = true
		}
		if !written && kind != "" {
			p.next()
			if len(shared) > 0 {
				p.object(part)
			} else {
				p.value(raw)
			}
		}
	}
}

// chatMessage writes a Chat Completions message. choice is the choice that
// holds a reply's message, whose other members, such as log probabilities,
// the message keeps.
func (p *protobuf) chatMessage(message fields, finish []byte, choice fields) {
	role := message["role"]
	if inner(role) == nil {
		role = []byte(`"assistant"`)
	}
	source := message
	if len(choice) > 0 {
		source = make(fields, len(message)+len(choice))
		for key, value := range choice {
			if key != "message" && key != "delta" {
				source[key] = value
			}
		}
		for key, value := range message {
			source[key] = value
		}
	}
	p.beginMessage(role, message["name"], finish)
	if word(role) == "tool" {
		p.toolResponse(message["tool_call_id"], message["content"], nil)
	} else {
		// Core writes a reply's reasoning under both names.
		reasoning := inner(message["reasoning"])
		if len(reasoning) == 0 {
			reasoning = inner(message["reasoning_content"])
		}
		if len(reasoning) > 0 {
			p.textPart("reasoning", reasoning, nil)
		}
		p.contentParts(message["content"], nil)
		if refusal := inner(message["refusal"]); len(refusal) > 0 {
			p.textPart("refusal", refusal, nil)
		}
		for _, call := range elements(message["tool_calls"]) {
			call := members(call)
			function := members(call["function"])
			p.toolCall(call["id"], function["name"], function["arguments"], true, with(function, call), "function")
		}
	}
	p.put("]")
	p.others(source, "name", "content", "refusal", "reasoning", "reasoning_content", "tool_calls", "tool_call_id",
		"finish_reason", "parts")
	p.put("}")
}

// joined is a value that the deltas of a stream build up: text, an object
// whose members each build up, a list whose elements build up by their index,
// or the last value of any other kind.
type joined struct {
	kind    byte
	text    []byte
	members map[string]*joined
	indexed map[string]*joined
	listed  []json.RawMessage
	raw     json.RawMessage
}

// joinedText are the members whose strings arrive in pieces. Any other string,
// such as an ID, a name or a type, arrives whole, and some providers repeat it
// in every chunk, so its last value stands.
var joinedText = [...]string{"content", "reasoning", "reasoning_content", "refusal", "arguments", "transcript", "data", "text", "summary"}

// add joins one delta of the value, which its object holds under key.
func (j *joined) add(key string, delta []byte) {
	kind := byte('r')
	switch {
	case len(delta) == 0 || string(delta) == "null":
		return
	case delta[0] == '"':
		kind = 's'
	case delta[0] == '{':
		kind = 'o'
	case delta[0] == '[':
		kind = 'l'
	}
	if j.kind != kind {
		*j = joined{kind: kind}
	}
	switch kind {
	case 's':
		if piece := inner(delta); slices.Contains(joinedText[:], key) {
			j.text = append(j.text, piece...)
		} else if len(piece) > 0 || j.text == nil {
			j.text = append(j.text[:0], piece...)
		}
	case 'o':
		if j.members == nil {
			j.members = map[string]*joined{}
		}
		for name, value := range members(delta) {
			member := j.members[name]
			if member == nil {
				member = &joined{}
				j.members[name] = member
			}
			member.add(name, value)
		}
	case 'l':
		for _, element := range elements(delta) {
			index := members(element)["index"]
			if index == nil {
				j.listed = append(j.listed, element)
				continue
			}
			if j.indexed == nil {
				j.indexed = map[string]*joined{}
			}
			current := j.indexed[string(index)]
			if current == nil {
				current = &joined{}
				j.indexed[string(index)] = current
			}
			current.add("", element)
		}
	default:
		j.raw = delta
	}
}

// value is the joined value as JSON, and nil for one that no delta gave.
func (j *joined) value() json.RawMessage {
	switch j.kind {
	case 's':
		return slices.Concat([]byte{'"'}, j.text, []byte{'"'})
	case 'o':
		names := make([]string, 0, len(j.members))
		for name := range j.members {
			names = append(names, name)
		}
		slices.Sort(names)
		object := []byte{'{'}
		for _, name := range names {
			value := j.members[name].value()
			if value == nil {
				continue
			}
			if len(object) > 1 {
				object = append(object, ',')
			}
			object = append(append(append(object, quote(name)...), ':'), value...)
		}
		return append(object, '}')
	case 'l':
		list := []byte{'['}
		for _, index := range sortedIndexes(j.indexed) {
			if len(list) > 1 {
				list = append(list, ',')
			}
			list = append(list, j.indexed[index].value()...)
		}
		for _, element := range j.listed {
			if len(list) > 1 {
				list = append(list, ',')
			}
			list = append(list, element...)
		}
		return append(list, ']')
	case 'r':
		return j.raw
	}
	return nil
}

// chatStream joins the deltas of each choice into the message that a reply
// without a stream would hold, with every member of the deltas and of the
// choice. Text deltas are JSON strings, whose escaped text joins into one
// string as it is.
func (p *protobuf) chatStream(events [][]byte, finish []byte) {
	type choice struct{ message, rest joined }
	choices := map[string]*choice{}
	for _, event := range events {
		for _, raw := range elements(members(event)["choices"]) {
			source := members(raw)
			index := string(source["index"])
			current := choices[index]
			if current == nil {
				current = &choice{}
				choices[index] = current
			}
			for name, value := range source {
				if name == "delta" {
					current.message.add("", value)
				} else {
					if current.rest.kind == 0 {
						current.rest = joined{kind: 'o', members: map[string]*joined{}}
					}
					member := current.rest.members[name]
					if member == nil {
						member = &joined{}
						current.rest.members[name] = member
					}
					member.add(name, value)
				}
			}
		}
	}
	for _, index := range sortedIndexes(choices) {
		current := choices[index]
		message, rest := members(current.message.value()), members(current.rest.value())
		if message == nil {
			message = fields{}
		}
		p.chatMessage(message, choiceFinish(rest["finish_reason"], finish), rest)
	}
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

// responsesMessages writes Responses items as messages. The items of one model
// turn, such as its reasoning, its text and its tool calls, are separate items
// in a row, and they become the parts of one assistant message. A call that
// the client runs, such as a function or a shell command, has a call ID, which
// its output item answers in a tool message. A function's output needs no call:
// the client can send news with one. A call without an ID, such as a web
// search, ran at the provider, and so did a shell call in a container of the
// provider, which has a call ID for the output that the provider writes.
func (p *protobuf) responsesMessages(items []json.RawMessage, finish []byte) {
	assistant := false
	hosted := map[string]bool{}
	for _, raw := range items {
		item := members(raw)
		kind := word(item["type"])
		callID := string(inner(item["call_id"]))
		if kind == "shell_call" && word(members(item["environment"])["type"]) == "container_reference" {
			hosted[callID] = true
		}
		client := (callID != "" || kind == "function_call_output") && word(item["execution"]) != "server" &&
			!(hosted[callID] && (kind == "shell_call" || kind == "shell_call_output"))
		// An approval answers the model as a client tool's output does.
		answer := client && strings.HasSuffix(kind, "_output") || kind == "mcp_approval_response"
		role := []byte(`"assistant"`)
		switch {
		case kind == "message" || kind == "" && inner(item["role"]) != nil:
			if kind = "message"; inner(item["role"]) != nil {
				role = item["role"]
			}
		case kind == "agent_message":
			// What another agent wrote is new to this one, as a user's message is.
			kind, role = "message", []byte(`"user"`)
		case kind == "":
			continue
		case answer:
			role = []byte(`"tool"`)
		}
		if word(role) != "assistant" || !assistant {
			if assistant {
				p.put("]}")
			}
			p.beginMessage(role, nil, finish)
			assistant = word(role) == "assistant"
		}
		switch {
		case kind == "message":
			var shared fields
			for key, value := range item {
				if key != "content" && !slices.Contains(withoutContent[:], key) {
					if shared == nil {
						shared = fields{}
					}
					shared[key] = value
				}
			}
			p.contentParts(item["content"], shared)
		case kind == "reasoning":
			p.next()
			p.put(`{"type":"reasoning","content":"`)
			empty := len(p.data)
			for _, field := range [...]string{"summary", "content"} {
				for _, part := range elements(item[field]) {
					if text := inner(members(part)["text"]); len(text) > 0 {
						if len(p.data) > empty {
							p.put(`\n\n`)
						}
						p.data = append(p.data, text...)
					}
				}
			}
			p.put(`"`)
			p.others(item, "summary", "content")
			p.put("}")
		case client && strings.HasSuffix(kind, "_call"):
			// A function's arguments are JSON text. OpenAI's other client tools
			// take text or an object under their own key, and name the tool by
			// the item's type.
			name := item["name"]
			if len(inner(name)) == 0 {
				name = quote(strings.TrimSuffix(kind, "_call"))
			}
			arguments, parse, from := item["arguments"], true, "arguments"
			for _, key := range [...]string{"input", "action", "actions", "operation"} {
				if arguments == nil {
					arguments, parse, from = item[key], false, key
				}
			}
			p.toolCall(item["call_id"], name, arguments, parse, item, "call_id", from)
		case client && strings.HasSuffix(kind, "_output"):
			response, rest := item["output"], item
			if response == nil {
				response, rest = p.without(item, "type", "id", "call_id", "execution"), nil
			}
			p.toolResponse(item["call_id"], response, rest, "output", "call_id")
		case strings.HasSuffix(kind, "_call"):
			p.serverToolPart("server_tool_call", strings.TrimSuffix(kind, "_call"), item)
		case strings.HasSuffix(kind, "_output"):
			// The output of a hosted shell's call is a shell_call_output.
			p.serverToolPart("server_tool_call_response", strings.TrimSuffix(strings.TrimSuffix(kind, "_output"), "_call"), item)
		default:
			p.next()
			p.value(raw)
		}
		if !assistant {
			p.put("]}")
		}
	}
	if assistant {
		p.put("]}")
	}
}

// serverToolPart writes an item of a tool that the provider ran, such as a
// web_search_call, as the conventions' server tool call or response: the
// item's own fields under the tool's type, such as web_search. A call's ID
// names it. A response names the call that it answers where it can: Claude's
// results do, and the output of OpenAI's own tool search has no ID of its call.
func (p *protobuf) serverToolPart(part, tool string, item fields) {
	p.next()
	p.put(`{"type":"` + part + `"`)
	id := item["id"]
	if part == "server_tool_call_response" {
		id = item["tool_use_id"]
	}
	if len(inner(id)) > 0 {
		p.put(`,"id":`)
		p.value(id)
	}
	if part == "server_tool_call" {
		name := item["name"]
		if len(inner(name)) == 0 {
			name = quote(tool)
		}
		p.put(`,"name":`)
		p.value(name)
	}
	details := fields{}
	for key, value := range item {
		if key != "id" && key != "tool_use_id" {
			details[key] = value
		}
	}
	details["type"] = quote(tool)
	p.put(`,"` + part + `":`)
	p.object(details)
	p.put("}")
}

func quote(text string) []byte {
	quoted, _ := json.Marshal(text)
	return quoted
}

// without is an object of the item's fields other than the keys.
func (p *protobuf) without(item fields, keys ...string) []byte {
	rest := fields{}
	for key, value := range item {
		if !slices.Contains(keys, key) {
			rest[key] = value
		}
	}
	saved := p.data
	p.data = nil
	p.object(rest)
	object := p.data
	p.data = saved
	return object
}

// responsesStreamItems reads the output of a Responses stream from the event
// that ends it, which holds the whole response. A stream that stopped before
// that event gives the items that had finished, and each item that had only
// started with the parts that its deltas had brought, each part by its index.
// Text deltas are JSON strings, whose escaped text joins into one string as it
// is.
func responsesStreamItems(events [][]byte) []json.RawMessage {
	for i := len(events) - 1; i >= 0; i-- {
		event := members(events[i])
		switch word(event["type"]) {
		case "response.completed", "response.incomplete", "response.failed":
			if output, err := rawjson.Array(members(event["response"])["output"]); err == nil {
				return output
			}
		}
	}
	// part is a part's JSON up to its text, and the text so far.
	type part struct {
		start string
		text  []byte
	}
	type started struct {
		item, done       json.RawMessage
		content, summary map[string]*part
		arguments        []byte
	}
	add := func(parts *map[string]*part, index json.RawMessage, start string, delta []byte) {
		if *parts == nil {
			*parts = map[string]*part{}
		}
		current := (*parts)[string(index)]
		if current == nil {
			current = &part{start: start}
			(*parts)[string(index)] = current
		}
		current.text = append(current.text, delta...)
	}
	items := map[string]*started{}
	for _, raw := range events {
		event := members(raw)
		index := string(event["output_index"])
		if index == "" {
			continue
		}
		current := items[index]
		if current == nil {
			current = &started{}
			items[index] = current
		}
		delta := inner(event["delta"])
		switch word(event["type"]) {
		case "response.output_item.added":
			current.item = event["item"]
		case "response.output_item.done":
			current.done = event["item"]
		case "response.output_text.delta":
			add(&current.content, event["content_index"], `{"type":"output_text","text":"`, delta)
		case "response.refusal.delta":
			add(&current.content, event["content_index"], `{"type":"refusal","refusal":"`, delta)
		case "response.reasoning_summary_text.delta":
			add(&current.summary, event["summary_index"], `{"type":"summary_text","text":"`, delta)
		case "response.reasoning_text.delta":
			add(&current.content, event["content_index"], `{"type":"reasoning_text","text":"`, delta)
		case "response.function_call_arguments.delta", "response.mcp_call_arguments.delta", "response.custom_tool_call_input.delta":
			current.arguments = append(current.arguments, delta...)
		}
	}
	list := func(parts map[string]*part) json.RawMessage {
		written := make([][]byte, 0, len(parts))
		for _, index := range sortedIndexes(parts) {
			written = append(written, slices.Concat([]byte(parts[index].start), parts[index].text, []byte(`"}`)))
		}
		return slices.Concat([]byte{'['}, bytes.Join(written, []byte{','}), []byte{']'})
	}
	output := make([]json.RawMessage, 0, len(items))
	for _, index := range sortedIndexes(items) {
		current := items[index]
		if current.done != nil {
			output = append(output, current.done)
			continue
		}
		item := members(current.item)
		if item == nil {
			continue
		}
		switch kind := word(item["type"]); {
		case kind == "message" && len(current.content) > 0:
			item["content"] = list(current.content)
		case kind == "reasoning":
			if len(current.summary) > 0 {
				item["summary"] = list(current.summary)
			}
			if len(current.content) > 0 {
				item["content"] = list(current.content)
			}
		case kind == "custom_tool_call" && len(current.arguments) > 0:
			item["input"] = slices.Concat([]byte{'"'}, current.arguments, []byte{'"'})
		case len(current.arguments) > 0:
			item["arguments"] = slices.Concat([]byte{'"'}, current.arguments, []byte{'"'})
		}
		partial, err := json.Marshal(item)
		if err != nil {
			continue
		}
		output = append(output, partial)
	}
	return output
}

// claudeMessage writes Claude's reply to a Messages request as one output
// message. An error reply has no content and writes nothing.
func (p *protobuf) claudeMessage(message fields, finish []byte) {
	content, err := rawjson.Array(message["content"])
	if err != nil {
		return
	}
	blocks := make([]fields, 0, len(content))
	for _, raw := range content {
		blocks = append(blocks, members(raw))
	}
	p.claudeTurn(message["role"], message["stop_reason"], blocks, finish)
}

// claudeStream joins the events of Claude's stream into the message that a
// reply without a stream would hold. Each block starts whole apart from its
// text, thinking, tool input or compaction summary, whose deltas join as
// escaped text, and its signature and citations, which arrive in deltas of
// their own.
func (p *protobuf) claudeStream(events [][]byte, finish []byte) {
	type block struct {
		fields      fields
		text, input []byte
		citations   [][]byte
	}
	var role, stopReason []byte
	started := false
	blocks := map[string]*block{}
	for _, raw := range events {
		event := members(raw)
		switch word(event["type"]) {
		case "message_start":
			started, role = true, members(event["message"])["role"]
		case "content_block_start":
			if start := members(event["content_block"]); start != nil {
				blocks[string(event["index"])] = &block{fields: start}
			}
		case "content_block_delta":
			current := blocks[string(event["index"])]
			if current == nil {
				continue
			}
			delta := members(event["delta"])
			switch word(delta["type"]) {
			case "text_delta":
				current.text = append(current.text, inner(delta["text"])...)
			case "thinking_delta":
				current.text = append(current.text, inner(delta["thinking"])...)
			case "compaction_delta":
				current.text = append(current.text, inner(delta["content"])...)
				if encrypted := delta["encrypted_content"]; len(inner(encrypted)) > 0 {
					current.fields["encrypted_content"] = encrypted
				}
			case "input_json_delta":
				current.input = append(current.input, inner(delta["partial_json"])...)
			case "signature_delta":
				current.fields["signature"] = delta["signature"]
			case "citations_delta":
				if citation := delta["citation"]; citation != nil {
					current.citations = append(current.citations, citation)
				}
			}
		case "message_delta":
			if reason := members(event["delta"])["stop_reason"]; len(inner(reason)) > 0 {
				stopReason = reason
			}
		}
	}
	if !started {
		return
	}
	joined := make([]fields, 0, len(blocks))
	for _, index := range sortedIndexes(blocks) {
		current := blocks[index]
		key := map[string]string{"text": "text", "thinking": "thinking", "compaction": "content"}[word(current.fields["type"])]
		if key != "" && len(current.text) > 0 {
			current.fields[key] = slices.Concat([]byte{'"'}, inner(current.fields[key]), current.text, []byte{'"'})
		}
		if len(current.citations) > 0 {
			current.fields["citations"] = slices.Concat([]byte{'['}, bytes.Join(current.citations, []byte{','}), []byte{']'})
		}
		// The deltas of an input join into its JSON text, which a stream that
		// stopped early leaves incomplete, as text.
		if len(current.input) > 0 {
			partial := slices.Concat([]byte{'"'}, current.input, []byte{'"'})
			current.fields["input"] = partial
			var text string
			if json.Unmarshal(partial, &text) == nil && json.Valid([]byte(text)) {
				current.fields["input"] = json.RawMessage(text)
			}
		}
		joined = append(joined, current.fields)
	}
	p.claudeTurn(role, stopReason, joined, finish)
}

// claudeTurn writes Claude's content blocks as one output message: text,
// thinking and client tool calls as the conventions' parts, and the tools
// that Anthropic ran as server tool calls and their responses. A block that
// the conventions have no type for passes through as Claude wrote it.
func (p *protobuf) claudeTurn(role, stopReason []byte, blocks []fields, finish []byte) {
	if inner(role) == nil {
		role = []byte(`"assistant"`)
	}
	p.beginMessage(role, nil, choiceFinish(stopReason, finish))
	for _, block := range blocks {
		switch kind := word(block["type"]); {
		case kind == "text":
			p.textPart("text", inner(block["text"]), block, "text")
		case kind == "thinking":
			p.textPart("reasoning", inner(block["thinking"]), block, "thinking")
		case kind == "tool_use":
			p.toolCall(block["id"], block["name"], block["input"], false, block, "input")
		case kind == "server_tool_use":
			p.serverToolPart("server_tool_call", word(block["name"]), block)
		case strings.HasSuffix(kind, "_tool_result"):
			p.serverToolPart("server_tool_call_response", strings.TrimSuffix(kind, "_tool_result"), block)
		case kind != "":
			p.next()
			p.object(block)
		}
	}
	p.put("]}")
}

// toolDefinition names a tool as the conventions do: a function tool by its
// name, description and parameters, and any other by its type.
func (p *protobuf) toolDefinition(tool fields) {
	kind := tool["type"]
	if len(inner(kind)) == 0 {
		return
	}
	definition := fields{}
	for key, value := range tool {
		definition[key] = value
	}
	// Chat Completions holds a function's fields one level down.
	if function := members(tool["function"]); function != nil {
		delete(definition, "function")
		for key, value := range function {
			definition[key] = value
		}
		definition["type"] = kind
	}
	if len(inner(definition["name"])) == 0 {
		definition["name"] = kind
	}
	p.next()
	p.object(definition)
}

// object writes the fields as a JSON object in the order of their keys, so a
// trace repeats its bytes.
func (p *protobuf) object(values fields) {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	p.put("{")
	for i, key := range keys {
		if i > 0 {
			p.put(",")
		}
		p.data = append(p.data, quote(key)...)
		p.put(":")
		p.value(values[key])
	}
	p.put("}")
}
