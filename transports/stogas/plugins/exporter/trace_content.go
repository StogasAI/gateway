package exporter

import (
	"bytes"
	"encoding/json"
	"maps"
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
	case claude:
		p.claudeMessage(members(bodies.response), finish)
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
	maps.Copy(joined, shared)
	maps.Copy(joined, object)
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
			if key != "message" {
				source[key] = value
			}
		}
		maps.Copy(source, message)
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

// claudeMessage writes Claude's reply to a Messages request as one output
// message: text, thinking and client tool calls as the conventions' parts, and
// the tools that Anthropic ran as server tool calls and their responses. A
// block that the conventions have no type for passes through as Claude wrote
// it. An error reply has no content and writes nothing.
func (p *protobuf) claudeMessage(message fields, finish []byte) {
	content, err := rawjson.Array(message["content"])
	if err != nil {
		return
	}
	role := message["role"]
	if inner(role) == nil {
		role = []byte(`"assistant"`)
	}
	p.beginMessage(role, nil, choiceFinish(message["stop_reason"], finish))
	for _, raw := range content {
		block := members(raw)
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
	maps.Copy(definition, tool)
	// Chat Completions holds a function's fields one level down.
	if function := members(tool["function"]); function != nil {
		delete(definition, "function")
		maps.Copy(definition, function)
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
