// Package schemaforms writes the JSON Schemas of a request in the forms that Gemini and Claude read. OpenAI
// takes more of JSON Schema than Anthropic, and Anthropic more than Google, which also ignores much of what it
// takes. The tools of MCP servers hold all of it, and one schema that a provider refuses fails a whole request.
//
// Clients write these schemas, and a few bytes of one can say as much as a large one. So the package reads each
// value about once, whatever a schema refers to or combines, and a request grows by little more than maxCopies.
package schemaforms

import (
	"bytes"
	"cmp"
	"slices"
	"strings"

	"github.com/tidwall/gjson"
)

// ForClaude returns a request's body with the schemas of its functions in the forms that Claude takes: Anthropic
// refuses a tuple as the list of schemas in items that JSON Schema had before draft 2020-12 (capture
// openai/tool-schema-forms).
func ForClaude(body []byte) []byte {
	for rest, found := body, true; ; {
		if _, rest, found = bytes.Cut(rest, []byte(`"items"`)); !found {
			return body
		}
		if bytes.HasPrefix(bytes.TrimLeft(rest, ": \t\r\n"), []byte("[")) {
			break
		}
	}
	r := request{body: body, room: maxCopies}
	gjson.GetBytes(body, "tools").ForEach(func(_, tool gjson.Result) bool {
		if schema := tool.Get("input_schema"); schema.IsObject() {
			w := r.writer(schema)
			r.put(schema, w, w.write())
		}
		return true
	})
	return r.written()
}

// ForGemini returns a request's body with the schemas of its functions and of its answer, which Google reads
// alike, in the forms that Google takes and that Gemini reads. It also returns what reads the objects in the
// reply.
func ForGemini(body []byte) ([]byte, *Objects) {
	r := request{body: body, room: maxCopies, work: maxWork}
	write := func(schema gjson.Result, arguments, objects, forced bool) *reader {
		if !schema.IsObject() {
			return nil
		}
		w := r.writer(schema)
		w.gemini, w.arguments = true, arguments && !w.root.isComposed()
		next, reads := w.write(), (*reader)(nil)
		wraps := arguments && next.isComposed()
		if wraps {
			next = wrapped(next)
		}
		w.arguments = arguments
		if objects {
			next, reads = w.writeObjects(next, forced)
		}
		if wraps {
			reads = cmp.Or(reads, new(reader))
			reads.wraps = true
		}
		if forced || !arguments {
			next = bounded(next, !arguments)
		}
		r.put(schema, w, next)
		return reads
	}
	forced := gjson.GetBytes(body, "toolConfig.functionCallingConfig.mode").Str == "ANY"
	functions, ownTools := map[string]*reader{}, false
	gjson.GetBytes(body, "tools").ForEach(func(_, tool gjson.Result) bool {
		declared := tool.Get("functionDeclarations")
		ownTools = ownTools || !declared.Exists()
		declared.ForEach(func(_, function gjson.Result) bool {
			if reads := write(function.Get("parametersJsonSchema"), true, true, forced); reads != nil {
				functions[strings.Clone(function.Get("name").Str)] = reads // It refers to all tools.
			}
			return true
		})
		return true
	})
	// What one of Gemini's own tools adds to an answer names its places in the text that Gemini writes.
	answer := write(gjson.GetBytes(body, "generationConfig.responseJsonSchema"), false, !ownTools, false)
	if len(functions) == 0 && answer == nil {
		return r.written(), nil
	}
	if bytes.Contains(body, []byte(`"functionCall"`)) {
		r.putCalls(functions)
	}
	for _, reads := range functions {
		reads.root = nil
	}
	return r.written(), &Objects{functions, answer}
}

// A request collects what a body gets in place of some of its values.
type request struct {
	body  []byte
	room  int // How many bytes the schemas may still grow.
	work  int // How much the earlier calls may still take to write.
	edits []edit
}

type edit struct {
	value gjson.Result
	text  []byte
}

func (r *request) writer(schema gjson.Result) *writer {
	return &writer{root: parse(schema), room: r.room, merges: true, places: map[*node]*node{}}
}

// put puts a schema that a writer made in the place of the client's.
func (r *request) put(schema gjson.Result, w *writer, next *node) {
	if r.room = w.room; next != w.root {
		r.edits = append(r.edits, edit{schema, next.append(nil)})
	}
}

// putCalls writes the arguments of the earlier calls as Gemini would by the schemas that it gets. Next to calls of
// another form, some of Gemini's models leave the new one empty.
func (r *request) putCalls(functions map[string]*reader) {
	gjson.GetBytes(r.body, "contents").ForEach(func(_, content gjson.Result) bool {
		content.Get("parts").ForEach(func(_, part gjson.Result) bool {
			call := part.Get("functionCall")
			if reads, arguments := functions[call.Get("name").Str], call.Get("args"); reads != nil && arguments.IsObject() {
				reads.work = r.work
				r.edits = append(r.edits, edit{arguments, reads.write(arguments)})
				r.work = reads.work
			}
			return true
		})
		return true
	})
}

// written returns the body with all that was put.
func (r *request) written() []byte {
	if len(r.edits) == 0 {
		return r.body
	}
	slices.SortFunc(r.edits, func(a, b edit) int { return a.value.Index - b.value.Index })
	var text []byte
	from := 0
	for _, edit := range r.edits {
		text = append(append(text, r.body[from:edit.value.Index]...), edit.text...)
		from = edit.value.Index + len(edit.value.Raw)
	}
	return append(text, r.body[from:]...)
}
