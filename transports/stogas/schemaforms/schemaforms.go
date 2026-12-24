// Package schemaforms writes the JSON Schemas of a request in the forms that Gemini and Claude read. OpenAI
// takes more of JSON Schema than Anthropic, and Anthropic more than Google, which also ignores much of what it
// takes. The tools of MCP servers hold all of it, and one schema that a provider refuses fails a whole request.
//
// Clients write these schemas, and a few bytes of one can say as much as a large one. So the package reads each
// value about once, whatever a schema refers to or combines, and a request grows by little more than maxCopies.
package schemaforms

import (
	"bytes"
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
	r := request{body: body}
	gjson.GetBytes(body, "tools").ForEach(func(_, tool gjson.Result) bool {
		if schema := tool.Get("input_schema"); schema.IsObject() {
			w := r.writer(schema)
			r.put(&form{place: schema, root: w.root, next: w.write()})
		}
		return true
	})
	return r.written()
}

// ForGemini returns a request's body with the schemas of its functions and of its answer, which Google reads
// alike, in the forms that Google takes and that Gemini reads. It also returns what reads the reply.
func ForGemini(body []byte) ([]byte, *Forms) {
	body, answer := answerAsCall(body)
	r := request{body: body, room: maxCopies, work: maxWork}
	calling := gjson.GetBytes(body, "toolConfig.functionCallingConfig")
	mode, allowed := calling.Get("mode").Str, map[string]bool{}
	calling.Get("allowedFunctionNames").ForEach(func(_, name gjson.Result) bool {
		allowed[name.Str] = true
		return true
	})
	var all, together []*form // The latter share one grammar.
	ownTools := false
	gjson.GetBytes(body, "tools").ForEach(func(_, tool gjson.Result) bool {
		declared := tool.Get("functionDeclarations")
		ownTools = ownTools || !declared.Exists()
		declared.ForEach(func(_, function gjson.Result) bool {
			f := &form{place: function.Get("parametersJsonSchema"), call: true, function: function.Get("name").Str, property: argumentsProperty}
			if !f.place.IsObject() {
				return true
			}
			if answer != "" && f.function == answer {
				f.property = answerProperty
			}
			f.held = mode == "ANY" || mode == "VALIDATED"
			r.write(f)
			if all = append(all, f); mode == "ANY" && (len(allowed) == 0 || allowed[f.function]) {
				together = append(together, f)
			} else {
				r.put(f)
			}
			return true
		})
		return true
	})
	if schema := gjson.GetBytes(body, "generationConfig.responseJsonSchema"); schema.IsObject() {
		// What one of Gemini's own tools adds to an answer names its places in the text that Gemini writes.
		f := &form{place: schema, property: answerProperty, fixed: ownTools}
		r.write(f)
		all, together = append(all, f), append(together, f)
	}
	r.fit(together)
	for _, f := range together {
		r.put(f)
	}
	forms := &Forms{functions: map[string]*reader{}, function: answer}
	for _, f := range all {
		switch {
		case f.reads == nil:
		case f.property == answerProperty:
			forms.answer = f.reads
		default:
			forms.functions[strings.Clone(f.function)] = f.reads // The name refers to all tools.
		}
	}
	if len(forms.functions) == 0 && forms.answer == nil {
		return r.written(), nil
	}
	if bytes.Contains(body, []byte(`"functionCall"`)) {
		r.putCalls(forms.functions)
	}
	for _, reads := range forms.functions {
		reads.root = nil
	}
	return r.written(), forms
}

// A form is a schema of a request on its way to the provider.
type form struct {
	place    gjson.Result // Where the client's schema stands in the body.
	call     bool         // Whether it describes the arguments of a function, and not an answer in Google's JSON format.
	function string       // The name of the function.
	property string       // What holds the value where Gemini writes it in an object of the gateway's.
	held     bool         // Whether Google holds a call to it.
	fixed    bool         // Whether Gemini has to write the value in the client's form.
	root     *node        // The client's schema,
	next     *node        // and what the provider gets in its place.
	reads    *reader      // What reads the values that Gemini writes, or nothing where they are in the client's form.
}

// write writes the schema of a form for Gemini.
func (r *request) write(f *form) {
	w, answers := r.writer(f.place), f.property == answerProperty
	w.gemini, w.arguments = true, !answers && !w.root.isComposed()
	f.root, f.next = w.root, w.write()
	wraps := f.call && (answers || f.next.isComposed())
	if wraps {
		f.next = wrapped(f.next, f.property)
	}
	reads, changed := reader{held: f.held}, false
	if w.arguments = f.call; !f.fixed {
		f.next, changed = w.writeObjects(f.next, f.held)
	}
	if f.call && answers {
		f.next, reads.numbered = numbered(f.next)
	}
	if changed || reads.numbered {
		reads.schema = string(f.next.append(nil))
	}
	if wraps {
		reads.wraps = f.property
	}
	if changed || wraps {
		f.reads = &reads
	}
	r.room = w.room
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

// put puts a form in the place of the client's schema.
func (r *request) put(f *form) {
	if f.next != f.root {
		r.edits = append(r.edits, edit{f.place, f.next.append(nil)})
	}
	f.root, f.next = nil, nil // They take many times the memory of their text.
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
