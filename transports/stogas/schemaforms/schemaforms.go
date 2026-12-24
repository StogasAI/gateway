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
			return written(body, false)
		}
	}
}

// ForGemini returns a request's body with the schemas of its functions and of its answer, which Google reads
// alike, in the forms that Google takes and that Gemini reads.
func ForGemini(body []byte) []byte { return written(body, true) }

func written(body []byte, gemini bool) []byte {
	type edit struct {
		schema gjson.Result
		text   []byte
	}
	var edits []edit
	room := maxCopies
	write := func(schema gjson.Result, arguments bool) {
		if !schema.IsObject() {
			return
		}
		w := writer{root: parse(schema), arguments: arguments, gemini: gemini, room: room, merges: true, places: map[*node]*node{}}
		if next := w.write(); next != w.root {
			edits = append(edits, edit{schema, next.append(nil)})
		}
		room = w.room
	}
	gjson.GetBytes(body, "tools").ForEach(func(_, tool gjson.Result) bool {
		write(tool.Get("input_schema"), true)
		tool.Get("functionDeclarations").ForEach(func(_, function gjson.Result) bool {
			write(function.Get("parametersJsonSchema"), true)
			return true
		})
		return true
	})
	write(gjson.GetBytes(body, "generationConfig.responseJsonSchema"), false)
	if len(edits) == 0 {
		return body
	}
	slices.SortFunc(edits, func(a, b edit) int { return a.schema.Index - b.schema.Index })
	var text []byte
	from := 0
	for _, edit := range edits {
		text = append(append(text, body[from:edit.schema.Index]...), edit.text...)
		from = edit.schema.Index + len(edit.schema.Raw)
	}
	return append(text, body[from:]...)
}
