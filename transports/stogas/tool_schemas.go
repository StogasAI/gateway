package stogas

import (
	"slices"
	"strings"

	"github.com/tidwall/gjson"
)

// OpenAI takes two forms of JSON Schema that Google refuses, and Anthropic the second: an object that
// requires a property without declaring it, and a tuple as the list of schemas in items that JSON Schema had
// before draft 2020-12 (capture openai/tool-schema-forms). Tools of MCP servers hold both. The gateway
// writes what each says in the form that every provider takes, and leaves every other byte of a schema.

// portableSchemas returns a body for Gemini or Claude with its schemas in the forms that both take: those of
// its functions, and the one of Gemini's answer, which Google checks alike.
func portableSchemas(body []byte) []byte {
	var edits schemaEdits
	gjson.GetBytes(body, "tools").ForEach(func(_, tool gjson.Result) bool {
		edits.schema(tool.Get("input_schema"), true)
		tool.Get("functionDeclarations").ForEach(func(_, function gjson.Result) bool {
			edits.schema(function.Get("parametersJsonSchema"), true)
			return true
		})
		return true
	})
	edits.schema(gjson.GetBytes(body, "generationConfig.responseJsonSchema"), true)
	return edits.apply(body)
}

// schemaEdit puts text in place of the bytes from start to end.
type schemaEdit struct {
	start, end int
	text       string
}

// schemaEdits are the edits of the schemas in a JSON text.
type schemaEdits []schemaEdit

// schema adds the edits of a schema, which gjson read from the text, and of the schemas in it. whole reports
// that Google reads the schema as all that describes a value, and so holds what it requires against what it
// declares. A schema that only narrows another one, as a branch of allOf does, or of a choice beside
// properties, can name the properties of that one (capture google-ai-studio/count-tokens-schemas).
func (edits *schemaEdits) schema(schema gjson.Result, whole bool) {
	if !schema.IsObject() {
		return
	}
	each := func(schemas gjson.Result, whole bool) {
		schemas.ForEach(func(_, member gjson.Result) bool {
			edits.schema(member, whole)
			return true
		})
	}
	tuple, properties := schema.Get("items").IsArray(), schema.Get("properties")
	var required, additional gjson.Result
	patterns := false
	schema.ForEach(func(key, value gjson.Result) bool {
		switch key.Str {
		case "required":
			required = value
		case "additionalProperties":
			additional = value
			edits.schema(value, whole)
		case "items":
			if tuple {
				edits.rename(key, "prefixItems")
				each(value, whole)
			} else {
				edits.schema(value, whole)
			}
		case "additionalItems":
			if tuple {
				edits.rename(key, "items")
				edits.schema(value, whole)
			}
		case "$defs", "definitions", "prefixItems", "properties":
			each(value, whole)
		case "anyOf", "oneOf":
			each(value, whole && !properties.Exists())
		case "patternProperties":
			patterns = true
			each(value, false)
		case "allOf", "dependentSchemas":
			each(value, false)
		case "contains", "else", "if", "not", "propertyNames", "then", "unevaluatedItems", "unevaluatedProperties":
			edits.schema(value, false)
		}
		return true
	})
	if whole {
		if patterns {
			// A pattern can describe a property in place of additionalProperties, and does once it is declared too.
			additional = gjson.Result{}
		}
		edits.declare(schema, required, properties, additional)
	}
}

func (edits *schemaEdits) rename(key gjson.Result, name string) {
	*edits = append(*edits, schemaEdit{key.Index, key.Index + len(key.Raw), `"` + name + `"`})
}

// declare declares each property that a schema only requires. It holds what additionalProperties says of a
// property without a declaration, or any value.
func (edits *schemaEdits) declare(schema, required, properties, additional gjson.Result) {
	if !required.IsArray() || properties.Exists() && !properties.IsObject() {
		return
	}
	declared := map[string]bool{}
	properties.ForEach(func(name, _ gjson.Result) bool {
		declared[name.Str] = true
		return true
	})
	first := len(declared) == 0
	value := "{}"
	if additional.IsObject() {
		// The copy needs the edits of the original.
		var own schemaEdits
		own.schema(gjson.Parse(additional.Raw), true)
		value = string(own.apply([]byte(additional.Raw)))
	}
	var missing []string
	required.ForEach(func(_, name gjson.Result) bool {
		if name.Type == gjson.String && !declared[name.Str] {
			declared[name.Str] = true
			missing = append(missing, name.Raw+":"+value)
		}
		return true
	})
	if len(missing) == 0 {
		return
	}
	text := strings.Join(missing, ",")
	end := schema.Index + len(schema.Raw) - 1
	switch {
	case !properties.Exists():
		text = `,"properties":{` + text + "}"
	case first:
		end = properties.Index + len(properties.Raw) - 1
	default:
		end, text = properties.Index+len(properties.Raw)-1, ","+text
	}
	*edits = append(*edits, schemaEdit{end, end, text})
}

// apply returns the text with the edits, or the text itself when there are none.
func (edits schemaEdits) apply(text []byte) []byte {
	if len(edits) == 0 {
		return text
	}
	slices.SortFunc(edits, func(a, b schemaEdit) int { return a.start - b.start })
	var edited []byte
	from := 0
	for _, edit := range edits {
		edited = append(append(edited, text[from:edit.start]...), edit.text...)
		from = edit.end
	}
	return append(edited, text[from:]...)
}
