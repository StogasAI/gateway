package schemaforms

import (
	"bytes"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
)

// Google refuses a function whose properties are only in a choice when it holds Gemini to the schema (capture
// google-cloud/generate-content-schemas). In one object with the properties of all branches, Gemini mixes them in
// about one call in four. So the function takes the client's arguments in a property of their own, where a
// choice is one like any other. An answer in JSON that Gemini gives by a function has one too, because it can be
// any value.

// argumentsProperty is the name of that property.
const argumentsProperty = "arguments"

// isComposed reports whether a schema has its properties only in a choice, or in schemas that all apply.
func (n *node) isComposed() bool {
	properties := n.members.get("properties")
	return (properties == nil || len(properties.members) == 0) && slices.ContainsFunc([]string{"allOf", "anyOf", "oneOf"}, func(name string) bool {
		return n.members.get(name) != nil
	})
}

// wrapped returns a schema of an object with a value in its only property.
func wrapped(schema *node, property string) *node {
	root := object{keyword("type", quoted("object"))}
	// These stay where the references find them.
	stays := []string{"$schema", "$id", "$defs", "definitions"}
	var moved func(*node) *node
	moved = func(n *node) *node {
		if n != schema && n.hasOwnReferences() {
			return n
		}
		next := n.each(moved)
		reference := next.members.index("$ref")
		if reference < 0 || !next.members[reference].isPath() {
			return next
		}
		path := next.members[reference].value.value().Str
		if first, _ := url.PathUnescape(strings.SplitN(path+"//", "/", 3)[1]); slices.Contains(stays, first) {
			return next
		}
		next = objectOf(slices.Clone(next.members)...)
		next.members[reference].value = quoted("#/properties/" + property + path[1:])
		return next
	}
	inner := slices.Clone(moved(schema).members)
	for _, name := range stays {
		if value := inner.get(name); value != nil {
			root = append(root, keyword(name, value))
			inner.drop(name)
		}
	}
	return objectOf(append(root,
		keyword("properties", objectOf(keyword(property, objectOf(inner...)))),
		keyword("required", listOf(quoted(property))),
	)...)
}

// asText has Gemini write the value of a form as a text, by the client's schema in its description. Google holds it
// to nothing there, and its small models break the schema in up to one of six calls (capture
// google-cloud/generate-content-grammars), so this is for what Google refuses in every other form. It reports
// whether the request has the room for it.
func (r *request) asText(f *form) bool {
	what := "The arguments of the function"
	if f.property == answerProperty {
		what = "The answer"
	}
	var schema bytes.Buffer
	if json.Compact(&schema, []byte(f.place.Raw)) != nil {
		return false
	}
	next := objectOf(
		keyword("type", quoted("object")),
		keyword("properties", objectOf(keyword(f.property, objectOf(
			keyword("type", quoted("string")),
			keyword("description", quoted(what+", by this JSON Schema: "+schema.String()+"\n"+textRule.value().Str)),
		)))),
		keyword("required", listOf(quoted(f.property))),
	)
	text := string(next.append(nil))
	if f.fixed || len(text)-len(f.place.Raw) > r.room {
		return false
	}
	r.room -= max(len(text)-len(f.place.Raw), 0)
	f.next, f.reads = next, &reader{schema: text, held: true, wraps: f.property}
	return true
}
