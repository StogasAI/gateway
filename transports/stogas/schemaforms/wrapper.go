package schemaforms

import (
	"net/url"
	"slices"
	"strings"

	"github.com/tidwall/gjson"
)

// Google refuses a function whose properties are only in a choice when it holds Gemini to the schema (capture
// google-cloud/generate-content-schemas). In one object with the properties of all branches, Gemini mixes them in
// about one call in four. So the function takes the client's arguments in a property of their own, where a
// choice is one like any other.

// wrapper is the name of that property.
const wrapper = "arguments"

// isComposed reports whether a schema has its properties only in a choice, or in schemas that all apply.
func (n *node) isComposed() bool {
	properties := n.members.get("properties")
	return (properties == nil || len(properties.members) == 0) && slices.ContainsFunc([]string{"allOf", "anyOf", "oneOf"}, func(name string) bool {
		return n.members.get(name) != nil
	})
}

// wrapped returns a schema of an object with the arguments of a function in its only property.
func wrapped(arguments *node) *node {
	root := object{keyword("type", quoted("object"))}
	// These stay where the references find them.
	stays := []string{"$schema", "$id", "$defs", "definitions"}
	var moved func(*node) *node
	moved = func(n *node) *node {
		if n != arguments && n.hasOwnReferences() {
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
		next.members[reference].value = quoted("#/properties/" + wrapper + path[1:])
		return next
	}
	inner := slices.Clone(moved(arguments).members)
	for _, name := range stays {
		if value := inner.get(name); value != nil {
			root = append(root, keyword(name, value))
			inner.drop(name)
		}
	}
	return objectOf(append(root,
		keyword("properties", objectOf(keyword(wrapper, objectOf(inner...)))),
		keyword("required", listOf(quoted(wrapper))),
	)...)
}

// unwrapped returns the arguments that a call holds in their property. A call without it is in the client's form.
func unwrapped(call []byte) string {
	members := gjson.ParseBytes(call).Map()
	if arguments := members[wrapper]; len(members) == 1 && arguments.IsObject() {
		return arguments.Raw
	}
	return string(call)
}
