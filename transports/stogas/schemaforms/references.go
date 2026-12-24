package schemaforms

import (
	"net/url"
	"slices"
	"strings"
)

// isPath reports whether a member is a reference by the path of a schema, and not by an address or an anchor.
func (m member) isPath() bool {
	if m.name != "$ref" {
		return false
	}
	reference := m.value.value().Str
	return reference == "#" || strings.HasPrefix(reference, "#/")
}

// hasOwnReferences reports whether a schema has an address of its own, from which the references in it start.
func (n *node) hasOwnReferences() bool {
	return n.refers && n.members.get("$id").isText()
}

// follow returns the schema that a reference leads to by its path, or nil without one, and the text of the
// path with the names that the keywords of a tuple and numbered properties get.
func (w *writer) follow(reference member) (*node, string) {
	if !reference.isPath() {
		return nil, ""
	}
	names := strings.Split(reference.value.value().Str, "/")
	target, path := w.root, reference.value.text
	for index, name := range names[1:] {
		if unescaped, err := url.PathUnescape(name); err == nil {
			name = unescaped
		}
		name = strings.ReplaceAll(strings.ReplaceAll(name, "~1", "/"), "~0", "~")
		if (name == "items" || name == "additionalItems") && target.at("items").isList() {
			names[index+1] = map[string]string{"items": "prefixItems", "additionalItems": "items"}[name]
			path = quoted(strings.Join(names, "/")).text
		}
		if number := w.numbers[target][name]; number != "" {
			names[index+1] = number + names[index+1]
			path = quoted(strings.Join(names, "/")).text
		}
		target = target.at(name)
	}
	if !target.isObject() {
		return nil, ""
	}
	return target, path
}

// references returns the references by path that start at a schema.
func references(root *node) (all []member) {
	var search func(*node)
	search = func(n *node) {
		if !n.refers || n != root && n.hasOwnReferences() {
			return
		}
		for _, member := range n.members {
			if member.isPath() {
				all = append(all, member)
			}
			search(member.value)
		}
		for _, item := range n.items {
			search(item)
		}
	}
	search(root)
	return all
}

// keepsReferences reports whether each reference leads in the new schema to what stands for its old target.
func (w *writer) keepsReferences(next *node) bool {
	after := writer{root: next}
	for _, reference := range references(w.root) {
		target, path := w.follow(reference)
		if place, _ := after.follow(keyword("$ref", &node{text: path})); place != target && w.places[place] != target {
			return false
		}
	}
	return true
}

// An end is a keyword that a schema changes to end a loop of references.
type end struct {
	schema  *node
	keyword string
}

// maxDepth is how many references are followed one behind the other. A chain of a million would overflow the stack,
// which ends the whole process. maxSearches is how often endLoops looks for more loops.
const maxDepth, maxSearches = 256, 8

// endLoops finds the loops of references that Google refuses, and what ends each. For Google a loop ends at an
// optional property, at an object whose own type allows null, and in a list that can be empty, but not in a
// map or at a choice with null. So the map takes any value, the list any length and the object null, which is
// what most such schemas say elsewhere: a map of a JSON value, a list whose last node is null.
func (w *writer) endLoops() {
	starts := references(w.root)
	w.ends = map[end]bool{}
	// What ends one loop can lead past another.
	for range maxSearches {
		var trail []end
		found, open, known := len(w.ends), map[*node]int{}, map[*node]bool{}
		var search func(*node)
		enter := func(through end, inside *node) {
			if !w.ends[through] {
				trail = append(trail, through)
				search(inside)
				trail = trail[:len(trail)-1]
			}
		}
		follow := func(reference member) {
			target, _ := w.follow(reference)
			if from, loops := open[target]; loops && from < len(trail) {
				w.ends[trail[len(trail)-1]] = true
			} else if target != nil && !loops && len(open) < maxDepth {
				open[target] = len(trail)
				search(target)
				delete(open, target)
			}
		}
		search = func(schema *node) {
			if known[schema] || schema != w.root && schema.hasOwnReferences() {
				return
			}
			for _, member := range schema.members {
				switch member.name {
				case "$ref":
					follow(member)
				case "allOf", "anyOf", "oneOf", "prefixItems":
					for _, inside := range member.value.all() {
						search(inside)
					}
				case "additionalProperties":
					enter(end{schema, member.name}, member.value)
				case "patternProperties":
					for _, property := range member.value.members {
						enter(end{schema, member.name}, property.value)
					}
				case "items":
					enter(end{schema, "minItems"}, member.value)
				case "properties":
					if slices.Contains(typeNames(schema.members.get("type")), "null") || schema.members.get("nullable").value().Bool() {
						continue
					}
					required := map[string]bool{}
					for _, name := range schema.members.get("required").all() {
						required[name.value().Str] = true
					}
					for _, property := range member.value.members {
						if required[property.name] {
							enter(end{schema, "type"}, property.value)
						}
					}
				}
			}
			known[schema] = true
		}
		for _, reference := range starts {
			follow(reference)
		}
		if len(w.ends) == found {
			break
		}
	}
}

// taken returns a schema's members, for Gemini with an end to its loops and without a path that leads nowhere,
// which Google refuses and which says nothing to OpenAI and Anthropic.
func (w *writer) taken(schema *node) object {
	next := slices.Clone(schema.members)
	if !w.gemini {
		return next
	}
	for _, name := range []string{"additionalProperties", "patternProperties", "minItems"} {
		if w.ends[end{schema, name}] {
			next.drop(name)
		}
	}
	if w.ends[end{schema, "type"}] {
		types := typeNames(next.get("type"))
		if len(types) == 0 {
			types = []string{"object"}
		}
		next.set("type", typeOf(append(types, "null")))
	}
	return slices.DeleteFunc(next, func(member member) bool {
		target, _ := w.follow(member)
		return target == nil && member.isPath()
	})
}

var jsonTypes = []string{"string", "number", "integer", "boolean", "object", "array", "null"}

// typeNames returns the types that a schema names.
func typeNames(value *node) (names []string) {
	add := func(one *node) {
		if name := one.value().Str; slices.Contains(jsonTypes, name) {
			names = append(names, name)
		}
	}
	if value.isList() {
		for _, one := range value.items {
			add(one)
		}
	} else {
		add(value)
	}
	return names
}

func typeOf(names []string) *node {
	if len(names) == 1 {
		return quoted(names[0])
	}
	var types []*node
	for _, name := range names {
		types = append(types, quoted(name))
	}
	return listOf(types...)
}
