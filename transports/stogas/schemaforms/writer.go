package schemaforms

import (
	"slices"
	"strings"
)

// A writer writes one schema of a request, with the schemas in it, in the forms that a provider reads, and
// leaves every other byte.
type writer struct {
	root      *node           // The schema as the client wrote it, which its references point into.
	arguments bool            // Whether it is the schema of a function's arguments.
	gemini    bool            // Whether to write what Google ignores in keywords that Gemini reads.
	ends      map[end]bool    // Where to end the loops that Google refuses.
	room      int             // How many bytes the writer may still copy.
	merges    bool            // Whether it may merge schemas, whose parts then stand elsewhere.
	places    map[*node]*node // What the client wrote in the place of each schema that the writer made.
}

// write returns the whole schema. One that would grow too much, or that would lose what a reference leads to,
// it writes again without merging anything.
func (w *writer) write() *node {
	if w.gemini {
		w.endLoops()
	}
	if room := w.room; w.merges {
		if next, _ := w.schema(w.root, true); w.merges && w.keepsReferences(next) {
			return next
		}
		w.room, w.merges = room, false
	}
	next, _ := w.schema(w.root, true)
	return next
}

// schema returns what a schema becomes, and whether the writer still finds a value that can match it. One that
// none can keeps its form. whole reports that the provider reads the schema as all that describes a value, and
// so holds what it requires against what it declares. A schema that only narrows another one, as a member of
// allOf does, or of a choice beside properties, can name the properties of that one (capture
// google-ai-studio/count-tokens-schemas).
func (w *writer) schema(n *node, whole bool) (*node, bool) {
	if !n.isObject() {
		return n, n.allows()
	}
	if n != w.root && n.hasOwnReferences() {
		inner := writer{root: n, gemini: w.gemini, room: w.room, places: w.places}
		next := inner.write()
		w.room = inner.room
		return next, true
	}
	next, possible := w.taken(n), true
	// Google takes no choice in place of a function's arguments, and core merges one.
	if w.gemini && whole && !(w.arguments && n == w.root) {
		if own, some := w.forGemini(next); some {
			next = own
		} else {
			possible = false
		}
	}
	tuple, chooses := next.get("items").isList(), whole && next.get("properties") == nil
	for index := range next {
		member := &next[index]
		switch member.name {
		case "$id":
			// Google finds nothing below a URN.
			if w.gemini && member.value.isText() && !strings.Contains(member.value.text, "://") {
				member.value = &node{text: strings.ReplaceAll(member.value.text, ":", "/")}
			}
		case "$ref":
			if target, path := w.follow(*member); target != nil && path != member.value.text {
				member.value = &node{text: path}
			}
		case "items":
			if tuple {
				*member = keyword("prefixItems", w.schemas(member.value, whole))
			} else {
				member.value, _ = w.schema(member.value, whole)
			}
		case "additionalItems":
			if tuple {
				rest, _ := w.schema(member.value, whole)
				*member = keyword("items", rest)
			}
		case "additionalProperties":
			member.value, _ = w.schema(member.value, whole)
		case "$defs", "definitions", "prefixItems", "properties":
			member.value = w.schemas(member.value, whole)
		case "anyOf", "oneOf":
			choice, some := w.choice(member.value, chooses)
			if !some && w.merges {
				return w.unmerged(n, whole)
			}
			member.value, possible = choice, possible && some
		case "allOf", "dependentSchemas", "patternProperties":
			member.value = w.schemas(member.value, false)
		case "contains", "else", "if", "not", "propertyNames", "then", "unevaluatedItems", "unevaluatedProperties":
			member.value, _ = w.schema(member.value, false)
		}
	}
	if w.gemini && whole {
		w.declare(&next)
	}
	if slices.Equal(next, n.members) {
		return n, possible
	}
	made := objectOf(next...)
	w.places[made] = n
	return made, possible
}

// unmerged returns a schema that no value can match, without merging anything in it.
func (w *writer) unmerged(n *node, whole bool) (*node, bool) {
	merges := w.merges
	w.merges = false
	next, _ := w.schema(n, whole)
	w.merges = merges
	return next, false
}

// schemas returns a list or an object of schemas.
func (w *writer) schemas(all *node, whole bool) *node {
	next := &node{kind: all.kind}
	for _, member := range all.members {
		member.value, _ = w.schema(member.value, whole)
		next.members = append(next.members, member)
	}
	for _, item := range all.items {
		schema, _ := w.schema(item, whole)
		next.items = append(next.items, schema)
	}
	if slices.Equal(next.members, all.members) && slices.Equal(next.items, all.items) {
		return all
	}
	return next
}

// choice returns a choice, for Gemini without the schemas that no value matches, and whether it holds others.
func (w *writer) choice(all *node, whole bool) (*node, bool) {
	var next, some []*node
	for _, item := range all.items {
		schema, possible := w.schema(item, whole)
		next = append(next, schema)
		if possible || !w.gemini {
			some = append(some, schema)
		}
	}
	none := len(some) == 0 && len(next) > 0
	if !none {
		next = some
	}
	if slices.Equal(next, all.items) {
		return all, !none
	}
	return listOf(next...), !none
}

// declare declares each property that a schema only requires, which Google refuses. It holds what
// additionalProperties says of a property without a declaration, or any value.
func (w *writer) declare(schema *object) {
	required, properties := schema.get("required").all(), schema.get("properties")
	if properties != nil && !properties.isObject() {
		return
	}
	var declared, missing object
	if properties != nil {
		declared = properties.members
	}
	known := make(map[string]bool, len(declared))
	for _, property := range declared {
		known[property.name] = true
	}
	for _, name := range required {
		if property := name.value().Str; name.isText() && !known[property] {
			known[property] = true
			missing = append(missing, member{property, name.text, nil})
		}
	}
	if len(missing) == 0 {
		return
	}
	value := anyValue()
	// A pattern can describe a property in place of additionalProperties, and does once it is declared too.
	if additional := schema.get("additionalProperties"); additional.isObject() && schema.get("patternProperties") == nil {
		if w.copies(additional, len(missing)) {
			value = additional
		}
	}
	for index := range missing {
		missing[index].value = value
	}
	schema.set("properties", objectOf(slices.Concat(declared, missing)...))
}

// copies takes the room for a number of copies, and reports whether there is enough.
func (w *writer) copies(n *node, count int) bool {
	size := len(n.append(nil)) * count
	if size > w.room {
		return false
	}
	w.room -= size
	return true
}
