package schemaforms

import (
	"slices"
	"strconv"
	"strings"

	"github.com/tidwall/gjson"
)

// A node is a value in a schema. One that the client wrote keeps its exact text. One that the writer made
// holds other nodes and no text, so that nothing is copied before the whole schema is written out.
type node struct {
	text    string
	kind    byte             // '{' for an object, '[' for a list and 0 for any other value.
	members object           // Of an object, in their order.
	items   []*node          // Of a list.
	refers  bool             // Whether it holds a reference.
	names   map[string]*node // Its members or its items by name, once a reference has led here.
}

func parse(value gjson.Result) *node {
	n, _ := read(value.Raw)
	return n
}

// read returns the value at the start of a text of JSON, and what stands behind it. It reads each byte once, where
// gjson's ForEach reads what is nested once for each level.
func read(text string) (n *node, rest string) {
	const between = " \t\r\n,:"
	text = strings.TrimLeft(text, between)
	first := gjson.Parse(text)
	switch {
	case first.IsObject():
		var members object
		for rest = strings.TrimLeft(text[1:], between); rest != "" && rest[0] != '}'; rest = strings.TrimLeft(rest, between) {
			name := gjson.Parse(rest)
			var value *node
			value, rest = read(rest[len(name.Raw):])
			members = append(members, member{name.Str, name.Raw, value})
		}
		n = objectOf(members...)
	case first.IsArray():
		var items []*node
		for rest = strings.TrimLeft(text[1:], between); rest != "" && rest[0] != ']'; rest = strings.TrimLeft(rest, between) {
			var item *node
			item, rest = read(rest)
			items = append(items, item)
		}
		n = listOf(items...)
	default:
		return &node{text: first.Raw}, text[len(first.Raw):]
	}
	if rest != "" {
		rest = rest[1:] // The closing bracket.
	}
	n.text = text[:len(text)-len(rest)]
	return n, rest
}

func objectOf(members ...member) *node {
	return &node{kind: '{', members: members, refers: slices.ContainsFunc(members, func(member member) bool {
		return member.name == "$ref" || member.value.refers
	})}
}

func listOf(items ...*node) *node {
	return &node{kind: '[', items: items, refers: slices.ContainsFunc(items, func(item *node) bool { return item.refers })}
}

// quoted returns the node of a text.
func quoted(value string) *node { return &node{text: string(gjson.AppendJSONString(nil, value))} }

// anyValue returns the schema that every value matches, and noValue the one that none does.
func anyValue() *node { return &node{text: "{}", kind: '{'} }
func noValue() *node  { return &node{text: "false"} }

func (n *node) isObject() bool { return n != nil && n.kind == '{' }
func (n *node) isList() bool   { return n != nil && n.kind == '[' }
func (n *node) isText() bool   { return n != nil && strings.HasPrefix(n.text, `"`) }

// allows reports whether a value can match a schema. None matches false, or {"not":{}}, which Zod writes for a value
// that is missing.
func (n *node) allows() bool {
	excluded := n.members.get("not")
	return n.text != "false" && (excluded == nil || excluded.text != "true" && !(excluded.isObject() && len(excluded.members) == 0))
}

// value returns what a node other than an object or a list holds.
func (n *node) value() gjson.Result {
	if n == nil {
		return gjson.Result{}
	}
	return gjson.Parse(n.text)
}

// all returns the items of a list, of which no other node has any.
func (n *node) all() []*node {
	if n == nil {
		return nil
	}
	return n.items
}

// at returns the member or the item of a name, or nil without it.
func (n *node) at(name string) *node {
	if n == nil {
		return nil
	}
	if n.names == nil {
		n.names = make(map[string]*node, len(n.members)+len(n.items))
		for _, member := range n.members {
			n.names[member.name] = member.value
		}
		for index, item := range n.items {
			n.names[strconv.Itoa(index)] = item
		}
	}
	return n.names[name]
}

// each returns a list or an object of schemas with what write makes of each.
func (n *node) each(write func(*node) *node) *node {
	members, items := slices.Clone(n.members), slices.Clone(n.items)
	for index := range members {
		members[index].value = write(members[index].value)
	}
	for index := range items {
		items[index] = write(items[index])
	}
	switch {
	case slices.Equal(members, n.members) && slices.Equal(items, n.items):
		return n
	case n.isList():
		return listOf(items...)
	}
	return objectOf(members...)
}

// within returns the members of a schema for Gemini with what write makes of each schema in them.
func (n *node) within(write func(*node) *node) object {
	next := slices.Clone(n.members)
	for index := range next {
		switch member := &next[index]; member.name {
		case "additionalProperties", "items":
			member.value = write(member.value)
		case "$defs", "definitions", "anyOf", "oneOf", "prefixItems", "properties":
			member.value = member.value.each(write)
		}
	}
	return next
}

// append writes the node after a text.
func (n *node) append(text []byte) []byte {
	if n.text != "" {
		return append(text, n.text...)
	}
	text = append(text, n.kind)
	for index, member := range n.members {
		if index > 0 {
			text = append(text, ',')
		}
		text = member.value.append(append(append(text, member.key...), ':'))
	}
	for index, item := range n.items {
		if index > 0 {
			text = append(text, ',')
		}
		text = item.append(text)
	}
	// The closing brackets stand two places behind the opening ones in ASCII.
	return append(text, n.kind+2)
}

// An object holds the members of a schema in their order.
type object []member

// A member has a name and the exact text of it.
type member struct {
	name, key string
	value     *node
}

// keyword returns a member with one of JSON Schema's own names.
func keyword(name string, value *node) member { return member{name, `"` + name + `"`, value} }

func (o object) index(name string) int {
	return slices.IndexFunc(o, func(member member) bool { return member.name == name })
}

// get returns the value of a member, or nil without it.
func (o object) get(name string) *node {
	if index := o.index(name); index >= 0 {
		return o[index].value
	}
	return nil
}

// set writes a keyword in its place, or at the end.
func (o *object) set(name string, value *node) {
	if index := o.index(name); index >= 0 {
		(*o)[index].value = value
	} else {
		*o = append(*o, keyword(name, value))
	}
}

func (o *object) drop(name string) {
	*o = slices.DeleteFunc(*o, func(member member) bool { return member.name == name })
}
