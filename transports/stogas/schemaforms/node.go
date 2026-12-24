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
	names   map[string]*node // Both by name, once a reference has led here.
}

func parse(value gjson.Result) *node {
	n := &node{text: value.Raw}
	switch {
	case value.IsObject():
		n.kind = '{'
		value.ForEach(func(key, inside gjson.Result) bool {
			n.members = append(n.members, member{key.Str, key.Raw, parse(inside)})
			return true
		})
	case value.IsArray():
		n.kind = '['
		value.ForEach(func(_, inside gjson.Result) bool {
			n.items = append(n.items, parse(inside))
			return true
		})
	}
	return n
}

func objectOf(members ...member) *node { return &node{kind: '{', members: members} }

func listOf(items ...*node) *node { return &node{kind: '[', items: items} }

// quoted returns the node of a text.
func quoted(value string) *node { return &node{text: string(gjson.AppendJSONString(nil, value))} }

// anyValue returns the schema that every value matches, and noValue the one that none does.
func anyValue() *node { return &node{text: "{}", kind: '{'} }
func noValue() *node  { return &node{text: "false"} }

func (n *node) isObject() bool { return n != nil && n.kind == '{' }
func (n *node) isList() bool   { return n != nil && n.kind == '[' }
func (n *node) isText() bool   { return n != nil && strings.HasPrefix(n.text, `"`) }

// allows reports whether a value can match a schema, of which false allows none.
func (n *node) allows() bool { return n.text != "false" }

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
	next := &node{kind: n.kind}
	for _, member := range n.members {
		member.value = write(member.value)
		next.members = append(next.members, member)
	}
	for _, item := range n.items {
		next.items = append(next.items, write(item))
	}
	if slices.Equal(next.members, n.members) && slices.Equal(next.items, n.items) {
		return n
	}
	return next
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
