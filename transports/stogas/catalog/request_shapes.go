package catalog

import (
	"bytes"
	"encoding/json"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// shape lists the names that one place of a request may hold. A request goes on without a name that no shape lists,
// unless it stands in a tool that the client's own provider account runs (unvetted). A shape says nothing about values.
// What they may be, which of them a request needs and what a model does with them is for the provider to say, in its
// own error.
type shape interface {
	// misfit returns the first place where a value differs from the shape, or nil. A member that is null is
	// not set.
	misfit(raw json.RawMessage, pass pass) *misfit
}

// pass is how a request is held to its shape.
type pass struct {
	// kinds also holds objects and lists to their JSON kind. Without it, a value of another kind passes: it
	// holds no name, and the typed decoding names it.
	kinds bool
	// rewrite is set where the request holds something that it goes on without, or that core has no type for.
	rewrite *bool
	// tool says that the value is part of a tool. native goes over the words that only the provider whose interface
	// this is may know (misfit.native), and tools over those of them that stand in a tool.
	tool, native, tools bool
}

// strange is the misfit of a word that no shape lists.
func (p pass) strange(found *misfit, native bool) *misfit {
	found.native, found.tool, found.value = native || p.tool, p.tool, shortened(found.value)
	if found.native && p.native || found.tool && p.tools {
		return nil
	}
	return found
}

// another is the misfit of an object or a list whose place holds a value of another kind.
func (p pass) another(there json.RawMessage, wanted shape, expected string) *misfit {
	if !p.kinds {
		return nil
	}
	return ofKind(there, wanted, expected)
}

// misfit is a place where a request differs from its shape. Each interface writes it in the words of its own
// API.
type misfit struct {
	problem misfitProblem
	// path leads to the place, from the innermost step out.
	path []misfitStep
	// value is the tag that none of the shapes of tagged has, the message of a refused field, or the kind of
	// value that belongs there, which is empty for an object of one shape.
	value  string
	tagged taggedShape
	// supported are the values of which none is there.
	supported []string
	// there is the value of another kind, a tag's too, and wanted the shape that belongs in its place.
	there  json.RawMessage
	wanted shape
	// native says that the provider whose interface the request uses may know the word: any word of a tool, which
	// tool says it is, the type of an item, a block or a chosen tool, and a field to include in the reply.
	native, tool bool
}

// inPrompt reports whether a word stands in the request's conversation, outside the tools that it brings.
func (m *misfit) inPrompt() bool { return !m.tool && isPrompt(m.path[len(m.path)-1].name) }

type misfitProblem uint8

const (
	missingTag misfitProblem = iota
	unknownTag
	otherKind
	refusedName
	alteredValue
)

// misfitStep is a member's name, an element's index where name is empty, or the tag that chose an object's
// shape.
type misfitStep struct {
	name  string
	index int
	tag   bool
}

// in adds the step that leads to a misfit's place from outside.
func (m *misfit) in(step misfitStep) *misfit {
	if m != nil {
		m.path = append(m.path, step)
	}
	return m
}

// ofKind is a value of another kind than the one that belongs in its place, which expected names in the words of
// Anthropic's API.
func ofKind(there json.RawMessage, wanted shape, expected string) *misfit {
	return &misfit{problem: otherKind, value: expected, there: there, wanted: wanted}
}

// or names what else may stand in the place of a value that is of none of its kinds.
func (m *misfit) or(wanted shape) *misfit {
	if m != nil && m.problem == otherKind && len(m.path) == 0 {
		m.wanted = wanted
	}
	return m
}

// types are the types of the values that belong in the place of one of another kind.
func (m *misfit) types() []string {
	return typesTaken(func(sample json.RawMessage) bool {
		rewrite := false
		found := m.wanted.misfit(sample, pass{kinds: true, native: true, rewrite: &rewrite})
		return found == nil || found.problem != otherKind || len(found.path) > 0
	})
}

// valueShape is a value that holds no names of the gateway's: a scalar, a list of texts, or JSON that goes
// on as it is, such as a tool's schema (anyValue).
type valueShape uint8

const (
	anyValue valueShape = iota
	stringValue
	integerValue
	numberValue
	boolValue
	objectValue
	stringValues
)

func (s valueShape) misfit(raw json.RawMessage, _ pass) *misfit {
	expected := ""
	switch s {
	case stringValue:
		if _, ok := rawjson.String(raw); !ok {
			expected = "a valid string"
		}
	case integerValue:
		if _, ok := rawInteger(raw); ok {
			break
		}
		switch rawIntegerBeyondRange(raw) {
		case 1:
			expected = "less than or equal to " + strconv.Itoa(math.MaxInt)
		case -1:
			expected = "greater than or equal to " + strconv.Itoa(math.MinInt)
		default:
			expected = "a valid integer"
		}
	case numberValue:
		if sonic.Unmarshal(raw, new(float64)) != nil {
			expected = "a valid number"
		}
	case boolValue:
		if sonic.Unmarshal(raw, new(bool)) != nil {
			expected = "a valid boolean"
		}
	case objectValue:
		if rawjson.Kind(raw) != '{' {
			expected = "a valid dictionary"
		}
	case stringValues:
		return listShape{stringValue}.misfit(raw, pass{kinds: true})
	}
	if expected == "" {
		return nil
	}
	return ofKind(raw, s, expected)
}

// orTexts is a single value, or a list of texts.
type orTexts struct{ single valueShape }

func (s orTexts) misfit(raw json.RawMessage, pass pass) *misfit {
	if rawjson.Kind(raw) == '[' {
		return stringValues.misfit(raw, pass)
	}
	return s.single.misfit(raw, pass).or(s)
}

// oneOf is a text that is one of the values that the gateway itself gives a meaning, or that name more fields
// of a reply.
type oneOf []string

func (s oneOf) misfit(raw json.RawMessage, pass pass) *misfit { return s.find(raw, pass, false) }

func (s oneOf) find(raw json.RawMessage, pass pass, native bool) *misfit {
	value, text := rawjson.String(raw)
	switch {
	case !text:
		return ofKind(raw, s, "a valid string")
	case !slices.Contains(s, value):
		return pass.strange(&misfit{problem: unknownTag, value: value, supported: s}, native)
	}
	return nil
}

// nativeWords is a text like oneOf's, of which the provider whose interface the request uses may know more.
type nativeWords struct{ oneOf }

func (s nativeWords) misfit(raw json.RawMessage, pass pass) *misfit { return s.find(raw, pass, true) }

// returned is a text that a reply gave the client. It reports whether the text came back as it was, because the gateway
// alone can tell, and no provider would get an altered one.
type returned func(text string) (intact bool)

func (intact returned) misfit(raw json.RawMessage, _ pass) *misfit {
	if text, _ := rawjson.String(raw); intact(text) {
		return nil
	}
	return &misfit{problem: alteredValue}
}

// refusedShape is a field that an interface names only to refuse it: a control that the gateway does not offer,
// or another interface's name for one that it does. Its message says what to use instead. A value that asks for
// nothing passes, because SDKs send fields with their defaults, and the request goes on without it
// (checkRequestFields).
type refusedShape struct {
	message string
	// harmless is one more value that asks for nothing.
	harmless string
}

func (f refusedShape) misfit(raw json.RawMessage, _ pass) *misfit {
	var value bytes.Buffer
	if json.Compact(&value, raw) == nil && slices.Contains([]string{"false", `""`, "[]", f.harmless}, value.String()) {
		return nil
	}
	return &misfit{problem: refusedName, value: f.message}
}

// exact holds the objects and the lists of a shape to their JSON kind, where core would drop another kind without a
// word.
type exact struct{ shape }

func (s exact) misfit(raw json.RawMessage, pass pass) *misfit {
	pass.kinds = true
	return s.shape.misfit(raw, pass)
}

// fields is an object that holds only these names.
type fields map[string]shape

// leaves is an object whose names hold values without names of their own.
func leaves(names ...string) fields { return each(anyValue, names...) }

// each is an object whose names all hold values of one shape.
func each(value shape, names ...string) fields {
	object := make(fields, len(names))
	for _, name := range names {
		object[name] = value
	}
	return object
}

// and returns the object with more names.
func (f fields) and(more ...fields) fields {
	joined := maps.Clone(f)
	for _, each := range more {
		maps.Copy(joined, each)
	}
	return joined
}

// anyFields is an object of which the gateway reads some members and leaves out the others.
var anyFields fields

func (f fields) misfit(raw json.RawMessage, pass pass) *misfit {
	if rawjson.Kind(raw) != '{' {
		return pass.another(raw, f, "")
	}
	for name, value := range rawjson.Fields(raw) {
		if found := f.member(name, value, pass); found != nil {
			return found
		}
	}
	return nil
}

func (f fields) member(name string, value json.RawMessage, pass pass) *misfit {
	if rawJSONNull(value) {
		return nil
	}
	member, known := f[name]
	switch {
	case known:
		return member.misfit(value, pass).in(misfitStep{name: name})
	case f != nil:
		*pass.rewrite = true
	}
	return nil
}

// decoded checks a request, whose members are apart already: its conversation, and then its other fields in the order
// of their names, so that the same request always gets the same refusal.
func (f fields) decoded(members map[string]json.RawMessage, pass pass) *misfit {
	promptFirst := func(a, b string) int {
		if prompt := isPrompt(a); prompt != isPrompt(b) {
			if prompt {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	}
	for _, name := range slices.SortedFunc(maps.Keys(members), promptFirst) {
		if found := f.member(name, members[name], pass); found != nil {
			return found
		}
	}
	return nil
}

// listShape is a list whose elements have one shape.
type listShape struct{ item shape }

func (s listShape) misfit(raw json.RawMessage, pass pass) *misfit {
	if rawjson.Kind(raw) != '[' {
		return pass.another(raw, s, "a valid array")
	}
	for index, item := range rawjson.Items(raw) {
		found := s.item.misfit(item, pass)
		if rawJSONNull(item) {
			// The typed decoding would make an empty element of it.
			found = ofKind(item, s.item, "")
		}
		if found != nil {
			return found.in(misfitStep{index: index})
		}
	}
	return nil
}

// eitherShape is a value that is a list for one provider and an object for another.
type eitherShape struct {
	list   listShape
	object fields
}

func (s eitherShape) misfit(raw json.RawMessage, pass pass) *misfit {
	if rawjson.Kind(raw) == '[' {
		return s.list.misfit(raw, pass)
	}
	return s.object.misfit(raw, pass).or(s)
}

// textOrObject is a text, any where words is empty, or an object.
type textOrObject struct {
	words  oneOf
	object shape
}

func (s textOrObject) misfit(raw json.RawMessage, pass pass) *misfit {
	switch text := rawjson.Kind(raw) == '"'; {
	case text && s.words == nil:
		return nil
	case text:
		return s.words.misfit(raw, pass)
	}
	return s.object.misfit(raw, pass).or(s)
}

// mapShape is an object whose names the client chooses, such as the tools of an MCP server.
type mapShape struct{ value shape }

func (s mapShape) misfit(raw json.RawMessage, pass pass) *misfit {
	if rawjson.Kind(raw) != '{' {
		return pass.another(raw, s, "an object")
	}
	for name, value := range rawjson.Fields(raw) {
		if rawJSONNull(value) {
			continue
		}
		if found := s.value.misfit(value, pass); found != nil {
			return found.in(misfitStep{name: shortened(name)})
		}
	}
	return nil
}

// taggedShape is an object whose member tag, its type or role, names its shape.
type taggedShape struct {
	tag    string
	shapes map[string]fields
	// needs names the members, as paths, without which an object of a tag has no meaning: the name of a tool,
	// by which policies, records and the calls of a reply know it, that of the tool that a choice forces, the
	// schema of a format, or the call that a result answers. Core or the provider would answer as if the client
	// had left the object out.
	needs map[string][]string
	// open is the shape of an object with any other tag.
	open fields
	// native says how an object with another tag goes on where the provider whose interface the request uses may
	// know it. Without either, such an object is refused.
	native nativeForm
	// named lists the names of the objects of a tag that have names of their own, such as Claude's tools in a
	// server_tool_use. Another name is another tag.
	named map[string]oneOf
	// untyped are the tags whose objects core has no type for (nativeBlock).
	untyped []string
	// untagged names the shape of an object without the tag, or is empty where the tag is required.
	untagged string
	// plain marks an object that Anthropic's errors name without its tag (misfitStep.tag).
	plain bool
	// priced marks an object whose words the catalog prices. Another one could cost more, so none goes on, not even
	// in a tool.
	priced bool
}

// nativeForm is how an object with a tag that no shape lists goes to the provider whose interface the request uses.
type nativeForm uint8

const (
	// notNative refuses the object.
	notNative nativeForm = iota
	// nativeItem leaves it as it is, because core keeps the bytes of an item, and only the type of a chosen tool.
	nativeItem
	// nativeBlock puts it into the as_written of a block, which core writes as the client did.
	nativeBlock
)

func (s taggedShape) misfit(raw json.RawMessage, pass pass) *misfit {
	if s.priced {
		pass.kinds, pass.tool = true, false
	}
	name, object, found := s.choose(raw, pass)
	if slices.Contains(s.untyped, name) {
		*pass.rewrite = true
	}
	if object == nil {
		return found
	}
	found = object.misfit(raw, pass)
	for _, path := range s.needs[name] {
		if found == nil {
			found = lacks(raw, path)
		}
	}
	if !s.plain {
		found = found.in(misfitStep{name: name, tag: true})
	}
	return found
}

// choose returns the tag of an object and the shape that it names. An object without a shape is a misfit, holds no
// names of the gateway's, or has a tag of another kind, which the typed decoding names.
func (s taggedShape) choose(raw json.RawMessage, pass pass) (string, fields, *misfit) {
	if rawjson.Kind(raw) != '{' {
		if s.plain {
			return "", nil, pass.another(raw, s, "")
		}
		return "", nil, pass.another(raw, s, "an object")
	}
	name, own, tagged := s.untagged, "", false
	var other json.RawMessage // A tag that is no text.
	for member, value := range rawjson.Fields(raw) {
		if member == "name" {
			own, _ = rawjson.String(value)
		}
		if member != s.tag || rawJSONNull(value) {
			continue
		}
		var text bool
		if name, text = rawjson.String(value); !text {
			if !pass.kinds {
				return "", nil, nil
			}
			name, other = strings.TrimSpace(string(value)), value
		}
		tagged = true
	}
	if !tagged && name == "" {
		return "", nil, (&misfit{problem: missingTag}).in(misfitStep{name: s.tag})
	}
	object, known := s.shapes[name]
	names, supported, step := s.named[name], slices.Collect(maps.Keys(s.shapes)), s.tag
	if known && names != nil && own != "" && !slices.Contains(names, own) {
		known, name, supported, step = false, own, names, "name"
	}
	switch {
	case known:
		return name, object, nil
	case s.open == nil:
		return "", nil, pass.strange(&misfit{problem: unknownTag, value: name, there: other, tagged: s, supported: slices.Sorted(slices.Values(supported))}, s.native != notNative).in(misfitStep{name: step})
	}
	return name, s.open, nil
}

// toolShape is a tool. Any word in it may be one that the provider whose interface the request uses knows.
type toolShape struct{ taggedShape }

func (s toolShape) misfit(raw json.RawMessage, pass pass) *misfit {
	pass.tool = true
	return s.taggedShape.misfit(raw, pass)
}

// lacks returns the first step of a path of members that an object does not have. The typed decoding names a
// value that is no object.
func lacks(raw json.RawMessage, path string) *misfit {
	first, rest, _ := strings.Cut(path, ".")
	if first == "" || rawjson.Kind(raw) != '{' {
		return nil
	}
	for name, value := range rawjson.Fields(raw) {
		if name == first && !rawJSONNullOrEmptyArray(value) && string(value) != `""` {
			return lacks(value, rest).in(misfitStep{name: name})
		}
	}
	return (&misfit{problem: missingTag}).in(misfitStep{name: first})
}

// contentShape is a text or a list of tagged objects, or a single one of them where single says so.
type contentShape struct {
	taggedShape
	text, single bool
}

func (s contentShape) misfit(raw json.RawMessage, pass pass) *misfit {
	switch kind := rawjson.Kind(raw); {
	case s.text && kind == '"':
		return nil
	case s.single && kind == '{':
		return s.taggedShape.misfit(raw, pass)
	}
	return listShape{s.taggedShape}.misfit(raw, pass).or(s)
}
