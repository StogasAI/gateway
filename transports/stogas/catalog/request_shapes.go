package catalog

import (
	"bytes"
	"cmp"
	"encoding/json"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// shape lists the names that one place of a request may hold. No provider gets a name that no shape lists,
// because it could charge for it or keep data that nobody decided on. The request goes on without the name,
// and its record says so (unknownFields). A shape says nothing about values. What they may be, which of them a
// request needs and what a model does with them is for the provider to say, in its own error.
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
	// unknown is set where the request goes on without a name that no shape lists. The pass refuses such a
	// name where unknown is nil, and inside a permission (permission).
	unknown    *bool
	permission bool
}

// permission is a place that says what a request allows others to do for it, such as a tool that its provider
// runs. A name that no shape lists could be a limit there, and the request would go on without it, so it is
// refused.
type permission struct{ shape }

func (s permission) misfit(raw json.RawMessage, pass pass) *misfit {
	pass.permission = true
	return s.shape.misfit(raw, pass)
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
}

type misfitProblem uint8

const (
	unknownName misfitProblem = iota
	missingTag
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

// quoted lists the supported values, each in quotes.
func (m *misfit) quoted() string {
	return "'" + strings.Join(m.supported, "', '") + "'"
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
	return &misfit{problem: otherKind, value: expected}
}

// oneOf is a text that is one of the values that the gateway itself gives a meaning, or that name more fields
// of a reply.
type oneOf []string

func (s oneOf) misfit(raw json.RawMessage, _ pass) *misfit {
	value, text := rawjson.String(raw)
	switch {
	case !text:
		return &misfit{problem: otherKind, value: "a valid string"}
	case !slices.Contains(s, value):
		return &misfit{problem: unknownTag, value: value, supported: s}
	}
	return nil
}

// returnedReasoning is encrypted reasoning that a reply gave the client. The gateway alone can tell that it was
// altered on the way back, and no provider would get it.
type returnedReasoning struct{}

func (returnedReasoning) misfit(raw json.RawMessage, _ pass) *misfit {
	if content, _ := rawjson.String(raw); intactReasoning(content) {
		return nil
	}
	return &misfit{problem: alteredValue}
}

// refusedShape is a field that an interface names only to refuse it: a control that the gateway does not offer,
// or another interface's name for one that it does. Its message says what to use instead, and without one the field
// reads as unknown. A value that asks for nothing passes, because SDKs send fields with their defaults, and the
// request goes on without it (dropNoOpCompatibilityFields).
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
	if f.message == "" {
		return &misfit{problem: unknownName}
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
		return anotherKind(pass.kinds, "")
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
	// A step without a name is an index.
	step := misfitStep{name: cmp.Or(name, `""`)}
	member, known := f[name]
	switch {
	case known:
		return member.misfit(value, pass).in(step)
	case f == nil:
		return nil
	case pass.unknown != nil && !pass.permission && plainName(name):
		*pass.unknown = true
		return nil
	}
	return (&misfit{problem: unknownName}).in(step)
}

// decoded checks an object whose members are apart already, in the order of their names, so that the same
// request always gets the same refusal.
func (f fields) decoded(members map[string]json.RawMessage, pass pass) *misfit {
	for _, name := range slices.Sorted(maps.Keys(members)) {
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
		return anotherKind(pass.kinds, "a valid array")
	}
	for index, item := range rawjson.Items(raw) {
		found := s.item.misfit(item, pass)
		if rawJSONNull(item) {
			// The typed decoding would make an empty element of it.
			found = &misfit{problem: otherKind}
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
	return s.object.misfit(raw, pass)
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
	return s.object.misfit(raw, pass)
}

// mapShape is an object whose names the client chooses, such as the tools of an MCP server.
type mapShape struct{ value shape }

func (s mapShape) misfit(raw json.RawMessage, pass pass) *misfit {
	if rawjson.Kind(raw) != '{' {
		return anotherKind(pass.kinds, "an object")
	}
	for name, value := range rawjson.Fields(raw) {
		if rawJSONNull(value) {
			continue
		}
		if found := s.value.misfit(value, pass); found != nil {
			return found.in(misfitStep{name: name})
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
	// open is the shape of an object with any other tag, which is refused where open is empty.
	open fields
	// untagged names the shape of an object without the tag, or is empty where the tag is required.
	untagged string
	// plain marks an object that Anthropic's errors name without its tag (misfitStep.tag).
	plain bool
	// ownTools are the tags of the tools that the client runs itself and of those that search the request's own
	// tools, which allow nobody anything (permission).
	ownTools []string
	// dated holds the shape of Claude's web tools, whose tag names their version after a prefix such as
	// web_search_. A version that this build does not know goes on with a customer's own credential
	// (hostedToolUse.newVersions).
	dated map[string]fields
}

func (s taggedShape) misfit(raw json.RawMessage, pass pass) *misfit {
	name, object, found := s.choose(raw, pass)
	if object == nil {
		return found
	}
	pass.permission = pass.permission && !slices.Contains(s.ownTools, name)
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
			return "", nil, anotherKind(pass.kinds, "")
		}
		return "", nil, anotherKind(pass.kinds, "an object")
	}
	name, tagged := s.untagged, false
	for member, value := range rawjson.Fields(raw) {
		if member != s.tag || rawJSONNull(value) {
			continue
		}
		var text bool
		if name, text = rawjson.String(value); !text {
			if !pass.kinds {
				return "", nil, nil
			}
			name = strings.TrimSpace(string(value))
		}
		tagged = true
	}
	if !tagged && name == "" {
		return "", nil, (&misfit{problem: missingTag}).in(misfitStep{name: s.tag})
	}
	object, known := s.shapes[name]
	if date := ClaudeWebToolDate(name); !known && date != "" {
		object, known = s.dated[strings.TrimSuffix(name, date)]
	}
	switch {
	case known:
		return name, object, nil
	case s.open == nil:
		return "", nil, (&misfit{problem: unknownTag, value: name, tagged: s, supported: slices.Sorted(maps.Keys(s.shapes))}).in(misfitStep{name: s.tag})
	}
	return name, s.open, nil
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
	return listShape{s.taggedShape}.misfit(raw, pass)
}

func anotherKind(kinds bool, expected string) *misfit {
	if !kinds {
		return nil
	}
	return &misfit{problem: otherKind, value: expected}
}
