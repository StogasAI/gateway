package schemaforms

import (
	"cmp"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/tidwall/gjson"
)

// Google reads a part of JSON Schema and ignores the rest without a word: constants, exclusive bounds, allOf,
// what stands beside a reference, and a choice beside properties or a type
// (https://aistudio.google.com/docs/structured-output?generate-content=true#limitations). Gemini then writes
// a value that the client's own check refuses. Every common schema generator writes such keywords, so the
// gateway says the same in keywords that Gemini reads (capture google-cloud/generate-content-schemas).

// maxCopies is how many bytes the schemas of a request may grow by it: each branch of a choice holds what
// stood beside the choice, and a schema holds what stood behind its reference.
const maxCopies = 16 << 10

var (
	// limits are the keywords that limit a value for Gemini.
	limits = set("type", "enum", "properties", "required", "additionalProperties", "items", "prefixItems",
		"minItems", "maxItems", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "minLength", "maxLength",
		"pattern", "format")
	// notes are those that describe a value, which Gemini reads beside a choice too.
	notes = set("title", "description", "default", "nullable", "readOnly")
	// others are those that Gemini reads only in other words.
	others = set("const", "enum", "exclusiveMinimum", "exclusiveMaximum", "patternProperties", "propertyNames")
	// parts are those that hold other schemas for the same value.
	parts = set("$ref", "allOf", "anyOf", "oneOf")
)

func set(names ...string) map[string]bool {
	all := make(map[string]bool, len(names))
	for _, name := range names {
		all[name] = true
	}
	return all
}

// forGemini writes a schema in keywords that Gemini reads, and reports whether a value can match it.
func (w *writer) forGemini(schema object) (object, bool) {
	count, last := 0, 0
	limited, noted, reworded := false, false, false
	for index, member := range schema {
		switch {
		case member.name == "allOf":
			count, last = count+len(member.value.all()), index
		case parts[member.name]:
			count, last = count+1, index
		default:
			// Beside a choice, the type of an object does no harm.
			limited = limited || limits[member.name] && !(member.name == "type" && member.value.text == `"object"`)
			noted = noted || notes[member.name]
			reworded = reworded || others[member.name]
		}
	}
	switch {
	case count == 0 && !reworded:
		return schema, true
	case count == 1 && !limited && !reworded:
		// Beside a choice of one, Gemini reads the notes.
		switch part := &schema[last]; {
		case part.name == "$ref" && noted:
			*part = keyword("anyOf", listOf(objectOf(*part)))
		case part.name == "allOf" && w.merges:
			*part = keyword("anyOf", part.value)
		}
		return schema, true
	case count > 0 && !w.merges:
		return schema, true
	}
	own, choices, possible := w.gather(schema)
	if !possible {
		return nil, false
	}
	kinds, possible := own.values()
	if !possible && count > 0 {
		return nil, false
	}
	own.bounds()
	w.patterns(&own)
	w.names(&own)
	if kinds != nil {
		choices = append(choices, kinds)
	}
	return w.choose(own, choices), true
}

// gather returns what a schema says itself, through its reference and in its allOf, with each keyword once,
// and the choices in all of them. It reports whether a value can match them.
func (w *writer) gather(schema object) (own object, choices []*node, possible bool) {
	var all object
	var search func(schema object, part bool) bool
	search = func(schema object, part bool) bool {
		var inside []*node
		for _, member := range schema {
			switch member.name {
			case "$ref":
				// Only Google knows where an address or an anchor leads.
				target, _ := w.follow(member)
				if target == nil || !w.copies(target, 1) {
					w.merges = false
					return true
				}
				inside = append(inside, target)
			case "allOf":
				inside = append(inside, member.value.all()...)
			case "anyOf", "oneOf":
				// A branch that says nothing Gemini reads, as one that only excludes something, opens the choice to any value.
				if branches := member.value.all(); len(branches) > 0 && !slices.ContainsFunc(branches, saysNothing) {
					choices = append(choices, member.value)
				}
			case "const":
				if valueKind(member.value) != "" {
					member = keyword("enum", listOf(member.value))
				}
				all = append(all, member)
			default:
				// The names of a part and its definitions stay where references find them.
				if !part || !strings.HasPrefix(member.name, "$") && member.name != "definitions" {
					all = append(all, member)
				}
			}
		}
		for _, one := range inside {
			switch {
			case !one.allows():
				return false
			case one.hasOwnReferences():
				w.merges = false
				return true
			case !search(w.taken(one), true):
				return false
			}
		}
		return true
	}
	if !search(schema, false) {
		return nil, nil, false
	}
	own, possible = once(all, combined)
	return own, choices, possible
}

func saysNothing(schema *node) bool {
	return schema.text == "true" || schema.isObject() && schema.allows() && !slices.ContainsFunc(schema.members, func(member member) bool {
		return parts[member.name] || limits[member.name] || others[member.name]
	})
}

// once returns members with each name once, and what combine makes of the values that share a name. It reports
// whether combine made something of all of them.
func once(all object, combine func(name string, values []*node) *node) (own object, whole bool) {
	stated := make(map[string][]*node, len(all))
	for _, member := range all {
		if stated[member.name] == nil {
			own = append(own, member)
		}
		stated[member.name] = append(stated[member.name], member.value)
	}
	for index, member := range own {
		if values := stated[member.name]; len(values) > 1 {
			if own[index].value = combine(member.name, values); own[index].value == nil {
				return nil, false
			}
		}
	}
	return own, true
}

// combined returns the value of a keyword that says what each of its values does, or nil when no value matches
// them. Of several patterns, formats or notes Gemini reads one, which is the first.
func combined(name string, values []*node) *node {
	first := values[0]
	switch name {
	case "type":
		types := typeNames(first)
		for _, value := range values[1:] {
			types = commonTypes(types, typeNames(value))
		}
		if len(types) == 0 {
			return nil
		}
		return typeOf(types)
	case "enum":
		counts := map[string]int{}
		for index, value := range values {
			for _, one := range value.all() {
				if counts[valueName(one)] == index {
					counts[valueName(one)]++
				}
			}
		}
		allowed := slices.DeleteFunc(slices.Clone(first.all()), func(one *node) bool { return counts[valueName(one)] < len(values) })
		if len(allowed) == 0 {
			return nil
		}
		return listOf(allowed...)
	case "required":
		known := map[string]bool{}
		var names []*node
		for _, value := range values {
			for _, name := range value.all() {
				if !known[name.text] {
					known[name.text] = true
					names = append(names, name)
				}
			}
		}
		return listOf(names...)
	case "properties", "patternProperties":
		var all object
		for _, value := range values {
			all = append(all, value.members...)
		}
		all, _ = once(all, func(_ string, schemas []*node) *node { return allOf(schemas) })
		return objectOf(all...)
	case "items", "additionalProperties", "propertyNames":
		if !slices.ContainsFunc(values, (*node).isList) {
			return allOf(values)
		}
	case "minimum", "exclusiveMinimum", "minLength", "minItems":
		return slices.MaxFunc(values, byNumber)
	case "maximum", "exclusiveMaximum", "maxLength", "maxItems":
		return slices.MinFunc(values, byNumber)
	}
	return first
}

func byNumber(a, b *node) int { return cmp.Compare(a.value().Num, b.value().Num) }

// allOf returns one schema that says what each of several does.
func allOf(all []*node) *node {
	if all = different(all); len(all) == 1 {
		return all[0]
	}
	return objectOf(keyword("allOf", listOf(all...)))
}

// different returns the schemas without those that the client wrote twice.
func different(all []*node) []*node {
	known := map[string]bool{}
	return slices.DeleteFunc(slices.Clone(all), func(schema *node) bool {
		repeated := schema.text != "" && known[schema.text]
		known[schema.text] = true
		return repeated
	})
}

// choose writes the choices of a schema as one, each branch of which holds what stands beside it: Gemini
// reads a choice only alone, and one of them.
func (w *writer) choose(own object, choices []*node) object {
	if len(choices) == 0 {
		return own
	}
	var beside, rest object
	for _, member := range own {
		if limits[member.name] {
			beside = append(beside, member)
		} else {
			rest = append(rest, member)
		}
	}
	if len(beside) == 0 && len(choices) == 1 {
		return append(rest, keyword("anyOf", choices[0]))
	}
	others := []*node{objectOf(beside...)}
	for _, choice := range choices[1:] {
		others = append(others, objectOf(keyword("anyOf", choice)))
	}
	if !w.copies(listOf(others...), len(choices[0].items)) {
		w.merges = false
		return own
	}
	var branches []*node
	for _, branch := range choices[0].items {
		branches = append(branches, objectOf(keyword("allOf", listOf(slices.Insert(slices.Clone(others), 1, branch)...))))
	}
	return append(rest, keyword("anyOf", listOf(branches...)))
}

// values writes the values that a schema lists so that Gemini holds a call or an answer to them, which it does
// for texts, for numbers, and for null beside either where the type names both. It returns values of more kinds
// as a choice between those: in one list, Google refuses them beside their types and ignores them without. To
// a truth value Gemini holds nothing, so a single one goes into the description, where Google's guide wants
// such rules. It reports whether the type leaves any value.
func (o *object) values() (choice *node, some bool) {
	listed, types := o.get("enum").all(), typeNames(o.get("type"))
	var allowed, texts, numbers, truths []*node
	number, null := slices.Contains(types, "number"), false
	for _, value := range listed {
		kind := valueKind(value)
		if kind == "" {
			return nil, true
		}
		if len(types) > 0 && !slices.Contains(types, kind) && !(kind == "integer" && slices.Contains(types, "number")) {
			continue
		}
		allowed = append(allowed, value)
		switch kind {
		case "string":
			texts = append(texts, value)
		case "boolean":
			truths = append(truths, value)
		case "null":
			null = true
		default:
			numbers, number = append(numbers, value), number || kind == "number"
		}
	}
	if len(allowed) == 0 {
		return nil, len(listed) == 0
	}
	var kinds []object
	if len(texts) > 0 {
		kinds = append(kinds, object{keyword("type", quoted("string")), keyword("enum", listOf(texts...))})
	}
	if len(numbers) > 0 {
		kind := "integer"
		if number {
			kind = "number"
		}
		kinds = append(kinds, object{keyword("type", quoted(kind)), keyword("enum", listOf(numbers...))})
	}
	if len(truths) > 0 {
		kind := object{keyword("type", quoted("boolean"))}
		if len(truths) == 1 {
			kind.describe("Must be " + truths[0].text + ".")
		}
		kinds = append(kinds, kind)
	}
	if len(kinds) > 1 {
		if null {
			kinds = append(kinds, object{keyword("type", quoted("null"))})
		}
		var branches []*node
		for _, kind := range kinds {
			branches = append(branches, objectOf(kind...))
		}
		o.drop("type")
		o.drop("enum")
		return listOf(branches...), true
	}
	switch {
	case len(texts)+len(numbers) == 0:
		o.drop("enum")
		if len(truths) == 1 && !null {
			o.describe("Must be " + truths[0].text + ".")
		}
	case len(allowed) < len(listed):
		o.set("enum", listOf(allowed...))
	}
	// Texts and numbers tell their type themselves, unless null stands beside them.
	if len(types) == 0 && len(texts)+len(numbers) == len(allowed) {
		return nil, true
	}
	wanted := []string{"null"}
	if len(kinds) == 1 {
		wanted = typeNames(kinds[0].get("type"))
		if null || slices.Contains(types, "null") {
			wanted = append(wanted, "null")
		}
	}
	if len(types) != len(wanted) {
		o.set("type", typeOf(wanted))
	}
	return nil, true
}

// describe adds a rule to the description.
func (o *object) describe(rule string) {
	said := o.get("description").value().Str
	if said != "" {
		said += "\n"
	}
	o.set("description", quoted(said+rule))
}

// bounds says an exclusive bound as the inclusive one of the next whole number. Of other numbers, that lets
// the bound itself through, and nothing beyond.
func (o *object) bounds() {
	types := typeNames(o.get("type"))
	whole := slices.Contains(types, "integer") && !slices.Contains(types, "number")
	for _, bound := range []struct {
		exclusive, inclusive string
		side                 float64
	}{{"exclusiveMinimum", "minimum", 1}, {"exclusiveMaximum", "maximum", -1}} {
		limit := o.get(bound.exclusive)
		if limit.value().Type != gjson.Number {
			continue
		}
		if number := limit.value().Num; whole && math.Abs(number) < maxWhole {
			limit = &node{text: strconv.FormatFloat((math.Floor(number*bound.side)+1)*bound.side, 'f', -1, 64)}
		}
		if stated := o.get(bound.inclusive).value(); stated.Type != gjson.Number || (limit.value().Num-stated.Num)*bound.side > 0 {
			o.set(bound.inclusive, limit)
		}
	}
}

// patterns lets the properties of an object that name patterns take what one of the patterns or
// additionalProperties describes. A schema that says nothing of other names, as Pydantic writes one, leaves them
// open, but its author rarely means that.
func (w *writer) patterns(o *object) {
	patterns, value := o.get("patternProperties"), o.get("additionalProperties")
	if !patterns.isObject() || len(patterns.members) == 0 || value != nil && saysNothing(value) {
		return
	}
	if !w.copies(patterns, 1) {
		o.drop("additionalProperties")
		return
	}
	var described []*node
	for _, pattern := range patterns.members {
		described = append(described, pattern.value)
	}
	if value.isObject() {
		described = append(described, value)
	}
	described = different(described)
	if value = described[0]; len(described) > 1 {
		value = objectOf(keyword("anyOf", listOf(described...)))
	}
	o.set("additionalProperties", value)
}

// names declares the names that a map allows.
func (w *writer) names(o *object) {
	names, value := o.get("propertyNames"), o.get("additionalProperties")
	if !names.isObject() || o.get("properties") != nil || value != nil && !value.allows() {
		return
	}
	allowed, _, _ := w.gather(names.members)
	listed := allowed.get("enum").all()
	if len(listed) == 0 {
		return
	}
	if value == nil {
		value = anyValue()
	}
	if !w.merges || !w.copies(value, len(listed)) {
		return
	}
	var properties object
	for _, name := range listed {
		properties = append(properties, member{name.value().Str, name.text, value})
	}
	o.set("properties", objectOf(properties...))
	o.set("additionalProperties", noValue())
}

// maxWhole is the first whole number that a double cannot tell from the next one.
const maxWhole = 1 << 53

// valueKind returns the type of a value, or nothing for one that no list can hold Gemini to: an object, a
// list, or a number that Google rounds.
func valueKind(n *node) string {
	switch value := n.value(); {
	case n.kind != 0:
		return ""
	case value.Type == gjson.String:
		return "string"
	case value.IsBool():
		return "boolean"
	case value.Type == gjson.Null:
		return "null"
	case math.Abs(value.Num) >= maxWhole:
		return ""
	case value.Num == math.Trunc(value.Num):
		return "integer"
	}
	return "number"
}

// valueName tells values apart as JSON does, in which 1 and 1.0 are one number.
func valueName(n *node) string {
	if value := n.value(); value.Type == gjson.Number {
		return strconv.FormatFloat(value.Num, 'g', -1, 64)
	}
	return n.text
}

// commonTypes returns the types that both lists allow. Every integer is a number.
func commonTypes(a, b []string) (both []string) {
	for _, name := range a {
		switch {
		case slices.Contains(b, name):
		case name == "number" && slices.Contains(b, "integer"):
			name = "integer"
		case name != "integer" || !slices.Contains(b, "number"):
			continue
		}
		if !slices.Contains(both, name) {
			both = append(both, name)
		}
	}
	return both
}

// WithBranchProperties returns the arguments of a function for Gemini with the properties that only a choice at
// the root declares, and with those that each of its branches requires, because Google ignores a choice beside
// properties. A choice in their place gets a property of its own (wrapped).
func WithBranchProperties(arguments *schemas.ToolFunctionParameters) *schemas.ToolFunctionParameters {
	if arguments == nil || arguments.Properties.Len() == 0 {
		return arguments
	}
	merged, err := schemas.FlattenRootComposition(arguments)
	if err != nil || merged == arguments {
		return arguments
	}
	properties := schemas.NewOrderedMap()
	for _, declared := range []*schemas.OrderedMap{arguments.Properties, merged.Properties} {
		declared.Range(func(name string, schema any) bool {
			if _, known := properties.Get(name); !known {
				properties.Set(name, schema)
			}
			return true
		})
	}
	whole := *arguments
	whole.Properties, whole.Required = properties, merged.Required
	return &whole
}
