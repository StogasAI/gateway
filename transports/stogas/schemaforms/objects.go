package schemaforms

import (
	"bytes"
	"cmp"
	"encoding/json"
	"slices"
	"strings"

	"github.com/tidwall/gjson"
)

// Gemini can't write every object that a schema allows (capture google-cloud/generate-content-objects). In an
// answer in JSON and in a call that the request forces, Google holds it to the schema, and there it leaves an
// object empty whose properties the schema doesn't name. In a map of a forced or a strict call it also changes
// each name that isn't an identifier: Content-Type becomes Content_Type. And a call that it may leave out often
// breaks off at an open object. It writes a text that holds the object well, and a map as the list of its entries,
// which keeps the schema of the values. So it gets the schemas and the earlier calls of a request in these
// forms, and the client gets its replies back in the client's own.

// These rules tell Gemini the two forms. A schema has a form when its description ends with the rule.
var (
	textRule    = quoted(`A string that holds a JSON object, such as {"name": "value"}.`)
	entriesRule = quoted(`The entries of an object, each with its name and its value.`)
)

// maxWork limits how much a reader compares for the earlier calls of a request, and for each value of the reply.
// Without it, a megabyte of values that have thousands of schemas each would take minutes. One of the usual kind
// takes a twentieth of it.
const maxWork = 1 << 24

// Forms reads what Gemini writes in another form than the client's.
type Forms struct {
	functions map[string]*reader
	answer    *reader
	function  string
}

// Bytes is the size of the schemas that it keeps.
func (f *Forms) Bytes() (bytes int) {
	if f == nil {
		return 0
	}
	for _, reads := range f.functions {
		bytes += len(reads.schema)
	}
	if f.answer != nil {
		bytes += len(f.answer.schema)
	}
	return bytes
}

// Arguments returns the arguments of a call as the client's function describes them.
func (f *Forms) Arguments(function, arguments string) string {
	if f == nil || f.functions[function] == nil {
		return arguments
	}
	return f.functions[function].read(arguments)
}

// GivesAnswer reports whether a call of a function holds the answer (answerAsCall).
func (f *Forms) GivesAnswer(function string) bool {
	return f != nil && f.function != "" && f.function == function
}

// ChangesAnswer reports whether the client gets a whole answer in another form than the one that Gemini writes.
func (f *Forms) ChangesAnswer() bool { return f != nil && f.answer != nil }

// Answer returns a whole answer in JSON, or the arguments of the call that holds it, as the client's schema
// describes it, and as it is when it broke off.
func (f *Forms) Answer(answer string) string {
	if !f.ChangesAnswer() || !gjson.Valid(answer) {
		return answer
	}
	return f.answer.read(answer)
}

// A reader finds the objects in the values that Gemini writes by one schema.
type reader struct {
	schema   string // As Gemini got it. It stays a text until a value comes, because its nodes take many times the memory.
	wraps    string // The property that holds the value, if one of the gateway's does.
	held     bool   // Whether Google holds Gemini to the schema in a call.
	numbered bool   // Whether the names of some properties have numbers (numbered).
	work     int    // What is left of maxWork.
	writer          // It follows the references of the schema, and has no root before the first value.
}

// read returns a value of Gemini's as the client's schema describes it.
func (r *reader) read(value string) string {
	r.work = maxWork
	written := gjson.Parse(value)
	if r.wraps == "" {
		return string(r.client(nil, written, r.whole()))
	}
	// One that has more or less than the gateway's property is in the client's form.
	if members := written.Map(); len(members) != 1 || !members[r.wraps].Exists() {
		return value
	}
	inner := gjson.GetBytes(r.client(nil, written, r.whole()), r.wraps)
	if r.wraps == argumentsProperty && !inner.IsObject() {
		return value
	}
	return inner.Raw
}

// write returns the arguments of an earlier call as Gemini would write them.
func (r *reader) write(arguments gjson.Result) []byte {
	if r.wraps != "" {
		arguments = gjson.Parse(`{"` + r.wraps + `":` + arguments.Raw + `}`)
	}
	return r.gemini(nil, arguments, r.whole())
}

// client writes a value of Gemini's as the client's schemas describe it.
func (r *reader) client(text []byte, value gjson.Result, schemas []*node) []byte {
	switch {
	case value.Type == gjson.String && slices.ContainsFunc(schemas, r.holdsText):
		if held := heldValue(value.Str); held != nil {
			return append(text, held...)
		}
	case value.IsArray() && slices.ContainsFunc(schemas, holdsEntries):
		// Of several entries with one name the last one counts, as in an object.
		entries, last := value.Array(), map[string]int{}
		if len(entries) == 0 && slices.ContainsFunc(schemas, holdsNothing) || slices.ContainsFunc(entries, func(entry gjson.Result) bool {
			return entry.Get("name").Type != gjson.String || !entry.Get("value").Exists()
		}) {
			break
		}
		for index, entry := range entries {
			last[entry.Get("name").Str] = index
		}
		described := r.property(r.item(schemas, 0), "value")
		text = append(text, '{')
		for index, entry := range entries {
			if name := entry.Get("name"); last[name.Str] == index {
				text = r.client(append(append(another(text), name.Raw...), ':'), entry.Get("value"), described)
			}
		}
		return append(text, '}')
	}
	return r.each(text, value, schemas, r.client)
}

// gemini writes a value of the client's as Gemini would by the schemas that it gets.
func (r *reader) gemini(text []byte, value gjson.Result, schemas []*node) []byte {
	if value.IsObject() && !slices.ContainsFunc(schemas, holdsObject) {
		switch {
		case slices.ContainsFunc(schemas, holdsText):
			return gjson.AppendJSONString(text, value.Raw)
		case slices.ContainsFunc(schemas, holdsEntries):
			described := r.property(r.item(schemas, 0), "value")
			text = append(text, '[')
			value.ForEach(func(name, inside gjson.Result) bool {
				text = append(append(append(another(text), `{"name":`...), name.Raw...), `,"value":`...)
				text = append(r.gemini(text, inside, described), '}')
				return true
			})
			return append(text, ']')
		}
	}
	return r.each(text, value, schemas, r.gemini)
}

// each writes a value with what write makes of the values in it.
func (r *reader) each(text []byte, value gjson.Result, schemas []*node, write func([]byte, gjson.Result, []*node) []byte) []byte {
	if len(schemas) == 0 || !value.IsObject() && !value.IsArray() {
		return append(text, value.Raw...)
	}
	r.work -= len(value.Raw) / 8
	open, index := value.Raw[0], 0
	text = append(text, open)
	r.members(value, func(name, inside gjson.Result) bool {
		if text = another(text); open == '{' {
			text = write(append(append(text, r.name(schemas, name)...), ':'), inside, r.property(schemas, name.Str))
		} else {
			text = write(text, inside, r.item(schemas, index))
		}
		index++
		return true
	})
	return append(text, open+2)
}

// members visits the members of an object or a list, those of an answer that came as a call in the order in which
// Gemini wrote them, by their names. Google's reply has them in any order.
func (r *reader) members(value gjson.Result, visit func(name, inside gjson.Result) bool) {
	if !r.numbered || !value.IsObject() {
		value.ForEach(visit)
		return
	}
	var members [][2]gjson.Result
	value.ForEach(func(name, inside gjson.Result) bool {
		members = append(members, [2]gjson.Result{name, inside})
		return true
	})
	slices.SortStableFunc(members, func(a, b [2]gjson.Result) int { return cmp.Compare(a[0].Str, b[0].Str) })
	for _, member := range members {
		visit(member[0], member[1])
	}
}

// name returns the client's name of a property in JSON. Any that the schemas declare has a number when it starts with
// a digit or with what comes before those.
func (r *reader) name(schemas []*node, name gjson.Result) string {
	if r.numbered && name.Str < ":" && slices.ContainsFunc(schemas, func(schema *node) bool {
		return schema.members.get("properties").at(name.Str) != nil
	}) {
		_, own, _ := strings.Cut(name.Raw, "_")
		return `"` + own
	}
	return name.Raw
}

// another adds the comma between two values.
func another(text []byte) []byte {
	if last := text[len(text)-1]; last != '{' && last != '[' {
		text = append(text, ',')
	}
	return text
}

func (n *node) has(kind string) bool {
	return slices.Contains(typeNames(n.members.get("type")), kind)
}

func (n *node) endsWith(rule *node) bool {
	description := n.members.get("description")
	return description.isText() && strings.HasSuffix(description.text, rule.text[1:])
}

func holdsObject(schema *node) bool  { return schema.has("object") }
func holdsText(schema *node) bool    { return schema.endsWith(textRule) }
func holdsEntries(schema *node) bool { return schema.endsWith(entriesRule) }

// holdsNothing reports whether an empty list matches a schema of the client's.
func holdsNothing(schema *node) bool {
	return schema.has("array") && !holdsEntries(schema) && schema.members.get("minItems").value().Num < 1
}

// holdsText reports whether Gemini can write an object as a text by a schema. In a call that Google holds to a schema
// it also does by one that says nothing.
func (r *reader) holdsText(schema *node) bool {
	return holdsText(schema) || r.held && saysNothing(schema)
}

// whole returns the schemas that describe the whole value.
func (r *reader) whole() []*node {
	if r.root == nil {
		r.root = parse(gjson.Parse(r.schema))
	}
	return r.describing(nil, r.root)
}

// describing adds a schema of a value to others, with what it refers to and its choices.
func (r *reader) describing(all []*node, schema *node) []*node {
	if schema == nil || r.work <= 0 {
		return all
	}
	r.work -= 1 + len(all)
	if slices.Contains(all, schema) {
		return all
	}
	r.work -= 4 * len(schema.members) // To find a member takes a look at each.
	all = append(all, schema)
	for _, member := range schema.members {
		switch member.name {
		case "type":
			r.work -= len(member.value.text)
		case "$ref":
			r.work -= len(member.value.text)
			target, _ := r.follow(member)
			all = r.describing(all, target)
		case "anyOf", "oneOf":
			for _, choice := range member.value.all() {
				all = r.describing(all, choice)
			}
		}
	}
	return all
}

// property returns the schemas of a property of an object that other schemas describe.
func (r *reader) property(schemas []*node, name string) (all []*node) {
	for _, schema := range schemas {
		property := schema.members.get("properties").at(name)
		if property == nil {
			property = schema.members.get("additionalProperties")
		}
		all = r.describing(all, property)
	}
	return all
}

// item returns the schemas of an item of a list that other schemas describe.
func (r *reader) item(schemas []*node, index int) (all []*node) {
	for _, schema := range schemas {
		item := schema.members.get("items")
		if first := schema.members.get("prefixItems").all(); index < len(first) {
			item = first[index]
		} else if item == nil && schema.has("array") {
			item = anyValue()
		}
		all = r.describing(all, item)
	}
	return all
}

// heldValue returns the object or the list that a text holds in JSON, or nothing. Gemini puts a comma behind a few of
// these texts, and Gemini 3.5 Flash-Lite escapes a few of them once more, as {\"a\":1}, or doubles their outer braces.
func heldValue(text string) []byte {
	text = strings.Trim(text, ", \t\r\n")
	if !strings.HasPrefix(text, "{") && !strings.HasPrefix(text, "[") {
		return nil
	}
	var value bytes.Buffer
	if json.Compact(&value, []byte(text)) == nil || json.Compact(&value, closed(text)) == nil {
		return value.Bytes()
	}
	if strings.HasPrefix(text, "{{") {
		return heldValue(strings.TrimSuffix(text[1:], "}"))
	}
	var inner string
	if json.Unmarshal([]byte(`"`+text+`"`), &inner) != nil || inner == text {
		return nil
	}
	return heldValue(inner)
}

// closed returns a text of JSON that closes each bracket once. In about one of a hundred texts, Gemini closes one
// bracket of many too few or too many, most often at the end.
func closed(text string) (whole []byte) {
	var open []byte           // The closing bracket of each that is open.
	waiting := map[byte]int{} // How many of each kind are open.
	quoted := false
	for index := 0; index < len(text); index++ {
		switch char := text[index]; {
		case char == '\\' && index+1 < len(text):
			whole = append(whole, char)
			index++
		case char == '"':
			quoted = !quoted
		case quoted:
		case char == '{', char == '[':
			open = append(open, char+2)
			waiting[char+2]++
		case char == '}', char == ']':
			if waiting[char] == 0 {
				continue
			}
			last := len(open) - 1
			for ; open[last] != char; last-- {
				whole = append(whole, open[last])
				waiting[open[last]]--
			}
			open = open[:last]
			waiting[char]--
		}
		whole = append(whole, text[index])
	}
	slices.Reverse(open)
	return append(whole, open...)
}

// An objectWriter writes the objects in a schema for Gemini in the forms that it can write.
type objectWriter struct {
	writer
	held  bool    // Whether Google holds Gemini to the schema in a call.
	whole []*node // The schemas of the arguments of a function, which Google takes only as an object.
	found bool    // Whether Gemini can write a value in another form than the client's.
	stays bool    // Whether the schema holds what the reader could take for something else.
}

// writeObjects returns the schema that a writer made with the objects in it as Gemini can write them, and whether
// it can write a value in another form than the client's.
func (w *writer) writeObjects(made *node, held bool) (*node, bool) {
	own := objectWriter{writer: writer{root: made, room: w.room, places: map[*node]*node{}}, held: held}
	if w.arguments {
		own.whole = (&reader{writer: own.writer, work: maxWork}).whole()
	}
	next := own.object(made)
	if !own.found || own.stays || !own.keepsReferences(next) {
		return made, false
	}
	w.room = own.room
	return next, true
}

func (w *objectWriter) object(n *node) *node {
	w.found = w.found || w.held && n != w.root && saysNothing(n)
	// The client can have written one of the rules itself, and a schema with an address of its own has its own references.
	w.stays = w.stays || holdsText(n) || holdsEntries(n) || n != w.root && n.hasOwnReferences()
	next := w.form(n, n.within(w.object))
	if slices.Equal(next, n.members) {
		return n
	}
	made := objectOf(next...)
	w.places[made] = n
	return made
}

// form returns what a schema becomes with its objects in the form in which Gemini can write them.
func (w *objectWriter) form(n *node, schema object) object {
	w.found = w.found || w.held && n.has("array") && schema.get("items") == nil
	if !n.has("object") || slices.ContainsFunc(schema, func(member member) bool {
		return parts[member.name] || member.name == "enum" || member.name == "properties" && len(member.value.members) > 0
	}) {
		return schema
	}
	values, form := schema.get("additionalProperties"), textForm
	switch {
	case values == nil || saysNothing(values):
	case w.held && values.isObject() && values.allows():
		form = entriesForm
	default:
		return schema
	}
	if slices.Contains(w.whole, n) || !w.copies(objectOf(form(noValue())...), 1) {
		return schema
	}
	w.found = true
	var next, rest object
	for _, member := range schema {
		if notes[member.name] || strings.HasPrefix(member.name, "$") || member.name == "definitions" {
			next = append(next, member)
		} else if member.name != "additionalProperties" {
			rest = append(rest, member)
		}
	}
	next.drop("default") // It would be an object.
	made := form(values)
	if types := slices.DeleteFunc(typeNames(schema.get("type")), func(name string) bool { return name == "object" }); len(types) > 0 {
		rest.set("type", typeOf(types))
		return append(next, keyword("anyOf", listOf(objectOf(made...), objectOf(rest...))))
	}
	next.describe(made.get("description").value().Str)
	made.drop("description")
	return append(next, made...)
}

func textForm(*node) object {
	return object{keyword("type", quoted("string")), keyword("description", textRule)}
}

func entriesForm(values *node) object {
	return object{
		keyword("type", quoted("array")),
		keyword("description", entriesRule),
		keyword("items", objectOf(
			keyword("type", quoted("object")),
			keyword("properties", objectOf(keyword("name", objectOf(keyword("type", quoted("string")))), keyword("value", values))),
			keyword("required", listOf(quoted("name"), quoted("value"))),
		)),
	}
}
