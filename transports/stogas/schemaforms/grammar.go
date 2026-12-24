package schemaforms

import (
	"cmp"
	"slices"
	"strings"
)

// In a forced call and in an answer in JSON, Google holds Gemini to a schema by a grammar, in a call to all of the
// functions by one. A list takes the room of an item there for each item that it can have, and Google refuses the
// whole request when a grammar grows too large, on Google Cloud without saying why (capture
// google-cloud/generate-content-grammars). Most limits of 100 items or more only bound the work of a tool. So the
// longest limits go until the grammar fits, and the descriptions of the lists state them instead.

// maxGrammar is how large a grammar can be as measure estimates it, in characters of names. Google refuses some
// schemas of a single kind of value from 5,137 on, and sets of real tools from 5,660 on.
const maxGrammar = 5100

// prices is what a value of a type takes, where anyPrice is for one of any type.
var prices = map[string]float64{"string": 5.5, "number": 9, "integer": 4, "boolean": 7, "null": 3, "array": 1.5, "object": 1.5}

const anyPrice = 21

// formats is what the formats of texts add that Google holds Gemini to.
var formats = map[string]float64{"date": 23, "date-time": 37, "duration": 10, "time": 13}

// A grammar measures what Google makes of a schema.
type grammar struct {
	writer          // It follows the references of the schema.
	form    *form   // Whose schema it is.
	size    float64 // Of all with the present limit.
	quotes  float64 // What a name and a text take more in Google's JSON format, which writes their quotes.
	longest float64 // The longest limit of a list that stays,
	limits  bool    // and whether any stays.
	targets map[*node]measure
	depth   int            // How many references the present schema stands behind.
	endless map[*node]bool // The lists whose items hold a loop of references. They have no room for a limit.
}

// A measure is the size of a schema, how much of it is in lists with limits, and whether its references lead into
// a loop.
type measure struct {
	size, lists float64
	loops       bool
}

func (m *measure) add(part measure) {
	m.size, m.lists, m.loops = m.size+part.size, m.lists+part.lists, m.loops || part.loops
}

// fit gives forms that share a grammar the schemas that Google takes together.
func (r *request) fit(together []*form) {
	var all []*grammar
	for _, f := range together {
		f.next = r.unlisted(f.next)
		g := &grammar{writer: writer{root: f.next}, form: f, targets: map[*node]measure{}, endless: map[*node]bool{}}
		if !f.call {
			g.quotes = 5.5
		}
		all = append(all, g)
	}
	if size := limit(all); size > maxGrammar {
		// They don't fit even without limits. As texts they take no room.
		slices.SortStableFunc(all, func(a, b *grammar) int { return cmp.Compare(b.size, a.size) })
		all = slices.DeleteFunc(all, func(g *grammar) bool {
			if size <= maxGrammar || !r.asText(g.form) {
				return false
			}
			size -= g.size
			return true
		})
		limit(all)
	}
	for _, g := range all {
		g.form.next = g.shorten(g.root)
	}
}

// limit gives grammars the longest limit of a list with which they fit together, and returns their size.
func limit(all []*grammar) (size float64) {
	for longest := 1024.0; ; longest /= 2 { // More items never fit.
		size = 0
		limits := false
		for _, g := range all {
			g.longest, g.limits = longest, false
			clear(g.targets)
			g.size = g.measure(g.root).size
			size, limits = size+g.size, limits || g.limits
		}
		if size <= maxGrammar || !limits {
			return size
		}
	}
}

// measure estimates how many characters of a grammar a schema takes.
func (g *grammar) measure(n *node) (all measure) {
	if saysNothing(n) {
		return measure{size: anyPrice}
	}
	var item measure
	if n.members.get("enum") == nil {
		for _, name := range typeNames(n.members.get("type")) {
			if all.size += prices[name]; name == "string" {
				all.size += g.quotes
			}
		}
	}
	if n.has("array") {
		item.size = anyPrice
	}
	count := 1.0
	for _, member := range n.members {
		switch value := member.value; member.name {
		case "properties":
			for _, property := range value.members {
				all.size += max(float64(len(property.name)), 6) + g.quotes
				all.add(g.measure(property.value))
			}
		case "additionalProperties":
			all.add(g.measure(value))
		case "anyOf", "oneOf", "prefixItems":
			for _, other := range value.items {
				all.add(g.measure(other))
			}
		case "items":
			item = g.measure(value)
		case "minItems", "maxItems":
			if limit := value.value().Num; limit <= g.longest {
				count = max(count, limit)
			}
		case "enum":
			all.size += 6
			for _, listed := range value.items {
				all.size += 0.55 * float64(len(listed.text))
			}
		case "minimum", "maximum":
			if digits := float64(len(value.text)); n.has("number") {
				all.size += 4 * digits
			} else {
				all.size += 2 * max(digits-2, 0)
			}
		case "format":
			all.size += formats[value.value().Str]
		case "$ref":
			if target, _ := g.follow(member); target != nil {
				all.add(g.target(target))
			}
		}
	}
	g.limits = g.limits || count > 1
	if item.loops {
		g.endless[n] = true
	} else if count > 1 {
		item.size *= count
		item.lists = item.size
	}
	all.add(item)
	return all
}

// target measures what a reference leads to, once. Google unrolls a loop with a list that has a limit, up to about
// 20 times.
func (g *grammar) target(n *node) measure {
	part, known := g.targets[n]
	if !known && g.depth < maxDepth {
		g.targets[n] = measure{loops: true} // Until it is measured, only a loop leads to it.
		g.depth++
		if part = g.measure(n); part.loops {
			part.size, part.lists = part.size+20*part.lists, 0
		}
		g.depth--
		g.targets[n] = part
	}
	return part
}

// shorten returns a schema without the limits of its lists that Google has no room for.
func (g *grammar) shorten(n *node) *node {
	next := n.within(g.shorten)
	for _, limit := range []struct{ name, rule string }{{"minItems", "At least "}, {"maxItems", "At most "}} {
		if value := next.get(limit.name); value.value().Num > g.longest || g.endless[n] && value.value().Num > 1 {
			next.drop(limit.name)
			next.describe(limit.rule + value.text + " items.")
		}
	}
	if slices.Equal(next, n.members) {
		return n
	}
	return objectOf(next...)
}

// maxBeginnings is how many beginnings of up to four letters the texts of a list can have. Google refuses a grammar
// with more, such as that for the codes of all countries.
const maxBeginnings = 230

// unlisted returns a schema that names the texts of such a list in its description.
func (r *request) unlisted(n *node) *node {
	next := n.within(r.unlisted)
	if listed := next.get("enum"); manyBeginnings(listed.all()) {
		values := make([]string, len(listed.items))
		for index, value := range listed.items {
			values[index] = value.text
		}
		rule := "One of " + strings.Join(values, ", ") + "."
		if grows := len(quoted(rule).text) - len(listed.append(nil)); grows <= r.room {
			r.room -= max(grows, 0)
			next.drop("enum")
			if next.get("type") == nil {
				next.set("type", quoted("string"))
			}
			next.describe(rule)
		}
	}
	if slices.Equal(next, n.members) {
		return n
	}
	return objectOf(next...)
}

// manyBeginnings reports whether a list holds texts, and maybe null, with too many beginnings for Google.
func manyBeginnings(listed []*node) bool {
	if slices.ContainsFunc(listed, func(value *node) bool { return !value.isText() && value.text != "null" }) {
		return false
	}
	beginnings := map[string]bool{}
	for _, value := range listed {
		text, letters := value.value().Str, 0
		for index := range text {
			if letters > 0 {
				beginnings[text[:index]] = true
			}
			if letters++; letters > 4 {
				break
			}
		}
		if letters <= 4 {
			beginnings[text] = true
		}
		if len(beginnings) > maxBeginnings {
			return true
		}
	}
	return false
}
