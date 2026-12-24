package schemaforms

import "slices"

// In a forced call and in an answer in JSON, Google holds Gemini to a schema by a grammar. A list takes the room
// of an item there for each item that it can have, and Google refuses the whole request when a grammar grows too
// large, on Google Cloud without saying why (capture google-cloud/generate-content-grammars). Most limits of 100
// items or more only bound the work of a tool. So the longest limits go until the grammar fits, and the
// descriptions of the lists state them instead.

// maxGrammar is how many characters a grammar can have as measure estimates them, where Google takes about 5,700.
const maxGrammar = 5000

// formats is what the formats of texts add that Google holds Gemini to.
var formats = map[string]float64{"date": 22, "date-time": 40, "duration": 9, "time": 12}

// A grammar measures what Google makes of a schema.
type grammar struct {
	writer          // It follows the references of the schema.
	quotes  float64 // What the quotes of a name or a text take, which only an answer writes.
	longest float64 // The longest limit of a list that stays.
	targets map[*node]measure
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

// bounded returns a schema that Google takes, as far as the limits of its lists decide that.
func bounded(schema *node, answer bool) *node {
	g := grammar{writer: writer{root: schema}, targets: map[*node]measure{}, endless: map[*node]bool{}}
	if answer {
		g.quotes = 6
	}
	g.longest = 1024 // More items never fit.
	for g.measure(schema).size > maxGrammar && g.longest > 1 {
		g.longest /= 2
		clear(g.targets)
	}
	return g.shorten(schema)
}

// measure estimates how many characters of a grammar a schema takes.
func (g *grammar) measure(n *node) (all measure) {
	if saysNothing(n) {
		return measure{size: 24}
	}
	var item measure
	if n.members.get("properties") == nil {
		all.size = 8 + g.quotes
		if n.has("array") {
			item.size = 24
		}
	}
	count := 1.0
	for _, member := range n.members {
		switch value := member.value; member.name {
		case "properties":
			for _, property := range value.members {
				all.size += float64(len(property.key)) + 1 + g.quotes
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
			for _, listed := range value.items {
				all.size += float64(len(listed.text))
			}
		case "minimum", "maximum":
			all.size += 12
		case "format":
			all.size += formats[value.value().Str]
		case "$ref":
			if target, _ := g.follow(member); target != nil {
				all.add(g.target(target))
			}
		}
	}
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
	if !known {
		g.targets[n] = measure{loops: true} // Until it is measured, only a loop leads to it.
		if part = g.measure(n); part.loops {
			part.size, part.lists = part.size+20*part.lists, 0
		}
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
