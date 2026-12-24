package schemaforms

import (
	"fmt"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

// TestLongListsLoseTheirLimits writes the lists that no contract sent (TestSchemasGoInTheFormsThatProvidersRead has
// the others): a schema whose grammar is too large for Google keeps the limits that fit, and its descriptions state
// the longer ones.
func TestLongListsLoseTheirLimits(t *testing.T) {
	list := func(items, rest string) string { return `{"type":"array","items":` + items + rest + `}` }
	const text, node = `{"type":"string"}`, `{"$ref":"#/properties/p/$defs/node"}`
	// A tree with nodes that hold others in one property and something else in another.
	tree := func(children, other string, root ...string) string {
		if root == nil {
			root = []string{node}
		}
		if other == "" {
			other = text
		}
		return `{"anyOf":[` + root[0] + `],"$defs":{"node":{"type":"object","properties":{"children":` + children + `,"other":` + other + `}},"pair":{"type":"object","properties":{"node":` + node + `}}}}`
	}
	for _, test := range []struct{ name, schema, want string }{
		{"with a description", list(text, `,"maxItems":1000,"description":"Tags."`), list(text, `,"description":"Tags.\nAt most 1000 items."`)},
		{"with a small limit beside a long one", list(list(text, `,"maxItems":4`), `,"maxItems":500`), list(list(text, `,"maxItems":4`), `,"description":"At most 500 items."`)},
		{"with at least one item", list(text, `,"minItems":1,"maxItems":1000`), list(text, `,"minItems":1,"description":"At most 1000 items."`)},
		{"of one item each", list(list(text, `,"maxItems":1`), `,"maxItems":1000`), list(list(text, `,"maxItems":1`), `,"description":"At most 1000 items."`)},
		{"with a limit beyond all numbers", list(text, `,"maxItems":1e999`), list(text, `,"description":"At most 1e999 items."`)},
		{"without a limit", list(text, ``), ``},
		{"with a limit that is no number", list(text, `,"maxItems":"1000"`), ``},
		{"of anything", `{"type":"array","maxItems":1000}`, `{"type":"array","description":"At most 1000 items."}`},
		{"or null", `{"type":["array","null"],"items":` + text + `,"maxItems":1000}`, `{"type":["array","null"],"items":` + text + `,"description":"At most 1000 items."}`},
		{"in a choice", `{"anyOf":[` + text + `,` + list(text, `,"maxItems":1000`) + `]}`, `{"anyOf":[` + text + `,` + list(text, `,"description":"At most 1000 items."`) + `]}`},
		{"in a tuple", `{"type":"array","prefixItems":[` + list(text, `,"maxItems":1000`) + `]}`, `{"type":"array","prefixItems":[` + list(text, `,"description":"At most 1000 items."`) + `]}`},
		{"in a definition", `{"anyOf":[{"$ref":"#/properties/p/$defs/A"}],"$defs":{"A":` + list(text, `,"maxItems":1000`) + `}}`, `{"anyOf":[{"$ref":"#/properties/p/$defs/A"}],"$defs":{"A":` + list(text, `,"description":"At most 1000 items."`) + `}}`},
		{"in a definition that fits", `{"anyOf":[{"$ref":"#/properties/p/$defs/A"}],"$defs":{"A":` + list(text, `,"maxItems":100`) + `}}`, ``},
		{"of a definition that something else refers to", `{"type":"object","properties":{"one":{"$ref":"#/properties/p/$defs/A"},"list":` + list(`{"$ref":"#/properties/p/$defs/A"}`, `,"maxItems":100`) + `},"$defs":{"A":` + text + `}}`, ``},
		{"in a definition beside a short one", tree(list(text, `,"maxItems":1000`), list(text, `,"maxItems":5`)), tree(list(text, `,"description":"At most 1000 items."`), list(text, `,"maxItems":5`))},
		{"of numbers between bounds", list(`{"type":"number","minimum":0,"maximum":1}`, `,"maxItems":250`), list(`{"type":"number","minimum":0,"maximum":1}`, `,"description":"At most 250 items."`)},
		{"of small objects", list(`{"type":"object","properties":{"name":`+text+`,"address":`+text+`,"email":`+text+`}}`, `,"maxItems":100`), ``},
		{"of objects with long names", list(`{"type":"object","properties":{"`+strings.Repeat("a", 60)+`":`+text+`}}`, `,"maxItems":100`), list(`{"type":"object","properties":{"`+strings.Repeat("a", 60)+`":`+text+`}}`, `,"description":"At most 100 items."`)},
		{"of itself", list(`{"$ref":"#/properties/p"}`, `,"maxItems":2`), list(`{"$ref":"#/properties/p"}`, `,"description":"At most 2 items."`)},
		{"of itself without a limit", list(`{"$ref":"#/properties/p"}`, ``), ``},
		{"of itself with one item", list(`{"$ref":"#/properties/p"}`, `,"maxItems":1`), ``},
		{"in a tree beside a list that is in none", tree(list(node, `,"maxItems":50`), list(text, `,"maxItems":25`)), tree(list(node, `,"description":"At most 50 items."`), list(text, `,"maxItems":25`))},
		{"of texts in a tree", tree(list(node, ``), list(text, `,"maxItems":100`)), tree(list(node, ``), list(text, `,"description":"At most 100 items."`))},
		{"in one of two schemas that hold each other", tree(`{"$ref":"#/properties/p/$defs/pair"}`, list(`{"$ref":"#/properties/p/$defs/pair"}`, `,"maxItems":3`)), tree(`{"$ref":"#/properties/p/$defs/pair"}`, list(`{"$ref":"#/properties/p/$defs/pair"}`, `,"description":"At most 3 items."`))},
		{"of trees", tree(list(node, ``), ``, list(node, `,"maxItems":9`)), tree(list(node, ``), ``, list(node, `,"description":"At most 9 items."`))},
		{"beside a tree with lists without limits", tree(list(node, ``), list(`{"type":"string","format":"date-time"}`, ``), `{"type":"object","properties":{"tags":`+list(text, `,"maxItems":500`)+`,"tree":`+node+`}}`), ``},
	} {
		for mode, want := range map[string]string{"ANY": test.want, "AUTO": "", "VALIDATED": ""} {
			if want == "" {
				want = test.schema
			}
			made := forGemini(callFor(mode, test.schema, "1"))
			if got := gjson.GetBytes(made, "tools.0.functionDeclarations.0.parametersJsonSchema.properties.p").Raw; got != want {
				t.Errorf("a list %s, %s:\n got %s\nwant %s", test.name, mode, got, want)
			}
			if again := forGemini(made); string(again) != string(made) {
				t.Errorf("a list %s, %s: changes again: %s", test.name, mode, again)
			}
		}
	}
}

// TestAGrammarHoldsAllOfItsLists shortens the longest lists of an answer until all of it fits, beside a tool of Gemini
// too, where a map stays one.
func TestAGrammarHoldsAllOfItsLists(t *testing.T) {
	list := func(items string, limit int) string {
		return fmt.Sprintf(`{"type":"array","items":%s,"maxItems":%d}`, items, limit)
	}
	const (
		pair  = `{"type":"object","properties":{"id":{"type":"string"},"name":{"type":"string"}}}`
		times = `{"type":"object","additionalProperties":{"type":"string","format":"date-time"}}`
	)
	fields := make([]string, 300)
	for index := range fields {
		fields[index] = fmt.Sprintf(`{"type":"object","properties":{"field_%03d":{"type":"string"}}}`, index)
	}
	wide := `{"type":"array","prefixItems":[` + strings.Join(fields, ",") + `]}`
	for _, test := range []struct {
		name, tools string
		lists       []string
		want        string
	}{
		{"lists of several lengths", `[]`, []string{list(pair, 500), list(pair, 100), list(pair, 60), list(pair, 10)}, "[0 0 60 10]"},
		{"two lists that fit one by one", `[]`, []string{list(pair, 64), list(pair, 64)}, "[0 0]"},
		{"a list of maps", `[{"googleSearch":{}}]`, []string{list(times, 100), list(pair, 10)}, "[0 10]"},
		{"a schema that is too large without a list", `[]`, []string{wide}, "[0]"},
		{"a list beside too much", `[]`, []string{list(pair, 2), wide, list(pair, 1)}, "[0 0 1]"},
	} {
		var properties []string
		for index, schema := range test.lists {
			properties = append(properties, fmt.Sprintf(`"%d":%s`, index, schema))
		}
		body := []byte(`{"tools":` + test.tools + `,"generationConfig":{"responseJsonSchema":{"type":"object","properties":{` + strings.Join(properties, ",") + `}}}}`)
		var limits []int64
		gjson.GetBytes(forGemini(body), "generationConfig.responseJsonSchema.properties").ForEach(func(_, list gjson.Result) bool {
			limits = append(limits, list.Get("maxItems").Int())
			return true
		})
		if got := fmt.Sprint(limits); got != test.want {
			t.Errorf("%s: the limits %s are left, not %s", test.name, got, test.want)
		}
	}
}
