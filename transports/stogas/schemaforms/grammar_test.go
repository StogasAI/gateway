package schemaforms

import (
	"fmt"
	"slices"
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
		{"with a limit that is just too long", list(text, `,"maxItems":1024`), list(text, `,"description":"At most 1024 items."`)},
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
		{"of numbers between bounds", list(`{"type":"number","minimum":0,"maximum":1}`, `,"maxItems":400`), list(`{"type":"number","minimum":0,"maximum":1}`, `,"description":"At most 400 items."`)},
		{"of small objects", list(`{"type":"object","properties":{"name":`+text+`,"address":`+text+`,"email":`+text+`}}`, `,"maxItems":100`), ``},
		{"of objects with long names", list(`{"type":"object","properties":{"`+strings.Repeat("a", 60)+`":`+text+`}}`, `,"maxItems":100`), list(`{"type":"object","properties":{"`+strings.Repeat("a", 60)+`":`+text+`}}`, `,"description":"At most 100 items."`)},
		{"of itself", list(`{"$ref":"#/properties/p"}`, `,"maxItems":2`), list(`{"$ref":"#/properties/p"}`, `,"description":"At most 2 items."`)},
		{"of itself without a limit", list(`{"$ref":"#/properties/p"}`, ``), ``},
		{"of itself with one item", list(`{"$ref":"#/properties/p"}`, `,"maxItems":1`), ``},
		{"in a tree beside a list that is in none", tree(list(node, `,"maxItems":50`), list(text, `,"maxItems":25`)), tree(list(node, `,"description":"At most 50 items."`), list(text, `,"maxItems":25`))},
		{"of texts in a tree", tree(list(node, ``), list(text, `,"maxItems":100`)), tree(list(node, ``), list(text, `,"description":"At most 100 items."`))},
		{"in one of two schemas that hold each other", tree(`{"$ref":"#/properties/p/$defs/pair"}`, list(`{"$ref":"#/properties/p/$defs/pair"}`, `,"maxItems":3`)), tree(`{"$ref":"#/properties/p/$defs/pair"}`, list(`{"$ref":"#/properties/p/$defs/pair"}`, `,"description":"At most 3 items."`))},
		{"of trees", tree(list(node, ``), ``, list(node, `,"maxItems":9`)), tree(list(node, ``), ``, list(node, `,"description":"At most 9 items."`))},
		{"of large objects in a tree, without a limit", tree(list(node, ``), list(`{"type":"object","properties":{"`+strings.Repeat("a", 300)+`":`+text+`}}`, ``)), ``},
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

// functions returns a request with functions of these schemas, f0 and on, at a mode of function calling.
func functions(mode string, schemas ...string) []byte {
	declared := make([]string, len(schemas))
	for index, schema := range schemas {
		declared[index] = fmt.Sprintf(`{"name":"f%d","parametersJsonSchema":%s}`, index, schema)
	}
	return []byte(`{"tools":[{"functionDeclarations":[` + strings.Join(declared, ",") + `]}],"toolConfig":{"functionCallingConfig":{"mode":"` + mode + `"}}}`)
}

// TestWhatGoogleRefusedChanges measures a grammar as Google does: in each kind of value, a function or an answer with
// as many properties as Google refused changes its form, and one with three quarters of what it took keeps it. The
// numbers are from Gemini 3.5 Flash-Lite on Google Cloud in December 2026.
func TestWhatGoogleRefusedChanges(t *testing.T) {
	const short, text = "p%d", `{"type":"string"}`
	for _, test := range []struct {
		name, property, value                              string
		callTakes, callRefuses, answerTakes, answerRefuses int // No answers were measured where both are 0.
	}{
		{"texts", short, text, 538, 549, 266, 271},
		{"texts with names of 11 letters", "name_%06d", text, 323, 330, 198, 202},
		{"texts with names of 29 letters", "the_name_%06d_of_this_property", text, 160, 163, 124, 126},
		{"whole numbers", short, `{"type":"integer"}`, 654, 667, 393, 401},
		{"whole numbers from 1 to 500", short, `{"type":"integer","minimum":1,"maximum":500}`, 538, 549, 343, 350},
		{"whole numbers up to 4294967295", "name_%06d", `{"type":"integer","minimum":0,"maximum":4294967295}`, 179, 183, 0, 0},
		{"numbers", short, `{"type":"number"}`, 425, 434, 282, 287},
		{"numbers from -90 to 90", "name_%06d", `{"type":"number","minimum":-90,"maximum":90}`, 136, 139, 0, 0},
		{"truth values", short, `{"type":"boolean"}`, 451, 460, 311, 317},
		{"texts or null", short, `{"type":["string","null"]}`, 425, 434, 236, 241},
		{"one text", short, `{"type":"string","enum":["tag-000000"]}`, 330, 336, 246, 251},
		{"one of five words", short, `{"type":"string","enum":["amber","fjord","knoll","pearl","umbra"]}`, 214, 218, 176, 179},
		{"times", short, `{"type":"string","format":"date-time"}`, 110, 112, 98, 100},
		{"dates", "name_%06d", `{"type":"string","format":"date"}`, 134, 136, 0, 0},
		{"any values", "name_%06d", `{}`, 166, 170, 0, 0},
		{"lists of texts", short, `{"type":"array","items":` + text + `}`, 425, 434, 210, 214},
		{"objects of three texts", short, `{"type":"object","properties":{"amber_amber":` + text + `,"birch_amber":` + text + `,"cedar_amber":` + text + `}}`, 96, 98, 58, 59},
	} {
		of := func(count int) string {
			properties := make([]string, count)
			for index := range properties {
				properties[index] = fmt.Sprintf(`"`+test.property+`":%s`, index, test.value)
			}
			return `{"type":"object","properties":{` + strings.Join(properties, ",") + `}}`
		}
		for form, request := range map[string]func(string) []byte{
			"a call":    func(schema string) []byte { return functions("ANY", schema) },
			"an answer": answerFor,
		} {
			takes, refuses := test.callTakes, test.callRefuses
			if form == "an answer" {
				takes, refuses = test.answerTakes, test.answerRefuses
			}
			if refuses == 0 {
				continue
			}
			if small := request(of(takes * 3 / 4)); string(forGemini(small)) != string(small) {
				t.Errorf("%s of %d %s changed", form, takes*3/4, test.name)
			}
			if large := request(of(refuses)); string(forGemini(large)) == string(large) {
				t.Errorf("%s of %d %s stays", form, refuses, test.name)
			}
		}
	}
	// Google counts what all functions of a call take together.
	for _, test := range []struct{ properties, takes, refuses int }{{4, 64, 65}, {12, 20, 21}, {40, 6, 7}} {
		of := func(count int) []byte {
			schemas := make([]string, count)
			for function := range schemas {
				properties := make([]string, test.properties)
				for index := range properties {
					properties[index] = fmt.Sprintf(`"amber_%02d_birch_%02d":%s`, function, index, text)
				}
				schemas[function] = `{"type":"object","properties":{` + strings.Join(properties, ",") + `}}`
			}
			return functions("ANY", schemas...)
		}
		if small := of(test.takes * 3 / 4); string(forGemini(small)) != string(small) {
			t.Errorf("%d functions of %d texts changed", test.takes*3/4, test.properties)
		}
		if large := of(test.refuses); string(forGemini(large)) == string(large) {
			t.Errorf("%d functions of %d texts stay", test.refuses, test.properties)
		}
	}
}

// TestAGrammarHoldsAllOfItsLists shortens the longest lists of an answer, or of all functions that a forced call can
// choose, until all of it fits, for an answer beside a tool of Gemini too, where a map stays one.
func TestAGrammarHoldsAllOfItsLists(t *testing.T) {
	const (
		pair  = `{"type":"object","properties":{"id":{"type":"string"},"name":{"type":"string"}}}`
		times = `{"type":"object","additionalProperties":{"type":"string","format":"date-time"}}`
	)
	list := func(items string, limit int) string {
		return fmt.Sprintf(`{"type":"array","items":%s,"maxItems":%d}`, items, limit)
	}
	object := func(lists ...string) string {
		properties := make([]string, len(lists))
		for index, schema := range lists {
			properties[index] = fmt.Sprintf(`"%d":%s`, index, schema)
		}
		return `{"type":"object","properties":{` + strings.Join(properties, ",") + `}}`
	}
	answer := func(tools string, lists ...string) string {
		return `{"tools":` + tools + `,"generationConfig":{"responseJsonSchema":` + object(lists...) + `}}`
	}
	wide := object(slices.Repeat([]string{`{"type":"string"}`}, 500)...)
	several := func(mode string) string {
		return string(functions(mode, object(list(pair, 300)), object(list(pair, 90), list(pair, 60)), object(list(pair, 60))))
	}
	for _, test := range []struct{ name, request, want string }{
		{"lists of several lengths", answer(`[]`, list(pair, 500), list(pair, 100), list(pair, 60), list(pair, 10)), "[0 0 60 10]"},
		{"two lists that fit one by one", answer(`[]`, list(pair, 80), list(pair, 80)), "[0 0]"},
		{"a list of maps", answer(`[{"googleSearch":{}}]`, list(times, 100), list(pair, 10)), "[0 10]"},
		{"lists of several functions", several("ANY"), "[0 0 60 60]"},
		{"those of a strict call", several("VALIDATED"), "[300 90 60 60]"},
		{"those of the only function that a call can choose", strings.Replace(several("ANY"), `"ANY"`, `"ANY","allowedFunctionNames":["f1"]`, 1), "[300 90 60 60]"},
		{"that of such a function that is too large", strings.Replace(several("ANY"), `"ANY"`, `"ANY","allowedFunctionNames":["f0"]`, 1), "[0 90 60 60]"},
		{"lists beside a function that becomes a text", string(functions("ANY", object(list(pair, 200)), wide, object(list(pair, 60)))), "[0 0 60]"},
		{"a list beside what is too large in an answer that can't become a text", answer(`[{"googleSearch":{}}]`, list(pair, 100), wide), "[0 0]"},
	} {
		var limits []int64
		made := gjson.ParseBytes(forGemini([]byte(test.request)))
		for _, schema := range append(made.Get("tools.0.functionDeclarations.#.parametersJsonSchema").Array(), made.Get("generationConfig.responseJsonSchema")) {
			schema.Get("properties").ForEach(func(_, list gjson.Result) bool {
				limits = append(limits, list.Get("maxItems").Int())
				return true
			})
		}
		if got := fmt.Sprint(limits); got != test.want {
			t.Errorf("%s: the limits %s are left, not %s", test.name, got, test.want)
		}
	}
}

// TestAListOfManyTextsGoesIntoTheDescription names the texts that a value can be in its description where they have too
// many beginnings for a grammar. The contracts have the codes of two letters.
func TestAListOfManyTextsGoesIntoTheDescription(t *testing.T) {
	texts := func(count int, format string) string {
		values := make([]string, count)
		for index := range values {
			values[index] = fmt.Sprintf(`"`+format+`"`, index)
		}
		return strings.Join(values, ",")
	}
	const wide = "%03d漢字"
	listed := func(values string) string {
		return strings.ReplaceAll(strings.ReplaceAll(values, `,`, `, `), `"`, `\"`)
	}
	for _, test := range []struct{ name, schema, want string }{
		{"of three digits", `{"type":"string","enum":[` + texts(300, "%03d") + `]}`, `{"type":"string","description":"One of ` + listed(texts(300, "%03d")) + `."}`},
		{"of four digits", `{"type":"string","enum":[` + texts(300, "%04d") + `]}`, `{"type":"string","description":"One of ` + listed(texts(300, "%04d")) + `."}`},
		{"without a type", `{"enum":[` + texts(300, "%03d") + `],"description":"D"}`, `{"description":"D\nOne of ` + listed(texts(300, "%03d")) + `.","type":"string"}`},
		{"or null", `{"type":["string","null"],"enum":[null,` + texts(300, "%03d") + `]}`, `{"type":["string","null"],"description":"One of null, ` + listed(texts(300, "%03d")) + `."}`},
		{"in a list", `{"type":"array","items":{"type":"string","enum":[` + texts(300, "%03d") + `]}}`, `{"type":"array","items":{"type":"string","description":"One of ` + listed(texts(300, "%03d")) + `."}}`},
		{"of wide characters", `{"type":"string","enum":[` + texts(300, wide) + `]}`, `{"type":"string","description":"One of ` + listed(texts(300, wide)) + `."}`},
		{"with one beginning", `{"type":"string","enum":[` + texts(300, "abcd%03d.") + `]}`, ``},
		{"that are few", `{"type":"string","enum":[` + texts(200, "%03d") + `]}`, ``},
		{"of numbers", `{"type":"integer","enum":[` + strings.ReplaceAll(texts(300, "1%03d"), `"`, ``) + `]}`, ``},
		{"and a number, in a choice that has to stay", `{"enum":[` + texts(300, "%03d") + `,5],"anyOf":[{"minLength":1},{"minimum":1,"not":{"$ref":"#/properties/p/anyOf/0"}}]}`, ``},
	} {
		for mode, want := range map[string]string{"ANY": test.want, "VALIDATED": "", "AUTO": ""} {
			if want == "" {
				want = test.schema
			}
			made := forGemini(callFor(mode, test.schema, "1"))
			if got := gjson.GetBytes(made, "tools.0.functionDeclarations.0.parametersJsonSchema.properties.p").Raw; got != want {
				t.Errorf("a list %s, %s:\n got %.200s\nwant %.200s", test.name, mode, got, want)
			}
			if again := forGemini(made); string(again) != string(made) {
				t.Errorf("a list %s, %s: changes again", test.name, mode)
			}
		}
	}
}

// TestWhatIsTooLargeBecomesAText has Gemini write the arguments of the largest functions of a forced call, and an
// answer, as a text by the client's schema where Google refuses all other forms, and reads them back. What fits
// beside them keeps its form, and so does every function that Google doesn't hold a call to.
func TestWhatIsTooLargeBecomesAText(t *testing.T) {
	wide := func(count int) string {
		fields := make([]string, count)
		for index := range fields {
			fields[index] = fmt.Sprintf(`"field_%03d":{"type":"string"}`, index)
		}
		return `{"type":"object","properties":{` + strings.Join(fields, ",") + `}}`
	}
	const small = `{"type":"object","properties":{"tags":{"type":"array","items":{"type":"string"},"maxItems":9}}}`
	text := func(property, what, schema string) string {
		return `{"type":"object","properties":{"` + property + `":{"type":"string","description":"` + what + `, by this JSON Schema: ` + strings.ReplaceAll(schema, `"`, `\"`) + `\n` + rule + `"}},"required":["` + property + `"]}`
	}
	arguments := func(schema string) string { return text("arguments", "The arguments of the function", schema) }
	for _, test := range []struct {
		name, mode string
		schemas    []string
		want       []string // Nothing for one that keeps its form.
	}{
		{"one function", "ANY", []string{wide(400)}, []string{arguments(wide(400))}},
		{"the largest", "ANY", []string{wide(150), wide(250), small}, []string{"", arguments(wide(250)), ""}},
		{"the largest two", "ANY", []string{wide(300), wide(100), wide(310)}, []string{arguments(wide(300)), "", arguments(wide(310))}},
		{"a strict call", "VALIDATED", []string{wide(400)}, []string{""}},
		{"an optional call", "AUTO", []string{wide(400)}, []string{""}},
	} {
		got := gjson.GetBytes(forGemini(functions(test.mode, test.schemas...)), "tools.0.functionDeclarations.#.parametersJsonSchema").Array()
		for index, want := range test.want {
			if want == "" {
				want = test.schemas[index]
			}
			if got[index].Raw != want {
				t.Errorf("%s, function %d:\n got %.300s\nwant %.300s", test.name, index, got[index].Raw, want)
			}
		}
	}

	for name, answer := range map[string]struct{ request, want string }{
		"an answer": {`{"generationConfig":{"responseMimeType":"application/json","responseJsonSchema":` + wide(400) + `}}`,
			`{"generationConfig":{"responseMimeType":"application/json","responseJsonSchema":` + text("json", "The answer", wide(400)) + `}}`},
		"an answer beside a tool of Gemini": {`{"tools":[{"googleSearch":{}}],"generationConfig":{"responseMimeType":"application/json","responseJsonSchema":` + wide(400) + `}}`, ""},
	} {
		if answer.want == "" {
			answer.want = answer.request
		}
		if got := string(forGemini([]byte(answer.request))); got != answer.want {
			t.Errorf("%s:\n got %.300s\nwant %.300s", name, got, answer.want)
		}
	}

	// Nothing takes more room than the request has for it.
	values := make([]string, 9000)
	for index := range values {
		values[index] = fmt.Sprintf(`"%04d"`, index)
	}
	if large := functions("ANY", `{"type":"object","properties":{"id":{"enum":[`+strings.Join(values, ",")+`]}}}`); string(forGemini(large)) != string(large) {
		t.Error("a function without room for its text changed")
	}

	const called = `{"field_001":"é \"b\"\n","n":12345678901234567890}`
	body, forms := ForGemini(argumentsFor("ANY", wide(400), called))
	if got, want := gjson.GetBytes(body, "contents.1.parts.1.functionCall.args").Raw, `{"arguments":"`+strings.NewReplacer(`"`, `\"`, `\`, `\\`).Replace(called)+`"}`; got != want {
		t.Errorf("an earlier call holds %s, want %s", got, want)
	}
	for wrote, want := range map[string]string{
		`{"arguments":"{\"field_001\": \"a\"}"}`:   `{"field_001":"a"}`,
		`{"arguments":"{{\"field_001\": \"a\"}}"}`: `{"field_001":"a"}`,
		`{"arguments":"{{\"a\": {\"b\": 1}}}"}`:    `{"a":{"b":1}}`,
		`{"arguments":"{{\"a\": 1}"}`:              `{"a":1}`,
		`{"arguments":"{}"}`:                       `{}`,
		`{"arguments":"none"}`:                     `{"arguments":"none"}`,
		`{"field_001":"a"}`:                        `{"field_001":"a"}`,
	} {
		if got := forms.Arguments("f", wrote); got != want {
			t.Errorf("%s: the client gets %s, want %s", wrote, got, want)
		}
	}
}
