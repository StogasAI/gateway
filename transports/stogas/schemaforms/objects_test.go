package schemaforms

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

// callFor returns a request with a function that takes the schema as p, at a mode of function calling, after an
// earlier call with a value of it.
func callFor(mode, schema, value string) []byte {
	return argumentsFor(mode, `{"type":"object","properties":{"p":`+schema+`}}`, `{"p":`+value+`}`)
}

func argumentsFor(mode, schema, arguments string) []byte {
	return []byte(`{"contents":[{"role":"user","parts":[{"text":"Go."}]},{"role":"model","parts":[{"text":"I do."},{"functionCall":{"name":"f","args":` + arguments +
		`}},{"functionCall":{"name":"other","args":` + arguments + `}}]}],"tools":[{"functionDeclarations":[{"name":"f","parametersJsonSchema":` + schema +
		`},{"name":"other","parametersJsonSchema":{"type":"object","properties":{"p":{"type":"string"}}}}]}],"toolConfig":{"functionCallingConfig":{"mode":"` + mode + `"}}}`)
}

// entries is what a map becomes in a call that the request forces, with the schema of its values.
func entries(values string) string {
	return `{"description":"The entries of an object, each with its name and its value.","type":"array","items":{"type":"object","properties":{"name":{"type":"string"},"value":` + values + `},"required":["name","value"]}}`
}

// TestGeminiGetsObjectsThatItCanWrite writes an object whose properties the schema leaves open as a text, and in a
// call that Google holds to the schema a map as the list of its entries. Everything else keeps the client's form.
func TestGeminiGetsObjectsThatItCanWrite(t *testing.T) {
	const branch = `{"type":"string","description":"` + rule + `"}`
	for _, test := range []struct{ name, schema, want, held string }{
		{"an open object", `{"type":"object"}`, text, text},
		{"one that says so", `{"type":"object","properties":{},"additionalProperties":true}`, text, text},
		{"one of any values", `{"type":"object","additionalProperties":{}}`, text, text},
		{"one of values with a note", `{"type":"object","additionalProperties":{"description":"D"},"minProperties":1}`, text, text},
		{"one with notes", `{"type":"object","title":"T","description":"D \"d\"","default":{"a":1},"readOnly":true}`,
			`{"title":"T","description":"D \"d\"\n` + rule + `","readOnly":true,"type":"string"}`, ""},
		{"one that can be null", `{"type":["object","null"],"description":"D"}`, `{"description":"D","anyOf":[` + branch + `,{"type":"null"}]}`, ""},
		{"one that is nullable", `{"type":"object","nullable":true}`, `{"nullable":true,"description":"` + rule + `","type":"string"}`, ""},
		{"one or a list of numbers or a text", `{"type":["array","object","string"],"items":{"type":"number"},"additionalProperties":true}`, `{"anyOf":[` + branch + `,{"type":["array","string"],"items":{"type":"number"}}]}`, ""},
		{"one or a text", `{"anyOf":[{"type":"string"},{"type":"object"}]}`, `{"anyOf":[{"type":"string"},` + text + `]}`, ""},
		{"a list of them", `{"type":"array","items":{"type":"object"}}`, `{"type":"array","items":` + text + `}`, ""},
		{"a tuple of them", `{"type":"array","prefixItems":[{"type":"object"},{"type":"string"}],"items":false}`, `{"type":"array","prefixItems":[` + text + `,{"type":"string"}],"items":false}`, ""},
		{"a map of them", `{"type":"object","additionalProperties":{"type":"object"}}`, `{"type":"object","additionalProperties":` + text + `}`, entries(text)},
		{"one in an object", `{"type":"object","properties":{"a":{"type":"object"}},"required":["a"]}`, `{"type":"object","properties":{"a":` + text + `},"required":["a"]}`, ""},
		{"one with an anchor and definitions", `{"type":"object","$anchor":"a","$defs":{"A":{"type":"string"}},"definitions":{},"x-order":1}`,
			`{"$anchor":"a","$defs":{"A":{"type":"string"}},"definitions":{},"description":"` + rule + `","type":"string"}`, ""},

		{"a map", `{"type":"object","additionalProperties":{"type":"integer"}}`, "", entries(`{"type":"integer"}`)},
		{"a map or null", `{"type":["object","null"],"title":"T","additionalProperties":{"type":"integer"}}`, "",
			`{"title":"T","anyOf":[` + strings.Replace(entries(`{"type":"integer"}`), `{"description":"The entries of an object, each with its name and its value.","type":"array"`, `{"type":"array","description":"The entries of an object, each with its name and its value."`, 1) + `,{"type":"null"}]}`},
		{"a map of maps", `{"type":"object","description":"D","additionalProperties":{"type":"object","additionalProperties":{"type":"string"}}}`, "",
			strings.Replace(entries(entries(`{"type":"string"}`)), `"The`, `"D\nThe`, 1)},

		{"an object without properties", `{"type":"object","additionalProperties":false}`, "", ""},
		{"an object with properties", `{"type":"object","properties":{"a":{"type":"string"}},"additionalProperties":true}`, "", ""},
		{"an object among values", `{"type":"object","enum":[{"a":1}]}`, "", ""},
		{"a map of missing values", `{"type":"object","additionalProperties":{"not":{}}}`, "", ""},
		{"any value", `{}`, "", ""},
		{"true", `true`, "", ""},
		{"a schema that states a rule itself", `{"type":"array","items":{"type":"object"},"contains":{},"description":"` + rule + `"}`, "", ""},
		{"a schema that states the other rule itself", `{"type":"array","items":{"type":"object"},"description":"D\nThe entries of an object, each with its name and its value."}`, "", ""},
	} {
		if test.want == "" {
			test.want = test.schema
		}
		if test.held == "" {
			test.held = test.want
		}
		for mode, want := range map[string]string{"AUTO": test.want, "VALIDATED": test.held, "ANY": test.held} {
			if got := forGemini(callFor(mode, test.schema, "1")); string(got) != string(callFor(mode, want, "1")) {
				t.Errorf("%s, %s:\n got %s\nwant %s", test.name, mode, got, callFor(mode, want, "1"))
			}
		}
		// Google holds an answer to its schema, in which Gemini writes the names of a map right.
		if got := forGemini(answerFor(test.schema)); string(got) != string(answerFor(test.want)) {
			t.Errorf("%s, of an answer:\n got %s\nwant %s", test.name, got, answerFor(test.want))
		}
	}
}

// TestReferencesReachTheSameSchemas keeps the client's form where a reference leads into what another form leaves
// out, and changes what a reference leads to.
func TestReferencesReachTheSameSchemas(t *testing.T) {
	for _, test := range []struct{ name, schema, want string }{
		{"into a map", `{"type":"object","properties":{"a":{"type":"object","additionalProperties":{"type":"integer"}},"b":{"$ref":"#/properties/a/additionalProperties"},"c":{"type":"object"}}}`, ""},
		{"from the address of the whole schema", `{"$id":"https://example.com/a","type":"object","properties":{"a":{"$ref":"#/$defs/A"}},"$defs":{"A":{"type":"object"}}}`,
			`{"$id":"https://example.com/a","type":"object","properties":{"a":{"$ref":"#/$defs/A"}},"$defs":{"A":` + text + `}}`},
		{"from the address of a schema inside", `{"type":"object","properties":{"a":{"$id":"https://example.com/a","type":"object","properties":{"b":{"$ref":"#/properties/c"},"c":{"type":"object"}}},"b":{"type":"object"}}}`, ""},
		{"to a map", `{"type":"object","properties":{"a":{"$ref":"#/$defs/A"}},"$defs":{"A":{"type":"object","additionalProperties":{"$ref":"#/$defs/B"}},"B":{"type":"object"}}}`,
			`{"type":"object","properties":{"a":{"$ref":"#/$defs/A"}},"$defs":{"A":` + entries(`{"$ref":"#/$defs/B"}`) + `,"B":` + text + `}}`},
	} {
		if test.want == "" {
			test.want = test.schema
		}
		if got := forGemini(argumentsFor("ANY", test.schema, "{}")); string(got) != string(argumentsFor("ANY", test.want, "{}")) {
			t.Errorf("a reference %s:\n got %s\nwant %s", test.name, got, argumentsFor("ANY", test.want, "{}"))
		}
	}
}

// TestAFunctionStillTakesAnObject keeps the arguments of a function that says nothing of them, as one without
// parameters does. Google takes no function whose arguments are a text.
func TestAFunctionStillTakesAnObject(t *testing.T) {
	for _, schema := range []string{
		`{"type":"object"}`,
		`{"type":"object","additionalProperties":{"type":"string"}}`,
		`{"$ref":"#/$defs/A","$defs":{"A":{"type":"object","properties":{}}}}`,
	} {
		for _, mode := range []string{"AUTO", "ANY"} {
			request := argumentsFor(mode, schema, `{"a":{"b":1}}`)
			if got, objects := ForGemini(request); string(got) != string(request) || objects.Arguments("f", `{"a":"{\"b\":1}"}`) != `{"a":"{\"b\":1}"}` {
				t.Errorf("%s: %s", mode, got)
			}
		}
	}
}

// TestObjectsComeBack writes an earlier value as Gemini would, and reads what Gemini writes as the client's.
func TestObjectsComeBack(t *testing.T) {
	const open, numbers = `{"type":"object"}`, `{"type":"object","additionalProperties":{"type":"integer"}}`
	for _, test := range []struct{ name, mode, schema, gemini, client string }{
		{"an open object", "AUTO", open, `"{\"a\":{\"b\":[1,\"c\\n\\\"d\\\"\"]}}"`, `{"a":{"b":[1,"c\n\"d\""]}}`},
		{"an exact number and a wide character", "AUTO", open, `"{\"id\":12345678901234567890,\"é\":\"\\u00e9😀\"}"`, `{"id":12345678901234567890,"é":"\u00e9😀"}`},
		{"no properties", "ANY", open, `"{}"`, `{}`},
		{"an object or null", "AUTO", `{"type":["object","null"]}`, `null`, `null`},
		{"an object or a text", "AUTO", `{"anyOf":[{"type":"string"},{"type":"object"}]}`, `"a: {b}"`, `"a: {b}"`},
		{"objects in a list", "AUTO", `{"type":"array","items":{"type":"object"}}`, `["{\"a\":1}","{\"b\":2}"]`, `[{"a":1},{"b":2}]`},
		{"an object in a tuple", "AUTO", `{"type":"array","prefixItems":[{"type":"string"},{"type":"object"}]}`, `["{}","{\"a\":1}","{}"]`, `["{}",{"a":1},"{}"]`},
		{"objects in a map", "AUTO", `{"type":"object","additionalProperties":{"type":"object"}}`, `{"a":"{\"b\":1}"}`, `{"a":{"b":1}}`},
		{"objects behind references", "AUTO", `{"$ref":"#/properties/p/$defs/A","$defs":{"A":{"type":"object","properties":{"next":{"$ref":"#/properties/p/$defs/A"},"data":{"type":"object"}}}}}`,
			`{"next":{"next":{"data":"{\"a\":1}"},"data":"{}"}}`, `{"next":{"next":{"data":{"a":1}},"data":{}}}`},
		{"an object behind a loop of references", "AUTO", `{"$ref":"#/properties/p/$defs/A","$defs":{"A":{"anyOf":[{"$ref":"#/properties/p/$defs/A"},{"type":"object"}]}}}`, `"{\"a\":1}"`, `{"a":1}`},
		{"objects of one of two kinds", "AUTO", `{"anyOf":[{"type":"object","properties":{"kind":{"enum":["a"]},"with":{"type":"object"}}},{"type":"object","properties":{"kind":{"enum":["b"]},"with":{"type":"string"}}}]}`,
			`{"kind":"a","with":"{\"b\":1}"}`, `{"kind":"a","with":{"b":1}}`},
		{"an object with properties or an open one", "AUTO", `{"anyOf":[{"type":"object","properties":{"a":{"type":"integer"}}},{"type":"object"}]}`, `{"a":1}`, `{"a":1}`},
		{"an object beside a text that looks like one", "ANY", `{"type":"object","properties":{"text":{"type":"string"},"data":{"type":"object"}}}`,
			`{"text":"{\"a\":1}","data":"{\"b\":2}"}`, `{"text":"{\"a\":1}","data":{"b":2}}`},
		{"objects in a list of names and values", "ANY", `{"type":"array","items":{"type":"object","properties":{"name":{"type":"string"},"value":{"type":"object"}}}}`,
			`[{"name":"a","value":"{\"b\":1}"}]`, `[{"name":"a","value":{"b":1}}]`},
		{"a value that the schema does not know", "AUTO", `{"type":"object","properties":{"a":{"type":"object"}}}`, `{"b":"{\"c\":1}"}`, `{"b":"{\"c\":1}"}`},

		{"a map", "ANY", numbers, `[{"name":"Content-Type","value":1},{"name":"a b","value":2}]`, `{"Content-Type":1,"a b":2}`},
		{"a map without entries", "ANY", numbers, `[]`, `{}`},
		{"a map of open objects", "ANY", `{"type":"object","additionalProperties":{"type":"object"}}`, `[{"name":"a-b","value":"{\"c\":1}"}]`, `{"a-b":{"c":1}}`},
		{"a map of maps", "ANY", `{"type":"object","additionalProperties":` + numbers + `}`, `[{"name":"a","value":[{"name":"b-c","value":1}]}]`, `{"a":{"b-c":1}}`},
		{"a map or a list", "ANY", `{"anyOf":[` + numbers + `,{"type":"array","items":{"type":"integer"}}]}`, `[1,2]`, `[1,2]`},
		{"a map in an optional call", "AUTO", numbers, `{"Content-Type":1}`, `{"Content-Type":1}`},
		{"names that start with digits", "ANY", `{"type":"object","properties":{"1_a":{"type":"object"},"2nd":{"type":"integer"}}}`, `{"1_a":"{\"b\":1}","2nd":3}`, `{"1_a":{"b":1},"2nd":3}`},
	} {
		request, objects := ForGemini(callFor(test.mode, test.schema, test.client))
		if got := gjson.GetBytes(request, "contents.1.parts.1.functionCall.args.p").Raw; got != test.gemini {
			t.Errorf("%s: an earlier call holds %s, want %s", test.name, got, test.gemini)
		}
		if got := objects.Arguments("f", `{"p":`+test.gemini+`}`); got != `{"p":`+test.client+`}` {
			t.Errorf("%s: the client gets %s, want %s", test.name, got, test.client)
		}
		if other := gjson.GetBytes(request, "contents.1.parts.2.functionCall.args.p").Raw; other != test.client || objects.Arguments("other", `{"p":"{}"}`) != `{"p":"{}"}` {
			t.Errorf("%s: the call of a function without objects holds %s", test.name, other)
		}
	}
}

// TestGeminiWritesObjectsInOtherWays reads what Gemini also writes for an object, and leaves what holds none.
func TestGeminiWritesObjectsInOtherWays(t *testing.T) {
	const open, numbers = `{"type":"object"}`, `{"type":"object","additionalProperties":{"type":"integer"}}`
	for _, test := range []struct{ name, mode, schema, gemini, client string }{
		{"with line ends", "AUTO", open, `"\n{\n  \"a\": [1, 2]\n}\n"`, `{"a":[1,2]}`},
		{"as an object after all", "AUTO", open, `{"a":"{}"}`, `{"a":"{}"}`},
		{"as a list", "AUTO", open, `"[{\"a\":1}]"`, `[{"a":1}]`},
		{"with a bracket too few at the end", "AUTO", open, `"{\"a\":{\"b\":[1,2]}"`, `{"a":{"b":[1,2]}}`},
		{"with brackets too few in the middle", "AUTO", open, `"{\"a\":[{\"b\":{\"c\":1]}"`, `{"a":[{"b":{"c":1}}]}`},
		{"with a bracket too many", "AUTO", open, `"{\"a\":[1]}}"`, `{"a":[1]}`},
		{"with a bracket too many in the middle", "AUTO", open, `"{\"a\":[1]],\"b\":2}"`, `{"a":[1],"b":2}`},
		{"with brackets in the wrong order", "AUTO", open, `"{\"a\":[1}]"`, `{"a":[1]}`},
		{"with the last brackets missing", "AUTO", open, `"{\"a\":[[1"`, `{"a":[[1]]}`},
		{"with a bracket too few and brackets in a text", "AUTO", open, `"{\"a\":\"]}\\\"}\",\"b\":[1}"`, `{"a":"]}\"}","b":[1]}`},
		{"with a comma behind it", "AUTO", open, `"{\"a\":1},"`, `{"a":1}`},
		{"as a list with a comma and a line end behind it", "AUTO", open, `"[1, 2],\n"`, `[1,2]`},
		{"escaped twice", "AUTO", open, `"{\\\"a\\\": {\\\"b\\\": [1, 2]}}"`, `{"a":{"b":[1,2]}}`},
		{"escaped twice with a quote and a line end in a text", "ANY", open, `"{\\\"a\\\": \\\"b \\\\\\\"c\\\\\\\"\\\\n\\\"}"`, `{"a":"b \"c\"\n"}`},
		{"escaped twice with a bracket too few", "AUTO", open, `"{\\\"a\\\":[1}"`, `{"a":[1]}`},
		{"escaped three times", "AUTO", open, `"{\\\\\\\"a\\\\\\\":1}"`, `{"a":1}`},
		{"escaped twice in part", "AUTO", open, `"{\\\"a\": 1}"`, `"{\\\"a\": 1}"`},
		{"as a path in brackets", "AUTO", open, `"{C:\\temp}"`, `"{C:\\temp}"`},
		{"as prose", "AUTO", open, `"the object a"`, `"the object a"`},
		{"as code", "AUTO", open, `"{a: 1}"`, `"{a: 1}"`},
		{"in part", "AUTO", open, `"{\"a\": \"b"`, `"{\"a\": \"b"`},
		{"up to a backslash", "AUTO", open, `"{\"a\": \"\\"`, `"{\"a\": \"\\"`},
		{"as a number", "AUTO", open, `"12"`, `"12"`},
		{"as a list of texts", "ANY", open, `["{}"]`, `["{}"]`},
		{"as two", "AUTO", open, `"{\"a\":1}{\"b\":2}"`, `"{\"a\":1}{\"b\":2}"`},
		{"as an empty text", "AUTO", open, `""`, `""`},
		{"with brackets alone", "AUTO", open, `"}]{["`, `"}]{["`},

		{"a map with a name twice", "ANY", numbers, `[{"name":"a","value":1},{"name":"b","value":2},{"name":"a","value":3}]`, `{"b":2,"a":3}`},
		{"a map where an open object can stand too", "ANY", `{"anyOf":[` + open + `,` + numbers + `]}`, `[{"name":"a-b","value":1}]`, `{"a-b":1}`},
		{"a map where a list can stand too", "ANY", `{"anyOf":[` + numbers + `,{"type":"array","items":{"type":"integer"}}]}`, `[{"name":"a-b","value":1}]`, `{"a-b":1}`},
		{"a map as an object", "ANY", numbers, `{"a-b":1}`, `{"a-b":1}`},
		{"an entry without a value", "ANY", numbers, `[{"name":"a","value":1},{"name":"b"}]`, `[{"name":"a","value":1},{"name":"b"}]`},
		{"an entry without a name", "ANY", numbers, `[{"name":1,"value":1}]`, `[{"name":1,"value":1}]`},
		{"nothing, where null can stand too", "ANY", `{"type":["object","null"],"additionalProperties":{"type":"integer"}}`, `[]`, `{}`},
		{"nothing, where a list can stand too", "ANY", `{"anyOf":[` + numbers + `,{"type":"array","items":{"type":"integer"}}]}`, `[]`, `[]`},
		{"nothing, where a list with items can stand too", "ANY", `{"anyOf":[` + numbers + `,{"type":"array","items":{"type":"integer"},"minItems":1}]}`, `[]`, `{}`},

		{"any value of a forced call", "ANY", `{}`, `"{\"a\":[1]}"`, `{"a":[1]}`},
		{"a list as any value of a forced call", "ANY", `true`, `"[1, 2]"`, `[1,2]`},
		{"a number as any value of a forced call", "ANY", `{}`, `"12"`, `"12"`},
		{"a text as any value of a forced call", "ANY", `{"description":"D"}`, `"[draft] a"`, `"[draft] a"`},
		{"a list of anything in a forced call", "ANY", `{"type":"array"}`, `["{\"a\":1}","b"]`, `[{"a":1},"b"]`},
		{"any value of an optional call", "AUTO", `{}`, `"{\"a\":1}"`, `"{\"a\":1}"`},
		{"a text beside what no value matches", "ANY", `{"anyOf":[{"not":{}},{"type":"string"},` + numbers + `]}`, `"{\"a\":1}"`, `"{\"a\":1}"`},
	} {
		_, objects := ForGemini(callFor(test.mode, test.schema, "1"))
		if got := objects.Arguments("f", `{"p":`+test.gemini+`}`); got != `{"p":`+test.client+`}` {
			t.Errorf("%s: the client gets %s, want %s", test.name, got, test.client)
		}
	}
}

// TestAnEarlierCallCanLackArguments leaves such a call as it is, and reads the next one.
func TestAnEarlierCallCanLackArguments(t *testing.T) {
	for schema, want := range map[string]string{
		`{"type":"object","properties":{"p":{"type":"object"}}}`: `{"p":"{\"a\":1}"}`,
		`{"anyOf":[{"type":"object","properties":{"p":{}}}]}`:    `{"arguments":{"p":{"a":1}}}`,
	} {
		for _, call := range []string{`{"name":"f"}`, `{"name":"f","args":null}`, `{"args":{"p":{"a":1}}}`} {
			request := bytes.Replace(argumentsFor("AUTO", schema, `{"p":{"a":1}}`), []byte(`{"functionCall":{"name":"f"`), []byte(`{"functionCall":`+call+`},{"functionCall":{"name":"f"`), 1)
			got := forGemini(request)
			if first := gjson.GetBytes(got, "contents.1.parts.1.functionCall").Raw; first != call {
				t.Errorf("%s: %s became %s", schema, call, first)
			}
			if next := gjson.GetBytes(got, "contents.1.parts.2.functionCall.args").Raw; next != want {
				t.Errorf("%s: after %s, the next call holds %s", schema, call, next)
			}
		}
	}
}

// TestObjectsCountTheSchemasThatTheyKeep counts those of the functions and of the answer that hold objects.
func TestObjectsCountTheSchemasThatTheyKeep(t *testing.T) {
	const open = `{"type":"object","properties":{"a":{"type":"object"}}}`
	for name, body := range map[string][]byte{
		"a function":               callFor("AUTO", open, "1"),
		"an answer":                answerFor(open),
		"both":                     bytes.Replace(callFor("AUTO", open, "1"), []byte(`{`), []byte(`{"generationConfig":{"responseJsonSchema":`+open+`},`), 1),
		"a function without any":   callFor("AUTO", `{}`, "1"),
		"a request without either": []byte(`{"contents":[]}`),
	} {
		request, objects := ForGemini(body)
		want := 0
		for _, schema := range gjson.GetManyBytes(request, "tools.0.functionDeclarations.0.parametersJsonSchema", "generationConfig.responseJsonSchema") {
			if strings.Contains(schema.Raw, rule) {
				want += len(schema.Raw)
			}
		}
		if got := objects.Bytes(); got != want {
			t.Errorf("%s: counted %d bytes, want %d", name, got, want)
		}
	}
}

// TestAnAnswerComesBackWhole reads an answer in JSON, of which only a whole one is JSON.
func TestAnAnswerComesBackWhole(t *testing.T) {
	const inside = `{"type":"object","properties":{"a":{"type":"object"},"b":{"type":"string"}}}`
	for _, test := range []struct{ schema, gemini, client string }{
		{inside, `{"a": "{\"c\":1}", "b": "{}"}`, `{"a":{"c":1},"b":"{}"}`},
		{inside, `{"a":"{\"c\":1}"`, `{"a":"{\"c\":1}"`},
		{inside, ``, ``},
		{`{"type":"object"}`, `"{\"a\":{\"b\":1}}"`, `{"a":{"b":1}}`},
	} {
		_, objects := ForGemini(answerFor(test.schema))
		if !objects.ChangesAnswer() || objects.Answer(test.gemini) != test.client {
			t.Errorf("%s: %s comes back as %s", test.schema, test.gemini, objects.Answer(test.gemini))
		}
	}
	for name, request := range map[string][]byte{
		"an answer without open objects":         answerFor(`{"type":"object","properties":{"a":{"type":"string"}}}`),
		"an answer beside a search":              bytes.Replace(answerFor(inside), []byte(`{`), []byte(`{"tools":[{"googleSearch":{}},{"functionDeclarations":[{"name":"f"}]}],`), 1),
		"a function beside an answer of no JSON": callFor("AUTO", `{"type":"object"}`, "1"),
	} {
		got, objects := ForGemini(request)
		if answer := gjson.GetBytes(request, "generationConfig").Raw; gjson.GetBytes(got, "generationConfig").Raw != answer || objects.ChangesAnswer() || objects.Answer(`{"a":"{}"}`) != `{"a":"{}"}` {
			t.Errorf("%s: %s", name, got)
		}
	}
}

// TestReadingEnds stops at values that many schemas describe, which would take minutes, and leaves the rest as it
// came. A long conversation of the usual kind is read whole.
func TestReadingEnds(t *testing.T) {
	const client, gemini = `{"a":{"b":1}}`, `{"a":"{\"b\":1}"}`
	const item = `{"type":"object","properties":{"a":{"type":"object"}}}`
	many := func(value string) string { return `[` + strings.Repeat(value+`,`, 100_000) + value + `]` }
	ends := func(name string, values gjson.Result, first, last string) {
		if got := values.Array(); len(got) != 100_001 || got[0].Raw != first || got[100_000].Raw != last {
			t.Errorf("%s: %d values from %s to %s, want %s to %s", name, len(got), got[0].Raw, got[len(got)-1].Raw, first, last)
		}
	}
	const earlier = "contents.1.parts.1.functionCall.args.p"

	usual, objects := ForGemini(callFor("AUTO", `{"type":"array","items":`+item+`}`, many(client)))
	ends("a long earlier call", gjson.GetBytes(usual, earlier), gemini, gemini)
	ends("a long call", gjson.Get(objects.Arguments("f", `{"p":`+many(gemini)+`}`), "p"), client, client)

	costly := callFor("AUTO", `{"type":"array","items":{"anyOf":[`+strings.Repeat(item+`,`, 149)+item+`]}}`, many(client))
	next := []byte(`{"functionCall":{"name":"f","args":{"p":[` + client + `]}}},{"functionCall":{"name":"other"`)
	request, objects := ForGemini(bytes.Replace(costly, []byte(`{"functionCall":{"name":"other"`), next, 1))
	ends("a costly earlier call", gjson.GetBytes(request, earlier), gemini, client)
	if value := gjson.GetBytes(request, "contents.1.parts.2.functionCall.args.p.0").Raw; value != client {
		t.Errorf("after a costly earlier call, the next one holds %s", value)
	}
	ends("a costly call", gjson.Get(objects.Arguments("f", `{"p":`+many(gemini)+`}`), "p"), client, gemini)
	if got := objects.Arguments("f", `{"p":[`+gemini+`]}`); got != `{"p":[`+client+`]}` {
		t.Errorf("after a costly call, the client gets %s", got)
	}
}
