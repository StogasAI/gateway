package schemaforms

import (
	"fmt"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
)

// TestAnAnswerBesideFunctionsComesAsACall gives each request for JSON beside functions that Gemini can call another
// function for the answer, and has it call one. Where the request already forces a call, the format only goes, and a
// request without functions that Gemini can call keeps it.
func TestAnAnswerBesideFunctionsComesAsACall(t *testing.T) {
	const (
		look    = `{"name":"look","parametersJsonSchema":{"type":"object","properties":{"at":{"type":"string"}}}}`
		schema  = `{"type":"object","properties":{"text":{"type":"string"}}}`
		format  = `"responseMimeType":"application/json"`
		bySheet = format + `,"responseJsonSchema":` + schema
	)
	request := func(functions, tools, calling, generation string) string {
		return `{"contents":[],"tools":[` + tools + `{"functionDeclarations":[` + functions + `]}],` + calling + `"generationConfig":{"maxOutputTokens":5` + generation + `}}`
	}
	answer := func(name, json string) string {
		return `{"name":"` + name + `","description":"` + answerDescription + `","parametersJsonSchema":{"type":"object","properties":{"json":` + json + `},"required":["json"]}}`
	}
	mode := func(name, rest string) string {
		return `"toolConfig":{"functionCallingConfig":{"mode":"` + name + `"` + rest + `}},`
	}
	named := func(name string) string { return strings.Replace(look, "look", name, 1) }
	for _, test := range []struct{ name, request, want, function string }{
		{"by a schema", request(look, "", mode("AUTO", ""), ","+bySheet), request(look+","+answer("final_answer", schema), "", mode("ANY", ""), ""), "final_answer"},
		{"by a schema, for strict functions", request(look, "", mode("VALIDATED", ""), ","+bySheet), request(look+","+answer("final_answer", schema), "", mode("ANY", ""), ""), "final_answer"},
		{"by a schema of a number", request(look, "", mode("AUTO", ""), ","+format+`,"responseJsonSchema":{"type":"integer","exclusiveMinimum":0}`),
			request(look+","+answer("final_answer", `{"type":"integer","exclusiveMinimum":0,"minimum":1}`), "", mode("ANY", ""), ""), "final_answer"},
		{"without a schema", request(look, "", mode("AUTO", ""), ","+format), request(look+","+answer("final_answer", text), "", mode("ANY", ""), ""), "final_answer"},
		{"beside a tool of Gemini", request(look, `{"urlContext":{}},`, `"toolConfig":{"includeServerSideToolInvocations":true,"functionCallingConfig":{"mode":"AUTO"}},`, ","+bySheet),
			request(look+","+answer("final_answer", schema), `{"urlContext":{}},`, `"toolConfig":{"includeServerSideToolInvocations":true,"functionCallingConfig":{"mode":"ANY"}},`, ""), "final_answer"},
		{"beside a function of that name", request(named("final_answer")+","+named("final_answer_2"), "", mode("AUTO", ""), ","+bySheet),
			request(named("final_answer")+","+named("final_answer_2")+","+answer("final_answer_3", schema), "", mode("ANY", ""), ""), "final_answer_3"},
		{"in a turn that forces a call", request(look, "", mode("ANY", ""), ","+bySheet), request(look, "", mode("ANY", ""), ""), ""},
		{"in a turn that forces a call of one function", request(look, "", mode("ANY", `,"allowedFunctionNames":["look"]`), ","+format), request(look, "", mode("ANY", `,"allowedFunctionNames":["look"]`), ""), ""},
		{"in a turn that allows none", request(look, "", mode("NONE", ""), ","+bySheet), "", ""},
		{"beside tools of Gemini alone", `{"tools":[{"googleSearch":{}}],"generationConfig":{` + bySheet + `}}`, "", ""},
		{"beside an empty list of functions", request("", "", mode("AUTO", ""), ","+bySheet), "", ""},
		{"without tools", `{"generationConfig":{` + bySheet + `}}`, "", ""},
		{"as a text", request(look, "", mode("AUTO", ""), `,"responseMimeType":"text/plain"`), "", ""},
		{"of no format", request(look, "", mode("AUTO", ""), ""), "", ""},
	} {
		if test.want == "" {
			test.want = test.request
		}
		got, forms := ForGemini([]byte(test.request))
		if string(got) != test.want {
			t.Errorf("an answer %s:\n got %s\nwant %s", test.name, got, test.want)
		}
		for _, name := range []string{"final_answer", "final_answer_2", "final_answer_3", "look", ""} {
			if forms.GivesAnswer(name) != (name != "" && name == test.function) {
				t.Errorf("an answer %s: %q gives it: %t", test.name, name, forms.GivesAnswer(name))
			}
		}
		if forms.ChangesAnswer() != (test.function != "") {
			t.Errorf("an answer %s: the client gets another form: %t", test.name, forms.ChangesAnswer())
		}
	}
	// A request that says nothing of its calls leaves them to Gemini.
	got, _ := ForGemini([]byte(request(look, "", "", ","+format)))
	if name := gjson.GetBytes(got, "toolConfig.functionCallingConfig.mode").Str; name != "ANY" {
		t.Errorf("a request without a mode gets %q", name)
	}
}

// answerBy returns a request for an answer by a schema beside a function.
func answerBy(schema string) []byte {
	return []byte(`{"tools":[{"functionDeclarations":[{"name":"look"}]}],"generationConfig":{"responseMimeType":"application/json","responseJsonSchema":` + schema + `}}`)
}

// TestAnAnswerKeepsTheOrderOfItsSchema numbers the properties that Gemini would write too early, because it writes
// those of a call in the order of the alphabet, and gives the client an answer in the order and with the names of
// its schema, however Google's reply orders it.
func TestAnAnswerKeepsTheOrderOfItsSchema(t *testing.T) {
	object := func(properties ...string) string {
		return `{"type":"object","properties":{` + strings.Join(properties, ",") + `}}`
	}
	named := func(names ...string) string {
		var properties []string
		for _, name := range names {
			properties = append(properties, `"`+name+`":{"type":"integer"}`)
		}
		return object(properties...)
	}
	for _, test := range []struct{ name, schema, want, gemini, client string }{
		{"in the order of the alphabet", named("a", "b", "c"), "", `{"c":3,"a":1,"b":2}`, `{"a":1,"b":2,"c":3}`},
		{"with the reason first", named("reason", "answer"), named("1_reason", "answer"), `{"answer":2,"1_reason":1}`, `{"reason":1,"answer":2}`},
		{"with some in order at the end", named("z", "b", "a", "c", "d"), named("1_z", "2_b", "a", "c", "d"), `{"a":3,"1_z":1,"d":5,"2_b":2}`, `{"z":1,"b":2,"a":3,"d":5}`},
		{"with more than nine", named("l", "k", "j", "i", "h", "g", "f", "e", "d", "c", "b"), named("01_l", "02_k", "03_j", "04_i", "05_h", "06_g", "07_f", "08_e", "09_d", "10_c", "b"),
			`{"b":11,"10_c":10,"01_l":1,"09_d":9}`, `{"l":1,"d":9,"c":10,"b":11}`},
		{"with names before the letters", named("$type", "1_a", "-", "a"), named("1_$type", "2_1_a", "3_-", "a"), `{"a":4,"3_-":3,"2_1_a":2,"1_$type":1}`, `{"$type":1,"1_a":2,"-":3,"a":4}`},
		{"with capitals", named("a", "B"), named("1_a", "B"), `{"B":2,"1_a":1}`, `{"a":1,"B":2}`},
		{"with a quote and a wide character", `{"type":"object","properties":{"é\"":{"type":"integer"},"a":{"type":"integer"}},"required":["a","é\""]}`,
			`{"type":"object","properties":{"1_é\"":{"type":"integer"},"a":{"type":"integer"}},"required":["a","1_é\""]}`, `{"a":2,"1_é\"":1}`, `{"é\"":1,"a":2}`},
		{"with objects inside", object(`"b":`+named("d", "c"), `"a":{"type":"array","items":`+named("f", "e")+`}`), object(`"1_b":`+named("1_d", "c"), `"a":{"type":"array","items":`+named("1_f", "e")+`}`),
			`{"a":[{"e":2,"1_f":1},{"e":3}],"1_b":{"c":2,"1_d":1}}`, `{"b":{"d":1,"c":2},"a":[{"f":1,"e":2},{"e":3}]}`},
		{"with a choice and what must be there", `{"anyOf":[{"type":"object","properties":{"b":{"type":"integer"},"a":{"type":"integer"}},"required":["a","b"]},` + named("d", "c") + `]}`,
			`{"anyOf":[{"type":"object","properties":{"1_b":{"type":"integer"},"a":{"type":"integer"}},"required":["a","1_b"]},` + named("1_d", "c") + `]}`, `{"c":2,"1_d":1}`, `{"d":1,"c":2}`},
		{"beside other names", `{"type":"object","properties":{"b":{"type":"integer"},"a":{"type":"integer"}},"additionalProperties":{"type":"integer"}}`,
			`{"type":"object","properties":{"1_b":{"type":"integer"},"a":{"type":"integer"}},"additionalProperties":{"type":"integer"}}`, `{"a":2,"9_x":4,"1_b":1,"x":3}`, `{"b":1,"9_x":4,"a":2,"x":3}`},
		{"with a schema that has an address of its own", object(`"b":{"$id":"https://example.com/b","type":"object","properties":{"d":{"$ref":"#/properties/c"},"c":{"type":"integer"}}}`, `"a":{"type":"integer"}`), "",
			`{"b":{"c":2,"d":1},"a":1}`, `{"b":{"c":2,"d":1},"a":1}`},
	} {
		request, forms := ForGemini(answerBy(test.schema))
		got := gjson.GetBytes(request, "tools.0.functionDeclarations.1.parametersJsonSchema.properties.json").Raw
		if test.want == "" {
			test.want = test.schema
		}
		if got != test.want {
			t.Errorf("an answer %s:\n got %s\nwant %s", test.name, got, test.want)
		}
		if back := forms.Answer(`{"json": ` + test.gemini + `}`); back != test.client {
			t.Errorf("an answer %s: the client gets %s, want %s", test.name, back, test.client)
		}
	}
}

// TestReferencesFollowNumberedNames leads each reference of an answer to what it led to, through names that got a
// number, from definitions and from allOf, which Google checks although it ignores it.
func TestReferencesFollowNumberedNames(t *testing.T) {
	const at = `{"$ref":"#/properties/json`
	for _, test := range []struct{ schema, want, gemini, client string }{
		{`{"type":"object","properties":{"c":{"$ref":"#/$defs/A"},"b":{"$ref":"#/properties/a/properties/z"},"a":{"type":"object","properties":{"z":{"type":"integer"},"y":{"type":"integer"}}}},` +
			`"$defs":{"A":{"type":"object","properties":{"q":{"type":"integer"},"p":{"$ref":"#/properties/c"}}}}}`,
			`{"type":"object","$defs":{"A":{"type":"object","properties":{"1_q":{"type":"integer"},"p":` + at + `/properties/1_c"}}}},"properties":{"json":{"type":"object","properties":{"1_c":{"$ref":"#/$defs/A"},` +
				`"2_b":` + at + `/properties/a/properties/1_z"},"a":{"type":"object","properties":{"1_z":{"type":"integer"},"y":{"type":"integer"}}}}}},"required":["json"]}`,
			`{"a":{"y":2,"1_z":1},"2_b":3,"1_c":{"p":{"1_q":6},"1_q":5}}`, `{"c":{"q":5,"p":{"q":6}},"b":3,"a":{"z":1,"y":2}}`},
		{`{"type":"object","properties":{"z":{"allOf":[{"properties":{"x":{"type":"integer"}}}]},"b":{"$ref":"#/properties/z/allOf/0/properties/x"},"a":{"type":"object","properties":{"c":{"type":"integer"}},"allOf":[{"$ref":"#/properties/z"}]}}}`,
			`{"type":"object","properties":{"json":{"type":"object","properties":{"1_z":{"allOf":[{"properties":{"x":{"type":"integer"}}}]},"2_b":` + at + `/properties/1_z/allOf/0/properties/x"},` +
				`"a":{"type":"object","properties":{"c":{"type":"integer"}},"allOf":[` + at + `/properties/1_z"}]}}}},"required":["json"]}`,
			`{"a":{"c":1},"2_b":3,"1_z":{"x":2}}`, `{"z":{"x":2},"b":3,"a":{"c":1}}`},
		{`{"$id":"https://example.com/answer","type":"object","properties":{"b":{"type":"integer"},"a":{"$ref":"#/properties/b"}},"examples":[{"$ref":"#/nothing"}]}`,
			`{"type":"object","$id":"https://example.com/answer","properties":{"json":{"type":"object","properties":{"1_b":{"type":"integer"},"a":` + at + `/properties/1_b"}},"examples":[` + at + `/nothing"}]}},"required":["json"]}`,
			`{"a":2,"1_b":1}`, `{"b":1,"a":2}`},
	} {
		request, forms := ForGemini(answerBy(test.schema))
		if got := gjson.GetBytes(request, "tools.0.functionDeclarations.1.parametersJsonSchema").Raw; got != test.want {
			t.Errorf("%s:\n got %s\nwant %s", test.schema, got, test.want)
		}
		if back := forms.Answer(`{"json":` + test.gemini + `}`); back != test.client {
			t.Errorf("%s: the client gets %s, want %s", test.schema, back, test.client)
		}
	}
}

// TestAnAnswerComesOutOfItsProperty reads an answer that came as a call: any value of the schema, and an object that
// Gemini wrote as a text where the request has no schema. What has another form stays as it came.
func TestAnAnswerComesOutOfItsProperty(t *testing.T) {
	_, list := ForGemini(answerBy(`{"type":"array","items":{"type":"object"}}`))
	_, bare := ForGemini([]byte(`{"tools":[{"functionDeclarations":[{"name":"look"}]}],"generationConfig":{"responseMimeType":"application/json"}}`))
	for _, test := range []struct {
		forms          *Forms
		gemini, client string
	}{
		{list, `{"json":["{\"b\":1,\"a\":2}","{}"]}`, `[{"b":1,"a":2},{}]`},
		{list, `{"json":[]}`, `[]`},
		{list, `{"json":null}`, `null`},
		{list, `["{\"a\":1}"]`, `["{\"a\":1}"]`},
		{list, `{"json":[],"more":1}`, `{"json":[],"more":1}`},
		{list, `{"json":[`, `{"json":[`},
		{list, `{}`, `{}`},
		{list, ``, ``},
		{bare, `{"json":"{\"b\": {\"c\": [1, 2]}, \"a\": 12345678901234567890}"}`, `{"b":{"c":[1,2]},"a":12345678901234567890}`},
		{bare, `{"json":"[1, 2]"}`, `[1,2]`},
		{bare, `{"json":{"a":1}}`, `{"a":1}`},
		{bare, `{"json":"It is sunny."}`, `"It is sunny."`},
		{bare, `{"a":1}`, `{"a":1}`},
	} {
		if got := test.forms.Answer(test.gemini); got != test.client {
			t.Errorf("%s: the client gets %s, want %s", test.gemini, got, test.client)
		}
	}
}

// TestAnAnswerSharesTheRoomOfTheFunctions leaves the function of an answer and the client's functions the room of
// one grammar, because a forced call can choose each.
func TestAnAnswerSharesTheRoomOfTheFunctions(t *testing.T) {
	const items = `{"type":"object","properties":{"list":{"type":"array","items":{"type":"object","properties":{"id":{"type":"string"},"name":{"type":"string"}}},"maxItems":%d}}}`
	look := func(count int) string {
		return `{"tools":[{"functionDeclarations":[{"name":"look","parametersJsonSchema":` + fmt.Sprintf(items, count) + `}]}],"toolConfig":{"functionCallingConfig":{"mode":"AUTO"}}`
	}
	for _, test := range []struct{ request, want string }{
		{look(500) + `}`, "[500 0]"},
		{look(150) + `,"generationConfig":{"responseMimeType":"application/json","responseJsonSchema":` + fmt.Sprintf(items, 60) + `}}`, "[0 60]"},
		{look(60) + `,"generationConfig":{"responseMimeType":"application/json","responseJsonSchema":` + fmt.Sprintf(items, 150) + `}}`, "[60 0]"},
	} {
		made := gjson.ParseBytes(forGemini([]byte(test.request)))
		limits := []int64{made.Get("tools.0.functionDeclarations.0.parametersJsonSchema.properties.list.maxItems").Int(),
			made.Get("tools.0.functionDeclarations.1.parametersJsonSchema.properties.json.properties.list.maxItems").Int()}
		if got := fmt.Sprint(limits); got != test.want {
			t.Errorf("%s: the limits %s are left, not %s", test.request, got, test.want)
		}
	}
}
