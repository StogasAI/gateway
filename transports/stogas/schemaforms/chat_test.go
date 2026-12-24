package schemaforms

import (
	"testing"
)

// TestAnOpenModelGetsAFunctionForItsAnswer gives each request for JSON beside functions another function for the
// answer, which the server has the model call where it can. Where the request already forces a call, the format only
// goes, and a request without functions, or whose model may call none, keeps it.
func TestAnOpenModelGetsAFunctionForItsAnswer(t *testing.T) {
	const (
		look    = `{"type":"function","function":{"name":"look","parameters":{"type":"object","properties":{"at":{"type":"string"}}}}}`
		schema  = `{"type":"object","properties":{"text":{"type":"string"},"by":{"$ref":"#/$defs/by"}},"required":["text"],"$defs":{"by":{"type":["string","null"]}}}`
		list    = `{"type":"array","items":{"type":"string"}}`
		started = "Gives the final answer to the user. Always answer by calling it, never in plain text, as soon as no other function has to be called first."
	)
	request := func(tools, choice, format string) string {
		if choice != "" {
			choice = `,"tool_choice":` + choice
		}
		if format != "" {
			format = `,"response_format":` + format
		}
		return `{"model":"m","messages":[],"tools":[` + tools + `]` + choice + format + `}`
	}
	bySchema := func(more string) string {
		return `{"type":"json_schema","json_schema":{"name":"reply"` + more + `}}`
	}
	answer := func(name, description, parameters string) string {
		return `,{"type":"function","function":{"name":"` + name + `","description":"` + description + `","parameters":` + parameters + `}}`
	}
	inText := func(description string) string {
		return `{"type":"object","properties":{"json":{"type":"string","description":"` + description + `"}},"required":["json"]}`
	}
	const (
		object = `A string that holds a JSON object, such as {\"name\": \"value\"}.`
		held   = `A string that holds the answer in JSON by this schema: `
	)
	named := `{"type":"function","function":{"name":"look"}}`
	taken := `{"type":"function","function":{"name":"final_answer"}},{"type":"function","function":{"name":"final_answer_2"}}`
	for name, test := range map[string]struct {
		request   string
		want, any string // The body where the server can force a call, and where it can't if that differs.
		answer    Answer
	}{
		"by a schema": {request(look, "", bySchema(`,"schema":`+schema)),
			request(look+answer("final_answer", started, schema), `"required"`, ""), request(look+answer("final_answer", started, schema), "", ""), Answer{"final_answer", false}},
		"by a schema, with a choice of none": {request(look, `"auto"`, bySchema(`,"schema":`+schema)),
			request(look+answer("final_answer", started, schema), `"required"`, ""), request(look+answer("final_answer", started, schema), `"auto"`, ""), Answer{"final_answer", false}},
		"by a strict schema that says what it is": {request(look, "", bySchema(`,"description":"A \"reply\".","strict":true,"schema":`+schema)),
			request(look+answer("final_answer", started+`\nA \"reply\".`, schema+`,"strict":true`), `"required"`, ""), request(look+answer("final_answer", started+`\nA \"reply\".`, schema+`,"strict":true`), "", ""), Answer{"final_answer", false}},
		"by a schema that is not strict": {request(look, "", bySchema(`,"strict":false,"schema":`+schema)),
			request(look+answer("final_answer", started, schema), `"required"`, ""), request(look+answer("final_answer", started, schema), "", ""), Answer{"final_answer", false}},
		"by a schema of a list": {request(look, "", bySchema(`,"strict":true,"schema":`+list)),
			request(look+answer("final_answer", started, inText(held+`{\"type\":\"array\",\"items\":{\"type\":\"string\"}}`)), `"required"`, ""), request(look+answer("final_answer", started, inText(held+`{\"type\":\"array\",\"items\":{\"type\":\"string\"}}`)), "", ""), Answer{"final_answer", true}},
		"by a schema that names no property": {request(look, "", bySchema(`,"schema":{"type":"object","properties":{}}`)),
			request(look+answer("final_answer", started, inText(held+`{\"type\":\"object\",\"properties\":{}}`)), `"required"`, ""), request(look+answer("final_answer", started, inText(held+`{\"type\":\"object\",\"properties\":{}}`)), "", ""), Answer{"final_answer", true}},
		"by a schema that allows null": {request(look, "", bySchema(`,"schema":{"type":["object","null"],"properties":{"a":{}}}`)),
			request(look+answer("final_answer", started, inText(held+`{\"type\":[\"object\",\"null\"],\"properties\":{\"a\":{}}}`)), `"required"`, ""), request(look+answer("final_answer", started, inText(held+`{\"type\":[\"object\",\"null\"],\"properties\":{\"a\":{}}}`)), "", ""), Answer{"final_answer", true}},
		"by a format without a schema": {request(look, "", bySchema("")),
			request(look+answer("final_answer", started, inText(object)), `"required"`, ""), request(look+answer("final_answer", started, inText(object)), "", ""), Answer{"final_answer", true}},
		"in JSON mode": {request(look, "", `{"type":"json_object"}`),
			request(look+answer("final_answer", started, inText(object)), `"required"`, ""), request(look+answer("final_answer", started, inText(object)), "", ""), Answer{"final_answer", true}},
		"beside functions of that name": {request(taken, "", bySchema(`,"schema":`+schema)),
			request(taken+answer("final_answer_3", started, schema), `"required"`, ""), request(taken+answer("final_answer_3", started, schema), "", ""), Answer{"final_answer_3", false}},
		"in a turn that forces a call":                 {request(look, `"required"`, bySchema(`,"schema":`+schema)), request(look, `"required"`, ""), "", Answer{}},
		"in a turn that forces a call of one function": {request(look, named, `{"type":"json_object"}`), request(look, named, ""), "", Answer{}},
		"in a turn that allows no call":                {request(look, `"none"`, `{"type":"json_object"}`), "", "", Answer{}},
		"beside no function":                           {request("", "", `{"type":"json_object"}`), "", "", Answer{}},
		"without tools":                                {`{"messages":[],"response_format":{"type":"json_object"}}`, "", "", Answer{}},
		"as a text":                                    {request(look, "", `{"type":"text"}`), "", "", Answer{}},
		"of no format":                                 {request(look, "", ""), "", "", Answer{}},
	} {
		if test.want == "" {
			test.want = test.request
		}
		if test.any == "" {
			test.any = test.want
		}
		for forces, want := range map[bool]string{true: test.want, false: test.any} {
			got, by := ForChat([]byte(test.request), forces)
			if string(got) != want || by != test.answer {
				t.Errorf("an answer %s, forces %t:\n got %s %+v\nwant %s %+v", name, forces, got, by, want, test.answer)
			}
		}
	}
}

// TestAnAnswerInATextIsRead reads what a model writes where the function takes its answer as a text: the text, with
// the mistakes that models make in one, or the answer as the arguments themselves.
func TestAnAnswerInATextIsRead(t *testing.T) {
	inText := Answer{Function: "final_answer", InText: true}
	for name, test := range map[string]struct {
		by              Answer
		arguments, want string
	}{
		"a text":                             {inText, `{"json": "{\"a\": 1, \"b\": [\"x\"]}"}`, `{"a":1,"b":["x"]}`},
		"a text that escapes its answer":     {inText, `{"json":"{\\\"a\\\": 1}"}`, `{"a":1}`},
		"a text that lacks its last bracket": {inText, `{"json":"{\"a\":{\"b\":1}"}`, `{"a":{"b":1}}`},
		"a text of a list":                   {inText, `{"json":"[\"x\", \"y\"]"}`, `["x","y"]`},
		"a text of a number":                 {inText, `{"json":"42"}`, `42`},
		"a text that is no JSON":             {inText, `{"json":"Paris"}`, `Paris`},
		"no text but the object itself":      {inText, `{"json":{"a": 1}}`, `{"a": 1}`},
		"no text but a number":               {inText, `{"json":42}`, `42`},
		"the answer as the arguments":        {inText, `{"answer": "Paris"}`, `{"answer": "Paris"}`},
		"an answer that has that property":   {inText, `{"json":"{}","answer":"Paris"}`, `{"json":"{}","answer":"Paris"}`},
		"no arguments":                       {inText, `{}`, `{}`},
		"arguments that are no JSON":         {inText, `{"json":"{\"a\":`, `{"json":"{\"a\":`},
		"arguments in the client's form":     {Answer{Function: "final_answer"}, `{"json": "{}"}`, `{"json": "{}"}`},
	} {
		if got := test.by.Read(test.arguments); got != test.want {
			t.Errorf("%s: %s is read as %s, want %s", name, test.arguments, got, test.want)
		}
	}
}
