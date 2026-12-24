package schemaforms

import (
	"strings"
	"testing"
)

// TestAnOpenModelGetsAFunctionForItsAnswer gives each request for JSON beside functions another function for the
// answer. Its call is required where the server takes that, and it is strict where the client's schema is, or where the
// answer goes as a text and the server holds a call to a schema.
func TestAnOpenModelGetsAFunctionForItsAnswer(t *testing.T) {
	const (
		look    = `{"type":"function","function":{"name":"look","parameters":{"type":"object","properties":{"at":{"type":"string"}}}}}`
		schema  = `{"type":"object","properties":{"text":{"type":"string"},"by":{"$ref":"#/$defs/by"}},"required":["text"],"$defs":{"by":{"type":["string","null"]}}}`
		list    = `{"type":"array","items":{"type":"string"}}`
		started = "Gives the final answer to the user. Always answer by calling it, never in plain text, as soon as no other function has to be called first."
		object  = `A string that holds a JSON object, such as {\"name\": \"value\"}.`
		held    = `The answer as a JSON text. This JSON Schema describes it, and is no part of it: `
		taken   = `{"type":"function","function":{"name":"answer_user"}},{"type":"function","function":{"name":"answer_user_2"}}`
	)
	bySchema := func(more string) string {
		return `{"type":"json_schema","json_schema":{"name":"reply"` + more + `}}`
	}
	answer := func(name, description, parameters, strict string) string {
		return `,{"type":"function","function":{"name":"` + name + `","description":"` + description + `","parameters":` + parameters + strict + `}}`
	}
	const always, whereHeld, never = `,"strict":true`, "?", ""
	inText := func(description string) string {
		return answer("answer_user", started, `{"type":"object","properties":{"json":{"type":"string","description":"`+description+`"}},"required":["json"],"additionalProperties":false}`, whereHeld)
	}
	for name, test := range map[string]struct {
		tools, choice, format string
		function              string // What the model gets beside the client's tools.
		by                    Answer
	}{
		"by a schema":                              {look, "", bySchema(`,"schema":` + schema), answer("answer_user", started, schema, never), Answer{"answer_user", false}},
		"by a schema, with a choice of none":       {look, `"auto"`, bySchema(`,"schema":` + schema), answer("answer_user", started, schema, never), Answer{"answer_user", false}},
		"by a schema that is not strict":           {look, "", bySchema(`,"strict":false,"schema":` + schema), answer("answer_user", started, schema, never), Answer{"answer_user", false}},
		"by a strict schema that says what it is":  {look, "", bySchema(`,"description":"A \"reply\".","strict":true,"schema":` + schema), answer("answer_user", started+`\nA \"reply\".`, schema, always), Answer{"answer_user", false}},
		"by a schema of a list":                    {look, "", bySchema(`,"schema":` + list), inText(held + `{\"type\":\"array\",\"items\":{\"type\":\"string\"}}`), Answer{"answer_user", true}},
		"by a schema that names no property":       {look, "", bySchema(`,"schema":{"type":"object","properties":{}}`), inText(held + `{\"type\":\"object\",\"properties\":{}}`), Answer{"answer_user", true}},
		"by a schema that allows null":             {look, "", bySchema(`,"schema":{"type":["object","null"],"properties":{"a":{}}}`), inText(held + `{\"type\":[\"object\",\"null\"],\"properties\":{\"a\":{}}}`), Answer{"answer_user", true}},
		"by a format without a schema":             {look, "", bySchema(""), inText(object), Answer{"answer_user", true}},
		"in JSON mode":                             {look, "", `{"type":"json_object"}`, inText(object), Answer{"answer_user", true}},
		"beside functions of that name and a next": {taken, "", bySchema(`,"schema":` + schema), answer("answer_user_3", started, schema, never), Answer{"answer_user_3", false}},
	} {
		for _, forces := range []bool{true, false} {
			for _, holds := range []bool{true, false} {
				choice, strict := test.choice, never
				if forces {
					choice = `"required"`
				}
				if holds {
					strict = always
				}
				want := chatRequest(test.tools+strings.Replace(test.function, whereHeld, strict, 1), choice, "")
				got, by := ForChat([]byte(chatRequest(test.tools, test.choice, test.format)), forces, holds)
				if string(got) != want || by != test.by {
					t.Errorf("an answer %s, forces %t, holds %t:\n got %s %+v\nwant %s %+v", name, forces, holds, got, by, want, test.by)
				}
			}
		}
	}
}

// TestAnOpenModelAnswersInTheFormatItself leaves the format to the server where no answer can come beside a function:
// a request without functions, or whose model may call none. Where the request forces a call, only the format goes.
func TestAnOpenModelAnswersInTheFormatItself(t *testing.T) {
	const look, named, format = `{"type":"function","function":{"name":"look"}}`, `{"type":"function","function":{"name":"look"}}`, `{"type":"json_object"}`
	for name, test := range map[string]struct{ request, want string }{
		"in a turn that forces a call":                 {chatRequest(look, `"required"`, format), chatRequest(look, `"required"`, "")},
		"in a turn that forces a call of one function": {chatRequest(look, named, format), chatRequest(look, named, "")},
		"in a turn that allows no call":                {chatRequest(look, `"none"`, format), ""},
		"beside no function":                           {chatRequest("", "", format), ""},
		"without tools":                                {`{"messages":[],"response_format":{"type":"json_object"}}`, ""},
		"as a text":                                    {chatRequest(look, "", `{"type":"text"}`), ""},
		"of no format":                                 {chatRequest(look, "", ""), ""},
	} {
		if test.want == "" {
			test.want = test.request
		}
		if got, by := ForChat([]byte(test.request), true, true); string(got) != test.want || by != (Answer{}) {
			t.Errorf("an answer %s:\n got %s %+v\nwant %s", name, got, by, test.want)
		}
	}
}

// chatRequest is a Chat Completions request with a tool choice and a format, unless they are empty.
func chatRequest(tools, choice, format string) string {
	if choice != "" {
		choice = `,"tool_choice":` + choice
	}
	if format != "" {
		format = `,"response_format":` + format
	}
	return `{"model":"m","messages":[],"tools":[` + tools + `]` + choice + format + `}`
}

// TestAnAnswerInATextIsRead reads what a model writes where the function takes its answer as a text: the text, with
// the mistakes that models make in one, or the answer as the arguments themselves.
func TestAnAnswerInATextIsRead(t *testing.T) {
	inText := Answer{Function: "answer_user", InText: true}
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
		"arguments in the client's form":     {Answer{Function: "answer_user"}, `{"json": "{}"}`, `{"json": "{}"}`},
	} {
		if got := test.by.Read(test.arguments); got != test.want {
			t.Errorf("%s: %s is read as %s, want %s", name, test.arguments, got, test.want)
		}
	}
}

// TestAnAnswerInPlaceOfACallIsRead reads what gpt-oss writes as its text where no call gives the answer: the arguments
// of that call, or the token that ends one. Any other text stays as the model wrote it.
func TestAnAnswerInPlaceOfACallIsRead(t *testing.T) {
	bySchema, inText := Answer{Function: "answer_user"}, Answer{Function: "answer_user", InText: true}
	for name, test := range map[string]struct {
		by         Answer
		text, want string
	}{
		"the arguments":                         {inText, `{"json":"{\"a\": 1}"}`, `{"a":1}`},
		"the arguments and the token":           {inText, `{"json":"{\"a\": 1}"}<|call|>`, `{"a":1}`},
		"the answer and the token":              {inText, `{"a": 1}<|call|>`, `{"a": 1}`},
		"the answer by a schema, and the token": {bySchema, `{"a": 1}<|call|>`, `{"a": 1}`},
		"the answer":                            {inText, "{\n  \"a\": 1\n}", "{\n  \"a\": 1\n}"},
		"an answer that has that property":      {bySchema, `{"json":"{\"a\": 1}"}`, `{"json":"{\"a\": 1}"}`},
		"a text":                                {inText, "It is Paris.", "It is Paris."},
		"a text about the token":                {inText, "A call ends with <|call|>", "A call ends with <|call|>"},
		"arguments that hold no JSON":           {inText, `{"json":"Paris"}`, `{"json":"Paris"}`},
		"nothing":                               {inText, "", ""},
	} {
		if got := test.by.ReadText(test.text); got != test.want {
			t.Errorf("%s: %s is read as %s, want %s", name, test.text, got, test.want)
		}
	}
}
