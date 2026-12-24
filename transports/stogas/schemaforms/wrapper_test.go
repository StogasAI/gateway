package schemaforms

import (
	"bytes"
	"testing"
)

// TestAChoiceOfArgumentsGetsItsOwnProperty writes the functions that no contract sent whose properties are only in a
// choice (TestSchemasGoInTheFormsThatProvidersRead has the others). A reference still leads to what it did, and a
// function keeps its form where all of its schemas make one object.
func TestAChoiceOfArgumentsGetsItsOwnProperty(t *testing.T) {
	const a, b = `{"type":"object","properties":{"a":{"type":"string"}},"required":["a"]}`, `{"type":"object","properties":{"b":{"type":"integer"}},"required":["b"]}`
	own := func(rest, arguments string) string {
		return `{"type":"object",` + rest + `"properties":{"arguments":` + arguments + `},"required":["arguments"]}`
	}
	for _, test := range []struct{ name, schema, want string }{
		{"a choice of one kind", `{"type":"object","description":"D","oneOf":[` + a + `,` + b + `]}`, own(``, `{"type":"object","description":"D","oneOf":[`+a+`,`+b+`]}`)},
		{"a choice beside no properties", `{"type":"object","properties":{},"anyOf":[` + a + `,` + b + `]}`, own(``, `{"anyOf":[`+a+`,`+b+`]}`)},
		{"a choice beside properties", `{"type":"object","properties":{"c":{"type":"string"}},"anyOf":[{"required":["a"]},{"required":["c"]}]}`, ``},
		{"all of two objects", `{"type":"object","allOf":[` + a + `,` + b + `]}`, `{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"integer"}},"required":["a","b"]}`},
		{"references to definitions", `{"$schema":"S","$id":"https://example.com/a","anyOf":[{"$ref":"#/$defs/A"},{"$ref":"#/%24defs/A"},{"$ref":"#/definitions/B"}],"definitions":{"B":` + b + `},"$defs":{"A":` + a + `}}`,
			own(`"$schema":"S","$id":"https://example.com/a","$defs":{"A":`+a+`},"definitions":{"B":`+b+`},`, `{"anyOf":[{"$ref":"#/$defs/A"},{"$ref":"#/%24defs/A"},{"$ref":"#/definitions/B"}]}`)},
		{"references to other places", `{"$id":"https://example.com/a","anyOf":[` + a + `,{"type":"object","properties":{"b":{"$ref":"#/anyOf/0/properties/a"},"c":{"$ref":"#"},"d":{"$ref":"#/$defs/D"}}}],"$defs":{"D":{"type":"array","items":{"$ref":"#/anyOf/0"}}}}`,
			own(`"$id":"https://example.com/a","$defs":{"D":{"type":"array","items":{"$ref":"#/properties/arguments/anyOf/0"}}},`, `{"anyOf":[`+a+`,{"type":"object","properties":{"b":{"$ref":"#/properties/arguments/anyOf/0/properties/a"},"c":{"$ref":"#/properties/arguments"},"d":{"$ref":"#/$defs/D"}}}]}`)},
		{"references by address and in a schema of its own address", `{"anyOf":[` + a + `,{"type":"object","properties":{"b":{"$ref":"https://example.com/b"},"c":{"$id":"https://example.com/c","type":"object","properties":{"d":{"$ref":"#"}}}}}]}`,
			own(``, `{"anyOf":[`+a+`,{"type":"object","properties":{"b":{"$ref":"https://example.com/b"},"c":{"$id":"https://example.com/c","type":"object","properties":{"d":{"$ref":"#"}}}}}]}`)},
	} {
		if test.want == "" {
			test.want = test.schema
		}
		// An earlier call goes in the same form, and one of another function in its own.
		arguments, same := `{"a":"x"}`, test.want == test.schema || test.name == "all of two objects"
		sent := `{"arguments":` + arguments + `}`
		if same {
			sent = arguments
		}
		for _, mode := range []string{"AUTO", "VALIDATED", "ANY"} {
			body, objects := ForGemini(argumentsFor(mode, test.schema, arguments))
			want := bytes.Replace(argumentsFor(mode, test.want, sent), []byte(`{"name":"other","args":`+sent), []byte(`{"name":"other","args":`+arguments), 1)
			if string(body) != string(want) {
				t.Errorf("%s, %s:\n got %s\nwant %s", test.name, mode, body, want)
			}
			if again := forGemini(body); string(again) != string(body) {
				t.Errorf("%s, %s: changes again: %s", test.name, mode, again)
			}
			if got := objects.Arguments("f", sent); got != arguments {
				t.Errorf("%s, %s: the client gets %s", test.name, mode, got)
			}
		}
	}
}

// TestArgumentsComeOutOfTheirProperty reads what Gemini writes for a function whose arguments have a property of their
// own. A call in another form stays as it is, and so does one of a function that itself has such a property.
func TestArgumentsComeOutOfTheirProperty(t *testing.T) {
	_, objects := ForGemini(argumentsFor("ANY", `{"anyOf":[{"type":"object","properties":{"arguments":{"type":"object"},"b":{"type":"integer"}}},{"type":"object"}]}`, "{}"))
	for wrote, want := range map[string]string{
		`{"arguments":{"b":1}}`:                              `{"b":1}`,
		`{"arguments": {"arguments": "{\"a\": 1}", "b": 1}}`: `{"arguments":{"a":1},"b":1}`,
		`{"arguments":"{\"c\": [1]}"}`:                       `{"c":[1]}`,
		`{"arguments":{}}`:                                   `{}`,
		`{"b":1}`:                                            `{"b":1}`,
		`{"arguments":{"a":1},"b":1}`:                        `{"arguments":{"a":1},"b":1}`,
		`{"arguments":null}`:                                 `{"arguments":null}`,
		`{"arguments":"none"}`:                               `{"arguments":"none"}`,
		`{"b":{"arguments":1}}`:                              `{"b":{"arguments":1}}`,
		`{}`:                                                 `{}`,
	} {
		if got := objects.Arguments("f", wrote); got != want {
			t.Errorf("%s: the client gets %s, want %s", wrote, got, want)
		}
	}
	_, objects = ForGemini(argumentsFor("ANY", `{"type":"object","properties":{"arguments":{"type":"object"}}}`, "{}"))
	if got := objects.Arguments("f", `{"arguments":"{\"a\":1}"}`); got != `{"arguments":{"a":1}}` {
		t.Errorf("a function with a property of that name: the client gets %s", got)
	}
}
