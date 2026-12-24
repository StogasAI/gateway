package schemaforms

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/tidwall/gjson"
)

// recorded returns the request bodies of a capture by the names of their exchanges, and fails unless the
// provider took each one that a test expects from this package, named as rewritten.
func recorded(t *testing.T, capture string) map[string][]byte {
	t.Helper()
	data, err := os.ReadFile("../testdata/provider/" + capture + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Exchanges []struct {
			Name    string `json:"name"`
			Request struct {
				Body json.RawMessage `json:"body"`
			} `json:"request"`
			Response struct {
				Status int `json:"status"`
			} `json:"response"`
		} `json:"exchanges"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	bodies := map[string][]byte{}
	for _, exchange := range file.Exchanges {
		body := exchange.Request.Body
		var counted struct {
			Request json.RawMessage `json:"generateContentRequest"`
		}
		if err := json.Unmarshal(body, &counted); err == nil && counted.Request != nil {
			body = counted.Request
		}
		var compact bytes.Buffer
		if err := json.Compact(&compact, body); err != nil {
			t.Fatal(err)
		}
		bodies[exchange.Name] = compact.Bytes()
		if strings.HasSuffix(exchange.Name, rewritten) && exchange.Response.Status != 200 {
			t.Errorf("%s: %s got %d", capture, exchange.Name, exchange.Response.Status)
		}
	}
	return bodies
}

const rewritten = ", rewritten"

func forGemini(body []byte) []byte {
	next, _ := ForGemini(body)
	return next
}

// schemasOf returns what a request holds of schemas, and the arguments of its earlier calls.
func schemasOf(body []byte) (all string) {
	for _, part := range gjson.GetManyBytes(body, "tools", "toolConfig", "generationConfig.responseMimeType", "generationConfig.responseJsonSchema", "contents.#.parts.#.functionCall.args") {
		all += part.Raw
	}
	return all
}

// TestSchemasGoInTheFormsThatProvidersRead replays each schema that a contract sent as clients write it and in
// a form that says the same: the package writes that form, for Gemini where Google refuses or ignores the
// client's, and for Claude where Anthropic refuses it. What has no other form goes as written.
func TestSchemasGoInTheFormsThatProvidersRead(t *testing.T) {
	for _, test := range []struct {
		capture, api string
		write        func([]byte) []byte
		pairs, kept  int
	}{
		{"google-ai-studio/count-tokens-schemas", "", forGemini, 58, 31},
		{"google-cloud/generate-content-schemas", "", forGemini, 40, 2},
		{"google-cloud/generate-content-objects", "", forGemini, 20, 2},
		{"google-cloud/generate-content-grammars", "", forGemini, 25, 17},
		{"openai/tool-schema-forms", "gemini on Agent Platform: ", forGemini, 11, 5},
		{"openai/tool-schema-forms", "claude: ", ForClaude, 2, 14},
	} {
		bodies, pairs, kept := recorded(t, test.capture), 0, 0
		for name, body := range bodies {
			if !strings.HasPrefix(name, test.api) || strings.HasSuffix(name, rewritten) {
				continue
			}
			want, other := bodies[name+rewritten]
			if other {
				pairs++
			} else {
				want = body
				kept++
			}
			got := test.write(body)
			if schemasOf(got) != schemasOf(want) {
				t.Errorf("%s:\n got %s\nwant %s", name, schemasOf(got), schemasOf(want))
			}
			if again := test.write(got); string(again) != string(got) {
				t.Errorf("%s changes again: %s", name, again)
			}
		}
		if pairs != test.pairs || kept != test.kept {
			t.Errorf("%s: compared %d pairs and %d forms that stay", test.capture, pairs, kept)
		}
	}
}

// text is what an object becomes whose properties a schema leaves open, and rule how it says so.
const (
	rule = `A string that holds a JSON object, such as {\"name\": \"value\"}.`
	text = `{"description":"` + rule + `","type":"string"}`
)

func answerFor(schema string) []byte {
	return []byte(`{"contents":[],"generationConfig":{"responseJsonSchema":` + schema + `,"maxOutputTokens":5}}`)
}

// forEachProvider writes a request with a schema for Gemini and for Claude, which gets only tuples in another form.
func forEachProvider(schema string, check func(provider string, body []byte, write func([]byte) []byte)) {
	check("Gemini", answerFor(schema), forGemini)
	check("Claude", []byte(`{"tools":[{"input_schema":{"type":"object","properties":{"tuple":{"items":[{}]},"value":`+schema+`}}}]}`), ForClaude)
}

// functionFor returns a request with a function that has the schema among its properties.
func functionFor(schema string) []byte {
	return []byte(`{"tools":[{"googleSearch":{}},{"functionDeclarations":[{"name":"a"},{"name":"b","parametersJsonSchema":{"type":"object","properties":{"p":` + schema + `}}}]}],"contents":[]}`)
}

// TestGeminiGetsWhatASchemaSays writes the forms and the combinations that no contract sent.
func TestGeminiGetsWhatASchemaSays(t *testing.T) {
	for _, test := range []struct{ name, schema, want string }{
		{"nothing to write", `{ "type": "object", "properties": {"b": {}, "a": {"type":"string"}}, "required": ["a", "b"] }`, ``},
		{"data that looks like a schema", `{"properties":{"a":{"default":{"const":1},"examples":[{"items":[1]}],"x-form":{"allOf":[{}]},"title":"#/a"}}}`, ``},
		{"properties named as keywords", `{"properties":{"required":{"type":"array"},"const":{"type":"array"},"$ref":{"type":"string"},"$id":{"type":"string"}},"required":["const"]}`, ``},

		// Values.
		{"a constant among values", `{"const":"a","enum":["a","b"]}`, `{"enum":["a"]}`},
		{"a constant that the values leave out", `{"const":"c","enum":["a","b"]}`, ``},
		{"a constant and a description", `{"const":true,"description":"Agree."}`, `{"description":"Agree.\nMust be true.","type":"boolean"}`},
		{"a constant beside its type and null", `{"type":["boolean","null"],"const":false}`, `{"type":["boolean","null"],"description":"Must be false."}`},
		{"a constant object", `{"const":{"a":1}}`, ``},
		{"a constant that Google rounds", `{"const":9007199254740993}`, ``},
		{"both truth values", `{"enum":[true,false]}`, `{"type":"boolean"}`},
		{"both truth values and null", `{"enum":[true,false,null]}`, `{"type":["boolean","null"]}`},
		{"a truth value or null", `{"type":["boolean","null"],"enum":[true,null]}`, `{"type":["boolean","null"]}`},
		{"values beside their types", `{"type":["string","null"],"enum":["a",null]}`, ``},
		{"null in the type alone", `{"type":["null","string"],"enum":["a"]}`, ``},
		{"values of one of the types", `{"type":["string","integer"],"enum":["a"]}`, `{"type":"string","enum":["a"]}`},
		{"numbers", `{"type":"number","enum":[1,2.5]}`, ``},
		{"numbers and a text", `{"type":["number","string"],"enum":[1,"a",2]}`, `{"anyOf":[{"type":"string","enum":["a"]},{"type":"number","enum":[1,2]}]}`},
		{"a fraction and a text", `{"enum":["a",2.5]}`, `{"anyOf":[{"type":"string","enum":["a"]},{"type":"number","enum":[2.5]}]}`},
		{"a truth value and a text", `{"enum":["a",true]}`, `{"anyOf":[{"type":"string","enum":["a"]},{"type":"boolean","description":"Must be true."}]}`},
		{"both truth values and a number", `{"enum":[true,1,false]}`, `{"anyOf":[{"type":"integer","enum":[1]},{"type":"boolean"}]}`},
		{"values that the type leaves out", `{"type":"number","enum":["a",1,null]}`, `{"type":"number","enum":[1]}`},
		{"no value that the type allows", `{"anyOf":[{"type":"string","enum":[1]},{"type":"null"}]}`, ``},
		{"a value that no list holds", `{"enum":["a",{"b":1}]}`, ``},
		{"no values", `{"enum":[]}`, ``},
		{"values of two kinds with notes", `{"title":"T","enum":["a",1],"description":"D","x-order":3}`, `{"title":"T","description":"D","x-order":3,"anyOf":[{"type":"string","enum":["a"]},{"type":"integer","enum":[1]}]}`},

		// What no value matches.
		{"a choice of a missing value", `{"anyOf":[{"not":{}},{"type":"string"}]}`, `{"anyOf":[{"type":"string"}]}`},
		{"such a choice beside a type and a description", `{"type":"string","description":"D","anyOf":[{"minLength":1},{"not":true},{"maxLength":0}]}`, `{"description":"D","anyOf":[{"type":"string","minLength":1},{"type":"string","maxLength":0}]}`},
		{"a value that is always missing", `{"properties":{"a":{"not":{}},"b":{"anyOf":[{"not":{}}]}}}`, ``},
		{"a choice of one that excludes nothing", `{"anyOf":[{"not":false},{"type":"string"}]}`, ``},
		{"a choice that excludes some values", `{"anyOf":[{"not":{"type":"null"}},{"type":"string"}]}`, ``},

		// Bounds.
		{"a bound that is tighter", `{"type":"integer","maximum":20,"exclusiveMaximum":10}`, `{"type":"integer","maximum":9,"exclusiveMaximum":10}`},
		{"a bound that is not", `{"type":"number","minimum":5,"exclusiveMinimum":0}`, ``},
		{"bounds between whole numbers", `{"type":"integer","exclusiveMinimum":-1.5,"exclusiveMaximum":1.5}`, `{"type":"integer","exclusiveMinimum":-1.5,"exclusiveMaximum":1.5,"minimum":-1,"maximum":1}`},
		{"bounds of a whole number or null", `{"type":["integer","null"],"exclusiveMinimum":-3}`, `{"type":["integer","null"],"exclusiveMinimum":-3,"minimum":-2}`},
		{"a bound of any number", `{"type":["integer","number"],"exclusiveMinimum":0}`, `{"type":["integer","number"],"exclusiveMinimum":0,"minimum":0}`},
		{"bounds without a type", `{"exclusiveMinimum":0}`, `{"exclusiveMinimum":0,"minimum":0}`},
		{"a bound beyond exact numbers", `{"type":"integer","exclusiveMinimum":1e300}`, `{"type":"integer","exclusiveMinimum":1e300,"minimum":1e300}`},
		{"a bound as draft 4 wrote it", `{"type":"integer","minimum":0,"exclusiveMinimum":true}`, ``},

		// References.
		{"a reference alone", `{"$ref":"#/$defs/A","$comment":"c","$defs":{"A":{"type":"string"}}}`, ``},
		{"a chain of references", `{"properties":{"a":{"$ref":"#/$defs/B","minLength":1}},"$defs":{"A":{"type":"string","title":"A"},"B":{"$ref":"#/$defs/A","title":"B"}}}`,
			`{"properties":{"a":{"minLength":1,"title":"B","type":"string"}},"$defs":{"A":{"type":"string","title":"A"},"B":{"anyOf":[{"$ref":"#/$defs/A"}],"title":"B"}}}`},
		{"a path with escapes", `{"properties":{"a":{"$ref":"#/$defs/A~1b%20~0c","minLength":1}},"$defs":{"A/b ~c":{"type":"string"}}}`, `{"properties":{"a":{"minLength":1,"type":"string"}},"$defs":{"A/b ~c":{"type":"string"}}}`},
		{"a path to a limit before other keywords", `{"properties":{"a":{"$ref":"#/$defs/A","maxLength":3,"x-order":1}},"$defs":{"A":{"type":"string"}}}`, `{"properties":{"a":{"maxLength":3,"x-order":1,"type":"string"}},"$defs":{"A":{"type":"string"}}}`},
		{"a path to items", `{"properties":{"a":{"items":{"type":"string"}},"b":{"$ref":"#/properties/a/items"}}}`, ``},
		{"a path into a list", `{"prefixItems":[{},{"type":"string"}],"items":{"$ref":"#/prefixItems/1","maxLength":2}}`, `{"prefixItems":[{},{"type":"string"}],"items":{"maxLength":2,"type":"string"}}`},
		{"a path through a tuple", `{"properties":{"a":{"items":[{"items":[{"type":"string"}]}],"additionalItems":{"items":[{"type":"integer"}]}},"b":{"$ref":"#/properties/a/items/0/items/0"},"c":{"$ref":"#/properties/a/additionalItems/items/0"}}}`,
			`{"properties":{"a":{"prefixItems":[{"prefixItems":[{"type":"string"}]}],"items":{"prefixItems":[{"type":"integer"}]}},"b":{"$ref":"#/properties/a/prefixItems/0/prefixItems/0"},"c":{"$ref":"#/properties/a/items/prefixItems/0"}}}`},
		{"a path beside a tuple", `{"properties":{"a":{"items":[{}],"contains":{"type":"string"}},"b":{"$ref":"#/properties/a/contains"}}}`, `{"properties":{"a":{"prefixItems":[{}],"contains":{"type":"string"}},"b":{"$ref":"#/properties/a/contains"}}}`},
		{"a path to true", `{"properties":{"a":{"$ref":"#/$defs/A","title":"T"}},"$defs":{"A":true}}`, `{"properties":{"a":{"title":"T"}},"$defs":{"A":true}}`},
		{"an address or an anchor with a note", `{"properties":{"a":{"$ref":"#a","title":"T"},"b":{"$ref":"https://example.com/b","title":"T","x-order":1}},"$defs":{"A":{"$anchor":"a"}}}`,
			`{"properties":{"a":{"anyOf":[{"$ref":"#a"}],"title":"T"},"b":{"anyOf":[{"$ref":"https://example.com/b"}],"title":"T","x-order":1}},"$defs":{"A":{"$anchor":"a"}}}`},
		{"an anchor with a limit", `{"properties":{"a":{"$ref":"#a","maxLength":1},"b":{"const":1}},"$defs":{"A":{"$anchor":"a"}}}`, `{"properties":{"a":{"$ref":"#a","maxLength":1},"b":{"enum":[1]}},"$defs":{"A":{"$anchor":"a"}}}`},
		{"a reference that is no text", `{"properties":{"a":{"$ref":1,"maxLength":1}}}`, ``},
		{"a reference to itself", `{"properties":{"a":{"$ref":"#/properties/a","maxLength":1}}}`, ``},
		{"a path into what would be merged", `{"properties":{"a":{"allOf":[{"properties":{"b":{"type":"string"}}},{"properties":{"c":{"const":1}}}]},"d":{"$ref":"#/properties/a/allOf/0/properties/b"}}}`,
			``},
		{"a path into the only member of allOf", `{"properties":{"a":{"allOf":[{"properties":{"x":{"type":"string"}}}]},"b":{"$ref":"#/properties/a/allOf/0/properties/x"}}}`, ``},
		{"a path to what a merge would narrow", `{"properties":{"a":{"properties":{"b":{"type":"string"}},"allOf":[{"properties":{"b":{"maxLength":3}}}]},"c":{"$ref":"#/properties/a/properties/b"}}}`, ``},
		{"a path to the values of a map", `{"properties":{"a":{"propertyNames":{"enum":["x"]},"additionalProperties":{"type":"string"}},"b":{"$ref":"#/properties/a/additionalProperties"}}}`, ``},
		{"an address that is no text", `{"$id":{"a":1},"type":"string"}`, ``},
		{"references of a schema with an address of its own", `{"properties":{"a":{"$id":"https://example.com/a","properties":{"b":{"$ref":"#/$defs/A"}},"$defs":{"A":{"const":1}}},"c":{"$ref":"#/$defs/A"}},"$defs":{"A":{"const":2}}}`,
			`{"properties":{"a":{"$id":"https://example.com/a","properties":{"b":{"$ref":"#/$defs/A"}},"$defs":{"A":{"enum":[1]}}},"c":{"$ref":"#/$defs/A"}},"$defs":{"A":{"enum":[2]}}}`},
		{"such a schema that would be merged", `{"properties":{"c":{"$ref":"#/$defs/A","maxProperties":3,"minimum":1}},"$defs":{"A":{"$id":"https://example.com/a","items":{"$ref":"#"}}}}`, ``},
		{"such a schema without references", `{"properties":{"a":{"$id":"b","allOf":[{"type":"string"},{"maxLength":3}]}}}`, `{"properties":{"a":{"$id":"b","type":"string","maxLength":3}}}`},

		// Loops.
		{"a map whose names have patterns", `{"$id":"https://example.com/a","$ref":"#/$defs/A","$defs":{"A":{"type":"object","patternProperties":{"^a":{"$ref":"#/$defs/A"}},"additionalProperties":false}}}`, `{"$id":"https://example.com/a","$ref":"#/$defs/A","$defs":{"A":{"type":"object","additionalProperties":false}}}`},
		{"a ring of two", `{"$ref":"#/$defs/A","$defs":{"A":{"properties":{"b":{"$ref":"#/$defs/B"}},"required":["b"]},"B":{"type":["object","string"],"properties":{"a":{"$ref":"#/$defs/A"}},"required":["a"]}}}`,
			`{"$ref":"#/$defs/A","$defs":{"A":{"properties":{"b":{"$ref":"#/$defs/B"}},"required":["b"]},"B":{"type":["object","string","null"],"properties":{"a":{"$ref":"#/$defs/A"}},"required":["a"]}}}`},
		{"a required property by its anchor", `{"type":"object","properties":{"a":{"$ref":"#a"}},"required":["a"],"$defs":{"A":{"$anchor":"a","type":"string"}}}`, ``},
		{"a loop through the root", `{"$id":"https://example.com/a","type":"object","properties":{"next":{"anyOf":[{"$ref":"#"},{"type":"null"}]}},"required":["next"]}`, `{"$id":"https://example.com/a","type":["object","null"],"properties":{"next":{"anyOf":[{"$ref":"#"},{"type":"null"}]}},"required":["next"]}`},
		{"two ways into one loop", `{"$ref":"#/$defs/A","$defs":{"A":{"type":"object","properties":{"a":{"type":"object","additionalProperties":{"$ref":"#/$defs/B"}}},"required":["a"],"additionalProperties":{"$ref":"#/$defs/B"}},"B":{"anyOf":[{"type":"string"},{"$ref":"#/$defs/A"}]}}}`,
			`{"$ref":"#/$defs/A","$defs":{"A":{"type":"object","properties":{"a":` + text + `},"required":["a"]},"B":{"anyOf":[{"type":"string"},{"$ref":"#/$defs/A"}]}}}`},
		{"two loops of one schema", `{"$ref":"#/$defs/A","$defs":{"A":{"properties":{"a":{"$ref":"#/$defs/A"},"b":{"type":"array","minItems":1,"items":{"$ref":"#/$defs/A"}},"c":{"type":"string"}},"required":["a","b","c"]}}}`,
			`{"$ref":"#/$defs/A","$defs":{"A":{"properties":{"a":{"$ref":"#/$defs/A"},"b":{"type":"array","minItems":1,"items":{"$ref":"#/$defs/A"}},"c":{"type":"string"}},"required":["a","b","c"],"type":["object","null"]}}}`},
		{"a definition used twice and no loop", `{"$ref":"#/$defs/A","$defs":{"A":{"additionalProperties":{"$ref":"#/$defs/B"},"properties":{"a":{"additionalProperties":{"$ref":"#/$defs/B"}}},"required":["a"]},"B":{"type":"string"}}}`, ``},
		{"a choice of a map and itself", `{"$ref":"#/$defs/A","$defs":{"A":{"anyOf":[{"additionalProperties":{"type":"string"}},{"$ref":"#/$defs/A"}]}}}`, ``},
		{"a path that is a loop only from the root", `{"properties":{"a":{"$id":"https://example.com/a","type":"object","properties":{"a":{"type":"string"},"b":{"$ref":"#/properties/a"}},"required":["b"]},"c":{"$ref":"#/properties/a"}}}`, ``},
		{"loops that end", `{"properties":{"a":{"$ref":"#"},"b":{"type":"array","items":{"$ref":"#"}},"c":{"type":["object","null"],"properties":{"d":{"$ref":"#"}},"required":["d"]},"e":{"type":"object","nullable":true,"properties":{"d":{"$ref":"#"}},"required":["d"]}},"required":["b","c","e"]}`, ``},

		// All of several schemas.
		{"limits of both", `{"type":["string","number","null"],"minLength":2,"allOf":[{"type":["integer","string"],"minLength":3,"maxLength":9,"maximum":7},{"maxLength":5,"maximum":8,"pattern":"^a"},{"pattern":"b$"}]}`,
			`{"type":["string","integer"],"minLength":3,"maxLength":5,"maximum":7,"pattern":"^a"}`},
		{"values of both", `{"enum":["a","a","b",1],"allOf":[{"enum":[1.0,"b","c"]},{"type":"string"}]}`, `{"enum":["b"],"type":"string"}`},
		{"one number in two forms", `{"enum":[1,2],"allOf":[{"enum":[1.0]}]}`, `{"enum":[1]}`},
		{"types of both", `{"type":["number","integer","string"],"allOf":[{"type":["string","boolean"]}]}`, `{"type":"string"}`},
		{"whole numbers among numbers", `{"type":["boolean","integer","string"],"allOf":[{"type":["string","number"]}]}`, `{"type":["integer","string"]}`},
		{"numbers that must be whole", `{"type":["number","integer"],"allOf":[{"type":["integer","string"]}]}`, `{"type":"integer"}`},
		{"properties of both", `{"allOf":[{"properties":{"a":{"type":"string"},"b":{"type":"object","required":["c"]}},"required":["a"]},{"properties":{"a":{"maxLength":3},"b":{"type":"object","properties":{"c":{"const":1}}}},"required":["a","b"]}],"title":"T"}`,
			`{"title":"T","properties":{"a":{"type":"string","maxLength":3},"b":{"type":"object","required":["c"],"properties":{"c":{"enum":[1]}}}},"required":["a","b"]}`},
		{"the same property in both", `{"allOf":[{"properties":{"a":{"type":"string"}}},{"properties":{"a":{"type":"string"}}}]}`, `{"properties":{"a":{"type":"string"}}}`},
		{"patterns of both", `{"allOf":[{"patternProperties":{"^a":{"type":"string"},"^b":{"type":"integer"}}},{"patternProperties":{"^a":{"maxLength":3},"^b":{"minimum":1}}}]}`,
			`{"patternProperties":{"^a":{"allOf":[{"type":"string"},{"maxLength":3}]},"^b":{"allOf":[{"type":"integer"},{"minimum":1}]}},"additionalProperties":{"anyOf":[{"type":"string","maxLength":3},{"type":"integer","minimum":1}]}}`},
		{"items of both", `{"allOf":[{"items":{"type":"string"},"minItems":1},{"items":{"maxLength":3},"minItems":2}]}`, `{"items":{"type":"string","maxLength":3},"minItems":2}`},
		{"a tuple and items", `{"allOf":[{"items":[{"type":"string"}]},{"items":{"maxLength":3}}]}`, `{"prefixItems":[{"type":"string"}]}`},
		{"what always and what says nothing matches", `{"allOf":[true,{},{"type":"string"}]}`, `{"type":"string"}`},
		{"what nothing matches", `{"allOf":[false,{"const":1}]}`, ``},
		{"what nothing matches inside", `{"allOf":[{"allOf":[false]},{"type":"string"}]}`, ``},
		{"what nothing matches before what is put together", `{"properties":{"a":{"type":"string","anyOf":[{"type":"integer"}]},"b":{"allOf":[{"type":"string"},{"maxLength":3}]}}}`, `{"properties":{"a":{"type":"string","anyOf":[{"type":"integer"}]},"b":{"type":"string","maxLength":3}}}`},
		{"a choice that nothing matches", `{"allOf":[{"anyOf":[false]},{"const":1}],"anyOf":[{"type":"string"}]}`, ``},
		{"a part with definitions", `{"properties":{"b":{}},"allOf":[{"$comment":"c","definitions":{"A":{}},"properties":{"a":{"type":"string"}}}]}`, `{"properties":{"b":{},"a":{"type":"string"}}}`},
		{"types that exclude each other", `{"properties":{"a":{"allOf":[{"type":"string"},{"type":"integer"}]},"b":{"allOf":[{"type":"string"}]}}}`, `{"properties":{"a":{"allOf":[{"type":"string"},{"type":"integer"}]},"b":{"anyOf":[{"type":"string"}]}}}`},
		{"values that exclude each other", `{"allOf":[{"const":1},{"const":2}]}`, ``},
		{"types and a choice among them", `{"type":["object","null"],"allOf":[{"anyOf":[{"type":"object"},{"enum":[2.5]}]},{"type":["null","object"]}]}`, `{"anyOf":[` + text + `]}`},
		{"conditions", `{"properties":{"a":{"type":"string"}},"allOf":[{"if":{"required":["a"]},"then":{"required":["b"]}}]}`, `{"properties":{"a":{"type":"string"}},"if":{"required":["a"]},"then":{"required":["b"]}}`},
		{"one base with definitions", `{"allOf":[{"$defs":{"A":{"type":"string"}},"properties":{"a":{"type":"string"}}}],"title":"T"}`, `{"anyOf":[{"$defs":{"A":{"type":"string"}},"properties":{"a":{"type":"string"}}}],"title":"T"}`},
		{"what it requires and declares apart", `{"allOf":[{"required":["a"]},{"properties":{"b":{}}}]}`, `{"required":["a"],"properties":{"b":{},"a":{}}}`},

		// Choices.
		{"one alone", `{"oneOf":[{"const":"a"},{"required":["a"]}],"description":"D"}`, `{"oneOf":[{"enum":["a"]},{"required":["a"],"properties":{"a":{}}}],"description":"D"}`},
		{"one of objects", `{"type":"object","anyOf":[{"properties":{"a":{"type":"string"}}},{"properties":{"b":{"type":"string"}}}]}`, ``},
		{"one beside a constant", `{"anyOf":[{"type":"string"},{"type":"integer"}],"const":1}`, `{"anyOf":[{"enum":[1],"type":"integer"}]}`},
		{"one that excludes a branch", `{"type":"string","anyOf":[{"maxLength":3},{"type":"integer"}]}`, `{"anyOf":[{"type":"string","maxLength":3}]}`},
		{"one that excludes a constant", `{"type":["string","null"],"anyOf":[{"type":["null","string"],"const":false},{"maxLength":3}]}`, `{"anyOf":[{"type":["string","null"],"maxLength":3}]}`},
		{"one that excludes every branch", `{"type":"string","minLength":1,"anyOf":[{"type":"integer"},{"type":"null"}]}`, ``},
		{"one with an impossible branch", `{"anyOf":[false,{"type":"string"},{"allOf":[{"type":"string"},{"type":"null"}]}]}`, `{"anyOf":[{"type":"string"}]}`},
		{"one with a branch that says nothing", `{"type":"string","anyOf":[{"maxLength":3},{"not":{"const":"b"}}]}`, `{"type":"string"}`},
		{"two", `{"anyOf":[{"type":"string"},{"type":"integer"}],"oneOf":[{"maxLength":3},{"maximum":7}]}`,
			`{"anyOf":[{"anyOf":[{"type":"string","maxLength":3},{"type":"string","maximum":7}]},{"anyOf":[{"type":"integer","maxLength":3},{"type":"integer","maximum":7}]}]}`},
		{"one beside values of two kinds", `{"enum":["a",1],"anyOf":[{"type":"string"},{"type":"integer"}]}`, `{"anyOf":[{"anyOf":[{"type":"string","enum":["a"]}]},{"anyOf":[{"type":"integer","enum":[1]}]}]}`},
		{"one without branches", `{"type":"string","anyOf":[]}`, `{"type":"string"}`},
		{"one of one without branches", `{"anyOf":[{"anyOf":[]},{"type":"null"}]}`, ``},
		{"one of what nothing matches", `{"anyOf":[{"allOf":[{"type":"string"},{"type":"integer"}],"anyOf":[{"type":"string"}]},{"type":"null"}]}`, `{"anyOf":[{"type":"null"}]}`},

		// Objects.
		{"properties after what requires them", `{"required":["b"],"properties":{"a":{}}}`, `{"required":["b"],"properties":{"a":{},"b":{}}}`},
		{"a name with quotes", `{"required":["a\"b","é\u00e9"],"properties":{"éé":{}}}`, `{"required":["a\"b","é\u00e9"],"properties":{"éé":{},"a\"b":{}}}`},
		{"what additionalProperties says", `{"required":["a","a"],"additionalProperties":{"type":"object","required":["b"]}}`,
			`{"required":["a","a"],"additionalProperties":{"type":"object","required":["b"],"properties":{"b":{}}},"properties":{"a":{"type":"object","required":["b"],"properties":{"b":{}}}}}`},
		{"what a pattern can say instead", `{"required":["a"],"additionalProperties":{"type":"string"},"patternProperties":{"^a":{"type":"integer"}}}`, `{"required":["a"],"additionalProperties":{"anyOf":[{"type":"integer"},{"type":"string"}]},"patternProperties":{"^a":{"type":"integer"}},"properties":{"a":{}}}`},
		{"no other properties", `{"required":["a"],"additionalProperties":false}`, `{"required":["a"],"additionalProperties":false,"properties":{"a":{}}}`},
		{"required that is no list", `{"required":true,"properties":{"a":{"required":"a"}}}`, ``},
		{"required that names no text", `{"required":[1,null,"a"]}`, `{"required":[1,null,"a"],"properties":{"a":{}}}`},
		{"properties that are no object", `{"required":["a"],"properties":[]}`, ``},
		{"what narrows another schema", `{"not":{"required":["a"]},"if":{"const":1},"then":{"required":["b"]},"else":{"required":["c"]},"dependentSchemas":{"a":{"required":["b"]}},"contains":{"anyOf":[{"const":1}]},"unevaluatedItems":{"required":["a"]},"unevaluatedProperties":{"required":["a"]}}`, ``},
		{"a tuple in one of those", `{"then":{"properties":{"a":{"items":[{}],"additionalItems":false}}},"dependentSchemas":{"a":{"items":[{}]}}}`, `{"then":{"properties":{"a":{"prefixItems":[{}],"items":false}}},"dependentSchemas":{"a":{"prefixItems":[{}]}}}`},
		{"additionalItems without a tuple", `{"items":{},"additionalItems":{"const":1}}`, ``},
		{"names of any value", `{"type":"object","propertyNames":{"enum":["a"]}}`, `{"type":"object","propertyNames":{"enum":["a"]},"properties":{"a":{}},"additionalProperties":false}`},
		{"names of a definition", `{"propertyNames":{"$ref":"#/$defs/A"},"additionalProperties":{"const":1},"$defs":{"A":{"enum":["a","b"]}}}`,
			`{"propertyNames":{"$ref":"#/$defs/A"},"additionalProperties":false,"$defs":{"A":{"enum":["a","b"]}},"properties":{"a":{"enum":[1]},"b":{"enum":[1]}}}`},
		{"names that can match a pattern", `{"propertyNames":{"enum":["a"]},"patternProperties":{"^a":{"type":"string"}},"additionalProperties":{"type":"integer"}}`,
			`{"propertyNames":{"enum":["a"]},"patternProperties":{"^a":{"type":"string"}},"additionalProperties":false,"properties":{"a":{"anyOf":[{"type":"string"},{"type":"integer"}]}}}`},
		{"names that must match one", `{"propertyNames":{"enum":["a"]},"patternProperties":{"^a":{"type":"string"}},"additionalProperties":false}`,
			`{"propertyNames":{"enum":["a"]},"patternProperties":{"^a":{"type":"string"}},"additionalProperties":false,"properties":{"a":{"type":"string"}}}`},
		{"names of nothing", `{"propertyNames":{"enum":["a"]},"additionalProperties":false}`, ``},
		{"names beside properties", `{"properties":{"a":{}},"propertyNames":{"enum":["a","b"]}}`, ``},
		{"names of a kind", `{"propertyNames":{"pattern":"^a"},"additionalProperties":{"type":"string"}}`, ``},
		{"patterns of two kinds", `{"patternProperties":{"^a":{"type":"string"},"^b":{"const":1}}}`, `{"patternProperties":{"^a":{"type":"string"},"^b":{"const":1}},"additionalProperties":{"anyOf":[{"type":"string"},{"enum":[1]}]}}`},
		{"patterns beside other properties", `{"patternProperties":{"^a":{"type":"string"}},"additionalProperties":{"type":"integer"}}`, `{"patternProperties":{"^a":{"type":"string"}},"additionalProperties":{"anyOf":[{"type":"string"},{"type":"integer"}]}}`},
		{"no patterns", `{"patternProperties":{}}`, ``},
		{"patterns beside any other property", `{"patternProperties":{"^a":{"type":"string"}},"additionalProperties":true}`, ``},
	} {
		want := test.want
		if want == "" {
			want = test.schema
		}
		if got := forGemini(answerFor(test.schema)); string(got) != string(answerFor(want)) {
			t.Errorf("%s:\n got %s\nwant %s", test.name, got, answerFor(want))
		}
		// A path starts from the root of the whole schema.
		if strings.Contains(test.schema, "#") {
			continue
		}
		if got := forGemini(functionFor(test.schema)); string(got) != string(functionFor(want)) {
			t.Errorf("%s, of a function:\n got %s\nwant %s", test.name, got, functionFor(want))
		}
	}
}

// TestClaudeGetsItsOwnFormOnlyOfTuples leaves to Anthropic what it takes or refuses itself, also beside a tuple.
func TestClaudeGetsItsOwnFormOnlyOfTuples(t *testing.T) {
	schema := func(at string) []byte {
		return []byte(`{"tools":[{"name":"web_search","type":"web_search_20260209"},{"name":"look","input_schema":{"$id":"urn:x:y","type":"object","properties":{"at":{` + at + `},"b":{"$ref":"#/nothing"},"c":{"const":1,"exclusiveMinimum":0,"allOf":[{"type":"integer"},{"minimum":0}]},"d":{"anyOf":[false,{"type":"string"}]}},"required":["e"]}}]}`)
	}
	if got, want := ForClaude(schema(`"items":[{"type":"number"}]`)), schema(`"prefixItems":[{"type":"number"}]`); string(got) != string(want) {
		t.Errorf(" got %s\nwant %s", got, want)
	}
}

// TestAFunctionTakesOneObject keeps the choice beside the properties at the root of a function's arguments, where
// Google refuses one in their place, and moves it into the root of an answer's schema. Gemini still sees what only
// the choice declares.
func TestAFunctionTakesOneObject(t *testing.T) {
	const schema = `{"type":"object","properties":{"a":{"const":1}},"anyOf":[{"required":["a"]},{"properties":{"b":{"type":"string"}},"required":["b"]}]}`
	const function = `{"type":"object","properties":{"a":{"enum":[1]}},"anyOf":[{"required":["a"]},{"properties":{"b":{"type":"string"}},"required":["b"]}]}`
	const answer = `{"anyOf":[{"type":"object","properties":{"a":{"enum":[1]}},"required":["a"]},{"type":"object","properties":{"a":{"enum":[1]},"b":{"type":"string"}},"required":["b"]}]}`
	request := func(function, answer string) string {
		return `{"generationConfig":{"responseJsonSchema":` + answer + `},"tools":[{"functionDeclarations":[{"parametersJsonSchema":` + function + `}]}]}`
	}
	if got, want := forGemini([]byte(request(schema, schema))), request(function, answer); string(got) != want {
		t.Errorf(" got %s\nwant %s", got, want)
	}
	for before, after := range map[string]string{
		`{"type":"object","properties":{"a":{"type":"string"}},"anyOf":[{"properties":{"a":{"maxLength":1}}},{"required":["a"]}]}`: `{"type":"object","properties":{"a":{"type":"string"}},"anyOf":[{"properties":{"a":{"maxLength":1}}},{"required":["a"]}]}`,
		schema: `{"type":"object","properties":{"a":{"const":1},"b":{"type":"string"}},"anyOf":[{"required":["a"]},{"properties":{"b":{"type":"string"}},"required":["b"]}]}`,
		`{"type":"object","properties":{"a":{}},"required":["a"],"anyOf":[{"required":["b"]},{"required":["b","c"]}]}`: `{"type":"object","properties":{"a":{}},"required":["a","b"],"anyOf":[{"required":["b"]},{"required":["b","c"]}]}`,
		`{"type":"object","properties":{"a":{}},"required":["a"]}`:                                                     `{"type":"object","properties":{"a":{}},"required":["a"]}`,
		`{"type":"object","anyOf":[{"properties":{"a":{}}},{"properties":{"b":{}}}]}`:                                  `{"type":"object","anyOf":[{"properties":{"a":{}}},{"properties":{"b":{}}}]}`,
	} {
		var arguments schemas.ToolFunctionParameters
		if err := json.Unmarshal([]byte(before), &arguments); err != nil {
			t.Fatal(err)
		}
		whole, err := json.Marshal(WithBranchProperties(&arguments))
		if err != nil {
			t.Fatal(err)
		}
		var got, want any
		if json.Unmarshal(whole, &got) != nil || json.Unmarshal([]byte(after), &want) != nil || fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf(" got %s\nwant %s", whole, after)
		}
	}
	complex := &schemas.ToolFunctionParameters{Properties: schemas.NewOrderedMapFromPairs(schemas.KV("a", schemas.NewOrderedMap())), AnyOf: make([]schemas.OrderedMap, 65)}
	if WithBranchProperties(complex) != complex {
		t.Error("a choice that core does not merge changed the function")
	}
	if WithBranchProperties(nil) != nil {
		t.Error("a function without arguments got some")
	}
}

// TestARequestGrowsByLittle writes a schema that would need more copies than fit without them, and leaves the
// room for the next one. The rest of such a schema still goes in what Gemini reads.
func TestARequestGrowsByLittle(t *testing.T) {
	const small = `{"type":"string","anyOf":[{"maxLength":3},{"const":"abcd"}]}`
	const written = `{"anyOf":[{"type":"string","maxLength":3},{"type":"string","enum":["abcd"]}]}`
	large := func(value string) string {
		return `{"type":"object","properties":{"a":` + value + `,"b":{"description":"` + strings.Repeat("x", maxCopies/2) + `"}},"anyOf":[{"required":["a"]},{"required":["b"]}]}`
	}
	half := func(name string) string {
		return `{"type":"object","properties":{"` + name + `":{"description":"` + strings.Repeat("x", maxCopies/3) + `"}},"anyOf":[{"required":["a"]},{"required":["b"]}]}`
	}
	many := `{"type":"object","required":["a","b","c"],"additionalProperties":{"description":"` + strings.Repeat("x", maxCopies/2) + `"}`
	patterns := `{"type":"object","patternProperties":{"^a":{"description":"` + strings.Repeat("x", maxCopies) + `"}}`
	request := func(schemas ...string) []byte {
		return []byte(`{"tools":[{"functionDeclarations":[{"parametersJsonSchema":{"properties":{"p":` + strings.Join(schemas, `}}},{"parametersJsonSchema":{"properties":{"p":`) + `}}}]}]}`)
	}
	got := forGemini(request(large(`{"type":["string","integer"],"enum":["a",1]}`), many+"}", patterns+`,"additionalProperties":false}`, small))
	if want := request(large(`{"anyOf":[{"type":"string","enum":["a"]},{"type":"integer","enum":[1]}]}`), many+`,"properties":{"a":{},"b":{},"c":{}}}`, text, written); string(got) != string(want) {
		t.Errorf(" got %s\nwant %s", got, want)
	}
	got = forGemini(request(half("c"), half("d")))
	if first, second := gjson.GetBytes(got, "tools.0.functionDeclarations.0.parametersJsonSchema.properties.p.anyOf.1.required").Raw, string(request(half("d"))); first != `["b"]` ||
		!strings.Contains(string(got), `"c":{"description"`) || !strings.HasSuffix(string(got), second[strings.Index(second, `{"type":"object","properties":{"d"`):]) {
		t.Errorf("two schemas that each need more than half of the room go as %s", got)
	}
	// Each open object takes a note, and the last ones of a thousand keep the client's form.
	var open []string
	for index := range 1000 {
		open = append(open, fmt.Sprintf(`"%d":{"type":"object"}`, index))
	}
	thousand := request(`{"type":"object","properties":{`+strings.Join(open, ",")+`}}`, `{"type":"object"}`)
	got = forGemini(thousand)
	functions := gjson.GetBytes(got, "tools.0.functionDeclarations.#.parametersJsonSchema.properties.p").Array()
	if len(got) > len(thousand)+maxCopies || functions[0].Get("properties.0").Raw != text || functions[0].Get("properties.999").Raw != `{"type":"object"}` || functions[1].Raw != `{"type":"object"}` {
		t.Errorf("a request with a thousand open objects grows by %d bytes", len(got)-len(thousand))
	}
	// So do the last ones of many lists of texts, and of many functions, that don't fit into a grammar.
	texts, fields, forms := make([]string, 300), make([]string, 60), make([]string, 60)
	for index := range texts {
		texts[index] = fmt.Sprintf(`"%03d"`, index)
	}
	for index := range fields {
		fields[index] = fmt.Sprintf(`"%d":{"type":"string","enum":[%s]}`, index, strings.Join(texts, ","))
		forms[index] = `{"type":"object","properties":{` + strings.Repeat(`"field":{"type":"string"},`, 500) + fmt.Sprintf(`"%d":{"type":"string"}}}`, index)
	}
	for name, body := range map[string][]byte{
		"lists of texts": request(`{"type":"object","properties":{` + strings.Join(fields, ",") + `}}`),
		"functions":      request(forms...),
	} {
		body = append(body[:len(body)-1], `,"toolConfig":{"functionCallingConfig":{"mode":"ANY"}}}`...)
		if got := forGemini(body); len(got) <= len(body) || len(got) > len(body)+maxCopies*11/10 {
			t.Errorf("a request with 60 %s grows by %d bytes", name, len(got)-len(body))
		}
	}
}

// TestALargeSchemaTakesLittleTime writes schemas of a few megabytes with many references that all lead to one large
// schema, or each to the next one. In the largest request that a client can send, the first would take hours if each
// reference cost a look at the whole of what it leads to, and the second would end the process if each took a part of
// the stack, whose limit is a gigabyte.
func TestALargeSchemaTakesLittleTime(t *testing.T) {
	const count = 50_000
	list := func(each string) string {
		all := make([]string, count)
		for index := range all {
			all[index] = strings.NewReplacer("0", fmt.Sprint(index), "1", fmt.Sprint(index+1)).Replace(each)
		}
		return strings.Join(all, ",")
	}
	toOne := func(address string) string {
		return `{"type":"object","properties":{"a":{` + address + `"type":"object","properties":{"a":{"$ref":"#/properties/a0"},` + list(`"a0":{"type":"string"}`) + `}},` + list(`"b0":{"$ref":"#/properties/a"}`) + `}}`
	}
	defer debug.SetMaxStack(debug.SetMaxStack(8 << 20))
	for name, schema := range map[string]string{
		"to one schema": toOne(""),
		"to one schema with an address of its own": toOne(`"$id":"https://example.com/a",`),
		"to the next schema":                       `{"$ref":"#/$defs/a0","$defs":{` + list(`"a0":{"type":"array","items":{"$ref":"#/$defs/a1"}}`) + `,"a` + fmt.Sprint(count) + `":{}}}`,
	} {
		forEachProvider(schema, func(provider string, body []byte, write func([]byte) []byte) {
			started := time.Now()
			if write(body); time.Since(started) > 5*time.Second {
				t.Errorf("%d references %s take %s for %s", count, name, time.Since(started), provider)
			}
		})
	}
}

// TestASmallSchemaStaysSmall writes schemas of a few kilobytes that say something large again and again. A writer
// that follows them all would need more time and memory than there is.
func TestASmallSchemaStaysSmall(t *testing.T) {
	const levels = 120
	nested := func(leaf string, each func(level int, inside string) string) string {
		for level := range levels {
			leaf = each(level, leaf)
		}
		return leaf
	}
	list := func(each func(index int) string) string {
		var all []string
		for index := range levels {
			all = append(all, each(index))
		}
		return strings.Join(all, ",")
	}
	for name, schema := range map[string]string{
		"requirements in additional properties": nested(`{"type":"string"}`, func(_ int, inside string) string {
			return `{"type":"object","required":["a","b"],"additionalProperties":` + inside + `}`
		}),
		"patterns in patterns": nested(`{"const":1}`, func(_ int, inside string) string {
			return `{"patternProperties":{"^a":` + inside + `}}`
		}),
		"names in names": nested(`{"const":1}`, func(_ int, inside string) string {
			return `{"propertyNames":{"enum":["a","b"]},"additionalProperties":` + inside + `}`
		}),
		"addresses in addresses": nested(`{"const":1}`, func(level int, inside string) string {
			return fmt.Sprintf(`{"$id":"https://example.com/%d","allOf":[{"type":"array"}],"items":%s,"contains":{"$ref":"#/items"}}`, level, inside)
		}),
		"contradictions in contradictions": nested(`{"allOf":[{"type":"string"},{"type":"integer"}]}`, func(_ int, inside string) string {
			return `{"anyOf":[{"allOf":[{"type":"string"},{"type":"integer"}]},` + inside + `]}`
		}),
		"choices in choices": nested(`{"const":1}`, func(_ int, inside string) string {
			return `{"properties":{"a":{"type":"string"}},"anyOf":[{"required":["a"]},{"properties":{"b":` + inside + `}}]}`
		}),
		"many schemas with addresses": `{"allOf":[` + list(func(index int) string {
			return fmt.Sprintf(`{"$id":"https://example.com/%d","not":{"$ref":"#"},"required":[%s],"additionalProperties":{"title":"%s"}}`, index, list(func(name int) string { return fmt.Sprintf(`"%d"`, name) }), strings.Repeat("x", 100))
		}) + `]}`,
		"choices beside choices": `{"allOf":[` + list(func(index int) string {
			return fmt.Sprintf(`{"anyOf":[{"minLength":%d},{"minimum":%d}]}`, index, index)
		}) + `]}`,
		"bases of bases": `{"$ref":"#/$defs/A0","$defs":{` + list(func(index int) string {
			return fmt.Sprintf(`"A%d":{"allOf":[{"$ref":"#/$defs/A%d"},{"$ref":"#/$defs/A%d"}],"properties":{"a":{"$ref":"#/$defs/A%d","minimum":1}}}`, index, index+1, index+1, index+1)
		}) + fmt.Sprintf(`,"A%d":{"type":"object"}}}`, levels),
		"a base of itself": `{"$defs":{"A":{"allOf":[{"$ref":"#/$defs/A"},{"$ref":"#/$defs/A"}]}},"$ref":"#/$defs/A","minimum":1}`,
		"loops through loops": `{"$defs":{` + list(func(index int) string {
			return fmt.Sprintf(`"A%d":{"type":"object","required":["a","b"],"properties":{"a":{"$ref":"#/$defs/A%d"},"b":{"$ref":"#/$defs/A%d"}}}`, index, (index+1)%levels, (index*7+3)%levels)
		}) + `}}`,
	} {
		forEachProvider(schema, func(provider string, body []byte, write func([]byte) []byte) {
			if got := write(body); !json.Valid(got) || len(got) > 3*len(body)+maxCopies {
				t.Errorf("%s: %d bytes went to %s as %d", name, len(body), provider, len(got))
			}
		})
	}
}

// asGoogleReads returns what Google reads of a schema, as the tokens that it counts for each form show (capture
// google-ai-studio/count-tokens-schemas): nothing beside a reference, a choice or what stands beside it, and of the
// other keywords those of limits but no exclusive bounds. It sets cut if a schema says more in a reference, a choice,
// allOf or a constant than Google reads. An object in a form that Gemini can write is one in it.
func asGoogleReads(value any, cut *bool) any {
	schema, ok := value.(map[string]any)
	if !ok {
		return value
	}
	switch described, _ := schema["description"].(string); {
	case strings.HasSuffix(described, `such as {"name": "value"}.`):
		return map[string]any{"type": "object"}
	case strings.HasSuffix(described, "each with its name and its value."):
		values := schema["items"].(map[string]any)["properties"].(map[string]any)["value"]
		return map[string]any{"type": "object", "additionalProperties": asGoogleReads(values, cut)}
	}
	count, limited := 0, false
	for name, stated := range schema {
		if parts[name] || name == "const" && !strings.HasSuffix(fmt.Sprintf("%T", stated), "}") {
			count++
		}
		limited = limited || limits[name] && !(name == "type" && stated == "object")
	}
	*cut = *cut || schema["allOf"] != nil || count > 1 || count == 1 && limited
	read := map[string]any{}
	take := func(names ...string) {
		for _, name := range names {
			if stated, ok := schema[name]; ok {
				read[name] = stated
			}
		}
	}
	take("$defs")
	kinds := map[string]bool{}
	values, _ := schema["enum"].([]any)
	for _, one := range values {
		kinds[fmt.Sprintf("%T", one)] = true
	}
	types := schema["type"]
	listed := len(values) > 0 && !kinds["bool"] && !kinds["map[string]interface {}"] && !kinds["[]interface {}"] && (types != nil || len(kinds) == 1)
	if listed {
		take("enum")
	}
	choice, chooses := schema["anyOf"]
	if !chooses {
		choice, chooses = schema["oneOf"]
	}
	_, properties := schema["properties"]
	if _, refers := schema["$ref"]; refers {
		delete(read, "enum")
		take("$ref")
	} else if chooses && !listed && (types == nil || types == "object" && !properties) {
		read["anyOf"] = choice
	} else {
		take("type", "properties", "required", "additionalProperties", "items", "prefixItems", "minItems", "maxItems", "minimum", "maximum", "minLength", "maxLength")
	}
	for name, stated := range read {
		switch name {
		case "$defs", "properties":
			inside := map[string]any{}
			for key, one := range stated.(map[string]any) {
				inside[key] = asGoogleReads(one, cut)
			}
			read[name] = inside
		case "anyOf", "prefixItems":
			var inside []any
			for _, one := range stated.([]any) {
				inside = append(inside, asGoogleReads(one, cut))
			}
			read[name] = inside
		case "items", "additionalProperties":
			read[name] = asGoogleReads(stated, cut)
		}
	}
	return read
}

// TestGeminiReadsNoMoreAndNoLess compares schemas of every keyword, put together at random, with what Google
// reads of the forms that Gemini gets, for an answer and for a call that the request forces. A value that the
// client's schema allows stays allowed, since Gemini could not write a right call otherwise. And what Google would
// have read of the client's own form still holds. Such a value also comes back from Gemini's form as it was.
func TestGeminiReadsNoMoreAndNoLess(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	pick := func(from ...string) string { return from[random.IntN(len(from))] }
	some := func(count int, each func() string) string {
		var all []string
		for range random.IntN(count + 1) {
			all = append(all, each())
		}
		return strings.Join(all, ",")
	}
	var value func(depth int) string
	value = func(depth int) string {
		if depth == 0 || random.IntN(3) > 0 {
			return pick(`"a"`, `"b"`, `"abc"`, `1`, `2`, `2.5`, `7`, `true`, `false`, `null`)
		}
		if random.IntN(3) == 0 {
			return "[" + some(3, func() string { return value(depth - 1) }) + "]"
		}
		var members []string
		for _, name := range []string{"a", "b", "c"} {
			if random.IntN(2) == 0 {
				members = append(members, `"`+name+`":`+value(depth-1))
			}
		}
		return "{" + strings.Join(members, ",") + "}"
	}
	// Of schemas put together, each allows the properties and the first items of the others beside those that it
	// leaves to additionalProperties and items, as their authors mean it.
	var others bool
	var schema func(depth int) string
	schema = func(depth int) string {
		inside := func() string { return schema(depth - 1) }
		listed := func() string { return "[" + inside() + "," + inside() + "]" }
		number := func() string { return pick("0", "1", "2", "3") }
		var members []string
		known := map[string]bool{}
		add := func(name, value string) {
			if !known[name] {
				known[name] = true
				members = append(members, `"`+name+`":`+value)
			}
		}
		for _, keyword := range random.Perm(28)[:random.IntN(4)] {
			switch keyword {
			case 0, 1:
				add("type", pick(`"string"`, `"integer"`, `"number"`, `"boolean"`, `"object"`, `"array"`, `["string","null"]`, `["object","null"]`, `["integer","string"]`))
			case 2:
				add("const", value(1))
			case 3:
				add("enum", "["+value(0)+"]")
			case 4:
				add(pick("minimum", "exclusiveMinimum"), number())
			case 5:
				add(pick("maximum", "exclusiveMaximum"), number())
			case 6:
				add(pick("minLength", "minItems", "minProperties"), number())
			case 7:
				add(pick("maxLength", "maxItems", "maxProperties"), number())
			case 8:
				add("required", pick(`["a"]`, `["b"]`, `["a","c"]`))
			case 9:
				add("propertyNames", pick(`{"enum":["a","b"]}`, `{"maxLength":1}`, `{"const":"a"}`))
			case 10:
				add("description", `"D"`)
			case 11:
				add("$ref", pick(`"#/$defs/A"`, `"#/$defs/B"`, `"#/$defs/C"`))
			default:
				if depth == 0 {
					continue
				}
				switch keyword {
				case 12, 13:
					add("properties", `{"a":`+inside()+`,"b":`+inside()+"}")
				case 14:
					if others {
						add("additionalProperties", pick("false", inside()))
					}
				case 15:
					add("patternProperties", `{"^":`+inside()+"}")
				case 16:
					add(pick("items", "contains", "not"), inside())
				case 17:
					if others {
						add("prefixItems", listed())
					}
				case 18, 19:
					add("allOf", listed())
				case 20, 21:
					add("anyOf", listed())
				case 22:
					add("oneOf", listed())
				case 23:
					add("if", inside())
					add("then", inside())
				case 24, 25:
					add("type", `"object"`)
				default:
					add("type", `"object"`)
					if others {
						add("additionalProperties", inside())
					}
				}
			}
		}
		return "{" + strings.Join(members, ",") + "}"
	}
	parsed := func(text string) any {
		t.Helper()
		value, err := jsonschema.UnmarshalJSON(strings.NewReader(text))
		if err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		return value
	}
	compile := func(schema any) *jsonschema.Schema {
		t.Helper()
		compiler := jsonschema.NewCompiler()
		if err := compiler.AddResource("schema.json", schema); err != nil {
			t.Fatalf("%v: %v", schema, err)
		}
		return compiler.MustCompile("schema.json")
	}
	changed, allowed, written := 0, 0, 0
	for round := range 2000 {
		others = round%2 == 0
		// No definition refers to one before it, so that no schema has a loop.
		root := `{"properties":{"a":` + schema(2) + `,"b":` + schema(3) + `}`
		if round%8 == 7 {
			root = `{"anyOf":[{"type":"object","properties":{"a":` + schema(2) + `}},{"type":"object","properties":{"b":` + schema(3) + `},"required":["b"]}]`
		}
		root += `,"$defs":{"A":` + strings.ReplaceAll(schema(1), `"$ref"`, `"$comment"`) +
			`,"B":` + strings.ReplaceAll(strings.ReplaceAll(schema(1), "defs/C", "defs/A"), "defs/B", "defs/A") + `,"C":` + strings.ReplaceAll(schema(1), "defs/C", "defs/B") + `}}`
		body, objects := ForGemini(answerFor(root))
		sent := gjson.GetBytes(body, "generationConfig.responseJsonSchema").Raw
		if forced := []byte(`{"toolConfig":{"functionCallingConfig":{"mode":"ANY"}},"tools":[{"functionDeclarations":[{"parametersJsonSchema":` + root + `}]}]}`); round%4 > 1 {
			body, objects = ForGemini(forced)
			sent = gjson.GetBytes(body, "tools.0.functionDeclarations.0.parametersJsonSchema").Raw
		}
		if sent == root {
			continue
		}
		changed++
		var reads *reader
		if objects != nil {
			reads = cmp.Or(objects.answer, objects.functions[""])
		}
		var ignored, cut bool
		client, before, after := compile(parsed(root)), compile(asGoogleReads(parsed(root), &ignored)), compile(asGoogleReads(parsed(sent), &cut))
		for range 40 {
			text := `{"a":` + value(2) + `,"b":` + value(3) + `}`
			instance := parsed(text)
			made := instance
			if reads != nil && reads.wraps != "" {
				made = map[string]any{reads.wraps: instance}
			}
			forbidden := after.Validate(made)
			if client.Validate(instance) == nil {
				allowed++
				if forbidden != nil {
					t.Fatalf("%s\nallows %s, and what Gemini gets forbids it:\n%s\n%v", root, text, sent, forbidden)
				}
				if reads != nil {
					reads.work = maxWork
					wrote := string(reads.write(gjson.Parse(text)))
					if wrote != text {
						written++
					}
					// An empty list can also stand for a map without entries.
					if back := reads.read(wrote); strings.ReplaceAll(back, "[]", "{}") != strings.ReplaceAll(text, "[]", "{}") {
						t.Fatalf("%s\nallows %s, which Gemini writes by %s\nas %s, and the client gets\n%s", root, text, sent, wrote, back)
					}
				}
			}
			// Schemas that exclude each other stay as they are, and no value matches them.
			if lost := before.Validate(instance); lost != nil && forbidden == nil && !others && !cut {
				t.Fatalf("Google reads that %s\nforbids %s, and not of what Gemini gets:\n%s\n%v", root, text, sent, lost)
			}
		}
	}
	if changed < 1500 || allowed < 20000 || written < 1000 {
		t.Errorf("compared %d schemas by %d values, %d of them in another form", changed, allowed, written)
	}
}
