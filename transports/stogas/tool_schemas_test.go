package stogas

import (
	"net/http"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/tidwall/gjson"
)

// toolSchemaPlaces are where the APIs of the providers hold the schema of a request's first function.
var toolSchemaPlaces = []string{
	"tools.0.function.parameters", "tools.0.parameters", "tools.0.input_schema",
	"tools.0.functionDeclarations.0.parametersJsonSchema", "generateContentRequest.tools.0.functionDeclarations.0.parametersJsonSchema",
}

func toolSchema(body []byte) string {
	for _, place := range toolSchemaPlaces {
		if schema := gjson.GetBytes(body, place); schema.Exists() {
			return schema.Raw
		}
	}
	return ""
}

// TestEveryModelGetsASchemaThatItTakes sends each recorded form of a function's schema to every provider
// that got it, on both interfaces. OpenAI and Azure get it as the client wrote it, and Claude and Gemini in
// the form that they took where one of them refused the client's. What every model refuses goes as written,
// so that the provider says what is wrong with it.
func TestEveryModelGetsASchemaThatItTakes(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "openai/tool-schema-forms")
	const written = "openai chat: "
	compared, rewrote := 0, 0
	for name := range recorded {
		form, ok := strings.CutPrefix(name, written)
		if !ok {
			continue
		}
		schema := toolSchema(exchange(t, recorded, name).Request.Body)
		portable := schema
		for api, took := range recorded {
			if strings.HasSuffix(api, ": "+form+", rewritten") {
				if took.Response.Status != http.StatusOK {
					t.Fatalf("%s got %d", api, took.Response.Status)
				}
				portable = toolSchema(took.Request.Body)
			}
		}
		if portable != schema {
			rewrote++
		}
		for deployment, want := range map[string]string{
			"provider:openai gpt-5.5": schema, "azure-gpt-5.6-sol": schema, "anthropic-claude-haiku-5-5": portable,
			"google-cloud-gemini-3.1-flash-lite": portable, "google-ai-studio-gemini-4-hydrogen": portable,
		} {
			for at, client := range map[string]string{
				"/v1/chat/completions": `"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"look","parameters":` + schema + `}}]`,
				"/v1/responses":        `"input":"hi","tools":[{"type":"function","name":"look","strict":false,"parameters":` + schema + `}]`,
			} {
				sent, _, _ := providerBody(t, at, `{"model":"`+deployment+`",`+client+`}`)
				if got := toolSchema([]byte(encodeJSON(t, sent))); !sameJSON(t, []byte(got), []byte(want)) {
					t.Errorf("%s, %s, %s: sent %s, want %s", form, deployment, at, got, want)
				}
				compared++
			}
		}
	}
	if compared != 100 || rewrote != 6 {
		t.Errorf("compared %d schemas, of which %d were rewritten", compared, rewrote)
	}
}

// TestPortableSchemas edits only what makes a schema portable: it finds each schema wherever JSON Schema
// holds one, reads no data as one, and leaves every other byte, the order of the keys and the spaces.
func TestPortableSchemas(t *testing.T) {
	for _, test := range []struct{ name, schema, want string }{
		{"nothing to edit", `{ "type": "object", "properties": {"b": {}, "a": {"type":"string"}}, "required": ["a", "b"] }`, ``},
		{"no schema", `true`, ``},
		{"properties before what requires them", `{"properties":{"a":{}},"required":["a","b","c"]}`, `{"properties":{"a":{},"b":{},"c":{}},"required":["a","b","c"]}`},
		{"and after", `{"required":["b"], "properties":{"a":{}}}`, `{"required":["b"], "properties":{"a":{},"b":{}}}`},
		{"empty properties", `{"properties":{ },"required":["a"]}`, `{"properties":{ "a":{}},"required":["a"]}`},
		{"no properties", `{"type":"object","required":["a","a"]}`, `{"type":"object","required":["a","a"],"properties":{"a":{}}}`},
		{"a name with quotes", `{"required":["a\"b","é\u00e9"],"properties":{"éé":{}}}`, `{"required":["a\"b","é\u00e9"],"properties":{"éé":{},"a\"b":{}}}`},
		{"what additionalProperties says", `{"required":["a"],"additionalProperties":{"type":"object","required":["b"]}}`,
			`{"required":["a"],"additionalProperties":{"type":"object","required":["b"],"properties":{"b":{}}},"properties":{"a":{"type":"object","required":["b"],"properties":{"b":{}}}}}`},
		{"what a pattern can say instead", `{"required":["a"],"additionalProperties":{"type":"string"},"patternProperties":{"^a":{"type":"integer"}}}`,
			`{"required":["a"],"additionalProperties":{"type":"string"},"patternProperties":{"^a":{"type":"integer"}},"properties":{"a":{}}}`},
		{"no other properties", `{"required":["a"],"additionalProperties":false}`, `{"required":["a"],"additionalProperties":false,"properties":{"a":{}}}`},
		{"a tuple", `{"items":[{"required":["a"]},{}],"minItems":2}`, `{"prefixItems":[{"required":["a"],"properties":{"a":{}}},{}],"minItems":2}`},
		{"a tuple and more", `{"additionalItems":{"items":[{}]},"items":[{}]}`, `{"items":{"prefixItems":[{}]},"prefixItems":[{}]}`},
		{"no more than a tuple", `{"items":[{}],"additionalItems":false}`, `{"prefixItems":[{}],"items":false}`},
		{"additionalItems without a tuple", `{"items":{},"additionalItems":{"items":[{}]}}`, ``},
		{"every place of a schema in one", `{"$defs":{"A":{"required":["a"]}},"definitions":{"B":{"items":[]}},"properties":{"p":{"items":{"required":["a"]}}},"prefixItems":[{"required":["a"]}]}`,
			`{"$defs":{"A":{"required":["a"],"properties":{"a":{}}}},"definitions":{"B":{"prefixItems":[]}},"properties":{"p":{"items":{"required":["a"],"properties":{"a":{}}}}},"prefixItems":[{"required":["a"],"properties":{"a":{}}}]}`},
		{"a choice alone", `{"anyOf":[{"required":["a"]},{"type":"null"}],"oneOf":[{"required":["a"]}]}`,
			`{"anyOf":[{"required":["a"],"properties":{"a":{}}},{"type":"null"}],"oneOf":[{"required":["a"],"properties":{"a":{}}}]}`},
		{"a choice of what properties declare", `{"anyOf":[{"required":["a"]},{"required":["b"]}],"properties":{"a":{},"b":{}}}`, ``},
		{"schemas that narrow another", `{"allOf":[{"required":["a"]}],"if":{"required":["a"]},"then":{"required":["b"]},"else":{"required":["c"]},"not":{"required":["a"]},"dependentSchemas":{"a":{"required":["b"]}},"patternProperties":{"^x":{"required":["b"]}},"contains":{"required":["a"]},"propertyNames":{"required":["a"]},"unevaluatedItems":{"required":["a"]},"unevaluatedProperties":{"required":["a"]}}`, ``},
		{"a tuple in one of those", `{"allOf":[{"items":[{}]}],"then":{"properties":{"a":{"items":[{}]}}}}`, `{"allOf":[{"prefixItems":[{}]}],"then":{"properties":{"a":{"prefixItems":[{}]}}}}`},
		{"a pattern behind the properties", `{"required":["a"],"properties":{"b":{}},"patternProperties":{"^x":{"items":[{}]}}}`,
			`{"required":["a"],"properties":{"b":{},"a":{}},"patternProperties":{"^x":{"prefixItems":[{}]}}}`},
		{"properties named as keywords", `{"properties":{"required":{"type":"array"},"items":{"type":"array"},"properties":{"type":"string"}},"required":["items"]}`, ``},
		{"data that looks like a schema", `{"properties":{"a":{"enum":[{"required":["b"]}],"default":{"items":[1]},"const":{"required":["b"]},"examples":[{"items":[1]}],"x-form":{"items":[1]}}}}`, ``},
		{"required that is no list", `{"required":true,"properties":{"a":{"required":"a"}}}`, ``},
		{"required that names no text", `{"required":[1,null,"a"]}`, `{"required":[1,null,"a"],"properties":{"a":{}}}`},
		{"properties that are no object", `{"required":["a"],"properties":[]}`, ``},
	} {
		want := test.want
		if want == "" {
			want = test.schema
		}
		for before, after := range map[string]string{
			`{"tools":[{"name":"look","input_schema":`:                                        `}]}`,
			`{"tools":[{"googleSearch":{}},{"functionDeclarations":[{"parametersJsonSchema":`: `},{"name":"b"}]}]}`,
			`{"generationConfig":{"responseJsonSchema":`:                                      `}}`,
		} {
			if got := string(portableSchemas([]byte(before + test.schema + after))); got != before+want+after {
				t.Errorf("%s: %s, want %s", test.name, got, before+want+after)
			}
		}
	}
}

// TestMessagesRequestsKeepTheirSchemas leaves the schemas of a Messages request to Anthropic, whose own form
// they have.
func TestMessagesRequestsKeepTheirSchemas(t *testing.T) {
	const schema = `{"type":"object","properties":{"at":{"type":"array","items":[{"type":"number"},{"type":"number"}]}},"required":["at","by"]}`
	sent, _, _ := providerBody(t, "/v1/messages", `{"model":"anthropic-claude-haiku-5-5","max_tokens":16,"messages":[{"role":"user","content":"hi"}],"tools":[{"name":"look","input_schema":`+schema+`}]}`)
	if got := toolSchema([]byte(encodeJSON(t, sent))); !sameJSON(t, []byte(got), []byte(schema)) {
		t.Errorf("sent %s, the client wrote %s", got, schema)
	}
}
