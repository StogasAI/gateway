package schemaforms

import (
	"strings"
	"testing"
)

// Bedrock refuses a whole request to Gemma 4 for one keyword in the schema of a function. Every place that holds
// a schema loses it, while the names that a client gave its properties, and the values that a schema lists, stay.
func TestGemmaGetsNoKeywordThatItRefuses(t *testing.T) {
	for name, test := range map[string]struct{ schema, want string }{
		// LiteLLM's own case, from the pull request that found the refusal.
		"a property with the name of a keyword": {
			`{"type":"object","properties":{"answers":{"type":"object","propertyNames":{"type":"string"}},"uniqueItems":{"type":"array","uniqueItems":true,"items":{"type":"string"}}}}`,
			`{"type":"object","properties":{"answers":{"type":"object"},"uniqueItems":{"type":"array","items":{"type":"string"}}}}`,
		},
		"conditions": {
			`{"type":"object","if":{"required":["a"]},"then":{"required":["b"]},"else":{"required":["c"]},"dependentRequired":{"a":["b"]},"required":["if"]}`,
			`{"type":"object","required":["if"]}`,
		},
		"every place of a schema": {
			`{"$defs":{"if":{"uniqueItems":true}},"definitions":{"a":{"minProperties":1}},"patternProperties":{"^x":{"maxProperties":2}},"additionalProperties":{"contains":{"const":1}},` +
				`"allOf":[{"uniqueItems":true}],"anyOf":[{"uniqueItems":true},{"type":"null"}],"oneOf":[{"uniqueItems":true}],"not":{"uniqueItems":true},` +
				`"properties":{"list":{"items":{"uniqueItems":true},"additionalItems":{"uniqueItems":true}},"pair":{"items":[{"uniqueItems":true},{"type":"string"}]},"tuple":{"prefixItems":[{"uniqueItems":true}]}}}`,
			`{"$defs":{"if":{}},"definitions":{"a":{}},"patternProperties":{"^x":{}},"additionalProperties":{},` +
				`"allOf":[{}],"anyOf":[{},{"type":"null"}],"oneOf":[{}],"not":{},` +
				`"properties":{"list":{"items":{},"additionalItems":{}},"pair":{"items":[{},{"type":"string"}]},"tuple":{"prefixItems":[{}]}}}`,
		},
		"a keyword with an escape": {`{"type":"array","unique\u0049tems":true}`, `{"type":"array"}`},
		"values that a schema lists": {
			`{"enum":["if",{"if":1}],"const":{"contains":1},"default":{"uniqueItems":true},"examples":[{"then":1}],"title":"if"}`, "",
		},
		"nothing to refuse":     {`{ "type" : "object", "properties" : { "a" : { "type":"string", "minLength" : 1 } }, "additionalProperties" : false }`, ""},
		"no object":             {`true`, ""},
		"properties of no form": {`{"properties":["uniqueItems"],"items":"uniqueItems"}`, ""},
	} {
		want := test.want
		if want == "" {
			want = test.schema
		}
		request := func(schema string) string {
			return `{"model":"google.gemma-4-31b","input":[{"role":"user","content":"uniqueItems"}],"tools":[{"type":"function","name":"first","parameters":` + schema +
				`},{"type":"function","name":"bare"},{"type":"function","name":"last","description":"if","parameters":` + schema + `}],"stream":true}`
		}
		if got := string(ForGemma([]byte(request(test.schema)))); got != request(want) {
			t.Errorf("%s: %s, want %s", name, got, request(want))
		}
	}
	for _, body := range []string{`{"input":"hi"}`, `{"tools":[]}`, `{"tools":null}`} {
		if got := string(ForGemma([]byte(body))); got != body {
			t.Errorf("%s becomes %s", body, got)
		}
	}
	for keyword := range gemmaRefuses {
		body := `{"tools":[{"parameters":{"type":"object","` + keyword + `":{}}}]}`
		if got := string(ForGemma([]byte(body))); strings.Contains(got, keyword) {
			t.Errorf("%s stays in %s", keyword, got)
		}
	}
}
