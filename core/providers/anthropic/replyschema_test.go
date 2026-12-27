package anthropic

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/internal/memtest"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/stretchr/testify/require"
)

// Claude gets the schema of a reply with every keyword, from Responses and from Messages. Anthropic refuses an object
// that does not say whether it is open, so core says it at the root where the client did not.
func TestReplySchemasReachClaudeWhole(t *testing.T) {
	const person = `{"type":"object","properties":{"name":{"type":"string"}},"required":["name"],"additionalProperties":false}`
	for name, test := range map[string]struct{ schema, sent string }{
		"a choice":            {schema: `{"anyOf":[` + person + `,{"type":"null"}]}`},
		"a reference":         {schema: `{"$ref":"#/$defs/Person","$defs":{"Person":` + person + `}}`},
		"a list":              {schema: `{"type":"array","items":` + person + `,"minItems":1}`},
		"words":               {schema: `{"type":"string","enum":["yes","no"]}`},
		"numbers":             {schema: `{"type":"integer","enum":[1,2]}`},
		"a map":               {schema: `{"type":"object","additionalProperties":{"type":"string"}}`},
		"an open object":      {schema: `{"type":"object","properties":{"name":{"type":"string"}},"additionalProperties":true}`},
		"words about it":      {schema: `{"$schema":"https://json-schema.org/draft/2020-12/schema","title":"Person","description":"Who it is.",` + person[1:]},
		"an object like that": {schema: `{"type":"object","properties":{}}`, sent: `{"type":"object","properties":{},"additionalProperties":false}`},
	} {
		if test.sent == "" {
			test.sent = test.schema
		}
		want := `{"type":"json_schema","schema":` + test.sent + `}`
		var text schemas.ResponsesTextConfig
		require.NoError(t, schemas.Unmarshal([]byte(`{"format":{"type":"json_schema","name":"answer","schema":`+test.schema+`}}`), &text), name)
		require.JSONEq(t, want, string(convertResponsesTextConfigToAnthropicOutputFormat(&text)), name)

		text = *convertAnthropicOutputFormatToResponsesTextConfig(json.RawMessage(`{"type":"json_schema","schema":` + test.schema + `}`))
		require.JSONEq(t, want, string(convertResponsesTextConfigToAnthropicOutputFormat(&text)), name)
	}
}

// Claude takes no enum beside a list of types, so a list becomes a choice, wherever it stands in the schema. The rest
// stays as the client wrote it, such as names that a JSON path would read as something else.
func TestListsOfTypesBecomeAChoiceForClaude(t *testing.T) {
	for name, test := range map[string]struct{ schema, sent string }{
		"one type":           {`{"type":["string"]}`, `{"type":"string"}`},
		"null alone":         {`{"type":["null"]}`, `{"type":"null"}`},
		"an optional text":   {`{"title":"T","type":["string","null"]}`, `{"title":"T","anyOf":[{"type":"string"},{"type":"null"}]}`},
		"an optional choice": {`{"type":["string","null"],"enum":["a","b",null]}`, `{"anyOf":[{"type":"string","enum":["a","b"]},{"type":"null"}]}`},
		"values by type":     {`{"type":["integer","string"],"enum":["a",1,9007199254740993]}`, `{"anyOf":[{"type":"integer","enum":[1,9007199254740993]},{"type":"string","enum":["a"]}]}`},
		"in every place": {
			`{"$defs":{"a":{"type":["string","null"]},"b":true},"items":{"type":["string","null"]},"oneOf":[{"type":["string","null"]}]}`,
			`{"$defs":{"a":{"anyOf":[{"type":"string"},{"type":"null"}]},"b":true},"items":{"anyOf":[{"type":"string"},{"type":"null"}]},"oneOf":[{"anyOf":[{"type":"string"},{"type":"null"}]}]}`,
		},
		"names of properties": {
			`{"type":"object","properties":{":action":{"type":"string"},"a.b*":{"type":["string"]},"type":{"enum":["x"]},"enum":true}}`,
			`{"type":"object","properties":{":action":{"type":"string"},"a.b*":{"type":"string"},"type":{"enum":["x"]},"enum":true}}`,
		},
		"a choice of the client's own": {`{"type":["string","null"],"anyOf":[{"minLength":1}]}`, `{"type":["string","null"],"anyOf":[{"minLength":1}]}`},
		"one type beside a choice":     {`{"type":["object"],"anyOf":[{"required":["a"]}]}`, `{"type":"object","anyOf":[{"required":["a"]}]}`},
		"no object":                    {`true`, `true`},
	} {
		require.JSONEq(t, test.sent, string(NormalizeSchemaForAnthropicRaw(json.RawMessage(test.schema))), name)
	}
}

// A client of a shared gateway writes the schema, so its cost must grow with its size and no faster.
func TestLongReplySchemasForClaudeAreLinear(t *testing.T) {
	memtest.AssertAllocScalingWith(t, memtest.Config{Base: 1000}, func(n int) []byte {
		var properties, definitions, branches, values []string
		for i := range n {
			properties = append(properties, fmt.Sprintf(`"property_%d":{"type":["string","null"]}`, i))
			definitions = append(definitions, fmt.Sprintf(`"definition_%d":{"type":"string"}`, i))
			branches = append(branches, fmt.Sprintf(`{"const":"value_%d"}`, i))
			values = append(values, fmt.Sprintf(`"value_%d"`, i))
		}
		return []byte(`{"type":["string","null"],"enum":[` + strings.Join(values, ",") + `],"oneOf":[` + strings.Join(branches, ",") +
			`],"properties":{` + strings.Join(properties, ",") + `},"$defs":{` + strings.Join(definitions, ",") + `}}`)
	}, func(schema []byte) { NormalizeSchemaForAnthropicRaw(schema) })
}
