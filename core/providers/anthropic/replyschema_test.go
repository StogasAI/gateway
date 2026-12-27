package anthropic

import (
	"encoding/json"
	"testing"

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
