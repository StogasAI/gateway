package stogas

import (
	"cmp"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/tidwall/gjson"
)

// TestEveryModelGetsAFunctionsSchemaAsWritten sends the schemas of the capture openai/tool-schema-forms, each
// of which some provider refuses. The gateway neither rewrites nor refuses one: the provider's own error tells
// the client what to change.
func TestEveryModelGetsAFunctionsSchemaAsWritten(t *testing.T) {
	catalogtest.UseFallback(t)
	schemas := map[string]string{}
	for name, recorded := range providerCapture(t, "openai/tool-schema-forms") {
		// No provider takes a list as properties, and core cannot hold one.
		if form, found := strings.CutPrefix(name, "openai chat: "); found && form != "a list as properties" {
			schemas[form] = gjson.GetBytes(recorded.Request.Body, "tools.0.function.parameters").Raw
		}
	}
	if len(schemas) == 0 {
		t.Fatal("the capture holds no schema")
	}
	for _, model := range []string{
		"deployment:openai-gpt-5.6-luna", "deployment:azure-gpt-5.6-sol", "deployment:azure-mistral-large-4-v1", "deployment:azure-kimi-k3.1-pro",
		"deployment:anthropic-claude-haiku-5-5", "deployment:aws-claude-haiku-5-5", "deployment:aws-kimi-k3",
		"deployment:google-cloud-gemini-3.8-flash", "deployment:google-ai-studio-gemini-3.8-flash", "deployment:google-cloud-gemma-4-26b-a4b", "deployment:google-cloud-grok-4.7", "deployment:google-cloud-muse-ember-1.1",
	} {
		for _, path := range []string{"/v1/chat/completions", "/v1/responses"} {
			for form, schema := range schemas {
				sent := gjson.Parse(functionSent(t, path, model, `{"name":"look","description":"Looks.","parameters":`+schema+`}`))
				got := ""
				for _, place := range []string{"function.parameters", "parameters", "input_schema", "parametersJsonSchema"} {
					got = cmp.Or(got, sent.Get(place).Raw)
				}
				if !sameJSON(t, []byte(got), []byte(schema)) {
					t.Errorf("%s on %s, %s: gets %s, the client wrote %s", model, path, form, got, schema)
				}
			}
		}
	}
}
