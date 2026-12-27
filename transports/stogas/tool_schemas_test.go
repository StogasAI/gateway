package stogas

import (
	"cmp"
	"maps"
	"slices"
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

// TestEveryModelGetsASchemasNamesInOrder pins that a model reads the parts of a schema as the client ordered them,
// because it writes a call or an answer in that order: a client that puts the reasons before the verdict wants them
// written first.
func TestEveryModelGetsASchemasNamesInOrder(t *testing.T) {
	catalogtest.UseFallback(t)
	const schema = `{"type":"object","properties":{"verdict_reasons":{"type":"array","items":{"type":"object","properties":{"weight":{"type":"integer"},"claim":{"type":"string"}},"required":["weight","claim"],"additionalProperties":false}},"approved":{"type":"boolean"}},"required":["verdict_reasons","approved"],"additionalProperties":false}`
	const function = `"name":"judge","parameters":` + schema
	names := func(schema gjson.Result) (found []string) {
		for _, place := range []string{"properties.@keys", "required", "properties.verdict_reasons.items.properties.@keys"} {
			found = append(found, schema.Get(place).Raw)
		}
		return found
	}
	want := names(gjson.Parse(schema))
	models := map[string]string{"another author's model on AWS": "deployment:aws-kimi-k3", "OpenAI's model on AWS": "deployment:aws-gpt-6-luna"}
	maps.Copy(models, conversationModels)
	maps.Copy(models, openAIModels)
	// Google Cloud holds gpt-oss to no schema of an answer.
	delete(models, "openai/gpt-oss-120b-maas on Agent Platform")
	for name, model := range models {
		for path, request := range map[string]string{
			"/v1/chat/completions": `"messages":[{"role":"user","content":"Judge."}],"tools":[{"type":"function","function":{` + function + `}}],"response_format":{"type":"json_schema","json_schema":{"name":"answer","schema":` + schema + `}}`,
			"/v1/responses":        `"input":"Judge.","tools":[{"type":"function",` + function + `}],"text":{"format":{"type":"json_schema","name":"answer","schema":` + schema + `}}`,
		} {
			body, _, _ := providerBody(t, path, `{"model":"`+model+`",`+request+`}`)
			sent := gjson.Parse(encodeJSON(t, body))
			for _, places := range [][]string{
				{"tools.0.function.parameters", "tools.0.parameters", "tools.0.input_schema", "tools.0.functionDeclarations.0.parametersJsonSchema"},
				{"response_format.json_schema.schema", "text.format.schema", "output_config.format.schema", "generationConfig.responseJsonSchema"},
			} {
				var got gjson.Result
				for _, place := range places {
					if found := sent.Get(place); found.Exists() {
						got = found
					}
				}
				if !slices.Equal(names(got), want) {
					t.Errorf("%s on %s gets the names %v at %s, the client wrote %v", name, path, names(got), places[0], want)
				}
			}
		}
	}
}
