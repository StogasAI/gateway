package stogas

import (
	"fmt"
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
// that got it, on both interfaces. OpenAI and Azure get it as the client wrote it, and so do Claude and
// Gemini unless a form that says the same was recorded for them, which they took. What every model refuses
// goes as written, so that the provider says what is wrong with it.
func TestEveryModelGetsASchemaThatItTakes(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "openai/tool-schema-forms")
	compared, rewrote := 0, map[string]int{}
	for name, written := range recorded {
		form, ok := strings.CutPrefix(name, "openai chat: ")
		if !ok || form == "a list as properties" { // The gateway refuses such a list itself.
			continue
		}
		schema := toolSchema(written.Request.Body)
		for deployment, api := range map[string]string{
			"provider:openai gpt-5.5": "openai responses", "azure-gpt-5.6-sol": "azure responses", "anthropic-claude-haiku-5-5": "claude",
			"google-cloud-gemini-3.1-flash-lite": "gemini on Agent Platform", "google-ai-studio-gemini-4-hydrogen": "gemini on the Developer API",
		} {
			want := schema
			if rewritten := api + ": " + form + ", rewritten"; recorded[rewritten].Response.Status != 0 {
				want = toolSchema(answered(t, recorded, rewritten, http.StatusOK).Request.Body)
				rewrote[api]++
			}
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
	if fmt.Sprint(compared, rewrote) != "150 map[claude:2 gemini on Agent Platform:11 gemini on the Developer API:11]" {
		t.Errorf("compared %d schemas, of which %v were rewritten", compared, rewrote)
	}
}

// TestGeminiGetsASchemaInTheFormThatItReads gives each schema of a function and of an answer that Google
// took to Gemini on both interfaces, as the client wrote it or in the recorded form that says the same. The
// root of a function's parameters is one object: beside a choice or allOf it gets what these declare and
// require.
func TestGeminiGetsASchemaInTheFormThatItReads(t *testing.T) {
	catalogtest.UseFallback(t)
	const parameters, answer = "tools.0.functionDeclarations.0.parametersJsonSchema", "generationConfig.responseJsonSchema"
	send := func(model, at, place, schema string) []byte {
		client := map[string]string{
			geminiChatPath + parameters:      `"messages":[{"role":"user","content":"Look."}],"tools":[{"type":"function","function":{"name":"look","parameters":` + schema + `}}]`,
			geminiResponsesPath + parameters: `"input":"Look.","tools":[{"type":"function","name":"look","strict":false,"parameters":` + schema + `}]`,
			geminiChatPath + answer:          `"messages":[{"role":"user","content":"Look."}],"response_format":{"type":"json_schema","json_schema":{"name":"found","schema":` + schema + `}}`,
			geminiResponsesPath + answer:     `"input":"Look.","text":{"format":{"type":"json_schema","name":"found","strict":false,"schema":` + schema + `}}`,
		}[at+place]
		return []byte(gjson.GetBytes(googleBody(t, at, `{"model":"`+model+`",`+client+`}`), place).Raw)
	}
	for _, test := range []struct{ capture, model, compared string }{
		{"google-ai-studio/count-tokens-schemas", "google-ai-studio-gemini-4-hydrogen", "map[as written:28 rewritten:58]"},
		{"google-cloud/generate-content-schemas", "google-cloud-gemini-3.8-flash", "map[as written:2 rewritten:36]"},
	} {
		recorded, compared := providerCapture(t, test.capture), map[string]int{}
		schemaOf := func(name string) (schema, place string) {
			body := recorded[name].Request.Body
			if counted := gjson.GetBytes(body, "generateContentRequest"); counted.Exists() {
				body = []byte(counted.Raw)
			}
			for _, place = range []string{parameters, answer} {
				if found := gjson.GetBytes(body, place); found.Exists() {
					return found.Raw, place
				}
			}
			t.Fatalf("%s has no schema", name)
			return "", ""
		}
		for name, exchange := range recorded {
			schema, place := schemaOf(name)
			_, rewritten := recorded[name+", rewritten"]
			if strings.HasSuffix(name, ", rewritten") || !rewritten && exchange.Response.Status != http.StatusOK ||
				place == parameters && gjson.Get(schema, "properties").Exists() && (gjson.Get(schema, "anyOf").Exists() || gjson.Get(schema, "allOf").Exists()) {
				continue
			}
			want, kind := schema, "as written"
			if rewritten {
				want, _ = schemaOf(name + ", rewritten")
				kind = "rewritten"
			}
			for _, at := range []string{geminiChatPath, geminiResponsesPath} {
				if got := send(test.model, at, place, schema); !sameJSON(t, got, []byte(want)) {
					t.Errorf("%s: %s sends %s, want %s", name, at, got, want)
				}
			}
			compared[kind]++
		}
		if fmt.Sprint(compared) != test.compared {
			t.Errorf("%s: compared %v schemas", test.capture, compared)
		}
	}
	const choice = `"anyOf":[{"type":"object","properties":{"a":{"const":"x"}},"required":["a"]},{"type":"object","properties":{"a":{"const":"x"},"b":{"type":"integer"}},"required":["a","b"]}]`
	const written = `"anyOf":[{"type":"object","properties":{"a":{"enum":["x"]}},"required":["a"]},{"type":"object","properties":{"a":{"enum":["x"]},"b":{"type":"integer"}},"required":["a","b"]}]`
	for _, test := range []struct{ place, schema, want string }{
		{parameters, `{` + choice + `}`, `{"type":"object","properties":{"arguments":{` + written + `}},"required":["arguments"]}`},
		{parameters, `{"allOf":[{"type":"object","properties":{"c":{}}},{"required":["c"]}]}`, `{"type":"object","properties":{"c":{}},"required":["c"]}`},
		{answer, `{` + choice + `}`, `{` + written + `}`},
		{parameters, `{"type":"object","properties":{"c":{}},"allOf":[{"required":["d"]}]}`, `{"type":"object","properties":{"c":{},"d":{}},"required":["d"],"allOf":[{"required":["d"]}]}`},
		{answer, `{"type":"object","properties":{"c":{}},"allOf":[{"required":["d"]}]}`, `{"type":"object","properties":{"c":{},"d":{}},"required":["d"]}`},
		{parameters, `{"type":"object","properties":{"c":{}},` + choice + `}`, `{"type":"object","properties":{"c":{},"a":{"enum":["x"]},"b":{"type":"integer"}},"required":["a"],` + choice + `}`},
	} {
		for _, at := range []string{geminiChatPath, geminiResponsesPath} {
			if got := send("google-ai-studio-gemini-4-hydrogen", at, test.place, test.schema); !sameJSON(t, got, []byte(test.want)) {
				t.Errorf("%s goes to %s as %s, want %s", test.schema, test.place, got, test.want)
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
