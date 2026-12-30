package stogas

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/tidwall/gjson"

	"github.com/maximhq/bifrost/core/bridge"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// TestAnOutputSchemaOfAMessagesRequestHoldsAReplyWhereItCan sends the schemas of the capture openai/strict-schemas as
// output schemas of Messages requests. Claude holds a reply to such a schema, and OpenAI does where strict mode takes
// it. Any other schema guides the reply, which OpenAI's API takes for each of them.
func TestAnOutputSchemaOfAMessagesRequestHoldsAReplyWhereItCan(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "openai/strict-schemas")
	answers := map[string]map[string]int{}
	for _, sent := range recorded {
		format := gjson.GetBytes(sent.Request.Body, "text.format")
		schema := format.Get("schema").Raw
		if answers[schema] == nil {
			answers[schema] = map[string]int{}
		}
		answers[schema][format.Get("strict").Raw] = sent.Response.Status
	}
	if len(answers) < 80 {
		t.Fatalf("the capture holds %d schemas", len(answers))
	}
	for _, sent := range recorded {
		schema := gjson.GetBytes(sent.Request.Body, "text.format.schema").Raw
		body, _, _ := providerBody(t, "/v1/messages", messagesWithSchema("deployment:openai-gpt-6-luna", schema))
		format := gjson.GetBytes(body["text"], "format")
		strict := format.Get("strict").Raw
		if answered := answers[schema][strict]; answered != http.StatusOK || strict != "true" && answers[schema]["true"] == http.StatusOK {
			t.Errorf("%s: sent strict %s, which OpenAI answered with %d", sent.Name, strict, answered)
		}
		if !sameJSON(t, []byte(format.Get("schema").Raw), []byte(schema)) {
			t.Errorf("%s: the schema became %s", sent.Name, format.Get("schema").Raw)
		}
	}
	for deployment, stated := range map[string]string{
		"azure-gpt-5.6-sol": "true", "google-cloud-gemini-3.8-flash": "", "anthropic-claude-haiku-5-5": "", "azure-kimi-k3.1-pro": "",
	} {
		body, _, _ := providerBody(t, "/v1/messages", messagesWithSchema("deployment:"+deployment, `{"type":"object","properties":{"a":{"type":"string"}},"required":["a"],"additionalProperties":false}`))
		if got := gjson.GetBytes(body["text"], "format.strict").Raw; got != stated {
			t.Errorf("%s gets strict %q in text, want %q", deployment, got, stated)
		}
	}
}

func messagesWithSchema(model, schema string) string {
	return `{"model":"` + model + `","max_tokens":100,"messages":[{"role":"user","content":"Say hi."}],"output_config":{"format":{"type":"json_schema","schema":` + schema + `}}}`
}

// TestStrictModeHasLimits asks for schemas at the limits that OpenAI documents, and for one so deep that reading each
// level of it again would take long.
func TestStrictModeHasLimits(t *testing.T) {
	flat := func(properties int) string {
		names, members := make([]string, properties), make([]string, properties)
		for index := range names {
			names[index] = fmt.Sprintf(`"p%d"`, index)
			members[index] = names[index] + `:{"type":"string"}`
		}
		return `{"type":"object","additionalProperties":false,"required":[` + strings.Join(names, ",") + `],"properties":{` + strings.Join(members, ",") + `}}`
	}
	lists := func(depth int) string {
		return `{"type":"object","additionalProperties":false,"required":["a"],"properties":{"a":` + strings.Repeat(`{"type":"array","items":`, depth) + `{"type":"string"}` + strings.Repeat("}", depth) + `}}`
	}
	for schema, fits := range map[string]bool{flat(5000): true, flat(5001): false, lists(20): true, lists(200_000): false} {
		if got := bridge.FitsStrictMode(gjson.Parse(schema)); got != fits {
			t.Errorf("%.120s… of %d bytes fits: %v, want %v", schema, len(schema), got, fits)
		}
	}
}

// TestAFunctionOfAMessagesRequestKeepsItsStrictness sends functions with and without strict. OpenAI's Responses API
// reads one without it as strict, and would then have the model fill in every property that the client left optional.
func TestAFunctionOfAMessagesRequestKeepsItsStrictness(t *testing.T) {
	catalogtest.UseFallback(t)
	const schema = `"input_schema":{"type":"object","properties":{"city":{"type":"string"},"unit":{"type":"string"}},"required":["city"]}`
	request := `{"model":"%s","max_tokens":100,"messages":[{"role":"user","content":"What is the weather in Paris?"}],"tools":[{"name":"plain",` + schema +
		`},{"name":"loose","strict":false,` + schema + `},{"name":"strict","strict":true,` + schema + `}]}`
	for deployment, want := range map[string]struct {
		path   string
		strict [3]string
	}{
		"openai-gpt-6-luna":          {"strict", [3]string{"false", "false", "true"}},
		"azure-gpt-5.6-sol":          {"strict", [3]string{"false", "false", "true"}},
		"anthropic-claude-haiku-5-5": {"strict", [3]string{"", "false", "true"}},
		"azure-kimi-k3.1-pro":        {"function.strict", [3]string{"", "false", "true"}},
	} {
		body, _, _ := providerBody(t, "/v1/messages", fmt.Sprintf(request, "deployment:"+deployment))
		for index, strict := range want.strict {
			if got := gjson.GetBytes(body["tools"], fmt.Sprintf("%d.%s", index, want.path)).Raw; got != strict {
				t.Errorf("%s gets strict %q for function %d, want %q", deployment, got, index, strict)
			}
		}
	}
}
