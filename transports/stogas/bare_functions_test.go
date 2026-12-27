package stogas

import (
	"net/http"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"

	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// TestABareFunctionReachesTheProviderAsWritten sends functions that leave out their description or their
// parameters. Each provider gets them as the client wrote them, those that refuse one too, whose answer the client
// reads. Claude's format alone requires the parameters, so Claude gets those of a function without any.
func TestABareFunctionReachesTheProviderAsWritten(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "openai/bare-functions")
	// took is the function that an exchange sent, which the provider answered with the status.
	took := func(t *testing.T, name string, status int) string {
		t.Helper()
		sent := exchange(t, recorded, name)
		if sent.Response.Status != status {
			t.Fatalf("%s: answered %d, want %d", name, sent.Response.Status, status)
		}
		return declaredFunction(gjson.GetBytes(sent.Request.Body, "tools.0"))
	}
	// gets checks the function that the provider gets, apart from what the gateway says about every function.
	gets := func(t *testing.T, path, model, function, want string) {
		t.Helper()
		got, _ := sjson.Delete(functionSent(t, path, model, function), "strict")
		if !sameJSON(t, []byte(got), []byte(want)) {
			t.Errorf("%s gets %s, not %s", model, got, want)
		}
	}
	const chat, responses = "/v1/chat/completions", "/v1/responses"
	const describes = `"description":"Returns the weather in Paris."`
	const withoutParameters = `{"name":"get_weather",` + describes + `}`
	parameters := gjson.Get(took(t, "openai chat: parameters without a description", http.StatusOK), "function.parameters").Raw
	forms := map[string]string{
		"only a name":                      `{"name":"get_weather"}`,
		"a description without parameters": withoutParameters,
		"parameters without a description": `{"name":"get_weather","parameters":` + parameters + `}`,
	}

	for api, deployment := range map[string]struct{ path, model string }{
		"openai chat":              {chat, "deployment:openai-gpt-5.6-luna route:openai-chat-completions"},
		"openai responses":         {responses, "deployment:openai-gpt-5.6-luna"},
		"azure chat":               {chat, "deployment:azure-gpt-5.6-sol route:azure-chat-completions"},
		"azure responses":          {responses, "deployment:azure-gpt-5.6-sol"},
		"gemini on Agent Platform": {responses, "deployment:google-cloud-gemini-3.8-flash"},
	} {
		t.Run(api, func(t *testing.T) {
			for form, function := range forms {
				gets(t, deployment.path, deployment.model, function, took(t, api+": "+form, http.StatusOK))
			}
			null := `{"name":"get_weather",` + describes + `,"parameters":null}`
			gets(t, deployment.path, deployment.model, null, took(t, api+": a description without parameters", http.StatusOK))
		})
	}

	for api, deployment := range map[string]struct {
		model  string
		status int
	}{
		"muse on Agent Platform":                                      {"deployment:google-cloud-muse-ember-1.1", 400},
		"grok on Agent Platform":                                      {"deployment:google-cloud-grok-4.7", 500},
		"openai/gpt-oss-120b-maas on Agent Platform":                  {"deployment:google-cloud-gpt-oss-120b", 200},
		"google/gemma-4-26b-a4b-it-maas on Agent Platform":            {"deployment:google-cloud-gemma-4-26b-a4b", 200},
		"deepseek-ai/deepseek-v4.1-flash-1017-maas on Agent Platform": {"deployment:google-cloud-deepseek-v4.1-flash-1017", 200},
		"zai-org/glm-5.2-maas on Agent Platform":                      {"deployment:google-cloud-glm-5.2", 200},
		"grok-4.7 on Azure":                                           {"deployment:azure-grok-4.7-v1", 200},
		"kimi-k3.1-pro on Azure":                                      {"deployment:azure-kimi-k3.1-pro", 200},
		"mistral-large-4 on Azure":                                    {"deployment:azure-mistral-large-4-v1", 422},
	} {
		t.Run(api, func(t *testing.T) {
			for _, path := range []string{chat, responses} {
				gets(t, path, deployment.model, withoutParameters, took(t, api+": a description without parameters", deployment.status))
			}
		})
	}

	took(t, "claude: a description without parameters", http.StatusBadRequest)
	empty := gjson.Get(took(t, "claude: no property", http.StatusOK), "input_schema").Raw
	for _, path := range []string{chat, responses} {
		sent := gjson.Parse(functionSent(t, path, "deployment:anthropic-claude-haiku-5-5", forms["only a name"]))
		if got := sent.Get("input_schema").Raw; !sameJSON(t, []byte(got), []byte(empty)) || sent.Get("description").Exists() {
			t.Errorf("claude gets %s on %s, took the parameters %s", sent.Raw, path, empty)
		}
	}
}

// TestAStrictBareFunctionNeedsParameters sends a strict function with only a name. OpenAI and Azure refuse
// it because nothing says that it takes no other arguments, and Claude refuses the form that it gets for the
// same reason, so the gateway adds nothing to it.
func TestAStrictBareFunctionNeedsParameters(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "openai/strict-bare-functions")
	const chat, responses = "/v1/chat/completions", "/v1/responses"
	for api, sent := range map[string]struct {
		model string
		paths []string
	}{
		"openai chat":      {"deployment:openai-gpt-5.6-luna route:openai-chat-completions", []string{chat}},
		"openai responses": {"deployment:openai-gpt-5.6-luna", []string{responses}},
		"azure chat":       {"deployment:azure-gpt-5.6-sol route:azure-chat-completions", []string{chat}},
		"azure responses":  {"deployment:azure-gpt-5.6-sol", []string{responses}},
		"claude":           {"deployment:anthropic-claude-haiku-5-5", []string{chat, responses}},
	} {
		took := answered(t, recorded, api, http.StatusBadRequest)
		if !strings.Contains(string(took.Response.Body), "additionalProperties") {
			t.Errorf("%s refused it for another reason: %s", api, took.Response.Body)
		}
		// The recorded functions have an empty description, which says nothing more.
		want := strings.Replace(declaredFunction(gjson.GetBytes(took.Request.Body, "tools.0")), `"description": "",`, "", 1)
		for _, path := range sent.paths {
			if got := functionSent(t, path, sent.model, `{"name":"get_weather","strict":true}`); !sameJSON(t, []byte(got), []byte(want)) {
				t.Errorf("%s gets %s on %s, was sent %s", sent.model, got, path, want)
			}
		}
	}
}

// functionSent returns the function that a provider gets for a client's.
func functionSent(t *testing.T, path, model, function string) string {
	t.Helper()
	sent, _ := sjson.Delete(declaredFunction(gjson.GetBytes(functionsSent(t, path, model, function), "0")), "eager_input_streaming")
	return sent
}

// functionsSent returns the tools that a provider gets for a client's functions.
func functionsSent(t *testing.T, path, model string, functions ...string) []byte {
	t.Helper()
	tools := make([]string, len(functions))
	for index, function := range functions {
		if tools[index] = `{"type":"function","function":` + function + `}`; path == "/v1/responses" {
			tools[index] = `{"type":"function",` + function[1:]
		}
	}
	const asks = "What is the weather in Paris?"
	body := `{"model":"` + model + `","messages":[{"role":"user","content":"` + asks + `"}],"tools":[` + strings.Join(tools, ",") + `]}`
	if path == "/v1/responses" {
		body = `{"model":"` + model + `","input":"` + asks + `","tools":[` + strings.Join(tools, ",") + `]}`
	}
	request, _, _ := providerBody(t, path, body)
	return request["tools"]
}

// declaredFunction returns the function of a tool, which Gemini's format holds in a list.
func declaredFunction(tool gjson.Result) string {
	if function := tool.Get("functionDeclarations.0"); function.Exists() {
		return function.Raw
	}
	return tool.Raw
}
