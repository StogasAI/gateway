package stogas

import (
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"

	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// TestEveryModelTakesABareFunction sends functions that leave out their description or their parameters.
// OpenAI's models and Gemini get them as the client wrote them, since they took each. Every other model gets
// the form that it took, also where it refused the function as the client wrote it.
func TestEveryModelTakesABareFunction(t *testing.T) {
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
			t.Errorf("%s gets %s, took %s", model, got, want)
		}
	}
	const describes = `"description":"Returns the weather in Paris."`
	parameters := gjson.Get(took(t, "openai chat: parameters without a description", http.StatusOK), "function.parameters").Raw
	forms := map[string]string{
		"only a name":                      `{"name":"get_weather"}`,
		"a description without parameters": `{"name":"get_weather",` + describes + `}`,
		"parameters without a description": `{"name":"get_weather","parameters":` + parameters + `}`,
	}

	for api, deployment := range map[string]struct{ path, model string }{
		"openai chat":              {"/v1/chat/completions", "openai-gpt-5.6-luna route:openai-chat-completions"},
		"openai responses":         {"/v1/responses", "openai-gpt-5.6-luna"},
		"azure chat":               {"/v1/chat/completions", "azure-gpt-5.6-sol route:azure-chat-completions"},
		"azure responses":          {"/v1/responses", "azure-gpt-5.6-sol"},
		"gemini on Agent Platform": {"/v1/responses", "google-cloud-gemini-3.8-flash"},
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
		model string
		// What the provider answered to a function without a description, and to one without parameters.
		undescribed, bare int
	}{
		"claude":                 {"anthropic-claude-haiku-5-5", 200, 400},
		"muse on Agent Platform": {"google-cloud-muse-ember-1.1", 200, 400},
		"grok on Agent Platform": {"google-cloud-grok-4.7", 200, 500},
		"openai/gpt-oss-120b-maas on Agent Platform":                  {"google-cloud-gpt-oss-120b", 400, 200},
		"google/gemma-4-26b-a4b-it-maas on Agent Platform":            {"google-cloud-gemma-4-26b-a4b", 200, 200},
		"deepseek-ai/deepseek-v4.1-flash-1017-maas on Agent Platform": {"google-cloud-deepseek-v4.1-flash-1017", 200, 200},
		"zai-org/glm-5.2-maas on Agent Platform":                      {"google-cloud-glm-5.2", 200, 200},
		"grok-4.7 on Azure":                                           {"azure-grok-4.7-v1", 200, 200},
		"kimi-k3.1-pro on Azure":                                      {"azure-kimi-k3.1-pro", 200, 200},
		"mistral-large-4 on Azure":                                    {"azure-mistral-large-4-v1", 200, 422},
	} {
		t.Run(api, func(t *testing.T) {
			took(t, api+": parameters without a description", deployment.undescribed)
			took(t, api+": a description without parameters", deployment.bare)
			for _, path := range []string{"/v1/chat/completions", "/v1/responses"} {
				gets(t, path, deployment.model, forms["only a name"], took(t, api+": no property", http.StatusOK))
				gets(t, path, deployment.model, forms["parameters without a description"], took(t, api+": an empty description", http.StatusOK))
			}
		})
	}
}

// TestAStrictBareFunctionNeedsParameters sends a strict function with only a name. OpenAI and Azure refuse
// it because nothing says that it takes no other arguments, and Claude and Muse refuse the form that they
// get for the same reason, so the gateway adds nothing to it. The other models take that form.
func TestAStrictBareFunctionNeedsParameters(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "openai/strict-bare-functions")
	const chat, responses = "/v1/chat/completions", "/v1/responses"
	for api, sent := range map[string]struct {
		model  string
		paths  []string
		status int
	}{
		"openai chat":                    {"openai-gpt-5.6-luna route:openai-chat-completions", []string{chat}, http.StatusBadRequest},
		"openai responses":               {"openai-gpt-5.6-luna", []string{responses}, http.StatusBadRequest},
		"azure chat":                     {"azure-gpt-5.6-sol route:azure-chat-completions", []string{chat}, http.StatusBadRequest},
		"azure responses":                {"azure-gpt-5.6-sol", []string{responses}, http.StatusBadRequest},
		"claude":                         {"anthropic-claude-haiku-5-5", []string{chat, responses}, http.StatusBadRequest},
		"muse on Agent Platform":         {"google-cloud-muse-ember-1.1", []string{chat, responses}, http.StatusBadRequest},
		"xai/grok-4.7 on Agent Platform": {"google-cloud-grok-4.7", []string{chat, responses}, http.StatusOK},
		"mistral-large-4 on Azure":       {"azure-mistral-large-4-v1", []string{chat, responses}, http.StatusOK},
	} {
		took := answered(t, recorded, api, sent.status)
		if sent.status != http.StatusOK && !strings.Contains(string(took.Response.Body), "additionalProperties") {
			t.Errorf("%s refused it for another reason: %s", api, took.Response.Body)
		}
		want := declaredFunction(gjson.GetBytes(took.Request.Body, "tools.0"))
		for _, path := range sent.paths {
			if got := functionSent(t, path, sent.model, `{"name":"get_weather","strict":true}`); !sameJSON(t, []byte(got), []byte(want)) {
				t.Errorf("%s gets %s on %s, was sent %s", sent.model, got, path, want)
			}
		}
	}
}

// TestEachModelGetsTheStrictMarksThatItsServersTake sends functions that are strict, and strict ones beside others, to
// the models whose servers were asked. Where one failed or refused the marks, the model gets the request that it took,
// without any. Every other gets the functions as the client marks them.
func TestEachModelGetsTheStrictMarksThatItsServersTake(t *testing.T) {
	catalogtest.UseFallback(t)
	deployments := map[string]string{"xai/grok-4.7": "google-cloud-grok-4.7"}
	maps.Copy(deployments, googleOpenModels)
	maps.Copy(deployments, azurePreviewModels)
	tested, refused := 0, 0
	for _, capture := range []string{"azure/strict-functions", "google-cloud/chat-completions-strict-functions"} {
		recorded := providerCapture(t, capture)
		for name, asked := range recorded {
			model, marks, _ := strings.Cut(name, ", ")
			if !strings.HasPrefix(marks, "strict") {
				continue
			}
			tested++
			taken := name
			if asked.Response.Status != http.StatusOK {
				refused++
				taken = model
			}
			want := gjson.GetBytes(answered(t, recorded, taken, http.StatusOK).Request.Body, "tools").Raw
			var functions []string
			for _, tool := range gjson.GetBytes(asked.Request.Body, "tools").Array() {
				functions = append(functions, tool.Get("function").Raw)
			}
			for _, path := range []string{"/v1/chat/completions", "/v1/responses"} {
				if got := functionsSent(t, path, deployments[model], functions...); !sameJSON(t, got, []byte(want)) {
					t.Errorf("%s gets %s on %s, want %s", name, got, path, want)
				}
			}
		}
	}
	if tested != 22 || refused != 7 {
		t.Errorf("tested %d requests, of which %d were refused", tested, refused)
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
