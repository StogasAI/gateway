package stogas

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// TestEveryModelGetsTheBlankMessagesThatItTakes sends conversations with a message that says nothing, on both
// interfaces, and compares what each provider gets with what it answered in the recording. A blank instruction
// or message of the user goes as it came. Only Claude refuses one, in its own words, and core leaves out its
// instruction and its message on Responses. A blank reply of the model is left out, because gpt-oss refuses one,
// except for OpenAI's models on Responses, whose replies can hold one beside an image.
// TestGeminiGetsWhatClientsSay has Gemini's form of each.
func TestEveryModelGetsTheBlankMessagesThatItTakes(t *testing.T) {
	recorded := providerCapture(t, "openai/blank-messages")
	const system, reply = "a blank system message", "a blank assistant message"
	users := []string{"a blank user message at the start", "a blank user message at the end", "a blank user message alone"}
	// An empty text says as little as a message without a part.
	outline := func(body map[string]json.RawMessage) string {
		return strings.ReplaceAll(conversationOutline(t, body), "<>", "")
	}
	for _, model := range []struct{ name, selector string }{
		{"openai", "provider:openai gpt-5.5"},
		{"azure", "deployment:azure-gpt-5.6-sol"},
		{"claude", "deployment:anthropic-claude-haiku-5-5"},
		{"muse on Agent Platform", "deployment:google-cloud-muse-ember-1.1"},
		{"openai/gpt-oss-120b-maas on Agent Platform", "deployment:google-cloud-gpt-oss-120b"},
		{"google/gemma-4-26b-a4b-it-maas on Agent Platform", "deployment:google-cloud-gemma-4-26b-a4b"},
		{"deepseek-ai/deepseek-v4.1-flash-1017-maas on Agent Platform", "deployment:google-cloud-deepseek-v4.1-flash-1017"},
		{"zai-org/glm-5.2-maas on Agent Platform", "deployment:google-cloud-glm-5.2"},
		{"grok on Agent Platform", "deployment:google-cloud-grok-4.7"},
		{"zai-org/GLM-5.2-Fast on Chutes", "deployment:chutes-glm-5.2"},
	} {
		t.Run(model.selector, func(t *testing.T) {
			if strings.HasPrefix(model.selector, "deployment:google-cloud-") {
				catalogtest.UseFallback(t)
			}
			for path, client := range map[string]string{"/v1/chat/completions": "openai chat", "/v1/responses": "openai responses"} {
				for _, name := range append(users, system, reply) {
					took, ok := recorded[model.name+": "+name]
					if !ok { // OpenAI and Azure answered on both interfaces.
						took = exchange(t, recorded, model.name+strings.TrimPrefix(client, "openai")+": "+name)
					}
					var asked map[string]json.RawMessage
					if err := json.Unmarshal(exchange(t, recorded, client+": "+name).Request.Body, &asked); err != nil {
						t.Fatal(err)
					}
					field := "messages"
					if path == "/v1/responses" {
						field = "input"
					}
					request := `{"model":"` + model.selector + `","` + field + `":` + string(asked[field]) + `}`
					claude, openAI := model.name == "claude", model.name == "openai" || model.name == "azure"
					if refused := took.Response.Status != http.StatusOK; refused != (claude && name != reply || strings.Contains(model.name, "gpt-oss") && name == reply) {
						t.Fatalf("%s answered %d to %s", model.name, took.Response.Status, name)
					}
					body, _, _ := providerBody(t, path, request)
					want := strings.Split(outline(asked), " | ")
					if claude && (name == system || path == "/v1/responses") || name == reply && !(openAI && path == "/v1/responses") {
						want = slices.DeleteFunc(want, func(said string) bool { return strings.HasSuffix(said, ": ") })
					}
					if got := outline(body); got != strings.Join(want, " | ") {
						t.Errorf("%s, %s: sent %s, want %s", path, name, got, want)
					}
				}
			}
		})
	}
}

// TestARequestOfLeftOutHistoryIsRefused sends requests that hold only what the selected model does not get back:
// a blank reply of the model, or reasoning that it cannot read. The gateway says so instead of sending a request
// without messages. OpenAI's models get a blank reply on Responses, and GLM the text of its reasoning.
func TestARequestOfLeftOutHistoryIsRefused(t *testing.T) {
	const want = "The request holds only earlier output that the selected model does not read. Add a message."
	for _, test := range []struct{ name, path, history, reads string }{
		{"a blank message", "/v1/chat/completions", `"messages":[{"role":"assistant","content":""}]`, ""},
		{"blank parts", "/v1/chat/completions", `"messages":[{"role":"assistant","content":[{"type":"text","text":""}]}]`, ""},
		{"reasoning", "/v1/chat/completions", `"messages":[{"role":"assistant","content":null,"reasoning":"Hm."}]`, "glm"},
		{"a blank message", "/v1/responses", `"input":[{"role":"assistant","content":""}]`, "gpt"},
		{"reasoning", "/v1/responses", `"input":[{"type":"reasoning","id":"rs_1","summary":[],"encrypted_content":"from another provider"}]`, ""},
	} {
		for _, deployment := range []string{"provider:openai gpt-5.5", "deployment:azure-gpt-5.6-sol", "deployment:anthropic-claude-haiku-5-5", "deployment:chutes-glm-5.2", "deployment:google-cloud-gemini-3.8-flash"} {
			t.Run(test.name+test.path+"/"+deployment, func(t *testing.T) {
				err := requestCheckError(t, test.path, `{"model":"`+deployment+`",`+test.history+`}`)
				if test.reads != "" && strings.Contains(deployment, test.reads) {
					if err != nil {
						t.Error(err)
					}
				} else if err == nil || err.Error() != want {
					t.Errorf("%v, want %q", err, want)
				}
			})
		}
	}
}
