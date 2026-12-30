package stogas

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/tidwall/gjson"

	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// TestEveryModelGetsResultsWhereItReadsThem sends conversations in which a message stands between a tool call and
// its result, or the result comes first. OpenAI, Azure and Meta's models get them as they came, since they took
// them so on Responses (capture openai/messages-before-call-outputs). Every other model gets each result right
// behind the turn that made the call, and the message behind it, as Claude took it (capture
// anthropic/tool-result-order).
func TestEveryModelGetsResultsWhereItReadsThem(t *testing.T) {
	recorded := providerCapture(t, "openai/messages-before-call-outputs")
	// recordedInput is the input of an exchange that got the status, and a client's request with it.
	recordedInput := func(t *testing.T, name string, status int) (json.RawMessage, func(model string) string) {
		t.Helper()
		took := exchange(t, recorded, name)
		var request map[string]json.RawMessage
		if err := json.Unmarshal(took.Request.Body, &request); err != nil || took.Response.Status != status {
			t.Fatalf("%s: answered %d: %v", name, took.Response.Status, err)
		}
		return request["input"], func(model string) string {
			return `{"model":"` + model + `","input":` + string(request["input"]) + `,"tools":` + string(request["tools"]) + `}`
		}
	}
	const asked, brief = "user: What is the weather in Paris and in Rome? Look up each city. | ", " | user: Answer in one word."
	for name, want := range map[string]struct{ claude, chat, gemini string }{
		"a user message": {
			"assistant: <tool_use> | user: <tool_result>" + brief,
			"assistant:  | tool: Sunny, 21 C" + brief,
			"model: <> | user: <>" + brief,
		},
		"a developer message": {
			"assistant: <tool_use> | user: <tool_result> | system: Answer in one word.",
			"assistant:  | tool: Sunny, 21 C | system: Answer in one word.",
			"model: <> | user: <> | user: reminder(Answer in one word.)",
		},
		// The model's own words belong to the turn of the call.
		"an assistant message": {
			"assistant: <tool_use> | assistant: I look it up. | user: <tool_result>",
			"assistant: I look it up. | tool: Sunny, 21 C",
			"model: I look it up. + <> | user: <>",
		},
		"an assistant message between two calls": {
			"assistant: <tool_use> | assistant: Now Rome. + <tool_use> | user: <tool_result> | user: <tool_result>",
			"assistant: Now Rome. | tool: Sunny, 21 C | tool: Rain, 14 C",
			"model: Now Rome. + <> + <> | user: <> + <>",
		},
		"a user message between two outputs": {
			"assistant: <tool_use> + <tool_use> | user: <tool_result> + <tool_result>" + brief,
			"assistant:  | tool: Sunny, 21 C | tool: Rain, 14 C" + brief,
			"model: <> + <> | user: <> + <>" + brief,
		},
		"an output before its call": {
			"assistant: <tool_use> | user: <tool_result>",
			"assistant:  | tool: Sunny, 21 C",
			"model: <> | user: <>",
		},
	} {
		t.Run(name, func(t *testing.T) {
			for provider, model := range map[string]string{"openai": "provider:openai gpt-5.5", "azure": "deployment:azure-gpt-5.6-sol", "muse on Agent Platform": "deployment:google-cloud-muse-ember-1.1"} {
				t.Run(provider, func(t *testing.T) {
					if strings.HasPrefix(model, "deployment:google-cloud-") {
						catalogtest.UseFallback(t)
					}
					took, client := recordedInput(t, provider+": "+name, http.StatusOK)
					if body, _, _ := providerBody(t, "/v1/responses", client(model)); !sameJSON(t, body["input"], took) {
						t.Errorf("sent %s, took %s", body["input"], took)
					}
				})
			}
			_, client := recordedInput(t, "openai: "+name, http.StatusOK)
			for model, want := range map[string]string{"deployment:anthropic-claude-haiku-5-5": want.claude, "deployment:chutes-glm-5.2": want.chat, "deployment:google-cloud-gemini-3.8-flash": want.gemini} {
				body, _, _ := providerBody(t, "/v1/responses", client(model))
				if got := conversationOutline(t, body); got != asked+want {
					t.Errorf("%s got %s, want %s", model, got, asked+want)
				}
			}
		})
	}
	// The provider says that a call lacks its output.
	t.Run("a call without its output", func(t *testing.T) {
		_, client := recordedInput(t, "openai: a call without its output", http.StatusBadRequest)
		for _, model := range []string{"provider:openai gpt-5.5", "deployment:anthropic-claude-haiku-5-5", "deployment:chutes-glm-5.2"} {
			body, _, _ := providerBody(t, "/v1/responses", client(model))
			if calls, results := sentCalls(t, []byte(encodeJSON(t, body))); len(calls) <= len(results) {
				t.Errorf("%s got the calls %v with the results %v", model, calls, results)
			}
		}
		gemini, _, _ := providerBody(t, "/v1/responses", client("deployment:google-cloud-gemini-3.8-flash"))
		if got := conversationOutline(t, gemini); strings.Count(got, "model: ") != 1 || strings.Contains(got, "| user: <") {
			t.Errorf("Gemini got %s", got)
		}
	})
}

// toolLoop writes the conversation of a provider's body in one line: each text with its role, each call with
// its function and arguments, and each result with the function of its call. Results that follow one another
// stand in alphabetical order, since every provider finds the call of a result by its ID. The space with which
// Mistral's models answer a result stays out (TestMistralAnswersEachToolBeforeTheUser).
func toolLoop(t *testing.T, body []byte) string {
	t.Helper()
	request := gjson.ParseBytes(body)
	if counted := request.Get("generateContentRequest"); counted.Exists() {
		request = counted
	}
	functions := map[string]string{}
	var steps, results []string
	call := func(id, name, arguments string) {
		functions[id] = name
		steps = append(steps, name+strings.Join(strings.Fields(arguments), ""))
	}
	result := func(id, text string) {
		results = append(results, functions[id]+" = "+text)
	}
	flush := func() {
		slices.Sort(results)
		steps, results = append(steps, results...), nil
	}
	for _, name := range []string{"input", "messages", "contents"} {
		for _, item := range request.Get(name).Array() {
			blocks := append(item.Get("content").Array(), item.Get("parts").Array()...)
			if item.Get("type").Str == "function_call_output" || item.Get("role").Str == "tool" ||
				item.Get("content.0.type").Str == "tool_result" || item.Get("parts.0.functionResponse").Exists() {
				blocks = append(blocks, item)
			} else {
				flush()
			}
			if item.Get("type").Str == "function_call" {
				call(item.Get("call_id").Str, item.Get("name").Str, item.Get("arguments").Str)
			}
			for _, made := range item.Get("tool_calls").Array() {
				call(made.Get("id").Str, made.Get("function.name").Str, made.Get("function.arguments").Str)
			}
			for _, block := range blocks {
				switch {
				case block.Get("type").Str == "function_call_output":
					result(block.Get("call_id").Str, block.Get("output").Str)
				case block.Get("role").Str == "tool":
					result(block.Get("tool_call_id").Str, block.Get("content").Str)
				case block.Get("type").Str == "tool_result":
					result(block.Get("tool_use_id").Str, block.Get("content").Str)
				case block.Get("functionResponse").Exists():
					name := block.Get("functionResponse.name").Str
					functions[name] = name
					block.Get("functionResponse.response").ForEach(func(_, text gjson.Result) bool {
						result(name, text.Str)
						return false
					})
				case block.Get("type").Str == "tool_use":
					call(block.Get("id").Str, block.Get("name").Str, block.Get("input").Raw)
				case block.Get("functionCall").Exists():
					call(block.Get("functionCall.name").Str, block.Get("functionCall.name").Str, block.Get("functionCall.args").Raw)
				case block.Raw == `" "`:
				case block.Type == gjson.String && item.Get("role").Str != "tool":
					steps = append(steps, item.Get("role").Str+": "+block.Str)
				case block.Get("text").Str != "":
					steps = append(steps, strings.Replace(item.Get("role").Str, "model", "assistant", 1)+": "+block.Get("text").Str)
				}
			}
		}
	}
	flush()
	return strings.Join(steps, " | ")
}

// TestEveryModelReadsAnOutputThatNoCallAskedFor sends outputs of functions that no model called, as Codex
// passes messages between its threads. OpenAI and Azure read them, so their models get the client's input.
// Every other model gets a call before each, in the conversations in which it took one.
func TestEveryModelReadsAnOutputThatNoCallAskedFor(t *testing.T) {
	recorded := providerCapture(t, "openai/outputs-without-calls")
	catalogtest.UseFallback(t)
	// client is the request that sends a deployment the input of a recorded exchange, which got the status.
	client := func(t *testing.T, model, name string, status int) string {
		t.Helper()
		return `{"model":"` + model + `","input":` + gjson.GetBytes(answered(t, recorded, name, status).Request.Body, "input").Raw + `}`
	}
	for provider, model := range openAIModels {
		for _, form := range []string{"a named output", "an output in a namespace", "a named output alone", "a named output between a call and its output"} {
			request := client(t, model, provider+": "+form, http.StatusOK)
			body, _, _ := providerBody(t, "/v1/responses", request)
			if want := gjson.Get(request, "input").Raw; !sameJSON(t, body["input"], []byte(want)) {
				t.Errorf("%s: %s: sent %s, took %s", provider, form, body["input"], want)
			}
		}
	}

	const (
		mail  = `{"type":"function_call_output","name":"check_inbox","output":"New mail. Its subject is BLUE."}`
		asked = `{"role":"user","content":"What is the subject of the new mail? Answer in one word."}`
		hello = `{"role":"user","content":"Hello."},` + mail + `,` + asked
	)
	for form, input := range map[string]string{
		"a call that no model made": hello,
		"one at the start":          mail + `,` + asked,
		"one at the end":            `{"role":"user","content":"Tell me the subject of each new mail in one word."},` + mail,
		"one alone":                 mail,
		"one beside a call of the model": `{"role":"user","content":"What is the weather in Paris?"},` +
			`{"type":"function_call","call_id":"call_1","name":"get_weather","arguments":"{\"city\":\"Paris\"}"},` + mail +
			`,{"type":"function_call_output","call_id":"call_1","output":"Sunny, 21 C"},` + asked,
		"one of an undeclared function": hello,
	} {
		tools := ""
		if form == "one of an undeclared function" {
			tools = `,"tools":[{"type":"function","name":"get_weather","parameters":{"type":"object","properties":{}}}]`
		}
		for provider, model := range conversationModels {
			took := answered(t, recorded, provider+": "+form, http.StatusOK)
			body, _, _ := providerBody(t, "/v1/responses", `{"model":"`+model+`","input":[`+input+`]`+tools+`}`)
			if got, want := toolLoop(t, []byte(encodeJSON(t, body))), toolLoop(t, took.Request.Body); got != want || !strings.Contains(got, "check_inbox{}") {
				t.Errorf("%s: %s: sent %s, took %s", provider, form, got, want)
			}
		}
	}

	// The name on the output of a call says nothing that the call does not.
	for _, form := range []string{"the tool's name and a namespace on the output of its call", "another tool's name on the output of a call"} {
		for provider, model := range map[string]string{"openai": openAIModels["openai"], "azure": openAIModels["azure"],
			"muse on Agent Platform": conversationModels["muse on Agent Platform"], "claude": conversationModels["claude"]} {
			body, _, _ := providerBody(t, "/v1/responses", client(t, model, strings.Replace(provider, "claude", "openai", 1)+": "+form, http.StatusOK))
			const want = `user: What is the weather in Paris? | get_weather{"city":"Paris"} | get_weather = Sunny, 21 C`
			if got := toolLoop(t, []byte(encodeJSON(t, body))); got != want {
				t.Errorf("%s: %s: sent %s, want %s", provider, form, got, want)
			}
		}
	}

	// OpenAI refuses an output that says neither its call nor its function, or the ID of no call. Every model gets
	// such an output too, so that its provider can say so.
	for _, form := range []string{"an output without a name", "a named output with the ID of no call"} {
		models := []string{openAIModels["openai"], openAIModels["azure"]}
		for _, model := range conversationModels {
			models = append(models, model)
		}
		for _, model := range models {
			request := client(t, model, "openai: "+form, http.StatusBadRequest)
			body, _, _ := providerBody(t, "/v1/responses", request)
			if output := gjson.Get(request, `input.#(type=="function_call_output").output`).Str; output == "" || !strings.Contains(encodeJSON(t, body), output) {
				t.Errorf("%s: %s: %s got no output %q", form, model, encodeJSON(t, body), output)
			}
		}
	}
	for request, want := range map[string]string{
		client(t, openAIModels["openai"], "openai: a custom tool's output without a call", http.StatusBadRequest):     "Missing required parameter: 'input[1].call_id'.",
		`{"model":"deployment:openai-gpt-5.6-luna","input":[` + strings.Replace(mail, `"check_inbox"`, `7`, 1) + `]}`: "Invalid type for 'input[0].name': expected a string, but got an integer instead.",
	} {
		if err := requestCheckError(t, "/v1/responses", request); err == nil || err.Error() != want {
			t.Errorf("%s: %v, want %q", request, err, want)
		}
	}
}
