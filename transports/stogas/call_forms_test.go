package stogas

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tidwall/gjson"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// conversationModels are the deployments that get the conversations of the captures about earlier calls, by the
// API that the captures name. OpenAI's own models stand apart.
var conversationModels = map[string]string{
	"claude":                                                      "anthropic-claude-haiku-5-5",
	"gemini on Agent Platform":                                    "google-cloud-gemini-3.8-flash",
	"gemini on the Developer API":                                 "google-ai-studio-gemini-4-hydrogen",
	"muse on Agent Platform":                                      "google-cloud-muse-ember-1.1",
	"xai/grok-4.7 on Agent Platform":                              "google-cloud-grok-4.7",
	"openai/gpt-oss-120b-maas on Agent Platform":                  "google-cloud-gpt-oss-120b",
	"google/gemma-4-26b-a4b-it-maas on Agent Platform":            "google-cloud-gemma-4-26b-a4b",
	"deepseek-ai/deepseek-v4.1-flash-1017-maas on Agent Platform": "google-cloud-deepseek-v4.1-flash-1017",
	"zai-org/glm-5.2-maas on Agent Platform":                      "google-cloud-glm-5.2",
	"grok-4.7 on Azure":                                           "azure-grok-4.7-v1",
	"kimi-k3.1-pro on Azure":                                      "azure-kimi-k3.1-pro",
	"mistral-large-4 on Azure":                                    "azure-mistral-large-4-v1",
}

// openAIModels are the deployments of OpenAI's models by the provider that the captures name.
var openAIModels = map[string]string{"openai": "openai-gpt-5.6-luna", "azure": "azure-gpt-5.6-sol"}

// clientInterfaces are the names that the captures give the interfaces of a client, and the field of a
// conversation there.
var clientInterfaces = map[string]struct{ name, conversation string }{
	"/v1/chat/completions": {"chat", "messages"},
	"/v1/responses":        {"responses", "input"},
}

// earlierCalls is a client's request that sends a model the conversation of a capture, as OpenAI got it on the
// client's interface and answered with the status.
func earlierCalls(t *testing.T, recorded map[string]providerExchange, path, model, form string, status int) string {
	t.Helper()
	client := clientInterfaces[path]
	request := gjson.ParseBytes(answered(t, recorded, "openai "+client.name+": "+form, status).Request.Body)
	return `{"model":"` + model + `","` + client.conversation + `":` + request.Get(client.conversation).Raw + `,"tools":` + request.Get("tools").Raw + `}`
}

// answered is an exchange that the provider answered with the status.
func answered(t *testing.T, recorded map[string]providerExchange, name string, status int) providerExchange {
	t.Helper()
	sent := exchange(t, recorded, name)
	if sent.Response.Status != status {
		t.Fatalf("%s: answered %d, want %d", name, sent.Response.Status, status)
	}
	return sent
}

// sentCall is a call with its function and arguments, or a result with its text, under the call's ID.
type sentCall struct{ id, text string }

// sentCalls lists the calls and the results in a provider's body, in their order.
func sentCalls(t *testing.T, body []byte) (calls, results []sentCall) {
	t.Helper()
	request := gjson.ParseBytes(body)
	for _, item := range append(request.Get("messages").Array(), request.Get("input").Array()...) {
		for _, call := range item.Get("tool_calls").Array() {
			calls = append(calls, sentCall{call.Get("id").Str, call.Get("function.name").Str + " " + call.Get("function.arguments").Str})
		}
		switch {
		case item.Get("role").Str == "tool":
			results = append(results, sentCall{item.Get("tool_call_id").Str, item.Get("content").Str})
		case item.Get("type").Str == "function_call":
			calls = append(calls, sentCall{item.Get("call_id").Str, item.Get("name").Str + " " + item.Get("arguments").Str})
		case item.Get("type").Str == "function_call_output":
			results = append(results, sentCall{item.Get("call_id").Str, item.Get("output").Str})
		}
		for _, block := range item.Get("content").Array() {
			switch block.Get("type").Str {
			case "tool_use":
				calls = append(calls, sentCall{block.Get("id").Str, block.Get("name").Str + " " + block.Get("input").Raw})
			case "tool_result":
				results = append(results, sentCall{block.Get("tool_use_id").Str, block.Get("content").Str})
			}
		}
	}
	return calls, results
}

// openAITakesAsSent checks that OpenAI's models get the calls of each form as the client sent them, on the
// client's interface and where a Chat Completions request goes through Responses, since they took them so.
func openAITakesAsSent(t *testing.T, recorded map[string]providerExchange, forms []string) {
	t.Helper()
	for provider, model := range openAIModels {
		for _, form := range forms {
			for _, sent := range []struct{ path, model, fields, took string }{
				{"/v1/chat/completions", model + " route:" + provider + "-chat-completions", "", "chat"},
				{"/v1/chat/completions", model, `"reasoning_effort":"low",`, "responses"},
				{"/v1/responses", model, "", "responses"},
			} {
				took := answered(t, recorded, provider+" "+sent.took+": "+form, http.StatusOK)
				request := earlierCalls(t, recorded, sent.path, sent.model, form, http.StatusOK)
				body, _, _ := providerBody(t, sent.path, "{"+sent.fields+request[1:])
				if through := body[clientInterfaces["/v1/"+strings.Replace(sent.took, "chat", "chat/completions", 1)].conversation]; through == nil {
					t.Fatalf("%s: %s did not reach %s", provider, form, sent.took)
				}
				calls, results := sentCalls(t, []byte(encodeJSON(t, body)))
				if wantCalls, wantResults := sentCalls(t, took.Request.Body); len(calls) == 0 || !slices.Equal(calls, wantCalls) || !slices.Equal(results, wantResults) {
					t.Errorf("%s: sent %q and %q, took %q and %q", took.Name, calls, results, wantCalls, wantResults)
				}
			}
		}
	}
}

// TestEveryModelTakesBackTheArgumentsOfACall sends back calls whose arguments are no JSON object, as a model can
// write them. The models of OpenAI and on Azure get the text. Every other model gets an object, since some refuse
// the text: an empty object for no arguments, and one that holds any other text.
func TestEveryModelTakesBackTheArgumentsOfACall(t *testing.T) {
	recorded := providerCapture(t, "openai/call-arguments-forms")
	const empty, holding = "an empty object", "such a text in an object"
	objects := map[string]string{
		"an empty text":          `{}`,
		"a blank text":           `{}`,
		"null":                   `{}`,
		empty:                    `{}`,
		"a list":                 `{"INVALID_JSON":"[\"Paris\"]"}`,
		"a string":               `{"INVALID_JSON":"\"Paris\""}`,
		"an object that was cut": `{"INVALID_JSON":"{\"city\":\"Par"}`,
		"plain words":            `{"INVALID_JSON":"city:Paris"}`, // toolLoop leaves out the space.
		"one key twice":          `{"INVALID_JSON":"{\"city\":\"Paris\",\"city\":\"Rome\"}"}`,
		holding:                  `{"INVALID_JSON":"{\"city\":\"Par"}`,
	}
	gets := func(t *testing.T, api, model string) {
		t.Helper()
		for form, object := range objects {
			like := holding
			switch {
			case strings.HasSuffix(api, " on Azure"):
				like = form
			case object == "{}":
				like = empty
			}
			want := toolLoop(t, answered(t, recorded, api+": "+like, http.StatusOK).Request.Body)
			if like != form {
				want = strings.Replace(want, objects[like], object, 1)
			}
			for path := range clientInterfaces {
				body, _, _ := providerBody(t, path, earlierCalls(t, recorded, path, model, form, http.StatusOK))
				if got := toolLoop(t, []byte(encodeJSON(t, body))); got != want {
					t.Errorf("%s: %s on %s: sent %s, want %s", api, form, path, got, want)
				}
			}
		}
	}
	t.Run("chutes", func(t *testing.T) { gets(t, "zai-org/GLM-5.2-Fast on Chutes", "chutes-glm-5.2") })
	catalogtest.UseFallback(t)
	for api, model := range conversationModels {
		t.Run(api, func(t *testing.T) { gets(t, api, model) })
	}
	t.Run("claude on Azure", func(t *testing.T) { gets(t, "claude", "azure-claude-haiku-5-5-v2") })
	t.Run("openai", func(t *testing.T) {
		var forms []string
		for form := range objects {
			if form != "an empty text" {
				forms = append(forms, form)
			}
		}
		openAITakesAsSent(t, recorded, forms)
		// Core writes an empty text as an empty object on Responses, and leaves it on Chat Completions.
		for provider, model := range openAIModels {
			for _, sent := range []struct{ path, model, want string }{
				{"/v1/responses", model, "get_weather {}"},
				{"/v1/chat/completions", model + " route:" + provider + "-chat-completions", "get_weather "},
			} {
				request, _, _ := providerBody(t, sent.path, earlierCalls(t, recorded, sent.path, sent.model, "an empty text", http.StatusOK))
				if calls, _ := sentCalls(t, []byte(encodeJSON(t, request))); len(calls) != 1 || calls[0].text != sent.want {
					t.Errorf("%s got %q on %s, want %q", sent.model, calls, sent.path, sent.want)
				}
			}
		}
	})
}

// TestEveryModelTakesBackArgumentsThatItsProviderRefuses sends back calls whose arguments are a JSON object
// that some providers refuse, because it nests too deep or holds a number that no double can. A model gets
// an object that nests deep where its provider took it, and one that holds its text where it did not. Such
// a number, which only OpenAI, Azure and Chutes took, goes as text to all but the first two.
func TestEveryModelTakesBackArgumentsThatItsProviderRefuses(t *testing.T) {
	recorded := providerCapture(t, "openai/call-arguments-limits")
	forms := []string{"a number beyond a double", "30 levels", "33 levels", "100 levels"}
	holding := func(t *testing.T, text string) string {
		t.Helper()
		object, err := json.Marshal(map[string]string{"JSON": text})
		if err != nil {
			t.Fatal(err)
		}
		return string(object)
	}
	gets := func(t *testing.T, api, model string) {
		t.Helper()
		for _, form := range forms {
			took := exchange(t, recorded, api+": "+form)
			for path := range clientInterfaces {
				request := earlierCalls(t, recorded, path, model, form, http.StatusOK)
				want := toolLoop(t, took.Request.Body)
				if took.Response.Status != http.StatusOK || form == "a number beyond a double" && !strings.HasSuffix(api, " on Azure") {
					calls, _ := sentCalls(t, []byte(request))
					written := strings.TrimPrefix(calls[0].text, "get_weather ")
					if !strings.Contains(want, written) {
						t.Fatalf("%s: %s does not hold %s", api, want, written)
					}
					want = strings.Replace(want, written, holding(t, written), 1)
				}
				body, _, _ := providerBody(t, path, request)
				if got := toolLoop(t, []byte(encodeJSON(t, body))); got != want {
					t.Errorf("%s: %s on %s: sent %.300s, want %.300s", api, form, path, got, want)
				}
			}
		}
		if status := exchange(t, recorded, api+": the text of such an object").Response.Status; status != http.StatusOK {
			t.Errorf("%s answered %d to the text of such an object", api, status)
		}
	}
	t.Run("chutes", func(t *testing.T) { gets(t, "zai-org/GLM-5.2-Fast on Chutes", "chutes-glm-5.2") })
	catalogtest.UseFallback(t)
	for api, model := range conversationModels {
		t.Run(api, func(t *testing.T) { gets(t, api, model) })
	}
	t.Run("claude on Azure", func(t *testing.T) { gets(t, "claude", "azure-claude-haiku-5-5-v2") })
	t.Run("openai", func(t *testing.T) { openAITakesAsSent(t, recorded, forms) })

	// Anthropic counts the levels of the whole request, of which it takes 127.
	deep := strings.Repeat(`{"a":`, 101) + "1" + strings.Repeat("}", 101)
	for text, want := range map[string]string{
		deep:                   holding(t, deep),
		`{"a":1}{"b":2}`:       `{"INVALID_JSON":"{\"a\":1}{\"b\":2}"}`,
		`{"a":1} and more`:     `{"INVALID_JSON":"{\"a\":1} and more"}`,
		"\n {\"a\": -0.5e3}\n": `{"a": -0.5e3}`,
	} {
		for path, body := range map[string]string{
			"/v1/chat/completions": `"messages":[{"role":"user","content":"hi"},{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"look","arguments":` + strconv.Quote(text) +
				`}}]},{"role":"tool","tool_call_id":"call_1","content":"Seen."}]`,
			"/v1/responses": `"input":[{"role":"user","content":"hi"},{"type":"function_call","call_id":"call_1","name":"look","arguments":` + strconv.Quote(text) +
				`},{"type":"function_call_output","call_id":"call_1","output":"Seen."}]`,
		} {
			request, _, _ := providerBody(t, path, `{"model":"`+conversationModels["claude"]+`",`+body+`}`)
			if calls, _ := sentCalls(t, []byte(encodeJSON(t, request))); len(calls) != 1 || !sameJSON(t, []byte(strings.TrimPrefix(calls[0].text, "look ")), []byte(want)) {
				t.Errorf("Claude gets %.200q on %s for %.60s", calls, path, text)
			}
		}
	}
}

// TestGeminiGetsTheJSONOfAToolAsText sends the results of functions in the requests that Google took. Gemini reads
// an object with its names sorted and its long numbers rounded, and Google refuses some objects, so each result
// goes as its text, on both of Google's APIs and from both interfaces.
func TestGeminiGetsTheJSONOfAToolAsText(t *testing.T) {
	catalogtest.UseFallback(t)
	for capture, model := range map[string]string{
		"google-cloud/generate-content-function-json": "google-cloud-gemini-3.8-flash",
		"google-ai-studio/count-tokens-function-json": "google-ai-studio-gemini-4-hydrogen",
	} {
		compared := 0
		for name, took := range providerCapture(t, capture) {
			request := gjson.ParseBytes(took.Request.Body)
			if counted := request.Get("generateContentRequest"); counted.Exists() {
				request = counted
			}
			output := request.Get("contents.2.parts.0.functionResponse.response.content")
			if !strings.Contains(name, "text") {
				continue
			}
			compared++
			call := request.Get("contents.1.parts.0.functionCall")
			question, function := request.Get("contents.0.parts.0.text").Raw, call.Get("name").Str
			for path, body := range map[string]string{
				geminiChatPath: `"messages":[{"role":"user","content":` + question + `},{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"` + function +
					`","arguments":"{}"}}]},{"role":"tool","tool_call_id":"call_1","content":` + output.Raw + `}]`,
				geminiResponsesPath: `"input":[{"role":"user","content":` + question + `},{"type":"function_call","call_id":"call_1","name":"` + function +
					`","arguments":"{}"},{"type":"function_call_output","call_id":"call_1","output":[{"type":"input_text","text":` + output.Raw + `}]}]`,
			} {
				sent := googleBody(t, path, `{"model":"`+model+`",`+body+`}`)
				if got, want := gjson.GetBytes(sent, "contents").Raw, request.Get("contents").Raw; took.Response.Status != http.StatusOK || !sameJSON(t, []byte(got), []byte(want)) {
					t.Errorf("%s on %s: sent %.400s, Google answered %d to %.400s", name, path, got, took.Response.Status, want)
				}
			}
		}
		if compared != 4 {
			t.Errorf("%s: compared %d results", capture, compared)
		}
	}
	for text, want := range map[string]string{
		`{"id":12345678901234567890,"b":1.0,"a":null}`: `{"content":"{\"id\":12345678901234567890,\"b\":1.0,\"a\":null}"}`,
		`{"$ref":"#/components/a","a":1,"a":2}`:        `{"content":"{\"$ref\":\"#/components/a\",\"a\":1,\"a\":2}"}`,
		` {"output":"<b>"} `:                           `{"content":" {\"output\":\"<b>\"} "}`,
		`[1]`:                                          `{"content":"[1]"}`,
		`null`:                                         `{"content":"null"}`,
		`{}`:                                           `{"content":"{}"}`,
		``:                                             `{}`,
	} {
		sent := googleBody(t, geminiChatPath, `{"model":"google-ai-studio-gemini-3.8-flash","messages":[{"role":"user","content":"hi"},{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"look","arguments":"{}"}}]},`+
			`{"role":"tool","tool_call_id":"call_1","content":`+strconv.Quote(text)+`}]}`)
		if got := gjson.GetBytes(sent, "contents.2.parts.0.functionResponse.response").Raw; !sameJSON(t, []byte(got), []byte(want)) {
			t.Errorf("Gemini gets %s for the result %s, want %s", got, text, want)
		}
	}
}

// TestEveryModelTakesACallIDAgain sends conversations in which a later call has the ID of one that has its
// result, as servers that number the calls of each turn write them. Every model but Meta's took them, and
// Meta's gets an ID of its own for each call. Two calls of one step cannot share an ID on any model, because
// nothing says which result belongs to which.
func TestEveryModelTakesACallIDAgain(t *testing.T) {
	recorded := providerCapture(t, "openai/repeated-call-ids")
	forms := []string{"two user turns", "two steps of one turn", "calls of two functions"}
	const muse = "muse on Agent Platform"
	gets := func(t *testing.T, api, model string) {
		t.Helper()
		for _, form := range forms {
			took, status := api, http.StatusOK
			if api == muse {
				status = http.StatusBadRequest
			}
			gemini := strings.HasPrefix(api, "gemini")
			if gemini { // The capture google-cloud/generate-content-conversations holds Google's requests.
				took = "openai chat"
			}
			want := toolLoop(t, answered(t, recorded, took+": "+form, status).Request.Body)
			for path := range clientInterfaces {
				request, _, _ := providerBody(t, path, earlierCalls(t, recorded, path, model, form, http.StatusOK))
				body := []byte(encodeJSON(t, request))
				if got := toolLoop(t, body); got != want {
					t.Errorf("%s: %s on %s: sent %s, want %s", api, form, path, got, want)
				}
				if gemini {
					continue
				}
				calls, results := sentCalls(t, body)
				if len(calls) != 2 || len(results) != 2 || calls[0].id != "call00001" || results[0].id != calls[0].id ||
					results[1].id != calls[1].id || (calls[1].id != calls[0].id) != (api == muse) {
					t.Errorf("%s: %s on %s: sent the calls %q with the results %q", api, form, path, calls, results)
				}
			}
		}
	}
	t.Run("chutes", func(t *testing.T) { gets(t, "zai-org/GLM-5.2-Fast on Chutes", "chutes-glm-5.2") })
	catalogtest.UseFallback(t)
	for api, model := range conversationModels {
		t.Run(api, func(t *testing.T) { gets(t, api, model) })
	}
	t.Run("openai", func(t *testing.T) { openAITakesAsSent(t, recorded, forms) })

	t.Run("two calls of one step", func(t *testing.T) {
		for path, test := range map[string]struct {
			status int
			want   string
		}{
			"/v1/chat/completions": {http.StatusBadRequest, "messages[1].tool_calls[1].id duplicates another tool call of the message"},
			"/v1/responses":        {http.StatusOK, "input[2].call_id duplicates another client tool call that has no output behind it"},
		} {
			for _, model := range []string{openAIModels["openai"], openAIModels["azure"], conversationModels["claude"], conversationModels[muse], conversationModels["gemini on Agent Platform"]} {
				if err := requestCheckError(t, path, earlierCalls(t, recorded, path, model, "two calls of one step", test.status)); err == nil || err.Error() != test.want {
					t.Errorf("%s on %s: %v, want %q", model, path, err, test.want)
				}
			}
		}
	})
}

// TestACallKeepsItsResultWhenItsIDComesBack follows one ID through a conversation in which it comes back several
// times, also while another call waits for its result. Meta's models get the order of the client and an ID for
// each call, and every other model gets the results of each step behind its calls.
func TestACallKeepsItsResultWhenItsIDComesBack(t *testing.T) {
	catalogtest.UseFallback(t)
	call := func(id, city string) string {
		return `{"type":"function_call","call_id":"` + id + `","name":"get_weather","arguments":"{\"city\":\"` + city + `\"}"}`
	}
	result := func(id, city string) string {
		return `{"type":"function_call_output","call_id":"` + id + `","output":"` + city + ` is sunny"}`
	}
	input := []string{
		`{"role":"user","content":"What is the weather?"}`,
		call("a", "Paris"), call("b", "Rome"), result("a", "Paris"), call("a", "Oslo"), result("a", "Oslo"), result("b", "Rome"),
		call("a", "Bonn"), result("a", "Bonn"),
	}
	sent := func(model string) []byte {
		request, _, _ := providerBody(t, "/v1/responses", `{"model":"`+model+`","input":[`+strings.Join(input, ",")+`]}`)
		return []byte(encodeJSON(t, request))
	}
	const steps = `user: What is the weather? | get_weather{"city":"Paris"} | get_weather{"city":"Rome"} | get_weather = Paris is sunny | get_weather = Rome is sunny | ` +
		`get_weather{"city":"Oslo"} | get_weather = Oslo is sunny | get_weather{"city":"Bonn"} | get_weather = Bonn is sunny`
	for _, api := range []string{"claude", "gemini on Agent Platform", "openai/gpt-oss-120b-maas on Agent Platform", "mistral-large-4 on Azure"} {
		if got := toolLoop(t, sent(conversationModels[api])); got != steps {
			t.Errorf("%s got %s, want %s", api, got, steps)
		}
	}
	calls, results := sentCalls(t, sent(conversationModels["muse on Agent Platform"]))
	cities := map[string]string{}
	for _, made := range calls {
		city := gjson.Get(strings.TrimPrefix(made.text, "get_weather "), "city").Str
		if cities[made.id] != "" {
			t.Errorf("the calls for %s and %s share the ID %s", cities[made.id], city, made.id)
		}
		cities[made.id] = city
	}
	for _, answer := range results {
		if answer.text != cities[answer.id]+" is sunny" {
			t.Errorf("the call for %q got the result %q", cities[answer.id], answer.text)
		}
	}
	if len(calls) != 4 || len(results) != 4 {
		t.Errorf("sent %d calls and %d results", len(calls), len(results))
	}
}

// TestAFinishedReplyKeepsWhatTheModelWrote replays a reply in which Mistral Large 3 split its calls at the wrong
// places, so that the arguments of each hold a piece of JSON (capture aws/chat-completions-in-region-fields).
// The client gets each text on both interfaces, whole and streamed, and sends the calls back with the error of
// each, of which the model gets every text in an object. No recording holds such a stream, so the test streams
// the recorded calls in two pieces each.
func TestAFinishedReplyKeepsWhatTheModelWrote(t *testing.T) {
	catalogtest.UseFallback(t)
	const model = "mistral.mistral-large-3-675b-instruct"
	recorded := exchange(t, providerCapture(t, "aws/chat-completions-in-region-fields"), model+" five cities")
	chat := gjson.Parse(awsChatRequest(t, recorded))
	question := chat.Get("messages.0").Raw
	var tools, wrote, answered []string
	for _, tool := range chat.Get("tools").Array() {
		tools = append(tools, `{"type":"function",`+tool.Get("function").Raw[1:])
	}
	made := gjson.GetBytes(recorded.Response.Body, "choices.0.message.tool_calls").Array()
	for _, call := range made {
		text := call.Get("function.arguments").Str
		if json.Valid([]byte(text)) {
			t.Fatalf("the recorded arguments %s are JSON", text)
		}
		held, err := json.Marshal(map[string]string{"INVALID_JSON": text})
		if err != nil {
			t.Fatal(err)
		}
		wrote, answered = append(wrote, text), append(answered, "get_weather "+string(held))
	}
	if len(made) != 5 {
		t.Fatalf("the recorded reply holds %d calls", len(made))
	}
	responses := func(input, rest string) string {
		return `{"model":` + chat.Get("model").Raw + `,"input":[` + input + `],"tools":[` + strings.Join(tools, ",") + `]` + rest + `}`
	}
	// nextRequest checks what Bedrock gets of a conversation that goes on with the calls and an error for each.
	nextRequest := func(t *testing.T, path, body string) {
		t.Helper()
		calls, results := sentCalls(t, awsCustomerBody(t, path, body))
		if len(calls) != len(made) || len(results) != len(made) {
			t.Fatalf("sent %d calls and %d results", len(calls), len(results))
		}
		for index := range calls {
			if calls[index].text != answered[index] || calls[index].id != results[index].id {
				t.Errorf("sent the call %q, want %q", calls[index], answered[index])
			}
		}
	}
	// goesBack sends the items of a Responses reply back.
	goesBack := func(t *testing.T, output []schemas.ResponsesMessage) {
		t.Helper()
		var texts, errors []string
		for _, item := range output {
			if *item.Type != schemas.ResponsesMessageTypeFunctionCall || *item.Status != "completed" {
				t.Fatalf("the reply holds a %s that is %s", *item.Type, *item.Status)
			}
			texts = append(texts, *item.ResponsesToolMessage.Arguments)
			errors = append(errors, `{"type":"function_call_output","call_id":"`+*item.ResponsesToolMessage.CallID+`","output":"Error: the arguments are no JSON object."}`)
		}
		if !slices.Equal(texts, wrote) {
			t.Errorf("the client got the arguments %q, the model wrote %q", texts, wrote)
		}
		nextRequest(t, "/v1/responses", responses(question+","+replayed(t, output)+","+strings.Join(errors, ","), ""))
	}

	t.Run("chat whole", func(t *testing.T) {
		state, err := resolveAWSChatState(t, chat.Raw)
		if err != nil {
			t.Fatal(err)
		}
		reply := recordedChatReply(t, recorded)
		if err := state.Adapter.IngestResponse(state, &schemas.BifrostResponse{ChatResponse: reply}, nil); err != nil {
			t.Fatal(err)
		}
		if err := ValidateCompletedExecution(state); err != nil {
			t.Fatal(err)
		}
		message := gjson.Get(encodeJSON(t, reply.Choices[0].Message), "@this")
		texts := make([]string, 0, len(made))
		messages := question + "," + message.Raw
		for _, call := range message.Get("tool_calls").Array() {
			texts = append(texts, call.Get("function.arguments").Str)
			messages += `,{"role":"tool","tool_call_id":` + call.Get("id").Raw + `,"content":"Error: the arguments are no JSON object."}`
		}
		if !slices.Equal(texts, wrote) || len(state.loggedToolCalls()) != len(made) {
			t.Errorf("the client got the arguments %q, the model wrote %q", texts, wrote)
		}
		nextRequest(t, "/v1/chat/completions", `{"model":`+chat.Get("model").Raw+`,"messages":[`+messages+`],"tools":`+chat.Get("tools").Raw+`}`)
	})
	t.Run("responses whole", func(t *testing.T) {
		state, err := resolveAWSState(t, "/v1/responses", responses(question, `,"tool_choice":"required"`))
		if err != nil {
			t.Fatal(err)
		}
		goesBack(t, ingestBridgedReply(t, state, &schemas.BifrostResponse{ChatResponse: recordedChatReply(t, recorded)}).Output)
	})

	pieces := func(send func(delta schemas.ChatStreamResponseChoiceDelta)) {
		for index, call := range made {
			text := wrote[index]
			send(callDelta(uint16(index), call.Get("id").Str, "get_weather", text[:len(text)/2]))
			send(callDelta(uint16(index), "", "", text[len(text)/2:]))
		}
	}
	t.Run("chat streamed", func(t *testing.T) {
		state, err := resolveAWSChatState(t, strings.Replace(chat.Raw, "{", `{"stream":true,`, 1))
		if err != nil {
			t.Fatal(err)
		}
		var events []json.RawMessage
		event := func(choice string) {
			events = append(events, json.RawMessage(`{"id":"chatcmpl-1","object":"chat.completion.chunk","created":1795182959,"model":"`+model+`","choices":[`+choice+`],"usage":null}`))
		}
		pieces(func(delta schemas.ChatStreamResponseChoiceDelta) {
			event(`{"index":0,"delta":` + encodeJSON(t, delta) + `,"finish_reason":null}`)
		})
		event(`{"index":0,"delta":{},"finish_reason":"tool_calls"}`)
		var texts []string
		for _, call := range streamedToolCalls(t, state, model, events) {
			texts = append(texts, call.arguments)
		}
		if !slices.Equal(texts, wrote) || state.chatFinishReason != "tool_calls" {
			t.Errorf("the client got the arguments %q, the model wrote %q", texts, wrote)
		}
	})
	t.Run("responses streamed", func(t *testing.T) {
		state, err := resolveAWSState(t, "/v1/responses", responses(question, `,"stream":true,"tool_choice":"required"`))
		if err != nil {
			t.Fatal(err)
		}
		stream := &bridgedStream{t: t, state: state, stream: NewBridgedStream(state), first: true}
		pieces(func(delta schemas.ChatStreamResponseChoiceDelta) { stream.send(delta, "", false) })
		stream.send(schemas.ChatStreamResponseChoiceDelta{}, "tool_calls", true)
		last := stream.events[len(stream.events)-1]
		if last.Type != schemas.ResponsesStreamResponseTypeCompleted {
			t.Fatalf("the stream ended with %s", last.Type)
		}
		goesBack(t, last.Response.Output)
	})
}
