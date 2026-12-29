package stogas

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tidwall/gjson"

	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// TestEveryModelTakesBackACallOfAnotherTool sends back calls of a function that the request does not declare, as an
// agent does whose tools change during a conversation. Each provider gets the conversation as the client wrote it, but a
// character that its interface does not document for names becomes an underscore, which Google's for Gemini needs for
// neither a dot nor a colon.
func TestEveryModelTakesBackACallOfAnotherTool(t *testing.T) {
	recorded := providerCapture(t, "openai/undeclared-calls")
	const gone, dot, colon = "a function that is gone", "an earlier call of container.exec", "an earlier call of google:search"
	// OpenAI's Chat Completions refuses both characters, and its Responses the colon.
	refused := map[string][]string{"/v1/chat/completions": {dot, colon}, "/v1/responses": {colon}}
	gets := func(t *testing.T, api, model string, forms ...string) {
		t.Helper()
		for _, form := range forms {
			want := toolLoop(t, exchange(t, recorded, api+": "+form).Request.Body)
			if !strings.HasPrefix(api, "gemini") {
				want = strings.NewReplacer("container.exec{", "container_exec{", "container.exec =", "container_exec =",
					"google:search{", "google_search{", "google:search =", "google_search =").Replace(want)
			}
			for path := range clientInterfaces {
				status := http.StatusOK
				if slices.Contains(refused[path], form) {
					status = http.StatusBadRequest
				}
				body, _, _ := providerBody(t, path, earlierCalls(t, recorded, path, model, form, status))
				if got := toolLoop(t, []byte(encodeJSON(t, body))); got != want {
					t.Errorf("%s: %s on %s: sent %s, want %s", api, form, path, got, want)
				}
			}
		}
	}
	t.Run("chutes", func(t *testing.T) {
		gets(t, "zai-org/GLM-5.2-Fast on Chutes", "deployment:chutes-glm-5.2", gone, dot, colon)
	})
	catalogtest.UseFallback(t)
	for api, model := range conversationModels {
		t.Run(api, func(t *testing.T) {
			gets(t, api, model, dot, colon)
			if api != "gemini on the Developer API" { // It counted the tokens of the other two.
				gets(t, api, model, gone)
			}
		})
	}
	t.Run("claude on Azure", func(t *testing.T) { gets(t, "claude", "deployment:azure-claude-haiku-5-5-v2", gone, dot, colon) })
	t.Run("openai", func(t *testing.T) {
		openAITakesAsSent(t, recorded, []string{gone})
		for provider, model := range openAIModels {
			gets(t, provider+" responses", model, dot, colon)
			gets(t, provider+" chat", model+" route:"+provider+"-chat-completions", dot, colon)
		}
	})

	for name, sent := range map[string]string{
		"check inbox": "check_inbox", "get_weather<|channel|>json": "get_weather_channel_json", "búsqueda": "b_squeda", "mcp-2__Read": "mcp-2__Read",
	} {
		for path, conversation := range map[string]string{
			"/v1/chat/completions": `"messages":[{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":` + strconv.Quote(name) + `,"arguments":"{}"}},` +
				`{"id":"call_2","type":"custom","custom":{"name":` + strconv.Quote(name) + `,"input":"{}"}}]},{"role":"tool","tool_call_id":"call_1","content":"No."},{"role":"tool","tool_call_id":"call_2","content":"No."}]`,
			"/v1/responses": `"input":[{"type":"function_call","call_id":"call_1","name":` + strconv.Quote(name) + `,"arguments":"{}"},{"type":"function_call_output","call_id":"call_1","output":"No."},` +
				`{"type":"custom_tool_call","call_id":"call_2","name":` + strconv.Quote(name) + `,"input":"{}"},{"type":"custom_tool_call_output","call_id":"call_2","output":"No."}]`,
		} {
			body, _, _ := providerBody(t, path, `{"model":"deployment:openai-gpt-5.6-luna",`+conversation+`}`)
			var got []string
			for _, item := range append(gjson.Get(encodeJSON(t, body), "messages.0.tool_calls").Array(), gjson.Get(encodeJSON(t, body), "input").Array()...) {
				if called := item.Get("function.name").Str + item.Get("custom.name").Str + item.Get("name").Str; called != "" {
					got = append(got, called)
				}
			}
			if !slices.Equal(got, []string{sent, sent}) {
				t.Errorf("a call of %q reached OpenAI from %s as %q", name, path, got)
			}
		}
	}
}

// TestEveryModelTakesBackACallInAnotherNamespace sends back a call in a namespace that the request does not
// declare. OpenAI's models get it as OpenAI and Azure took it. Every other interface has no namespaces, or no
// calls in them, so its models get the call under the flat name that a declared tool of the namespace has. Codex
// puts its calls of top-level tools in the namespace functions, whose tools keep their names everywhere.
func TestEveryModelTakesBackACallInAnotherNamespace(t *testing.T) {
	recorded := providerCapture(t, "openai/undeclared-calls")
	catalogtest.UseFallback(t)
	const form = " responses: an earlier call in a namespace that is gone"
	client := func(model string, tools string) string {
		took := gjson.ParseBytes(answered(t, recorded, "openai"+form, http.StatusOK).Request.Body)
		if tools == "" {
			tools = took.Get("tools").Raw
		}
		return `{"model":"` + model + `","input":` + took.Get("input").Raw + `,"tools":` + tools + `}`
	}
	for provider, model := range openAIModels {
		took := answered(t, recorded, provider+form, http.StatusOK)
		body, _, _ := providerBody(t, "/v1/responses", client(model, ""))
		if want := gjson.GetBytes(took.Request.Body, "input").Raw; !sameJSON(t, body["input"], []byte(want)) {
			t.Errorf("%s: sent %s, took %s", provider, body["input"], want)
		}
	}
	models := []string{"deployment:" + bedrockGrok, "deployment:" + bedrockGemma}
	for _, model := range conversationModels {
		models = append(models, model)
	}
	const want = `user: What is the weather in Paris? | weather__read{"city":"Paris"} | weather__read = Error: There is no function weather.read. Call get_weather.`
	for _, model := range models {
		// The namespace is gone, or only its function is.
		for _, tools := range []string{"", `[{"type":"namespace","name":"weather","description":"Weather.","tools":[{"type":"function","name":"get_weather","parameters":{"type":"object","properties":{}}}]}]`} {
			for namespace, want := range map[string]string{"weather": want, "functions": strings.ReplaceAll(want, "weather__read", "read")} {
				body, _, _ := providerBody(t, "/v1/responses", strings.Replace(client(model, tools), `"namespace": "weather"`, `"namespace":"`+namespace+`"`, 1))
				sent := encodeJSON(t, body)
				if got := toolLoop(t, []byte(sent)); got != want || strings.Contains(sent, `"namespace"`) {
					t.Errorf("%s: sent %s, want %s", model, sent, want)
				}
			}
		}
	}
}

// TestAnUndeclaredCallReachesTheClient replays the replies of the models that called a function that earlier turns had
// called and that is gone from the tools. The client gets the call, whole and streamed, on both interfaces, also one
// that Google gives the index -1, and the record counts it as an invalid call. The servers of gpt-oss and GLM-5.2 drop
// such a call from a whole reply, which reaches the client as Google sent it: it announces a call and holds none.
// Gemini calls the function also when the request declares no tool at all.
func TestAnUndeclaredCallReachesTheClient(t *testing.T) {
	recorded := providerCapture(t, "openai/undeclared-calls")
	catalogtest.UseFallback(t)
	reaches := func(t *testing.T, path, client string, sent providerExchange) {
		t.Helper()
		call, err := runGemini(t, path, client, answerAsGoogle(sent))
		if err != nil {
			t.Fatal(err)
		}
		if got := call.calls(t); !slices.Equal(got, []string{`send_note{"text":"three"}`}) {
			t.Fatalf("the client gets %q", got)
		}
		if got := checkMeters(call.state); got != "1 1 - -" {
			t.Fatalf("checked and invalid calls: %q", got)
		}
	}
	for name, sent := range providerCapture(t, "google-ai-studio/generate-content-undeclared-calls") {
		if strings.HasSuffix(name, "told so") {
			continue
		}
		for path := range clientInterfaces {
			t.Run("gemini on the Developer API: "+name+" "+path, func(t *testing.T) {
				client := geminiClientOf(t, path, "google-ai-studio-"+sent.model(t), sent)
				if strings.HasSuffix(name, "streamed") {
					client = `{"stream":true,` + client[1:]
				}
				reaches(t, path, client, sent)
			})
		}
	}
	replayed := 0
	for name, sent := range recorded {
		api, streamed := strings.CutSuffix(name, ", streamed")
		api, gone := strings.CutSuffix(api, ": a function that is gone")
		model := conversationModels[api]
		if strings.HasPrefix(api, "gemini") {
			model = "deployment:google-cloud-gemini-3.1-flash-lite"
		}
		if !gone || sent.Provider != "google-cloud" || strings.HasPrefix(api, "muse") || strings.HasPrefix(api, "xai/") {
			continue
		}
		announced := gjson.GetBytes(sent.Response.Body, "choices.0.finish_reason").Str == "tool_calls" && len(gjson.GetBytes(sent.Response.Body, "choices.0.message.tool_calls").Array()) == 0
		if !streamed && !announced && !strings.Contains(string(sent.Response.Body), `"send_note"`) {
			continue // DeepSeek's server drops the call and says nothing of it.
		}
		replayed++
		for path := range clientInterfaces {
			t.Run(name+" "+path, func(t *testing.T) {
				client := earlierCalls(t, recorded, path, model, "a function that is gone", http.StatusOK)
				if streamed {
					client = `{"stream":true,` + client[1:]
				}
				if announced {
					call, err := runGemini(t, path, client, answerAsGoogle(sent))
					if err != nil || len(call.calls(t)) != 0 {
						t.Fatalf("the client gets %v and %v", call.calls(t), err)
					}
					return
				}
				reaches(t, path, client, sent)
			})
		}
	}
	if replayed != 8 {
		t.Fatalf("replayed %d replies", replayed)
	}
}

// calls lists the calls in a client's reply, whole or streamed, each as its function and arguments. On Chat
// Completions their indexes count from 0, which a whole reply has too, and each has an ID.
func (c geminiCall) calls(t *testing.T) []string {
	t.Helper()
	type call struct{ id, name, arguments string }
	var calls []call
	add := func(index int, id, name *string, arguments string) {
		if index == len(calls) {
			calls = append(calls, call{})
		}
		if index < 0 || index >= len(calls) {
			t.Fatalf("a call has the index %d after %d calls", index, len(calls))
		}
		if id != nil {
			calls[index].id += *id
		}
		if name != nil {
			calls[index].name += *name
		}
		calls[index].arguments += arguments
	}
	switch {
	case c.reply != nil && c.reply.ChatResponse != nil:
		if message := c.reply.ChatResponse.Choices[0].Message; message.ChatAssistantMessage != nil {
			for _, one := range message.ChatAssistantMessage.ToolCalls {
				add(int(one.Index), one.ID, one.Function.Name, one.Function.Arguments)
			}
		}
	case len(c.chunks) > 0 && c.chunks[0].BifrostChatResponse != nil:
		for _, chunk := range c.chunks {
			for _, choice := range chunk.BifrostChatResponse.Choices {
				if choice.ChatStreamResponseChoice == nil || choice.Delta == nil {
					continue
				}
				for _, one := range choice.Delta.ToolCalls {
					add(int(one.Index), one.ID, one.Function.Name, one.Function.Arguments)
				}
			}
		}
	default:
		for _, item := range c.responses(t).Output {
			if tool := item.ResponsesToolMessage; tool != nil && tool.Arguments != nil {
				add(len(calls), tool.CallID, tool.Name, *tool.Arguments)
			}
		}
	}
	var got []string
	for _, one := range calls {
		if one.id == "" {
			t.Fatalf("the call %+v has no ID", one)
		}
		got = append(got, one.name+strings.Join(strings.Fields(one.arguments), ""))
	}
	return got
}
