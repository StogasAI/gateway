package stogas

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const (
	jsonAnswerSchema = `{"type":"object","properties":{"reason":{"type":"string"},"answer":{"type":"string"}},"required":["reason","answer"],"additionalProperties":false}`
	jsonAnswerChoice = `{"anyOf":[{"type":"object","properties":{"answer":{"type":"string"}},"required":["answer"],"additionalProperties":false},{"type":"object","properties":{"question":{"type":"string"}},"required":["question"],"additionalProperties":false}]}`
)

// jsonAnswerRequest has a client of an interface ask what a recorded Chat Completions request asks, for an answer in
// JSON by a schema or, without one, in JSON mode.
func jsonAnswerRequest(t *testing.T, path, deployment, schema string, recorded gjson.Result) string {
	t.Helper()
	request := map[string]any{"model": deployment, "stream": recorded.Get("stream").Bool()}
	effort := recorded.Get("reasoning_effort").Str
	if recorded.Get("chat_template_kwargs").Exists() {
		effort = "none"
	}
	limit := max(recorded.Get("max_tokens").Int(), recorded.Get("max_completion_tokens").Int())
	var functions []string
	for _, tool := range recorded.Get("tools").Array() {
		if function := tool.Get("function"); function.Get("name").Str != "answer_user" {
			functions = append(functions, function.Raw)
		}
	}
	if path == geminiChatPath {
		request["messages"], request["max_completion_tokens"] = json.RawMessage(recorded.Get("messages").Raw), limit
		request["tools"] = json.RawMessage(`[{"type":"function","function":` + strings.Join(functions, `},{"type":"function","function":`) + `}]`)
		request["response_format"] = map[string]string{"type": "json_object"}
		if schema != "" {
			request["response_format"] = json.RawMessage(`{"type":"json_schema","json_schema":{"name":"answer","strict":true,"schema":` + schema + `}}`)
		}
		if effort != "" {
			request["reasoning_effort"] = effort
		}
		return encodeJSON(t, request)
	}
	var input []string
	recorded.Get("messages").ForEach(func(_, message gjson.Result) bool {
		switch call := message.Get("tool_calls.0"); {
		case call.Exists():
			input = append(input, `{"type":"function_call","call_id":`+call.Get("id").Raw+`,"name":`+call.Get("function.name").Raw+`,"arguments":`+call.Get("function.arguments").Raw+`}`)
		case message.Get("role").Str == "tool":
			input = append(input, `{"type":"function_call_output","call_id":`+message.Get("tool_call_id").Raw+`,"output":`+message.Get("content").Raw+`}`)
		default:
			input = append(input, message.Raw)
		}
		return true
	})
	request["input"], request["max_output_tokens"] = json.RawMessage("["+strings.Join(input, ",")+"]"), limit
	for index, function := range functions {
		functions[index] = `{"type":"function",` + function[1:]
	}
	request["tools"] = json.RawMessage(`[` + strings.Join(functions, ",") + `]`)
	request["text"] = json.RawMessage(`{"format":{"type":"json_object"}}`)
	if schema != "" {
		request["text"] = json.RawMessage(`{"format":{"type":"json_schema","name":"answer","strict":true,"schema":` + schema + `}}`)
	}
	if effort != "" {
		request["reasoning"] = map[string]string{"effort": effort}
	}
	return encodeJSON(t, request)
}

// openReply is what a recorded reply of a Chat Completions API holds: its text, its calls and their arguments.
func openReply(took providerExchange) (text string, names, arguments []string) {
	events := took.Response.Events
	if events == nil {
		events = []json.RawMessage{took.Response.Body}
	}
	at := map[int64]int{}
	for _, event := range events {
		message := gjson.GetBytes(event, "choices.0.message")
		if !message.Exists() {
			message = gjson.GetBytes(event, "choices.0.delta")
		}
		text += message.Get("content").Str
		for position, call := range message.Get("tool_calls").Array() {
			index := call.Get("index").Int()
			if took.Response.Events == nil {
				index = int64(position)
			}
			if _, known := at[index]; !known {
				at[index] = len(names)
				names, arguments = append(names, ""), append(arguments, "")
			}
			names[at[index]] += call.Get("function.name").Str
			arguments[at[index]] += call.Get("function.arguments").Str
		}
	}
	return text, names, arguments
}

// azurePreviewModels are the deployments of the models that were deployed on Azure only for their recordings.
var azurePreviewModels = map[string]string{
	"deepseek-v4-flash":        "azure-deepseek-v4-flash-0423",
	"deepseek-v4-flash-0731":   "azure-deepseek-v4-flash-0731",
	"deepseek-v4-pro":          "azure-deepseek-v4-pro-0423",
	"deepseek-v4.1-flash":      "azure-deepseek-v4.1-flash-0910",
	"deepseek-v4.1-flash-1017": "azure-deepseek-v4.1-flash-1017",
	"kimi-k2.5":                "azure-kimi-k2.5-v1",
	"kimi-k2.6":                "azure-kimi-k2.6",
	"kimi-k2.7-code":           "azure-kimi-k2.7-code",
}

// TestOpenModelsGiveTheirAnswerByAFunction has clients of both interfaces ask each recorded open model for JSON beside
// a function. Its server gets the request that it took in the recordings, in which another function gives the answer,
// and the client reads the answer as the text of the reply, and nothing of that function.
func TestOpenModelsGiveTheirAnswerByAFunction(t *testing.T) {
	deployments := map[string]string{
		"google-cloud xai/grok-4.7": "google-cloud-grok-4.7", "azure grok-4.7": "azure-grok-4.7-v1", "azure kimi-k3.1-pro": "azure-kimi-k3.1-pro",
		"azure mistral-large-3": "azure-mistral-large-2512-v1", "azure mistral-large-4": "azure-mistral-large-4-v1", "azure mistral-medium-3-5": "azure-mistral-medium-3-5-v1", "chutes Qwen/Qwen3.6-27B-TEE": "chutes-qwen3.6-27b",
	}
	for model, deployment := range googleOpenModels {
		deployments["google-cloud "+model] = deployment
	}
	for model, deployment := range azurePreviewModels {
		deployments["azure "+model] = deployment
	}
	recorded := providerCapture(t, "openai/json-answers-beside-functions")
	maps.Copy(recorded, providerCapture(t, "azure/strict-functions"))
	runs := 0
	for name, took := range recorded {
		model, scene, _ := strings.Cut(name, ": ")
		if !strings.Contains(scene, ", a function") {
			continue
		}
		deployment := deployments[model]
		if deployment == "" {
			t.Fatalf("no deployment for %s", name)
		}
		schema := jsonAnswerSchema
		switch {
		case strings.HasPrefix(scene, "JSON mode"), deployment == "google-cloud-gpt-oss-120b":
			schema = ""
		case strings.HasPrefix(scene, "a choice"):
			schema = jsonAnswerChoice
		}
		for _, path := range []string{geminiChatPath, geminiResponsesPath} {
			runs++
			t.Run(name+path, func(t *testing.T) {
				if took.Provider != string(catalog.ProviderChutes) {
					catalogtest.UseFallback(t)
				}
				client := jsonAnswerRequest(t, path, deployment, schema, gjson.ParseBytes(took.Request.Body))
				same := func(sent []byte) {
					t.Helper()
					// Azure names a customer's deployment of the model.
					want, err := sjson.SetBytes(slices.Clone(took.Request.Body), "model", gjson.GetBytes(sent, "model").Str)
					if err != nil || !sameJSON(t, sent, want) {
						t.Errorf("sent %s, the provider took %s", sent, want)
					}
				}
				var state *State
				switch took.Provider {
				case string(catalog.ProviderGoogleCloud):
					var err error
					if state, err = resolveGoogleState(t, path, client); err != nil {
						t.Fatal(err)
					}
				case string(schemas.Azure):
					state = resolveAzureState(t, path, client)
				default: // Chutes takes an encrypted request, which another test reads.
					fields, _, _ := providerBody(t, path, client)
					same([]byte(encodeJSON(t, fields)))
					return
				}
				call, err := runCall(t, state, answerAsGoogle(took))
				if err != nil {
					t.Fatal(err)
				}
				same(call.sent)
				text, names, arguments := openReply(took)
				want, ends := text, map[string][2]string{geminiChatPath: {"stop", "tool_calls"}, geminiResponsesPath: {"completed", "completed"}}[path]
				switch {
				case len(names) == 1 && names[0] == "answer_user":
					want = arguments[0]
					if held := gjson.Get(want, "json").Str; held != "" {
						var object bytes.Buffer
						if err := json.Compact(&object, []byte(held)); err != nil {
							t.Fatal(err)
						}
						want = object.String()
					}
				case len(names) == 1 && names[0] == "get_weather":
					want, ends[0] = strings.TrimLeft(text+" | get_weather"+arguments[0], " |"), ends[1]
				case len(names) != 0:
					t.Fatalf("the model called %q", names)
				}
				if got := call.view(nil); !strings.HasPrefix(got, want+" | "+ends[0]+" | ") {
					t.Errorf("the client reads %s, want %s and %s", got, want, ends[0])
				}
				if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
					t.Fatal(err)
				}
				if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
					t.Errorf("the hold %s does not cover the cost %s", state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD)
				}
			})
		}
	}
	if runs != 166 {
		t.Errorf("ran %d requests", runs)
	}
}

// TestGptOssAnswersInItsTextToo has clients of both interfaces read each form in which gpt-oss-120b wrote its answer as
// its text, as it came and in a stream, in place of calling the function for it.
func TestGptOssAnswersInItsTextToo(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "google-cloud/chat-completions-answers-in-text")
	if len(recorded) != 4 {
		t.Fatalf("the capture holds %d forms", len(recorded))
	}
	for form, took := range recorded {
		written, _, _ := openReply(took)
		for _, path := range []string{geminiChatPath, geminiResponsesPath} {
			for _, stream := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s%s, stream %t", form, path, stream), func(t *testing.T) {
					asks, reply := gjson.ParseBytes(took.Request.Body), took
					if stream {
						asks = gjson.Parse(strings.Replace(asks.Raw, "{", `{"stream":true,`, 1))
						reply = modelAnswer(t, asks.Get("model").Str, openAnswer(t, true, "stop", openPiece{text: written[:9]}, openPiece{text: written[9:]}))
					}
					state, err := resolveGoogleState(t, path, jsonAnswerRequest(t, path, "google-cloud-gpt-oss-120b", "", asks))
					if err != nil {
						t.Fatal(err)
					}
					call, err := runCall(t, state, answerAsGoogle(reply))
					if err != nil {
						t.Fatal(err)
					}
					if !stream && !sameJSON(t, call.sent, took.Request.Body) {
						t.Errorf("sent %s, the provider took %s", call.sent, took.Request.Body)
					}
					read, _, _ := strings.Cut(call.view(nil), " | ")
					var answer map[string]string
					if err := json.Unmarshal([]byte(read), &answer); err != nil || len(answer) != 2 || answer["reason"] == "" || answer["answer"] == "" {
						t.Errorf("the client reads %s for %s", read, written)
					}
				})
			}
		}
	}
}

// openPiece is the delta of a stream: a text, or a call by its index, ID and name and the pieces of its arguments.
type openPiece struct {
	text      string
	index     int
	id, name  string
	arguments []string
}

// openAnswer is a reply of a Chat Completions API that holds pieces, whole or as a stream.
func openAnswer(t *testing.T, stream bool, finish string, pieces ...openPiece) providerExchange {
	t.Helper()
	const envelope = `{"id":"chatcmpl-1","created":1798121901,"model":"grok-4.7","object":"chat.completion%s","choices":[%s]%s}`
	const usage = `,"usage":{"prompt_tokens":9,"completion_tokens":4,"total_tokens":13}`
	var took providerExchange
	took.Response.Status = http.StatusOK
	call := func(piece openPiece, whole bool, arguments string) string {
		if !whole {
			return fmt.Sprintf(`{"index":%d,"function":{"arguments":%s}}`, piece.index, encodeJSON(t, arguments))
		}
		return fmt.Sprintf(`{"index":%d,"id":%q,"type":"function","function":{"name":%q,"arguments":%s}}`, piece.index, piece.id, piece.name, encodeJSON(t, arguments))
	}
	if !stream {
		text, calls := "", []string{}
		for _, piece := range pieces {
			if text += piece.text; piece.name != "" {
				calls = append(calls, call(piece, true, strings.Join(piece.arguments, "")))
			}
		}
		message := `{"role":"assistant","content":` + encodeJSON(t, text) + `,"tool_calls":[` + strings.Join(calls, ",") + `]}`
		took.Response.Body = json.RawMessage(fmt.Sprintf(envelope, "", `{"index":0,"message":`+message+`,"finish_reason":"`+finish+`"}`, usage))
		return took
	}
	add := func(delta, end string) {
		took.Response.Events = append(took.Response.Events, json.RawMessage(fmt.Sprintf(envelope, ".chunk", `{"index":0,"delta":`+delta+`,"finish_reason":`+end+`}`, "")))
	}
	add(`{"role":"assistant","content":""}`, "null")
	for _, piece := range pieces {
		if piece.name == "" {
			add(`{"content":`+encodeJSON(t, piece.text)+`}`, "null")
			continue
		}
		for index, arguments := range piece.arguments {
			add(`{"tool_calls":[`+call(piece, index == 0, arguments)+`]}`, "null")
		}
	}
	add(`{}`, `"`+finish+`"`)
	took.Response.Events = append(took.Response.Events, json.RawMessage(fmt.Sprintf(envelope, ".chunk", "", usage)))
	return took
}

// modelAnswer is a stream of openAnswer as another model gives it.
func modelAnswer(t *testing.T, model string, took providerExchange) providerExchange {
	t.Helper()
	for index, event := range took.Response.Events {
		var err error
		if took.Response.Events[index], err = sjson.SetBytes(event, "model", model); err != nil {
			t.Fatal(err)
		}
	}
	return took
}

// TestAClientOfAnOpenModelReadsOneAnswer reads what an open model can write beside the call that gives its answer,
// whole and in a stream, on both interfaces, where that call takes the client's schema and where it takes a text: a
// call of the client's function, another answer, text, or no such call at all.
func TestAClientOfAnOpenModelReadsOneAnswer(t *testing.T) {
	catalogtest.UseFallback(t)
	const read, look = `{"reason":"a","answer":"b"}`, `get_weather{"city":"Paris"}`
	text := func(text string) openPiece { return openPiece{text: text} }
	weather := func(index int) openPiece {
		return openPiece{index: index, id: fmt.Sprintf("look_%d", index), name: "get_weather", arguments: []string{`{"city":`, `"Paris"}`}}
	}
	for _, inText := range []bool{false, true} {
		answer := func(index int, arguments ...string) openPiece {
			return openPiece{index: index, id: fmt.Sprintf("answer_%d", index), name: "answer_user", arguments: arguments}
		}
		whole := func(index int) openPiece { return answer(index, `{"reason":"a",`, `"answer":"b"}`) }
		other, broken, cut := answer(1, `{"reason":"c",`, `"answer":"d"}`), answer(0, `{"reason":"a",`, `"answer":"nev`), `{"reason":"a","answer":"nev`
		if inText {
			whole = func(index int) openPiece { return answer(index, `{"json":"{\"reason\":\"a\",`, `\"answer\":\"b\"}"}`) }
			other, broken = answer(1, `{"json":"{\"reason\":\"c\",`, `\"answer\":\"d\"}"}`), answer(0, `{"json":"{\"reason\":\"a\",`, `\"answer\":\"nev`)
			cut = "" // A text that is not whole holds no JSON for the client.
		}
		for name, test := range map[string]struct {
			pieces      []openPiece
			finish      string
			text, calls string
			chat, other string
			one         bool // Whether the client asked for one call.
		}{
			"an answer":                          {[]openPiece{whole(0)}, "tool_calls", read, "", "stop", "completed", false},
			"an answer that ends as a text":      {[]openPiece{whole(0)}, "stop", read, "", "stop", "completed", false},
			"an answer beside a call":            {[]openPiece{whole(0), weather(1)}, "tool_calls", read, look, "tool_calls", "completed", false},
			"an answer after a call":             {[]openPiece{weather(0), whole(1)}, "tool_calls", "", look, "tool_calls", "completed", false},
			"an answer between calls, one asked": {[]openPiece{weather(0), whole(1), weather(2)}, "tool_calls", "", look, "tool_calls", "completed", true},
			"an answer before calls, one asked":  {[]openPiece{whole(0), weather(1), weather(2)}, "tool_calls", read, look, "tool_calls", "completed", true},
			"two calls after an answer":          {[]openPiece{whole(0), weather(1), weather(2)}, "tool_calls", read, look + " | " + look, "tool_calls", "completed", false},
			"two answers":                        {[]openPiece{whole(0), other}, "tool_calls", read, "", "stop", "completed", false},
			"an answer after a text":             {[]openPiece{text("I know. "), whole(0)}, "tool_calls", read, "", "stop", "completed", false},
			"an answer before a text":            {[]openPiece{whole(0), text(" That is it.")}, "tool_calls", read, "", "stop", "completed", false},
			"an answer at the limit":             {[]openPiece{whole(0)}, "length", read, "", "length", "incomplete: max_output_tokens", false},
			"an answer that the limit cut":       {[]openPiece{broken}, "length", cut, "", "length", "incomplete: max_output_tokens", false},
			"a text beside a call":               {[]openPiece{text("I look."), weather(0)}, "tool_calls", "I look.", look, "tool_calls", "completed", false},
			"an answer as a text":                {[]openPiece{text(`{"reason":"a",`), text(`"answer":"b"}`)}, "stop", read, "", "stop", "completed", false},
			"the arguments as a text":            {[]openPiece{text(whole(0).arguments[0]), text(whole(0).arguments[1])}, "stop", read, "", "stop", "completed", false},
			"an answer and the end of a call":    {[]openPiece{text(read), text("<|call|>")}, "stop", read, "", "stop", "completed", false},
			"a text that is no JSON":             {[]openPiece{text("It is b.")}, "stop", "It is b.", "", "stop", "completed", false},
			"a text that the limit cut":          {[]openPiece{text(`{"reason":"a`)}, "length", `{"reason":"a`, "", "length", "incomplete: max_output_tokens", false},
		} {
			for _, path := range []string{geminiChatPath, geminiResponsesPath} {
				for _, stream := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s%s, in a text %t, stream %t", name, path, inText, stream), func(t *testing.T) {
						schema := jsonAnswerSchema
						if inText {
							schema = ""
						}
						asks := fmt.Sprintf(`{"stream":%t,"max_tokens":500,"messages":[{"role":"user","content":"hi"}],"tools":[{"function":{"name":"get_weather","parameters":{"type":"object","properties":{"city":{"type":"string"}}}}}]}`, stream)
						client := jsonAnswerRequest(t, path, "azure-grok-4.7-v1", schema, gjson.Parse(asks))
						if test.one {
							client = `{"parallel_tool_calls":false,` + client[1:]
						}
						call, err := runCall(t, resolveAzureState(t, path, client), answerAsGoogle(openAnswer(t, stream, test.finish, test.pieces...)))
						want := map[string]string{geminiChatPath: test.chat, geminiResponsesPath: test.other}[path] + " | 9+4"
						for _, said := range []string{test.calls, test.text} {
							if said != "" {
								want = said + " | " + want
							}
						}
						if got := call.view(err); got != want {
							t.Errorf("the client reads %s, want %s", got, want)
						}
						if asked := call.calls(t); len(asked) != strings.Count(test.calls, "get_weather") {
							t.Errorf("the client gets the calls %q", asked)
						}
					})
				}
			}
		}
	}
}

// TestAStreamedAnswerArrivesInItsPieces gives the client of an open model the pieces of an answer as they come where
// its schema is that of the call, and an answer in a text at once, when it is whole.
func TestAStreamedAnswerArrivesInItsPieces(t *testing.T) {
	catalogtest.UseFallback(t)
	const asks = `{"stream":true,"max_tokens":500,"messages":[{"role":"user","content":"hi"}],"tools":[{"function":{"name":"get_weather","parameters":{"type":"object","properties":{"city":{"type":"string"}}}}}]}`
	for _, test := range []struct {
		schema string
		pieces []string
		want   []string
	}{
		{jsonAnswerSchema, []string{`{"reason":`, `"a",`, `"answer":"b"}`}, []string{`{"reason":`, `"a",`, `"answer":"b"}`}},
		{"", []string{`{"json":"`, `{\"reason\":`, `\"a\"}`, `"}`}, []string{`{"reason":"a"}`}},
	} {
		took := openAnswer(t, true, "tool_calls", openPiece{text: "Well, "}, openPiece{id: "a", name: "answer_user", arguments: test.pieces})
		call, err := runCall(t, resolveAzureState(t, geminiChatPath, jsonAnswerRequest(t, geminiChatPath, "azure-grok-4.7-v1", test.schema, gjson.Parse(asks))), answerAsGoogle(took))
		if err != nil {
			t.Fatal(err)
		}
		if got := call.pieces(); !slices.Equal(got, test.want) {
			t.Errorf("the client gets %q, want %q", got, test.want)
		}
	}
}

// pieces are the texts of a Chat Completions stream as they reached the client.
func (c geminiCall) pieces() (texts []string) {
	for _, chunk := range c.chunks {
		for _, choice := range chunk.BifrostChatResponse.Choices {
			if text := stringValue(choice.Delta.Content); text != "" {
				texts = append(texts, text)
			}
		}
	}
	return texts
}

// TestAFallbackStreamsItsOwnText moves a request from an open model to one that keeps to the format itself. The client
// gets its text as it comes, which it could not know of one that may still give its answer by a function.
func TestAFallbackStreamsItsOwnText(t *testing.T) {
	catalogtest.UseFallback(t)
	const asks = `{"stream":true,"max_tokens":500,"messages":[{"role":"user","content":"hi"}],"tools":[{"function":{"name":"get_weather","parameters":{"type":"object","properties":{"city":{"type":"string"}}}}}]}`
	planned := func(deployment string) *State {
		return resolveAzureState(t, geminiChatPath, jsonAnswerRequest(t, geminiChatPath, deployment, jsonAnswerSchema, gjson.Parse(asks)))
	}
	took := modelAnswer(t, "gpt-5.6-sol", openAnswer(t, true, "stop", openPiece{text: `{"reason":"a",`}, openPiece{text: `"answer":"b"}`}))
	state := planned("azure-grok-4.7-v1")
	prepareCall(t, state, http.NotFound)
	state.Pair = planned("azure-gpt-5.6-sol route:azure-chat-completions").Pair
	call, err := runCall(t, state, answerAsGoogle(took))
	if err != nil {
		t.Fatal(err)
	}
	if got := call.pieces(); len(got) != 2 {
		t.Errorf("the client gets %q", got)
	}
}
