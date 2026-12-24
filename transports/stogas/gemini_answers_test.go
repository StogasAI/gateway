package stogas

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/tidwall/gjson"
)

// geminiAnswerFormat is the schema of the answer in the recordings, in which the reason comes first.
const geminiAnswerFormat = `{"type":"object","properties":{"reason":{"type":"string"},"answer":{"type":"string"}},"required":["reason","answer"]}`

// geminiAnswerRequest is a client's request for an answer in JSON beside a function, by a schema or by none.
func geminiAnswerRequest(path, model string, stream bool, schema, more string, turns ...string) string {
	function, format := strings.TrimPrefix(geminiWeather, `"tools":[`), `"response_format":{"type":"json_object"}`
	if schema != "" {
		format = `"response_format":{"type":"json_schema","json_schema":{"name":"answer","schema":` + schema + `}}`
	}
	asks, limit := `"messages":[`+strings.Join(turns, ",")+`]`, `"max_completion_tokens":2000,"reasoning_effort":"low"`
	if path == geminiResponsesPath {
		function, format = geminiResponsesFunction+"]", `"text":{"format":{"type":"json_object"}}`
		if schema != "" {
			format = `"text":{"format":{"type":"json_schema","name":"answer","schema":` + schema + `}}`
		}
		asks, limit = `"input":[`+strings.Join(turns, ",")+`]`, `"max_output_tokens":2000,"reasoning":{"effort":"low","summary":"auto"}`
	}
	return fmt.Sprintf(`{"model":"google-cloud-%s","stream":%t,%s,%s,%s,"tools":[%s%s}`, model, stream, asks, limit, format, more, function)
}

// TestGeminiGivesItsAnswerByAFunction has clients of both interfaces ask for JSON beside a function. Google gets the
// request that it took in the recordings, in which another function gives the answer, and the client reads the
// answer as the text of the reply, in the order of its schema, and nothing of that function.
func TestGeminiGivesItsAnswerByAFunction(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "google-cloud/generate-content-answers-beside-functions")
	turn := func(role, text string) string {
		return `{"role":"` + role + `","content":` + encodeJSON(t, text) + `}`
	}
	looked := func(path, question string) []string {
		if path == geminiChatPath {
			return []string{turn("user", question), `{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"get_weather","arguments":"{\"city\":\"Paris\"}"}}]}`,
				`{"role":"tool","tool_call_id":"call_1","content":"Sunny, 21 C"}`}
		}
		return []string{turn("user", question), `{"type":"function_call","call_id":"call_1","name":"get_weather","arguments":"{\"city\":\"Paris\"}"}`,
			`{"type":"function_call_output","call_id":"call_1","output":"Sunny, 21 C"}`}
	}
	// said is what the client should read: the answer of the recorded call, or the call of its own function.
	said := func(path string, took providerExchange) string {
		parts, _ := geminiRecordedReply(t, took)
		ends := map[bool][2]string{true: {"stop", "tool_calls"}, false: {"completed", "completed"}}[path == geminiChatPath]
		for _, part := range parts {
			if part.FunctionCall == nil {
				continue
			}
			if part.FunctionCall.Name != "final_answer" {
				return part.FunctionCall.Name + encodeJSON(t, part.FunctionCall.Args) + " | " + ends[1]
			}
			answer := gjson.GetBytes(part.FunctionCall.Args, "json")
			if answer.IsObject() {
				return `{"reason":` + answer.Get("1_reason").Raw + `,"answer":` + answer.Get("answer").Raw + `} | ` + ends[0]
			}
			var object bytes.Buffer
			if err := json.Compact(&object, []byte(answer.Str)); err != nil {
				t.Fatal(err)
			}
			return object.String() + " | " + ends[0]
		}
		t.Fatalf("%s: Gemini called nothing", took.Name)
		return ""
	}
	const (
		capital, weather = "What is the capital of France?", "What is the weather in Paris? Look it up."
		asJSON           = "What is the weather in Paris? Look it up and answer as JSON."
	)
	runs := 0
	for _, model := range []string{"gemini-3.1-flash-lite", "gemini-3.8-flash"} {
		run := func(name, path, client string) geminiCall {
			took := exchange(t, recorded, model+": "+name)
			call := callGemini(t, path, client, took)
			if !sameJSON(t, call.sent, took.Request.Body) {
				t.Errorf("%s%s: sent %s, Google took %s", took.Name, path, call.sent, took.Request.Body)
			}
			got := call.view(nil)
			if at := strings.LastIndex(got, " | "); at < 0 || got[:at] != said(path, took) {
				t.Errorf("%s%s: the client reads %s, want %s", took.Name, path, got, said(path, took))
			}
			if err := call.state.Adapter.CalculateUpstreamCost(call.state); err != nil {
				t.Fatal(err)
			}
			if compareMoneyStrings(call.state.Hold.EstimatedUpstreamCostUSD, call.state.UpstreamCostUSD) < 0 {
				t.Errorf("%s: hold %s does not cover the cost %s", took.Name, call.state.Hold.EstimatedUpstreamCostUSD, call.state.UpstreamCostUSD)
			}
			runs++
			return call
		}
		for _, path := range []string{geminiChatPath, geminiResponsesPath} {
			ask := func(name, schema string, turns ...string) geminiCall {
				return run(name, path, geminiAnswerRequest(path, model, strings.HasPrefix(name, "a stream"), schema, "", turns...))
			}
			first := ask("an answer, by a function", geminiAnswerFormat, turn("user", capital))
			ask("a second answer, by a function", geminiAnswerFormat, append(append([]string{turn("user", capital)}, first.back(t)...), turn("user", "And of Italy?"))...)
			ask("a call that the answer needs, by a function", geminiAnswerFormat, turn("user", weather))
			ask("an answer after a result, by a function", geminiAnswerFormat, looked(path, weather)...)
			ask("a stream of an answer after a result, by a function", geminiAnswerFormat, looked(path, weather)...)
			ask("JSON mode beside a function", "", turn("user", asJSON))
			ask("JSON mode after a call", "", looked(path, asJSON)...)
		}
		for name, tool := range map[string][3]string{
			"an answer after codeExecution": {geminiCodeInterpreter, "Use Python to compute the 5000th prime number. Run the code.", "run"},
			"an answer after urlContext":    {`{"type":"web_fetch"}`, "Read https://example.com and quote its first sentence.", "fetch"},
		} {
			call := run(name, geminiResponsesPath, geminiAnswerRequest(geminiResponsesPath, model, false, geminiAnswerFormat, tool[0]+",", turn("user", tool[1])))
			if items := geminiItems(call.reply.ResponsesResponse.Output); len(items) != 2 || !strings.HasPrefix(items[0], tool[2]) {
				t.Errorf("%s: the reply holds %q", name, items)
			}
		}
	}
	if runs != 32 {
		t.Errorf("ran %d requests", runs)
	}
}

// back is a whole reply as a client sends it back.
func (c geminiCall) back(t *testing.T) (items []string) {
	t.Helper()
	if c.reply.ChatResponse != nil {
		return []string{encodeJSON(t, c.reply.ChatResponse.Choices[0].Message)}
	}
	for _, item := range c.reply.ResponsesResponse.Output {
		items = append(items, encodeJSON(t, item))
	}
	return items
}

// TestAClientReadsOneAnswer reads what Gemini can write beside the call that gives its answer, whole and in a stream,
// on both interfaces: a call of the client's function, another answer, text, or no such call at all. A function of
// the client can have the same name.
func TestAClientReadsOneAnswer(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		answer = `{"functionCall":{"id":"a","name":"final_answer","args":{"json":{"answer":"b","1_reason":"a"}}},"thoughtSignature":"c2lnbmVk"}`
		second = `{"functionCall":{"id":"b","name":"final_answer","args":{"json":{"1_reason":"c","answer":"d"}}}}`
		call   = `{"functionCall":{"id":"c","name":"get_weather","args":{"city":"Paris"}},"thoughtSignature":"Y2FsbGVk"}`
		read   = `{"reason":"a","answer":"b"}`
	)
	for name, test := range map[string]struct {
		parts        []string // Each is an event of the stream.
		finish       string
		text, calls  string
		chat, other  string
		first, cited bool // Whether the client asked for one call, and what the reply cites.
	}{
		"an answer":                             {[]string{answer}, "STOP", read, "", "stop", "completed", false, false},
		"an answer beside a call":               {[]string{answer, call}, "STOP", read, `get_weather{"city":"Paris"}`, "tool_calls", "completed", false, false},
		"an answer after a call":                {[]string{call, answer}, "STOP", read, `get_weather{"city":"Paris"}`, "tool_calls", "completed", false, false},
		"an answer beside a call, one asked":    {[]string{answer, call, call}, "STOP", read, `get_weather{"city":"Paris"}`, "tool_calls", "completed", true, false},
		"two answers":                           {[]string{answer, second}, "STOP", read, "", "stop", "completed", false, false},
		"an answer after a text":                {[]string{`{"text":"I know. "}`, answer}, "STOP", read, "", "stop", "completed", false, false},
		"an answer before a text":               {[]string{answer, `{"text":" That is it."}`}, "STOP", read, "", "stop", "completed", false, false},
		"an answer that quotes":                 {[]string{answer}, "STOP", read, "", "stop", "completed", false, true},
		"an answer that reached the limit":      {[]string{answer}, "MAX_TOKENS", read, "", "length", "incomplete: max_output_tokens", false, false},
		"an answer that the limit cut":          {[]string{`{"text":""}`}, "MAX_TOKENS", "", "", "length", "incomplete: max_output_tokens", false, false},
		"an answer that Gemini broke off after": {[]string{answer}, "MALFORMED_FUNCTION_CALL", read, "", "stop", "completed", false, false},
		"a text beside a call":                  {[]string{`{"text":"I look."}`, call}, "STOP", "I look.", `get_weather{"city":"Paris"}`, "tool_calls", "completed", false, false},
		"an answer as a text":                   {[]string{`{"text":"{\"reason\":\"a\","}`, `{"text":"\"answer\":\"b\"}"}`}, "STOP", read, "", "stop", "completed", false, false},
		"a text that is no JSON":                {[]string{`{"text":"It is b."}`}, "STOP", "It is b.", "", "stop", "completed", false, false},
	} {
		for _, path := range []string{geminiChatPath, geminiResponsesPath} {
			for _, stream := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s%s, stream %t", name, path, stream), func(t *testing.T) {
					var took providerExchange
					took.Response.Status = http.StatusOK
					ends := func(parts ...string) string {
						event := geminiEvent(geminiCandidate(test.finish, parts...), geminiUsage)
						if test.cited {
							event = strings.Replace(event, `"index":0`, `"index":0,"citationMetadata":{"citations":[{"startIndex":2,"endIndex":9,"uri":"https://example.com/a"}]}`, 1)
						}
						return event
					}
					if took.Response.Body = json.RawMessage(ends(test.parts...)); stream {
						took.Response.Body = nil
						for _, part := range test.parts {
							took.Response.Events = append(took.Response.Events, json.RawMessage(geminiEvent(geminiCandidate("", part))))
						}
						took.Response.Events = append(took.Response.Events, json.RawMessage(ends(`{"text":""}`)))
					}
					client := geminiAnswerRequest(path, "gemini-3.8-flash", stream, geminiAnswerFormat, "", `{"role":"user","content":"hi"}`)
					if test.first {
						client = `{"parallel_tool_calls":false,` + client[1:]
					}
					call := callGemini(t, path, client, took)
					want := map[string]string{geminiChatPath: test.chat, geminiResponsesPath: test.other}[path] + " | 9+4"
					for _, said := range []string{test.calls, test.text} {
						if said != "" {
							want = said + " | " + want
						}
					}
					if got := call.view(nil); got != want {
						t.Errorf("the client reads %s, want %s", got, want)
					}
					if cited := call.cited(t); test.cited != (len(cited) == 1 && cited[0].words == read) {
						t.Errorf("the reply cites %v", cited)
					}
				})
			}
		}
	}
}

// TestASignatureOfAnAnswerBelongsToItsText gives the client the signature of the call that gave the answer as that of
// the text, whole and in a stream, so that it goes back to Google on the text (TestGeminiGivesItsAnswerByAFunction),
// and that of a call beside it with the call.
func TestASignatureOfAnAnswerBelongsToItsText(t *testing.T) {
	catalogtest.UseFallback(t)
	event := geminiEvent(geminiCandidate("STOP", `{"functionCall":{"id":"c","name":"get_weather","args":{"city":"Paris"}},"thoughtSignature":"Y2FsbGVk"}`,
		`{"functionCall":{"id":"a","name":"final_answer","args":{"json":{"1_reason":"a","answer":"b"}}},"thoughtSignature":"c2lnbmVk"}`), geminiUsage)
	for _, stream := range []bool{false, true} {
		var took providerExchange
		took.Response.Status = http.StatusOK
		if took.Response.Body = json.RawMessage(event); stream {
			took.Response.Body, took.Response.Events = nil, []json.RawMessage{json.RawMessage(event)}
		}
		call := callGemini(t, geminiChatPath, geminiAnswerRequest(geminiChatPath, "gemini-3.8-flash", stream, geminiAnswerFormat, "", `{"role":"user","content":"hi"}`), took)
		var details []schemas.ChatReasoningDetails
		if stream {
			for _, chunk := range call.chunks {
				if reply := chunk.BifrostChatResponse; reply != nil && len(reply.Choices) > 0 {
					details = append(details, reply.Choices[0].ChatStreamResponseChoice.Delta.ReasoningDetails...)
				}
			}
		} else {
			details = call.reply.ChatResponse.Choices[0].Message.ReasoningDetails
		}
		of := map[string]string{}
		for _, detail := range details {
			of[(*detail.Data)[strings.LastIndex(*detail.Data, ":")+1:]] = stringValue(detail.ID)
		}
		if want := map[string]string{"c2lnbmVk": "", "Y2FsbGVk": "tool_call_c"}; fmt.Sprint(of) != fmt.Sprint(want) {
			t.Errorf("stream %t: the signatures belong to %q, want %q", stream, of, want)
		}
	}
}
