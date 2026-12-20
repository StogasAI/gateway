package stogas

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

func TestRepairJSONFixesSyntaxOnly(t *testing.T) {
	for _, tc := range []struct{ name, text, want string }{
		// The cases that OpenRouter's response healing documents.
		{"missing closing bracket", `{"name": "Alice", "age": 30`, `{"name":"Alice","age":30}`},
		{"markdown code block", "```json\n{\"name\": \"Bob\"}\n```", `{"name":"Bob"}`},
		{"text before the document", `Here's the data you requested: {"name": "Charlie", "age": 25}`, `{"name":"Charlie","age":25}`},
		{"trailing comma", `{"name": "David", "age": 35,}`, `{"name":"David","age":35}`},
		{"keys without quotes", `{name: "Eve", age: 40}`, `{"name":"Eve","age":40}`},
		{"missing comma", `{"a": 1 "b": [1 2] "c": {"d": null}}`, `{"a":1,"b":[1,2],"c":{"d":null}}`},
		{"missing closing quote", `{"a": "open`, `{"a":"open"}`},

		{"text after the document", "{\"a\": 1,}\nLet me know if you need more.", `{"a":1}`},
		{"code block without a language", "```\n[1, 2,]\n```", `[1,2]`},
		{"code block on one line", "```{\"a\": {\"b\": 1,}}```", `{"a":{"b":1}}`},
		{"code block that starts with the document", "```{\"a\":\n{\"b\": 1,}}\n```", `{"a":{"b":1}}`},
		{"open code block", "```json\n{\"a\": [1, 2", `{"a":[1,2]}`},
		{"single quoted strings", `{'a': 'x', 'b': 'say "hi"'}`, `{"a":"x","b":"say \"hi\""}`},
		{"python literals", `{"a": True, "b": False, "c": None}`, `{"a":true,"b":false,"c":null}`},
		{"raw line break in a string", "{\"a\": \"one\ntwo\ttab\"}", `{"a":"one\ntwo\ttab"}`},
		{"control character in a string", "{\"a\": \"x\x01y\"}", `{"a":"x\u0001y"}`},
		{"escape that JSON lacks", `{"path": "C:\dir\x"}`, `{"path":"C:\\dir\\x"}`},
		{"escapes that JSON has", `{"a": "\"q\" \\ \/ \n é \u00e9",}`, `{"a":"\"q\" \\ \/ \n é \u00e9"}`},
		{"member cut after its key", `{"a": 1, "b":`, `{"a":1}`},
		{"member cut inside its key", `{"a": 1, "b`, `{"a":1}`},
		{"numbers stay as written", `{"a": -1.50e+3, "b": 0,}`, `{"a":-1.50e+3,"b":0}`},

		// A code block is the document only when the text around it is none.
		{"code block in a string", "{\"md\": \"```\\n[1,2]\\n```\", \"b\": 2,}", "{\"md\":\"```\\n[1,2]\\n```\",\"b\":2}"},
		{"raw code block in a string", "{\"md\": \"```\n[1,2]\n```\", \"b\": 2,}", "{\"md\":\"```\\n[1,2]\\n```\",\"b\":2}"},
		{"brackets in the prose before a code block", "Here it is [as you asked]:\n```json\n{\"a\": 1,}\n```", `{"a":1}`},
		{"a list in the prose before a code block", "Use [1] as the index:\n```json\n{\"a\": 1,}\n```\nDone.", `{"a":1}`},

		// Text that is JSON already, or that no syntax repair makes JSON, stays as it is.
		{"a longer word that starts like a literal", `[True1, nullable]`, ""},
		{"a literal before a word", `{"a": truefalse}`, ""},
		{"valid object", ` {"a": 1} `, ""},
		{"valid string", `"plain"`, ""},
		{"no document", "I cannot answer that.", ""},
		{"empty", "", ""},
		{"missing colon", `{"a" 1}`, ""},
		{"value without quotes", `{"a": yes}`, ""},
		{"number that is not JSON", `{"a": 01}`, ""},
		{"quote inside a string", `{"a": "he said "hi" to me"}`, ""},
		{"prose after an open document", "{\"a\": 1\nHope this helps", ""},
		// A part of the answer is never returned as the whole.
		{"prose with a bracket before the document", `Use {braces}. Result: {"a": 1,}`, ""},
		{"broken document with a whole one inside", `{"a" 1, "b": {"c": 2}}`, ""},
		{"two documents", `{"a": 1,} {"b": 2}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := repairJSON(tc.text)
			if got != tc.want || ok != (tc.want != "") {
				t.Fatalf("repairJSON = %q, %v, want %q", got, ok, tc.want)
			}
			if ok && !json.Valid([]byte(got)) {
				t.Fatalf("repair is not JSON: %q", got)
			}
		})
	}
}

// A model's text is untrusted, so a repair is one pass within fixed bounds of depth and size.
func TestRepairJSONStaysBounded(t *testing.T) {
	if got, ok := repairJSON(strings.Repeat("[", maxCheckedValueDepth+2)); ok {
		t.Fatalf("a document past the depth bound was repaired to %d bytes", len(got))
	}
	if got, ok := repairJSON(strings.Repeat("[", maxCheckedValueDepth+1)); !ok || len(got) != 2*(maxCheckedValueDepth+1) {
		t.Fatalf("a document at the depth bound was not closed: %v", ok)
	}
	// Control characters grow sixfold as escapes, which is past twice the text.
	if _, ok := repairJSON(`{"a": "` + strings.Repeat("\x01", 4096) + `"`); ok {
		t.Fatal("a repair grew past twice its text")
	}
	if _, ok := repairJSON("{" + strings.Repeat(" ", maxCheckedValueBytes)); ok {
		t.Fatal("a text past the size bound was repaired")
	}
}

// A model's text can be steered by its prompt, so no text may make the repair fail: it returns
// JSON within its growth bound or leaves the text as it is.
func FuzzRepairJSON(f *testing.F) {
	for _, seed := range []string{
		`{"a": 1,`, "```json\n{\"a\": [1 2\n```", `{'a': True, b: None}`, `Note: {"a": "\u00e9`, `[[[[`, `{"a" 1}`, ``, `"\`,
		`{"a": "x\q", "b": [1, {"c": -2.5e3,}]`, "{\"a\": \"\x01\n\"",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		document, ok := repairJSON(text)
		if !ok {
			return
		}
		if !json.Valid([]byte(document)) {
			t.Fatalf("repair of %q is not JSON: %q", text, document)
		}
		// The bound is twice the text, which the last escape and quote and one closing
		// bracket for each level may pass.
		if len(document) > 2*len(text)+maxCheckedValueDepth+8 {
			t.Fatalf("repair of %d bytes grew to %d", len(text), len(document))
		}
	})
}

func TestHealReplyRepairsOnlyWhatTheRequestAsksFor(t *testing.T) {
	const fenced = "```json\n{\"city\": \"Paris\",}\n```"
	const format = `"response_format":{"type":"json_object"}`
	const plugin = `"plugins":[{"id":"response-healing"}]`
	chat := func(extra ...string) string {
		return `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],` + strings.Join(extra, ",") + `}`
	}
	reply := func(finish, content string) *schemas.BifrostResponse {
		response := validUnaryChatProviderResponse()
		response.Choices[0].FinishReason = schemas.Ptr(finish)
		response.Choices[0].ChatNonStreamResponseChoice.Message.Content = &schemas.ChatMessageContent{ContentStr: schemas.Ptr(content)}
		return &schemas.BifrostResponse{ChatResponse: response}
	}
	text := func(response *schemas.BifrostResponse) string {
		return *response.ChatResponse.Choices[0].ChatNonStreamResponseChoice.Message.Content.ContentStr
	}
	// The record names healing whenever the request asks for it and the check runs, also when it
	// repairs nothing, so the check's time shows.
	for _, tc := range []struct {
		name, request, finish, content, want string
		checked                              bool
	}{
		{"repairs", chat(format, plugin), "stop", fenced, `{"city":"Paris"}`, true},
		{"plugin off", chat(format), "stop", fenced, fenced, false},
		{"plugin disabled", chat(format, `"plugins":[{"id":"response-healing","enabled":false}]`), "stop", fenced, fenced, false},
		{"no JSON format", chat(plugin), "stop", fenced, fenced, false},
		{"cut at the output limit", chat(format, plugin), "length", `{"city": "Par`, `{"city": "Par`, true},
		{"valid already", chat(format, plugin), "stop", ` {"city": "Paris"} `, ` {"city": "Paris"} `, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := resolvedChatValidationState(t, tc.request)
			response := reply(tc.finish, tc.content)
			if got := text(HealReply(state, response, nil)); got != tc.want {
				t.Fatalf("text = %q, want %q", got, tc.want)
			}
			if got := text(response); got != tc.content {
				t.Fatalf("the provider's reply changed to %q", got)
			}
			metrics := state.PluginMetrics.ResponseHealing
			if (metrics != nil) != tc.checked || metrics != nil && (metrics.Repaired == 1) != (tc.want != tc.content) {
				t.Fatalf("the record says %+v", metrics)
			}
		})
	}

	t.Run("a refusal and a tool call stay", func(t *testing.T) {
		state := resolvedChatValidationState(t, chat(format, plugin))
		refused := reply("stop", fenced)
		refused.ChatResponse.Choices[0].ChatNonStreamResponseChoice.Message.ChatAssistantMessage = &schemas.ChatAssistantMessage{Refusal: schemas.Ptr("No.")}
		healed := HealReply(state, refused, nil)
		if metrics := state.PluginMetrics.ResponseHealing; text(healed) != fenced || metrics == nil || metrics.Repaired != 0 {
			t.Fatalf("a refusal was repaired: %+v", metrics)
		}
	})

	t.Run("growth that the request's memory refuses stays", func(t *testing.T) {
		state := resolvedChatValidationState(t, chat(format, plugin))
		response := reply("stop", `{a: 1`)
		healed := HealReply(state, response, func(int) error { return errors.New("full") })
		if metrics := state.PluginMetrics.ResponseHealing; text(healed) != `{a: 1` || metrics == nil || metrics.Repaired != 0 {
			t.Fatalf("a repair grew a reply past the request's memory: %+v", metrics)
		}
	})

	t.Run("responses", func(t *testing.T) {
		request := `{"model":"provider:openai gpt-5.5","input":"hi","text":{"format":{"type":"json_object"}},` + plugin + `}`
		state := resolvedResponseValidationState(t, request)
		response := validUnaryResponsesProviderResponse("resp_1")
		response.Status = schemas.Ptr(schemas.ResponsesResponseStatusCompleted)
		response.Output = []schemas.ResponsesMessage{responsesMessageItem("msg_1", responsesText(fenced))}
		healed := HealReply(state, &schemas.BifrostResponse{ResponsesResponse: response}, nil)
		if got := *healed.ResponsesResponse.Output[0].Content.ContentBlocks[0].Text; got != `{"city":"Paris"}` {
			t.Fatalf("text = %q", got)
		}
		if got := *response.Output[0].Content.ContentBlocks[0].Text; got != fenced {
			t.Fatalf("the provider's reply changed to %q", got)
		}
		if metrics := state.PluginMetrics.ResponseHealing; metrics == nil || metrics.Repaired != 1 {
			t.Fatalf("metrics = %#v", metrics)
		}
		// A reply with a tool call has no final text to repair.
		response.Output = []schemas.ResponsesMessage{responsesMessageItem("msg_2", responsesText(fenced)), responsesFunctionItem("fc_1", "lookup", `{}`)}
		healed = HealReply(state, &schemas.BifrostResponse{ResponsesResponse: response}, nil)
		if got := *healed.ResponsesResponse.Output[0].Content.ContentBlocks[0].Text; got != fenced {
			t.Fatalf("text beside a tool call = %q", got)
		}
	})
}

// The record's output check reads the provider's reply, which a repair leaves as it came, so the
// record shows that the model wrote invalid JSON while the client gets the repaired text.
func TestARepairedReplyStaysInvalidInTheRecord(t *testing.T) {
	response := validUnaryChatProviderResponse()
	response.Choices[0].ChatNonStreamResponseChoice.Message.Content = &schemas.ChatMessageContent{
		ContentBlocks: []schemas.ChatContentBlock{{Type: schemas.ChatContentBlockTypeText, Text: schemas.Ptr("```json\n{\"city\": \"Paris\",}\n```")}},
	}
	state := ingestUnaryChat(t, `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],`+
		`"response_format":{"type":"json_object"},"plugins":[{"id":"response-healing"}]}`, response)
	healed := HealReply(state, state.Response, nil)
	if got := *healed.ChatResponse.Choices[0].ChatNonStreamResponseChoice.Message.Content.ContentBlocks[0].Text; got != `{"city":"Paris"}` {
		t.Fatalf("the client gets %q", got)
	}
	if got := checkMeters(state); got != "- - 1 1" {
		t.Fatalf("check meters = %s, want the provider's invalid JSON counted", got)
	}
}

func TestRequestPluginsAcceptOnlyResponseHealing(t *testing.T) {
	resolve := func(plugins string) (*catalog.ResolvedRequest, error) {
		return catalog.ResolveRequest(catalog.RequestInput{
			Method: "POST", Path: "/v1/chat/completions",
			Body: []byte(`{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"plugins":` + plugins + `}`),
		})
	}
	for plugins, want := range map[string]bool{
		`[{"id":"response-healing"}]`:                 true,
		`[{"id":"response-healing","enabled":true}]`:  true,
		`[{"id":"response-healing","enabled":null}]`:  true,
		`[{"id":"response-healing","enabled":false}]`: false,
		`[]`:   false,
		`null`: false,
	} {
		resolution, err := resolve(plugins)
		if err != nil || resolution.ResponseHealing != want {
			t.Fatalf("plugins %s: healing = %v, error = %v", plugins, resolution != nil && resolution.ResponseHealing, err)
		}
		// The field is the gateway's own, so no provider body carries it.
		if _, sent := resolution.RawBody()["plugins"]; sent {
			t.Fatalf("plugins %s stayed in the request body", plugins)
		}
	}
	for plugins, param := range map[string]string{
		`{"id":"response-healing"}`: "plugins",
		`"response-healing"`:        "plugins",
		`["response-healing"]`:      "plugins",
		`[null]`:                    "plugins[0]",
		`[{"id":"web"}]`:            "plugins[0].id",
		`[{}]`:                      "plugins[0].id",
		`[{"id":7}]`:                "plugins[0].id",
		`[{"id":"response-healing","enabled":"yes"}]`:           "plugins[0].enabled",
		`[{"id":"response-healing","max_results":3}]`:           "plugins[0].max_results",
		`[{"id":"response-healing"},{"id":"response-healing"}]`: "plugins[1].id",
	} {
		_, err := resolve(plugins)
		var apiErr catalog.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != 400 || apiErr.Param != param {
			t.Fatalf("plugins %s: error = %#v, want 400 for %s", plugins, err, param)
		}
	}
}
