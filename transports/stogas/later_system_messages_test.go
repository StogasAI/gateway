package stogas

import (
	"cmp"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// conversationOutline writes a provider's conversation as one line: the role of each message with
// its text, the kind of each block without text, and a text in core's envelope as reminder(text).
func conversationOutline(t *testing.T, body map[string]json.RawMessage) string {
	t.Helper()
	type block struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	var outline []string
	for _, name := range []string{"system", "systemInstruction", "messages", "contents", "input"} {
		raw, ok := body[name]
		if !ok || string(raw) == "null" {
			continue
		}
		if raw[0] != '[' || name == "system" {
			raw = json.RawMessage(`[{"role":"instructions","content":` + string(raw) + `}]`)
			if name == "systemInstruction" {
				raw = json.RawMessage(strings.Replace(strings.TrimSuffix(string(raw), "}]")+"]", `"content":{`, "", 1))
			}
		}
		var messages []struct {
			Type    string          `json:"type"`
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
			Parts   []block         `json:"parts"`
		}
		if err := json.Unmarshal(raw, &messages); err != nil {
			t.Fatalf("%s: %v: %s", name, err, raw)
		}
		for _, message := range messages {
			blocks := message.Parts
			if len(message.Content) > 0 && message.Content[0] == '"' {
				blocks = []block{{}}
				_ = json.Unmarshal(message.Content, &blocks[0].Text)
			} else if len(message.Content) > 0 {
				_ = json.Unmarshal(message.Content, &blocks)
			}
			role := message.Role
			if role == "" {
				role = message.Type
			}
			var texts []string
			for _, part := range blocks {
				text, reminder := strings.CutPrefix(part.Text, "<system-reminder>\n")
				switch {
				case reminder:
					text = "reminder(" + strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(text), "</system-reminder>")) + ")"
				case text == "":
					text = "<" + part.Type + ">"
				}
				texts = append(texts, text)
			}
			outline = append(outline, role+": "+strings.Join(texts, " + "))
		}
	}
	return strings.Join(outline, " | ")
}

// A system or developer message after the conversation starts keeps its place on every model. Claude
// and the models in OpenAI's format get it with its role where they take one there. An older Claude
// model, Claude in a place where Anthropic takes none, and Gemini get it as a user message in an
// envelope, as Claude Code and core send one: in the system prompt it would change the start of
// the prompt, which the provider has cached. Gemini follows it there (capture
// google-cloud/generate-content-later-system-message).
func TestLaterSystemMessagesKeepTheirPlace(t *testing.T) {
	const (
		chatFirst, chatPolicy = `{"role":"user","content":"first"}`, `{"role":"system","content":"new policy"}`
		chatAnswer, chatNext  = `{"role":"assistant","content":"answer"}`, `{"role":"user","content":"continue"}`
		answerItem            = `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"answer","annotations":[],"logprobs":[]}]}`
		chatTool              = `"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}],`
		responsesTool         = `"tools":[{"type":"function","name":"lookup","parameters":{"type":"object"}}],`
	)
	chat := func(messages ...string) string { return `"messages":[` + strings.Join(messages, ",") + `]` }
	input := func(items ...string) string { return `"input":[` + strings.Join(items, ",") + `]` }
	const inPlace = "user: first | system: new policy | assistant: answer | user: continue"
	const reminder = "user: first | user: reminder(new policy) | assistant: answer | user: continue"
	newer := []string{
		"anthropic-claude-opus-4-8", "azure-claude-opus-4-8-v1-anthropic-hosted", "aws-claude-fable-5-1", "aws-claude-fable-5-1-anthropic-hosted",
		"google-cloud-claude-fable-5-1", "google-cloud-claude-fable-5-1-anthropic-hosted",
	}
	older := []string{"anthropic-claude-sonnet-4-6", "anthropic-claude-sonnet-5"}
	for _, test := range []struct {
		name, path  string
		deployments []string
		body, want  string
	}{
		{"before the assistant", "/v1/chat/completions", newer, chat(chatFirst, chatPolicy, chatAnswer, chatNext), inPlace},
		{"before the assistant", "/v1/responses", newer, input(chatFirst, chatPolicy, answerItem, chatNext), inPlace},
		{"on an older model", "/v1/chat/completions", older, chat(chatFirst, chatPolicy, chatAnswer, chatNext), reminder},
		{"on an older model", "/v1/responses", older, input(chatFirst, chatPolicy, answerItem, chatNext), reminder},
		{"beside the system prompt", "/v1/chat/completions", older, chat(`{"role":"developer","content":"Be brief."}`, chatFirst, chatPolicy, chatAnswer, chatNext),
			"instructions: Be brief. | " + reminder},
		{"beside the system prompt", "/v1/responses", older, `"instructions":"Be brief.",` + input(chatFirst, chatPolicy, answerItem, chatNext),
			"instructions: Be brief. | " + reminder},
		{"before the user", "/v1/chat/completions", newer[:1], chat(chatFirst, chatPolicy, chatNext), "user: first | user: reminder(new policy) | user: continue"},
		{"before the user", "/v1/responses", newer[:1], input(chatFirst, chatPolicy, chatNext), "user: first | user: reminder(new policy) | user: continue"},
		{"after the assistant", "/v1/chat/completions", newer[:1], chat(chatFirst, chatAnswer, chatPolicy), "user: first | assistant: answer | user: reminder(new policy)"},
		{"after the assistant", "/v1/responses", newer[:1], input(chatFirst, answerItem, chatPolicy), "user: first | assistant: answer | user: reminder(new policy)"},
		{"two after tool results", "/v1/chat/completions", newer[:1], chatTool + chat(chatFirst, `{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"lookup","arguments":"{}"}}]}`,
			`{"role":"tool","tool_call_id":"call_1","content":"done"}`, chatPolicy, `{"role":"developer","content":"more"}`, chatAnswer, chatNext),
			"user: first | assistant: <tool_use> | user: <tool_result> | system: new policy | system: more | assistant: answer | user: continue"},
		{"before a tool call", "/v1/responses", newer[:1], responsesTool + input(chatFirst, chatPolicy, `{"type":"function_call","call_id":"call_1","name":"lookup","arguments":"{}"}`,
			`{"type":"function_call_output","call_id":"call_1","output":"done"}`),
			"user: first | system: new policy | assistant: <tool_use> | user: <tool_result>"},
		{"after a search that ends Claude's turn", "/v1/responses", newer[:1], input(chatFirst, claudeSearchCall, chatPolicy),
			"user: first | assistant: <server_tool_use> + <web_search_tool_result> | system: new policy"},
		{"after a search that Claude never gets", "/v1/responses", newer[:1], input(chatFirst, answerItem, openAISearchCall, chatPolicy),
			"user: first | assistant: answer | user: reminder(new policy)"},
		{"on Gemini", "/v1/chat/completions", []string{"google-cloud-gemini-3.8-flash"}, chat(`{"role":"system","content":"Be brief."}`, chatFirst, chatPolicy, chatAnswer, chatNext),
			"instructions: Be brief. | user: first | user: reminder(new policy) | model: answer | user: continue"},
		{"on Gemini", "/v1/responses", []string{"google-cloud-gemini-3.8-flash"}, `"instructions":"Be brief.",` + input(chatFirst, chatPolicy, answerItem, chatNext),
			"instructions: Be brief. | user: first | user: reminder(new policy) | model: answer | user: continue"},
		{"on OpenAI", "/v1/chat/completions", []string{"provider:openai gpt-5.5"}, chat(chatFirst, chatPolicy, chatAnswer, chatNext), inPlace},
		{"on OpenAI", "/v1/responses", []string{"provider:openai gpt-5.5"}, input(chatFirst, chatPolicy, answerItem, chatNext), inPlace},
	} {
		for _, deployment := range test.deployments {
			t.Run(test.name+test.path+" "+deployment, func(t *testing.T) {
				body, _, _ := providerBody(t, test.path, `{"model":"`+deployment+`",`+test.body+`}`)
				if got := conversationOutline(t, body); got != test.want {
					t.Errorf("sent %s\nwant %s", got, test.want)
				}
			})
		}
	}
}

// The text blocks of a later system message each get the envelope and keep a prompt cache mark, and
// a model that drops the whitespace at the end of a user turn gets the text before the envelope
// without it, so that the cached prefix stays the same whatever follows.
func TestLaterSystemMessageKeepsItsCacheMark(t *testing.T) {
	body, _, _ := providerBody(t, "/v1/chat/completions", `{"model":"anthropic-claude-sonnet-5","messages":[{"role":"user","content":"first \n"},`+
		`{"role":"developer","content":[{"type":"text","text":"one"},{"type":"text","text":"two","cache_control":{"type":"ephemeral","ttl":"1h"}}]},{"role":"user","content":"continue"}]}`)
	const want = `[{"role":"user","content":[{"type":"text","text":"first"}]},{"role":"user","content":[{"type":"text","text":"<system-reminder>\none\n</system-reminder>"},` +
		`{"type":"text","text":"<system-reminder>\ntwo\n</system-reminder>","cache_control":{"type":"ephemeral","ttl":"1h"}}]},{"role":"user","content":[{"type":"text","text":"continue"}]}]`
	if !sameJSON(t, body["messages"], []byte(want)) {
		t.Errorf("sent %s", body["messages"])
	}
}

// The Messages route passes a later system message on where Anthropic takes one, and refuses it on
// an older model as Anthropic does (capture anthropic/system-message-placement), so that a client
// such as Claude Code handles the refusal as it does there.
func TestMessagesKeepsLaterSystemMessages(t *testing.T) {
	const messages = `"max_tokens":64,"messages":[{"role":"user","content":"first"},{"role":"system","content":"new policy"}]`
	body, _, _ := providerBody(t, "/v1/messages", `{"model":"anthropic-claude-opus-4-8",`+messages+`}`)
	if got := conversationOutline(t, body); got != "user: first | system: new policy" {
		t.Errorf("sent %s", got)
	}
	var older struct{ Error struct{ Message string } }
	refused := exchange(t, providerCapture(t, "anthropic/system-message-placement"), "on an older model")
	if err := json.Unmarshal(refused.Response.Body, &older); err != nil || older.Error.Message == "" {
		t.Fatalf("Anthropic answered %s: %v", refused.Response.Body, err)
	}
	for _, model := range []string{"anthropic-claude-haiku-4-5", "anthropic-claude-sonnet-5"} {
		if err := requestCheckError(t, "/v1/messages", `{"model":"`+model+`",`+messages+`}`); err == nil || err.Error() != older.Error.Message {
			t.Errorf("%s: %v, want %q", model, err, older.Error.Message)
		}
	}
}

// A system message of a Messages request can set the effort of the turns after it. A deployment
// that takes one gets it, as the nearest effort that it has, and any other gets the effort that is
// in effect for the reply as the effort of the request, so the reply reasons as the client asked. The
// request record names the effort in effect.
func TestMessagesEffortOfOneMessage(t *testing.T) {
	const messages = `"max_tokens":4096,"messages":[{"role":"user","content":"first"},{"role":"system","content":[],"output_config":{"effort":"%"}},` +
		`{"role":"assistant","content":"answer"},{"role":"user","content":"continue"}]`
	for _, test := range []struct{ deployment, fields, effort, message, request string }{
		{"anthropic-claude-opus-5-5", ``, "low", "low", ""},
		{"anthropic-claude-opus-5-5", `"output_config":{"effort":"high"},`, "low", "low", "high"},
		{"aws-claude-fable-5-1", ``, "low", "low", ""},
		{"aws-claude-haiku-5-5", ``, "low", "", "low"},
		{"anthropic-claude-fable-5", `"output_config":{"effort":"high"},`, "low", "", "low"},
		{"anthropic-claude-sonnet-4-6", ``, "xhigh", "", "high"},
	} {
		body, _, state := providerBody(t, "/v1/messages", `{"model":"`+test.deployment+`",`+test.fields+strings.Replace(messages, "%", test.effort, 1)+`}`)
		if recorded := state.RequestSettings.ReasoningEffort; recorded != cmp.Or(test.message, test.request) {
			t.Errorf("%s: the record names the effort %q instead of the one in effect", test.deployment, recorded)
		}
		var sent struct {
			OutputConfig struct {
				Effort string `json:"effort"`
			} `json:"output_config"`
			Messages []struct {
				Role         string `json:"role"`
				OutputConfig struct {
					Effort string `json:"effort"`
				} `json:"output_config"`
			} `json:"messages"`
		}
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(encoded, &sent); err != nil {
			t.Fatal(err)
		}
		message, systems := "", 0
		for _, each := range sent.Messages {
			if each.Role == "system" {
				message, systems = each.OutputConfig.Effort, systems+1
			}
		}
		if message != test.message || sent.OutputConfig.Effort != test.request || (test.message == "") != (systems == 0) {
			t.Errorf("%s %q: the message sets %q and the request %q, want %q and %q: %s", test.deployment, test.effort, message, sent.OutputConfig.Effort, test.message, test.request, encoded)
		}
	}
	if err := requestCheckError(t, "/v1/messages", `{"model":"anthropic-claude-opus-5-5",`+strings.Replace(messages, "%", "ultra", 1)+`}`); err == nil {
		t.Error("the route took an effort that no model has")
	}
}

// A Claude model that this build does not know gets the request that the newest known one gets: the
// catalog can list it before the gateway is built again.
func TestUnknownClaudeModelGetsTheNewestForm(t *testing.T) {
	newest := resolveModelCapabilities(catalog.ProviderAWS, "claude-opus-5-5")
	for _, model := range []string{"claude-opus-5-6", "claude-sonnet-5-6", "claude-opus-6", "claude-sonnet-6-1", "claude-haiku-7", "claude-saga-1"} {
		if resolveModelCapabilities(schemas.Anthropic, model) != newest {
			t.Errorf("%s has another record than the newest known model", model)
		}
	}
	for model, budget := range map[string]bool{"claude-opus-9": false, "claude-opus-4-6": false, "claude-haiku-4-5": true} {
		ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
		request := &schemas.BifrostChatRequest{Provider: schemas.Anthropic, Model: model, Input: []schemas.ChatMessage{{Role: schemas.ChatMessageRoleUser, Content: &schemas.ChatMessageContent{ContentStr: schemas.Ptr("hi")}}},
			Params: &schemas.ChatParameters{MaxCompletionTokens: schemas.Ptr(8192), Reasoning: &schemas.ChatReasoning{Effort: schemas.Ptr("high")}}}
		body, bifrostErr := chatProviderBody(ctx, request, false, catalog.Deployment{})
		if bifrostErr != nil {
			t.Fatal(bifrostErr.Error)
		}
		if got := strings.Contains(string(body), `"budget_tokens"`); got != budget || got == strings.Contains(string(body), `"effort":"high"`) {
			t.Errorf("%s: sent %s", model, body)
		}
	}
}

// An effort of a Messages request reaches the deployment as the nearest that it has, whether the
// request thinks, leaves thinking to the model or turns it off.
func TestMessagesEffortIsTheDeploymentsNearest(t *testing.T) {
	const adaptive, off, betweenTools = `{"type":"adaptive"}`, `{"type":"disabled"}`, `{"type":"between_tools"}`
	for _, test := range []struct{ deployment, asked, effort, thinking, want string }{
		{"anthropic-claude-sonnet-4-6", ``, "xhigh", ``, "high"},
		{"anthropic-claude-sonnet-4-6", adaptive, "xhigh", adaptive, "high"},
		{"anthropic-claude-sonnet-4-6", off, "xhigh", off, "high"},
		{"anthropic-claude-opus-5-5", ``, "xhigh", ``, "xhigh"},
		// The model always thinks, so off is its lowest effort.
		{"anthropic-claude-opus-5-5", off, "xhigh", adaptive, "low"},
		// The model takes an effort above high only while it thinks.
		{"anthropic-claude-haiku-5-5", off, "max", off, "high"},
		{"anthropic-claude-haiku-5-5", off, "low", off, "low"},
		{"anthropic-claude-haiku-5-5", adaptive, "max", adaptive, "max"},
		// Another model's name for off is off here too.
		{"anthropic-claude-haiku-5-5", betweenTools, "max", off, "high"},
		{"anthropic-claude-opus-5-5", betweenTools, "xhigh", adaptive, "low"},
	} {
		request := `{"model":"` + test.deployment + `","output_config":{"effort":"` + test.effort + `"},"max_tokens":4096,"messages":[{"role":"user","content":"first"}]`
		if test.asked != "" {
			request += `,"thinking":` + test.asked
		}
		body, _, _ := providerBody(t, "/v1/messages", request+`}`)
		if thinking, effort := string(body["thinking"]), string(body["output_config"]); thinking != test.thinking || effort != `{"effort":"`+test.want+`"}` {
			t.Errorf("%s with %s and %s: Claude gets thinking %s and %s, want %s and %s", test.deployment, test.asked, test.effort, thinking, effort, test.thinking, test.want)
		}
	}
}
