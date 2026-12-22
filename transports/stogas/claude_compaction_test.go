package stogas

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

const (
	claudeCompacts = `"context_management":{"edits":[{"type":"compact_20260112"}]}`
	codeWord       = `{"role":"user","content":"The code word is plum."}`
)

// Claude reads the summary of a compaction in place of every message before it, so each block that a
// client sends back reaches Claude as Claude wrote it, with its cache mark, on both APIs that return
// one. A block without a summary holds nothing for Claude, which ignores it, and what Claude refuses
// is refused in its own words. Claude on Azure does the same.
func TestCompactionBlocksReachClaude(t *testing.T) {
	catalogtest.UseFallback(t)
	for capture, deployment := range recordedClaudeHaiku("compaction-block") {
		for name, recorded := range providerCapture(t, capture) {
			t.Run(deployment+"/"+name, func(t *testing.T) {
				if recorded.Response.Status != 200 {
					var refusal struct {
						Error struct {
							Message string `json:"message"`
						} `json:"error"`
					}
					if err := json.Unmarshal(recorded.Response.Body, &refusal); err != nil {
						t.Fatal(err)
					}
					// Without its beta value Claude does not know the block at all.
					want := strings.Split(refusal.Error.Message, "Input tag 'compaction'")[0]
					request := changedRequest(t, string(recorded.Request.Body), func(body map[string]any) { body["model"] = deployment })
					if err := requestCheckError(t, "/v1/messages", request); err == nil || !strings.HasPrefix(err.Error(), want) {
						t.Fatalf("the gateway answers %v, and Claude %s", err, refusal.Error.Message)
					}
					return
				}
				hosting, notes, _, _ := claudeMessagesProviderCall(t, claudeCodeRequest{Name: name, Body: recorded.Request.Body}, deployment)
				want := claudeMCPAsTheGatewaySendsIt(t, recorded.Request.Body)
				for _, message := range want["messages"].([]any) {
					message := message.(map[string]any)
					message["content"] = slices.DeleteFunc(message["content"].([]any), func(block any) bool {
						content, ok := block.(map[string]any)["content"]
						return ok && content == nil
					})
				}
				var differences []string
				jsonDifferences("messages", want["messages"], hosting["messages"], &differences)
				if len(differences) > 0 {
					t.Errorf("Claude gets another conversation:\n%s", strings.Join(differences, "\n"))
				}
				if !strings.Contains(strings.Join(notes, " "), "compact-2026-01-12") {
					t.Errorf("Claude gets the block with %q", notes)
				}
			})
		}
	}
}

// recordedClaudeHaiku gives the deployment whose requests each hosting's capture of this name holds.
func recordedClaudeHaiku(name string) map[string]string {
	return map[string]string{"anthropic/" + name: "anthropic-claude-haiku-5-5", "azure/" + name: "azure-claude-haiku-5-5-v2"}
}

// compactedReply is a reply of Claude that starts with a compaction, as Anthropic documents it:
// the block before the rest of the reply, and a usage that lists the summary's pass apart. A
// request with a task budget gets the budget's count in encrypted_content.
func compactedReply(t *testing.T, summary any, stopReason string) providerExchange {
	t.Helper()
	recorded := exchange(t, providerCapture(t, "anthropic/compaction-block"), "a summary")
	reply := decodedJSON(t, recorded.Response.Body)
	block := map[string]any{"type": "compaction", "content": summary}
	if summary != nil {
		block["encrypted_content"] = "EqQBudget"
	}
	content := []any{block}
	if stopReason != "compaction" {
		content = append(content, reply["content"].([]any)...)
	}
	usage := reply["usage"].(map[string]any)
	usage["iterations"] = append([]any{map[string]any{
		"type": "compaction", "input_tokens": 50_000, "output_tokens": 300, "cache_read_input_tokens": 0, "cache_creation_input_tokens": 0,
	}}, usage["iterations"].([]any)...)
	reply["content"], reply["stop_reason"] = content, stopReason
	recorded.Response.Body = json.RawMessage(encodeJSON(t, reply))
	return recorded
}

// claudeStreamed is a whole reply of Claude as the stream that gives it: a compaction's summary in
// one delta, as Anthropic documents it, and each text in another.
func claudeStreamed(t *testing.T, recorded providerExchange) providerExchange {
	t.Helper()
	reply := decodedJSON(t, recorded.Response.Body)
	content, stopReason, usage := reply["content"].([]any), reply["stop_reason"], reply["usage"]
	reply["content"], reply["stop_reason"] = []any{}, nil
	events := []any{map[string]any{"type": "message_start", "message": reply}}
	for index, block := range content {
		block := block.(map[string]any)
		start, delta := map[string]any{"type": "text", "text": ""}, map[string]any{"type": "text_delta", "text": block["text"]}
		if block["type"] == "compaction" {
			start, delta = map[string]any{"type": "compaction", "content": nil}, map[string]any{"type": "compaction_delta", "content": block["content"]}
			if encrypted, ok := block["encrypted_content"]; ok {
				delta["encrypted_content"] = encrypted
			}
		}
		events = append(events,
			map[string]any{"type": "content_block_start", "index": index, "content_block": start},
			map[string]any{"type": "content_block_delta", "index": index, "delta": delta},
			map[string]any{"type": "content_block_stop", "index": index})
	}
	events = append(events,
		map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": stopReason, "stop_sequence": nil}, "usage": usage},
		map[string]any{"type": "message_stop"})
	recorded.Response.Body, recorded.Response.Events = nil, nil
	for _, event := range events {
		recorded.Response.Events = append(recorded.Response.Events, json.RawMessage(encodeJSON(t, event)))
	}
	return recorded
}

// A Responses client that sends Claude's reply back continues from the summary: Claude gets the
// block as it wrote it, whole or streamed, with what Anthropic encrypted in it.
func TestClaudesCompactionContinuesOnResponses(t *testing.T) {
	const request = `{"model":"anthropic-claude-haiku-5-5","max_output_tokens":64,` + claudeCompacts + `,"input":[` + codeWord
	whole := compactedReply(t, "The user named a code word.", "end_turn")
	for name, recorded := range map[string]providerExchange{"whole": whole, "streamed": claudeStreamed(t, whole)} {
		t.Run(name, func(t *testing.T) {
			_, ctx, state := providerBody(t, "/v1/responses", request+`]}`)
			reply, err := claudeReply(t, ctx, state, recorded)
			if err != nil || reply == nil {
				t.Fatalf("the reply is refused: %v", err)
			}
			// Core's stream reader adds the usage of a stream to its last event.
			if usage := reply.Usage; name == "whole" && (usage.InputTokens != 50_120 || usage.OutputTokens != 305) {
				t.Errorf("the reply counts %d and %d tokens, want those of the summary's pass too", usage.InputTokens, usage.OutputTokens)
			}
			returned := encodeJSON(t, reply.WithDefaults().Output)
			if !strings.Contains(returned, `"content":[{"type":"compaction","encrypted_content":"EqQBudget","summary":"The user named a code word."}]`) {
				t.Errorf("the client gets %s", returned)
			}
			next, _, _ := providerBody(t, "/v1/responses", request+`,`+strings.TrimSuffix(strings.TrimPrefix(returned, "["), "]")+`]}`)
			if got, want := encodeJSON(t, joinedClaudeTurns(decodedJSON(t, next)["messages"].([]any))),
				`[{"role":"user","content":[{"type":"text","text":"The code word is plum."}]},`+
					`{"role":"assistant","content":[{"type":"compaction","content":"The user named a code word.","encrypted_content":"EqQBudget"},{"type":"text","text":"unknown"}]}]`; !sameJSON(t, []byte(got), []byte(want)) {
				t.Errorf("Claude gets %s\nwant %s", got, want)
			}
		})
	}
}

// With pause_after_compaction a reply ends after its summary, and Claude pauses without one when it
// could write none. The reply holds nothing to send back then.
func TestClaudePausesAfterACompaction(t *testing.T) {
	const request = `{"model":"anthropic-claude-haiku-5-5","max_output_tokens":64,` +
		`"context_management":{"edits":[{"type":"compact_20260112","pause_after_compaction":true}]},"input":[` + codeWord + `]}`
	for _, summary := range []any{"The user named a code word.", nil} {
		whole := compactedReply(t, summary, "compaction")
		for name, recorded := range map[string]providerExchange{"whole": whole, "streamed": claudeStreamed(t, whole)} {
			_, ctx, state := providerBody(t, "/v1/responses", request)
			reply, err := claudeReply(t, ctx, state, recorded)
			if err != nil || reply == nil {
				t.Errorf("%s with the summary %v is refused: %v", name, summary, err)
				continue
			}
			items := 0
			if summary != nil {
				items = 1
			}
			if len(reply.Output) != items || reply.StopReason == nil || *reply.StopReason != "compaction" {
				t.Errorf("%s with the summary %v gives %s, stop reason %v", name, summary, encodeJSON(t, reply.Output), reply.StopReason)
			}
		}
	}
}

// Only a request with the edit can send a summary back, which leaves Claude alone to read it. A
// Chat Completions reply has no field for one, so that API refuses the edit.
func TestMalformedCompactionBlocksAreRefused(t *testing.T) {
	block := func(fields string) string {
		return `"input":[{"role":"assistant","content":[{"type":"compaction",` + fields + `}]},{"role":"user","content":"hi"}]`
	}
	const chat = `"messages":[{"role":"user","content":"hi"}]`
	for _, test := range []struct{ name, path, model, fields, want string }{
		{"without the edit", "/v1/responses", "anthropic-claude-haiku-5-5", block(`"summary":"S"`),
			"input[0].content[0].type compaction requires context_management with the edit compact_20260112"},
		{"without the edit on OpenAI", "/v1/responses", "provider:openai gpt-5.6-luna", block(`"summary":"S"`),
			"input[0].content[0].type compaction requires context_management with the edit compact_20260112"},
		{"on OpenAI", "/v1/responses", "provider:openai gpt-5.6-luna", claudeCompacts + "," + block(`"summary":"S"`),
			"context_management.edits is supported only for Claude"},
		{"without a summary", "/v1/responses", "anthropic-claude-haiku-5-5", claudeCompacts + "," + block(`"encrypted_content":"E"`),
			"input[0].content[0].summary must be a non-empty string"},
		{"with an empty summary", "/v1/responses", "anthropic-claude-haiku-5-5", claudeCompacts + "," + block(`"summary":""`),
			"input[0].content[0].summary must be a non-empty string"},
		{"with another member", "/v1/responses", "anthropic-claude-haiku-5-5", claudeCompacts + "," + block(`"summary":"S","text":"T"`),
			"input[0].content[0].text is not supported"},
		{"in a system message", "/v1/responses", "anthropic-claude-haiku-5-5",
			claudeCompacts + `,"input":[{"role":"system","content":[{"type":"compaction","summary":"S"}]},{"role":"user","content":"hi"}]`,
			"input[0].content[0].type compaction requires an assistant or user message"},
		{"on Chat Completions", "/v1/chat/completions", "anthropic-claude-haiku-5-5", claudeCompacts + "," + chat,
			"context_management.edits[].type compact_20260112 requires the Responses or Messages API, because a Chat Completions reply cannot return the summary to send back"},
		{"another edit on Chat Completions", "/v1/chat/completions", "anthropic-claude-haiku-5-5",
			`"context_management":{"edits":[{"type":"clear_tool_uses_20250919"}]},` + chat, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := requestCheckError(t, test.path, `{"model":"`+test.model+`",`+test.fields+`}`)
			if test.want == "" && err != nil || test.want != "" && (err == nil || err.Error() != test.want || catalog.PublicError(err).StatusCode != 400) {
				t.Fatalf("the gateway answers %v, want %q", err, test.want)
			}
		})
	}
}

// The summary is text like any other: a redaction of the request changes it before Claude reads it,
// and a redaction of the reply before the client does.
func TestRedactionsReadCompactionSummaries(t *testing.T) {
	const summary = "Nightjar is the code word."
	hidden := organizationPolicy(t, `{"plugins":{"redaction":{"literals":[{"values":["Nightjar"]}]}}}`)
	for path, body := range map[string]string{
		"/v1/responses": `"max_output_tokens":64,"input":[{"role":"assistant","content":[{"type":"compaction","summary":"` + summary + `"}]},{"role":"user","content":"hi"}]`,
		"/v1/messages":  `"max_tokens":64,"messages":[{"role":"assistant","content":[{"type":"compaction","content":"` + summary + `"}]},{"role":"user","content":"hi"}]`,
	} {
		sent, _, _ := providerBodyOf(t, catalog.RequestInput{Method: "POST", Path: path, Policy: hidden,
			Body: []byte(`{"model":"anthropic-claude-haiku-5-5",` + claudeCompacts + `,` + body + `}`)})
		if messages := string(sent["messages"]); strings.Contains(messages, "Nightjar") || !strings.Contains(messages, " is the code word.") {
			t.Errorf("%s: Claude gets %s", path, messages)
		}
	}
	reply := replyRedactionOf(t, "I am a@corp.io", restoreEmails, replacePhones)
	for _, kind := range []schemas.ResponsesStreamResponseType{schemas.ResponsesStreamResponseTypeOutputItemAdded, schemas.ResponsesStreamResponseTypeOutputItemDone} {
		event := `{"type":"` + string(kind) + `","output_index":0,"item":{"type":"message","role":"assistant","content":[{"type":"compaction","encrypted_content":"+44 20 7123 4567","summary":"<EMAIL_ADDRESS_1> is at +44 20 7123 4567"}]}}`
		var typed schemas.BifrostResponsesStreamResponse
		if err := json.Unmarshal([]byte(event), &typed); err != nil {
			t.Fatal(err)
		}
		want := strings.Replace(event, "<EMAIL_ADDRESS_1> is at +44 20 7123 4567", "a@corp.io is at <PHONE_NUMBER>", 1)
		if got, err := reply.Event(&typed, []byte(event)); err != nil || string(got) != want {
			t.Errorf("event %s = %s, %v", event, got, err)
		}
	}
}
