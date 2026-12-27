package stogas

import (
	"encoding/json"
	"maps"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// A client marks the end of a prefix to cache in Claude's format or in OpenAI's, and either mark works
// on every model that caches marked prefixes: each provider gets the marks of its own format, or
// those of the other in its own, without the lifetime, which has a price of its own. Every other model
// gets no mark. The hold prices the writes that the marks ask for.
func TestPromptCacheMarksWorkOnEveryModelThatTakesMarks(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		chat, responses = "/v1/chat/completions", "/v1/responses"
		explicit        = `"prompt_cache_options":{"mode":"explicit"},`
		control, hour   = `"cache_control":{"type":"ephemeral"}`, `"cache_control":{"type":"ephemeral","ttl":"1h"}`
		breakpoint      = `"prompt_cache_breakpoint":{"mode":"explicit"}`
		halfDay         = `"prompt_cache_breakpoint":{"mode":"explicit","ttl":"12h"}`
		tool            = `{"type":"function","function":{"name":"look_up","parameters":{"type":"object","properties":{}}}}`
	)
	text := func(marks ...string) string {
		return `{"type":"text","text":"` + "Rules." + `"` + strings.Join(append([]string{""}, marks...), ",") + `}`
	}
	// Each conversation starts with a developer message whose block carries the marks.
	conversation := func(path string, marks ...string) string {
		block := text(marks...)
		if path == chat {
			return `"messages":[{"role":"developer","content":[` + block + `]},{"role":"user","content":"hi"}]`
		}
		return `"input":[{"role":"developer","content":[` + strings.Replace(block, `"text"`, `"input_text"`, 1) + `]},{"role":"user","content":"hi"}]`
	}
	toolResult := func(path string) string {
		if path == chat {
			return `"tools":[` + tool + `],"messages":[{"role":"user","content":"hi"},{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"look_up","arguments":"{}"}}]},` +
				`{"role":"tool","tool_call_id":"call_1","content":[` + text(breakpoint) + `]}]`
		}
		return `"tools":[{"type":"function","name":"look_up","parameters":{"type":"object","properties":{}}}],"input":[{"role":"user","content":"hi"},{"type":"function_call","call_id":"call_1","name":"look_up","arguments":"{}"},` +
			`{"type":"function_call_output","call_id":"call_1","output":[` + strings.Replace(text(breakpoint), `"text"`, `"input_text"`, 1) + `]}]`
	}
	for _, tc := range []struct {
		name, provider, deployment, path, body string
		has                                    []string
		lacks                                  []string
		write                                  string // the meter of the writes that the hold prices
	}{
		{"OpenAI's mark for Claude", "anthropic", "anthropic-claude-sonnet-4-6", chat, conversation(chat, breakpoint),
			[]string{control}, []string{"prompt_cache_breakpoint"}, billing.MeterCacheWrite5mInputTokens},
		{"OpenAI's mark for Claude in Responses", "anthropic", "anthropic-claude-sonnet-4-6", responses, conversation(responses, halfDay),
			[]string{control}, []string{"prompt_cache_breakpoint", "ttl"}, billing.MeterCacheWrite5mInputTokens},
		{"OpenAI's mark for Claude on AWS", "aws", "aws-claude-fable-5-1", chat, conversation(chat, breakpoint),
			[]string{control}, []string{"prompt_cache_breakpoint"}, billing.MeterCacheWrite5mInputTokens},
		// Claude takes a mark on a tool's result, and refuses one inside it.
		{"OpenAI's mark on a tool's result for Claude", "anthropic", "anthropic-claude-sonnet-4-6", chat, toolResult(chat),
			[]string{`"type":"tool_result","tool_use_id":"call_1"`, control}, []string{"prompt_cache_breakpoint", `"text":"Rules.",` + control}, billing.MeterCacheWrite5mInputTokens},
		{"OpenAI's mark on a tool's result for Claude in Responses", "anthropic", "anthropic-claude-sonnet-4-6", responses, toolResult(responses),
			[]string{`"type":"tool_result","tool_use_id":"call_1"`, control}, []string{"prompt_cache_breakpoint", `"text":"Rules.",` + control}, billing.MeterCacheWrite5mInputTokens},
		{"Claude's mark for GPT", "openai", "openai-gpt-5.6-luna", chat, conversation(chat, control),
			[]string{breakpoint}, []string{"cache_control"}, billing.MeterCacheWriteInputTokens},
		{"Claude's mark of an hour for GPT", "openai", "openai-gpt-5.6-luna", responses, conversation(responses, hour),
			[]string{breakpoint}, []string{"cache_control", "ttl"}, billing.MeterCacheWriteInputTokens},
		{"Claude's mark for GPT on Azure", "azure", "azure-gpt-5.6-luna", responses, conversation(responses, control),
			[]string{breakpoint}, []string{"cache_control"}, billing.MeterCacheWriteInputTokens},
		{"Claude's mark for Kimi on AWS", "aws", "aws-kimi-k3", chat, conversation(chat, control),
			[]string{breakpoint}, []string{"cache_control"}, billing.MeterCacheWriteInputTokens},
		// The explicit mode writes only what a request marks, and Claude's marks count.
		{"only Claude's marks for GPT", "openai", "openai-gpt-5.6-luna", chat, explicit + conversation(chat, control),
			[]string{breakpoint, `"prompt_cache_options":{"mode":"explicit"}`}, []string{"cache_control"}, billing.MeterCacheWriteInputTokens},
		{"both formats for Claude", "anthropic", "anthropic-claude-sonnet-4-6", chat, conversation(chat, hour, breakpoint),
			[]string{hour}, []string{"prompt_cache_breakpoint"}, billing.MeterCacheWrite1hInputTokens},
		{"both formats for GPT", "openai", "openai-gpt-5.6-luna", responses, conversation(responses, hour, halfDay),
			[]string{halfDay}, []string{"cache_control"}, billing.MeterCacheWrite12hInputTokens},
		// Claude refuses a mark of an hour after one of five minutes, so its own marks go alone.
		{"formats on different blocks for Claude", "anthropic", "anthropic-claude-sonnet-4-6", chat, `"messages":[{"role":"developer","content":[` + text(breakpoint) + `]},{"role":"user","content":[` + text(hour) + `]}]`,
			[]string{hour}, []string{"prompt_cache_breakpoint", control}, billing.MeterCacheWrite1hInputTokens},
		{"a mark on a tool call for Claude", "anthropic", "anthropic-claude-sonnet-4-6", chat, `"tools":[` + tool + `],"messages":[{"role":"user","content":[` + text(breakpoint) + `]},` +
			`{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"look_up","arguments":"{}"},` + hour + `}]},{"role":"tool","tool_call_id":"call_1","content":"x"}]`,
			[]string{hour}, []string{"prompt_cache_breakpoint", control}, billing.MeterCacheWrite1hInputTokens},
		{"a mark on a call for Claude in Responses", "anthropic", "anthropic-claude-sonnet-4-6", responses, `"tools":[{"type":"function","name":"look_up","parameters":{"type":"object","properties":{}}}],"input":[{"role":"user","content":[` + strings.Replace(text(breakpoint), `"text"`, `"input_text"`, 1) + `]},` +
			`{"type":"function_call","call_id":"call_1","name":"look_up","arguments":"{}",` + hour + `},{"type":"function_call_output","call_id":"call_1","output":"x"}]`,
			[]string{hour}, []string{"prompt_cache_breakpoint", control}, billing.MeterCacheWrite1hInputTokens},
		{"formats on different blocks for GPT", "openai", "openai-gpt-5.6-luna", chat, `"messages":[{"role":"developer","content":[` + text(control) + `]},{"role":"user","content":[` + text(breakpoint) + `]}]`,
			[]string{`"content":[{"type":"text","text":"Rules."}]`, breakpoint}, []string{"cache_control"}, billing.MeterCacheWriteInputTokens},
		{"a GPT model that takes no marks", "openai", "openai-gpt-5.5-2026-04-23", chat, conversation(chat, control),
			nil, []string{"cache_control", "prompt_cache_breakpoint"}, ""},
		{"a GPT model that takes no marks in Responses", "openai", "openai-gpt-5.5-2026-04-23", responses, conversation(responses, control, breakpoint),
			nil, []string{"cache_control", "prompt_cache_breakpoint"}, ""},
		// The clients of other gateways mark a whole message.
		{"a mark on a message for GPT", "openai", "openai-gpt-5.6-luna", chat, `"messages":[{"role":"developer","content":"Rules.",` + control + `},{"role":"user","content":"hi"}]`,
			[]string{`"text":"Rules.",` + breakpoint}, []string{"cache_control"}, billing.MeterCacheWriteInputTokens},
		{"a mark on a message for Claude", "anthropic", "anthropic-claude-sonnet-4-6", chat, `"messages":[{"role":"developer","content":"Rules.",` + hour + `},{"role":"user","content":"hi"}]`,
			[]string{`"text":"Rules.",` + hour}, []string{"prompt_cache_breakpoint"}, billing.MeterCacheWrite1hInputTokens},
		{"a mark on a message beside OpenAI's for GPT", "openai", "openai-gpt-5.6-luna", chat, `"messages":[{"role":"developer","content":"Rules.",` + control + `},{"role":"user","content":[` + text(breakpoint) + `]}]`,
			[]string{breakpoint}, []string{"cache_control"}, billing.MeterCacheWriteInputTokens},
		{"a mark on a message for a model that takes no marks", "azure", "azure-deepseek-v4.1-flash-1017", chat, `"messages":[{"role":"system","content":"Rules.",` + control + `},{"role":"user","content":"hi"}]`,
			[]string{`"content":"Rules."`}, []string{"cache_control", "prompt_cache_breakpoint"}, ""},
		{"a mark on a result for a model that takes no marks", "azure", "azure-deepseek-v4.1-flash-1017", responses, `"tools":[{"type":"function","name":"look_up","parameters":{"type":"object","properties":{}}}],"input":[{"role":"user","content":"hi"},` +
			`{"type":"function_call","call_id":"call_1","name":"look_up","arguments":"{}",` + control + `},{"type":"function_call_output","call_id":"call_1","output":"x",` + control + `}]`,
			nil, []string{"cache_control", "prompt_cache_breakpoint"}, ""},
		{"Gemini", "google-cloud", "google-cloud-gemini-3.8-flash", chat, conversation(chat, control, breakpoint),
			nil, []string{"cache_control", "prompt_cache_breakpoint", "cacheControl"}, ""},
		// The explicit mode without a mark asks Gemini for no write, and Claude's mark is one.
		{"only Claude's marks for Gemini", "google-cloud", "google-cloud-gemini-3.8-flash", chat, explicit + conversation(chat, control),
			nil, []string{"cacheControl"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A policy's own caching leaves a request alone that marks something.
			state, body := underPromptCaching(t, "5m", tc.provider, tc.path, `{"model":"deployment:`+tc.deployment+`",`+tc.body+`}`)
			if state.Resolution.Deployment.ID != tc.deployment {
				t.Fatalf("resolved %s", state.Resolution.Deployment.ID)
			}
			encoded, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range tc.has {
				if strings.Count(string(encoded), want) != 1 {
					t.Errorf("%s is not once in %s", want, encoded)
				}
			}
			for _, unwanted := range tc.lacks {
				if strings.Contains(string(encoded), unwanted) {
					t.Errorf("%s is in %s", unwanted, encoded)
				}
			}
			for _, meter := range state.Hold.Meters {
				if strings.HasPrefix(meter.MeterKey, "cache_write_") && tc.write == "" && meter.MeterKey != billing.MeterCacheWriteInputTokens {
					t.Errorf("the hold prices %s", meter.MeterKey)
				}
			}
			if tc.write != "" && findMeterEstimate(state.Hold.Meters, tc.write) == nil {
				t.Errorf("the hold does not price %s: %#v", tc.write, state.Hold.Meters)
			}
		})
	}
}

// A Messages client can mark the call of a hosted tool and its result, as Anthropic takes both
// (capture anthropic/hosted-call-cache-marks). The two are one item here, so the mark of the result,
// which covers the call too, is the one that Claude gets, and the hold prices a cache write.
func TestMessagesKeepsTheMarksOfHostedCalls(t *testing.T) {
	for name, recorded := range providerCapture(t, "anthropic/hosted-call-cache-marks") {
		request := decodedJSON(t, recorded.Request.Body)
		request["model"] = "deployment:anthropic-claude-haiku-5-5"
		blocks := request["messages"].([]any)[1].(map[string]any)["content"].([]any)
		for _, marked := range []string{"both", "call", "result"} {
			call, result := maps.Clone(blocks[0].(map[string]any)), maps.Clone(blocks[1].(map[string]any))
			want := 1 // the place of the mark that Claude gets
			switch marked {
			case "call":
				delete(result, "cache_control")
			case "result":
				delete(call, "cache_control")
			}
			request["messages"].([]any)[1].(map[string]any)["content"] = []any{call, result, blocks[2]}
			body, _, state := providerBody(t, "/v1/messages", encodeJSON(t, request))
			var messages []struct{ Content []map[string]any }
			if err := json.Unmarshal(body["messages"], &messages); err != nil {
				t.Fatal(err)
			}
			got := messages[1].Content
			for index, block := range got[:2] {
				if (block["cache_control"] != nil) != (index == want) {
					t.Errorf("%s, %s marked: Claude gets %s", name, marked, encodeJSON(t, got))
				}
			}
			if len(contentCacheControls(catalog.RouteResponses, state.Resolution.RawBody())) == 0 {
				t.Errorf("%s, %s marked: the hold sees no mark", name, marked)
			}
		}
	}
}
