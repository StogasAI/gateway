package stogas

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// underPromptCaching resolves a request under a policy that sets the prompt caching mode, holds it
// and returns the body that its provider gets.
func underPromptCaching(t *testing.T, mode, provider, path, body string) (*State, map[string]json.RawMessage) {
	t.Helper()
	config := organizationPolicy(t, `{"plugins":{"promptCaching":"`+mode+`"}}`)
	resolution, err := catalog.ResolveRequest(catalog.RequestInput{
		AvailableCredentials: map[string][]int{provider: {0}},
		Method:               "POST",
		Path:                 path,
		Body:                 []byte(body),
		Policy:               config,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Gemini bills its writes from January 12, 2027. A price in place of a missing one has every hold
	// show whether the request can write.
	pricing := clonePricing(resolution.Deployment.Pricing)
	if len(pricing[billing.MeterCacheWriteInputTokens]) == 0 && len(pricing[billing.MeterCacheWrite5mInputTokens]) == 0 {
		pricing[billing.MeterCacheWriteInputTokens] = map[string]string{billing.RatePerMillionTokens: "1000"}
	}
	resolution.Deployment.Pricing = pricing
	state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
	for _, step := range []func(*State) error{ValidateRequest, state.Adapter.SanitizeRequest, state.Adapter.EstimateHold} {
		if err := step(state); err != nil {
			t.Fatal(err)
		}
	}
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolution.WireRequestType())
	request, err := resolution.ToBifrost(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := PrepareProviderRequest(ctx, state, request); err != nil {
		t.Fatal(err)
	}
	var sent map[string]json.RawMessage
	if err := json.Unmarshal(preparedProviderBody(t, ctx), &sent); err != nil {
		t.Fatal(err)
	}
	return state, sent
}

// A policy's 12 hours reach an OpenAI Responses deployment that writes them, as the lifetime of
// a request that sets nothing about caching. The hold prices the writes and the request log
// names the lifetime. A request's own options or breakpoint decide alone, and Chat Completions,
// which refuses the lifetime, keeps the provider's default.
func TestPolicyLongPromptCacheReachesOpenAIResponses(t *testing.T) {
	const (
		chat      = `"messages":[{"role":"user","content":"hi"}],"max_completion_tokens":16`
		responses = `"input":"hi","max_output_tokens":16`
		marked    = `"input":[{"role":"user","content":[{"type":"input_text","text":"hi","prompt_cache_breakpoint":{"mode":"explicit"}}]}],"max_output_tokens":16`
	)
	for _, tc := range []struct {
		name, mode, path, body string
		options, want          string
	}{
		{name: "12 hours", mode: "12h", path: "/v1/responses", body: responses, options: `{"ttl":"12h"}`, want: "12h"},
		{name: "an hour keeps the provider's default", mode: "1h", path: "/v1/responses", body: responses},
		{name: "the request's own options", mode: "12h", path: "/v1/responses", body: responses + `,"prompt_cache_options":{"ttl":"30m"}`, options: `{"ttl":"30m"}`},
		{name: "the request's own breakpoint", mode: "12h", path: "/v1/responses", body: marked},
		{name: "Chat Completions", mode: "12h", path: "/v1/chat/completions", body: chat},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state, sent := underPromptCaching(t, tc.mode, "openai", tc.path, `{"model":"deployment:openai-gpt-5.6-luna",`+tc.body+`}`)
			if held := findMeterEstimate(state.Hold.Meters, billing.MeterCacheWrite12hInputTokens) != nil; held != (tc.want == "12h") {
				t.Errorf("hold prices 12-hour writes = %v: %#v", held, state.Hold.Meters)
			}
			if got := string(sent["prompt_cache_options"]); got != tc.options {
				t.Errorf("provider got prompt_cache_options %s, want %s", got, tc.options)
			}
			if got := state.RequestSettings.PromptCaching; got != tc.want {
				t.Errorf("request settings name %q, want %q", got, tc.want)
			}
		})
	}
}

// OpenAI alone says why a request missed the prompt cache of an earlier reply (captures openai/prompt-cache-diagnostics
// and azure/prompt-cache-diagnostics). It refuses the ID of another provider's reply, which a client sends when its
// conversation moves between models, so that request goes without the question, as on every other provider, and says so.
func TestAPromptCacheComparisonReachesOnlyOpenAI(t *testing.T) {
	const ask = `"input":"hi","max_output_tokens":16,"prompt_cache_options":`
	for _, tc := range []struct{ name, mode, provider, model, options, want string }{
		{"OpenAI", "off", "openai", "openai-gpt-5.6-luna", `{"comparison_response_id":"resp_1"}`, `{"comparison_response_id":"resp_1"}`},
		{"a policy's 12 hours", "12h", "openai", "openai-gpt-5.6-luna", `{"comparison_response_id":"resp_1"}`, `{"comparison_response_id":"resp_1","ttl":"12h"}`},
		{"a reply of Claude's", "off", "openai", "openai-gpt-5.6-luna", `{"comparison_response_id":"msg_1"}`, ""},
		{"a reply of Claude's beside a lifetime", "off", "openai", "openai-gpt-5.6-luna", `{"ttl":"12h","comparison_response_id":"msg_1"}`, `{"ttl":"12h"}`},
		{"Azure", "off", "azure", "azure-gpt-5.6-luna", `{"mode":"explicit","comparison_response_id":"resp_1"}`, `{"mode":"explicit"}`},
		{"Claude", "off", "anthropic", "anthropic-claude-sonnet-4-6", `{"comparison_response_id":"resp_1"}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state, sent := underPromptCaching(t, tc.mode, tc.provider, "/v1/responses", `{"model":"deployment:`+tc.model+`",`+ask+tc.options+`}`)
			if got := string(sent["prompt_cache_options"]); got != tc.want {
				t.Errorf("provider got prompt_cache_options %s, want %s", got, tc.want)
			}
			dropped := slices.Contains(state.Resolution.DroppedSettings(), "prompt_cache_options")
			if kept := strings.Contains(tc.want, "comparison_response_id"); dropped == kept {
				t.Errorf("the reply names the comparison as left out = %t", dropped)
			}
		})
	}
}

// A policy's off adds nothing to a request, so each provider caches what it caches by itself, and the
// hold prices those writes. A request turns them off, in OpenAI's words on every provider that has a
// switch.
func TestOnlyARequestTurnsCacheWritesOff(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		chat, responses = "/v1/chat/completions", "/v1/responses"
		messages        = `"messages":[{"role":"user","content":"hi"}],"max_completion_tokens":16`
		input           = `"input":"hi","max_output_tokens":16`
		explicit        = `{"mode":"explicit"}`
	)
	for _, tc := range []struct{ name, provider, model, path, body, field, off string }{
		{"OpenAI", "openai", "openai-gpt-5.6-luna", responses, input, "prompt_cache_options", explicit},
		{"Azure", "azure", "azure-gpt-5.6-luna", chat, messages, "prompt_cache_options", explicit},
		{"Kimi on AWS", "aws", "aws-kimi-k3", chat, messages, "prompt_cache_options", explicit},
		{"Gemini", "google-cloud", "google-cloud-gemini-3.8-flash", chat, messages, "cacheControl", `{"mode":"OFF"}`},
		{"Gemini through Responses", "google-cloud", "google-cloud-gemini-3.8-flash", responses, input, "cacheControl", `{"mode":"OFF"}`},
	} {
		for _, asks := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, asked: %t", tc.name, asks), func(t *testing.T) {
				body, want := tc.body, ""
				if asks {
					body, want = body+`,"prompt_cache_options":`+explicit, tc.off
				}
				state, sent := underPromptCaching(t, "off", tc.provider, tc.path, `{"model":"deployment:`+tc.model+`",`+body+`}`)
				if state.Resolution.Deployment.ID != tc.model {
					t.Fatalf("resolved %s", state.Resolution.Deployment.ID)
				}
				if got := string(sent[tc.field]); got != want {
					t.Errorf("provider got %s %s, want %s", tc.field, got, want)
				}
				if got := state.RequestSettings.PromptCaching; got != "" {
					t.Errorf("request settings name %q", got)
				}
				// Gemini's hold prices the input at its highest rate, whether a request writes or not.
				writes := slices.ContainsFunc(state.Hold.Meters, func(meter billing.MeterEstimate) bool {
					return strings.HasPrefix(meter.MeterKey, "cache_write_")
				})
				if tc.provider != "google-cloud" && writes == asks {
					t.Errorf("hold prices cache writes = %t: %#v", writes, state.Hold.Meters)
				}
			})
		}
	}
}

// What a client says about caching decides on every deployment, also on one that has no control for
// it, so the gateway neither marks a request that asks for no write nor keeps a cache longer than a
// request that names its own marks. Options for OpenAI's automatic cache ask Claude for nothing that
// it has, so the policy's marks give the request a cache there.
func TestARequestsOwnCachingDecidesOnEveryDeployment(t *testing.T) {
	const (
		claude, gpt = "deployment:anthropic-claude-sonnet-4-6", "deployment:openai-gpt-5.6-luna"
		messages    = `"messages":[{"role":"user","content":"hi"}],"max_completion_tokens":16`
		marked      = `"input":[{"role":"user","content":[{"type":"input_text","text":"hi","cache_control":{"type":"ephemeral"}}]}],"max_output_tokens":16`
	)
	for _, tc := range []struct{ name, mode, provider, model, path, body, want string }{
		{"no write, for Claude", "5m", "anthropic", claude, "/v1/chat/completions", messages + `,"prompt_cache_options":{"mode":"explicit"}`, ""},
		{"no write in Responses, for Claude", "1h", "anthropic", claude, "/v1/responses", `"input":"hi","max_output_tokens":16,"prompt_cache_options":{"mode":"explicit"}`, ""},
		{"a lifetime of OpenAI's automatic cache, for Claude", "5m", "anthropic", claude, "/v1/chat/completions", messages + `,"prompt_cache_options":{"ttl":"12h"}`, "5m"},
		{"the automatic cache by name, for Claude", "5m", "anthropic", claude, "/v1/chat/completions", messages + `,"prompt_cache_options":{"mode":"implicit"}`, "5m"},
		{"Claude's automatic cache, for GPT", "12h", "openai", gpt, "/v1/responses", `"input":"hi","max_output_tokens":16,"cache_control":{"type":"ephemeral"}`, ""},
		{"Claude's mark on a block, for GPT", "12h", "openai", gpt, "/v1/responses", marked, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state, sent := underPromptCaching(t, tc.mode, tc.provider, tc.path, `{"model":"`+tc.model+`",`+tc.body+`}`)
			if got := state.RequestSettings.PromptCaching; got != tc.want {
				t.Errorf("request settings name %q, want %q", got, tc.want)
			}
			if _, marks := sent["cache_control"]; marks != (tc.want == "5m") {
				t.Errorf("Claude's automatic cache is on = %t: %v", marks, sent)
			}
			if options := string(sent["prompt_cache_options"]); options != "" {
				t.Errorf("provider got prompt_cache_options %s", options)
			}
		})
	}
}

// Claude takes a mark on every block of a conversation, on a system block and on a tool, and a
// client marks the last block of a turn, whatever it is. Each mark reaches the hosting in its place
// and is the only one, because the request then decides alone.
func TestMessagesMarksReachClaudeAlone(t *testing.T) {
	const (
		mark   = `"cache_control":{"type":"ephemeral"}`
		png    = `{"type":"base64","media_type":"image/png","data":"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="}`
		lookUp = `"tools":[{"name":"look_up","input_schema":{"type":"object","properties":{}}}]`
	)
	called := func(callMark, resultMark string) string {
		return lookUp + `,"messages":[{"role":"user","content":"Hi."},` +
			`{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"look_up","input":{}` + callMark + `}]},` +
			`{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"ok"` + resultMark + `}]}]`
	}
	for _, tc := range []struct{ name, body, place string }{
		{"the request", `"messages":[{"role":"user","content":"Hi."}],` + mark, "cache_control"},
		{"a system block", `"system":[{"type":"text","text":"One.",` + mark + `}],"messages":[{"role":"user","content":"Hi."}]`, "system.0.cache_control"},
		{"a tool", `"tools":[{"name":"look_up","input_schema":{"type":"object","properties":{}},` + mark + `}],"messages":[{"role":"user","content":"Hi."}]`, "tools.0.cache_control"},
		{"text", `"messages":[{"role":"user","content":[{"type":"text","text":"Hi.",` + mark + `}]}]`, "messages.0.content.0.cache_control"},
		{"text of a reply", `"messages":[{"role":"user","content":"Hi."},{"role":"assistant","content":[{"type":"text","text":"Yes.",` + mark + `}]},{"role":"user","content":"Go on."}]`, "messages.1.content.0.cache_control"},
		{"an image", `"messages":[{"role":"user","content":[{"type":"image","source":` + png + `,` + mark + `}]}]`, "messages.0.content.0.cache_control"},
		{"a document", `"messages":[{"role":"user","content":[{"type":"document","source":{"type":"text","media_type":"text/plain","data":"Hi."},` + mark + `}]}]`, "messages.0.content.0.cache_control"},
		{"a tool call", called(`,`+mark, ""), "messages.1.content.0.cache_control"},
		{"a tool result", called("", `,`+mark), "messages.2.content.0.cache_control"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state, sent := underPromptCaching(t, "5m", "anthropic", "/v1/messages", `{"model":"deployment:anthropic-claude-sonnet-4-6","max_tokens":16,`+tc.body+`}`)
			body, err := json.Marshal(sent)
			if err != nil {
				t.Fatal(err)
			}
			if got := providerutils.GetJSONField(body, tc.place+".type").String(); got != "ephemeral" {
				t.Errorf("no mark at %s: %s", tc.place, body)
			}
			if got := strings.Count(string(body), `"cache_control"`); got != 1 || state.RequestSettings.PromptCaching != "" {
				t.Errorf("the hosting got %d marks, and the request settings name %q: %s", got, state.RequestSettings.PromptCaching, body)
			}
		})
	}
}

// A policy's caching adds marks only to a request that holds none, so it never takes a request
// past the four marks that Claude allows: a request that already holds four reaches the hosting
// with those four and nothing else, and the gateway counts no marks itself.
func TestPolicyPromptCachingLeavesARequestWithItsOwnMarks(t *testing.T) {
	const model = "anthropic-claude-sonnet-4-6"
	const mark = `"cache_control":{"type":"ephemeral"}`
	marked := `"system":[{"type":"text","text":"One.",` + mark + `},{"type":"text","text":"Two.",` + mark + `}],` +
		`"messages":[{"role":"user","content":[{"type":"text","text":"Hi.",` + mark + `},{"type":"text","text":"Go on.",` + mark + `}]}]`
	for _, tc := range []struct {
		name, body string
		marks      int
		lifetime   string
	}{
		{"a request without marks", `"system":"Be brief.","messages":[{"role":"user","content":"Hi."}]`, 2, "1h"},
		{"a request with four marks", marked, 4, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := organizationPolicy(t, `{"plugins":{"promptCaching":"12h"}}`)
			body := `{"model":"deployment:` + model + `","max_tokens":16,` + tc.body + `}`
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/messages", Body: []byte(body), Policy: config})
			if err != nil || resolution.Deployment.ID != model {
				t.Fatalf("resolved %#v, %v", resolution, err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := ValidateRequest(state); err != nil {
				t.Fatal(err)
			}
			if err := state.Adapter.SanitizeRequest(state); err != nil {
				t.Fatal(err)
			}
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, resolution.WireRequestType())
			request, err := resolution.ToBifrost(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := PrepareProviderRequest(ctx, state, request); err != nil {
				t.Fatal(err)
			}
			sent := string(preparedProviderBody(t, ctx))
			if got := strings.Count(sent, `"cache_control"`); got != tc.marks {
				t.Fatalf("the hosting got %d marks, want %d: %s", got, tc.marks, sent)
			}
			hourMarks := 0
			if tc.lifetime == "1h" {
				hourMarks = tc.marks
			}
			if got := strings.Count(sent, `"ttl":"1h"`); got != hourMarks {
				t.Fatalf("the hosting got %d one-hour marks, want %d: %s", got, hourMarks, sent)
			}
			if got := state.RequestSettings.PromptCaching; got != tc.lifetime {
				t.Fatalf("request settings name %q, want %q", got, tc.lifetime)
			}
		})
	}
}

func TestMarkAnthropicPromptCache(t *testing.T) {
	const fiveMinutes, anHour = `{"type":"ephemeral"}`, `{"type":"ephemeral","ttl":"1h"}`
	tool := func(name string) string {
		return `{"name":"` + name + `","input_schema":{"type":"object","properties":{"cache_control":{"type":"string"}}}}`
	}
	for _, tc := range []struct {
		name, lifetime, body, want string
	}{
		{
			"a system prompt as text becomes a marked block",
			"5m",
			`{"system":"Be brief.","messages":[{"role":"user","content":"Hi"}]}`,
			`{"system":[{"cache_control":` + fiveMinutes + `,"text":"Be brief.","type":"text"}],"messages":[{"role":"user","content":"Hi"}],"cache_control":` + fiveMinutes + `}`,
		},
		{
			"the last system block with text",
			"1h",
			`{"system":[{"type":"text","text":"One."},{"type":"text","text":"Two."},{"type":"text","text":""}],"tools":[` + tool("a") + `],"messages":[]}`,
			`{"system":[{"type":"text","text":"One."},{"type":"text","text":"Two.","cache_control":` + anHour + `},{"type":"text","text":""}],"tools":[` + tool("a") + `],"messages":[],"cache_control":` + anHour + `}`,
		},
		{
			"the last tool without a system prompt",
			"5m",
			`{"tools":[` + tool("a") + `,` + tool("b") + `],"messages":[]}`,
			`{"tools":[` + tool("a") + `,{"name":"b","input_schema":{"type":"object","properties":{"cache_control":{"type":"string"}}},"cache_control":` + fiveMinutes + `}],"messages":[],"cache_control":` + fiveMinutes + `}`,
		},
		{
			"the last tool that is not deferred",
			"5m",
			`{"tools":[{"type":"tool_search_tool_regex_20251119","name":"tool_search_tool_regex"},{"name":"a","defer_loading":true},` +
				`{"type":"mcp_toolset","mcp_server_name":"x","default_config":{"defer_loading":true}},` +
				`{"type":"mcp_toolset","mcp_server_name":"y","configs":{"b":{"enabled":true},"c":{"defer_loading":true}}}],"messages":[]}`,
			`{"tools":[{"type":"tool_search_tool_regex_20251119","name":"tool_search_tool_regex","cache_control":` + fiveMinutes + `},{"name":"a","defer_loading":true},` +
				`{"type":"mcp_toolset","mcp_server_name":"x","default_config":{"defer_loading":true}},` +
				`{"type":"mcp_toolset","mcp_server_name":"y","configs":{"b":{"enabled":true},"c":{"defer_loading":true}}}],"messages":[],"cache_control":` + fiveMinutes + `}`,
		},
		{
			"no tool where all are deferred",
			"5m",
			`{"tools":[{"name":"a","defer_loading":true}],"messages":[]}`,
			`{"tools":[{"name":"a","defer_loading":true}],"messages":[],"cache_control":` + fiveMinutes + `}`,
		},
		{
			"the last tool after an empty system prompt",
			"5m",
			`{"system":"","tools":[` + tool("a") + `],"messages":[]}`,
			`{"system":"","tools":[{"name":"a","input_schema":{"type":"object","properties":{"cache_control":{"type":"string"}}},"cache_control":` + fiveMinutes + `}],"messages":[],"cache_control":` + fiveMinutes + `}`,
		},
		{
			"only the conversation without a system prompt or tools",
			"1h",
			`{"messages":[{"role":"user","content":"Hi"}]}`,
			`{"messages":[{"role":"user","content":"Hi"}],"cache_control":` + anHour + `}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := markAnthropicPromptCache([]byte(tc.body), tc.lifetime)
			if err != nil {
				t.Fatal(err)
			}
			var gotValue, wantValue any
			if err := json.Unmarshal(got, &gotValue); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(tc.want), &wantValue); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(gotValue, wantValue) {
				t.Fatalf("body = %s\nwant   %s", got, tc.want)
			}
		})
	}
}
