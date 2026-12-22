package stogas

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// underPromptCaching resolves a request under a policy that sets the prompt caching mode, holds it
// and returns the body that its provider gets.
func underPromptCaching(t *testing.T, mode, provider, path, body string) (*State, map[string]json.RawMessage) {
	t.Helper()
	source, err := policy.CompileSource([]byte(`{"plugins":{"promptCaching":"` + mode + `"}}`))
	if err != nil {
		t.Fatal(err)
	}
	config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
	if err != nil {
		t.Fatal(err)
	}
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
	for _, step := range []func(*State) error{state.Adapter.ValidateRequest, state.Adapter.SanitizeRequest, state.Adapter.EstimateHold} {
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
	var prepared providerutils.RequestBodyGetter = request.ResponsesRequest
	if request.ChatRequest != nil {
		prepared = request.ChatRequest
	}
	var sent map[string]json.RawMessage
	if err := json.Unmarshal(preparedProviderBody(t, ctx, prepared), &sent); err != nil {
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
			state, sent := underPromptCaching(t, tc.mode, "openai", tc.path, `{"model":"openai-gpt-5.6-luna",`+tc.body+`}`)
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

// A policy that turns prompt caching off has each provider that writes on its own write nothing for
// a request that sets nothing about caching, in the provider's own words. The hold then prices no
// write, and the request log says so. A request's own settings decide alone, in either format, but
// a cache key asks for no write, and Codex sends one with every request. Where no request can turn
// the writes off, and where the provider writes nothing unmarked, nothing changes.
func TestPolicyTurnsCacheWritesOff(t *testing.T) {
	catalogtest.UseFallback(t)
	const (
		chat, responses = "/v1/chat/completions", "/v1/responses"
		messages        = `"messages":[{"role":"user","content":"hi"}],"max_completion_tokens":16`
		input           = `"input":"hi","max_output_tokens":16`
		explicit        = `{"mode":"explicit"}`
		off             = `{"mode":"OFF"}`
	)
	for _, tc := range []struct {
		name, provider, model, path, body string
		field, value                      string
		recorded                          string
		writes                            bool
	}{
		{name: "OpenAI's Responses", provider: "openai", model: "openai-gpt-5.6-luna", path: responses, body: input,
			field: "prompt_cache_options", value: explicit, recorded: "off"},
		{name: "OpenAI's Chat Completions", provider: "openai", model: "openai-gpt-5.6-luna", path: chat, body: messages,
			field: "prompt_cache_options", value: explicit, recorded: "off"},
		{name: "Azure", provider: "azure", model: "azure-gpt-5.6-luna", path: responses, body: input,
			field: "prompt_cache_options", value: explicit, recorded: "off"},
		{name: "Kimi on AWS", provider: "aws", model: "aws-kimi-k3", path: chat, body: messages,
			field: "prompt_cache_options", value: explicit, recorded: "off"},
		{name: "Gemini", provider: "google-cloud", model: "google-cloud-gemini-3.8-flash", path: chat, body: messages,
			field: "cacheControl", value: off, recorded: "off"},
		{name: "Gemini through Responses", provider: "google-cloud", model: "google-cloud-gemini-3.8-flash", path: responses, body: input,
			field: "cacheControl", value: off, recorded: "off"},
		{name: "a prewarm turned off, which asks for nothing", provider: "openai", model: "openai-gpt-5.6-luna", path: responses, body: input + `,"prompt_cache_options":{"prewarm":false}`,
			field: "prompt_cache_options", value: explicit, recorded: "off"},
		{name: "a cache key", provider: "google-cloud", model: "google-cloud-gemini-3.8-flash", path: chat, body: messages + `,"prompt_cache_key":"docs"`,
			field: "cacheControl", value: off, recorded: "off"},
		{name: "the request's own options", provider: "openai", model: "openai-gpt-5.6-luna", path: responses, body: input + `,"prompt_cache_options":{"mode":"implicit"}`,
			field: "prompt_cache_options", value: `{"mode":"implicit"}`, writes: true},
		{name: "the request's own breakpoint", provider: "google-cloud", model: "google-cloud-gemini-3.8-flash", path: chat,
			body:  `"messages":[{"role":"user","content":[{"type":"text","text":"hi","prompt_cache_breakpoint":{"mode":"explicit"}}]}]`,
			field: "cacheControl", writes: true},
		{name: "a mark for Claude", provider: "google-cloud", model: "google-cloud-gemini-3.8-flash", path: chat, body: messages + `,"cache_control":{"type":"ephemeral"}`,
			field: "cacheControl", writes: true},
		{name: "a model that takes no such request", provider: "openai", model: "openai-gpt-5.5-2026-04-23", path: responses, body: input,
			field: "prompt_cache_options", writes: true},
		{name: "Claude, which writes nothing unmarked", provider: "anthropic", model: "anthropic-claude-sonnet-4-6", path: chat, body: messages,
			field: "cache_control"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state, sent := underPromptCaching(t, "off", tc.provider, tc.path, `{"model":"`+tc.model+`",`+tc.body+`}`)
			if state.Resolution.Deployment.ID != tc.model {
				t.Fatalf("resolved %s", state.Resolution.Deployment.ID)
			}
			if got := string(sent[tc.field]); got != tc.value {
				t.Errorf("provider got %s %s, want %s", tc.field, got, tc.value)
			}
			if got := state.RequestSettings.PromptCaching; got != tc.recorded {
				t.Errorf("request settings name %q, want %q", got, tc.recorded)
			}
			writes := false
			for _, meter := range state.Hold.Meters {
				writes = writes || strings.HasPrefix(meter.MeterKey, "cache_write_")
			}
			if writes != tc.writes {
				t.Errorf("hold prices cache writes = %t, want %t: %#v", writes, tc.writes, state.Hold.Meters)
			}
		})
	}
}

// What a client says about caching decides on every deployment, also on one that has no control for
// it, so the gateway neither marks a request that asks for no write nor keeps a cache longer than a
// request that names its own marks. Options for OpenAI's automatic cache ask Claude for nothing that
// it has, so the policy's marks give the request a cache there.
func TestARequestsOwnCachingDecidesOnEveryDeployment(t *testing.T) {
	const (
		claude, gpt = "anthropic-claude-sonnet-4-6", "openai-gpt-5.6-luna"
		messages    = `"messages":[{"role":"user","content":"hi"}],"max_completion_tokens":16`
		marked      = `"messages":[{"role":"user","content":[{"type":"text","text":"hi","cache_control":{"type":"ephemeral"}}]}],"max_completion_tokens":16`
	)
	for _, tc := range []struct{ name, mode, provider, model, path, body, want string }{
		{"no write, for Claude", "5m", "anthropic", claude, "/v1/chat/completions", messages + `,"prompt_cache_options":{"mode":"explicit"}`, ""},
		{"no write in Responses, for Claude", "1h", "anthropic", claude, "/v1/responses", `"input":"hi","max_output_tokens":16,"prompt_cache_options":{"mode":"explicit"}`, ""},
		{"a lifetime of OpenAI's automatic cache, for Claude", "5m", "anthropic", claude, "/v1/chat/completions", messages + `,"prompt_cache_options":{"ttl":"12h"}`, "5m"},
		{"the automatic cache by name, for Claude", "5m", "anthropic", claude, "/v1/chat/completions", messages + `,"prompt_cache_options":{"mode":"implicit"}`, "5m"},
		{"Claude's automatic cache, for GPT", "12h", "openai", gpt, "/v1/responses", `"input":"hi","max_output_tokens":16,"cache_control":{"type":"ephemeral"}`, ""},
		{"Claude's mark on a block, for GPT", "off", "openai", gpt, "/v1/chat/completions", marked, ""},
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
			state, sent := underPromptCaching(t, "5m", "anthropic", "/v1/messages", `{"model":"anthropic-claude-sonnet-4-6","max_tokens":16,`+tc.body+`}`)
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
			source, err := policy.CompileSource([]byte(`{"plugins":{"promptCaching":"12h"}}`))
			if err != nil {
				t.Fatal(err)
			}
			config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
			if err != nil {
				t.Fatal(err)
			}
			body := `{"model":"` + model + `","max_tokens":16,` + tc.body + `}`
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/messages", Body: []byte(body), Policy: config})
			if err != nil || resolution.Deployment.ID != model {
				t.Fatalf("resolved %#v, %v", resolution, err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := state.Adapter.ValidateRequest(state); err != nil {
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
			sent := string(preparedProviderBody(t, ctx, request.ResponsesRequest))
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
