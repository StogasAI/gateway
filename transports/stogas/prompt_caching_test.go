package stogas

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// A policy's 12 hours reach an OpenAI Responses deployment that writes them, as the lifetime of
// a request that sets nothing about caching. The hold prices the writes and the request log
// names the lifetime. A request's own options or breakpoint decide alone, and Chat Completions,
// which refuses the lifetime, keeps the provider's default.
func TestPolicyLongPromptCacheReachesOpenAIResponses(t *testing.T) {
	const model = "openai-gpt-5.6-luna"
	const breakpoint = `[{"role":"user","content":[{"type":"input_text","text":"hi","prompt_cache_breakpoint":{"mode":"explicit"}}]}]`
	responses := func(input, extra string) (string, string) {
		return "/v1/responses", `{"model":"` + model + `","input":` + input + `,"max_output_tokens":16` + extra + `}`
	}
	for _, tc := range []struct {
		name, mode, input, extra string
		chat                     bool
		want                     string
	}{
		{name: "12 hours", mode: "12h", input: `"hi"`, want: "12h"},
		{name: "an hour keeps the provider's default", mode: "1h", input: `"hi"`},
		{name: "the request's own options", mode: "12h", input: `"hi"`, extra: `,"prompt_cache_options":{"ttl":"30m"}`},
		{name: "the request's own breakpoint", mode: "12h", input: breakpoint},
		{name: "Chat Completions", mode: "12h", chat: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, err := policy.CompileSource([]byte(`{"plugins":{"promptCaching":"` + tc.mode + `"}}`))
			if err != nil {
				t.Fatal(err)
			}
			config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
			if err != nil {
				t.Fatal(err)
			}
			path, body := responses(tc.input, tc.extra)
			if tc.chat {
				path, body = "/v1/chat/completions", `{"model":"`+model+`","messages":[{"role":"user","content":"hi"}],"max_completion_tokens":16}`
			}
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: path, Body: []byte(body), Policy: config})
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
			if err := state.Adapter.EstimateHold(state); err != nil {
				t.Fatal(err)
			}
			if got := gatewayPromptCache(state); got != tc.want {
				t.Fatalf("gateway prompt cache = %q, want %q", got, tc.want)
			}
			if held := findMeterEstimate(state.Hold.Meters, billing.MeterCacheWrite12hInputTokens) != nil; held != (tc.want == "12h") {
				t.Fatalf("hold prices 12-hour writes = %v: %#v", held, state.Hold.Meters)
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
			var sent struct {
				Options json.RawMessage `json:"prompt_cache_options"`
			}
			if tc.chat {
				err = json.Unmarshal(preparedProviderBody(t, ctx, request.ChatRequest), &sent)
			} else {
				err = json.Unmarshal(preparedProviderBody(t, ctx, request.ResponsesRequest), &sent)
			}
			if err != nil {
				t.Fatal(err)
			}
			wantOptions := ""
			switch {
			case tc.want == "12h":
				wantOptions = `{"ttl":"12h"}`
			case tc.extra != "":
				wantOptions = `{"ttl":"30m"}`
			}
			if string(sent.Options) != wantOptions {
				t.Fatalf("provider got prompt_cache_options %s, want %s", sent.Options, wantOptions)
			}
			if got := state.RequestSettings.PromptCaching; got != tc.want {
				t.Fatalf("request settings name %q, want %q", got, tc.want)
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
