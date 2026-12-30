package stogas

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
)

func TestAnthropicCumulativeInputAndRequestWideOutput(t *testing.T) {
	base := anthropicAdapterContext{
		Route:           anthropicAdapterRouteResponses,
		Deployment:      anthropicAdapterDeployment{Model: "claude-sonnet-4-6", MaxInputTokens: 5000, MaxOutputTokens: 2000},
		InputTokenLimit: 900, OutputTokenLimit: 100, ToolChoiceAllowsCalls: true,
		ToolTypes: []string{"web_fetch"},
		RawBody:   mustObject(t, `{"max_tool_calls":2}`),
		RawTools:  []map[string]json.RawMessage{mustObject(t, `{"type":"web_fetch_20250910","max_content_tokens":700}`)},
	}
	for _, tc := range []struct {
		name          string
		change        func(*anthropicAdapterContext)
		input, output int
	}{
		// 900 + 1,600 + 2,300: each pass reads the input and every fetch before it.
		{"each pass reads the fetches before it", func(*anthropicAdapterContext) {}, 4800, 100},
		// 900 + 5,000 + 5,000: one search's typical content fills the input limit.
		{"search content stays within the input limit", func(r *anthropicAdapterContext) { r.ToolTypes = []string{"web_search"} }, 10900, 100},
		{"disabled tools have no repeated input", func(r *anthropicAdapterContext) { r.ToolChoiceAllowsCalls = false }, 900, 100},
		{"later passes stay within the input ceiling", func(r *anthropicAdapterContext) { r.InputTokenLimit = 4999 }, 14999, 100},
		// Ten passes without a cap: six grow by 700 from 900 and four read the limit.
		{"compaction out of the trigger's reach adds nothing", func(r *anthropicAdapterContext) {
			r.RawBody = mustObject(t, `{"context_management":{"edits":[{"type":"compact_20260112"}]}}`)
		}, 35900, 100},
		{"compaction reads the last pass again and writes a summary", func(r *anthropicAdapterContext) {
			r.RawBody = mustObject(t, `{"context_management":{"edits":[{"type":"compact_20260112","trigger":{"type":"input_tokens","value":1000}}]}}`)
		}, 40900, 2100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := base
			tc.change(&req)
			input, output, err := anthropicTokenHoldQuantities(req)
			if err != nil || input != tc.input || output != tc.output {
				t.Fatalf("input/output = %d/%d, want %d/%d: %v", input, output, tc.input, tc.output, err)
			}
		})
	}
	base.Deployment.MaxInputTokens = math.MaxInt
	base.InputTokenLimit = math.MaxInt
	if _, _, err := anthropicTokenHoldQuantities(base); err == nil {
		t.Fatal("overflow must fail before reservation")
	}
}

// Claude caps each web tool by itself, so the hold covers every tool that the request lets Claude
// call: the search fee takes the search's cap, and the passes take the caps of both tools together.
func TestHostedToolHoldQuantity(t *testing.T) {
	const search, fetch, tools = `{"type":"web_search_20250305"`, `{"type":"web_fetch_20250910"`, `{"type":`
	kinds := []string{"web_search", "web_fetch", "tool_search"}
	both := kinds[:2]
	cases := []struct {
		name, body       string
		tools, types     []string
		searches, passes int
	}{
		{"default omitted cap", `{}`, []string{search + `}`}, both[:1], 10, 10},
		{"top level cap", `{"max_tool_calls":7}`, []string{search + `}`}, both[:1], 7, 8},
		{"tool cap overrides omitted top level", `{}`, []string{search + `,"max_uses":3}`}, both[:1], 3, 4},
		{"both tools add their caps", `{}`, []string{search + `,"max_uses":2}`, fetch + `,"max_uses":3}`}, both, 2, 6},
		{"a tool without a cap takes ten", `{}`, []string{search + `,"max_uses":2}`, fetch + `}`}, both, 2, 10},
		{"a tool that tool_choice leaves out adds none", `{}`, []string{search + `,"max_uses":2}`, fetch + `,"max_uses":3}`}, both[:1], 2, 3},
		{"a tool search adds a pass", `{}`, []string{tools + `"tool_search"}`}, kinds[2:], 0, 2},
		{"a tool search of Claude's own", `{}`, []string{tools + `"tool_search_tool_regex","name":"tool_search_tool_regex"}`}, kinds[2:], 0, 2},
		{"a dated one", `{}`, []string{tools + `"tool_search_tool_bm25_20251119","name":"tool_search_tool_bm25"}`}, kinds[2:], 0, 2},
		{"a tool search that the client runs adds none", `{}`, []string{tools + `"tool_search","execution":"client"}`}, kinds[2:], 0, 1},
		{"a tool search beside a web search", `{}`, []string{tools + `"tool_search"}`, search + `,"max_uses":3}`}, []string{"web_search", "tool_search"}, 3, 5},
		{"a tool search beside ten web searches", `{}`, []string{tools + `"tool_search"}`, search + `}`}, []string{"web_search", "tool_search"}, 10, 10},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			req := anthropicAdapterContext{
				Route: anthropicAdapterRouteResponses, ToolChoiceAllowsCalls: true, ToolTypes: tt.types,
				RawBody: mustObject(t, tt.body),
			}
			for _, tool := range tt.tools {
				req.RawTools = append(req.RawTools, mustObject(t, tool))
			}
			if got := anthropicHostedToolHoldQuantity(req); tt.searches != 0 && got != tt.searches {
				t.Errorf("anthropicHostedToolHoldQuantity() = %d, want %d", got, tt.searches)
			}
			if got := anthropicSamplingIterationLimit(req); got != tt.passes {
				t.Errorf("anthropicSamplingIterationLimit() = %d, want %d", got, tt.passes)
			}
		})
	}
}

func TestAnthropicHoldMeters(t *testing.T) {
	req := anthropicAdapterContext{
		Route:                 anthropicAdapterRouteResponses,
		Deployment:            anthropicAdapterDeployment{Model: "claude-opus-4-8", Pricing: testPricing()},
		InputTokenLimit:       1000,
		ToolChoiceAllowsCalls: true,
		ToolTypes:             []string{"web_search"},
		RawBody:               mustObject(t, `{"max_tool_calls":4}`),
		RawTools:              []map[string]json.RawMessage{mustObject(t, `{"type":"web_search_20250305"}`)},
	}

	meters := anthropicHoldMeters(req, 1000)
	if findMeter(meters, billing.MeterCacheWrite5mInputTokens, "1000") != nil || findMeter(meters, billing.MeterCacheWrite1hInputTokens, "1000") != nil {
		t.Fatalf("expected no cache write hold meter without cache_control, got %#v", meters)
	}
	if findMeter(meters, billing.MeterInputTokens, "1000") == nil {
		t.Fatalf("expected combined input meter, got %#v", meters)
	}
	if findMeter(meters, meterAnthropicWebSearchCalls, "4") == nil {
		t.Fatalf("expected web search call hold meter, got %#v", meters)
	}
	for _, meter := range meters {
		if !meter.HoldRequired {
			t.Fatalf("expected hold meter to require hold, got %#v", meter)
		}
	}
}

func TestAnthropicWebFetchContentHoldTokens(t *testing.T) {
	cases := []struct {
		name string
		body string
		tool string
		want int
	}{
		{
			name: "max_content_tokens bounds one fetch",
			body: `{}`,
			tool: `{"type":"web_fetch_20250910","max_uses":3,"max_content_tokens":700}`,
			want: 700,
		},
		{
			name: "unversioned fetch reads the same limit",
			body: `{"max_tool_calls":2}`,
			tool: `{"type":"web_fetch","max_content_tokens":600}`,
			want: 600,
		},
		{
			name: "a fetch without a limit adds typical content",
			body: `{"max_tool_calls":2}`,
			tool: `{"type":"web_fetch_20250910"}`,
			want: hostedCallContentTokens,
		},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			req := anthropicAdapterContext{
				Route:                 anthropicAdapterRouteResponses,
				Deployment:            anthropicAdapterDeployment{Model: "claude-sonnet-4-6", MaxInputTokens: 5000, MaxOutputTokens: 2000, Pricing: testPricing()},
				InputTokenLimit:       900,
				OutputTokenLimit:      100,
				ToolChoiceAllowsCalls: true,
				ToolTypes:             []string{"web_fetch"},
				RawBody:               mustObject(t, tt.body),
				RawTools:              []map[string]json.RawMessage{mustObject(t, tt.tool)},
			}
			if got := anthropicHostedContentHoldTokens(req); got != tt.want {
				t.Fatalf("anthropicHostedContentHoldTokens() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestAnthropicHostedContentHoldMetersIncludeCacheWrite(t *testing.T) {
	req := anthropicAdapterContext{
		Route:                 anthropicAdapterRouteResponses,
		Deployment:            anthropicAdapterDeployment{Model: "claude-sonnet-4-6", MaxInputTokens: 5000, MaxOutputTokens: 2000, Pricing: testPricing()},
		InputTokenLimit:       900,
		OutputTokenLimit:      100,
		ToolChoiceAllowsCalls: true,
		ToolTypes:             []string{"web_fetch"},
		RawBody:               mustObject(t, `{"cache_control":{"type":"ephemeral","ttl":"1h"},"max_tool_calls":2}`),
		RawTools:              []map[string]json.RawMessage{mustObject(t, `{"type":"web_fetch_20250910","max_content_tokens":700}`)},
	}
	req.Deployment.Pricing[billing.MeterCachedInputTokens] = map[string]string{billing.RatePerMillionTokens: "100000"}
	input, _, err := anthropicTokenHoldQuantities(req)
	if err != nil {
		t.Fatal(err)
	}
	// Passes of 900, 1,600 and 2,300 tokens: the last is written once and the rest is read.
	meters := anthropicHoldMeters(req, input)
	if findMeter(meters, billing.MeterCacheWrite1hInputTokens, "2300") == nil ||
		findMeter(meters, billing.MeterCachedInputTokens, "2500") == nil {
		t.Fatalf("expected distinct fetched material once and repeated material at the cache-read rate, got %#v", meters)
	}
	if findMeterEstimate(meters, billing.MeterInputTokens) != nil {
		t.Fatalf("fetched content must use one worst-case input category, got %#v", meters)
	}

	req.ToolTypes = []string{"web_search"}
	req.RawTools = []map[string]json.RawMessage{mustObject(t, `{"type":"web_search_20250305"}`)}
	input, _, err = anthropicTokenHoldQuantities(req)
	if err != nil {
		t.Fatal(err)
	}
	// Passes of 900, 5,000 and 5,000 tokens.
	meters = anthropicHoldMeters(req, input)
	if findMeter(meters, billing.MeterCacheWrite1hInputTokens, "5000") == nil ||
		findMeter(meters, billing.MeterCachedInputTokens, "5900") == nil {
		t.Fatalf("expected one full write allowance and repeated cached search context, got %#v", meters)
	}
	if findMeterEstimate(meters, billing.MeterInputTokens) != nil {
		t.Fatalf("search content must use one worst-case input category, got %#v", meters)
	}
}

func TestAnthropicInternalLoopCacheReuseRequiresEnabledUneditedContext(t *testing.T) {
	for _, tc := range []struct {
		name, body   string
		omitReadRate bool
		write, read  string
	}{
		{"enabled with a caller tool cap", `{"cache_control":{"type":"ephemeral"},"max_tool_calls":1}`, false, "5000", "5000"},
		{"cache pricing alone does not enable reuse", `{"max_tool_calls":1}`, false, "10000", ""},
		{"missing cache price retains the full hold", `{"cache_control":{"type":"ephemeral"}}`, true, "50000", ""},
		{"context editing does not preserve the growing prefix", `{"cache_control":{"type":"ephemeral"},"context_management":{"edits":[{"type":"compact_20260112"}]}}`, false, "50000", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pricing := testPricing()
			if !tc.omitReadRate {
				pricing[billing.MeterCachedInputTokens] = map[string]string{billing.RatePerMillionTokens: "100000"}
			}
			req := anthropicAdapterContext{
				Route:           anthropicAdapterRouteResponses,
				Deployment:      anthropicAdapterDeployment{Model: "claude-sonnet-4-6", MaxInputTokens: 5000, MaxOutputTokens: 2000, Pricing: pricing},
				InputTokenLimit: 5000, OutputTokenLimit: 100, ToolChoiceAllowsCalls: true,
				ToolTypes: []string{"web_search"}, RawBody: mustObject(t, tc.body),
				RawTools: []map[string]json.RawMessage{mustObject(t, `{"type":"web_search_20250305"}`)},
			}
			input, _, err := anthropicTokenHoldQuantities(req)
			if err != nil {
				t.Fatal(err)
			}
			meters := anthropicHoldMeters(req, input)
			inputMeter := billing.MeterCacheWrite5mInputTokens
			if tc.name == "cache pricing alone does not enable reuse" {
				inputMeter = billing.MeterInputTokens
			}
			if findMeter(meters, inputMeter, tc.write) == nil {
				t.Fatalf("missing new-input allowance %s: %#v", tc.write, meters)
			}
			for _, meter := range meters {
				if meter.MeterKey == billing.MeterCachedInputTokens && (tc.read == "" || meter.Quantity != tc.read) {
					t.Fatalf("unexpected cached input: %#v", meters)
				}
			}
			if tc.read != "" && findMeter(meters, billing.MeterCachedInputTokens, tc.read) == nil {
				t.Fatalf("missing repeated-input allowance %s: %#v", tc.read, meters)
			}
		})
	}
}

func TestAnthropicHostedContentHoldDoesNotDoubleCountSearchAndFetch(t *testing.T) {
	req := anthropicAdapterContext{
		Route:                 anthropicAdapterRouteResponses,
		Deployment:            anthropicAdapterDeployment{Model: "claude-sonnet-4-6", MaxInputTokens: 5000, MaxOutputTokens: 2000, Pricing: testPricing()},
		InputTokenLimit:       900,
		OutputTokenLimit:      100,
		ToolChoiceAllowsCalls: true,
		ToolTypes:             []string{"web_search", "web_fetch"},
		RawBody:               mustObject(t, `{"max_tool_calls":2}`),
		RawTools: []map[string]json.RawMessage{
			mustObject(t, `{"type":"web_search_20250305"}`),
			mustObject(t, `{"type":"web_fetch_20250910","max_content_tokens":700}`),
		},
	}
	if got := anthropicHostedContentHoldTokens(req); got != hostedCallContentTokens {
		t.Fatalf("anthropicHostedContentHoldTokens() = %d, want the larger call's content", got)
	}
}

func TestAnthropicCacheWriteHoldMetersFollowRequestedTTL(t *testing.T) {
	cases := []struct {
		name      string
		route     anthropicAdapterRoute
		body      string
		wantMeter string
	}{
		{
			name:      "top level defaults to five minute",
			route:     anthropicAdapterRouteChat,
			body:      `{"cache_control":{"type":"ephemeral"}}`,
			wantMeter: billing.MeterCacheWrite5mInputTokens,
		},
		{
			name:      "top level one hour",
			route:     anthropicAdapterRouteChat,
			body:      `{"cache_control":{"type":"ephemeral","ttl":"1h"}}`,
			wantMeter: billing.MeterCacheWrite1hInputTokens,
		},
		{
			name:      "chat content block one hour",
			route:     anthropicAdapterRouteChat,
			body:      `{"messages":[{"role":"user","content":[{"type":"text","text":"hi","cache_control":{"type":"ephemeral","ttl":"1h"}}]}]}`,
			wantMeter: billing.MeterCacheWrite1hInputTokens,
		},
		{
			name:      "responses input five minute",
			route:     anthropicAdapterRouteResponses,
			body:      `{"input":[{"role":"user","content":[{"type":"input_text","text":"hi","cache_control":{"type":"ephemeral","ttl":"5m"}}]}]}`,
			wantMeter: billing.MeterCacheWrite5mInputTokens,
		},
		{
			name:      "chat tool call one hour",
			route:     anthropicAdapterRouteChat,
			body:      `{"messages":[{"role":"assistant","tool_calls":[{"id":"a","type":"function","function":{"name":"lookup","arguments":"{}"}},{"id":"b","type":"function","function":{"name":"lookup","arguments":"{}"},"cache_control":{"type":"ephemeral","ttl":"1h"}}]}]}`,
			wantMeter: billing.MeterCacheWrite1hInputTokens,
		},
		{
			name:      "responses tool result block one hour",
			route:     anthropicAdapterRouteResponses,
			body:      `{"input":[{"type":"function_call_output","call_id":"a","output":[{"type":"input_text","text":"hi"},{"type":"input_text","text":"there","cache_control":{"type":"ephemeral","ttl":"1h"}}]}]}`,
			wantMeter: billing.MeterCacheWrite1hInputTokens,
		},
		{
			name:      "a tool's own property of that name is no mark",
			route:     anthropicAdapterRouteResponses,
			body:      `{"cache_control":{"type":"ephemeral"},"tools":[{"type":"function","name":"lookup","parameters":{"type":"object","properties":{"cache_control":{"type":"ephemeral","ttl":"1h"}}}}]}`,
			wantMeter: billing.MeterCacheWrite5mInputTokens,
		},
		{
			name:      "tool one hour",
			route:     anthropicAdapterRouteResponses,
			body:      `{"tools":[{"type":"function","name":"lookup"},{"type":"function","name":"find","cache_control":{"type":"ephemeral","ttl":"1h"}}]}`,
			wantMeter: billing.MeterCacheWrite1hInputTokens,
		},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			req := anthropicAdapterContext{
				Route:           tt.route,
				Deployment:      anthropicAdapterDeployment{Model: "claude-sonnet-4-6", Pricing: testPricing()},
				InputTokenLimit: 1000,
				RawBody:         mustObject(t, tt.body),
			}
			meters := anthropicHoldMeters(req, 1000)
			if findMeter(meters, tt.wantMeter, "1000") == nil {
				t.Fatalf("expected %s cache write hold meter, got %#v", tt.wantMeter, meters)
			}
			otherMeter := billing.MeterCacheWrite1hInputTokens
			if tt.wantMeter == otherMeter {
				otherMeter = billing.MeterCacheWrite5mInputTokens
			}
			if findMeter(meters, otherMeter, "1000") != nil {
				t.Fatalf("did not expect %s cache write hold meter, got %#v", otherMeter, meters)
			}
		})
	}
}

func TestAnthropicFinalMeters(t *testing.T) {
	req := anthropicAdapterContext{
		Route:                 anthropicAdapterRouteResponses,
		Deployment:            anthropicAdapterDeployment{Model: "claude-opus-4-8", Pricing: testPricing()},
		ToolChoiceAllowsCalls: true,
		ToolTypes:             []string{"web_search"},
		ActualWebSearchCalls:  3,
	}

	meters := anthropicFinalMeters(req)
	meter := findMeter(meters, meterAnthropicWebSearchCalls, "3")
	if meter == nil {
		t.Fatalf("expected web search settlement meter, got %#v", meters)
	}
	if meter.HoldRequired {
		t.Fatalf("settlement meter should not require hold: %#v", meter)
	}

	req.RawBody = mustObject(t, `{"max_tool_calls":2}`)
	if meter := findMeter(anthropicFinalMeters(req), meterAnthropicWebSearchCalls, "3"); meter == nil {
		t.Fatalf("expected settlement to preserve the observed quantity for terminal authorization checks, got %#v", anthropicFinalMeters(req))
	}

	// Claude runs a search that the input leaves waiting whatever tool_choice says.
	req.ToolChoiceAllowsCalls = false
	if meters := anthropicFinalMeters(req); findMeter(meters, meterAnthropicWebSearchCalls, "3") == nil {
		t.Fatalf("expected the searches that ran under tool_choice none to settle, got %#v", meters)
	}

	req.ToolTypes = []string{"web_fetch"}
	req.ActualWebSearchCalls = 3
	if meters := anthropicFinalMeters(req); len(meters) != 0 {
		t.Fatalf("expected no web-search settlement meter for web_fetch-only requests, got %#v", meters)
	}
}

func TestResponsesHostedToolChoiceAllowsCallsCanonicalizesVersionedTypes(t *testing.T) {
	cases := []struct {
		name string
		body string
		want bool
	}{
		{
			name: "anthropic versioned selected web search",
			body: `{"tool_choice":{"type":"web_search_20250305"}}`,
			want: true,
		},
		{
			name: "anthropic versioned allowed web search",
			body: `{"tool_choice":{"type":"allowed_tools","tools":[{"type":"web_search_20250305"}]}}`,
			want: true,
		},
		{
			name: "anthropic versioned selected web fetch",
			body: `{"tool_choice":{"type":"web_fetch_20250910"}}`,
			want: true,
		},
		{
			name: "anthropic versioned allowed web fetch",
			body: `{"tool_choice":{"type":"allowed_tools","tools":[{"type":"web_fetch_20250910"}]}}`,
			want: true,
		},
		{
			name: "function selected",
			body: `{"tool_choice":{"type":"function","name":"lookup"}}`,
			want: false,
		},
		{
			name: "function allowed",
			body: `{"tool_choice":{"type":"allowed_tools","tools":[{"type":"function","name":"lookup"}]}}`,
			want: false,
		},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			if got := responsesHostedToolChoiceAllowsCalls(mustObject(t, tt.body)); got != tt.want {
				t.Fatalf("responsesHostedToolChoiceAllowsCalls() = %v, want %v", got, tt.want)
			}
		})
	}
}

func testPricing() billing.Pricing {
	return billing.Pricing{
		billing.MeterInputTokens:             {billing.RatePerMillionTokens: "1000000"},
		billing.MeterCacheWrite5mInputTokens: {billing.RatePerMillionTokens: "1250000"},
		billing.MeterCacheWrite1hInputTokens: {billing.RatePerMillionTokens: "2000000"},
		meterAnthropicWebSearchCalls:         {billing.RatePerThousandCalls: "1000000"},
	}
}

func mustObject(t *testing.T, raw string) map[string]json.RawMessage {
	t.Helper()
	var object map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &object); err != nil {
		t.Fatal(err)
	}
	return object
}

func findMeter(meters []billing.MeterEstimate, meterKey string, quantity string) *billing.MeterEstimate {
	for i := range meters {
		if meters[i].MeterKey == meterKey && meters[i].Quantity == quantity {
			return &meters[i]
		}
	}
	return nil
}

// TestClaudeBillsEachCacheLifetimeAsReported replays Claude's recorded prompt cache on Anthropic's
// API, where one request writes a one-hour and a five-minute entry and the same request again
// reads both, whole and in a stream (capture anthropic/prompt-cache-lifetimes), and on Bedrock,
// which writes and reads one five-minute entry and names the model behind the inference profile
// (capture aws/automatic-prompt-caching). Each
// lifetime's writes, the reads and the rest of the input and output bill as the reply reports
// them, and the cost is what the hosting's published prices make of that report, written here
// apart from the catalog. A stream runs through core's Anthropic provider, which takes the output
// count from the last message_delta.
// Anthropic reports a request that a Priority Tier commitment of the account ran as priority in
// usage.service_tier: the request settles at its Standard deployment, and the call's record says
// that reserved capacity ran it. Our account has no commitment, so the test names Anthropic's
// documented value in a recorded reply.
func TestClaudeMarksPriorityTier(t *testing.T) {
	catalogtest.UseFallback(t)
	recorded := providerCapture(t, "anthropic/service-tiers")["auto"]
	var reply map[string]any
	if err := json.Unmarshal(recorded.Response.Body, &reply); err != nil {
		t.Fatal(err)
	}
	reply["usage"].(map[string]any)["service_tier"] = "priority"
	body, err := json.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	recorded.Response.Body = body
	_, _, ctx, state := claudeMessagesProviderCall(t, claudeCodeRequest{Name: recorded.Name, Body: recorded.Request.Body}, "anthropic-claude-haiku-5-5")
	if err := state.Adapter.EstimateHold(state); err != nil {
		t.Fatal(err)
	}
	state.beginAttempt(time.Now())
	if _, err := claudeMCPReply(t, ctx, state, recorded); err != nil {
		t.Fatalf("reply refused: %v", err)
	}
	if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
		t.Fatal(err)
	}
	if settled := ExecutionDeployment(state).ID; settled != "anthropic-claude-haiku-5-5" {
		t.Fatalf("settled at %s", settled)
	}
	if attempts := state.providerAttemptInputs(); len(attempts) != 1 || !attempts[0].ReservedCapacity {
		t.Fatalf("the call record does not say that reserved capacity ran it: %+v", attempts)
	}
}

func TestClaudeBillsEachCacheLifetimeAsReported(t *testing.T) {
	catalogtest.UseFallback(t)
	for _, hosting := range []struct {
		capture, deployment string
		// Published dollars per million tokens of input, five-minute and one-hour writes, cache
		// reads and output.
		input, write5m, write1h, read, output string
	}{
		{"anthropic/prompt-cache-lifetimes", "anthropic-claude-haiku-5-5", "0.1", "0.125", "0.2", "0.01", "0.5"},
		// Bedrock's US inference profile costs 10% more.
		{"aws/automatic-prompt-caching", "aws-claude-haiku-4-5-us", "1.1", "1.375", "2.2", "0.11", "5.5"},
	} {
		for name, recorded := range providerCapture(t, hosting.capture) {
			t.Run(hosting.capture+"/"+name, func(t *testing.T) {
				_, _, ctx, state := claudeMessagesProviderCall(t, claudeCodeRequest{Name: name, Body: recorded.Request.Body}, hosting.deployment)
				if err := state.Adapter.EstimateHold(state); err != nil {
					t.Fatal(err)
				}
				if len(recorded.Response.Events) == 0 {
					if _, err := claudeMCPReply(t, ctx, state, recorded); err != nil {
						t.Fatalf("recorded reply refused: %v", err)
					}
				} else {
					for _, chunk := range claudeStreamChunks(t, ctx, recorded.Response.Events, true) {
						if err := state.Adapter.IngestChunk(state, chunk); err != nil {
							t.Fatalf("recorded stream refused: %v", err)
						}
					}
				}
				if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
					t.Fatal(err)
				}
				var usage struct {
					InputTokens              int `json:"input_tokens"`
					CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
					CacheReadInputTokens     int `json:"cache_read_input_tokens"`
					CacheCreation            struct {
						Ephemeral5m int `json:"ephemeral_5m_input_tokens"`
						Ephemeral1h int `json:"ephemeral_1h_input_tokens"`
					} `json:"cache_creation"`
					OutputTokens        int `json:"output_tokens"`
					OutputTokensDetails struct {
						ThinkingTokens int `json:"thinking_tokens"`
					} `json:"output_tokens_details"`
				}
				// A stream reports the input in message_start and the output in its last message_delta.
				report := []json.RawMessage{recorded.Response.Body}
				if len(recorded.Response.Events) > 0 {
					report = nil
					for _, event := range recorded.Response.Events {
						var typed struct {
							Type    string          `json:"type"`
							Message json.RawMessage `json:"message"`
						}
						if err := json.Unmarshal(event, &typed); err != nil {
							t.Fatal(err)
						}
						switch typed.Type {
						case "message_start":
							report = append(report, typed.Message)
						case "message_delta":
							report = append(report, event)
						}
					}
				}
				for _, part := range report {
					var holder struct {
						Usage json.RawMessage `json:"usage"`
					}
					if err := json.Unmarshal(part, &holder); err != nil || len(holder.Usage) == 0 {
						t.Fatalf("no usage in %s", part)
					}
					if err := json.Unmarshal(holder.Usage, &usage); err != nil {
						t.Fatal(err)
					}
				}
				if usage.CacheCreation.Ephemeral5m+usage.CacheCreation.Ephemeral1h != usage.CacheCreationInputTokens {
					t.Fatalf("the reply's writes do not add up: %+v", usage)
				}
				visible := usage.OutputTokens - usage.OutputTokensDetails.ThinkingTokens
				want := big.NewRat(0, 1)
				for _, row := range []struct {
					meter    string
					quantity int
					price    string
				}{
					{billing.MeterInputTokens, usage.InputTokens, hosting.input},
					{billing.MeterCacheWrite5mInputTokens, usage.CacheCreation.Ephemeral5m, hosting.write5m},
					{billing.MeterCacheWrite1hInputTokens, usage.CacheCreation.Ephemeral1h, hosting.write1h},
					{billing.MeterCachedInputTokens, usage.CacheReadInputTokens, hosting.read},
					{billing.MeterOutputTokens, visible, hosting.output},
					{billing.MeterReasoningTokens, usage.OutputTokensDetails.ThinkingTokens, hosting.output},
				} {
					billed := meterQuantity(findMeterEstimate(state.FinalMeters, row.meter))
					if row.quantity != 0 || (billed != "" && billed != "0") {
						if billed != strconv.Itoa(row.quantity) {
							t.Errorf("%s billed %q, the reply reported %d: %#v", row.meter, billed, row.quantity, state.FinalMeters)
						}
					}
					price, ok := new(big.Rat).SetString(row.price)
					if !ok {
						t.Fatalf("price %q", row.price)
					}
					want.Add(want, price.Mul(price, big.NewRat(int64(row.quantity), 1_000_000)))
				}
				if got := mustMoney(state.UpstreamCostUSD); got.Cmp(mustMoney(want.FloatString(12))) != 0 {
					t.Errorf("cost %s, published prices make %s of %+v", state.UpstreamCostUSD, want.FloatString(12), usage)
				}
				if compareMoneyStrings(state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD) < 0 {
					t.Errorf("hold %s does not cover the cost %s", state.Hold.EstimatedUpstreamCostUSD, state.UpstreamCostUSD)
				}
			})
		}
	}
}

// Claude declines a request in an ordinary reply. Before any output and at no charge, that is a failed call
// while another model can serve the request. In every other case the reply is the request's answer.
func TestADeclinedRequestFailsItsCallWhileAnotherModelCanServeIt(t *testing.T) {
	const (
		model = "claude-fable-5-1"
		cyber = `{"type":"refusal","category":"cyber","explanation":"Not this."}`
	)
	for _, test := range []struct {
		name, details, text string
		thinking            int
		lastModel, failed   bool
		message             string
	}{
		{name: "declined", details: cyber, failed: true, message: "Not this."},
		{name: "without a reason", details: `null`, failed: true},
		{name: "in no category", details: `{"type":"refusal","category":null,"explanation":null}`, failed: true},
		{name: "in a category that Anthropic bills", details: `{"type":"refusal","category":"bio","explanation":"Not this."}`},
		{name: "after some output", details: cyber, text: "Step one"},
		{name: "after thinking that the reply leaves out", details: cyber, thinking: 40},
		{name: "by the last model", details: cyber, lastModel: true},
	} {
		ending := `"stop_reason":"refusal","stop_sequence":null,"stop_details":` + test.details
		usage := fmt.Sprintf(`{"input_tokens":25,"output_tokens":%d,"output_tokens_details":{"thinking_tokens":%d}}`, 1+test.thinking, test.thinking)
		var content string
		var blocks []string
		if test.text != "" {
			content = `{"type":"text","text":"` + test.text + `"}`
			blocks = []string{`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
				`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"` + test.text + `"}}`,
				`{"type":"content_block_stop","index":0}`}
		}
		answer := `{"id":"msg_1","type":"message","role":"assistant","model":"` + model + `","content":[` + content + `],` + ending + `,"usage":` + usage + `}`
		events := slices.Concat([]string{`{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"` + model + `","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":25,"output_tokens":1}}}`},
			blocks, []string{`{"type":"message_delta","delta":{` + ending + `},"usage":` + usage + `}`, `{"type":"message_stop"}`})
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var request struct{ Stream bool }
			_ = json.NewDecoder(r.Body).Decode(&request)
			if !request.Stream {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, answer)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			for _, event := range events {
				var kind struct{ Type string }
				_ = json.Unmarshal([]byte(event), &kind)
				_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", kind.Type, event)
			}
		}))
		t.Cleanup(server.Close)

		for _, api := range []struct {
			name                 string
			responses, streaming bool
		}{{"chat", false, false}, {"chat stream", false, true}, {"responses", true, false}, {"responses stream", true, true}} {
			t.Run(test.name+"/"+api.name, func(t *testing.T) {
				request := testCall(schemas.Anthropic, model, api.responses, api.streaming)
				state := testCallState(schemas.Anthropic, request.RequestType)
				state.Resolution.Deployment = catalog.Deployment{ModelID: model, RouteID: "anthropic-messages"}
				ctx := testCallContext(t, state)
				if !test.lastModel {
					SetOtherModel(ctx)
				}
				var reply *schemas.BifrostResponse
				var failure *schemas.BifrostError
				if gateway := testProviders(t, schemas.Anthropic, server.URL); api.streaming {
					var stream ProviderStream
					if stream, failure = gateway.Stream(ctx, request); failure == nil {
						reply = startedReply(streamChunks(t, stream))
					}
				} else {
					reply, failure = gateway.Call(ctx, request)
				}
				if !test.failed {
					if _, refused := anthropicRefusal(reply); failure != nil || !refused {
						t.Fatalf("reply=%+v failure=%+v", reply, failure)
					}
					return
				}
				if failure == nil || reply != nil || outcome.Of(failure) != outcome.ContentFilter || !errors.Is(failure.Error.Error, ErrDeclined) || failure.Error.Message != test.message {
					t.Fatalf("reply=%+v failure=%+v", reply, failure)
				}
				// The record keeps what the reply said, such as its ID and its finish reason.
				attempts := state.providerAttemptInputs()
				if len(attempts) != 1 || attempts[0].Error != failure || attempts[0].Upstream.Status != http.StatusOK || attempts[0].Upstream.Model != model {
					t.Fatalf("attempts=%+v", attempts)
				}
				declined := attempts[0].Response
				if _, refused := anthropicRefusal(declined); !refused || !api.responses && *declined.ChatResponse.Choices[0].FinishReason != "content_filter" {
					t.Fatalf("the attempt's reply = %+v", declined)
				}
			})
		}
	}
}

// claudeStreamChunks serves the events of a Claude stream to core's Anthropic provider and returns
// the chunks that the gateway gets from it, on Responses or Chat Completions.
func claudeStreamChunks(t *testing.T, ctx *schemas.BifrostContext, events []json.RawMessage, responses bool) []*schemas.BifrostStreamChunk {
	t.Helper()
	var body bytes.Buffer
	for _, event := range events {
		var typed struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(event, &typed); err != nil {
			t.Fatal(err)
		}
		// An event of the capture spans several lines, and an SSE data line ends at the first.
		body.WriteString("event: " + typed.Type + "\ndata: ")
		if err := json.Compact(&body, event); err != nil {
			t.Fatal(err)
		}
		body.WriteString("\n\n")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write(body.Bytes())
	}))
	t.Cleanup(server.Close)
	stream, failure := testProviders(t, schemas.Anthropic, server.URL).Stream(ctx, testCall(schemas.Anthropic, "claude-haiku-5-5", responses, true))
	if failure != nil {
		t.Fatalf("stream: %+v", failure.Error)
	}
	return streamChunks(t, stream)
}
