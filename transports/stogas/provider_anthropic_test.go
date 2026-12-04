package stogas

import (
	"bytes"
	"encoding/json"
	"math"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	bifrost "github.com/maximhq/bifrost/core"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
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
		// 1,489 + 2,189 + 2,889: each pass reads the input and every fetch before it.
		{"each pass reads the fetches before it", func(*anthropicAdapterContext) {}, 6567, 100},
		// 1,489 + 5,000 + 5,000: one search's typical content fills the input limit.
		{"search content stays within the input limit", func(r *anthropicAdapterContext) { r.ToolTypes = []string{"web_search"} }, 11489, 100},
		{"disabled tools have no repeated input", func(r *anthropicAdapterContext) { r.ToolChoiceAllowsCalls = false }, 1489, 100},
		{"input overhead stays within the input ceiling", func(r *anthropicAdapterContext) { r.InputTokenLimit = 4999 }, 15000, 100},
		// Ten passes without a cap: six grow by 700 from 1,489 and four read the limit.
		{"compaction out of the trigger's reach adds nothing", func(r *anthropicAdapterContext) {
			r.RawBody = mustObject(t, `{"context_management":{"edits":[{"type":"compact_20260112"}]}}`)
		}, 39434, 100},
		{"compaction reads the last pass again and writes a summary", func(r *anthropicAdapterContext) {
			r.RawBody = mustObject(t, `{"context_management":{"edits":[{"type":"compact_20260112","trigger":{"type":"input_tokens","value":1000}}]}}`)
		}, 44434, 2100},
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

func TestHostedToolHoldQuantity(t *testing.T) {
	cases := []struct {
		name string
		body string
		tool string
		want int
	}{
		{
			name: "default omitted cap",
			body: `{}`,
			tool: `{"type":"web_search_20250305"}`,
			want: 10,
		},
		{
			name: "top level cap",
			body: `{"max_tool_calls":7}`,
			tool: `{"type":"web_search_20250305"}`,
			want: 7,
		},
		{
			name: "tool cap overrides omitted top level",
			body: `{}`,
			tool: `{"type":"web_search_20250305","max_uses":3}`,
			want: 3,
		},
		{
			name: "largest tool cap wins",
			body: `{"max_tool_calls":2}`,
			tool: `{"type":"web_search_20250305","max_uses":9}`,
			want: 9,
		},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			req := anthropicAdapterContext{
				RawBody:  mustObject(t, tt.body),
				RawTools: []map[string]json.RawMessage{mustObject(t, tt.tool)},
			}
			if got := anthropicHostedToolHoldQuantity(req); got != tt.want {
				t.Fatalf("anthropicHostedToolHoldQuantity() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestAnthropicResponsesToolAdmission(t *testing.T) {
	adapter := AnthropicAdapter{}
	state := &State{
		Pair: Pair{
			Resolution: &catalog.ResolvedRequest{
				Deployment: catalog.Deployment{
					ID:      "anthropic-test",
					Pricing: testPricing(),
					HostedTools: map[catalog.HostedTool]catalog.HostedToolOffer{
						catalog.HostedToolWebSearch: {}, catalog.HostedToolWebFetch: {},
					},
				},
			},
		},
	}
	for _, raw := range []string{
		`{"type":"web_search_20250305"}`,
		`{"type":"web_search"}`,
		`{"type":"web_fetch","max_content_tokens":1000}`,
		`{"type":"web_fetch_20250910","name":"web_fetch","max_content_tokens":1000}`,
		`{"type":"web_fetch_20250910","name":"web_fetch","filters":{"allowed_domains":["example.com"]}}`,
		`{"type":"web_search_20260209"}`,
		`{"type":"web_search_20260318"}`,
		`{"type":"web_fetch_20260209"}`,
		`{"type":"web_fetch_20260309"}`,
		`{"type":"web_fetch_20260318"}`,
	} {
		if err := adapter.ValidateRawResponsesToolType(state, mustObject(t, raw)); err != nil {
			t.Fatalf("expected Anthropic tool %s to pass, got %v", raw, err)
		}
	}
	// A request never runs another version than the one it names, so a version that the gateway
	// does not know is refused with the ones it takes.
	for _, raw := range []string{`{"type":"web_search_20270101"}`, `{"type":"web_fetch_20270101"}`} {
		err := adapter.ValidateRawResponsesToolType(state, mustObject(t, raw))
		if err == nil || !strings.Contains(err.Error(), "is not a version that Claude runs here") || !strings.Contains(err.Error(), "web_fetch_20260318") {
			t.Fatalf("expected Anthropic tool %s to be refused with the versions Claude runs, got %v", raw, err)
		}
	}
	for _, raw := range []string{
		`{"type":"code_execution_20250825","name":"code_execution"}`,
		`{"type":"code_execution"}`,
		`{"type":"custom","name":"freeform"}`,
		`{"type":"web_search_latest"}`,
		`{"type":"web_search_20270101"}`,
		`{"type":"web_fetch_latest"}`,
	} {
		if err := adapter.ValidateRawResponsesToolType(state, mustObject(t, raw)); err == nil {
			t.Fatalf("expected Anthropic tool %s to reject", raw)
		}
	}
	unpriced := testPricing()
	delete(unpriced, meterAnthropicWebSearchCalls)
	state.Resolution.Deployment.Pricing = unpriced
	if err := adapter.ValidateRawResponsesToolType(state, mustObject(t, `{"type":"web_search"}`)); err == nil {
		t.Fatal("expected web search on a route without a search price to reject")
	}
	// Routing keeps only deployments that run a listed tool, and the adapter refuses one that
	// reaches it anyway.
	state.Resolution.Deployment.Pricing = testPricing()
	delete(state.Resolution.Deployment.HostedTools, catalog.HostedToolWebFetch)
	err := adapter.ValidateRawResponsesToolType(state, mustObject(t, `{"type":"web_fetch_20250910","name":"web_fetch"}`))
	if err == nil || err.Error() != "web_fetch is not available on deployment anthropic-test. Remove the tool or choose another deployment." {
		t.Fatalf("web fetch on a deployment that does not run it: %v", err)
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
	// Passes of 1,489, 2,189 and 2,889 tokens: the last is written once and the rest is read.
	meters := anthropicHoldMeters(req, input)
	if findMeter(meters, billing.MeterCacheWrite1hInputTokens, "2889") == nil ||
		findMeter(meters, billing.MeterCachedInputTokens, "3678") == nil {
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
	// Passes of 1,489, 5,000 and 5,000 tokens.
	meters = anthropicHoldMeters(req, input)
	if findMeter(meters, billing.MeterCacheWrite1hInputTokens, "5000") == nil ||
		findMeter(meters, billing.MeterCachedInputTokens, "6489") == nil {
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
		tools     []string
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
			name:      "tool one hour",
			route:     anthropicAdapterRouteResponses,
			body:      `{}`,
			tools:     []string{`{"type":"function","name":"lookup","cache_control":{"type":"ephemeral","ttl":"1h"}}`},
			wantMeter: billing.MeterCacheWrite1hInputTokens,
		},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			rawTools := make([]map[string]json.RawMessage, 0, len(tt.tools))
			for _, tool := range tt.tools {
				rawTools = append(rawTools, mustObject(t, tool))
			}
			req := anthropicAdapterContext{
				Route:           tt.route,
				Deployment:      anthropicAdapterDeployment{Model: "claude-sonnet-4-6", Pricing: testPricing()},
				InputTokenLimit: 1000,
				RawBody:         mustObject(t, tt.body),
				RawTools:        rawTools,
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

	req.ToolChoiceAllowsCalls = false
	if meters := anthropicFinalMeters(req); len(meters) != 0 {
		t.Fatalf("expected no settlement meter when tool_choice precludes hosted calls, got %#v", meters)
	}

	req.ToolChoiceAllowsCalls = true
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

func TestAnthropicToolSystemPromptTokenTable(t *testing.T) {
	for model, want := range map[string]int{
		"claude-fable-5":             804,
		"claude-haiku-4-5-20251001":  588,
		"claude-haiku-5-5":           406,
		"claude-mythos-5":            804,
		"claude-mythos-preview":      804,
		"claude-opus-4-1-20250805":   315,
		"claude-opus-4-5-20251101":   588,
		"claude-opus-4-6":            589,
		"claude-opus-4-7":            804,
		"claude-opus-4.8":            410,
		"claude-opus-5":              406,
		"claude-opus-5-5":            286,
		"claude-sonnet-4-5-20250929": 588,
		"claude-sonnet-4-6":          589,
		"claude-sonnet-5":            474,
		"claude-sonnet-5-5":          286,
	} {
		t.Run(model, func(t *testing.T) {
			got, known := anthropicToolSystemPromptTokensForModel(model)
			if !known || got != want {
				t.Fatalf("tool-system prompt tokens = %d, %v; want %d, true", got, known, want)
			}
		})
	}
	if got, known := anthropicToolSystemPromptTokensForModel("claude-future-99"); known || got != 0 {
		t.Fatalf("unknown model must remain visible to catalog drift tests: %d, %v", got, known)
	}
	if got := anthropicToolSystemPromptHoldTokens("claude-future-99", []string{"function"}); got != maxAnthropicToolSystemPromptTokens {
		t.Fatalf("runtime fallback must use the largest conservative tool overhead, got %d", got)
	}
}

func TestEveryAnthropicWireDeploymentHasToolSystemPromptTokenRow(t *testing.T) {
	catalogtest.UseFallback(t)
	type matrixDeployment struct {
		ModelID  string                     `json:"modelId"`
		Routes   map[string]json.RawMessage `json:"routes"`
		Upstream struct {
			Model string `json:"model"`
		} `json:"upstream"`
	}
	type matrixRoute struct {
		ProviderID string `json:"providerId"`
	}
	deployments := map[string]matrixDeployment{}
	routes := map[string]matrixRoute{}
	if err := json.Unmarshal(activeCatalogRecords(t, "deployments"), &deployments); err != nil {
		t.Fatalf("decode catalog deployments: %v", err)
	}
	if err := json.Unmarshal(activeCatalogRecords(t, "routes"), &routes); err != nil {
		t.Fatalf("decode catalog routes: %v", err)
	}
	checked := 0
	for deploymentID, deployment := range deployments {
		anthropicWire := schemas.IsAnthropicModel(deployment.ModelID)
		for routeID := range deployment.Routes {
			anthropicWire = anthropicWire || routes[routeID].ProviderID == "anthropic"
		}
		if !anthropicWire {
			continue
		}
		checked++
		if tokens, known := anthropicToolSystemPromptTokensForModel(deployment.Upstream.Model); !known || tokens <= 0 {
			t.Fatalf("%s has no reviewed Anthropic tool-system prompt token row for %q", deploymentID, deployment.Upstream.Model)
		}
	}
	if checked == 0 {
		t.Fatal("catalog contains no Anthropic-wire deployments")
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
	state.beginProviderAttempt(time.Now())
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
					for _, chunk := range claudeStreamChunks(t, ctx, recorded) {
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

// claudeStreamChunks serves a recorded Claude stream to core's Anthropic provider and returns the
// chunks that the gateway gets from it.
func claudeStreamChunks(t *testing.T, ctx *schemas.BifrostContext, recorded providerExchange) []*schemas.BifrostStreamChunk {
	t.Helper()
	var body bytes.Buffer
	for _, event := range recorded.Response.Events {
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
	key := schemas.Key{
		ID: "test", Name: "test", Value: *schemas.NewSecretVar("test-key"),
		Models: schemas.WhiteList{"*"}, Weight: 1, Enabled: schemas.Ptr(true),
	}
	client, err := bifrost.Init(t.Context(), schemas.BifrostConfig{
		Account: &account{
			keys:            map[schemas.ModelProvider]schemas.Key{schemas.Anthropic: key},
			providerConfigs: map[schemas.ModelProvider]schemas.ProviderConfig{schemas.Anthropic: newProviderConfig(server.URL, true, false)},
		},
		InitialPoolSize: 1,
		Logger:          bifrost.NewDefaultLogger(schemas.LogLevelError),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Shutdown)
	stream, bifrostErr := client.ResponsesStreamRequest(ctx, &schemas.BifrostResponsesRequest{
		Provider: schemas.Anthropic, Model: "claude-haiku-5-5",
		Input:  []schemas.ResponsesMessage{{Role: schemas.Ptr(schemas.ResponsesInputMessageRoleUser), Content: &schemas.ResponsesMessageContent{ContentStr: schemas.Ptr("Reply with OK.")}}},
		Params: &schemas.ResponsesParameters{MaxOutputTokens: schemas.Ptr(5)},
	})
	if bifrostErr != nil {
		t.Fatalf("stream: %v", bifrostErr.Error)
	}
	var chunks []*schemas.BifrostStreamChunk
	for chunk := range stream {
		if chunk.BifrostError != nil {
			t.Fatalf("stream: %v", chunk.BifrostError.Error)
		}
		chunks = append(chunks, chunk)
	}
	return chunks
}
