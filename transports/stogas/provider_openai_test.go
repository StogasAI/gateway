package stogas

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"testing"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

func TestValidateToolsAcceptsSupportedTools(t *testing.T) {
	for _, item := range []struct {
		name  string
		route openAIAdapterRoute
		body  string
	}{
		{"chat function", openAIAdapterRouteChat, `{"tools":[{"type":"function","function":{"name":"lookup"}}]}`},
		{"responses function", openAIAdapterRouteResponses, `{"tools":[{"type":"function","name":"lookup"}]}`},
		{"responses custom", openAIAdapterRouteResponses, `{"tools":[{"type":"custom","name":"lookup"}]}`},
		{"responses web search", openAIAdapterRouteResponses, `{"tools":[{"type":"web_search"}]}`},
		{"responses versioned web search", openAIAdapterRouteResponses, `{"tools":[{"type":"web_search_2025_08_26"}]}`},
		{"responses versioned preview web search", openAIAdapterRouteResponses, `{"tools":[{"type":"web_search_preview_2025_03_11"}]}`},
		{"responses local shell", openAIAdapterRouteResponses, `{"tools":[{"type":"shell","environment":{"type":"local"}}]}`},
		{"responses hosted shell", openAIAdapterRouteResponses, `{"tools":[{"type":"shell","environment":{"type":"container_auto"}}]}`},
		{"responses code interpreter", openAIAdapterRouteResponses, `{"tools":[{"type":"code_interpreter","container":"cntr_1"}]}`},
	} {
		t.Run(item.name, func(t *testing.T) {
			if err := validateOpenAIGuardrails(toolAdapterContext(t, item.route, item.body)); err != nil {
				t.Fatalf("expected tool request to pass: %v", err)
			}
		})
	}
}

func TestValidateToolsRejectsOpenAINativeToolsAndBadShapes(t *testing.T) {
	for _, item := range []struct {
		name string
		body string
		err  error
	}{
		{"missing type", `{"tools":[{"function":{"name":"lookup"}}]}`, errOpenAIInvalidProviderToolSpec},
		{"chat custom", `{"tools":[{"type":"custom","name":"lookup"}]}`, errOpenAIUnsupportedTool},
		{"chat local shell alias", `{"tools":[{"type":"local_shell"}]}`, errOpenAIUnsupportedTool},
		{"chat apply patch", `{"tools":[{"type":"apply_patch"}]}`, errOpenAIUnsupportedTool},
		{"chat shell local", `{"tools":[{"type":"shell","environment":{"type":"local"}}]}`, errOpenAIUnsupportedTool},
		{"chat web search", `{"tools":[{"type":"web_search"}]}`, errOpenAIUnsupportedTool},
		{"chat preview web search", `{"tools":[{"type":"web_search_preview_2026_01_01"}]}`, errOpenAIUnsupportedTool},
		{"file search", `{"tools":[{"type":"file_search"}]}`, errOpenAIUnsupportedTool},
		{"versioned file search", `{"tools":[{"type":"file_search_2026_01_01"}]}`, errOpenAIUnsupportedTool},
		{"code interpreter", `{"tools":[{"type":"code_interpreter"}]}`, errOpenAIUnsupportedTool},
		{"versioned code interpreter", `{"tools":[{"type":"code_interpreter-2026-01-01"}]}`, errOpenAIUnsupportedTool},
		{"image generation", `{"tools":[{"type":"image_generation"}]}`, errOpenAIUnsupportedTool},
		{"computer use hyphen", `{"tools":[{"type":"computer-use-preview"}]}`, errOpenAIUnsupportedTool},
		{"computer use underscore", `{"tools":[{"type":"computer_use_preview"}]}`, errOpenAIUnsupportedTool},
		{"remote mcp", `{"tools":[{"type":"mcp","server_label":"docs"}]}`, errOpenAIUnsupportedTool},
		{"shell missing environment", `{"tools":[{"type":"shell"}]}`, errOpenAIUnsupportedTool},
		{"shell container auto", `{"tools":[{"type":"shell","environment":{"type":"container_auto"}}]}`, errOpenAIUnsupportedTool},
		{"shell container reference", `{"tools":[{"type":"shell","environment":{"type":"container_reference","container_id":"cntr_123"}}]}`, errOpenAIUnsupportedTool},
		{"shell local extra key", `{"tools":[{"type":"shell","environment":{"type":"local"},"max_uses":2}]}`, errOpenAIUnsupportedTool},
		{"shell local environment extra key", `{"tools":[{"type":"shell","environment":{"type":"local","container_id":"cntr_123"}}]}`, errOpenAIUnsupportedTool},
	} {
		t.Run(item.name, func(t *testing.T) {
			err := validateOpenAIGuardrails(toolAdapterContext(t, openAIAdapterRouteChat, item.body))
			if !errors.Is(err, item.err) {
				t.Fatalf("expected %v, got %v", item.err, err)
			}
		})
	}

	if err := validateOpenAIGuardrails(openAIAdapterContext{Route: openAIAdapterRouteChat, OutputTokenLimit: 16, ToolsParseFailed: true}); !errors.Is(err, errOpenAIInvalidProviderToolSpec) {
		t.Fatalf("expected malformed tools to fail closed, got %v", err)
	}

	for _, rawType := range []string{"web_search_20260209", "web_search_2026_01_01", "web_search_latest", "web_search_preview_20250311", "web_search_preview_2026_01_01", "web_search_preview_latest"} {
		err := validateOpenAIGuardrails(toolAdapterContext(t, openAIAdapterRouteResponses, `{"tools":[{"type":"`+rawType+`"}]}`))
		if !errors.Is(err, errOpenAIUnsupportedTool) {
			t.Fatalf("expected unknown Responses tool type %q to fail closed, got %v", rawType, err)
		}
	}
}

// The guardrails check each tool's type. The Responses policy checks each MCP server's settings.
func TestValidateResponsesGuardrailsAcceptRemoteMCP(t *testing.T) {
	for _, body := range []string{
		`{"tools":[{"type":"mcp","server_label":"remote","server_url":"https://example.com/mcp","require_approval":"never"}]}`,
		`{"tools":[{"type":"mcp","server_label":"calendar","connector_id":"connector_googlecalendar","require_approval":"never"}]}`,
	} {
		if err := validateOpenAIGuardrails(toolAdapterContext(t, openAIAdapterRouteResponses, body)); err != nil {
			t.Fatalf("guardrails refused %s: %v", body, err)
		}
	}
	if err := validateOpenAIGuardrails(toolAdapterContext(t, openAIAdapterRouteChat, `{"tools":[{"type":"mcp","server_label":"remote","server_url":"https://example.com/mcp"}]}`)); !errors.Is(err, errOpenAIUnsupportedTool) {
		t.Fatalf("expected remote MCP on chat completions to fail closed, got %v", err)
	}
}

func TestOpenAIGuardrailAppliesProviderOutputMinimums(t *testing.T) {
	for _, item := range []struct {
		route openAIAdapterRoute
		limit int
		ok    bool
	}{
		{openAIAdapterRouteChat, 0, false},
		{openAIAdapterRouteChat, 1, true},
		{openAIAdapterRouteResponses, 15, false},
		{openAIAdapterRouteResponses, 16, true},
	} {
		err := validateOpenAIGuardrails(openAIAdapterContext{Route: item.route, OutputTokenLimit: item.limit})
		if item.ok && err != nil || !item.ok && !errors.Is(err, errOpenAIOutputTokenLimitTooLow) {
			t.Fatalf("route %v, limit %d: got %v", item.route, item.limit, err)
		}
	}
}

// OpenAI and Azure OpenAI accept Chat limits below 16 (live checks, October 28,
// 2026), so the limit, the hold and the wire all keep the caller's value.
func TestOpenAIWireChatSendsSmallOutputCapsAsGiven(t *testing.T) {
	for _, item := range []struct {
		name string
		body string
	}{
		{"OpenAI max_completion_tokens", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"max_completion_tokens":5}`},
		{"OpenAI max_tokens alias", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"max_tokens":5}`},
		{"Azure OpenAI", `{"model":"azure-gpt-5.6-sol","messages":[{"role":"user","content":"hi"}],"max_completion_tokens":5}`},
	} {
		t.Run(item.name, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/chat/completions", Body: []byte(item.body)})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := state.Adapter.ValidateRequest(state); err != nil {
				t.Fatalf("ValidateRequest returned error: %v", err)
			}
			if resolution.OutputTokenLimit() != 5 {
				t.Fatalf("output limit = %d, want 5", resolution.OutputTokenLimit())
			}
			if err := state.Adapter.EstimateHold(state); err != nil {
				t.Fatalf("EstimateHold returned error: %v", err)
			}
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			request, err := resolution.ToBifrost(ctx)
			if err != nil {
				t.Fatalf("ToBifrost returned error: %v", err)
			}
			ctx.SetValue(schemas.BifrostContextKeyHTTPRequestType, request.RequestType)
			if err := PrepareProviderRequest(ctx, state, request); err != nil {
				t.Fatalf("PrepareProviderRequest returned error: %v", err)
			}
			var payload map[string]any
			if err := json.Unmarshal(preparedProviderBody(t, ctx, request.ChatRequest), &payload); err != nil {
				t.Fatalf("decode provider body: %v", err)
			}
			if payload["max_completion_tokens"] != float64(5) {
				t.Fatalf("max_completion_tokens = %v, want 5", payload["max_completion_tokens"])
			}
		})
	}
}

// OpenAI and Azure OpenAI refuse Responses limits below 16; Claude accepts any
// positive limit.
func TestResponsesOutputMinimumFollowsTheProvider(t *testing.T) {
	for _, item := range []struct {
		model string
		limit int
		ok    bool
	}{
		{"provider:openai gpt-5.5", 15, false},
		{"provider:openai gpt-5.5", 16, true},
		{"azure-gpt-5.6-sol", 15, false},
		{"azure-gpt-5.6-sol", 16, true},
		{"anthropic-claude-opus-4-8", 1, true},
	} {
		body := fmt.Sprintf(`{"model":%q,"input":"hi","max_output_tokens":%d}`, item.model, item.limit)
		resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(body)})
		if err != nil {
			t.Fatalf("%s: ResolveRequest returned error: %v", body, err)
		}
		state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
		err = state.Adapter.ValidateRequest(state)
		if item.ok && err != nil || !item.ok && !errors.Is(err, catalog.ErrOutputLimitTooSmall) {
			t.Fatalf("%s: got %v", body, err)
		}
		if item.ok && resolution.OutputTokenLimit() != item.limit {
			t.Fatalf("%s: output limit = %d", body, resolution.OutputTokenLimit())
		}
	}
}

func TestOpenAIAdapterRejectsZeroOutputCaps(t *testing.T) {
	for _, item := range []struct {
		name string
		path string
		body string
	}{
		{
			name: "chat max_completion_tokens",
			path: "/v1/chat/completions",
			body: `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"max_completion_tokens":0}`,
		},
		{
			name: "responses max_output_tokens",
			path: "/v1/responses",
			body: `{"model":"provider:openai gpt-5.5","input":"hi","max_output_tokens":0}`,
		},
	} {
		t.Run(item.name, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{
				Method: "POST",
				Path:   item.path,
				Body:   []byte(item.body),
			})
			if err != nil {
				t.Fatalf("ResolveRequest returned error before adapter validation: %v", err)
			}
			if resolution.OutputTokenLimit() != 0 {
				t.Fatalf("expected catalog to preserve zero output cap, got %d", resolution.OutputTokenLimit())
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := state.Adapter.ValidateRequest(state); !errors.Is(err, catalog.ErrOutputLimitTooSmall) {
				t.Fatalf("expected OpenAI adapter to reject zero output cap, got %v", err)
			}
		})
	}
}

func TestValidateRequestAllowsTextResponsesInput(t *testing.T) {
	for _, item := range []struct {
		name  string
		route openAIAdapterRoute
		body  string
	}{
		{"chat text", openAIAdapterRouteChat, `{"messages":[{"role":"user","content":[{"type":"text","text":"hi"}]}]}`},
		{"responses text", openAIAdapterRouteResponses, `{"input":[{"type":"input_text","text":"summarize"}]}`},
	} {
		t.Run(item.name, func(t *testing.T) {
			if err := validateOpenAIGuardrails(rawAdapterContext(t, item.route, item.body)); err != nil {
				t.Fatalf("expected request to pass: %v", err)
			}
		})
	}
}

func TestValidateRequestAllowsWebSearchOptionsOnlyForChatSearchModels(t *testing.T) {
	err := validateOpenAIGuardrails(openAIAdapterContext{
		Route:               openAIAdapterRouteChat,
		OutputTokenLimit:    16,
		HasWebSearchOptions: true,
		Deployment:          openAIAdapterDeployment{Model: "gpt-5.5"},
	})
	if err == nil || err.Error() != "web_search_options is not supported for the selected deployment" {
		t.Fatalf("expected normal chat model web_search_options rejection, got %v", err)
	}

	err = validateOpenAIGuardrails(openAIAdapterContext{
		Route:               openAIAdapterRouteChat,
		OutputTokenLimit:    16,
		HasWebSearchOptions: true,
		Deployment:          openAIAdapterDeployment{Model: "gpt-5-search-api"},
	})
	if err != nil {
		t.Fatalf("expected search model web_search_options to pass, got %v", err)
	}
}

func TestValidateOpenAIChatWebSearchOptionsPreservesTypedShape(t *testing.T) {
	if err := validateResolvedChat(t, `{
		"model":"gpt-5-search-api",
		"messages":[{"role":"user","content":"hi"}],
		"web_search_options":{
			"search_context_size":"low",
			"user_location":{
				"type":"approximate",
				"approximate":{
					"city":"San Francisco",
					"country":"US",
					"region":"California",
					"timezone":"America/Los_Angeles"
				}
			}
		},
		"max_completion_tokens":100
	}`); err != nil {
		t.Fatalf("expected typed web_search_options to pass: %v", err)
	}

	for _, item := range []struct {
		name string
		body string
		want string
	}{
		{
			name: "unknown option",
			body: `{"model":"gpt-5-search-api","messages":[{"role":"user","content":"hi"}],"web_search_options":{"future_option":true},"max_completion_tokens":100}`,
			want: "web_search_options.future_option is not supported",
		},
		{
			name: "unknown location field",
			body: `{"model":"gpt-5-search-api","messages":[{"role":"user","content":"hi"}],"web_search_options":{"user_location":{"type":"approximate","future_field":true}},"max_completion_tokens":100}`,
			want: "web_search_options.user_location.future_field is not supported",
		},
		{
			name: "unknown approximate field",
			body: `{"model":"gpt-5-search-api","messages":[{"role":"user","content":"hi"}],"web_search_options":{"user_location":{"type":"approximate","approximate":{"postal_code":"94107"}}},"max_completion_tokens":100}`,
			want: "web_search_options.user_location.approximate.postal_code is not supported",
		},
		{
			name: "unpriced search context size",
			body: `{"model":"gpt-5-search-api","messages":[{"role":"user","content":"hi"}],"web_search_options":{"search_context_size":"future"},"max_completion_tokens":100}`,
			want: "web_search_options.search_context_size must be low, medium, or high",
		},
	} {
		t.Run(item.name, func(t *testing.T) {
			err := validateResolvedChat(t, item.body)
			if err == nil || !strings.Contains(err.Error(), item.want) {
				t.Fatalf("expected %q error, got %v", item.want, err)
			}
		})
	}
}

func TestWebSearchPricingRules(t *testing.T) {
	if got := webSearchFixedContentTokensForKind("gpt-4o-mini", "web_search"); got != 8000 {
		t.Fatalf("expected fixed non-preview content tokens, got %d", got)
	}
	if got := webSearchFixedContentTokensForKind("gpt-4.1-mini-2026-01-01", "web_search"); got != 8000 {
		t.Fatalf("expected fixed versioned non-preview content tokens, got %d", got)
	}
	if got := webSearchFixedContentTokensForKind("gpt-4o-mini-search-preview", "web_search"); got != 0 {
		t.Fatalf("search-preview chat model must not use fixed Responses token block, got %d", got)
	}
	if got := webSearchFixedContentTokensForKind("gpt-4.1-mini-search-preview-2026-01-01", "web_search"); got != 0 {
		t.Fatalf("search-preview gpt-4.1-mini slug must not use fixed Responses token block, got %d", got)
	}
	if got := webSearchFixedContentTokensForKind("gpt-4o-mini", "web_search_preview"); got != 0 {
		t.Fatalf("preview tool must not use fixed non-preview token block, got %d", got)
	}

	reasoningPreview := openAIAdapterContext{
		Route: openAIAdapterRouteResponses,
		Deployment: openAIAdapterDeployment{
			Model:              "gpt-5.5",
			ReasoningSupported: true,
		},
		ToolTypes: []string{"web_search_preview"},
	}
	if !webSearchContentTokensBilledAtModelRatesForKind(reasoningPreview, "web_search_preview") {
		t.Fatalf("reasoning-model web_search_preview content tokens should be billed at model rates")
	}
	nonReasoningPreview := reasoningPreview
	nonReasoningPreview.Deployment.Model = "gpt-4o-mini"
	nonReasoningPreview.Deployment.ReasoningSupported = false
	if webSearchContentTokensBilledAtModelRatesForKind(nonReasoningPreview, "web_search_preview") {
		t.Fatalf("non-reasoning web_search_preview content tokens should be free")
	}
	if got := responsesSearchMeter(reasoningPreview); got != MeterOpenAIResponsesWebSearchPreviewCalls {
		t.Fatalf("reasoning preview search should use reasoning preview meter, got %q", got)
	}
	if got := responsesSearchMeter(nonReasoningPreview); got != MeterOpenAIResponsesWebSearchPreviewNonReasoningCalls {
		t.Fatalf("non-reasoning preview search should use non-reasoning preview meter, got %q", got)
	}

	ambiguousSearch := openAIAdapterContext{
		Route: openAIAdapterRouteResponses,
		Deployment: openAIAdapterDeployment{Pricing: billing.Pricing{
			MeterOpenAIResponsesWebSearchCalls:                    {billing.RatePerThousandCalls: "100"},
			MeterOpenAIResponsesWebSearchPreviewNonReasoningCalls: {billing.RatePerThousandCalls: "250"},
		}},
		ToolTypes: []string{"web_search", "web_search_preview"},
	}
	if got := responsesSearchMeter(ambiguousSearch); got != MeterOpenAIResponsesWebSearchPreviewNonReasoningCalls {
		t.Fatalf("expected ambiguous Responses web search tools to choose costlier meter, got %q", got)
	}

	ambiguousSearchWithExpensiveFixedTokens := ambiguousSearch
	ambiguousSearchWithExpensiveFixedTokens.Deployment.Model = "gpt-4o-mini"
	ambiguousSearchWithExpensiveFixedTokens.Deployment.Pricing[billing.MeterInputTokens] = map[string]string{billing.RatePerMillionTokens: "10000000"}
	if got := responsesSearchMeter(ambiguousSearchWithExpensiveFixedTokens); got != MeterOpenAIResponsesWebSearchCalls {
		t.Fatalf("expected fixed 8000 content tokens to make non-preview web_search costlier, got %q", got)
	}

	allowedNonPreviewSearch := ambiguousSearch
	allowedNonPreviewSearch.RawBody = rawJSON(t, `{"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"web_search"}]}}`)
	if got := responsesSearchMeter(allowedNonPreviewSearch); got != MeterOpenAIResponsesWebSearchCalls {
		t.Fatalf("expected allowed_tools to narrow Responses search meter to non-preview, got %q", got)
	}
	allowedPreviewSearch := ambiguousSearch
	allowedPreviewSearch.RawBody = rawJSON(t, `{"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"web_search_preview_2025_03_11"}]}}`)
	if got := responsesSearchMeter(allowedPreviewSearch); got != MeterOpenAIResponsesWebSearchPreviewNonReasoningCalls {
		t.Fatalf("expected versioned allowed_tools preview selector to use preview meter, got %q", got)
	}
	selectedFunction := ambiguousSearch
	selectedFunction.RawBody = rawJSON(t, `{"tool_choice":{"type":"function","name":"lookup"}}`)
	if got := responsesSearchMeter(selectedFunction); got != "" {
		t.Fatalf("expected function tool_choice to remove hosted-search meter, got %q", got)
	}
}

func TestResponsesWebSearchHoldUsesMaxToolCalls(t *testing.T) {
	req := openAIAdapterContext{
		Route: openAIAdapterRouteResponses,
		Deployment: openAIAdapterDeployment{Pricing: billing.Pricing{
			MeterOpenAIResponsesWebSearchCalls: {billing.RatePerThousandCalls: "1000"},
		}},
		RawBody:   rawJSON(t, `{"max_tool_calls":4}`),
		ToolTypes: []string{"web_search"},
	}
	meters := openAIResponsesHostedToolHoldMeters(req)
	if len(meters) != 1 {
		t.Fatalf("expected one web search call meter, got %#v", meters)
	}
	if meters[0].MeterKey != MeterOpenAIResponsesWebSearchCalls || meters[0].Quantity != "4" || !meters[0].HoldRequired {
		t.Fatalf("expected max_tool_calls to scale hold meter, got %#v", meters[0])
	}
}

func TestResponsesPreviewSearchHoldReservesContentPerCall(t *testing.T) {
	req := openAIAdapterContext{
		Route: openAIAdapterRouteResponses,
		Deployment: openAIAdapterDeployment{
			Model:              "gpt-5.5",
			MaxInputTokens:     100,
			ReasoningSupported: true,
			Pricing: billing.Pricing{
				billing.MeterInputTokens:                  {billing.RatePerMillionTokens: "1000000"},
				MeterOpenAIResponsesWebSearchPreviewCalls: {billing.RatePerThousandCalls: "1000"},
			},
		},
		RawBody:   rawJSON(t, `{"max_tool_calls":4}`),
		ToolTypes: []string{"web_search_preview"},
	}

	meters := openAIResponsesHostedToolHoldMeters(req)
	if len(meters) != 2 || meters[0].MeterKey != billing.MeterInputTokens || meters[0].Quantity != "32000" {
		t.Fatalf("expected one call's typical content for each of four calls, got %#v", meters)
	}
	if meters[1].MeterKey != MeterOpenAIResponsesWebSearchPreviewCalls || meters[1].Quantity != "4" || !meters[1].HoldRequired {
		t.Fatalf("expected preview call hold meter quantity 4, got %#v", meters[1])
	}
}

func TestResponsesPreviewSearchNonReasoningUses25DollarMeterWithoutContentTokens(t *testing.T) {
	req := openAIAdapterContext{
		Route: openAIAdapterRouteResponses,
		Deployment: openAIAdapterDeployment{
			Model:          "gpt-4.1",
			MaxInputTokens: 200000,
			Pricing: billing.Pricing{
				billing.MeterInputTokens:                              {billing.RatePerMillionTokens: "1000000"},
				MeterOpenAIResponsesWebSearchPreviewCalls:             {billing.RatePerThousandCalls: "10"},
				MeterOpenAIResponsesWebSearchPreviewNonReasoningCalls: {billing.RatePerThousandCalls: "25"},
			},
		},
		RawBody:              rawJSON(t, `{"max_tool_calls":2}`),
		ToolTypes:            []string{"web_search_preview"},
		ActualWebSearchCalls: 1,
	}

	holdMeters := openAIResponsesHostedToolHoldMeters(req)
	if len(holdMeters) != 1 {
		t.Fatalf("expected only non-reasoning preview call hold meter, got %#v", holdMeters)
	}
	if holdMeters[0].MeterKey != MeterOpenAIResponsesWebSearchPreviewNonReasoningCalls || holdMeters[0].Quantity != "2" || holdMeters[0].RateKey != billing.RatePerThousandCalls {
		t.Fatalf("expected non-reasoning preview hold meter at per-call rate, got %#v", holdMeters[0])
	}

	finalMeters := openAIResponsesHostedToolFinalMeters(req)
	if len(finalMeters) != 1 {
		t.Fatalf("expected only non-reasoning preview call final meter, got %#v", finalMeters)
	}
	if finalMeters[0].MeterKey != MeterOpenAIResponsesWebSearchPreviewNonReasoningCalls || finalMeters[0].Quantity != "1" || finalMeters[0].AmountUSD != "0.025" {
		t.Fatalf("expected non-reasoning preview final meter at $25/1k calls, got %#v", finalMeters[0])
	}
}

// Each pass after a hosted call reads the request's input and every earlier call's content again.
func TestResponsesHoldCoversWhatLaterPassesReadAgain(t *testing.T) {
	pricing := billing.Pricing{
		billing.MeterInputTokens:           {billing.RatePerMillionTokens: "2"},
		billing.MeterCachedInputTokens:     {billing.RatePerMillionTokens: "0.2"},
		MeterOpenAIResponsesWebSearchCalls: {billing.RatePerThousandCalls: "10"},
	}
	req := openAIAdapterContext{
		Route:           openAIAdapterRouteResponses,
		Deployment:      openAIAdapterDeployment{Model: "gpt-5.6-sol", MaxInputTokens: 30000, Pricing: pricing},
		ToolTypes:       []string{"web_search"},
		InputTokenLimit: 5000,
	}
	held := func(meterKey string) string {
		t.Helper()
		quantity := ""
		for _, meter := range openAIHoldMeters(req) {
			if meter.MeterKey == meterKey {
				quantity = meter.Quantity
			}
		}
		return quantity
	}

	// Three passes follow three searches and read 5,000, 13,000 and 21,000 tokens again.
	req.RawBody = rawJSON(t, `{"max_tool_calls":3}`)
	if held(billing.MeterInputTokens) != "24000" || held(billing.MeterCachedInputTokens) != "39000" {
		t.Fatalf("hold = %#v, want 24,000 new and 39,000 cached input tokens", openAIHoldMeters(req))
	}
	// No pass reads more than the deployment's input limit: 5,000, 13,000, 21,000, 29,000, 30,000.
	req.RawBody = rawJSON(t, `{"max_tool_calls":5}`)
	if held(billing.MeterCachedInputTokens) != "98000" {
		t.Fatalf("hold = %#v, want 98,000 cached input tokens", openAIHoldMeters(req))
	}
	// A request whose tool_choice allows no hosted call runs one pass.
	req.RawBody = rawJSON(t, `{"tool_choice":"none"}`)
	if meters := openAIHoldMeters(req); len(meters) != 0 {
		t.Fatalf("hold = %#v, want none", meters)
	}
	// A deployment without a cached input price charges each pass in full.
	delete(pricing, billing.MeterCachedInputTokens)
	req.RawBody = rawJSON(t, `{"max_tool_calls":3}`)
	if held(billing.MeterCachedInputTokens) != "" {
		t.Fatalf("hold = %#v, want no cached input", openAIHoldMeters(req))
	}
	total := 0
	for _, meter := range openAIHoldMeters(req) {
		if meter.MeterKey == billing.MeterInputTokens {
			quantity, _ := strconv.Atoi(meter.Quantity)
			total += quantity
		}
	}
	if total != 63000 {
		t.Fatalf("held input = %d, want 63,000", total)
	}
}

func TestResponsesSearchHoldIncludesVariableContentWhenChoosingTool(t *testing.T) {
	req := openAIAdapterContext{
		Route: openAIAdapterRouteResponses,
		Deployment: openAIAdapterDeployment{
			Model: "gpt-4.1", MaxInputTokens: 1000000,
			Pricing: billing.Pricing{
				billing.MeterInputTokens:                              {billing.RatePerMillionTokens: "2"},
				MeterOpenAIResponsesWebSearchCalls:                    {billing.RatePerThousandCalls: "10"},
				MeterOpenAIResponsesWebSearchPreviewNonReasoningCalls: {billing.RatePerThousandCalls: "25"},
			},
		},
		ToolTypes: []string{"web_search", "web_search_preview"},
	}
	// Ten searches cost $0.10 and $0.16 of content, above ten preview searches' $0.25.
	for _, test := range []struct {
		name, body, tokens, calls string
	}{
		{"default allowance", `{}`, "80000", "10"},
		{"explicit lower cap", `{"max_tool_calls":2}`, "16000", "2"},
	} {
		t.Run(test.name, func(t *testing.T) {
			req.RawBody = rawJSON(t, test.body)
			meters := openAIResponsesHostedToolHoldMeters(req)
			if len(meters) != 2 || meters[0].MeterKey != billing.MeterInputTokens || meters[0].Quantity != test.tokens ||
				meters[1].MeterKey != MeterOpenAIResponsesWebSearchCalls || meters[1].Quantity != test.calls {
				t.Fatalf("expected the costlier tool's calls with their content, got %#v", meters)
			}
			// A reservation estimate must not change the existing ambiguous-call
			// settlement rule or turn estimated search content into a final charge.
			req.ActualWebSearchCalls = 1
			final := openAIResponsesHostedToolFinalMeters(req)
			if len(final) != 1 || final[0].MeterKey != MeterOpenAIResponsesWebSearchPreviewNonReasoningCalls || final[0].Quantity != "1" {
				t.Fatalf("hold selection changed actual settlement: %#v", final)
			}
		})
	}
	req.RawBody = rawJSON(t, `{"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"web_search_preview"}]}}`)
	if meters := openAIResponsesHostedToolHoldMeters(req); len(meters) != 1 || meters[0].MeterKey != MeterOpenAIResponsesWebSearchPreviewNonReasoningCalls {
		t.Fatalf("allowed_tools must exclude unselected content charges: %#v", meters)
	}
	req.RawBody = rawJSON(t, `{"tool_choice":"none"}`)
	if meters := openAIResponsesHostedToolHoldMeters(req); len(meters) != 0 {
		t.Fatalf("disabled hosted tools must not reserve content or calls: %#v", meters)
	}
}

func TestResponsesWebSearchHoldDefaultsOmittedMaxToolCallsToAllowance(t *testing.T) {
	req := openAIAdapterContext{
		Route: openAIAdapterRouteResponses,
		Deployment: openAIAdapterDeployment{Pricing: billing.Pricing{
			MeterOpenAIResponsesWebSearchCalls: {billing.RatePerThousandCalls: "1000"},
		}},
		RawBody:   rawJSON(t, `{}`),
		ToolTypes: []string{"web_search"},
	}
	meters := openAIResponsesHostedToolHoldMeters(req)
	if len(meters) != 1 {
		t.Fatalf("expected one web search call meter, got %#v", meters)
	}
	if meters[0].MeterKey != MeterOpenAIResponsesWebSearchCalls || meters[0].Quantity != "10" || !meters[0].HoldRequired {
		t.Fatalf("expected omitted max_tool_calls to reserve allowance 10, got %#v", meters[0])
	}
}

func TestResponsesWebSearchHoldSkipsCallMeterWhenToolChoiceNone(t *testing.T) {
	req := openAIAdapterContext{
		Route: openAIAdapterRouteResponses,
		Deployment: openAIAdapterDeployment{Pricing: billing.Pricing{
			MeterOpenAIResponsesWebSearchCalls: {billing.RatePerThousandCalls: "1000"},
		}},
		RawBody:   rawJSON(t, `{"tool_choice":"none"}`),
		ToolTypes: []string{"web_search"},
	}
	if meters := openAIResponsesHostedToolHoldMeters(req); len(meters) != 0 {
		t.Fatalf("expected no hosted-tool hold meters when tool_choice is none, got %#v", meters)
	}
}

func TestResponsesWebSearchSettlementUsesActualCalls(t *testing.T) {
	req := openAIAdapterContext{
		Route: openAIAdapterRouteResponses,
		Deployment: openAIAdapterDeployment{Pricing: billing.Pricing{
			MeterOpenAIResponsesWebSearchCalls: {billing.RatePerThousandCalls: "1000"},
		}},
		ToolTypes: []string{"web_search"},
	}
	if meters := openAIResponsesHostedToolFinalMeters(req); len(meters) != 0 {
		t.Fatalf("expected no web search settlement meter without observed calls, got %#v", meters)
	}

	req.ActualWebSearchCalls = 2
	meters := openAIResponsesHostedToolFinalMeters(req)
	if len(meters) != 1 {
		t.Fatalf("expected one web search settlement meter, got %#v", meters)
	}
	if meters[0].MeterKey != MeterOpenAIResponsesWebSearchCalls || meters[0].Quantity != "2" || meters[0].AmountUSD != "2" || meters[0].HoldRequired {
		t.Fatalf("expected settlement quantity 2 charged at call rate, got %#v", meters[0])
	}

	req.RawBody = rawJSON(t, `{"max_tool_calls":1}`)
	meters = openAIResponsesHostedToolFinalMeters(req)
	if len(meters) != 1 || meters[0].Quantity != "2" {
		t.Fatalf("expected settlement to preserve the observed quantity for terminal authorization checks, got %#v", meters)
	}
}

func TestResponsesAmbiguousWebSearchUsesOneCostlierTool(t *testing.T) {
	req := openAIAdapterContext{
		Route: openAIAdapterRouteResponses,
		Deployment: openAIAdapterDeployment{
			Model: "gpt-4o-mini",
			Pricing: billing.Pricing{
				billing.MeterInputTokens:                              {billing.RatePerMillionTokens: "0.000000000001"},
				MeterOpenAIResponsesWebSearchCalls:                    {billing.RatePerThousandCalls: "10"},
				MeterOpenAIResponsesWebSearchPreviewNonReasoningCalls: {billing.RatePerThousandCalls: "25"},
			},
		},
		ToolTypes: []string{"web_search", "web_search_preview"},
		RawBody:   rawJSON(t, `{"max_tool_calls":2}`),
	}
	if got := responsesSearchMeter(req); got != MeterOpenAIResponsesWebSearchPreviewNonReasoningCalls {
		t.Fatalf("expected ambiguous tools to choose preview call meter, got %q", got)
	}
	holdMeters := openAIResponsesHostedToolHoldMeters(req)
	if len(holdMeters) != 1 {
		t.Fatalf("expected exactly one hold meter for costlier ambiguous tool, got %#v", holdMeters)
	}
	if holdMeters[0].MeterKey != MeterOpenAIResponsesWebSearchPreviewNonReasoningCalls || holdMeters[0].Quantity != "2" {
		t.Fatalf("expected preview hold meter quantity 2, got %#v", holdMeters[0])
	}

	req.ActualWebSearchCalls = 1
	settlementMeters := openAIResponsesHostedToolFinalMeters(req)
	if len(settlementMeters) != 1 {
		t.Fatalf("expected exactly one settlement meter for costlier ambiguous tool, got %#v", settlementMeters)
	}
	if settlementMeters[0].MeterKey != MeterOpenAIResponsesWebSearchPreviewNonReasoningCalls || settlementMeters[0].Quantity != "1" {
		t.Fatalf("expected preview settlement meter quantity 1, got %#v", settlementMeters[0])
	}

	req.RawBody = rawJSON(t, `{"max_tool_calls":2,"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"web_search"}]}}`)
	req.ActualWebSearchCalls = 1
	holdMeters = openAIResponsesHostedToolHoldMeters(req)
	if len(holdMeters) != 2 {
		t.Fatalf("expected non-preview fixed content token meter plus call hold meter, got %#v", holdMeters)
	}
	if holdMeters[0].MeterKey != billing.MeterInputTokens || holdMeters[0].Quantity != "16000" {
		t.Fatalf("expected non-preview fixed content token hold for two calls, got %#v", holdMeters[0])
	}
	if holdMeters[1].MeterKey != MeterOpenAIResponsesWebSearchCalls || holdMeters[1].Quantity != "2" {
		t.Fatalf("expected allowed_tools to narrow hold meter to non-preview, got %#v", holdMeters[1])
	}
	settlementMeters = openAIResponsesHostedToolFinalMeters(req)
	if len(settlementMeters) != 2 {
		t.Fatalf("expected non-preview fixed content token meter plus call settlement meter, got %#v", settlementMeters)
	}
	if settlementMeters[0].MeterKey != billing.MeterInputTokens || settlementMeters[0].Quantity != "8000" {
		t.Fatalf("expected non-preview fixed content token settlement for one call, got %#v", settlementMeters[0])
	}
	if settlementMeters[1].MeterKey != MeterOpenAIResponsesWebSearchCalls || settlementMeters[1].Quantity != "1" {
		t.Fatalf("expected allowed_tools to narrow settlement meter to non-preview, got %#v", settlementMeters[1])
	}
}

func TestResponsesNonPreviewWebSearchAddsFixedContentTokensOnlyWhenSelected(t *testing.T) {
	req := openAIAdapterContext{
		Route: openAIAdapterRouteResponses,
		Deployment: openAIAdapterDeployment{
			Model: "gpt-4o-mini",
			Pricing: billing.Pricing{
				billing.MeterInputTokens:           {billing.RatePerMillionTokens: "1000000"},
				MeterOpenAIResponsesWebSearchCalls: {billing.RatePerThousandCalls: "10"},
			},
		},
		ToolTypes:            []string{"web_search"},
		ActualWebSearchCalls: 1,
	}
	meters := openAIResponsesHostedToolFinalMeters(req)
	if len(meters) != 2 {
		t.Fatalf("expected fixed content token meter plus call meter, got %#v", meters)
	}
	if meters[0].MeterKey != billing.MeterInputTokens || meters[0].Quantity != "8000" {
		t.Fatalf("expected fixed 8000 search content tokens, got %#v", meters[0])
	}
	if meters[1].MeterKey != MeterOpenAIResponsesWebSearchCalls || meters[1].Quantity != "1" {
		t.Fatalf("expected web_search call meter, got %#v", meters[1])
	}
}

func TestChatSearchModelPricingRules(t *testing.T) {
	for _, item := range []struct {
		model string
		meter string
	}{
		{"gpt-5-search-api", MeterOpenAIChatCompletionSearchModelCalls},
		{"gpt-5-search-api-2025-10-14", MeterOpenAIChatCompletionSearchModelCalls},
		{"gpt-4o-search-preview", MeterOpenAIChatCompletionSearchPreviewModelCalls},
		{"gpt-4o-mini-search-preview-2025-03-11", MeterOpenAIChatCompletionSearchPreviewModelCalls},
		{"gpt-5-search-api-preview", ""},
	} {
		ctx := openAIAdapterContext{Deployment: openAIAdapterDeployment{Model: item.model}}
		got, _ := chatSearchMeter(ctx)
		if got != item.meter {
			t.Fatalf("expected %s to use meter %q, got %q", item.model, item.meter, got)
		}
	}

	pricing := billing.Pricing{
		MeterOpenAIChatCompletionSearchPreviewModelCalls: {
			RatePerThousandSearchContextLowCalls:    "25",
			RatePerThousandSearchContextMediumCalls: "27",
			RatePerThousandSearchContextHighCalls:   "30",
		},
	}
	if got := searchContextRateKey(pricing, MeterOpenAIChatCompletionSearchPreviewModelCalls, "low"); got != RatePerThousandSearchContextLowCalls {
		t.Fatalf("expected low-context rate key, got %q", got)
	}
	if got := searchContextRateKey(pricing, MeterOpenAIChatCompletionSearchPreviewModelCalls, "unexpected"); got != RatePerThousandSearchContextHighCalls {
		t.Fatalf("expected fallback to highest known context rate key, got %q", got)
	}
}

func toolAdapterContext(t *testing.T, route openAIAdapterRoute, body string) openAIAdapterContext {
	t.Helper()
	var raw map[string]json.RawMessage
	if err := sonic.Unmarshal([]byte(body), &raw); err != nil {
		t.Fatalf("invalid test JSON: %v", err)
	}
	var tools []map[string]json.RawMessage
	if err := sonic.Unmarshal(raw["tools"], &tools); err != nil {
		t.Fatalf("invalid tools JSON: %v", err)
	}
	toolTypes := make([]string, 0, len(tools))
	for _, tool := range tools {
		toolType := rawjson.NormalizedStringField(tool, "type")
		if toolType != "" {
			toolTypes = append(toolTypes, toolType)
		}
	}
	return openAIAdapterContext{Route: route, OutputTokenLimit: 16, RawTools: tools, ToolTypes: toolTypes}
}

func rawAdapterContext(t *testing.T, route openAIAdapterRoute, body string) openAIAdapterContext {
	t.Helper()
	var raw map[string]json.RawMessage
	if err := sonic.Unmarshal([]byte(body), &raw); err != nil {
		t.Fatalf("invalid test JSON: %v", err)
	}
	return openAIAdapterContext{Route: route, OutputTokenLimit: 16, RawBody: raw}
}

func rawJSON(t *testing.T, body string) map[string]json.RawMessage {
	t.Helper()
	var raw map[string]json.RawMessage
	if err := sonic.Unmarshal([]byte(body), &raw); err != nil {
		t.Fatalf("invalid test JSON: %v", err)
	}
	return raw
}

// TestServiceTiersBillAtPublishedPrices replays replies that OpenAI and Azure ran at the tier that
// service_tier named (captures openai/service-tiers and azure/service-tiers). Each settles at the
// deployment of the tier that the reply reports, which for Fast and Ultrafast can be Standard, and
// costs what the provider's published prices for that tier make of the reply's usage, written
// here apart from the catalog.
func TestServiceTiersBillAtPublishedPrices(t *testing.T) {
	catalogtest.UseFallback(t)
	suffixes := map[string]string{"default": "", "flex": "-flex", "fast": "-fast", "ultrafast": "-ultrafast"}
	for _, provider := range []struct {
		capture, prefix string
		// Dollars per million tokens of input, cached input, 30-minute and 12-hour cache writes
		// and output, for each model and tier.
		published map[string]map[string][5]string
	}{
		// https://developers.openai.com/api/docs/pricing on December 3, 2026.
		{"openai/service-tiers", "openai-", map[string]map[string][5]string{
			"gpt-6-luna": {
				"default": {"0.1", "0.01", "0.125", "0.25", "0.5"},
				"flex":    {"0.05", "0.005", "0.0625", "0.125", "0.25"},
				"fast":    {"0.2", "0.02", "0.25", "0.5", "1"},
			},
			"gpt-6.1-sol": {
				"default":   {"2", "0.1", "2.5", "5", "10"},
				"ultrafast": {"12", "0.6", "15", "30", "60"},
			},
		}},
		// Azure's retail prices of Global deployments on December 3, 2026
		// (https://prices.azure.com/api/retail/prices).
		{"azure/service-tiers", "azure-", map[string]map[string][5]string{
			"gpt-5.6-luna": {
				"default": {"0.2", "0.02", "0.25", "0.5", "1.2"},
				"flex":    {"0.1", "0.01", "0.125", "0.25", "0.6"},
			},
		}},
	} {
		exchanges := providerCapture(t, provider.capture)
		if len(exchanges) == 0 {
			t.Fatalf("%s holds no exchange", provider.capture)
		}
		for name, recorded := range exchanges {
			t.Run(provider.capture+"/"+name, func(t *testing.T) {
				model, tier, _ := strings.Cut(name, " ")
				resolution, err := catalog.ResolveRequest(catalog.RequestInput{
					Method: "POST",
					Path:   "/v1/responses",
					Body:   []byte(`{"model":"` + provider.prefix + model + suffixes[tier] + `","input":"Reply with OK.","max_output_tokens":64,"reasoning":{"effort":"low"}}`),
				})
				if err != nil {
					t.Fatal(err)
				}
				state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
				if err := state.Adapter.EstimateHold(state); err != nil {
					t.Fatal(err)
				}
				if err := state.Adapter.IngestResponse(state, &schemas.BifrostResponse{ResponsesResponse: recorded.responsesReply(t)}, nil); err != nil {
					t.Fatalf("recorded reply refused: %v", err)
				}
				if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
					t.Fatal(err)
				}
				var reply struct {
					ServiceTier string `json:"service_tier"`
					Usage       struct {
						InputTokens int `json:"input_tokens"`
						Details     struct {
							Cached    int `json:"cached_tokens"`
							Lifetimes struct {
								ThirtyMinutes int `json:"ttl_30m_tokens"`
								TwelveHours   int `json:"ttl_12h_tokens"`
							} `json:"cache_write_tokens_details"`
						} `json:"input_tokens_details"`
						OutputTokens int `json:"output_tokens"`
					} `json:"usage"`
				}
				if err := json.Unmarshal(recorded.Response.Body, &reply); err != nil {
					t.Fatal(err)
				}
				if executed := ExecutionDeployment(state).ID; executed != provider.prefix+model+suffixes[reply.ServiceTier] {
					t.Fatalf("settled at %s, the reply ran at %s", executed, reply.ServiceTier)
				}
				prices, ok := provider.published[model][reply.ServiceTier]
				if !ok {
					t.Fatalf("no published price for %s at %s", model, reply.ServiceTier)
				}
				usage := reply.Usage
				written := usage.Details.Lifetimes.ThirtyMinutes + usage.Details.Lifetimes.TwelveHours
				want := big.NewRat(0, 1)
				for index, quantity := range []int{
					usage.InputTokens - usage.Details.Cached - written,
					usage.Details.Cached,
					usage.Details.Lifetimes.ThirtyMinutes,
					usage.Details.Lifetimes.TwelveHours,
					usage.OutputTokens,
				} {
					price, ok := new(big.Rat).SetString(prices[index])
					if !ok {
						t.Fatalf("price %q", prices[index])
					}
					want.Add(want, price.Mul(price, big.NewRat(int64(quantity), 1_000_000)))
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
