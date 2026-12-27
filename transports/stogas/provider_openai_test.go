package stogas

import (
	"context"
	"encoding/json"
	"math/big"
	"strconv"
	"strings"
	"testing"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// OpenAI and Azure OpenAI accept Chat limits below 16 (live checks, October 28,
// 2026), so the limit, the hold and the wire all keep the caller's value.
func TestOpenAIWireChatSendsSmallOutputCapsAsGiven(t *testing.T) {
	for _, item := range []struct {
		name string
		body string
	}{
		{"OpenAI max_completion_tokens", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"max_completion_tokens":5}`},
		{"OpenAI max_tokens alias", `{"model":"provider:openai gpt-5.5","messages":[{"role":"user","content":"hi"}],"max_tokens":5}`},
		{"Azure OpenAI", `{"model":"deployment:azure-gpt-5.6-sol","messages":[{"role":"user","content":"hi"}],"max_completion_tokens":5}`},
	} {
		t.Run(item.name, func(t *testing.T) {
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{Method: "POST", Path: "/v1/chat/completions", Body: []byte(item.body)})
			if err != nil {
				t.Fatalf("ResolveRequest returned error: %v", err)
			}
			state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
			if err := ValidateRequest(state); err != nil {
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
			if err := json.Unmarshal(preparedProviderBody(t, ctx), &payload); err != nil {
				t.Fatalf("decode provider body: %v", err)
			}
			if payload["max_completion_tokens"] != float64(5) {
				t.Fatalf("max_completion_tokens = %v, want 5", payload["max_completion_tokens"])
			}
		})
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
			want: "Unknown parameter: 'web_search_options.future_option'.",
		},
		{
			name: "unknown location field",
			body: `{"model":"gpt-5-search-api","messages":[{"role":"user","content":"hi"}],"web_search_options":{"user_location":{"type":"approximate","future_field":true}},"max_completion_tokens":100}`,
			want: "Unknown parameter: 'web_search_options.user_location.future_field'.",
		},
		{
			name: "unknown approximate field",
			body: `{"model":"gpt-5-search-api","messages":[{"role":"user","content":"hi"}],"web_search_options":{"user_location":{"type":"approximate","approximate":{"postal_code":"94107"}}},"max_completion_tokens":100}`,
			want: "Unknown parameter: 'web_search_options.user_location.approximate.postal_code'.",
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

// TestWebSearchCallsPayTheirToolsPrice prices a search at the meter of the tool that ran it. No call names its tool, so
// a request with both of OpenAI's search tools pays the costlier one, unless tool_choice leaves only the other.
func TestWebSearchCallsPayTheirToolsPrice(t *testing.T) {
	both := []string{"web_search", "web_search_preview"}
	pricing := billing.Pricing{
		MeterOpenAIResponsesWebSearchCalls:                    {billing.RatePerThousandCalls: "10"},
		MeterOpenAIResponsesWebSearchPreviewCalls:             {billing.RatePerThousandCalls: "9"},
		MeterOpenAIResponsesWebSearchPreviewNonReasoningCalls: {billing.RatePerThousandCalls: "25"},
	}
	for _, test := range []struct {
		name      string
		reasoning bool
		tools     []string
		choice    string
		want      string
	}{
		{"a search", true, both[:1], ``, MeterOpenAIResponsesWebSearchCalls},
		{"a preview search of a reasoning model", true, both[1:], ``, MeterOpenAIResponsesWebSearchPreviewCalls},
		{"a preview search of another model", false, both[1:], ``, MeterOpenAIResponsesWebSearchPreviewNonReasoningCalls},
		{"both on a reasoning model", true, both, ``, MeterOpenAIResponsesWebSearchCalls},
		{"both on another model", false, both, ``, MeterOpenAIResponsesWebSearchPreviewNonReasoningCalls},
		{"both, the search allowed", false, both, `{"type":"allowed_tools","mode":"auto","tools":[{"type":"web_search"}]}`, MeterOpenAIResponsesWebSearchCalls},
		{"both, the preview allowed", true, both, `{"type":"allowed_tools","mode":"auto","tools":[{"type":"web_search_preview_2025_03_11"}]}`, MeterOpenAIResponsesWebSearchPreviewCalls},
		{"both, a function chosen", false, both, `{"type":"function","name":"lookup"}`, ""},
	} {
		req := openAIAdapterContext{
			Route: openAIAdapterRouteResponses, ToolTypes: test.tools,
			Deployment: openAIAdapterDeployment{ReasoningSupported: test.reasoning, Pricing: pricing},
		}
		if test.choice != "" {
			req.RawBody = rawJSON(t, `{"tool_choice":`+test.choice+`}`)
		}
		if got := responsesSearchMeterForKind(req, responsesSearchKind(req)); got != test.want {
			t.Errorf("%s: %q, want %q", test.name, got, test.want)
		}
	}
}

// TestSearchModelsPayTheirPricedMeter reads from its prices whether a model searches in every Chat Completions
// request, and at which context size.
func TestSearchModelsPayTheirPricedMeter(t *testing.T) {
	pricing := billing.Pricing{
		MeterOpenAIChatCompletionSearchPreviewModelCalls: {
			RatePerThousandSearchContextLowCalls:    "25",
			RatePerThousandSearchContextMediumCalls: "27",
			RatePerThousandSearchContextHighCalls:   "30",
		},
	}
	if got := openAIChatSearchMeter(pricing); got != MeterOpenAIChatCompletionSearchPreviewModelCalls {
		t.Errorf("a preview search model pays %q", got)
	}
	if got := openAIChatSearchMeter(billing.Pricing{MeterOpenAIChatCompletionSearchModelCalls: {billing.RatePerThousandCalls: "10"}}); got != MeterOpenAIChatCompletionSearchModelCalls {
		t.Errorf("a search model pays %q", got)
	}
	if got := openAIChatSearchMeter(billing.Pricing{MeterOpenAIResponsesWebSearchCalls: {billing.RatePerThousandCalls: "10"}}); got != "" {
		t.Errorf("a model that searches on request pays %q", got)
	}
	for size, want := range map[string]string{
		"low": RatePerThousandSearchContextLowCalls, "": RatePerThousandSearchContextMediumCalls, "medium": RatePerThousandSearchContextMediumCalls,
		"high": RatePerThousandSearchContextHighCalls, "future": RatePerThousandSearchContextHighCalls,
	} {
		if got := searchContextRateKey(pricing, MeterOpenAIChatCompletionSearchPreviewModelCalls, size); got != want {
			t.Errorf("context size %q pays %q, want %q", size, got, want)
		}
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

func TestResponsesPreviewSearchNonReasoningUses25DollarMeter(t *testing.T) {
	req := openAIAdapterContext{
		Route: openAIAdapterRouteResponses,
		Deployment: openAIAdapterDeployment{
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

	// Each search holds a hosted call's typical content too, which OpenAI reads free here.
	holdMeters := openAIResponsesHostedToolHoldMeters(req)
	if len(holdMeters) != 2 || holdMeters[0].MeterKey != billing.MeterInputTokens || holdMeters[0].Quantity != "16000" {
		t.Fatalf("expected two calls' content and the non-reasoning preview call hold meter, got %#v", holdMeters)
	}
	if holdMeters[1].MeterKey != MeterOpenAIResponsesWebSearchPreviewNonReasoningCalls || holdMeters[1].Quantity != "2" || holdMeters[1].RateKey != billing.RatePerThousandCalls {
		t.Fatalf("expected non-reasoning preview hold meter at per-call rate, got %#v", holdMeters[1])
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
		Deployment:      openAIAdapterDeployment{MaxInputTokens: 30000, Pricing: pricing},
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

func TestResponsesSearchHoldTakesTheCostlierCalls(t *testing.T) {
	req := openAIAdapterContext{
		Route: openAIAdapterRouteResponses,
		Deployment: openAIAdapterDeployment{
			MaxInputTokens: 1000000,
			Pricing: billing.Pricing{
				billing.MeterInputTokens:                              {billing.RatePerMillionTokens: "2"},
				MeterOpenAIResponsesWebSearchCalls:                    {billing.RatePerThousandCalls: "10"},
				MeterOpenAIResponsesWebSearchPreviewNonReasoningCalls: {billing.RatePerThousandCalls: "25"},
			},
		},
		ToolTypes: []string{"web_search", "web_search_preview"},
	}
	// Every search holds the same content, so the hold takes the tool with the costlier calls: ten
	// preview searches cost $0.25 and ten searches $0.10.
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
				meters[1].MeterKey != MeterOpenAIResponsesWebSearchPreviewNonReasoningCalls || meters[1].Quantity != test.calls {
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
	req.RawBody = rawJSON(t, `{"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"web_search"}]}}`)
	if meters := openAIResponsesHostedToolHoldMeters(req); len(meters) != 2 || meters[1].MeterKey != MeterOpenAIResponsesWebSearchCalls {
		t.Fatalf("allowed_tools must hold only the selected tool's calls: %#v", meters)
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
					Body:   []byte(`{"model":"deployment:` + provider.prefix + model + suffixes[tier] + `","input":"Reply with OK.","max_output_tokens":64,"reasoning":{"effort":"low"}}`),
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
