package catalog

import (
	"fmt"

	"github.com/maximhq/bifrost/transports/stogas/billing"
)

const (
	meterAnthropicWebSearchCalls = "anthropic_web_search_calls"
	// MeterAzureWebSearchCalls counts the requests that Azure's web search sends to Microsoft's Web IQ
	// for a request, which Azure bills each.
	MeterAzureWebSearchCalls = "azure_web_search_calls"
	// MeterGoogleSearchCalls counts the searches that Grounding with Google Search runs for a
	// request, which Google bills each.
	MeterGoogleSearchCalls = "google_search_calls"
	// MeterGoogleEnterpriseWebSearchCalls counts the searches that Web Grounding for Enterprise
	// runs for a request, which Google bills each.
	MeterGoogleEnterpriseWebSearchCalls = "google_enterprise_web_search_calls"
	// MeterGoogleMapsCalls counts the queries that Grounding with Google Maps runs for a request, which
	// Google bills each.
	MeterGoogleMapsCalls = "google_maps_calls"
	// MeterGoogleVertexAISearchCalls counts the requests that Gemini grounds with a data store of
	// Agent Search, which Google bills each.
	MeterGoogleVertexAISearchCalls                        = "google_vertex_ai_search_calls"
	MeterOpenAIChatCompletionSearchModelCalls             = "openai_chat_completion_search_model_calls"
	MeterOpenAIChatCompletionSearchPreviewModelCalls      = "openai_chat_completion_search_preview_model_calls"
	meterOpenAIResponsesWebSearchCalls                    = "openai_responses_web_search_calls"
	meterOpenAIResponsesWebSearchPreviewCalls             = "openai_responses_web_search_preview_calls"
	meterOpenAIResponsesWebSearchPreviewNonReasoningCalls = "openai_responses_web_search_preview_non_reasoning_calls"
	meterOpenAIResponsesFileSearchCalls                   = "openai_responses_file_search_calls"
	ratePerThousandSearchContextHighCalls                 = "per_1k_search_context_high_calls"
	ratePerThousandSearchContextLowCalls                  = "per_1k_search_context_low_calls"
	ratePerThousandSearchContextMediumCalls               = "per_1k_search_context_medium_calls"
)

var tokenPricingMeters = map[string]bool{
	billing.MeterInputTokens:              true,
	billing.MeterCachedInputTokens:        true,
	billing.MeterCacheWriteInputTokens:    true,
	billing.MeterCacheWrite5mInputTokens:  true,
	billing.MeterCacheWrite1hInputTokens:  true,
	billing.MeterCacheWrite12hInputTokens: true,
	billing.MeterOutputTokens:             true,
	billing.MeterReasoningTokens:          true,
}

var callPricingMeters = map[string]bool{
	meterAnthropicWebSearchCalls:                          true,
	MeterAzureWebSearchCalls:                              true,
	MeterGoogleSearchCalls:                                true,
	MeterGoogleEnterpriseWebSearchCalls:                   true,
	MeterGoogleMapsCalls:                                  true,
	MeterGoogleVertexAISearchCalls:                        true,
	MeterOpenAIChatCompletionSearchModelCalls:             true,
	meterOpenAIResponsesWebSearchCalls:                    true,
	meterOpenAIResponsesWebSearchPreviewCalls:             true,
	meterOpenAIResponsesWebSearchPreviewNonReasoningCalls: true,
	meterOpenAIResponsesFileSearchCalls:                   true,
}

func validateDeploymentPricing(owner, providerID string, claude bool, route compiledDeploymentRoute, checks *valueChecks) error {
	pricing := route.Pricing
	for _, required := range []string{
		billing.MeterInputTokens,
		billing.MeterOutputTokens,
	} {
		if len(pricing[required]) == 0 {
			return fmt.Errorf("%s is missing required pricing meter %s", owner, required)
		}
	}
	if (route.Capabilities.ImplicitPromptCaching || route.Capabilities.ExplicitPromptCaching) &&
		len(pricing[billing.MeterCachedInputTokens]) == 0 {
		return fmt.Errorf("%s is missing required pricing meter %s", owner, billing.MeterCachedInputTokens)
	}
	for meterKey, rates := range pricing {
		switch {
		case tokenPricingMeters[meterKey]:
			if !checks.tokenRates(rates) {
				return fmt.Errorf("%s has invalid token rates for %s", owner, meterKey)
			}
		case callPricingMeters[meterKey]:
			if !checks.exactRates(rates, billing.RatePerThousandCalls) {
				return fmt.Errorf("%s has invalid call rates for %s", owner, meterKey)
			}
		case meterKey == MeterOpenAIChatCompletionSearchPreviewModelCalls:
			if !checks.exactRates(
				rates,
				ratePerThousandSearchContextLowCalls,
				ratePerThousandSearchContextMediumCalls,
				ratePerThousandSearchContextHighCalls,
			) {
				return fmt.Errorf("%s has invalid search-context rates for %s", owner, meterKey)
			}
		default:
			return fmt.Errorf("%s uses unsupported pricing meter %s", owner, meterKey)
		}
	}
	// Claude reports every cache write by its lifetime, and billing an unpriced write as ordinary
	// input would undercharge it. OpenAI's format reports its 12-hour writes apart from the default
	// ones, which a deployment that prices the longer lifetime prices too.
	if claude {
		if len(pricing[billing.MeterCacheWriteInputTokens]) > 0 || len(pricing[billing.MeterCacheWrite12hInputTokens]) > 0 {
			return fmt.Errorf("%s uses OpenAI cache-write pricing", owner)
		}
		for _, required := range []string{
			billing.MeterCacheWrite5mInputTokens,
			billing.MeterCacheWrite1hInputTokens,
		} {
			if len(pricing[required]) == 0 {
				return fmt.Errorf("%s is missing Anthropic pricing meter %s", owner, required)
			}
		}
	} else if len(pricing[billing.MeterCacheWrite5mInputTokens]) > 0 ||
		len(pricing[billing.MeterCacheWrite1hInputTokens]) > 0 {
		return fmt.Errorf("%s uses Anthropic cache-write meters", owner)
	} else if len(pricing[billing.MeterCacheWrite12hInputTokens]) > 0 && len(pricing[billing.MeterCacheWriteInputTokens]) == 0 {
		return fmt.Errorf("%s prices 12-hour cache writes without default ones", owner)
	}
	return nil
}

func (c *valueChecks) tokenRates(rates map[string]string) bool {
	if _, ok := rates[billing.RatePerMillionTokens]; !ok {
		return false
	}
	for key, raw := range rates {
		if _, isContextRate := billing.ContextCutoff(key); key != billing.RatePerMillionTokens && !isContextRate {
			return false
		}
		if !c.rate(raw) {
			return false
		}
	}
	return true
}

func (c *valueChecks) exactRates(rates map[string]string, keys ...string) bool {
	if len(rates) != len(keys) {
		return false
	}
	for _, key := range keys {
		if !c.rate(rates[key]) {
			return false
		}
	}
	return true
}
