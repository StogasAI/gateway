package stogas

import (
	"strconv"
	"strings"

	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// gatewayPromptCache returns what the gateway asks the pair's provider to cache for the client's
// request (Pair.promptCache): the lifetime of the cache entries, off for no write, or "" where the
// request leaves nothing to the gateway or the pair's policy and deployment ask for nothing. Claude's
// marks and OpenAI's breakpoints decide on every deployment, also on one that does not take them,
// and so does OpenAI's explicit mode, which asks for no write beside its breakpoints. OpenAI's other
// options tune an automatic cache, so on a deployment that has none, as Claude, the policy's marks
// stand in for it.
func gatewayPromptCache(resolution *catalog.ResolvedRequest) string {
	mode := resolution.PromptCaching()
	if mode == "" {
		return ""
	}
	raw := resolution.RawBody()
	if anthropicRawRequestContainsCacheControl(resolution.Route, raw) || anthropicToolCacheControlExists(resolution.RawTools()) {
		return ""
	}
	if breakpoints, err := validatePromptCacheBreakpoints(rawPromptContent(resolution.Route, raw)); err != nil || breakpoints.total > 0 {
		return ""
	}
	options, _ := rawObject(raw["prompt_cache_options"])
	if rawString(options["mode"]) == "explicit" {
		return ""
	}
	asks := len(options["mode"]) > 0 || len(options["ttl"]) > 0 || resolution.Prewarms()
	if asks && resolution.Deployment.Capabilities.ImplicitPromptCaching {
		return ""
	}
	return mode
}

// promptCacheWriteMeter is the meter of a cache write that lasts the lifetime.
func promptCacheWriteMeter(lifetime string) string {
	switch lifetime {
	case policy.PromptCaching12h:
		return billing.MeterCacheWrite12hInputTokens
	case policy.PromptCaching1h:
		return billing.MeterCacheWrite1hInputTokens
	}
	return billing.MeterCacheWrite5mInputTokens
}

// setGatewayPromptCache has a body that sets nothing about caching ask its provider for the mode.
func setGatewayPromptCache(body []byte, resolution *catalog.ResolvedRequest, mode string) ([]byte, error) {
	switch {
	case mode == policy.PromptCachingOff && resolution.RunsGeminiModel():
		return providerutils.SetJSONField(body, "cacheControl", geminiNoCacheWrite)
	case mode == policy.PromptCachingOff:
		// OpenAI's explicit mode without a breakpoint writes nothing (capture
		// openai/prompt-cache-prewarm), as on Kimi (capture aws/chat-completions-prompt-caching).
		return providerutils.SetJSONField(body, "prompt_cache_options", map[string]string{"mode": "explicit"})
	case mode == policy.PromptCaching12h:
		return setLongPromptCache(body)
	}
	return markAnthropicPromptCache(body, mode)
}

// setLongPromptCache has an OpenAI Responses body that sets nothing about caching write its cache
// entries for 12 hours. The default implicit mode stays, which caches the end of the prompt.
func setLongPromptCache(body []byte) ([]byte, error) {
	return providerutils.SetJSONField(body, "prompt_cache_options", map[string]string{"ttl": promptCacheTTL12h})
}

// keepPrewarm has a prewarm's body say so. Core leaves prompt_cache_options out for a model whose
// name it does not know to take them, and the request would then generate a reply and bill it.
func keepPrewarm(body []byte) ([]byte, error) {
	if providerutils.GetJSONField(body, "prompt_cache_options.prewarm").Bool() {
		return body, nil
	}
	return providerutils.SetJSONField(body, "prompt_cache_options.prewarm", true)
}

// markAnthropicPromptCache has Claude cache a Messages body that marks nothing, in entries that
// last the lifetime. The top-level mark caches the request up to its last block that a cache can
// end at, which Claude chooses, so each turn of a conversation reads the turns before it. A mark at
// the end of the system prompt, or of the tools where no system block takes one, also caches that
// prefix on its own, so that a new conversation with the same system prompt and tools reads it.
// Claude bills each written token once, however many marks a request holds, and writes nothing
// shorter than its smallest cache entry. Five minutes is every Claude platform's default lifetime,
// so only an hour is named.
func markAnthropicPromptCache(body []byte, lifetime string) ([]byte, error) {
	mark := map[string]string{"type": "ephemeral"}
	if lifetime == policy.PromptCaching1h {
		mark["ttl"] = lifetime
	}
	body, err := providerutils.SetJSONField(body, "cache_control", mark)
	if err != nil {
		return nil, err
	}
	system := providerutils.GetJSONField(body, "system")
	if strings.HasPrefix(system.Raw, `"`) && system.String() != "" {
		return providerutils.SetJSONField(body, "system", []map[string]any{{"type": "text", "text": system.String(), "cache_control": mark}})
	}
	last := -1
	for index, block := range system.Array() {
		if block.Get("type").String() == "text" && block.Get("text").String() != "" {
			last = index
		}
	}
	if last >= 0 {
		return providerutils.SetJSONField(body, "system."+strconv.Itoa(last)+".cache_control", mark)
	}
	if tools := providerutils.GetJSONField(body, "tools").Array(); len(tools) > 0 {
		return providerutils.SetJSONField(body, "tools."+strconv.Itoa(len(tools)-1)+".cache_control", mark)
	}
	return body, nil
}
