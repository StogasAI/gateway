package stogas

import (
	"encoding/json"
	"maps"
	"math"
	"slices"
	"strings"

	"github.com/bytedance/sonic"
	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

const (
	anthropicAdapterRouteChat      anthropicAdapterRoute = "chat-completions"
	anthropicAdapterRouteResponses anthropicAdapterRoute = "responses"

	meterAnthropicWebSearchCalls = "anthropic_web_search_calls"
)

type anthropicAdapterRoute string

type anthropicAdapterDeployment struct {
	Model           string
	MaxInputTokens  int
	MaxOutputTokens int
	Pricing         billing.Pricing
}

type anthropicAdapterContext struct {
	Route                 anthropicAdapterRoute
	Deployment            anthropicAdapterDeployment
	InputTokenLimit       int
	OutputTokenLimit      int
	ToolChoiceAllowsCalls bool
	// ToolTypes are the types of the tools whose calls can run (catalog.ResolvedRequest.CallableToolTypes).
	ToolTypes            []string
	RawBody              map[string]json.RawMessage
	RawTools             []map[string]json.RawMessage
	ActualWebSearchCalls int
	// WaitingCalls holds the tool of each call that the input leaves for Claude to run before its
	// first pass (catalog.ResolvedRequest.WaitingCalls).
	WaitingCalls []catalog.HostedTool
	// MCPListsTaken reports a deployment whose connector takes back a server's tool list.
	MCPListsTaken bool
	// PromptCache is the lifetime of the cache entries that the gateway's marks ask for, or "".
	PromptCache string
}

func (a AnthropicAdapter) ValidateRequest(state *State) error {
	if err := a.DefaultAdapter.ValidateRequest(state); err != nil {
		return err
	}
	if err := validateAnthropicOutputTokenLimit(state); err != nil {
		return err
	}
	if err := validateAnthropicContextManagement(state); err != nil {
		return err
	}
	if err := validateAnthropicChatCompletionPolicy(state); err != nil {
		return err
	}
	return validateAnthropicResponsesPolicy(state)
}

// validateTaskBudget checks the form of Claude's task budget. It is advisory and never changes the
// hold, so the provider owns which models accept it and its minimum.
func validateTaskBudget(raw json.RawMessage) error {
	if !rawJSONValueSet(raw) {
		return nil
	}
	taskBudget, ok := rawObject(raw)
	if !ok {
		return invalidRequest("task_budget must be an object")
	}
	if !onlyRawKeysOptional(taskBudget, "type", "total", "remaining") {
		return invalidRequest("task_budget supports only type, total, and remaining")
	}
	if rawString(taskBudget["type"]) != "tokens" {
		return invalidRequest("task_budget.type must be tokens")
	}
	if _, exists, err := rawInteger(taskBudget["total"], "task_budget.total"); err != nil {
		return err
	} else if !exists {
		return invalidRequest("task_budget.total is required")
	}
	_, _, err := rawInteger(taskBudget["remaining"], "task_budget.remaining")
	return err
}

func validateAnthropicContextManagement(state *State) error {
	if state == nil || state.Resolution == nil {
		return catalog.ErrUnsupportedRequest
	}
	raw := state.Resolution.RawBody()["context_management"]
	if !rawJSONValueSet(raw) {
		return nil
	}
	contextManagement, ok := rawObject(raw)
	if !ok || contextManagement == nil {
		return invalidRequest("context_management must be an object")
	}
	if !onlyRawKeysOptional(contextManagement, "edits") {
		return invalidRequest("context_management supports only edits")
	}
	var rawEdits []json.RawMessage
	if err := sonic.Unmarshal(contextManagement["edits"], &rawEdits); err != nil || len(rawEdits) == 0 {
		return invalidRequest("context_management.edits must be a non-empty array")
	}
	seen := make(map[string]struct{}, len(rawEdits))
	for _, rawEdit := range rawEdits {
		edit, ok := rawObject(rawEdit)
		if !ok || edit == nil {
			return invalidRequest("context_management.edits[] must be an object")
		}
		editType := rawString(edit["type"])
		if editType == "" {
			return invalidRequest("context_management.edits[].type is required")
		}
		if _, duplicate := seen[editType]; duplicate {
			return invalidRequest("context_management edit types must be unique")
		}
		seen[editType] = struct{}{}
		switch editType {
		case string(anthropicprovider.ContextManagementEditTypeClearThinking):
			if err := validateAnthropicClearThinkingEdit(edit); err != nil {
				return err
			}
		case string(anthropicprovider.ContextManagementEditTypeClearToolUses):
			if err := validateAnthropicClearToolUsesEdit(edit); err != nil {
				return err
			}
		case string(anthropicprovider.ContextManagementEditTypeCompact):
			if err := validateAnthropicCompactEdit(edit); err != nil {
				return err
			}
		default:
			return invalidRequest("context_management.edits[].type is not supported")
		}
	}
	return nil
}

func validateAnthropicClearThinkingEdit(edit map[string]json.RawMessage) error {
	if !onlyRawKeysOptional(edit, "type", "keep") {
		return invalidRequest("clear_thinking_20251015 supports only type and keep")
	}
	keep, exists := edit["keep"]
	if !exists {
		return nil
	}
	if rawString(keep) == "all" {
		return nil
	}
	object, ok := rawObject(keep)
	if !ok || object == nil {
		return invalidRequest("clear_thinking_20251015.keep must be all or an object")
	}
	switch rawString(object["type"]) {
	case "all":
		if !onlyRawKeysOptional(object, "type") {
			return invalidRequest("clear_thinking_20251015.keep type all supports no other fields")
		}
		return nil
	case "thinking_turns":
		if !onlyRawKeysOptional(object, "type", "value") {
			return invalidRequest("clear_thinking_20251015.keep supports only type and value")
		}
		value, exists, err := rawInteger(object["value"], "clear_thinking_20251015.keep.value")
		if err != nil {
			return err
		}
		if !exists || value < 1 {
			return invalidRequest("clear_thinking_20251015.keep.value must be a positive integer")
		}
		return nil
	default:
		return invalidRequest("clear_thinking_20251015.keep.type must be all or thinking_turns")
	}
}

func validateAnthropicClearToolUsesEdit(edit map[string]json.RawMessage) error {
	if err := rejectUnknownRawKeys(edit, "clear_tool_uses_20250919", "type", "clear_at_least", "clear_tool_inputs", "exclude_tools", "keep", "trigger"); err != nil {
		return err
	}
	if raw, exists := edit["clear_at_least"]; exists && !rawJSONIsNull(raw) {
		if err := validateAnthropicTypeCount(raw, "clear_tool_uses_20250919.clear_at_least", "input_tokens"); err != nil {
			return err
		}
	}
	if raw, exists := edit["clear_tool_inputs"]; exists && !rawJSONIsNull(raw) {
		var boolean bool
		if err := sonic.Unmarshal(raw, &boolean); err != nil {
			if err := validateAnthropicToolNameArray(raw, "clear_tool_uses_20250919.clear_tool_inputs"); err != nil {
				return invalidRequest("clear_tool_uses_20250919.clear_tool_inputs must be a boolean or an array of tool names")
			}
		}
	}
	if raw, exists := edit["exclude_tools"]; exists && !rawJSONIsNull(raw) {
		if err := validateAnthropicToolNameArray(raw, "clear_tool_uses_20250919.exclude_tools"); err != nil {
			return err
		}
	}
	if raw, exists := edit["keep"]; exists {
		if err := validateAnthropicTypeCount(raw, "clear_tool_uses_20250919.keep", "tool_uses"); err != nil {
			return err
		}
	}
	if raw, exists := edit["trigger"]; exists {
		if err := validateAnthropicTypeCount(raw, "clear_tool_uses_20250919.trigger", "input_tokens", "tool_uses"); err != nil {
			return err
		}
	}
	return nil
}

func validateAnthropicCompactEdit(edit map[string]json.RawMessage) error {
	if err := rejectUnknownRawKeys(edit, "compact_20260112", "type", "instructions", "pause_after_compaction", "trigger"); err != nil {
		return err
	}
	if raw, exists := edit["instructions"]; exists && !rawJSONIsNull(raw) {
		var value string
		if err := sonic.Unmarshal(raw, &value); err != nil {
			return invalidRequest("compact_20260112.instructions must be a string or null")
		}
	}
	if raw, exists := edit["pause_after_compaction"]; exists {
		if err := validateRawJSONBool(raw, "compact_20260112.pause_after_compaction"); err != nil {
			return err
		}
	}
	if raw, exists := edit["trigger"]; exists && !rawJSONIsNull(raw) {
		if err := validateAnthropicTypeCount(raw, "compact_20260112.trigger", "input_tokens"); err != nil {
			return err
		}
	}
	return nil
}

func validateAnthropicTypeCount(raw json.RawMessage, name string, allowedTypes ...string) error {
	object, ok := rawObject(raw)
	if !ok || object == nil {
		return invalidRequest(name + " must be an object")
	}
	if !onlyRawKeysOptional(object, "type", "value") {
		return invalidRequest(name + " supports only type and value")
	}
	typeValue := rawString(object["type"])
	allowed := false
	for _, candidate := range allowedTypes {
		allowed = allowed || typeValue == candidate
	}
	if !allowed {
		return invalidRequest(name + ".type is not supported")
	}
	value, exists, err := rawInteger(object["value"], name+".value")
	if err != nil {
		return err
	}
	if !exists || value < 0 {
		return invalidRequest(name + ".value must be a non-negative integer")
	}
	return nil
}

func validateAnthropicToolNameArray(raw json.RawMessage, name string) error {
	var names []string
	if err := sonic.Unmarshal(raw, &names); err != nil || names == nil {
		return invalidRequest(name + " must be an array of tool names")
	}
	seen := make(map[string]struct{}, len(names))
	for _, value := range names {
		nameValue := strings.TrimSpace(value)
		if nameValue == "" || strings.ContainsAny(nameValue, "\x00\r\n") {
			return invalidRequest(name + " must contain non-empty tool names")
		}
		if _, duplicate := seen[nameValue]; duplicate {
			return invalidRequest(name + " must not contain duplicate tool names")
		}
		seen[nameValue] = struct{}{}
	}
	return nil
}

func validateAnthropicOutputTokenLimit(state *State) error {
	if state == nil || state.Resolution == nil || state.Resolution.OutputTokenLimit() != 0 {
		return nil
	}
	// A request without output only fills the cache, so it needs marks of its own or the gateway's.
	if anthropicRawRequestContainsCacheControl(state.Resolution.Route, state.Resolution.RawBody()) || gatewayPromptCache(state) != "" {
		return nil
	}
	return state.Resolution.OutputLimitTooSmall(1)
}

func validateAnthropicChatCompletionPolicy(state *State) error {
	if state == nil || state.Resolution == nil || state.Resolution.Route != catalog.RouteChat {
		return nil
	}
	raw := state.Resolution.RawBody()
	if format, ok := rawObject(raw["response_format"]); ok && rawJSONValueSet(raw["response_format"]) && rawString(format["type"]) != "json_schema" {
		return invalidRequest("response_format.type must be json_schema for Anthropic-format deployments")
	}
	// Each of these asks for something in the reply that Claude cannot give. The settings that
	// only tune the reply never reach these checks (catalog.ResolvedRequest.KeepCarriedPreferences),
	// and routing leaves Claude out for logit_bias, as Claude's sampling.logitBias says.
	if err := rejectAnthropicUnsupportedParameters(raw, "logprobs", "top_logprobs", "web_search_options"); err != nil {
		return err
	}
	for _, rawTool := range state.Resolution.RawTools() {
		if rawString(rawTool["type"]) == "mcp_toolset" {
			return invalidRequest("Anthropic MCP connectors are not supported")
		}
	}
	tools, err := validateChatTools(raw["tools"])
	if err != nil {
		return err
	}
	if err := validateChatToolChoice(raw["tool_choice"], tools); err != nil {
		return err
	}
	return nil
}

func validateAnthropicResponsesPolicy(state *State) error {
	if state == nil || state.Resolution == nil || state.Resolution.Route != catalog.RouteResponses {
		return nil
	}
	raw := state.Resolution.RawBody()
	if streamOptions, ok := rawObject(raw["stream_options"]); ok && rawBool(streamOptions["include_obfuscation"]) {
		return invalidRequest("stream_options.include_obfuscation cannot be preserved on Anthropic-format deployments")
	}
	if reasoning, ok := rawObject(raw["reasoning"]); ok {
		// OpenAI's summaries become Claude's summarized thinking, none omits it, and updates asks
		// for Claude's progress updates without reasoning summaries.
		switch value, _ := rawStringValue(reasoning["summary"]); value {
		case "", "auto", "concise", "detailed", "none", anthropicprovider.AnthropicThinkingDisplayUpdates:
		default:
			return invalidRequest("reasoning.summary must be auto, concise, detailed, none or updates for Anthropic-format deployments")
		}
	}
	if err := rejectAnthropicUnsupportedParameters(raw, "top_logprobs"); err != nil {
		return err
	}
	// Each Claude block comes back whole in a reasoning item's encrypted content.
	if err := validateResponsesInclude(raw["include"], "reasoning.encrypted_content"); err != nil {
		return err
	}
	return validateResponsesToolPolicy(state, raw, func(tools []schemas.ResponsesTool) error {
		if responsesHasHostedTool(tools) {
			return validateAnthropicResponsesHostedToolCaps(state, raw, tools)
		}
		if _, ok := raw["max_tool_calls"]; ok {
			return invalidRequest("max_tool_calls is only supported for Anthropic hosted tools")
		}
		return nil
	})
}

func rejectAnthropicUnsupportedParameters(raw map[string]json.RawMessage, names ...string) error {
	for _, name := range names {
		if rawJSONValueSet(raw[name]) {
			return invalidRequest(name + " is not supported for Anthropic-format deployments")
		}
	}
	return nil
}

func validateChatCacheControls(raw map[string]json.RawMessage) error {
	if cacheControl, ok := raw["cache_control"]; ok {
		if err := validateAnthropicCacheControl(cacheControl, "cache_control"); err != nil {
			return err
		}
	}
	if err := validateAnthropicChatMessageCacheControls(raw["messages"]); err != nil {
		return err
	}
	return validateAnthropicToolCacheControls(raw["tools"])
}

func validateAnthropicChatMessageCacheControls(raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	var messages []map[string]json.RawMessage
	if err := sonic.Unmarshal(raw, &messages); err != nil {
		return nil
	}
	for _, message := range messages {
		if _, ok := message["cache_control"]; ok {
			return invalidRequest("messages[].cache_control is not supported")
		}
		for _, block := range rawChatMessageContentBlocks(message) {
			if cacheControl, ok := block["cache_control"]; ok {
				if err := validateAnthropicCacheControl(cacheControl, "messages[].content[].cache_control"); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func validateResponsesCacheControls(raw map[string]json.RawMessage) error {
	if cacheControl, ok := raw["cache_control"]; ok {
		if err := validateAnthropicCacheControl(cacheControl, "cache_control"); err != nil {
			return err
		}
	}
	if err := validateAnthropicResponsesInputCacheControls(raw["input"]); err != nil {
		return err
	}
	return validateAnthropicToolCacheControls(raw["tools"])
}

func validateAnthropicResponsesInputCacheControls(raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	return walkAnthropicResponsesInputCacheControls(raw, "input")
}

func walkAnthropicResponsesInputCacheControls(raw json.RawMessage, path string) error {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" || trimmed[0] == '"' {
		return nil
	}
	switch trimmed[0] {
	case '{':
		object, ok := rawObject(raw)
		if !ok {
			return nil
		}
		// Input validation owns which blocks may carry cache_control.
		if cacheControl, ok := object["cache_control"]; ok {
			if err := validateAnthropicCacheControl(cacheControl, path+".cache_control"); err != nil {
				return err
			}
		}
		if content, ok := object["content"]; ok {
			if err := walkAnthropicResponsesInputCacheControls(content, path+".content"); err != nil {
				return err
			}
		}
	case '[':
		var array []json.RawMessage
		if err := sonic.Unmarshal(raw, &array); err != nil {
			return nil
		}
		for _, child := range array {
			if err := walkAnthropicResponsesInputCacheControls(child, path+"[]"); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateAnthropicToolCacheControls(raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	var tools []map[string]json.RawMessage
	if err := sonic.Unmarshal(raw, &tools); err != nil {
		return nil
	}
	for _, tool := range tools {
		if cacheControl, ok := tool["cache_control"]; ok {
			if err := validateAnthropicCacheControl(cacheControl, "tools[].cache_control"); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateAnthropicCacheControl(raw json.RawMessage, name string) error {
	cacheControl, ok := rawObject(raw)
	if !ok {
		return invalidRequest(name + " must be an object")
	}
	if !onlyRawKeysOptional(cacheControl, "type", "ttl") {
		return invalidRequest(name + " supports only type and ttl")
	}
	if rawString(cacheControl["type"]) != "ephemeral" {
		return invalidRequest(name + ".type must be ephemeral")
	}
	if ttlRaw, ok := cacheControl["ttl"]; ok {
		switch rawString(ttlRaw) {
		case "5m", "1h":
		default:
			return invalidRequest(name + ".ttl must be 5m or 1h")
		}
	}
	return nil
}

func validateAnthropicResponsesHostedToolCaps(state *State, raw map[string]json.RawMessage, tools []schemas.ResponsesTool) error {
	if state == nil || state.Resolution == nil {
		return nil
	}
	// Anthropic's MCP connector takes no cap on its calls, which max_tool_calls would set.
	if rawJSONValueSet(raw["max_tool_calls"]) && responsesToolTypeExists(tools, schemas.ResponsesToolTypeMCP) {
		return invalidRequest("max_tool_calls is not supported beside remote MCP tools on Claude, which takes no cap on their calls")
	}
	if !responsesToolTypeExists(tools, schemas.ResponsesToolTypeWebSearch) && !responsesToolTypeExists(tools, schemas.ResponsesToolTypeWebFetch) {
		return nil
	}
	topLevelCap, hasTopLevelCap, err := rawInteger(raw["max_tool_calls"], "max_tool_calls")
	if err != nil {
		return err
	}
	effectiveTypes := catalog.EffectiveResponsesToolTypes(raw, state.Resolution.ToolTypes())
	hostedToolCount := 0
	for _, rawTool := range state.Resolution.RawTools() {
		rawType := rawString(rawTool["type"])
		if !anthropicResponsesWebSearchToolType(rawType) && !anthropicResponsesWebFetchToolType(rawType) {
			continue
		}
		if anthropicResponsesWebSearchToolType(rawType) && usesToolType(effectiveTypes, "web_search") ||
			anthropicResponsesWebFetchToolType(rawType) && usesToolType(effectiveTypes, "web_fetch") {
			hostedToolCount++
		}
		toolCap, hasToolCap, err := rawInteger(rawTool["max_uses"], "tools[].max_uses")
		if err != nil {
			return err
		}
		if hasToolCap && (toolCap < 1 || toolCap > maxResponsesToolCalls) {
			return invalidRequest("tools[].max_uses is outside the supported range")
		}
		if hasTopLevelCap && hasToolCap && topLevelCap != toolCap {
			return invalidRequest("max_tool_calls conflicts with tools[].max_uses")
		}
	}
	// Claude caps each web tool's calls by itself (capture anthropic/web-search-and-fetch), so a cap
	// on both together has nothing to become: the same cap on each would let twice the calls run.
	if hostedToolCount > 1 && hasTopLevelCap {
		return invalidRequest("max_tool_calls is not supported beside both web_search and web_fetch on Claude, which caps each tool's calls separately. Set max_uses on each tool")
	}
	return nil
}

func (a AnthropicAdapter) SanitizeRequest(state *State) error {
	if err := a.DefaultAdapter.SanitizeRequest(state); err != nil {
		return err
	}
	if state == nil || state.Resolution == nil {
		return catalog.ErrUnsupportedRequest
	}
	state.Resolution.ApplyProviderSamplingParameters()
	if state.Resolution.Deployment.Upstream.ServiceTier == catalog.TierFast {
		state.Resolution.SetSpeed("fast")
	} else {
		state.Resolution.SetSpeed("standard")
	}
	switch state.Resolution.Deployment.Upstream.InferenceGeo {
	case "us":
		state.Resolution.SetExtraParam("inference_geo", "us")
	case "global":
		state.Resolution.SetExtraParam("inference_geo", "global")
	}
	applyAnthropicResponsesToolCap(state)
	return nil
}

func (a AnthropicAdapter) EstimateHold(state *State) error {
	if err := a.DefaultAdapter.EstimateHold(state); err != nil {
		return err
	}
	return estimateAnthropicWireHold(state)
}

func estimateAnthropicWireHold(state *State) error {
	if state == nil || state.Resolution == nil {
		return catalog.ErrUnsupportedRequest
	}
	req := anthropicAdapterContextForState(state)
	inputTokens, outputTokens, err := anthropicTokenHoldQuantities(req)
	if err != nil {
		return err
	}
	tokenFreeMeters := make([]catalog.MeterEstimate, 0, len(state.Hold.Meters))
	for _, meter := range state.Hold.Meters {
		if !isInputTokenMeter(meter.MeterKey) && !isOutputTokenMeter(meter.MeterKey) {
			tokenFreeMeters = append(tokenFreeMeters, meter)
		}
	}
	pricing := effectivePricingForState(state)
	state.Hold.Meters = appendOutputTokenHoldCost(tokenFreeMeters, pricing, outputTokens)
	state.Hold.Meters = append(state.Hold.Meters, anthropicHoldMeters(req, inputTokens)...)
	meters, total, err := canonicalizeHoldMeters(state.Hold.Meters, pricing)
	if err != nil {
		return err
	}
	state.Hold.Meters = meters
	state.Hold.EstimatedUpstreamCostUSD = total
	state.Hold.ReservedTokens = HeldTokens{Input: int64(inputTokens), Output: int64(outputTokens)}
	return nil
}

func (a AnthropicAdapter) IngestChunk(state *State, chunk *schemas.BifrostStreamChunk) error {
	if err := a.DefaultAdapter.IngestChunk(state, chunk); err != nil {
		return err
	}
	observePricedResponsesWebSearchChunk(state, chunk)
	return nil
}

func (a AnthropicAdapter) IngestResponse(state *State, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) error {
	if err := a.DefaultAdapter.IngestResponse(state, resp, bifrostErr); err != nil {
		return err
	}
	observePricedResponsesWebSearchResponse(state, resp)
	return nil
}

func (AnthropicAdapter) CalculateUpstreamCost(state *State) error {
	if state == nil {
		return nil
	}
	if anthropicRefusalUnbilled(state) {
		settleUnbilledRefusal(state)
		return nil
	}
	upstreamCostUSD, err := calculateBaseUpstreamCost(state, anthropicFinalMeters(anthropicAdapterContextForState(state)))
	if err != nil {
		return err
	}
	state.UpstreamCostUSD = upstreamCostUSD
	return nil
}

// anthropicBilledRefusalCategories lists the refusal categories that Anthropic
// bills even when the refusal arrives before any output. Usage reported on any
// other refusal before output, including one without a category, is
// informational. The rule covers every platform that serves Claude, Azure included.
var anthropicBilledRefusalCategories = map[string]bool{
	"bio":                  true,
	"frontier_llm":         true,
	"reasoning_extraction": true,
}

// anthropicRefusalUnbilled applies Anthropic's rule for a refusal before any output, whatever
// reached the client: a client that left can miss output that Anthropic generated and bills.
func anthropicRefusalUnbilled(state *State) bool {
	details, refused := anthropicRefusal(state.Response)
	if !refused || anthropicReplyHasContent(state) {
		return false
	}
	return details == nil || details.Category == nil || !anthropicBilledRefusalCategories[*details.Category]
}

// anthropicReplyHasContent reports whether Claude started its answer, because a refusal comes
// before any output when the reply's content is empty. A Responses reply lists every block that
// Claude started. A Chat stream shows nothing of thinking that it leaves out until the block's
// signature, and the usage counts that thinking.
func anthropicReplyHasContent(state *State) bool {
	if !state.FirstOutputAt.IsZero() || state.Signals != nil && state.Signals.ReasoningTokens() > 0 {
		return true
	}
	result := anthropicResponsesResult(state.Response)
	return result != nil && len(result.Output) > 0
}

func settleUnbilledRefusal(state *State) {
	state.FinalMeters = nil
	state.UpstreamCostUSD = billing.ZeroChargeUSD
}

func anthropicRefusal(response *schemas.BifrostResponse) (*schemas.ResponsesStopDetails, bool) {
	if response == nil {
		return nil, false
	}
	if chat := response.ChatResponse; chat != nil {
		// Chat Completions reports a refusal as content_filter, Claude's only such stop.
		for _, choice := range chat.Choices {
			if choice.FinishReason != nil && *choice.FinishReason == "content_filter" {
				return chat.StopDetails, true
			}
		}
		return nil, false
	}
	result := anthropicResponsesResult(response)
	if result == nil || result.StopReason == nil || *result.StopReason != "refusal" {
		return nil, false
	}
	return result.StopDetails, true
}

// anthropicResponsesResult is a Responses reply, or the one that ends a stream.
func anthropicResponsesResult(response *schemas.BifrostResponse) *schemas.BifrostResponsesResponse {
	if response == nil {
		return nil
	}
	if response.ResponsesResponse == nil && response.ResponsesStreamResponse != nil {
		return response.ResponsesStreamResponse.Response
	}
	return response.ResponsesResponse
}

func (AnthropicAdapter) ValidateRawResponsesToolType(state *State, tool map[string]json.RawMessage) error {
	rawType := rawString(tool["type"])
	if rawType == "mcp" {
		return hostedToolOffered(state, tool)
	}
	if rawType == "custom" {
		return invalidRequest("Custom tools are not supported for Anthropic-format deployments because free-form input formats are not preserved by the provider translation")
	}
	if anthropicResponsesToolTypeSupported(rawType) {
		if err := hostedToolOffered(state, tool); err != nil {
			return err
		}
		if anthropicResponsesWebSearchToolType(rawType) {
			if state != nil && state.Resolution != nil && !usesToolType(state.Resolution.CallableToolTypes(), string(schemas.ResponsesToolTypeWebSearch)) {
				return nil
			}
			if state == nil || state.Resolution == nil {
				return invalidRequest("Hosted tools are not supported for this deployment")
			}
			if _, ok := effectivePricingForState(state)[meterAnthropicWebSearchCalls]; !ok {
				return invalidRequest("Hosted tools are not supported for this deployment")
			}
		}
		return nil
	}
	if strings.HasPrefix(rawType, "web_search_") || strings.HasPrefix(rawType, "web_fetch_") {
		return invalidRequest(rawType + " names no version. Name web_search, web_fetch or a dated version such as " +
			catalog.ClaudeWebToolVersions[catalog.HostedToolWebSearch][0])
	}
	// Anthropic adds code execution by itself where a web tool lets code call it, and its own
	// tool has container hours to bill, which no reply measures.
	if strings.HasPrefix(rawType, "code_execution") || rawType == string(schemas.ResponsesToolTypeCodeInterpreter) {
		return invalidRequest("Claude runs code execution only for a web_search or web_fetch tool that lets code call it; remove the code execution tool")
	}
	if strings.HasPrefix(rawType, "bash_") || strings.HasPrefix(rawType, "text_editor_") {
		return invalidRequest("Claude takes " + catalog.AnthropicBashToolType + " and " + catalog.AnthropicTextEditorToolType + "; name one of them")
	}
	if strings.HasPrefix(rawType, "computer") {
		return invalidRequest("computer tools are not supported")
	}
	if strings.HasPrefix(rawType, "memory") {
		return invalidRequest("memory tools are not supported")
	}
	return invalidRequest("Only function, namespace, " + catalog.AnthropicBashToolType + ", " + catalog.AnthropicTextEditorToolType + ", web_fetch, and priced hosted web search tools are supported")
}

// Messages has no cap across tools, so a max_tool_calls that the client set becomes each hosted
// tool's max_uses. A request without one sends none.
func applyAnthropicResponsesToolCap(state *State) {
	if state == nil || state.Resolution == nil || state.Resolution.Route != catalog.RouteResponses {
		return
	}
	cap, supplied := responsesExplicitMaxToolCalls(state)
	if !supplied {
		return
	}
	toolTypes := state.Resolution.CallableToolTypes()
	if usesToolType(toolTypes, string(schemas.ResponsesToolTypeWebSearch)) {
		state.Resolution.SetResponsesToolMaxUses(cap, schemas.ResponsesToolTypeWebSearch)
	}
	if usesToolType(toolTypes, string(schemas.ResponsesToolTypeWebFetch)) {
		state.Resolution.SetResponsesToolMaxUses(cap, schemas.ResponsesToolTypeWebFetch)
	}
}

func anthropicAdapterContextForState(state *State) anthropicAdapterContext {
	return anthropicAdapterContextForDeployment(state, ExecutionDeployment(state))
}

func anthropicAdapterContextForDeployment(state *State, deployment catalog.Deployment) anthropicAdapterContext {
	if state == nil || state.Resolution == nil {
		return anthropicAdapterContext{}
	}
	pricing := clonePricing(deployment.Pricing)
	return anthropicAdapterContext{
		Route:                 anthropicAdapterRoute(state.Resolution.Route),
		Deployment:            anthropicAdapterDeployment{Model: deployment.Upstream.Model, MaxInputTokens: deployment.MaxInputTokens, MaxOutputTokens: deployment.MaxOutputTokens, Pricing: pricing},
		InputTokenLimit:       state.Resolution.InputTokenLimit(),
		OutputTokenLimit:      state.Resolution.OutputTokenLimit(),
		ToolChoiceAllowsCalls: responsesHostedToolChoiceAllowsCalls(state.Resolution.RawBody()),
		ToolTypes:             state.Resolution.CallableToolTypes(),
		RawBody:               state.Resolution.RawBody(),
		RawTools:              state.Resolution.RawTools(),
		ActualWebSearchCalls:  actualWebSearchCalls(state),
		WaitingCalls:          slices.Collect(maps.Values(state.Resolution.WaitingCalls())),
		MCPListsTaken:         deployment.HostedTools[catalog.HostedToolMCP].RunsMCPToolListing(),
		PromptCache:           gatewayPromptCache(state),
	}
}

// A synchronous server-tool request runs at most ten sampling passes, and the
// hold covers one after each hosted call that it covers. Attempts after
// max_uses, which return errors, and longer loops settle above the hold. Anthropic's
// MCP connector takes no cap on its calls, and neither does the code execution that
// calls a web tool, whose max_uses caps only the tool's own calls, so the hold covers
// every pass for both.
func anthropicSamplingIterationLimit(req anthropicAdapterContext) int {
	if req.Route != anthropicAdapterRouteResponses || !req.ToolChoiceAllowsCalls {
		return 1
	}
	switch {
	case usesToolType(req.ToolTypes, "mcp"), anthropicCodeExecutionRuns(req):
		return 10
	case usesToolType(req.ToolTypes, "web_search") || usesToolType(req.ToolTypes, "web_fetch"):
		return 1 + min(9, anthropicHostedCallsHeld(req, anthropicResponsesHostedToolType))
	}
	return 1
}

func anthropicTokenHoldQuantities(req anthropicAdapterContext) (int, int, error) {
	if req.Deployment.MaxInputTokens <= 0 || req.InputTokenLimit < 0 || req.OutputTokenLimit < 0 {
		return 0, 0, catalog.ErrParameterTooLarge
	}
	passes := anthropicPassInputs(req)
	input := 0
	for _, read := range passes {
		if read > math.MaxInt-input {
			return 0, 0, catalog.ErrParameterTooLarge
		}
		input += read
	}
	output := req.OutputTokenLimit
	// Compaction starts when a pass reads its trigger, and the last pass reads the
	// most. Compaction reads that pass's input once more and writes a summary,
	// which usage reports apart from the output and which only the model's output
	// limit bounds.
	if trigger, ok := anthropicCompactionTrigger(req.RawBody["context_management"]); ok {
		if context := passes[len(passes)-1]; context >= trigger {
			if req.Deployment.MaxOutputTokens <= 0 || context > math.MaxInt-input ||
				req.Deployment.MaxOutputTokens > math.MaxInt-output {
				return 0, 0, catalog.ErrParameterTooLarge
			}
			input += context
			output += req.Deployment.MaxOutputTokens
		}
	}
	if input > math.MaxInt-output {
		return 0, 0, catalog.ErrParameterTooLarge
	}
	return input, output, nil
}

// anthropicPassInputs returns the input that each sampling pass reads: the first
// pass's input and the content of every hosted call before it, within the input
// limit. Anthropic bills each pass's input, so later passes read earlier results
// again. Text that the model writes between calls is short and settles. Every pass
// also reads the tool list of each remote MCP server that the request declares, and
// the result of each call that the input leaves for Claude to run before the first
// pass. A server whose list the input holds, sent back or pinned, adds none where
// the connector takes the list and asks the server no more (capture
// anthropic/mcp-tool-listing), because the input's own count covers it. A web tool that lets code call it makes Anthropic add its code execution
// tool to every pass: Claude Haiku 5.5 read 3,792 more tokens for a fetch and 5,186
// more for a search than with the tool called directly (captures
// anthropic/web-dynamic-filtering and anthropic/web-search-dynamic-filtering). None
// of these has a known size, so each takes what a hosted call typically reads.
func anthropicPassInputs(req anthropicAdapterContext) []int {
	limit := req.Deployment.MaxInputTokens
	first := min(limit, req.InputTokenLimit)
	if anthropicCodeExecutionRuns(req) {
		first += min(limit-first, hostedCallContentTokens)
	}
	if req.Route == anthropicAdapterRouteResponses {
		for _, tool := range req.WaitingCalls {
			read := hostedCallContentTokens
			if tool == catalog.HostedToolWebFetch {
				read = anthropicFetchContentTokens(req)
			}
			first += min(limit-first, read)
		}
		reads := 0
		var listed map[string]bool
		if req.MCPListsTaken {
			listed = mcpListedServers(req.RawBody["input"])
		}
		for _, tool := range req.RawTools {
			if catalog.CanonicalResponsesToolType(rawString(tool["type"])) == schemas.ResponsesToolTypeMCP &&
				!listed[rawString(tool["server_label"])] && (listed == nil || len(tool["pinned_tools"]) == 0) {
				reads++
			}
		}
		first += min(limit-first, reads*hostedCallContentTokens)
	}
	content := anthropicHostedContentHoldTokens(req)
	passes := make([]int, anthropicSamplingIterationLimit(req))
	for calls := range passes {
		passes[calls] = limit
		if content == 0 || calls <= (limit-first)/content {
			passes[calls] = first + calls*content
		}
	}
	return passes
}

func anthropicHoldMeters(req anthropicAdapterContext, inputTokens int) []billing.MeterEstimate {
	cacheWriteMeter := anthropicCacheWriteHoldMeter(req)
	inputMeter := highestInputHoldMeter(req.Deployment.Pricing, cacheWriteMeter)
	cacheReads := 0
	_, _, hasCacheReadRate := billing.PricingRate(req.Deployment.Pricing, billing.MeterCachedInputTokens, billing.TokenRateHighest)
	if cacheWriteMeter != "" && anthropicSamplingIterationLimit(req) > 1 {
		// Server-tool breakpoints always write with the five-minute TTL.
		inputMeter = highestInputHoldMeter(req.Deployment.Pricing, cacheWriteMeter, billing.MeterCacheWrite5mInputTokens)
	}
	if cacheWriteMeter != "" && anthropicSamplingIterationLimit(req) > 1 && hasCacheReadRate &&
		!rawJSONValueSet(req.RawBody["context_management"]) {
		// A hold takes the first pass as a cache miss and the later passes of one
		// request's loop as hits, when the request asked for caching: the passes
		// follow each other within seconds, far inside the cache's lifetime. Each
		// pass reads the previous pass's input from the cache and writes what is
		// new, so the last pass's input is written once and the rest is read. A
		// miss settles above the hold. Context editing changes the prefix, so it
		// keeps the whole input at the write rate.
		passes := anthropicPassInputs(req)
		cacheReads = max(0, inputTokens-passes[len(passes)-1])
	}
	meters := billing.AppendTokenMeterCost(nil, req.Deployment.Pricing, inputMeter, inputTokens-cacheReads, true, billing.TokenRateHighest)
	meters = billing.AppendTokenMeterCost(meters, req.Deployment.Pricing, billing.MeterCachedInputTokens, cacheReads, true, billing.TokenRateHighest)
	if searches := anthropicSearchesHeld(req); searches > 0 {
		meters = billing.AppendCallMeterCost(meters, req.Deployment.Pricing, meterAnthropicWebSearchCalls, searches, true)
	}
	return meters
}

func anthropicContextManagementUsesCompaction(raw json.RawMessage) bool {
	_, ok := anthropicCompactionTrigger(raw)
	return ok
}

// anthropicCompactionTrigger returns the input at which the request's compaction
// starts: its trigger, or Anthropic's default of 150,000 tokens.
func anthropicCompactionTrigger(raw json.RawMessage) (int, bool) {
	contextManagement, ok := rawObject(raw)
	if !ok {
		return 0, false
	}
	var edits []map[string]json.RawMessage
	if err := sonic.Unmarshal(contextManagement["edits"], &edits); err != nil {
		return 0, false
	}
	for _, edit := range edits {
		if rawString(edit["type"]) != string(anthropicprovider.ContextManagementEditTypeCompact) {
			continue
		}
		if trigger, ok := rawObject(edit["trigger"]); ok {
			if value, ok := rawIntegerValue(trigger["value"]); ok {
				return value, true
			}
		}
		return 150000, true
	}
	return 0, false
}

// anthropicCodeExecutionRuns reports whether the model may call a web tool that lets code call it,
// or the input leaves a run of that code to Claude.
func anthropicCodeExecutionRuns(req anthropicAdapterContext) bool {
	if req.Route != anthropicAdapterRouteResponses ||
		!req.ToolChoiceAllowsCalls && !slices.Contains(req.WaitingCalls, catalog.HostedToolCodeInterpreter) {
		return false
	}
	for _, tool := range req.RawTools {
		if catalog.WebToolLetsCodeCall(tool) && usesToolType(req.ToolTypes, string(catalog.CanonicalResponsesToolType(rawString(tool["type"])))) {
			return true
		}
	}
	return false
}

// anthropicHostedContentHoldTokens is the content that one hosted call adds: a
// fetch limited by max_content_tokens adds at most that, and any other call the
// typical amount.
func anthropicHostedContentHoldTokens(req anthropicAdapterContext) int {
	if req.Route != anthropicAdapterRouteResponses || !req.ToolChoiceAllowsCalls {
		return 0
	}
	content := 0
	if usesToolType(req.ToolTypes, "web_search") || usesToolType(req.ToolTypes, "mcp") {
		content = hostedCallContentTokens
	}
	if usesToolType(req.ToolTypes, "web_fetch") {
		content = max(content, anthropicFetchContentTokens(req))
	}
	return content
}

// anthropicFetchContentTokens is the most that one fetch adds: the largest max_content_tokens of
// the request's fetch tools, with the typical amount for one without.
func anthropicFetchContentTokens(req anthropicAdapterContext) int {
	content := 0
	for _, tool := range req.RawTools {
		if !anthropicResponsesWebFetchToolType(strings.TrimSpace(rawString(tool["type"]))) {
			continue
		}
		perUse, ok := rawIntegerValue(tool["max_content_tokens"])
		if !ok || perUse < 1 {
			perUse = hostedCallContentTokens
		}
		content = max(content, perUse)
	}
	return content
}

func anthropicCacheWriteHoldMeter(req anthropicAdapterContext) string {
	if req.PromptCache != "" {
		return promptCacheWriteMeter(req.PromptCache)
	}
	route := catalog.Route(req.Route)
	if !anthropicRawRequestContainsCacheControl(route, req.RawBody) && !anthropicToolCacheControlExists(req.RawTools) {
		return ""
	}
	if anthropicTopLevelCacheControlIs1h(req.RawBody) || anthropicToolCacheControlIs1h(req.RawTools) {
		return billing.MeterCacheWrite1hInputTokens
	}
	switch route {
	case catalog.RouteChat:
		if anthropicChatMessageCacheControlIs1h(req.RawBody["messages"]) {
			return billing.MeterCacheWrite1hInputTokens
		}
	case catalog.RouteResponses:
		if anthropicResponsesInputCacheControlIs1h(req.RawBody["input"]) {
			return billing.MeterCacheWrite1hInputTokens
		}
	}
	return billing.MeterCacheWrite5mInputTokens
}

func anthropicRawRequestContainsCacheControl(route catalog.Route, rawData map[string]json.RawMessage) bool {
	if rawData == nil {
		return false
	}
	if _, ok := rawData["cache_control"]; ok {
		return true
	}
	if anthropicRawArrayObjectsContainDirectKey(rawData["tools"], "cache_control") {
		return true
	}
	switch route {
	case catalog.RouteChat:
		return rawChatCacheControlExists(rawData["messages"])
	case catalog.RouteResponses:
		return rawResponsesCacheControlExists(rawData["input"])
	default:
		return false
	}
}

func anthropicRawArrayObjectsContainDirectKey(raw json.RawMessage, key string) bool {
	if len(raw) == 0 {
		return false
	}
	var values []map[string]json.RawMessage
	if err := sonic.Unmarshal(raw, &values); err != nil {
		return false
	}
	for _, value := range values {
		if _, ok := value[key]; ok {
			return true
		}
	}
	return false
}

func anthropicTopLevelCacheControlIs1h(raw map[string]json.RawMessage) bool {
	if raw == nil {
		return false
	}
	return anthropicCacheControlTTLIs1h(raw["cache_control"])
}

func anthropicToolCacheControlIs1h(tools []map[string]json.RawMessage) bool {
	for _, tool := range tools {
		if anthropicCacheControlTTLIs1h(tool["cache_control"]) {
			return true
		}
	}
	return false
}

func anthropicToolCacheControlExists(tools []map[string]json.RawMessage) bool {
	for _, tool := range tools {
		if rawJSONValueSet(tool["cache_control"]) {
			return true
		}
	}
	return false
}

func anthropicChatMessageCacheControlIs1h(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var messages []map[string]json.RawMessage
	if err := sonic.Unmarshal(raw, &messages); err != nil {
		return false
	}
	for _, message := range messages {
		for _, block := range rawChatMessageContentBlocks(message) {
			if anthropicCacheControlTTLIs1h(block["cache_control"]) {
				return true
			}
		}
	}
	return false
}

func anthropicResponsesInputCacheControlIs1h(raw json.RawMessage) bool {
	return rawResponsesCacheControlMatches(raw, anthropicCacheControlTTLIs1h)
}

func anthropicCacheControlTTLIs1h(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	cacheControl, ok := rawObject(raw)
	if !ok {
		return false
	}
	return rawString(cacheControl["ttl"]) == "1h"
}

func anthropicFinalMeters(req anthropicAdapterContext) []billing.MeterEstimate {
	if req.Route != anthropicAdapterRouteResponses || !usesToolType(req.ToolTypes, "web_search") || req.ActualWebSearchCalls <= 0 {
		return nil
	}
	return billing.AppendCallMeterCost(nil, req.Deployment.Pricing, meterAnthropicWebSearchCalls, req.ActualWebSearchCalls, false)
}

func anthropicResponsesToolTypeSupported(rawType string) bool {
	rawType = strings.TrimSpace(rawType)
	switch rawType {
	case "function", "namespace", catalog.AnthropicBashToolType, catalog.AnthropicTextEditorToolType:
		return true
	default:
		return anthropicResponsesWebSearchToolType(rawType) || anthropicResponsesWebFetchToolType(rawType)
	}
}

// Claude runs web search and web fetch at the version that the type names, and the unversioned
// names get the basic version. Planning sends a version that catalog.ClaudeWebToolVersions does
// not list only with a customer's own credential.
func anthropicResponsesWebSearchToolType(rawType string) bool {
	rawType = strings.TrimSpace(rawType)
	return rawType == "web_search" || strings.HasPrefix(rawType, "web_search_") && catalog.ClaudeWebToolDate(rawType) != ""
}

func anthropicResponsesWebFetchToolType(rawType string) bool {
	rawType = strings.TrimSpace(rawType)
	return rawType == "web_fetch" || strings.HasPrefix(rawType, "web_fetch_") && catalog.ClaudeWebToolDate(rawType) != ""
}

// anthropicSearchesHeld is the number of web searches that the hold covers: every call that the
// tools' caps allow where the model or a waiting run of code may search, and otherwise the searches
// that the input leaves for Claude to run. A search of the input counts toward its tool's cap too.
func anthropicSearchesHeld(req anthropicAdapterContext) int {
	if req.Route != anthropicAdapterRouteResponses || !usesToolType(req.ToolTypes, "web_search") {
		return 0
	}
	if req.ToolChoiceAllowsCalls || slices.Contains(req.WaitingCalls, catalog.HostedToolCodeInterpreter) {
		return anthropicHostedToolHoldQuantity(req)
	}
	searches := 0
	for _, tool := range req.WaitingCalls {
		if tool == catalog.HostedToolWebSearch {
			searches++
		}
	}
	return searches
}

func anthropicHostedToolHoldQuantity(req anthropicAdapterContext) int {
	return anthropicHostedCallsHeld(req, func(rawType string) bool { return strings.HasPrefix(rawType, "web_search") })
}

// anthropicHostedCallsHeld is the number of calls that the hold covers for the
// hosted tools that match and that the request lets Claude call: the sum of their
// caps, with ten for one without, because Claude caps each tool by itself.
func anthropicHostedCallsHeld(req anthropicAdapterContext, hosted func(rawType string) bool) int {
	topLevelQuantity := anthropicResponsesTopLevelMaxToolCallsOrDefaultRaw(req.RawBody)
	quantity := 0
	for _, tool := range req.RawTools {
		rawType := strings.TrimSpace(rawString(tool["type"]))
		if !hosted(rawType) || !usesToolType(req.ToolTypes, string(catalog.CanonicalResponsesToolType(rawType))) {
			continue
		}
		value, ok := rawIntegerValue(tool["max_uses"])
		if !ok || value < 1 {
			value = topLevelQuantity
		}
		quantity += value
	}
	if quantity < 1 {
		return topLevelQuantity
	}
	return quantity
}

func anthropicResponsesHostedToolType(rawType string) bool {
	return strings.HasPrefix(rawType, "web_search") || anthropicResponsesWebFetchToolType(rawType)
}

func anthropicResponsesTopLevelMaxToolCallsOrDefaultRaw(raw map[string]json.RawMessage) int {
	if raw == nil {
		return defaultResponsesHostedToolCalls
	}
	quantity, ok := rawIntegerValue(raw["max_tool_calls"])
	if !ok || quantity < 1 {
		return defaultResponsesHostedToolCalls
	}
	return quantity
}

func usesToolType(toolTypes []string, toolType string) bool {
	for _, candidate := range toolTypes {
		if strings.EqualFold(strings.TrimSpace(candidate), toolType) {
			return true
		}
	}
	return false
}
