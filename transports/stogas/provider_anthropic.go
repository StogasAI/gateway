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
	// Advisor is the deployment of the request's advisor, or nil.
	Advisor *catalog.Deployment
	// WaitingCalls holds the tool of each call that the input leaves for Claude to run before its
	// first pass (catalog.ResolvedRequest.WaitingCalls).
	WaitingCalls []catalog.HostedTool
	// MCPListsTaken reports a deployment whose connector takes back a server's tool list.
	MCPListsTaken bool
	// PromptCache is the lifetime of the cache entries that the gateway's marks ask for, or "".
	PromptCache string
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
	advice, adviceTokens := anthropicAdvisorHold(req)
	state.Hold.Meters = append(state.Hold.Meters, advice...)
	meters, total, err := canonicalizeHoldMeters(state.Hold.Meters, pricing)
	if err != nil {
		return err
	}
	state.Hold.Meters = meters
	state.Hold.EstimatedUpstreamCostUSD = total
	state.Hold.ReservedTokens = HeldTokens{Input: int64(inputTokens), Output: int64(outputTokens)}.plus(adviceTokens)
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
				return choice.StopDetails, true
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

// Messages has no cap across tools, so a max_tool_calls that the client set becomes each hosted
// tool's max_uses, unless the tool's own is lower. A request without one sends none.
func applyAnthropicResponsesToolCap(state *State) {
	if state == nil || state.Resolution == nil || state.Resolution.Route != catalog.RouteResponses {
		return
	}
	cap, supplied := responsesExplicitMaxToolCalls(state)
	if !supplied {
		return
	}
	toolTypes := state.Resolution.CallableToolTypes()
	for _, tool := range []schemas.ResponsesToolType{schemas.ResponsesToolTypeWebSearch, schemas.ResponsesToolTypeWebFetch, schemas.ResponsesToolTypeAdvisor} {
		if usesToolType(toolTypes, string(tool)) {
			state.Resolution.CapHostedToolUses(cap, tool)
		}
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
		Advisor:               deployment.Advisor,
		WaitingCalls:          slices.Collect(maps.Values(state.Resolution.WaitingCalls())),
		MCPListsTaken:         deployment.HostedTools[catalog.HostedToolMCP].RunsMCPToolListing(),
		PromptCache:           state.promptCache,
	}
}

// A synchronous server-tool request runs at most ten sampling passes, and the
// hold covers one after each hosted call that it covers. Attempts after
// max_uses, which return errors, and longer loops settle above the hold. Claude reads the
// conversation once more after it searched for tools that the request defers (capture
// anthropic/own-tool-search), and one search loads up to five of them, so the hold covers one
// search. Anthropic's MCP connector takes no cap on its calls, and neither does its code
// execution, for which the max_uses of a web tool caps only the tool's own calls, so the hold
// covers every pass for both.
func anthropicSamplingIterationLimit(req anthropicAdapterContext) int {
	if req.Route != anthropicAdapterRouteResponses || !req.ToolChoiceAllowsCalls {
		return 1
	}
	switch {
	case usesToolType(req.ToolTypes, "mcp"), anthropicCodeExecutionRuns(req):
		return 10
	}
	searches := 0
	if usesToolType(req.ToolTypes, "tool_search") && slices.ContainsFunc(req.RawTools, func(tool map[string]json.RawMessage) bool {
		hosted, _ := catalog.HostedToolOf(tool)
		return hosted == catalog.HostedToolToolSearch
	}) {
		searches = 1
	}
	if usesToolType(req.ToolTypes, "web_search") || usesToolType(req.ToolTypes, "web_fetch") {
		searches += anthropicHostedCallsHeld(req, anthropicResponsesHostedToolType)
	}
	return 1 + min(9, searches+anthropicAdvisorCallsHeld(req))
}

const (
	// Anthropic has the model ask its advisor before it settles on an approach and again before it
	// declares the task done, which gives two calls for a request that sets no cap.
	anthropicAdvisorCalls = 2
	// What Anthropic writes besides the conversation: 980 tokens in each pass of a model that has an
	// advisor, and 1,605 for the advisor itself (Claude Haiku 5.5, capture anthropic/advisor).
	anthropicAdvisorToolTokens, anthropicAdvisorPromptTokens = 1000, 2000
	// The advice of one call, thinking included, without the tool's own max_tokens. Anthropic names
	// 1,400 to 1,800 tokens as typical, and harder tasks settle above the hold.
	anthropicAdviceTokens = 2000
)

// anthropicAdvisorCallsHeld is the number of the advisor's calls that the hold covers where the model may make
// them: the tool's cap, at most ten.
func anthropicAdvisorCallsHeld(req anthropicAdapterContext) int {
	if req.Route != anthropicAdapterRouteResponses || !req.ToolChoiceAllowsCalls || !usesToolType(req.ToolTypes, "advisor") {
		return 0
	}
	if calls, ok := rawIntegerValue(anthropicAdvisorTool(req)["max_uses"]); ok && calls > 0 {
		return min(calls, defaultResponsesHostedToolCalls)
	}
	return anthropicAdvisorCalls
}

// anthropicAdvisorTool is the request's advisor, of which Claude takes one.
func anthropicAdvisorTool(req anthropicAdapterContext) map[string]json.RawMessage {
	for _, tool := range req.RawTools {
		if hosted, _ := catalog.HostedToolOf(tool); hosted == catalog.HostedToolAdvisor {
			return tool
		}
	}
	return nil
}

// anthropicAdviceHoldTokens is the most that one call of the advisor writes where the tool caps it, and
// otherwise the typical amount.
func anthropicAdviceHoldTokens(req anthropicAdapterContext) int {
	if most, ok := rawIntegerValue(anthropicAdvisorTool(req)["max_tokens"]); ok && most > 0 {
		return most
	}
	return anthropicAdviceTokens
}

// anthropicAdvisorHold prices the advisor's calls that the hold covers, those that the input leaves to Claude
// included. Each reads the conversation that the pass before it read, writes it to the cache where the tool
// asks for that, and bills at the advisor's own prices.
func anthropicAdvisorHold(req anthropicAdapterContext) ([]billing.MeterEstimate, HeldTokens) {
	calls := anthropicAdvisorCallsHeld(req)
	for _, tool := range req.WaitingCalls {
		if tool == catalog.HostedToolAdvisor {
			calls++
		}
	}
	if req.Advisor == nil || calls == 0 {
		return nil, HeldTokens{}
	}
	pricing := effectivePricingForDeployment(*req.Advisor)
	inputMeter := billing.MeterInputTokens
	if caching, ok := rawObject(anthropicAdvisorTool(req)["caching"]); ok {
		inputMeter = highestInputHoldMeter(pricing, promptCacheWriteMeter(rawString(caching["ttl"])))
	}
	output := anthropicAdviceHoldTokens(req)
	passes := anthropicPassInputs(req)
	var meters []billing.MeterEstimate
	var held HeldTokens
	for call := range calls {
		read := passes[min(call, len(passes)-1)]
		input := min(read, math.MaxInt-anthropicAdvisorPromptTokens) + anthropicAdvisorPromptTokens
		if limit := req.Advisor.MaxInputTokens; limit > 0 {
			input = min(input, limit)
		}
		rate := billing.TokenRateForPrompt(input)
		meters = billing.AppendTokenMeterCost(meters, pricing, inputMeter, input, true, rate)
		meters = billing.AppendTokenMeterCost(meters, pricing, billing.MeterOutputTokens, output, true, rate)
		held = held.plus(HeldTokens{Input: int64(input), Output: int64(output)})
	}
	return advisorMeters(meters), held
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
// anthropic/mcp-tool-listing), because the input's own count covers it. Every pass also reads
// what Anthropic writes for its code execution: Claude Haiku 5.5 read 2,857 more tokens with the
// tool itself (capture anthropic/code-execution), and 3,792 more for a fetch and 5,186 more for a
// search that lets code call it than with the tool called directly (captures
// anthropic/web-dynamic-filtering and anthropic/web-search-dynamic-filtering). None
// of these has a known size, so each takes what a hosted call typically reads. Its
// instructions on an advisor have one (anthropicAdvisorToolTokens).
func anthropicPassInputs(req anthropicAdapterContext) []int {
	limit := req.Deployment.MaxInputTokens
	first := min(limit, req.InputTokenLimit)
	if anthropicCodeExecutionRuns(req) {
		first += min(limit-first, hostedCallContentTokens)
	}
	if anthropicAdvisorTool(req) != nil {
		first += min(limit-first, anthropicAdvisorToolTokens)
	}
	if req.Route == anthropicAdapterRouteResponses {
		for _, tool := range req.WaitingCalls {
			read := hostedCallContentTokens
			switch tool {
			case catalog.HostedToolWebFetch:
				read = anthropicFetchContentTokens(req)
			case catalog.HostedToolAdvisor:
				read = anthropicAdviceHoldTokens(req)
			case catalog.HostedToolToolSearch:
				// The request declares the tools that a search loads, whose tokens it counts already.
				read = 0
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

// anthropicCodeExecutionRuns reports whether the model may run code, by itself or for a web tool that lets code
// call it, or the input leaves a run to Claude.
func anthropicCodeExecutionRuns(req anthropicAdapterContext) bool {
	if req.Route != anthropicAdapterRouteResponses ||
		!req.ToolChoiceAllowsCalls && !slices.Contains(req.WaitingCalls, catalog.HostedToolCodeInterpreter) {
		return false
	}
	for _, tool := range req.RawTools {
		kind := catalog.CanonicalResponsesToolType(rawString(tool["type"]))
		if (kind == schemas.ResponsesToolTypeCodeInterpreter || catalog.WebToolLetsCodeCall(tool)) && usesToolType(req.ToolTypes, string(kind)) {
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
	if usesToolType(req.ToolTypes, "web_search") || usesToolType(req.ToolTypes, "mcp") || usesToolType(req.ToolTypes, "code_interpreter") {
		content = hostedCallContentTokens
	}
	if usesToolType(req.ToolTypes, "web_fetch") {
		content = max(content, anthropicFetchContentTokens(req))
	}
	if usesToolType(req.ToolTypes, "advisor") {
		content = max(content, anthropicAdviceHoldTokens(req))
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
	marks := cacheControls(route, req.RawBody)
	if len(marks) == 0 {
		// Claude gets OpenAI's breakpoints as marks of its default lifetime in a request without its own
		// (catalog.ResolvedRequest.KeepCarriedPreferences).
		if breakpoints, err := readPromptCacheBreakpoints(rawPromptContent(route, req.RawBody)); err != nil || breakpoints.total > 0 {
			return billing.MeterCacheWrite5mInputTokens
		}
		return ""
	}
	if slices.ContainsFunc(marks, cacheControl.lastsAnHour) {
		return billing.MeterCacheWrite1hInputTokens
	}
	return billing.MeterCacheWrite5mInputTokens
}

func anthropicFinalMeters(req anthropicAdapterContext) []billing.MeterEstimate {
	if req.Route != anthropicAdapterRouteResponses || !usesToolType(req.ToolTypes, "web_search") || req.ActualWebSearchCalls <= 0 {
		return nil
	}
	return billing.AppendCallMeterCost(nil, req.Deployment.Pricing, meterAnthropicWebSearchCalls, req.ActualWebSearchCalls, false)
}

// Claude runs web fetch at the version that the type names, and the unversioned name gets the basic
// version. Planning sends a version that catalog.ClaudeToolVersions does not list only with a
// customer's own credential.
func anthropicResponsesWebFetchToolType(rawType string) bool {
	rawType = strings.TrimSpace(rawType)
	return rawType == "web_fetch" || strings.HasPrefix(rawType, "web_fetch_") && catalog.ClaudeToolDate(rawType) != ""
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
// caps, because Claude caps each tool by itself, with at most ten for each, as for one
// without a cap.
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
		quantity += min(value, defaultResponsesHostedToolCalls)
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
	return min(quantity, defaultResponsesHostedToolCalls)
}

func usesToolType(toolTypes []string, toolType string) bool {
	for _, candidate := range toolTypes {
		if strings.EqualFold(strings.TrimSpace(candidate), toolType) {
			return true
		}
	}
	return false
}
