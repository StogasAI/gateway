package stogas

import (
	"bytes"
	"cmp"
	"encoding/json"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/money"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

const (
	openAIAdapterRouteChat      openAIAdapterRoute = "chat-completions"
	openAIAdapterRouteResponses openAIAdapterRoute = "responses"

	searchCallQuantity = 1

	MeterOpenAIChatCompletionSearchModelCalls             = "openai_chat_completion_search_model_calls"
	MeterOpenAIChatCompletionSearchPreviewModelCalls      = "openai_chat_completion_search_preview_model_calls"
	MeterOpenAIResponsesWebSearchCalls                    = "openai_responses_web_search_calls"
	MeterOpenAIResponsesWebSearchPreviewCalls             = "openai_responses_web_search_preview_calls"
	MeterOpenAIResponsesWebSearchPreviewNonReasoningCalls = "openai_responses_web_search_preview_non_reasoning_calls"
	MeterOpenAIResponsesFileSearchCalls                   = "openai_responses_file_search_calls"

	RatePerThousandSearchContextHighCalls   = "per_1k_search_context_high_calls"
	RatePerThousandSearchContextLowCalls    = "per_1k_search_context_low_calls"
	RatePerThousandSearchContextMediumCalls = "per_1k_search_context_medium_calls"
)

type openAIAdapterRoute string

type openAIAdapterDeployment struct {
	MaxInputTokens     int
	Pricing            billing.Pricing
	ReasoningSupported bool
}

type openAIAdapterContext struct {
	Route openAIAdapterRoute
	// WireRoute is the API on which the gateway calls the deployment, which differs from Route for
	// a bridged request. A search model bills each call on Chat Completions, whichever API the
	// client called. Empty means Route.
	WireRoute            openAIAdapterRoute
	Deployment           openAIAdapterDeployment
	SearchContextSize    string
	RawBody              map[string]json.RawMessage
	ToolTypes            []string
	RawTools             []map[string]json.RawMessage
	ActualWebSearchCalls int
	// ActualFileSearchCalls counts the file searches that OpenAI completed.
	ActualFileSearchCalls int
	// InputTokenLimit is the input that the base hold covers.
	InputTokenLimit int
}

func rawPromptContent(route catalog.Route, raw map[string]json.RawMessage) json.RawMessage {
	if route == catalog.RouteChat {
		return raw["messages"]
	}
	return raw["input"]
}

// promptCacheTTL12h is the longer lifetime of OpenAI's explicit cache writes. Its writes cost twice
// the default 30 minutes', and only a deployment that prices them gets it.
const promptCacheTTL12h = catalog.PromptCacheTTL12h

func validPromptCacheTTL(ttl string) bool {
	return ttl == "30m" || ttl == promptCacheTTL12h
}

// promptCacheBreakpoints counts a prompt's cache breakpoints: all of them, those that last 12 hours,
// and those without a lifetime of their own, which take the request's.
type promptCacheBreakpoints struct {
	total, twelveHours, inherited int
}

// readPromptCacheBreakpoints counts a prompt's cache breakpoints, and refuses a mode or a lifetime that the
// catalog does not price.
func readPromptCacheBreakpoints(raw json.RawMessage) (promptCacheBreakpoints, error) {
	var count promptCacheBreakpoints
	for _, mark := range rawjson.Members(raw, "prompt_cache_breakpoint") {
		if !rawJSONValueSet(mark) {
			continue
		}
		breakpoint, _ := rawObject(mark)
		if rawString(breakpoint["mode"]) != "explicit" {
			return count, invalidRequest("prompt_cache_breakpoint.mode must be explicit")
		}
		count.total++
		switch rawString(breakpoint["ttl"]) {
		case "":
			count.inherited++
		case "30m":
		case promptCacheTTL12h:
			count.twelveHours++
		default:
			return count, invalidRequest("prompt_cache_breakpoint.ttl must be 30m or 12h")
		}
	}
	return count, nil
}

func stringInSet(value string, allowed ...string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

func (a OpenAIAdapter) EstimateHold(state *State) error {
	if err := a.DefaultAdapter.EstimateHold(state); err != nil {
		return err
	}
	if state == nil || state.Resolution == nil {
		return catalog.ErrUnsupportedRequest
	}
	added := openAIHoldMeters(openAIAdapterContextForHold(state))
	meters, total, err := canonicalizeHoldMeters(append(state.Hold.Meters, added...), holdPricingForState(state))
	if err != nil {
		return err
	}
	state.Hold.Meters = meters
	state.Hold.EstimatedUpstreamCostUSD = total
	// What hosted tools and search models read is input, which token limits count too.
	state.Hold.ReservedTokens = state.Hold.ReservedTokens.plus(heldTokens(added))
	return nil
}

func (a OpenAIAdapter) IngestChunk(state *State, chunk *schemas.BifrostStreamChunk) error {
	if err := a.DefaultAdapter.IngestChunk(state, chunk); err != nil {
		return err
	}
	observePricedResponsesWebSearchChunk(state, chunk)
	if chunk != nil && chunk.BifrostResponsesStreamResponse != nil {
		event := chunk.BifrostResponsesStreamResponse
		switch event.Type {
		case schemas.ResponsesStreamResponseTypeFileSearchCallCompleted:
			if event.ItemID != nil {
				observeFileSearchCall(state, *event.ItemID)
			}
		case schemas.ResponsesStreamResponseTypeOutputItemDone:
			observeCompletedFileSearch(state, event.Item)
		}
		observeResponsesFileSearches(state, event.Response)
	}
	return nil
}

func (a OpenAIAdapter) IngestResponse(state *State, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) error {
	if err := a.DefaultAdapter.IngestResponse(state, resp, bifrostErr); err != nil {
		return err
	}
	observePricedResponsesWebSearchResponse(state, resp)
	if resp != nil {
		observeResponsesFileSearches(state, resp.ResponsesResponse)
	}
	return nil
}

// observeResponsesFileSearches counts the file searches of a whole response that completed.
func observeResponsesFileSearches(state *State, response *schemas.BifrostResponsesResponse) {
	if response == nil {
		return
	}
	for index := range response.Output {
		observeCompletedFileSearch(state, &response.Output[index])
	}
}

// observeCompletedFileSearch counts a file search item whose status is completed, as web search
// counts its calls.
func observeCompletedFileSearch(state *State, item *schemas.ResponsesMessage) {
	if item != nil && item.Type != nil && *item.Type == schemas.ResponsesMessageTypeFileSearchCall &&
		item.Status != nil && *item.Status == "completed" && item.ID != nil {
		observeFileSearchCall(state, *item.ID)
	}
}

func (OpenAIAdapter) CalculateUpstreamCost(state *State) error {
	if state == nil {
		return nil
	}
	var meters []billing.MeterEstimate
	if req := openAIAdapterContextForState(state); req.wireRoute() != openAIAdapterRouteChat || hasMeasuredUsage(state.Signals) {
		// A search model searches only in a request that OpenAI ran, which reports usage.
		meters = openAIFinalMeters(req)
	}
	upstreamCostUSD, err := calculateBaseUpstreamCost(state, meters)
	if err != nil {
		return err
	}
	state.UpstreamCostUSD = upstreamCostUSD
	return nil
}

func openAIAdapterContextForState(state *State) openAIAdapterContext {
	return openAIAdapterContextForDeployment(state, ExecutionDeployment(state))
}

func openAIAdapterContextForHold(state *State) openAIAdapterContext {
	if state == nil || state.Resolution == nil {
		return openAIAdapterContext{}
	}
	req := openAIAdapterContextForDeployment(state, state.Resolution.Deployment)
	req.Deployment.Pricing = holdPricingForState(state)
	return req
}

func openAIAdapterContextForDeployment(state *State, deployment catalog.Deployment) openAIAdapterContext {
	if state == nil || state.Resolution == nil {
		return openAIAdapterContext{}
	}
	resolution := state.Resolution
	pricing := clonePricing(deployment.Pricing)
	inputTokenLimit := resolution.InputTokenLimit()
	if deployment.ContextWindowTokens > 0 && inputTokenLimit > deployment.ContextWindowTokens {
		inputTokenLimit = deployment.ContextWindowTokens
	}
	return openAIAdapterContext{
		Route:     openAIAdapterRoute(resolution.Route),
		WireRoute: openAIAdapterRoute(resolution.WireRoute()),
		Deployment: openAIAdapterDeployment{
			MaxInputTokens:     deployment.MaxInputTokens,
			Pricing:            pricing,
			ReasoningSupported: deployment.ReasoningSupported,
		},
		SearchContextSize:     resolution.SearchContextSize(),
		RawBody:               resolution.RawBody(),
		ToolTypes:             resolution.ToolTypes(),
		RawTools:              resolution.RawTools(),
		ActualWebSearchCalls:  actualWebSearchCalls(state),
		ActualFileSearchCalls: actualFileSearchCalls(state),
		InputTokenLimit:       inputTokenLimit,
	}
}

func (c openAIAdapterContext) wireRoute() openAIAdapterRoute { return cmp.Or(c.WireRoute, c.Route) }

func openAIHoldMeters(req openAIAdapterContext) []billing.MeterEstimate {
	meters := []billing.MeterEstimate{}
	if req.Route == openAIAdapterRouteResponses {
		meters = append(meters, openAIResponsesHostedToolHoldMeters(req)...)
		meters = append(meters, openAIResponsesMCPHoldMeters(req)...)
		meters = append(meters, openAIResponsesCallOutputHoldMeters(req)...)
		meters = append(meters, openAIResponsesLaterPassHoldMeters(req, int(heldTokens(meters).Input))...)
	}
	if req.wireRoute() == openAIAdapterRouteChat {
		meters = append(meters, openAIChatSearchModelHoldMeters(req)...)
	}
	return meters
}

// openAIResponsesLoopCalls returns the hosted calls that the hold covers in the request's own loop,
// and how many of them give the model content that the hold covers. max_tool_calls caps every
// hosted tool but a hosted shell, whose calls come on top.
func openAIResponsesLoopCalls(req openAIAdapterContext) (calls int, reading int) {
	callable := catalog.EffectiveToolTypes(req.RawBody, req.ToolTypes)
	searchKind := responsesSearchHoldKind(req)
	searches := responsesHostedToolChoiceAllowsCalls(req.RawBody) && searchKind != ""
	reads := searches ||
		mcpRunsUnattended(req.RawBody, req.RawTools) ||
		usesToolType(callable, string(schemas.ResponsesToolTypeCodeInterpreter)) ||
		usesToolType(callable, string(schemas.ResponsesToolTypeImageGeneration))
	if reads {
		calls = responsesHostedToolHoldQuantity(req)
		reading = calls
	}
	if hostedShellCallable(req, callable) {
		calls += defaultResponsesHostedToolCalls
		reading += defaultResponsesHostedToolCalls
	}
	if usesToolType(callable, string(catalog.HostedToolPrograms)) {
		calls++
		reading++
	}
	return calls, reading
}

// openAIResponsesLaterPassHoldMeters holds what the passes after a hosted call read again. OpenAI
// runs the model once more after a pass's calls and bills each pass's input, so a pass reads the
// request's input and the content of every earlier call again. OpenAI caches by itself and the
// passes follow within seconds, so the hold takes these reads at the cached input rate, as a
// Claude request that asks for caching does, and at the input rate where the deployment prices no
// cached input. It takes one pass after each call that the hold covers. A model that runs several
// calls in one pass settles below the hold, and a cache miss above it. content is the input that
// the hold covers for the tools: tool lists, approved calls and images sent back are read from the
// first pass, and each call's content from the pass after it.
func openAIResponsesLaterPassHoldMeters(req openAIAdapterContext, content int) []billing.MeterEstimate {
	calls, reading := openAIResponsesLoopCalls(req)
	first := saturatingTokenTotal(req.InputTokenLimit, content-reading*hostedCallContentTokens)
	reads := 0
	for call := range calls {
		pass := saturatingTokenTotal(first, min(call, reading)*hostedCallContentTokens)
		if limit := req.Deployment.MaxInputTokens; limit > 0 {
			pass = min(pass, limit)
		}
		reads = saturatingTokenTotal(reads, pass)
	}
	meter := billing.MeterCachedInputTokens
	if _, _, priced := billing.PricingRate(req.Deployment.Pricing, meter, billing.TokenRateHighest); !priced {
		meter = billing.MeterInputTokens
	}
	return billing.AppendTokenMeterCost(nil, req.Deployment.Pricing, meter, reads, true, billing.TokenRateHighest)
}

// hostedShellCallable reports whether the model may call a hosted shell.
func hostedShellCallable(req openAIAdapterContext, callable []string) bool {
	return usesToolType(callable, string(schemas.ResponsesToolTypeShell)) && slices.ContainsFunc(req.RawTools, func(tool map[string]json.RawMessage) bool {
		hosted, _ := catalog.HostedToolOf(tool)
		return hosted == catalog.HostedToolShell
	})
}

func openAIFinalMeters(req openAIAdapterContext) []billing.MeterEstimate {
	meters := []billing.MeterEstimate{}
	if req.Route == openAIAdapterRouteResponses {
		meters = append(meters, openAIResponsesHostedToolFinalMeters(req)...)
	}
	if req.wireRoute() == openAIAdapterRouteChat {
		meters = append(meters, openAIChatSearchModelFinalMeters(req)...)
	}
	return meters
}

func openAIResponsesHostedToolHoldMeters(req openAIAdapterContext) []billing.MeterEstimate {
	meters := []billing.MeterEstimate{}
	if !responsesHostedToolChoiceAllowsCalls(req.RawBody) {
		return meters
	}
	quantity := responsesHostedToolHoldQuantity(req)
	searchKind := responsesSearchHoldKind(req)
	if searchKind != "" {
		meters = billing.AppendTokenMeterCost(meters, req.Deployment.Pricing, billing.MeterInputTokens, hostedCallContentTokens*quantity, true, billing.TokenRateHighest)
	}
	if meterKey := responsesSearchMeterForKind(req, searchKind); meterKey != "" {
		meters = billing.AppendCallMeterCost(meters, req.Deployment.Pricing, meterKey, quantity, true)
	}
	return meters
}

// openAIResponsesCallOutputHoldMeters holds input for what calls of code interpreter, a hosted shell
// and image generation add to the model's context: each call's logs, each command's output, or each
// image, which the model reads back, about 1,300 input tokens for a 1024x1024 image on gpt-6-luna
// (capture openai/image-generation). Nothing bounds a log or an output, and an image's tokens grow
// with its size, so the hold takes what a hosted call typically reads (hostedCallContentTokens), as
// for a web search. max_tool_calls caps code interpreter and image generation with the other hosted
// tools, so the hold of a search or of an MCP server that runs calls without approval already
// covers their calls. It caps no call of a hosted shell (capture openai/container-tool-calls), whose
// hold covers defaultResponsesHostedToolCalls. A program stands in for many calls, so the hold covers
// the result of one, which the model reads whole at any length (capture openai/program-results).
// Each image call that the input sends back by its ID adds what OpenAI reads of it from the stored
// response. Settlement charges what OpenAI counts.
// OpenAI bills containers to the customer's account by the session, and images at the image
// model's prices, which no hold or settlement covers.
func openAIResponsesCallOutputHoldMeters(req openAIAdapterContext) []billing.MeterEstimate {
	if req.Route != openAIAdapterRouteResponses {
		return nil
	}
	callable := catalog.EffectiveToolTypes(req.RawBody, req.ToolTypes)
	reads := imageCallsSentBack(req.RawBody["input"])
	if hostedShellCallable(req, callable) {
		reads += defaultResponsesHostedToolCalls
	}
	if (usesToolType(callable, string(schemas.ResponsesToolTypeCodeInterpreter)) || usesToolType(callable, string(schemas.ResponsesToolTypeImageGeneration))) &&
		responsesSearchHoldKind(req) == "" &&
		!mcpRunsUnattended(req.RawBody, req.RawTools) {
		reads += responsesHostedToolHoldQuantity(req)
	}
	if usesToolType(callable, string(catalog.HostedToolPrograms)) {
		reads++
	}
	if reads == 0 {
		return nil
	}
	return billing.AppendTokenMeterCost(nil, req.Deployment.Pricing, billing.MeterInputTokens, reads*hostedCallContentTokens, true, billing.TokenRateHighest)
}

// imageCallsSentBack counts the input's image generation calls, each of which names an image by its
// ID.
func imageCallsSentBack(input json.RawMessage) int {
	if !bytes.Contains(input, []byte("image_generation_call")) {
		return 0
	}
	items, _ := rawjson.Array(input)
	count := 0
	for _, rawItem := range items {
		if item, err := rawjson.Object(rawItem); err == nil && rawString(item["type"]) == "image_generation_call" {
			count++
		}
	}
	return count
}

// openAIResponsesHostedToolFinalMeters charges the hosted calls that ran: each web search, and
// each file search, whose results OpenAI counts in the input tokens.
func openAIResponsesHostedToolFinalMeters(req openAIAdapterContext) []billing.MeterEstimate {
	meters := []billing.MeterEstimate{}
	if quantity := req.ActualWebSearchCalls; quantity > 0 {
		searchKind := responsesSearchKind(req)
		if meterKey := responsesSearchMeterForKind(req, searchKind); meterKey != "" {
			meters = billing.AppendCallMeterCost(meters, req.Deployment.Pricing, meterKey, quantity, false)
		}
	}
	if quantity := req.ActualFileSearchCalls; quantity > 0 {
		meters = billing.AppendCallMeterCost(meters, req.Deployment.Pricing, MeterOpenAIResponsesFileSearchCalls, quantity, false)
	}
	return meters
}

func openAIChatSearchModelHoldMeters(req openAIAdapterContext) []billing.MeterEstimate {
	meterKey := openAIChatSearchMeter(req.Deployment.Pricing)
	if meterKey == "" {
		return nil
	}
	var meters []billing.MeterEstimate
	// GPT-5 Search API reports the pages it reads as prompt tokens at the model's
	// input price: 16,467 for a 17-word prompt at low context (live, July 28, 2026).
	// OpenAI states no limit on them but the model's context, so the hold covers
	// the whole input limit. The preview search models read them free.
	if contentTokens := req.Deployment.MaxInputTokens - req.InputTokenLimit; contentTokens > 0 && meterKey == MeterOpenAIChatCompletionSearchModelCalls {
		meters = billing.AppendTokenMeterCost(meters, req.Deployment.Pricing, billing.MeterInputTokens, contentTokens, true, billing.TokenRateHighest)
	}
	return billing.AppendCallMeterCostWithRate(meters, req.Deployment.Pricing, meterKey, chatSearchRate(req, meterKey), searchCallQuantity, true)
}

func openAIChatSearchModelFinalMeters(req openAIAdapterContext) []billing.MeterEstimate {
	if meterKey := openAIChatSearchMeter(req.Deployment.Pricing); meterKey != "" {
		return billing.AppendCallMeterCostWithRate(nil, req.Deployment.Pricing, meterKey, chatSearchRate(req, meterKey), searchCallQuantity, false)
	}
	return nil
}

// responsesHostedToolHoldQuantity is the number of hosted calls that a hold covers: the typical ones of a
// request without a cap, or fewer where max_tool_calls allows no more.
func responsesHostedToolHoldQuantity(req openAIAdapterContext) int {
	if limit, ok := rawIntegerValue(req.RawBody["max_tool_calls"]); ok && limit >= searchCallQuantity {
		return min(limit, defaultResponsesHostedToolCalls)
	}
	return defaultResponsesHostedToolCalls
}

// openAIChatSearchMeter returns the meter of a model that searches the web in every Chat Completions request,
// which its prices name, or "" for any other model.
func openAIChatSearchMeter(pricing billing.Pricing) string {
	for _, meter := range []string{MeterOpenAIChatCompletionSearchModelCalls, MeterOpenAIChatCompletionSearchPreviewModelCalls} {
		if _, priced := pricing[meter]; priced {
			return meter
		}
	}
	return ""
}

func chatSearchRate(req openAIAdapterContext, meterKey string) string {
	return searchContextRateKey(req.Deployment.Pricing, meterKey, req.SearchContextSize)
}

// responsesSearchMeterForKind returns the meter that charges a search. Azure charges both web search
// tools on one meter, which its prices name.
func responsesSearchMeterForKind(ctx openAIAdapterContext, kind string) string {
	switch kind {
	case "web_search_preview":
		switch {
		case azurePricesWebSearch(ctx.Deployment.Pricing):
			return catalog.MeterAzureWebSearchCalls
		case !ctx.Deployment.ReasoningSupported:
			return MeterOpenAIResponsesWebSearchPreviewNonReasoningCalls
		}
		return MeterOpenAIResponsesWebSearchPreviewCalls
	case "web_search":
		if azurePricesWebSearch(ctx.Deployment.Pricing) {
			return catalog.MeterAzureWebSearchCalls
		}
		return MeterOpenAIResponsesWebSearchCalls
	case "file_search":
		return MeterOpenAIResponsesFileSearchCalls
	default:
		return ""
	}
}

func azurePricesWebSearch(pricing billing.Pricing) bool {
	return len(pricing[catalog.MeterAzureWebSearchCalls]) > 0
}

// responsesSearchKind returns the web search that a reply's calls are billed as. No call names the tool that
// it ran, so a request with both kinds pays the higher price.
func responsesSearchKind(ctx openAIAdapterContext) string {
	return costliestSearch(ctx, "web_search", "web_search_preview")
}

// responsesSearchHoldKind returns the costliest search that the request lets the model call. The
// searches share max_tool_calls, so the hold covers that many calls of this one.
func responsesSearchHoldKind(ctx openAIAdapterContext) string {
	return costliestSearch(ctx, "web_search", "web_search_preview", "file_search")
}

func costliestSearch(ctx openAIAdapterContext, kinds ...string) string {
	if ctx.Route != openAIAdapterRouteResponses {
		return ""
	}
	toolTypes := catalog.EffectiveToolTypes(ctx.RawBody, ctx.ToolTypes)
	selected := ""
	var highest *money.USD
	for _, kind := range kinds {
		if !usesToolType(toolTypes, kind) {
			continue
		}
		cost := callRate(ctx.Deployment.Pricing, responsesSearchMeterForKind(ctx, kind))
		if cost != nil && (highest == nil || cost.Cmp(highest) > 0) {
			selected, highest = kind, cost
		}
	}
	return selected
}

func searchContextRateKey(pricing billing.Pricing, meterKey string, searchContextSize string) string {
	meter, ok := pricing[meterKey]
	if !ok {
		return billing.RatePerThousandCalls
	}
	switch strings.ToLower(strings.TrimSpace(searchContextSize)) {
	case "low":
		if _, ok := meter[RatePerThousandSearchContextLowCalls]; ok {
			return RatePerThousandSearchContextLowCalls
		}
	case "high":
		if _, ok := meter[RatePerThousandSearchContextHighCalls]; ok {
			return RatePerThousandSearchContextHighCalls
		}
	case "medium", "":
		if _, ok := meter[RatePerThousandSearchContextMediumCalls]; ok {
			return RatePerThousandSearchContextMediumCalls
		}
	}
	if _, ok := meter[billing.RatePerThousandCalls]; ok {
		return billing.RatePerThousandCalls
	}
	if _, ok := meter[RatePerThousandSearchContextHighCalls]; ok {
		return RatePerThousandSearchContextHighCalls
	}
	if _, ok := meter[RatePerThousandSearchContextMediumCalls]; ok {
		return RatePerThousandSearchContextMediumCalls
	}
	return RatePerThousandSearchContextLowCalls
}

func callRate(pricing billing.Pricing, meterKey string) *money.USD {
	meter, ok := pricing[meterKey]
	if !ok {
		return nil
	}
	rate, ok := billing.ParseRate(meter[billing.RatePerThousandCalls])
	if !ok {
		return nil
	}
	return rate
}
