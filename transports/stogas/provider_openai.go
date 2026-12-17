package stogas

import (
	"bytes"
	"cmp"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/bytedance/sonic"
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
	Model              string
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
	HasWebSearchOptions  bool
	SearchContextSize    string
	ToolsParseFailed     bool
	RawBody              map[string]json.RawMessage
	ToolTypes            []string
	RawTools             []map[string]json.RawMessage
	ActualWebSearchCalls int
	// ActualFileSearchCalls counts the file searches that OpenAI completed.
	ActualFileSearchCalls int
	// InputTokenLimit is the input that the base hold covers.
	InputTokenLimit int
}

var (
	errOpenAIUnsupportedTool         = errors.New("unsupported provider tool")
	errOpenAIUnsupportedInput        = errors.New("unsupported input modality")
	errOpenAIInvalidProviderToolSpec = errors.New("invalid provider tool specification")
)

func (a OpenAIAdapter) ValidateRequest(state *State) error {
	if err := a.DefaultAdapter.ValidateRequest(state); err != nil {
		return err
	}
	wire := wireState(state)
	// A bridged request's body must pass the rules of its own interface too, so that the
	// translation never drops a field that those rules refuse.
	if wire != state {
		if err := validateOpenAIWirePolicy(state); err != nil {
			return err
		}
	}
	if err := validateOpenAIWirePolicy(wire); err != nil {
		return err
	}
	return openAIGuardrailError(validateOpenAIGuardrails(openAIAdapterContextForState(wire)))
}

// validateOpenAIWirePolicy checks a request with the rules of OpenAI's format for its interface.
func validateOpenAIWirePolicy(state *State) error {
	if err := validateOpenAIWireChatPolicy(state); err != nil {
		return err
	}
	return validateOpenAIWireResponsesPolicy(state)
}

// validateOpenAIPromptCaching checks the form of OpenAI's prompt cache settings. A longer
// retention costs nothing more, and the lifetimes of an explicit cache write are the ones that the
// catalog prices: a new one could cost more to write.
func validateOpenAIPromptCaching(route catalog.Route, raw map[string]json.RawMessage) error {
	if retentionRaw := raw["prompt_cache_retention"]; rawJSONValueSet(retentionRaw) {
		retention, ok := rawStringValue(retentionRaw)
		if !ok {
			return invalidRequest("prompt_cache_retention must be a string")
		}
		if retention != "in_memory" && retention != "24h" {
			return invalidRequest("prompt_cache_retention must be in_memory or 24h")
		}
	}
	if _, err := validatePromptCacheBreakpoints(rawPromptContent(route, raw)); err != nil {
		return err
	}
	if !rawJSONValueSet(raw["prompt_cache_options"]) {
		return nil
	}
	options, ok := rawObject(raw["prompt_cache_options"])
	if !ok {
		return invalidRequest("prompt_cache_options must be an object")
	}
	// Only Responses takes prewarm: OpenAI's Chat Completions refuses it by name (capture
	// openai/prompt-cache-prewarm). Decoding the request has refused a prewarm that is no boolean.
	if route == catalog.RouteResponses {
		if !onlyRawKeysOptional(options, "mode", "ttl", "prewarm") {
			return invalidRequest("prompt_cache_options supports only mode, ttl and prewarm")
		}
	} else if !onlyRawKeysOptional(options, "mode", "ttl") {
		return invalidRequest("prompt_cache_options supports only mode and ttl")
	}
	if modeRaw, exists := options["mode"]; exists {
		mode, ok := rawStringValue(modeRaw)
		if !ok {
			return invalidRequest("prompt_cache_options.mode must be a string")
		}
		if mode != "implicit" && mode != "explicit" {
			return invalidRequest("prompt_cache_options.mode must be implicit or explicit")
		}
	}
	if ttlRaw, exists := options["ttl"]; exists {
		ttl, ok := rawStringValue(ttlRaw)
		if !ok {
			return invalidRequest("prompt_cache_options.ttl must be a string")
		}
		if !validPromptCacheTTL(ttl) {
			return invalidRequest("prompt_cache_options.ttl must be 30m or 12h")
		}
	}
	return nil
}

// validateImageOptions checks the form of OpenAI's image options on Responses, whose route alone
// takes the field: context_compression with one of OpenAI's three values.
func validateImageOptions(raw json.RawMessage) error {
	if !rawJSONValueSet(raw) {
		return nil
	}
	options, ok := rawObject(raw)
	if !ok {
		return invalidRequest("image must be an object")
	}
	if !onlyRawKeysOptional(options, "context_compression") {
		return invalidRequest("image supports only context_compression")
	}
	if valueRaw, exists := options["context_compression"]; exists {
		if value, ok := rawStringValue(valueRaw); !ok || value != "auto" && value != "enabled" && value != "disabled" {
			return invalidRequest("image.context_compression must be auto, enabled or disabled")
		}
	}
	return nil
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

// The provider decides which prompt blocks accept a breakpoint and how many it
// honors. The gateway checks only the mode and lifetime, because a new mode or
// lifetime could change the cache-write price.
func validatePromptCacheBreakpoints(raw json.RawMessage) (promptCacheBreakpoints, error) {
	var count promptCacheBreakpoints
	err := openAIWalkRawJSON(raw, "prompt_cache_breakpoint", func(object map[string]json.RawMessage) error {
		breakpointRaw, exists := object["prompt_cache_breakpoint"]
		if !exists {
			return nil
		}
		breakpoint, ok := rawObject(breakpointRaw)
		if !ok || !onlyRawKeysOptional(breakpoint, "mode", "ttl") {
			return invalidRequest("prompt_cache_breakpoint supports only mode and ttl")
		}
		mode, ok := rawStringValue(breakpoint["mode"])
		if !ok {
			return invalidRequest("prompt_cache_breakpoint.mode must be a string")
		}
		if mode != "explicit" {
			return invalidRequest("prompt_cache_breakpoint.mode must be explicit")
		}
		ttlRaw, exists := breakpoint["ttl"]
		if exists {
			ttl, ok := rawStringValue(ttlRaw)
			if !ok || !validPromptCacheTTL(ttl) {
				return invalidRequest("prompt_cache_breakpoint.ttl must be 30m or 12h")
			}
			if ttl == promptCacheTTL12h {
				count.twelveHours++
			}
		} else {
			count.inherited++
		}
		count.total++
		return nil
	})
	return count, err
}

func stringInSet(value string, allowed ...string) bool {
	for _, candidate := range allowed {
		if value == candidate {
			return true
		}
	}
	return false
}

// The Azure v1 data plane uses these OpenAI request schemas too. Provider
// selection and dispatch remain native Azure concerns; this layer only validates
// the shared representable wire surface before a hold is placed.
func validateOpenAIWireChatPolicy(state *State) error {
	if state == nil || state.Resolution == nil || state.Resolution.Route != catalog.RouteChat {
		return nil
	}
	raw := state.Resolution.RawBody()
	if err := validateJSONBool(raw, "logprobs"); err != nil {
		return err
	}
	if err := validateChatReasoningDisplay(raw); err != nil {
		return err
	}
	// Claude's context edits change what the model reads and what the reply holds.
	if rawJSONValueSet(raw["context_management"]) {
		return invalidRequest("context_management is supported only for Claude")
	}
	if err := validateOpenAIChatWebSearchOptions(raw["web_search_options"]); err != nil {
		return err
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
func validateOpenAIWireResponsesPolicy(state *State) error {
	if state == nil || state.Resolution == nil || state.Resolution.Route != catalog.RouteResponses {
		return nil
	}
	raw := state.Resolution.RawBody()
	if err := validateResponsesInclude(raw["include"], "web_search_call.action.sources", "web_search_call.results",
		"file_search_call.results", "code_interpreter_call.outputs", "message.output_text.logprobs", "reasoning.encrypted_content"); err != nil {
		return err
	}
	// OpenAI's Responses have no stop sequences, which decide where the reply ends.
	if rawJSONValueSet(raw["stop_sequences"]) {
		return invalidRequest("stop_sequences is supported only for Claude")
	}
	if err := validateOpenAIContextManagement(state, raw["context_management"]); err != nil {
		return err
	}
	_, state.asksCompaction = catalog.OpenAICompaction(raw["context_management"], raw["input"])
	return validateResponsesToolPolicy(state, raw, func(tools []schemas.ResponsesTool) error {
		if !responsesHasHostedTool(tools) {
			if _, ok := raw["max_tool_calls"]; ok {
				return invalidRequest("max_tool_calls needs a hosted tool whose calls it caps")
			}
		}
		return nil
	})
}

// validateOpenAIContextManagement checks context_management on OpenAI's Responses wire: a list of
// compaction entries, each with the input size from which OpenAI compacts the conversation
// (capture openai/context-compaction). Claude's form is an object of edits, which change what the
// model reads and what the reply holds, and no other model takes them. The least threshold and the
// number of entries are OpenAI's rules.
func validateOpenAIContextManagement(state *State, raw json.RawMessage) error {
	if !rawJSONValueSet(raw) {
		return nil
	}
	entries, err := rawjson.Array(raw)
	if err != nil {
		if _, object := rawObject(raw); object {
			return invalidRequest("context_management.edits is supported only for Claude")
		}
		return invalidRequest("context_management must be a list of compaction entries")
	}
	if !state.Resolution.ServesCompaction() {
		return invalidRequest(compactionUnsupported)
	}
	if len(entries) == 0 {
		return invalidRequest("context_management must hold at least one entry")
	}
	for index, entryRaw := range entries {
		path := fmt.Sprintf("context_management[%d]", index)
		entry, ok := rawObject(entryRaw)
		if !ok {
			return invalidRequest(path + " must be an object")
		}
		if err := rejectUnsupportedInputKeys(entry, path, "type", "compact_threshold"); err != nil {
			return err
		}
		if rawString(entry["type"]) != "compaction" {
			return invalidRequest(path + ".type must be compaction")
		}
		if threshold, set := entry["compact_threshold"]; set {
			if value, ok := rawIntegerValue(threshold); !ok || value <= 0 {
				return invalidRequest(path + ".compact_threshold must be a positive integer")
			}
		}
	}
	return nil
}

// compactionUnsupported refuses OpenAI's compaction for a deployment that does not take it
// (catalog.ResolvedRequest.ServesCompaction).
const compactionUnsupported = "OpenAI's compaction is supported only on OpenAI and Azure OpenAI deployments"

// validateResponsesCompactionInput checks a compaction item, which holds the conversation that
// OpenAI compacted as encrypted content. Only the provider account that produced it reads it, so
// it must come back as a reply of that account returned it (catalog.ResolvedRequest.OwnCompaction).
func validateResponsesCompactionInput(state *State, item map[string]json.RawMessage, path string) error {
	if err := rejectUnsupportedInputKeys(item, path, "type", "id", "encrypted_content", "created_by"); err != nil {
		return err
	}
	if err := validateResponsesInputItemIdentity(item, path); err != nil {
		return err
	}
	if err := optionalInputStrings(item, path, "created_by"); err != nil {
		return err
	}
	encrypted, err := requiredInputString(item, "encrypted_content", path, false)
	if err != nil {
		return err
	}
	if _, own := state.Resolution.OwnCompaction(encrypted); !own {
		return catalog.OtherAccountError{APIError: catalog.APIError{
			StatusCode: http.StatusBadRequest, Type: catalog.ErrorTypeInvalidRequest, Param: path + ".encrypted_content",
			Message: path + ".encrypted_content is not a compaction that this deployment's provider account returned. Send it back unchanged with the credential that returned it.",
		}}
	}
	return nil
}

// validateChatReasoningDisplay checks the reasoning display of a Chat Completions request to a
// deployment in OpenAI's format: summarized, omitted, or Claude's updates, which these models write
// none of and so answer as omitted, as Claude's models without progress updates do. A display only
// chooses how a reply shows the reasoning, so each deployment answers with what it can show.
// OpenAI's models return summaries only on Responses, so a request that asks for them while the
// model reasons goes through Responses (catalog's chatThroughResponses), and one that Responses
// cannot carry whole gets its reply without summaries. Other models return their reasoning whole,
// and a model without reasoning has none to show.
func validateChatReasoningDisplay(raw map[string]json.RawMessage) error {
	name, value := "reasoning_display", raw["reasoning_display"]
	if reasoning, ok := rawObject(raw["reasoning"]); ok && rawJSONValueSet(reasoning["display"]) {
		name, value = "reasoning.display", reasoning["display"]
	}
	if !rawJSONValueSet(value) {
		return nil
	}
	if display, _ := rawStringValue(value); display != "summarized" && display != "omitted" && display != "updates" {
		return invalidRequest(name + " must be summarized, omitted or updates")
	}
	return nil
}

// validateResponsesInclude accepts the include values whose extras the deployment's replies carry.
func validateResponsesInclude(raw json.RawMessage, supported ...string) error {
	values, err := validateStringArray(raw, "include", 0)
	if err != nil {
		return err
	}
	seen := make(map[string]bool, len(values))
	for index, value := range values {
		if seen[value] {
			return invalidRequest("include must not contain duplicate values")
		}
		seen[value] = true
		if !stringInSet(value, supported...) {
			return invalidRequest(fmt.Sprintf("include[%d] is not supported for the selected deployment", index))
		}
	}
	return nil
}

func validateOpenAIChatWebSearchOptions(raw json.RawMessage) error {
	if !rawJSONValueSet(raw) {
		return nil
	}
	options, ok := rawObject(raw)
	if !ok {
		return invalidRequest("web_search_options must be an object")
	}
	for key, value := range options {
		switch key {
		case "search_context_size":
			contextSize, ok := rawStringValue(value)
			if !ok {
				return invalidRequest("web_search_options.search_context_size must be a string")
			}
			switch contextSize {
			case "low", "medium", "high":
			default:
				return invalidRequest("web_search_options.search_context_size must be low, medium, or high")
			}
		case "user_location":
			if err := validateOpenAIChatWebSearchUserLocation(value); err != nil {
				return err
			}
		default:
			return invalidRequest("web_search_options." + key + " is not supported")
		}
	}
	return nil
}

func validateOpenAIChatWebSearchUserLocation(raw json.RawMessage) error {
	location, ok := rawObject(raw)
	if !ok {
		return invalidRequest("web_search_options.user_location must be an object")
	}
	for key := range location {
		if key != "type" && key != "approximate" {
			return invalidRequest("web_search_options.user_location." + key + " is not supported")
		}
	}
	if _, exists := location["type"]; !exists {
		return invalidRequest("web_search_options.user_location.type is required")
	}
	if _, exists := location["approximate"]; !exists {
		return invalidRequest("web_search_options.user_location.approximate is required")
	}
	for key, value := range location {
		switch key {
		case "type":
			locationType, ok := rawStringValue(value)
			if !ok {
				return invalidRequest("web_search_options.user_location.type must be a string")
			}
			if locationType != "approximate" {
				return invalidRequest(`web_search_options.user_location.type must be "approximate"`)
			}
		case "approximate":
			approximate, ok := rawObject(value)
			if !ok {
				return invalidRequest("web_search_options.user_location.approximate must be an object")
			}
			for field, fieldValue := range approximate {
				switch field {
				case "city", "country", "region", "timezone":
					if _, ok := rawStringValue(fieldValue); !ok {
						return invalidRequest("web_search_options.user_location.approximate." + field + " must be a string")
					}
				default:
					return invalidRequest("web_search_options.user_location.approximate." + field + " is not supported")
				}
			}
		}
	}
	return nil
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

func (OpenAIAdapter) ValidateRawResponsesToolType(state *State, tool map[string]json.RawMessage) error {
	rawType := rawString(tool["type"])
	if err := hostedToolOffered(state, tool); err != nil {
		return err
	}
	if rawType == "mcp" {
		if !responsesMCPSupported(state) {
			return invalidRequest("Remote MCP tools are not supported for this deployment")
		}
		return nil
	}
	if openAIResponsesToolTypeSupported(rawType) {
		if openAIWebSearchToolType(rawType) {
			if state != nil && state.Resolution != nil && !responsesHostedToolChoiceAllowsCalls(state.Resolution.RawBody()) {
				return nil
			}
			if state == nil || state.Resolution == nil {
				return invalidRequest("Hosted tools are not supported for this deployment")
			}
			meterKey := openAIResponsesWebSearchCallMeter(openAIAdapterContextForState(state))
			if meterKey == "" {
				return invalidRequest("Hosted tools are not supported for this deployment")
			}
			if _, ok := effectivePricingForState(state)[meterKey]; !ok {
				return invalidRequest("Hosted tools are not supported for this deployment")
			}
		}
		return nil
	}
	return invalidRequest(openAIUnsupportedResponsesToolMessage(rawType))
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
			Model:              deployment.Upstream.Model,
			MaxInputTokens:     deployment.MaxInputTokens,
			Pricing:            pricing,
			ReasoningSupported: deployment.ReasoningSupported,
		},
		HasWebSearchOptions:   resolution.HasWebSearchOptions(),
		SearchContextSize:     resolution.SearchContextSize(),
		ToolsParseFailed:      resolution.ToolsParseFailed(),
		RawBody:               resolution.RawBody(),
		ToolTypes:             resolution.ToolTypes(),
		RawTools:              resolution.RawTools(),
		ActualWebSearchCalls:  actualWebSearchCalls(state),
		ActualFileSearchCalls: actualFileSearchCalls(state),
		InputTokenLimit:       inputTokenLimit,
	}
}

func openAIGuardrailError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errOpenAIUnsupportedTool), errors.Is(err, errOpenAIInvalidProviderToolSpec):
		return catalog.ErrUnsupportedTool
	case errors.Is(err, errOpenAIUnsupportedInput):
		return invalidRequest("We cannot bill this input modality")
	default:
		return err
	}
}

func validateOpenAIGuardrails(req openAIAdapterContext) error {
	switch req.Route {
	case openAIAdapterRouteChat:
		if err := validateChatNoHostedTools(req); err != nil {
			return err
		}
		if err := validateChatSearchModelWebSearchOptions(req); err != nil {
			return err
		}
	case openAIAdapterRouteResponses:
		if err := validateResponsesNoUnbilledHostedTools(req); err != nil {
			return err
		}
	}
	return nil
}

func openAIResponsesToolTypeSupported(rawType string) bool {
	switch strings.TrimSpace(rawType) {
	case "function", "custom", "namespace", "mcp", "shell", "apply_patch", "computer", "tool_search", "file_search",
		"code_interpreter", "image_generation":
		return true
	default:
		return openAIWebSearchToolType(rawType)
	}
}

func openAIUnsupportedResponsesToolMessage(rawType string) string {
	rawType = strings.TrimSpace(rawType)
	normalized := strings.ReplaceAll(rawType, "-", "_")
	switch {
	case rawType == "":
		return "tools must declare a type"
	case normalized == "local_shell":
		return "local_shell is not supported because OpenAI no longer serves it; use shell with a local environment"
	case strings.HasPrefix(normalized, "code_execution"):
		return rawType + " is Claude's tool; use code_interpreter"
	case normalized == "computer_use_preview":
		return "computer_use_preview is not supported because OpenAI retired the model that runs it; use the computer tool"
	case normalized == "memory":
		return rawType + " is not supported"
	default:
		return "Only function, custom, namespace, shell, apply_patch, computer, tool_search, file_search, code_interpreter, image_generation, remote MCP, and priced hosted web search tools are supported"
	}
}

func openAIWebSearchToolType(rawType string) bool {
	switch strings.TrimSpace(rawType) {
	case "web_search", "web_search_2025_08_26", "web_search_preview", "web_search_preview_2025_03_11":
		return true
	default:
		return false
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
	callable := catalog.EffectiveResponsesToolTypes(req.RawBody, req.ToolTypes)
	searchKind := responsesSearchHoldKind(req)
	searches := responsesHostedToolChoiceAllowsCalls(req.RawBody) && searchKind != ""
	reads := searches && searchContentHoldTokensForKind(req, searchKind) > 0 ||
		responsesMCPServerUnattended(enabledMCPServers(req.RawBody, req.RawTools)) ||
		usesToolType(callable, string(schemas.ResponsesToolTypeCodeInterpreter)) ||
		usesToolType(callable, string(schemas.ResponsesToolTypeImageGeneration))
	if searches || reads {
		calls = responsesHostedToolHoldQuantity(req)
	}
	if reads {
		reading = calls
	}
	if hostedShellCallable(req, callable) {
		calls += defaultResponsesHostedToolCalls
		reading += defaultResponsesHostedToolCalls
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

func validateChatNoHostedTools(req openAIAdapterContext) error {
	if req.Route != openAIAdapterRouteChat {
		return nil
	}
	return validateHostedTools(req)
}

func validateResponsesNoUnbilledHostedTools(req openAIAdapterContext) error {
	if req.Route != openAIAdapterRouteResponses {
		return nil
	}
	return validateHostedTools(req)
}

func validateHostedTools(req openAIAdapterContext) error {
	if req.ToolsParseFailed {
		return errOpenAIInvalidProviderToolSpec
	}
	for _, tool := range req.RawTools {
		if err := validateTool(req.Route, tool); err != nil {
			return err
		}
	}
	return nil
}

func validateChatSearchModelWebSearchOptions(req openAIAdapterContext) error {
	if req.Route != openAIAdapterRouteChat || !req.HasWebSearchOptions {
		return nil
	}
	if meterKey, _ := chatSearchMeter(req); meterKey == "" {
		return invalidRequest("web_search_options is not supported for the selected deployment")
	}
	return nil
}

func openAIResponsesHostedToolHoldMeters(req openAIAdapterContext) []billing.MeterEstimate {
	meters := []billing.MeterEstimate{}
	if !responsesHostedToolChoiceAllowsCalls(req.RawBody) {
		return meters
	}
	quantity := responsesHostedToolHoldQuantity(req)
	searchKind := responsesSearchHoldKind(req)
	if contentTokens := searchContentHoldTokensForKind(req, searchKind); contentTokens > 0 {
		meters = billing.AppendTokenMeterCost(meters, req.Deployment.Pricing, billing.MeterInputTokens, contentTokens*quantity, true, billing.TokenRateHighest)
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
// hold covers defaultResponsesHostedToolCalls. Each image call that the input sends back by its ID
// adds what OpenAI reads of it from the stored response. Settlement charges what OpenAI counts.
// OpenAI bills containers to the customer's account by the session, and images at the image
// model's prices, which no hold or settlement covers.
func openAIResponsesCallOutputHoldMeters(req openAIAdapterContext) []billing.MeterEstimate {
	if req.Route != openAIAdapterRouteResponses {
		return nil
	}
	callable := catalog.EffectiveResponsesToolTypes(req.RawBody, req.ToolTypes)
	reads := imageCallsSentBack(req.RawBody["input"])
	if hostedShellCallable(req, callable) {
		reads += defaultResponsesHostedToolCalls
	}
	if (usesToolType(callable, string(schemas.ResponsesToolTypeCodeInterpreter)) || usesToolType(callable, string(schemas.ResponsesToolTypeImageGeneration))) &&
		searchContentHoldTokensForKind(req, responsesSearchHoldKind(req)) == 0 &&
		!responsesMCPServerUnattended(enabledMCPServers(req.RawBody, req.RawTools)) {
		reads += responsesHostedToolHoldQuantity(req)
	}
	if reads == 0 {
		return nil
	}
	return billing.AppendTokenMeterCost(nil, req.Deployment.Pricing, billing.MeterInputTokens, reads*hostedCallContentTokens, true, billing.TokenRateHighest)
}

// imageCallsSentBack counts the input's image generation calls, each of which names an image by its
// ID. JSON spells a type plainly or with \u escapes, so input without either holds none.
func imageCallsSentBack(input json.RawMessage) int {
	if !bytes.Contains(input, []byte("image_generation_call")) && !bytes.Contains(input, []byte(`\u`)) {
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
		if fixedContentTokens := webSearchFixedContentTokensForKind(req.Deployment.Model, searchKind); fixedContentTokens > 0 {
			meters = billing.AppendTokenMeterCost(meters, req.Deployment.Pricing, billing.MeterInputTokens, fixedContentTokens*quantity, false, billing.TokenRateStandard)
		}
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
	meterKey, rateKey := chatSearchMeter(req)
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
	return billing.AppendCallMeterCostWithRate(meters, req.Deployment.Pricing, meterKey, rateKey, searchCallQuantity, true)
}

func openAIChatSearchModelFinalMeters(req openAIAdapterContext) []billing.MeterEstimate {
	if meterKey, rateKey := chatSearchMeter(req); meterKey != "" {
		return billing.AppendCallMeterCostWithRate(nil, req.Deployment.Pricing, meterKey, rateKey, searchCallQuantity, false)
	}
	return nil
}

// Only materialize objects containing the inspected member. Most conversation
// messages contain neither media types nor cache breakpoints; walking them must
// not create another complete tree of maps and copied message bodies.
func openAIWalkRawJSON(raw json.RawMessage, member string, visit func(map[string]json.RawMessage) error) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	type inspectedObject struct {
		start   int
		matched bool
	}
	var objects []inspectedObject
	decoder := jsontext.NewDecoder(bytes.NewBuffer(raw))
	for {
		container, index := decoder.StackIndex(decoder.StackDepth())
		kind := decoder.PeekKind()
		isName := container == '{' && index%2 == 0
		if !isName && kind != '{' && kind != '[' && kind != '}' && kind != ']' {
			// Only member names affect this inspection. Validate scalar values
			// without allocating decoded prompt strings.
			if err := decoder.SkipValue(); err != nil {
				return errOpenAIUnsupportedInput
			}
		} else {
			token, err := decoder.ReadToken()
			if err != nil {
				return errOpenAIUnsupportedInput
			}
			switch token.Kind() {
			case '{':
				objects = append(objects, inspectedObject{start: int(decoder.InputOffset()) - 1})
			case '"':
				if isName && token.String() == member {
					objects[len(objects)-1].matched = true
				}
			case '}':
				current := objects[len(objects)-1]
				objects = objects[:len(objects)-1]
				if current.matched {
					object, err := rawjson.Object(raw[current.start:decoder.InputOffset()])
					if err != nil {
						return errOpenAIUnsupportedInput
					}
					if err := visit(object); err != nil {
						return err
					}
				}
			}
		}
		if decoder.StackDepth() == 0 {
			if _, err := decoder.ReadToken(); !errors.Is(err, io.EOF) {
				return errOpenAIUnsupportedInput
			}
			return nil
		}
	}
}

func validateTool(route openAIAdapterRoute, tool map[string]json.RawMessage) error {
	toolType := rawjson.NormalizedStringField(tool, "type")
	if route == openAIAdapterRouteResponses {
		if !openAIResponsesToolTypeSupported(toolType) {
			return errOpenAIUnsupportedTool
		}
		raw, err := sonic.Marshal(tool)
		if err != nil {
			return errOpenAIInvalidProviderToolSpec
		}
		var responsesTool schemas.ResponsesTool
		if err := sonic.Unmarshal(raw, &responsesTool); err != nil {
			return errOpenAIInvalidProviderToolSpec
		}
		switch responsesTool.Type {
		case schemas.ResponsesToolTypeFunction,
			schemas.ResponsesToolTypeCustom,
			schemas.ResponsesToolTypeNamespace,
			schemas.ResponsesToolTypeWebSearch,
			schemas.ResponsesToolTypeWebSearchPreview,
			schemas.ResponsesToolTypeMCP,
			schemas.ResponsesToolTypeApplyPatch,
			schemas.ResponsesToolTypeComputer,
			schemas.ResponsesToolTypeToolSearch,
			schemas.ResponsesToolTypeFileSearch,
			schemas.ResponsesToolTypeShell,
			schemas.ResponsesToolTypeCodeInterpreter,
			schemas.ResponsesToolTypeImageGeneration:
			return nil
		default:
			return errOpenAIUnsupportedTool
		}
	}
	if route == openAIAdapterRouteChat {
		switch toolType {
		case "":
			return errOpenAIInvalidProviderToolSpec
		case "function":
			return nil
		default:
			return errOpenAIUnsupportedTool
		}
	}
	switch {
	case toolType == "":
		return errOpenAIInvalidProviderToolSpec
	case toolType == "function":
		return nil
	default:
		return errOpenAIUnsupportedTool
	}
}

func responsesHostedToolHoldQuantity(req openAIAdapterContext) int {
	if req.Route != openAIAdapterRouteResponses {
		return searchCallQuantity
	}
	raw, ok := req.RawBody["max_tool_calls"]
	if !ok {
		return defaultResponsesHostedToolCalls
	}
	var quantity int
	if err := sonic.Unmarshal(raw, &quantity); err != nil || quantity < searchCallQuantity {
		return defaultResponsesHostedToolCalls
	}
	return quantity
}

func chatSearchMeter(ctx openAIAdapterContext) (string, string) {
	normalized := strings.ToLower(strings.TrimSpace(ctx.Deployment.Model))
	meterKey := ""
	switch {
	case normalized == "gpt-5-search-api" || strings.HasPrefix(normalized, "gpt-5-search-api-") && hasDateSuffix(normalized):
		meterKey = MeterOpenAIChatCompletionSearchModelCalls
	case normalized == "gpt-4o-search-preview" || strings.HasPrefix(normalized, "gpt-4o-search-preview-") && hasDateSuffix(normalized):
		meterKey = MeterOpenAIChatCompletionSearchPreviewModelCalls
	case normalized == "gpt-4o-mini-search-preview" || strings.HasPrefix(normalized, "gpt-4o-mini-search-preview-") && hasDateSuffix(normalized):
		meterKey = MeterOpenAIChatCompletionSearchPreviewModelCalls
	}
	if meterKey == "" {
		return "", ""
	}
	return meterKey, searchContextRateKey(ctx.Deployment.Pricing, meterKey, ctx.SearchContextSize)
}

func responsesSearchMeter(ctx openAIAdapterContext) string {
	return responsesSearchMeterForKind(ctx, responsesSearchKind(ctx))
}

func responsesSearchMeterForKind(ctx openAIAdapterContext, kind string) string {
	switch kind {
	case "web_search_preview":
		if !ctx.Deployment.ReasoningSupported {
			return MeterOpenAIResponsesWebSearchPreviewNonReasoningCalls
		}
		return MeterOpenAIResponsesWebSearchPreviewCalls
	case "web_search":
		return MeterOpenAIResponsesWebSearchCalls
	case "file_search":
		return MeterOpenAIResponsesFileSearchCalls
	default:
		return ""
	}
}

func responsesSearchKind(ctx openAIAdapterContext) string {
	if ctx.Route != openAIAdapterRouteResponses {
		return ""
	}
	toolTypes := catalog.EffectiveResponsesToolTypes(ctx.RawBody, ctx.ToolTypes)
	usesWebSearch := usesToolType(toolTypes, "web_search")
	usesPreview := usesToolType(toolTypes, "web_search_preview")
	switch {
	case usesWebSearch && usesPreview:
		return higherCostSearchKind(ctx)
	case usesPreview:
		return "web_search_preview"
	case usesWebSearch:
		return "web_search"
	default:
		return ""
	}
}

// responsesSearchHoldKind returns the costliest search that the request lets the model call. The
// searches share max_tool_calls, so the hold covers that many calls of this one.
func responsesSearchHoldKind(ctx openAIAdapterContext) string {
	if ctx.Route != openAIAdapterRouteResponses {
		return ""
	}
	toolTypes := catalog.EffectiveResponsesToolTypes(ctx.RawBody, ctx.ToolTypes)
	selected := ""
	var highest *money.USD
	for _, kind := range []string{"web_search", "web_search_preview", "file_search"} {
		if !usesToolType(toolTypes, kind) {
			continue
		}
		cost := searchKindEstimatedExtraCost(ctx, kind, searchContentHoldTokensForKind(ctx, kind))
		if cost != nil && (highest == nil || cost.Cmp(highest) > 0) {
			selected, highest = kind, cost
		}
	}
	return selected
}

// searchContentHoldTokensForKind is the content that the hold covers for each search of kind:
// what a hosted call typically reads, also where the provider reads a search's pages free, so
// that the hold follows no provider's rule for which searches it bills as input. The passes after
// a call read its content again from OpenAI's automatic cache (openAIResponsesLaterPassHoldMeters).
func searchContentHoldTokensForKind(_ openAIAdapterContext, kind string) int {
	if kind == "" {
		return 0
	}
	return hostedCallContentTokens
}

func webSearchFixedContentTokensForKind(model string, kind string) int {
	if kind != "web_search" {
		return 0
	}
	normalized := strings.ToLower(strings.TrimSpace(model))
	if strings.Contains(normalized, "search-preview") {
		return 0
	}
	if strings.HasPrefix(normalized, "gpt-4.1-mini") || strings.HasPrefix(normalized, "gpt-4o-mini") {
		return hostedCallContentTokens
	}
	return 0
}

func higherCostSearchKind(ctx openAIAdapterContext) string {
	webSearchCost := searchKindEstimatedExtraCost(ctx, "web_search", webSearchFixedContentTokensForKind(ctx.Deployment.Model, "web_search"))
	previewCost := searchKindEstimatedExtraCost(ctx, "web_search_preview", 0)
	if previewCost != nil && (webSearchCost == nil || previewCost.Cmp(webSearchCost) >= 0) {
		return "web_search_preview"
	}
	if webSearchCost != nil {
		return "web_search"
	}
	return ""
}

func searchKindEstimatedExtraCost(ctx openAIAdapterContext, kind string, contentTokens int) *money.USD {
	meterKey := responsesSearchMeterForKind(ctx, kind)
	if meterKey == "" {
		return nil
	}
	call := callRate(ctx.Deployment.Pricing, meterKey)
	if call == nil {
		return nil
	}
	total := billing.CostPerThousand(searchCallQuantity, call)
	if contentTokens > 0 {
		if _, inputRate, ok := billing.PricingRate(ctx.Deployment.Pricing, billing.MeterInputTokens, billing.TokenRateHighest); ok {
			total = new(money.USD).Add(total, billing.CostPerMillion(contentTokens, inputRate))
		}
	}
	return total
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

func hasDateSuffix(value string) bool {
	if len(value) < len("2006-01-02") {
		return false
	}
	suffix := value[len(value)-len("2006-01-02"):]
	for i, char := range suffix {
		switch i {
		case 4, 7:
			if char != '-' {
				return false
			}
		default:
			if char < '0' || char > '9' {
				return false
			}
		}
	}
	return true
}

func openAIResponsesWebSearchCallMeter(ctx openAIAdapterContext) string {
	return responsesSearchMeter(ctx)
}
