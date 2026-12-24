package stogas

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

type Adapter interface {
	ValidateRequest(*State) error
	SanitizeRequest(*State) error
	EstimateHold(*State) error
	ValidateRawResponsesToolType(*State, map[string]json.RawMessage) error
	IngestChunk(*State, *schemas.BifrostStreamChunk) error
	IngestResponse(*State, *schemas.BifrostResponse, *schemas.BifrostError) error
	CalculateUpstreamCost(*State) error
}

type DefaultAdapter struct{}

type OpenAIAdapter struct {
	DefaultAdapter
}

type AzureAdapter struct {
	DefaultAdapter
}

type AnthropicAdapter struct {
	DefaultAdapter
}

type ChutesAdapter struct {
	DefaultAdapter
}

func AdapterFor(provider schemas.ModelProvider) Adapter {
	switch provider {
	case schemas.OpenAI:
		return OpenAIAdapter{}
	case schemas.Azure:
		return AzureAdapter{}
	case schemas.Anthropic:
		return AnthropicAdapter{}
	case catalog.ProviderChutes:
		return ChutesAdapter{}
	case catalog.ProviderAWS, catalog.ProviderGoogleCloud:
		return CloudAdapter{}
	case catalog.ProviderGoogleAIStudio:
		return GeminiAdapter{}
	default:
		return DefaultAdapter{}
	}
}

func (DefaultAdapter) ValidateRequest(state *State) error {
	if state == nil || state.Resolution == nil {
		return catalog.ErrUnsupportedRequest
	}
	if err := validateCommonChatCompletionPolicy(state); err != nil {
		return err
	}
	if err := validateCommonResponsesPolicy(state); err != nil {
		return err
	}
	if err := validatePreferences(state.Resolution.Route, state.Resolution.RawBody()); err != nil {
		return err
	}
	// The client's own words about caching count also where the deployment goes without them.
	state.promptCache = gatewayPromptCache(state.Resolution)
	state.Resolution.KeepReadableHistory()
	if state.Resolution.InputLeftOut() {
		return invalidRequest("The request holds only earlier output that the selected model does not read. Add a message.")
	}
	state.Resolution.KeepCarriedPreferences()
	return translate(state)
}

// validatePreferences checks the form of the settings that only tune a reply, on every deployment
// and before the deployments without a control for one go without it
// (catalog.ResolvedRequest.KeepCarriedPreferences), so that a request is valid or invalid whatever
// deployment serves it. The provider decides the values of a setting that reaches it. The lifetimes
// of cache writes stay closed, because each has its own price.
func validatePreferences(route catalog.Route, raw map[string]json.RawMessage) error {
	if err := validateInteger(raw, "top_k"); err != nil {
		return err
	}
	if err := validateNumber(raw, "repetition_penalty"); err != nil {
		return err
	}
	if err := validateTaskBudget(raw["task_budget"]); err != nil {
		return err
	}
	if err := validateOpenAIPromptCaching(route, raw); err != nil {
		return err
	}
	if err := validateImageOptions(raw["image"]); err != nil {
		return err
	}
	if route == catalog.RouteChat {
		if err := validateChatPrediction(raw["prediction"]); err != nil {
			return err
		}
	}
	return validateCacheControls(route, raw)
}

// translate gives a bridged request the body of the interface that its provider takes. The
// translation must pass the checks of a request on that interface too, so that a provider never
// gets what a request on its interface could not send it.
func translate(state *State) error {
	if !state.Resolution.Bridged() {
		return nil
	}
	if err := state.Resolution.Translate(); err != nil {
		return err
	}
	wire := wireState(state)
	if err := validateCommonChatCompletionPolicy(wire); err != nil {
		return err
	}
	return validateCommonResponsesPolicy(wire)
}

// wireState is the state of the request that its provider gets. For a bridged request, it is a
// state of its own that holds the translation, so that the checks of the provider's interface read
// a request on it and change nothing of the client's state.
func wireState(state *State) *State {
	if state == nil || !state.Resolution.Bridged() {
		return state
	}
	pair := state.Pair
	pair.Resolution = state.Resolution.WireView()
	return &State{Pair: pair}
}

func (DefaultAdapter) SanitizeRequest(state *State) error {
	if state == nil || state.Resolution == nil {
		return catalog.ErrUnsupportedRequest
	}
	state.Resolution.SanitizeClientMetadata()
	state.Resolution.RequireUpstreamUsage()
	return nil
}

func (DefaultAdapter) EstimateHold(state *State) error {
	if state == nil || state.Resolution == nil {
		return catalog.ErrUnsupportedRequest
	}
	hold, err := baseHoldEstimate(state)
	if err != nil {
		return err
	}
	state.Hold = hold
	return nil
}

func (DefaultAdapter) IngestChunk(state *State, chunk *schemas.BifrostStreamChunk) error {
	if state == nil || chunk == nil {
		return nil
	}
	parts := 0
	if chunk.BifrostError != nil {
		parts++
	}
	if chunk.BifrostChatResponse != nil {
		parts++
	}
	if chunk.BifrostResponsesStreamResponse != nil {
		parts++
	}
	if parts != 1 {
		return ErrProviderResponseMalformed
	}
	if chunk.BifrostError != nil {
		state.BifrostError = chunk.BifrostError
		if usage := chunk.BifrostError.ExtraFields.BilledUsage; usage != nil {
			if err := ingestReportedUsage(state, usage); err != nil {
				return err
			}
		}
		return nil
	}
	switch {
	case chunk.BifrostChatResponse != nil:
		response := chunk.BifrostChatResponse
		arrived := streamOutput(chunk)
		state.jsonAnswer.readChunk(response)
		state.keepFirstStreamedToolCall(response)
		if usage := response.Usage; usage != nil {
			if err := ingestReportedUsage(state, usage); err != nil {
				return err
			}
		}
		if err := validateProviderChatResponse(state, response, true); err != nil {
			return err
		}
		if err := validateActualExecutionReport(state, response.ServiceTier, response.Speed, response.InferenceGeo); err != nil {
			return err
		}
		if err := validateActualResponseModel(state, response.Model); err != nil {
			return err
		}
		if responseHasFallbackModel(response.ExtraFields.RoutingInfo.ServerSideFallbackModel) {
			return ErrProviderExecutionMismatch
		}
		observeActualExecution(state, response.ServiceTier, response.Speed)
		observeActualResponseModel(state, response.Model)
		state.observeProviderOutput(arrived)
		state.observeChatTextMaterial(response)
		state.classifyChatOutput(response)
		state.Response = &schemas.BifrostResponse{ChatResponse: response}
	case chunk.BifrostResponsesStreamResponse != nil:
		streamResp := chunk.BifrostResponsesStreamResponse
		numberAnthropicResponsesContentPart(state, streamResp)
		if streamResp.Response != nil && streamResp.Response.Usage != nil {
			usage := streamResp.Response.Usage.ToBifrostLLMUsage()
			if err := ingestReportedUsage(state, usage); err != nil {
				return err
			}
		}
		if err := validateProviderResponsesStream(state, streamResp); err != nil {
			return err
		}
		if responseHasFallbackModel(streamResp.ExtraFields.RoutingInfo.ServerSideFallbackModel) {
			return ErrProviderExecutionMismatch
		}
		if streamResp.Response != nil {
			if err := validateActualExecutionReport(state, streamResp.Response.ServiceTier, streamResp.Response.Speed, streamResp.Response.InferenceGeo); err != nil {
				return err
			}
			if err := validateActualResponseModel(state, streamResp.Response.Model); err != nil {
				return err
			}
			if responseHasFallbackModel(streamResp.Response.ExtraFields.RoutingInfo.ServerSideFallbackModel) {
				return ErrProviderExecutionMismatch
			}
			observeActualExecution(state, streamResp.Response.ServiceTier, streamResp.Response.Speed)
			observeActualResponseModel(state, streamResp.Response.Model)
		}
		state.observeProviderOutput(streamOutput(chunk))
		state.observeResponsesStreamTextMaterial(streamResp)
		state.classifyResponsesStream(streamResp)
		if streamResp.Type == schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDone && streamResp.Arguments != nil {
			call := state.responsesItems[*streamResp.OutputIndex]
			arguments, _ := state.Resolution.BindArguments(*streamResp.Arguments, state.encryptedParameters(call.namespace, call.name))
			streamResp.Arguments = &arguments
		}
		streamResp.Item = bindCiphertext(state, streamResp.Item)
		if streamResp.Response != nil {
			bindOutput(state, streamResp.Response.Output)
		}
		state.Response = &schemas.BifrostResponse{ResponsesStreamResponse: streamResp}
	}
	return nil
}

func (DefaultAdapter) IngestResponse(state *State, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) error {
	if state == nil {
		return nil
	}
	state.BifrostError = bifrostErr
	usage := unambiguousResponseUsage(resp)
	if usage != nil {
		if err := ingestReportedUsage(state, usage); err != nil {
			return err
		}
	}
	if bifrostErr == nil {
		if resp != nil {
			state.jsonAnswer.read(resp.ChatResponse)
			keepFirstToolCall(state, resp.ChatResponse)
		}
		if err := validateBifrostResponseShape(state, resp); err != nil {
			return err
		}
	}
	if err := validateBifrostActualExecution(state, resp); err != nil {
		return err
	}
	observeBifrostActualExecution(state, resp)
	if bifrostErr == nil {
		if kind := max(wholeOutput(resp), state.unsentOutput); kind != noOutput {
			state.observeProviderOutput(kind)
			state.ProviderOutputObserved = true
		}
		if resp != nil {
			state.observeChatTextMaterial(resp.ChatResponse)
			state.observeResponsesTextMaterial(resp.ResponsesResponse)
			state.classifyChatOutput(resp.ChatResponse)
			state.classifyResponsesOutput(resp.ResponsesResponse)
			if resp.ResponsesResponse != nil {
				bindOutput(state, resp.ResponsesResponse.Output)
			}
		}
	}
	if bifrostErr != nil {
		if billedUsage := bifrostErr.ExtraFields.BilledUsage; billedUsage != nil {
			if err := ingestReportedUsage(state, billedUsage); err != nil {
				return err
			}
		}
	}
	state.Response = resp
	return nil
}

// bindCiphertext returns an output item with what its provider encrypted bound to the account of the
// pair that returned it, before the client, an export or a translation to Chat Completions reads it:
// its reasoning (catalog.ResolvedRequest.BindEncryptedReasoning), a compaction (BindCiphertext) or the
// arguments of a call.
func bindCiphertext(state *State, item *schemas.ResponsesMessage) *schemas.ResponsesMessage {
	if item != nil && item.ResponsesReasoning != nil && item.ResponsesReasoning.EncryptedContent != nil {
		bound := state.Resolution.BindEncryptedReasoning(*item.ResponsesReasoning.EncryptedContent)
		if item.Type != nil && *item.Type == schemas.ResponsesMessageTypeCompaction {
			bound = state.Resolution.BindCiphertext(*item.ResponsesReasoning.EncryptedContent)
		}
		item.ResponsesReasoning.EncryptedContent = &bound
	}
	return bindEncryptedArguments(state, item)
}

// bindOutput is bindCiphertext for each item of a whole reply.
func bindOutput(state *State, output []schemas.ResponsesMessage) {
	for index := range output {
		output[index] = *bindCiphertext(state, &output[index])
	}
}

// bindEncryptedArguments returns a call of a function that asks for encrypted arguments as the client
// gets it: with its ciphertext bound to the account (catalog.ResolvedRequest.BindArguments), and with
// the names of the arguments that are ciphertext in encrypted_function_args. Codex needs an empty list
// there to give an agent the message as text, as a model that does not encrypt wrote it. It returns any
// other item itself, and changes none, because the response that ends a stream can share the item and
// is compared with it.
func bindEncryptedArguments(state *State, item *schemas.ResponsesMessage) *schemas.ResponsesMessage {
	if item == nil || item.Type == nil || *item.Type != schemas.ResponsesMessageTypeFunctionCall ||
		item.ResponsesToolMessage == nil || item.ResponsesToolMessage.Name == nil || item.ResponsesToolMessage.Arguments == nil {
		return item
	}
	call := *item.ResponsesToolMessage
	parameters := state.encryptedParameters(providerCallNamespace(&call), *call.Name)
	// A call that only starts in a stream has no arguments yet.
	if parameters == nil || *call.Arguments == "" {
		return item
	}
	arguments, encrypted := state.Resolution.BindArguments(*call.Arguments, parameters)
	call.Arguments, call.EncryptedFunctionArgs = &arguments, &encrypted
	bound := *item
	bound.ResponsesToolMessage = &call
	return &bound
}

func ingestReportedUsage(state *State, usage *schemas.BifrostLLMUsage) error {
	includeReasoningInCompletion(usage)
	metadataErr := validateReportedUsageMetadata(state, usage)
	setSignalsFromUsage(state, usage)
	if metadataErr == nil {
		observeUsageExecution(state, usage)
	}
	return metadataErr
}

// includeReasoningInCompletion gives completion_tokens the meaning that Chat Completions defines,
// with reasoning tokens included, when a provider counts them apart, as xAI's models do on xAI and
// on Azure (capture azure/other-model-formats-output-limits). A total equal to prompt, completion
// and reasoning tokens together shows such a report, which is the check Bifrost's xAI provider
// makes, so a report that already includes them stays unchanged. The usage changes in place, so
// the client reads the count that billing uses.
func includeReasoningInCompletion(usage *schemas.BifrostLLMUsage) {
	if usage == nil || usage.CompletionTokensDetails == nil {
		return
	}
	reasoning := usage.CompletionTokensDetails.ReasoningTokens
	if reasoning <= 0 {
		return
	}
	if total, ok := addTokenCounts(usage.PromptTokens, usage.CompletionTokens, reasoning); ok && total == usage.TotalTokens {
		usage.CompletionTokens += reasoning
	}
}

func unambiguousResponseUsage(resp *schemas.BifrostResponse) *schemas.BifrostLLMUsage {
	if resp == nil {
		return nil
	}
	parts := 0
	for _, set := range []bool{
		resp.ChatResponse != nil,
		resp.ResponsesResponse != nil,
		resp.ResponsesStreamResponse != nil,
	} {
		if set {
			parts++
		}
	}
	if parts != 1 {
		return nil
	}
	if resp.ChatResponse != nil {
		return resp.ChatResponse.Usage
	}
	if resp.ResponsesResponse != nil && resp.ResponsesResponse.Usage != nil {
		return resp.ResponsesResponse.Usage.ToBifrostLLMUsage()
	}
	if resp.ResponsesStreamResponse != nil && resp.ResponsesStreamResponse.Response != nil && resp.ResponsesStreamResponse.Response.Usage != nil {
		return resp.ResponsesStreamResponse.Response.Usage.ToBifrostLLMUsage()
	}
	return nil
}

func validateBifrostResponseShape(state *State, resp *schemas.BifrostResponse) error {
	if resp == nil {
		return ErrProviderResponseMalformed
	}
	parts := 0
	if resp.ChatResponse != nil {
		parts++
	}
	if resp.ResponsesResponse != nil {
		parts++
	}
	if resp.ResponsesStreamResponse != nil {
		parts++
	}
	if parts != 1 {
		return ErrProviderResponseMalformed
	}
	switch {
	case resp.ChatResponse != nil:
		return validateProviderChatResponse(state, resp.ChatResponse, false)
	case resp.ResponsesResponse != nil:
		return validateProviderResponsesResponse(state, resp.ResponsesResponse)
	case resp.ResponsesStreamResponse != nil:
		return validateProviderResponsesStream(state, resp.ResponsesStreamResponse)
	default:
		return ErrProviderResponseMalformed
	}
}

func validateBifrostActualExecution(state *State, resp *schemas.BifrostResponse) error {
	if resp == nil {
		return nil
	}
	switch {
	case resp.ChatResponse != nil:
		if responseHasFallbackModel(resp.ChatResponse.ExtraFields.RoutingInfo.ServerSideFallbackModel) {
			return ErrProviderExecutionMismatch
		}
		if err := validateActualResponseModel(state, resp.ChatResponse.Model); err != nil {
			return err
		}
		return validateActualExecutionReport(state, resp.ChatResponse.ServiceTier, resp.ChatResponse.Speed, resp.ChatResponse.InferenceGeo)
	case resp.ResponsesResponse != nil:
		if responseHasFallbackModel(resp.ResponsesResponse.ExtraFields.RoutingInfo.ServerSideFallbackModel) {
			return ErrProviderExecutionMismatch
		}
		if err := validateActualResponseModel(state, resp.ResponsesResponse.Model); err != nil {
			return err
		}
		return validateActualExecutionReport(state, resp.ResponsesResponse.ServiceTier, resp.ResponsesResponse.Speed, resp.ResponsesResponse.InferenceGeo)
	case resp.ResponsesStreamResponse != nil && resp.ResponsesStreamResponse.Response != nil:
		if responseHasFallbackModel(resp.ResponsesStreamResponse.ExtraFields.RoutingInfo.ServerSideFallbackModel) ||
			responseHasFallbackModel(resp.ResponsesStreamResponse.Response.ExtraFields.RoutingInfo.ServerSideFallbackModel) {
			return ErrProviderExecutionMismatch
		}
		if err := validateActualResponseModel(state, resp.ResponsesStreamResponse.Response.Model); err != nil {
			return err
		}
		return validateActualExecutionReport(state, resp.ResponsesStreamResponse.Response.ServiceTier, resp.ResponsesStreamResponse.Response.Speed, resp.ResponsesStreamResponse.Response.InferenceGeo)
	default:
		return nil
	}
}

func (DefaultAdapter) CalculateUpstreamCost(state *State) error {
	if state == nil {
		return nil
	}
	upstreamCostUSD, err := calculateBaseUpstreamCost(state, nil)
	if err != nil {
		return err
	}
	state.UpstreamCostUSD = upstreamCostUSD
	return nil
}

func responsesStreamHasWebSearchCall(resp *schemas.BifrostResponsesStreamResponse) bool {
	if resp == nil {
		return false
	}
	if resp.Type == schemas.ResponsesStreamResponseTypeOutputItemDone && responsesMessageWebSearchCallIsBillable(resp.Item) {
		return true
	}
	switch resp.Type {
	case schemas.ResponsesStreamResponseTypeWebSearchCallCompleted:
		return true
	default:
		return false
	}
}

func observePricedResponsesWebSearchChunk(state *State, chunk *schemas.BifrostStreamChunk) {
	if state == nil || chunk == nil || chunk.BifrostResponsesStreamResponse == nil {
		return
	}
	streamResp := chunk.BifrostResponsesStreamResponse
	if responsesStreamHasWebSearchCall(streamResp) {
		observeWebSearchEvent(state, responsesStreamEventKey(streamResp), responsesStreamWebSearchCallID(streamResp))
	}
	observeResponseWebSearchCalls(state, streamResp.Response)
}

func observePricedResponsesWebSearchResponse(state *State, resp *schemas.BifrostResponse) {
	if resp == nil {
		return
	}
	switch {
	case resp.ResponsesResponse != nil:
		observeResponseWebSearchCalls(state, resp.ResponsesResponse)
	case resp.ResponsesStreamResponse != nil:
		observeResponseWebSearchCalls(state, resp.ResponsesStreamResponse.Response)
	}
}

func observeBifrostActualExecution(state *State, resp *schemas.BifrostResponse) {
	if resp == nil {
		return
	}
	switch {
	case resp.ChatResponse != nil:
		observeActualExecution(state, resp.ChatResponse.ServiceTier, resp.ChatResponse.Speed)
		observeActualResponseModel(state, resp.ChatResponse.Model)
	case resp.ResponsesResponse != nil:
		observeActualExecution(state, resp.ResponsesResponse.ServiceTier, resp.ResponsesResponse.Speed)
		observeActualResponseModel(state, resp.ResponsesResponse.Model)
	case resp.ResponsesStreamResponse != nil && resp.ResponsesStreamResponse.Response != nil:
		observeActualExecution(state, resp.ResponsesStreamResponse.Response.ServiceTier, resp.ResponsesStreamResponse.Response.Speed)
		observeActualResponseModel(state, resp.ResponsesStreamResponse.Response.Model)
	}
}

func observeResponseWebSearchCalls(state *State, resp *schemas.BifrostResponsesResponse) {
	if resp == nil {
		return
	}
	usageCount := -1
	if resp.Usage != nil && resp.Usage.OutputTokensDetails != nil && resp.Usage.OutputTokensDetails.NumSearchQueries != nil {
		usageCount = *resp.Usage.OutputTokensDetails.NumSearchQueries
		setWebSearchSignals(state, usageCount)
	}
	anonymousOutputCalls := 0
	for _, item := range resp.Output {
		if responsesMessageWebSearchCallIsBillable(&item) {
			if id := responsesMessageWebSearchCallID(item); id != "" {
				observeWebSearchCall(state, id)
			} else if usageCount < 0 {
				anonymousOutputCalls++
			}
		}
	}
	if anonymousOutputCalls > 0 {
		setWebSearchSignals(state, anonymousOutputCalls)
	}
}

func responsesMessageWebSearchCallIsBillable(item *schemas.ResponsesMessage) bool {
	if item == nil || item.Type == nil || *item.Type != schemas.ResponsesMessageTypeWebSearchCall {
		return false
	}
	if item.Status == nil {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(*item.Status)) {
	case "", "completed":
		return true
	default:
		return false
	}
}

func responsesMessageWebSearchCallID(item schemas.ResponsesMessage) string {
	switch {
	case item.ID != nil && strings.TrimSpace(*item.ID) != "":
		return "id:" + strings.TrimSpace(*item.ID)
	case item.ResponsesToolMessage != nil && item.ResponsesToolMessage.CallID != nil && strings.TrimSpace(*item.ResponsesToolMessage.CallID) != "":
		return "call:" + strings.TrimSpace(*item.ResponsesToolMessage.CallID)
	default:
		return ""
	}
}

func responsesStreamWebSearchCallID(resp *schemas.BifrostResponsesStreamResponse) string {
	if resp == nil {
		return ""
	}
	if resp.Item != nil {
		return responsesMessageWebSearchCallID(*resp.Item)
	}
	if resp.ItemID != nil && strings.TrimSpace(*resp.ItemID) != "" {
		return "id:" + strings.TrimSpace(*resp.ItemID)
	}
	if resp.OutputIndex != nil {
		return "output_index:" + strconv.Itoa(*resp.OutputIndex)
	}
	return ""
}

func responsesStreamEventKey(resp *schemas.BifrostResponsesStreamResponse) string {
	if resp == nil {
		return ""
	}
	if id := responsesStreamWebSearchCallID(resp); id != "" {
		return string(resp.Type) + ":" + id
	}
	if resp.SequenceNumber > 0 {
		return string(resp.Type) + ":seq:" + strconv.Itoa(resp.SequenceNumber)
	}
	return ""
}

func actualWebSearchCalls(state *State) int {
	if state == nil || state.Signals == nil {
		return 0
	}
	signals, ok := state.Signals.(SearchUsageSignals)
	if !ok {
		return 0
	}
	return signals.WebSearchCalls()
}

func actualFileSearchCalls(state *State) int {
	if state == nil || state.Signals == nil {
		return 0
	}
	signals, ok := state.Signals.(SearchUsageSignals)
	if !ok {
		return 0
	}
	return signals.FileSearchCalls()
}

// The hosted tool call cap that the caller supplied, if any, which the hold covers. Without one
// the hold covers defaultResponsesHostedToolCalls and the provider receives no cap.
func responsesExplicitMaxToolCalls(state *State) (int, bool) {
	if state == nil || state.Resolution == nil {
		return 0, false
	}
	return rawIntegerValue(state.Resolution.RawBody()["max_tool_calls"])
}

func (DefaultAdapter) ValidateRawResponsesToolType(state *State, tool map[string]json.RawMessage) error {
	return invalidRequest(rawString(tool["type"]) + " tools are not supported. Use function or custom tools.")
}
