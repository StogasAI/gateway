package stogas

import (
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

type Adapter interface {
	SanitizeRequest(*State) error
	EstimateHold(*State) error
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
			ingestReportedUsage(state, usage)
		}
		return nil
	}
	switch {
	case chunk.BifrostChatResponse != nil:
		response := chunk.BifrostChatResponse
		arrived := streamOutput(chunk)
		if usage := response.Usage; usage != nil {
			ingestReportedUsage(state, usage)
		}
		if err := observeChatReply(state, response, true); err != nil {
			return err
		}
		observeExecution(state, response.Model, response.ServiceTier, response.Speed, response.InferenceGeo, response.ExtraFields.RoutingInfo)
		state.observeProviderOutput(arrived)
		state.observeChatTextMaterial(response)
		state.classifyChatOutput(response)
		state.Response = &schemas.BifrostResponse{ChatResponse: response}
	case chunk.BifrostResponsesStreamResponse != nil:
		streamResp := chunk.BifrostResponsesStreamResponse
		if streamResp.Response != nil && streamResp.Response.Usage != nil {
			usage := streamResp.Response.Usage.ToBifrostLLMUsage()
			ingestReportedUsage(state, usage)
		}
		if err := observeResponsesEvent(state, streamResp); err != nil {
			return err
		}
		observeStreamExecution(state, streamResp)
		state.observeProviderOutput(streamOutput(chunk))
		state.observeResponsesStreamTextMaterial(streamResp)
		state.classifyResponsesStream(streamResp)
		if streamResp.Type == schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDone && streamResp.Arguments != nil && streamResp.OutputIndex != nil {
			arguments, _ := state.Resolution.BindArguments(*streamResp.Arguments, state.encryptedParameters(state.responsesCalls[*streamResp.OutputIndex]))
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
		ingestReportedUsage(state, usage)
	}
	if bifrostErr == nil {
		if err := observeReply(state, resp); err != nil {
			return err
		}
	}
	observeReplyExecution(state, resp)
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
			ingestReportedUsage(state, billedUsage)
		}
	}
	state.Response = resp
	return nil
}

// bindCiphertext returns an output item with what its provider encrypted bound to the account of the
// pair that returned it, before the client, an export or a translation to Chat Completions reads it:
// its reasoning (catalog.ResolvedRequest.BindEncryptedReasoning), a compaction (BindCiphertext), the state of a
// program (BindProgram) or the arguments of a call.
func bindCiphertext(state *State, item *schemas.ResponsesMessage) *schemas.ResponsesMessage {
	if item != nil && item.ResponsesReasoning != nil && item.ResponsesReasoning.EncryptedContent != nil {
		bound := state.Resolution.BindEncryptedReasoning(*item.ResponsesReasoning.EncryptedContent)
		if item.Type != nil && *item.Type == schemas.ResponsesMessageTypeCompaction {
			bound = state.Resolution.BindCiphertext(*item.ResponsesReasoning.EncryptedContent)
		}
		item.ResponsesReasoning.EncryptedContent = &bound
	}
	if item != nil && item.ProgramFingerprint() != "" {
		bound := state.Resolution.BindProgram(*item)
		return &bound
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
	parameters := state.encryptedParameters(toolName{callNamespace(&call), *call.Name})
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

func ingestReportedUsage(state *State, usage *schemas.BifrostLLMUsage) {
	includeReasoningInCompletion(usage)
	setSignalsFromUsage(state, usage)
	observeActualExecution(state, nil, usage.Speed)
	observeFallbackModel(state, usage.ServerSideFallbackModel)
	observeLocation(state, usage.InferenceGeo)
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

// observeReply reads a whole reply, which holds one of the forms that the gateway serves.
func observeReply(state *State, resp *schemas.BifrostResponse) error {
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
		return observeChatReply(state, resp.ChatResponse, false)
	case resp.ResponsesResponse != nil:
		return observeResponsesReply(state, resp.ResponsesResponse)
	case resp.ResponsesStreamResponse != nil:
		return observeResponsesEvent(state, resp.ResponsesStreamResponse)
	default:
		return ErrProviderResponseMalformed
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

func observePricedResponsesWebSearchChunk(state *State, chunk *schemas.BifrostStreamChunk) {
	if state == nil || chunk == nil || chunk.BifrostResponsesStreamResponse == nil {
		return
	}
	event := chunk.BifrostResponsesStreamResponse
	// The event of a completed call does not say whether it searched or opened a page.
	if event.Type == schemas.ResponsesStreamResponseTypeOutputItemDone && responsesMessageWebSearchCallIsBillable(event.Item) {
		observeWebSearchCall(state, responsesMessageWebSearchCallID(*event.Item))
	}
	observeResponseWebSearchCalls(state, event.Response)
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

func observeReplyExecution(state *State, resp *schemas.BifrostResponse) {
	switch {
	case resp == nil:
	case resp.ChatResponse != nil:
		reply := resp.ChatResponse
		observeExecution(state, reply.Model, reply.ServiceTier, reply.Speed, reply.InferenceGeo, reply.ExtraFields.RoutingInfo)
	case resp.ResponsesResponse != nil:
		reply := resp.ResponsesResponse
		observeExecution(state, reply.Model, reply.ServiceTier, reply.Speed, reply.InferenceGeo, reply.ExtraFields.RoutingInfo)
	case resp.ResponsesStreamResponse != nil:
		observeStreamExecution(state, resp.ResponsesStreamResponse)
	}
}

func observeStreamExecution(state *State, event *schemas.BifrostResponsesStreamResponse) {
	if reply := event.Response; reply != nil {
		observeExecution(state, reply.Model, reply.ServiceTier, reply.Speed, reply.InferenceGeo, reply.ExtraFields.RoutingInfo)
	}
	observeFallbackModel(state, event.ExtraFields.RoutingInfo.ServerSideFallbackModel)
}

// observeResponseWebSearchCalls counts the searches of a whole reply. OpenAI and Azure state how many they bill, which
// leaves out opened pages and can differ from the search items, so their count replaces that of the items. The events
// before the last state 0 (capture azure/web-search).
func observeResponseWebSearchCalls(state *State, resp *schemas.BifrostResponsesResponse) {
	if resp == nil {
		return
	}
	if usage := resp.ToolUsage; usage != nil && usage.WebSearch != nil {
		if resp.Status == nil || *resp.Status != "in_progress" {
			standardSignals(state).WebSearch = max(0, usage.WebSearch.NumRequests)
		}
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

// responsesMessageWebSearchCallIsBillable reports whether an item is a search that ran. OpenAI charges none of the pages
// that a model opens or searches in.
func responsesMessageWebSearchCallIsBillable(item *schemas.ResponsesMessage) bool {
	if item == nil || item.Type == nil || *item.Type != schemas.ResponsesMessageTypeWebSearchCall {
		return false
	}
	if call := item.ResponsesToolMessage; call != nil && call.Action != nil && call.Action.ResponsesWebSearchToolCallAction != nil {
		switch call.Action.ResponsesWebSearchToolCallAction.Type {
		case "open_page", "find_in_page":
			return false
		}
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
