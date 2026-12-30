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

type AnthropicAdapter struct {
	DefaultAdapter
}

// adapterFor is the adapter of the format that the pair's deployment takes, which is a provider's own where the provider
// treats the format in another way.
func adapterFor(resolution *catalog.ResolvedRequest) Adapter {
	switch {
	case resolution.Provider == schemas.OpenAI:
		return OpenAIAdapter{}
	case resolution.Provider == schemas.Anthropic:
		return AnthropicAdapter{}
	case resolution.Provider == catalog.ProviderChutes:
		return ChutesAdapter{}
	case resolution.UsesClaudeWire():
		return CloudClaudeAdapter{}
	case resolution.RunsGeminiModel():
		return GeminiAdapter{}
	}
	return OpenAIFormatAdapter{}
}

func (DefaultAdapter) SanitizeRequest(state *State) error {
	state.Resolution.SanitizeClientMetadata()
	state.Resolution.RequireUpstreamUsage()
	return nil
}

func (DefaultAdapter) EstimateHold(state *State) error {
	hold, err := baseHoldEstimate(state)
	if err != nil {
		return err
	}
	state.Hold = hold
	return nil
}

func (DefaultAdapter) IngestChunk(state *State, chunk *schemas.BifrostStreamChunk) error {
	if !oneOf(chunk.BifrostError != nil, chunk.BifrostChatResponse != nil, chunk.BifrostResponsesStreamResponse != nil) {
		return ErrProviderResponseMalformed
	}
	if !state.ClientStopped().IsZero() {
		state.text.clientStopped()
	}
	switch {
	case chunk.BifrostError != nil:
		state.BifrostError = chunk.BifrostError
		if usage := chunk.BifrostError.ExtraFields.BilledUsage; usage != nil {
			ingestReportedUsage(state, usage)
		}
	case chunk.BifrostChatResponse != nil:
		response := chunk.BifrostChatResponse
		arrived := streamOutput(chunk)
		if usage := response.Usage; usage != nil {
			ingestReportedUsage(state, usage)
		}
		if err := state.reply.readChat(response, true); err != nil {
			return err
		}
		observeExecution(state, response.Model, response.ServiceTier, response.Speed, response.InferenceGeo, response.ExtraFields.RoutingInfo)
		state.outputArrived(arrived)
		state.text.readChat(response, state.reply.gemini.StartedItems())
		state.classifyChatOutput(response)
		state.Response = &schemas.BifrostResponse{ChatResponse: response}
	case chunk.BifrostResponsesStreamResponse != nil:
		event := chunk.BifrostResponsesStreamResponse
		if event.Response != nil && event.Response.Usage != nil {
			ingestReportedUsage(state, event.Response.Usage.ToBifrostLLMUsage())
		}
		if err := state.reply.readEvent(event); err != nil {
			return err
		}
		observeStreamExecution(state, event)
		state.outputArrived(streamOutput(chunk))
		state.text.readEvent(event)
		state.classifyResponsesStream(event)
		state.reply.bindEvent(event)
		state.Response = &schemas.BifrostResponse{ResponsesStreamResponse: event}
	}
	return nil
}

func (DefaultAdapter) IngestResponse(state *State, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) error {
	state.BifrostError = bifrostErr
	if bifrostErr != nil {
		if usage := bifrostErr.ExtraFields.BilledUsage; usage != nil {
			ingestReportedUsage(state, usage)
		}
		return nil
	}
	if usage := unambiguousResponseUsage(resp); usage != nil {
		ingestReportedUsage(state, usage)
	}
	if err := state.reply.read(resp); err != nil {
		return err
	}
	observeReplyExecution(state, resp)
	if kind := max(wholeOutput(resp), state.unsent); kind != noOutput {
		state.outputArrived(kind)
		state.ProviderOutputObserved = true
	}
	if !state.ClientStopped().IsZero() {
		state.text.clientStopped()
	}
	state.text.readChat(resp.ChatResponse, state.reply.gemini.StartedItems())
	state.text.readResponses(resp.ResponsesResponse)
	state.classifyChatOutput(resp.ChatResponse)
	state.classifyResponsesOutput(resp.ResponsesResponse)
	if resp.ResponsesResponse != nil {
		state.reply.bindOutput(resp.ResponsesResponse.Output)
	}
	state.Response = resp
	return nil
}

// oneOf reports whether exactly one of the parts of a reply is present.
func oneOf(parts ...bool) bool {
	present := 0
	for _, part := range parts {
		if part {
			present++
		}
	}
	return present == 1
}

func ingestReportedUsage(state *State, usage *schemas.BifrostLLMUsage) {
	setSignalsFromUsage(state, usage)
	observeActualExecution(state, nil, usage.Speed, usage.InferenceGeo)
	observeFallbackModel(state, usage.ServerSideFallbackModel)
}

func unambiguousResponseUsage(resp *schemas.BifrostResponse) *schemas.BifrostLLMUsage {
	if resp == nil || !oneOf(resp.ChatResponse != nil, resp.ResponsesResponse != nil, resp.ResponsesStreamResponse != nil) {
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

func (DefaultAdapter) CalculateUpstreamCost(state *State) error {
	upstreamCostUSD, err := calculateBaseUpstreamCost(state, nil)
	if err != nil {
		return err
	}
	state.UpstreamCostUSD = upstreamCostUSD
	return nil
}

func observePricedResponsesWebSearchChunk(state *State, chunk *schemas.BifrostStreamChunk) {
	if chunk == nil || chunk.BifrostResponsesStreamResponse == nil {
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
	signals, ok := state.Signals.(SearchUsageSignals)
	if !ok {
		return 0
	}
	return signals.WebSearchCalls()
}

func actualFileSearchCalls(state *State) int {
	signals, ok := state.Signals.(SearchUsageSignals)
	if !ok {
		return 0
	}
	return signals.FileSearchCalls()
}

// The hosted tool call cap that the caller supplied, if any, which the hold covers. Without one
// the hold covers defaultResponsesHostedToolCalls and the provider receives no cap.
func responsesExplicitMaxToolCalls(state *State) (int, bool) {
	return rawIntegerValue(state.Resolution.RawBody()["max_tool_calls"])
}
