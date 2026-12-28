package stogas

import (
	"encoding/json"
	"slices"
	"time"

	"github.com/bytedance/sonic"
	geminiprovider "github.com/maximhq/bifrost/core/providers/gemini"
	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/inputfiles"
)

// GeminiAdapter serves Gemini on Google Cloud and on Google AI Studio, which both take Gemini's own
// generateContent API. Requests arrive in OpenAI's format, so OpenAI's checks, holds and billing
// apply, and core converts them. What core cannot carry to Gemini is refused here instead of
// dropped.
type GeminiAdapter struct {
	OpenAIAdapter
}

// stateRunsGemini reports whether the pair runs Gemini.
func stateRunsGemini(state *State) bool {
	return state != nil && state.Resolution != nil && state.Resolution.RunsGeminiModel()
}

// geminiStoreTools returns the tool of generateContent for each of the request's tools that searches stores,
// as wanted names them, in the request's order. The same request always gets the same text, which Google's
// prompt cache finds again.
func geminiStoreTools(state *State, wanted catalog.HostedTool) ([]json.RawMessage, error) {
	var tools []json.RawMessage
	for _, tool := range state.Resolution.RawTools() {
		if hosted, ok := catalog.HostedToolOf(tool); !ok || hosted != wanted {
			continue
		}
		written, err := geminiDataStoreTool(tool)
		if wanted == catalog.HostedToolFileSearch {
			written, err = geminiFileSearchTool(tool)
		}
		if err != nil {
			return nil, err
		}
		tools = append(tools, written)
	}
	return tools, nil
}

// geminiDataStoreTool returns Google's retrieval tool for a vertex_ai_search tool.
func geminiDataStoreTool(tool map[string]json.RawMessage) (json.RawMessage, error) {
	search := make(map[string]json.RawMessage, len(tool))
	for name, value := range tool {
		switch name {
		case "type":
		case "max_results":
			search["maxResults"] = value
		default:
			search[name] = value
		}
	}
	return json.Marshal(map[string]any{geminiprovider.OwnToolRetrieval: map[string]any{"vertexAiSearch": search}})
}

// geminiFileSearchTool has core write a file_search tool as Google's.
func geminiFileSearchTool(tool map[string]json.RawMessage) (json.RawMessage, error) {
	raw, err := json.Marshal(tool)
	if err != nil {
		return nil, err
	}
	var search schemas.ResponsesToolFileSearch
	if err := sonic.Unmarshal(raw, &search); err != nil {
		return nil, err
	}
	return geminiprovider.FileSearchTool(&search)
}

// geminiSearchMeter is the meter of a request's web searches.
func geminiSearchMeter(state *State) string {
	if slices.Contains(state.Resolution.ReachedHostedTools(), catalog.HostedToolEnterpriseWebSearch) {
		return catalog.MeterGoogleEnterpriseWebSearchCalls
	}
	return catalog.MeterGoogleSearchCalls
}

// geminiBuiltInToolCallsHeld is the number of calls that a hold covers for each built-in tool.
// generateContent takes no limit on them, so the hold takes the typical value that requests
// without a cap get on every route.
const geminiBuiltInToolCallsHeld = defaultResponsesHostedToolCalls

// geminiBuiltInToolHoldMeters reserves what the built-in tools of a request can charge: each search
// and Maps query at Google's price for one, and what URL context, code execution or a file search gives
// the model as input, at a search result's typical size for each call and within the input limit. Google
// charges no tokens for what a search of the web or Maps finds in the request that ran it (capture
// google-cloud/generate-content-built-in-tools).
func geminiBuiltInToolHoldMeters(state *State, pricing catalog.Pricing) []billing.MeterEstimate {
	var meters []billing.MeterEstimate
	content := 0
	for _, name := range geminiOwnTools(state.Resolution) {
		switch name {
		case geminiprovider.OwnToolSearch, geminiprovider.OwnToolEnterpriseSearch:
			meters = billing.AppendCallMeterCost(meters, pricing, geminiSearchMeter(state), geminiBuiltInToolCallsHeld, true)
		// Google bills a request that it grounds with a data store once, however many data stores
		// and searches it takes, and no tokens for what it retrieved
		// (capture google-cloud/generate-content-data-store).
		case geminiprovider.OwnToolRetrieval:
			meters = billing.AppendCallMeterCost(meters, pricing, catalog.MeterGoogleVertexAISearchCalls, 1, true)
		case geminiprovider.OwnToolMaps:
			meters = billing.AppendCallMeterCost(meters, pricing, catalog.MeterGoogleMapsCalls, geminiBuiltInToolCallsHeld, true)
		default:
			content += geminiBuiltInToolCallsHeld * hostedCallContentTokens
		}
	}
	if limit := state.Resolution.Deployment.MaxInputTokens; limit > 0 {
		content = min(content, limit)
	}
	return billing.AppendTokenMeterCost(meters, pricing, billing.MeterInputTokens, content, true, billing.TokenRateHighest)
}

func (a GeminiAdapter) EstimateHold(state *State) error {
	if err := a.OpenAIAdapter.EstimateHold(state); err != nil {
		return err
	}
	pricing := holdPricingForState(state)
	added := geminiBuiltInToolHoldMeters(state, pricing)
	if len(added) == 0 {
		return nil
	}
	meters, total, err := canonicalizeHoldMeters(append(state.Hold.Meters, added...), pricing)
	if err != nil {
		return err
	}
	state.Hold.Meters = meters
	state.Hold.EstimatedUpstreamCostUSD = total
	state.Hold.ReservedTokens = state.Hold.ReservedTokens.plus(heldTokens(added))
	return nil
}

// CalculateUpstreamCost charges the tokens that Google reports, each search and Maps query, and once a
// request that Google ran with a data store. Google's price list charges each such request, and no reply
// says whether Google counted one in which Gemini searched nothing, so every one that reports usage is
// charged. What the other tools read is in the input tokens.
func (GeminiAdapter) CalculateUpstreamCost(state *State) error {
	if state == nil {
		return nil
	}
	pricing := effectivePricingForState(state)
	meters := billing.AppendCallMeterCost(nil, pricing, geminiSearchMeter(state), actualWebSearchCalls(state), false)
	meters = billing.AppendCallMeterCost(meters, pricing, catalog.MeterGoogleMapsCalls, state.geminiReplies.BilledPlaceQueries(), false)
	if slices.Contains(geminiOwnTools(state.Resolution), geminiprovider.OwnToolRetrieval) && hasMeasuredUsage(state.Signals) {
		meters = billing.AppendCallMeterCost(meters, pricing, catalog.MeterGoogleVertexAISearchCalls, 1, false)
	}
	upstreamCostUSD, err := calculateUpstreamCost(state, state.Signals, meters)
	if err != nil {
		return err
	}
	state.UpstreamCostUSD = upstreamCostUSD
	return nil
}

// IngestResponse and IngestChunk have core complete its conversion of Gemini's reply (newGeminiReplies), and
// record what the reply says of the calls that the client does not run.
func (a GeminiAdapter) IngestResponse(state *State, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) error {
	if state != nil && resp != nil && resp.ChatResponse != nil {
		if state.geminiReplies.ReadReply(resp.ChatResponse) != nil {
			return ErrProviderResponseMalformed
		}
		state.observeGeminiCalls(time.Time{})
	}
	return a.OpenAIAdapter.IngestResponse(state, resp, bifrostErr)
}

func (a GeminiAdapter) IngestChunk(state *State, chunk *schemas.BifrostStreamChunk) error {
	if state != nil && chunk != nil && chunk.BifrostChatResponse != nil {
		if state.geminiReplies.ReadChunk(chunk.BifrostChatResponse) != nil {
			return ErrProviderResponseMalformed
		}
		state.observeGeminiCalls(time.Now())
		if state.geminiReplies.ReportsUsage() && state.Resolution.Deployment.SupportsCancellation {
			state.MarkRunningUsage()
		}
	}
	return a.OpenAIAdapter.IngestChunk(state, chunk)
}

// prepareGeminiChatBody builds the generateContent body with core's converter and adds what is the gateway's
// to decide: summaries of Gemini's thoughts for a request that says nothing about reasoning, the request's
// hosted tools, which Chat Completions cannot carry, and that Google AI Studio stores nothing.
func prepareGeminiChatBody(ctx *schemas.BifrostContext, request *schemas.BifrostChatRequest, deployment catalog.Deployment) ([]byte, *schemas.BifrostError) {
	params := request.Params
	var ownTools []string
	state, bound := StateFrom(ctx)
	if bound {
		ownTools = geminiOwnTools(state.Resolution)
	}
	keepRawReply(ctx)
	if params.Reasoning == nil {
		params.Reasoning = &schemas.ChatReasoning{}
	}
	// Google names the calls of Gemini's own tools only to a request that asks. They say what ran and with
	// which queries, which Google bills. Each comes with a signature that holds what the tool found, which the
	// step after a function's result sends back. Without it, Gemini searches again or answers from memory, and
	// Google AI Studio refuses the two kinds of tool together (capture
	// google-cloud/generate-content-tool-combination).
	if len(ownTools) > 0 {
		params.IncludeServerSideToolInvocations = schemas.Ptr(true)
	}
	for index := range request.Input {
		request.Input[index].Content = withGeminiFiles(request.Input[index].Content, request.Provider, deployment)
	}
	body, bifrostErr := providerutils.CheckContextAndGetRequestBody(ctx, request, func() (*geminiprovider.GeminiGenerationRequest, error) {
		return geminiprovider.ToGeminiChatCompletionRequest(ctx, request)
	})
	if bifrostErr != nil {
		return nil, bifrostErr
	}
	var err error
	// Google keeps the requests and replies of a project on Google AI Studio in the project's logs, for a
	// new project unless a request turns it off (https://aistudio.google.com/docs/logs-datasets). No client
	// can read a reply back from there, so none is stored, and routing refuses a request to store one.
	if request.Provider == catalog.ProviderGoogleAIStudio {
		body, err = providerutils.SetJSONField(body, "store", false)
	}
	if err == nil && len(ownTools) > 0 {
		body, err = addGeminiTools(state, body, ownTools)
	}
	if err != nil {
		return nil, providerutils.NewBifrostOperationError(schemas.ErrProviderRequestMarshal, err)
	}
	return body, nil
}

// addGeminiTools adds Gemini's own tools of these names behind the functions of a body.
func addGeminiTools(state *State, body []byte, names []string) ([]byte, error) {
	var tools []json.RawMessage
	if existing := providerutils.GetJSONField(body, "tools"); existing.Exists() {
		if err := sonic.UnmarshalString(existing.Raw, &tools); err != nil {
			return nil, err
		}
	}
	for _, name := range names {
		switch name {
		case geminiprovider.OwnToolRetrieval, geminiprovider.OwnToolFileSearch:
			searches, err := geminiStoreTools(state, catalog.HostedToolOfGemini(name))
			if err != nil {
				return nil, err
			}
			tools = append(tools, searches...)
		default:
			tools = append(tools, json.RawMessage(`{"`+name+`":{}}`))
		}
	}
	return providerutils.SetJSONField(body, "tools", tools)
}

// withGeminiFiles gives each file of a message the form in which Gemini reads it. A file that the message names
// by an ID at Google gets its URI, and an image there becomes a file, because core states JPEG for an image
// whose URL has no extension, and Google knows the type of a file in its own Files API. Every other file
// gets its type (catalog.GeminiFileType): core calls an inline one that states none a PDF, as which Google
// finds no pages in any other, and Google refuses one that is only binary.
func withGeminiFiles(content *schemas.ChatMessageContent, provider schemas.ModelProvider, deployment catalog.Deployment) *schemas.ChatMessageContent {
	if content == nil {
		return nil
	}
	blocks := slices.Clone(content.ContentBlocks)
	for index, block := range blocks {
		file := schemas.ChatInputFile{}
		switch {
		case block.File != nil:
			file = *block.File
		case block.ImageURLStruct != nil && block.ImageURLStruct.FileID != nil:
			file.FileID, file.Detail = block.ImageURLStruct.FileID, block.ImageURLStruct.Detail
		default:
			continue
		}
		if file.FileID != nil {
			file.FileURL, file.FileID = schemas.Ptr(catalog.GeminiFileURI(provider, *file.FileID)), nil
		}
		mediaType := stringValue(file.FileType)
		if file.FileData != nil {
			// The checks of the request read the same.
			if declared, payload, err := inputfiles.ParseInline(*file.FileData, mediaType); err == nil {
				mediaType, file.FileData = declared, &payload
			}
		}
		if mediaType = catalog.GeminiFileType(deployment, mediaType, stringValue(file.FileURL), stringValue(file.Filename)); mediaType != "" {
			file.FileType = &mediaType
		}
		blocks[index].File, blocks[index].ImageURLStruct = &file, nil
	}
	return &schemas.ChatMessageContent{ContentStr: content.ContentStr, ContentBlocks: blocks}
}
