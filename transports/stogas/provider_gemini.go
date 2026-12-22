package stogas

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/bytedance/sonic"
	geminiprovider "github.com/maximhq/bifrost/core/providers/gemini"
	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// GeminiAdapter serves Gemini on Google Cloud, which takes Gemini's own generateContent API.
// Requests arrive in OpenAI's format, so OpenAI's checks, holds and billing apply, and core
// converts them. What core cannot carry to Gemini is refused here instead of dropped.
type GeminiAdapter struct {
	OpenAIAdapter
}

// stateRunsGemini reports whether the pair runs Gemini on Google Cloud.
func stateRunsGemini(state *State) bool {
	return state != nil && state.Resolution != nil && state.Resolution.RunsGeminiModel()
}

func (a GeminiAdapter) ValidateRequest(state *State) error {
	if err := a.OpenAIAdapter.ValidateRequest(state); err != nil {
		return err
	}
	wire := wireState(state).Resolution
	raw := wire.RawBody()
	// Every Gemini model of the route refuses log probabilities
	// (capture google-cloud/generate-content-request-fields).
	var logprobs bool
	var topLogprobs int
	_ = sonic.Unmarshal(raw["logprobs"], &logprobs)
	_ = sonic.Unmarshal(raw["top_logprobs"], &topLogprobs)
	if logprobs || topLogprobs > 0 {
		return invalidRequest("logprobs is not supported for Gemini on Google Cloud")
	}
	// Google lists the searches of both tools in one field and names no tool for them
	// (capture google-cloud/generate-content-grounding-tools), so no reply says what each cost.
	if hosted := state.Resolution.HostedTools(); slices.Contains(hosted, catalog.HostedToolWebSearch) &&
		slices.Contains(hosted, catalog.HostedToolEnterpriseWebSearch) {
		return invalidRequest("Use web_search or enterprise_web_search, not both, for Gemini on Google Cloud")
	}
	// Gemini declares functions only, and core leaves any other tool out.
	for _, tool := range wire.RawTools() {
		if rawString(tool["type"]) != string(schemas.ChatToolTypeFunction) {
			return invalidRequest("Only function tools are supported for Gemini on Google Cloud")
		}
	}
	return nil
}

func (GeminiAdapter) ValidateRawResponsesToolType(state *State, tool map[string]json.RawMessage) error {
	toolType := catalog.CanonicalResponsesToolType(rawString(tool["type"]))
	switch toolType {
	case schemas.ResponsesToolTypeFunction, schemas.ResponsesToolTypeNamespace:
		// Anthropic's client tools read as functions, which only Claude takes.
		if _, anthropicTool := catalog.AnthropicClientToolName(rawString(tool["type"])); !anthropicTool {
			return nil
		}
	}
	if err := hostedToolOffered(state, tool); err != nil {
		return err
	}
	if hosted, ok := catalog.HostedToolOf(tool); ok {
		if _, runs := catalog.GeminiBuiltInTool(hosted); runs {
			return validateGeminiBuiltInTool(hosted, tool)
		}
	}
	return invalidRequest("Only function and namespace tools, web_search, web_fetch, code_interpreter, enterprise_web_search, google_maps and vertex_ai_search are supported for Gemini on Google Cloud")
}

// validateGeminiBuiltInTool refuses the options of a hosted tool, because Google Search, URL
// context and code execution take none that the request's format can state
// (capture google-cloud/generate-content-built-in-tools), and the gateway sends Web Grounding for
// Enterprise and Grounding with Google Maps as their type alone. OpenAI's code interpreter needs a
// container, so the automatic one without files passes. A data store tool names its source, which
// Google checks.
func validateGeminiBuiltInTool(hosted catalog.HostedTool, tool map[string]json.RawMessage) error {
	if hosted == catalog.HostedToolVertexAISearch {
		_, err := geminiVertexAISearchOf(tool)
		return err
	}
	for key, value := range tool {
		switch {
		case key == "type":
		case key == "container" && hosted == catalog.HostedToolCodeInterpreter:
			container, ok := rawObject(value)
			if !ok || len(container) != 1 || rawString(container["type"]) != "auto" {
				return invalidRequest(`Gemini on Google Cloud runs code in its own sandbox; set container to {"type":"auto"}`)
			}
		default:
			return invalidRequest(string(hosted) + "." + key + " is not supported for Gemini on Google Cloud")
		}
	}
	return nil
}

// geminiVertexAISearch is Google's vertexAiSearch object: the data store or the search app that
// Gemini reads, a filter on its documents, and how many documents a search returns.
type geminiVertexAISearch struct {
	Datastore  string `json:"datastore,omitempty"`
	Engine     string `json:"engine,omitempty"`
	Filter     string `json:"filter,omitempty"`
	MaxResults int    `json:"maxResults,omitempty"`
}

// geminiVertexAISearchOf reads a vertex_ai_search tool. It names one source by its resource name,
// a data store or a search app, which Google takes as alternatives and checks itself
// (capture google-cloud/generate-content-data-store).
func geminiVertexAISearchOf(tool map[string]json.RawMessage) (geminiVertexAISearch, error) {
	const name = string(catalog.HostedToolVertexAISearch)
	var search geminiVertexAISearch
	for key, value := range tool {
		var err error
		switch key {
		case "type":
		case "datastore":
			err = sonic.Unmarshal(value, &search.Datastore)
		case "engine":
			err = sonic.Unmarshal(value, &search.Engine)
		case "filter":
			err = sonic.Unmarshal(value, &search.Filter)
		case "max_results":
			if err = sonic.Unmarshal(value, &search.MaxResults); err == nil && search.MaxResults < 1 {
				return search, invalidRequest(name + ".max_results must be a whole number of 1 or more")
			}
		default:
			return search, invalidRequest(name + "." + key + " is not supported for Gemini on Google Cloud")
		}
		if err != nil {
			return search, invalidRequest(name + "." + key + " has the wrong type")
		}
	}
	if (search.Datastore == "") == (search.Engine == "") {
		return search, invalidRequest(name + " needs datastore or engine, the resource name of a data store or of a search app, and not both")
	}
	return search, nil
}

// geminiRetrievalTools returns Google's retrieval tool for each vertex_ai_search tool of the
// request, in the request's order.
func geminiRetrievalTools(state *State) ([]json.RawMessage, error) {
	var tools []json.RawMessage
	for _, tool := range state.Resolution.RawTools() {
		if hosted, ok := catalog.HostedToolOf(tool); !ok || hosted != catalog.HostedToolVertexAISearch {
			continue
		}
		search, err := geminiVertexAISearchOf(tool)
		if err != nil {
			return nil, err
		}
		body, err := sonic.Marshal(map[string]any{catalog.GeminiRetrievalTool: map[string]any{"vertexAiSearch": search}})
		if err != nil {
			return nil, err
		}
		tools = append(tools, body)
	}
	return tools, nil
}

// geminiGroundsWithDataStore reports whether the request sends a data store to Gemini.
func geminiGroundsWithDataStore(state *State) bool {
	return slices.Contains(geminiBuiltInTools(state), catalog.GeminiRetrievalTool)
}

// geminiBuiltInTools names the tools of generateContent that run the hosted tools which the
// request's content can reach. Gemini's functionCallingConfig names functions only, so the request
// leaves out each tool that tool_choice rules out, code execution included, which has no container
// to start.
func geminiBuiltInTools(state *State) []string {
	if !stateRunsGemini(state) {
		return nil
	}
	var names []string
	for _, hosted := range state.Resolution.ReachedHostedTools() {
		if name, ok := catalog.GeminiBuiltInTool(hosted); ok {
			names = append(names, name)
		}
	}
	return names
}

// geminiSearchMeter is the meter of the searches that a reply lists. Google lists the searches of
// Google Search and of Web Grounding for Enterprise in one field, so a request takes one of the
// two (ValidateRequest), and that one bills them.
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

// geminiBuiltInToolHoldMeters reserves what the built-in tools of a request can charge: each
// search at Google's price for one, and what URL context or code execution gives the model as
// input, at a search result's typical size for each call and within the input limit. Google
// charges no tokens for search results (capture google-cloud/generate-content-built-in-tools).
func geminiBuiltInToolHoldMeters(state *State, pricing catalog.Pricing) []billing.MeterEstimate {
	var meters []billing.MeterEstimate
	content := 0
	for _, name := range geminiBuiltInTools(state) {
		switch name {
		case "googleSearch", "enterpriseWebSearch":
			meters = billing.AppendCallMeterCost(meters, pricing, geminiSearchMeter(state), geminiBuiltInToolCallsHeld, true)
		// Google bills a request that it grounds with a data store once, however many data stores
		// and searches it takes, and no tokens for what it retrieved
		// (capture google-cloud/generate-content-data-store).
		case catalog.GeminiRetrievalTool:
			meters = billing.AppendCallMeterCost(meters, pricing, catalog.MeterGoogleVertexAISearchCalls, 1, true)
		// Google charges no tokens for what Maps gives the model.
		case "googleMaps":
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

// CalculateUpstreamCost charges each search that Google reports, and once a request that Google
// ran with a data store. Google's price list charges each such request, and no reply says whether
// Google counted one in which Gemini searched nothing, so every one that reports usage is charged.
// What the other tools read is in the input tokens.
func (GeminiAdapter) CalculateUpstreamCost(state *State) error {
	if state == nil {
		return nil
	}
	var meters []billing.MeterEstimate
	if searches := actualWebSearchCalls(state); searches > 0 {
		meters = billing.AppendCallMeterCost(nil, effectivePricingForState(state), geminiSearchMeter(state), searches, false)
	}
	if geminiGroundsWithDataStore(state) && hasMeasuredUsage(state.Signals) {
		meters = billing.AppendCallMeterCost(meters, effectivePricingForState(state), catalog.MeterGoogleVertexAISearchCalls, 1, false)
	}
	upstreamCostUSD, err := calculateBaseUpstreamCost(state, meters)
	if err != nil {
		return err
	}
	state.UpstreamCostUSD = upstreamCostUSD
	return nil
}

// IngestResponse and IngestChunk give a reply the form in which a client sends Gemini's reasoning
// back (geminiReasoning), each tool call the ID that Gemini gave it: core joins the call's thought
// signature to the ID, which would not fit the gateway's limit or another provider's, and a reply
// that Gemini cut at its output segment the reason length.
func (a GeminiAdapter) IngestResponse(state *State, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) error {
	if state != nil && resp != nil && resp.ChatResponse != nil {
		for index := range resp.ChatResponse.Choices {
			choice := &resp.ChatResponse.Choices[index]
			choice.FinishReason = geminiFinishReason(choice.FinishReason)
			if reply := choice.ChatNonStreamResponseChoice; reply != nil && reply.Message != nil && reply.Message.ChatAssistantMessage != nil {
				assistant := reply.Message.ChatAssistantMessage
				assistant.Reasoning, assistant.ReasoningDetails = geminiReasoning(state.Resolution, assistant.ReasoningDetails, true)
				withoutThoughtSignatures(assistant.ToolCalls)
			}
		}
	}
	return a.OpenAIAdapter.IngestResponse(state, resp, bifrostErr)
}

func (a GeminiAdapter) IngestChunk(state *State, chunk *schemas.BifrostStreamChunk) error {
	if state != nil && chunk != nil && chunk.BifrostChatResponse != nil {
		for index := range chunk.BifrostChatResponse.Choices {
			choice := &chunk.BifrostChatResponse.Choices[index]
			choice.FinishReason = geminiFinishReason(choice.FinishReason)
			if stream := choice.ChatStreamResponseChoice; stream != nil && stream.Delta != nil {
				stream.Delta.Reasoning, stream.Delta.ReasoningDetails = geminiReasoning(state.Resolution, stream.Delta.ReasoningDetails, false)
				stream.Delta.ReasoningDetails = state.geminiDetails.number(stream.Delta.ReasoningDetails)
				withoutThoughtSignatures(stream.Delta.ToolCalls)
			}
		}
	}
	return a.OpenAIAdapter.IngestChunk(state, chunk)
}

// geminiDetailIndexes numbers the reasoning details of a stream, which a client joins by index: the
// thought text of the whole stream keeps one index, and each signature takes the next. Core starts
// at 0 in every chunk, so a client would join thoughts and signatures.
type geminiDetailIndexes struct {
	thought *int
	next    int
}

// number gives a delta's details their indexes in the stream. It joins the thought parts of the
// delta, which holds each index once.
func (indexes *geminiDetailIndexes) number(details []schemas.ChatReasoningDetails) []schemas.ChatReasoningDetails {
	take := func() int {
		indexes.next++
		return indexes.next - 1
	}
	var numbered []schemas.ChatReasoningDetails
	for _, detail := range details {
		if detail.Type != schemas.BifrostReasoningDetailsTypeSummary || detail.Summary == nil {
			detail.Index = take()
			numbered = append(numbered, detail)
			continue
		}
		if indexes.thought == nil {
			indexes.thought = schemas.Ptr(take())
		}
		detail.Index = *indexes.thought
		if last := len(numbered) - 1; last >= 0 && numbered[last].Index == detail.Index {
			numbered[last].Summary = schemas.Ptr(*numbered[last].Summary + *detail.Summary)
			continue
		}
		numbered = append(numbered, detail)
	}
	return numbered
}

// geminiNoCacheWrite is the cacheControl of a request that writes nothing to Gemini's cache. The
// request still reads what earlier ones wrote.
var geminiNoCacheWrite = map[string]string{"mode": "OFF"}

// geminiSegmentEnd is core's reason for a reply that reached Gemini's output segment, which holds
// fewer tokens without streaming than with it. Only Google's v1beta1 API continues such a reply, and
// the gateway calls v1, so the reply ended at an output limit.
var geminiSegmentEnd = geminiprovider.ConvertGeminiFinishReasonToBifrost(geminiprovider.FinishReasonContinuation)

// geminiModelArmor is Google's reason for a reply that the project's Model Armor filters blocked.
// Core returns a reason that it does not know as Google wrote it.
const geminiModelArmor geminiprovider.FinishReason = "MODEL_ARMOR"

func geminiFinishReason(reason *string) *string {
	if reason == nil {
		return nil
	}
	switch *reason {
	case geminiSegmentEnd:
		return schemas.Ptr(string(schemas.BifrostFinishReasonLength))
	case string(geminiModelArmor):
		return schemas.Ptr("content_filter")
	}
	return reason
}

// geminiReasoning returns the reasoning text and details of a reply or a stream's delta. Gemini
// returns summaries of its thoughts, so each thought text becomes a summary, which no model reads
// back, and the reasoning text holds them. Each thought signature becomes encrypted reasoning bound
// to the account (catalog.ResolvedRequest.BindGeminiSignature), or goes without one. A reply lists
// the signature of its text before those of its tool calls, which name their call, so that its
// translation to Responses gives each signature a reasoning item of its own.
func geminiReasoning(resolution *catalog.ResolvedRequest, details []schemas.ChatReasoningDetails, reply bool) (*string, []schemas.ChatReasoningDetails) {
	var text strings.Builder
	var kept, calls []schemas.ChatReasoningDetails
	for _, detail := range details {
		switch {
		case detail.Type == schemas.BifrostReasoningDetailsTypeText && detail.Text != nil && detail.Signature == nil:
			text.WriteString(*detail.Text)
			detail.Type, detail.Summary, detail.Text = schemas.BifrostReasoningDetailsTypeSummary, detail.Text, nil
		case detail.Type == schemas.BifrostReasoningDetailsTypeEncrypted && detail.Signature != nil:
			bound, ok := resolution.BindGeminiSignature(*detail.Signature)
			if !ok {
				continue
			}
			detail.Data, detail.Signature = &bound, nil
			if reply && detail.ID != nil {
				calls = append(calls, detail)
				continue
			}
		}
		kept = append(kept, detail)
	}
	kept = append(kept, calls...)
	if reply {
		for index := range kept {
			kept[index].Index = index
		}
	}
	var reasoning *string
	if text.Len() > 0 {
		reasoning = schemas.Ptr(text.String())
	}
	return reasoning, kept
}

// withoutThoughtSignatures gives each tool call the ID without the thought signature that core
// joins to it. The call's reasoning detail carries the signature.
func withoutThoughtSignatures(calls []schemas.ChatAssistantMessageToolCall) {
	for index := range calls {
		if id := calls[index].ID; id != nil {
			calls[index].ID = schemas.Ptr(providerutils.StripThoughtSignature(*id))
		}
	}
}

// coreThoughtSignatures returns the request with each signature that it sends back where core reads
// one: in signature, which a reply's conversion fills, rather than in data, which the gateway
// returns. The request's checks left out every other encrypted reasoning and unbound these
// (catalog.ResolvedRequest.KeepReadableHistory). Other requests of the same body share the
// messages, so it never changes them.
func coreThoughtSignatures(request *schemas.BifrostChatRequest) *schemas.BifrostChatRequest {
	encrypted := func(detail schemas.ChatReasoningDetails) bool {
		return detail.Type == schemas.BifrostReasoningDetailsTypeEncrypted && detail.Data != nil
	}
	var input []schemas.ChatMessage
	for index, message := range request.Input {
		assistant := message.ChatAssistantMessage
		if assistant == nil || !slices.ContainsFunc(assistant.ReasoningDetails, encrypted) {
			continue
		}
		if input == nil {
			input = slices.Clone(request.Input)
		}
		signed := *assistant
		signed.ReasoningDetails = slices.Clone(assistant.ReasoningDetails)
		for detail := range signed.ReasoningDetails {
			if encrypted(signed.ReasoningDetails[detail]) {
				signed.ReasoningDetails[detail].Signature, signed.ReasoningDetails[detail].Data = signed.ReasoningDetails[detail].Data, nil
			}
		}
		input[index].ChatAssistantMessage = &signed
	}
	if input == nil {
		return request
	}
	signed := *request
	signed.Input = input
	return &signed
}

// prepareGeminiChatBody builds the generateContent body with core's converter, then writes what
// core leaves out or approximates: the request's exact thinking level, which the catalog lists
// per model; top_k; thought summaries as the reasoning display asks; and the request's prompt cache
// key and switch for cache writes, in Google's fields.
func prepareGeminiChatBody(ctx *schemas.BifrostContext, request *schemas.BifrostChatRequest) ([]byte, *schemas.BifrostError) {
	request = coreThoughtSignatures(request)
	body, bifrostErr := providerutils.CheckContextAndGetRequestBody(ctx, request, func() (*geminiprovider.GeminiGenerationRequest, error) {
		return geminiprovider.ToGeminiChatCompletionRequest(ctx, request)
	})
	if bifrostErr != nil {
		return nil, bifrostErr
	}
	params := request.Params
	if params == nil {
		params = &schemas.ChatParameters{}
	}
	var err error
	set := func(path string, value any) {
		if err == nil {
			body, err = providerutils.SetJSONField(body, path, value)
		}
	}
	del := func(path string) {
		if err == nil && providerutils.GetJSONField(body, path).Exists() {
			body, err = providerutils.DeleteJSONField(body, path)
		}
	}
	reasoning := params.Reasoning
	if reasoning != nil && reasoning.Effort != nil && *reasoning.Effort != "none" {
		set("generationConfig.thinkingConfig.thinkingLevel", strings.ToUpper(*reasoning.Effort))
		del("generationConfig.thinkingConfig.thinkingBudget")
	}
	// Gemini returns summaries of its thoughts, which a request gets unless it asks for no display
	// or for progress updates, which Gemini does not write.
	set("generationConfig.thinkingConfig.includeThoughts", reasoning == nil || reasoning.Display == nil || *reasoning.Display == "summarized")
	if params.TopK != nil {
		set("generationConfig.topK", *params.TopK)
	}
	// The options reach Gemini only where they ask for no cache write
	// (catalog.ResolvedRequest.KeepCarriedPreferences). The request still reads the cache.
	if params.PromptCacheOptions != nil {
		set("cacheControl", geminiNoCacheWrite)
	}
	if params.PromptCacheKey != nil {
		set("session_id", *params.PromptCacheKey)
	}
	// The request's hosted tools, which Chat Completions cannot carry, as Gemini's own tools.
	if state, ok := StateFrom(ctx); ok {
		if names := geminiBuiltInTools(state); len(names) > 0 {
			var tools []json.RawMessage
			if existing := providerutils.GetJSONField(body, "tools"); existing.Exists() {
				if unmarshalErr := sonic.UnmarshalString(existing.Raw, &tools); unmarshalErr != nil {
					return nil, providerutils.NewBifrostOperationError(schemas.ErrProviderRequestMarshal, unmarshalErr)
				}
			}
			for _, name := range names {
				if name == catalog.GeminiRetrievalTool {
					retrieval, retrievalErr := geminiRetrievalTools(state)
					if retrievalErr != nil {
						return nil, providerutils.NewBifrostOperationError(schemas.ErrProviderRequestMarshal, retrievalErr)
					}
					tools = append(tools, retrieval...)
					continue
				}
				tools = append(tools, json.RawMessage(`{"`+name+`":{}}`))
			}
			set("tools", tools)
		}
	}
	if err != nil {
		return nil, providerutils.NewBifrostOperationError(schemas.ErrProviderRequestMarshal, err)
	}
	return body, nil
}
