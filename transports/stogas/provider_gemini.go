package stogas

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/bytedance/sonic"
	geminiprovider "github.com/maximhq/bifrost/core/providers/gemini"
	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/schemaforms"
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

func (a GeminiAdapter) ValidateRequest(state *State) error {
	if err := a.OpenAIAdapter.ValidateRequest(state); err != nil {
		return err
	}
	raw := wireState(state).Resolution.RawBody()
	// Every Gemini model refuses log probabilities
	// (capture google-cloud/generate-content-request-fields).
	var logprobs bool
	var topLogprobs int
	_ = sonic.Unmarshal(raw["logprobs"], &logprobs)
	_ = sonic.Unmarshal(raw["top_logprobs"], &topLogprobs)
	if logprobs || topLogprobs > 0 {
		return invalidRequest(logProbsField(state.Resolution.RawBody()) + " is not supported for Gemini")
	}
	// Google calls a search of either by one name (capture google-cloud/generate-content-tool-combination),
	// so no reply says what each cost.
	if hosted := state.Resolution.HostedTools(); slices.Contains(hosted, catalog.HostedToolWebSearch) &&
		slices.Contains(hosted, catalog.HostedToolEnterpriseWebSearch) {
		return invalidRequest("Use web_search or enterprise_web_search, not both, for Gemini")
	}
	return nil
}

// ValidateRawResponsesToolType checks the options of a hosted tool. The translation to Chat Completions has
// refused every other tool than a function by now, but for Claude's code execution, which it reads as the
// code interpreter that it is not.
func (GeminiAdapter) ValidateRawResponsesToolType(state *State, tool map[string]json.RawMessage) error {
	if err := hostedToolOffered(state, tool); err != nil {
		return err
	}
	if hosted, ok := catalog.HostedToolOf(tool); ok {
		return validateGeminiBuiltInTool(hosted, tool)
	}
	toolType := rawString(tool["type"])
	if catalog.CanonicalResponsesToolType(toolType) == schemas.ResponsesToolTypeCodeInterpreter {
		return invalidRequest(toolType + " is not supported for Gemini, which runs code with code_interpreter")
	}
	return nil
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
		case key == "external_web_access" && hosted == catalog.HostedToolWebSearch:
			// Codex states live pages, the only ones that Google Search reads. Cached pages alone keep
			// live ones, and the instructions they can hold, from the model.
			if !rawBool(value) {
				return invalidRequest("web_search.external_web_access must be true for Gemini, which searches only the live web")
			}
		case key == "container" && hosted == catalog.HostedToolCodeInterpreter:
			container, ok := rawObject(value)
			if !ok || len(container) != 1 || rawString(container["type"]) != "auto" {
				return invalidRequest(`Gemini runs code in its own sandbox; set container to {"type":"auto"}`)
			}
		default:
			return invalidRequest(string(hosted) + "." + key + " is not supported for Gemini")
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
			return search, invalidRequest(name + "." + key + " is not supported for Gemini")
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

// geminiSearchMeter is the meter of a request's web searches.
func geminiSearchMeter(state *State) string {
	if geminiWebSearchTool(state) == catalog.HostedToolEnterpriseWebSearch {
		return catalog.MeterGoogleEnterpriseWebSearchCalls
	}
	return catalog.MeterGoogleSearchCalls
}

// geminiBuiltInToolCallsHeld is the number of calls that a hold covers for each built-in tool.
// generateContent takes no limit on them, so the hold takes the typical value that requests
// without a cap get on every route.
const geminiBuiltInToolCallsHeld = defaultResponsesHostedToolCalls

// geminiBuiltInToolHoldMeters reserves what the built-in tools of a request can charge: each search
// and Maps query at Google's price for one, and what URL context or code execution gives the model as
// input, at a search result's typical size for each call and within the input limit. Google charges no
// tokens for what a search or Maps finds in the request that ran it (capture
// google-cloud/generate-content-built-in-tools).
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
		case "googleMaps":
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

// CalculateUpstreamCost charges the tokens that Google bills (geminiReply.billed), each search and Maps
// query that it reports, and once a request that Google ran with a data store. Google's price list
// charges each such request, and no reply says whether Google counted one in which Gemini searched
// nothing, so every one that reports usage is charged. What the other tools read is in the input tokens.
func (GeminiAdapter) CalculateUpstreamCost(state *State) error {
	if state == nil {
		return nil
	}
	pricing := effectivePricingForState(state)
	meters := billing.AppendCallMeterCost(nil, pricing, geminiSearchMeter(state), actualWebSearchCalls(state), false)
	meters = billing.AppendCallMeterCost(meters, pricing, catalog.MeterGoogleMapsCalls, len(state.gemini.calls.places), false)
	if geminiGroundsWithDataStore(state) && hasMeasuredUsage(state.Signals) {
		meters = billing.AppendCallMeterCost(meters, pricing, catalog.MeterGoogleVertexAISearchCalls, 1, false)
	}
	billed := state.Signals
	if state.Resolution != nil && state.Resolution.Provider == catalog.ProviderGoogleAIStudio {
		billed = state.gemini.billed(billed)
	}
	upstreamCostUSD, err := calculateUpstreamCost(state, billed, meters)
	if err != nil {
		return err
	}
	state.UpstreamCostUSD = upstreamCostUSD
	return nil
}

// IngestResponse and IngestChunk give a reply the form in which a client sends Gemini's reasoning
// back (geminiReasoning), each tool call its name, ID and arguments (geminiReply.take), and
// a reply that Gemini cut at its output segment the reason length. They also read what core leaves out of
// a reply or changes in it (geminiReply).
func (a GeminiAdapter) IngestResponse(state *State, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) error {
	if state != nil && resp != nil && resp.ChatResponse != nil {
		if err := state.gemini.read(state, &resp.ChatResponse.ExtraFields, time.Time{}); err != nil {
			return err
		}
		for index := range resp.ChatResponse.Choices {
			choice := &resp.ChatResponse.Choices[index]
			choice.FinishReason = geminiFinishReason(choice.FinishReason)
			if reply := choice.ChatNonStreamResponseChoice; reply != nil && reply.Message != nil {
				message := reply.Message
				assistant := message.ChatAssistantMessage
				if assistant == nil {
					assistant = &schemas.ChatAssistantMessage{}
					message.ChatAssistantMessage = assistant
				}
				if content := message.Content; content != nil && content.ContentStr == nil && len(content.ContentBlocks)+len(assistant.ToolCalls) == 0 &&
					choice.FinishReason != nil && *choice.FinishReason == string(schemas.BifrostFinishReasonStop) {
					// Core ends a reply without a candidate as a finished one, although nothing says why it ended.
					choice.FinishReason = nil
				}
				assistant.ToolCalls = state.gemini.take(assistant.ToolCalls, assistant.ReasoningDetails)
				// As in OpenAI's replies, only calls stand without content.
				message.Content = &schemas.ChatMessageContent{}
				if text := state.gemini.text; text != "" || len(assistant.ToolCalls) == 0 {
					message.Content.ContentStr = &text
				}
				details, err := state.gemini.ownToolDetails(assistant.ReasoningDetails, true)
				if err != nil {
					return err
				}
				assistant.Annotations = state.gemini.annotations(state)
				state.gemini.nameSources(state)
				assistant.Reasoning, assistant.ReasoningDetails = geminiReasoning(state.Resolution, details, true)
			}
		}
		state.gemini.correctUsage(state, resp.ChatResponse.Usage)
	}
	return a.OpenAIAdapter.IngestResponse(state, resp, bifrostErr)
}

func (a GeminiAdapter) IngestChunk(state *State, chunk *schemas.BifrostStreamChunk) error {
	if state != nil && chunk != nil && chunk.BifrostError != nil && chunk.BifrostError.ExtraFields.BilledUsage == nil {
		chunk.BifrostError.ExtraFields.BilledUsage = state.gemini.kept
	}
	if state != nil && chunk != nil && chunk.BifrostChatResponse != nil {
		whole := chunk.BifrostChatResponse.ExtraFields.RawResponse != nil
		if err := state.gemini.read(state, &chunk.BifrostChatResponse.ExtraFields, time.Now()); err != nil {
			return err
		}
		for index := range chunk.BifrostChatResponse.Choices {
			choice := &chunk.BifrostChatResponse.Choices[index]
			choice.FinishReason = geminiFinishReason(choice.FinishReason)
			if stream := choice.ChatStreamResponseChoice; stream != nil && stream.Delta != nil {
				state.gemini.join(stream.Delta, whole)
				stream.Delta.ToolCalls = state.gemini.take(stream.Delta.ToolCalls, stream.Delta.ReasoningDetails)
				if choice.FinishReason != nil {
					state.gemini.calls.close()
					state.gemini.nameSources(state)
				}
				stream.Delta.Content, stream.Delta.Audio = nil, nil
				if text := state.gemini.text; text != "" {
					stream.Delta.Content = &text
				}
				stream.Delta.Annotations = state.gemini.annotations(state)
				details, err := state.gemini.ownToolDetails(stream.Delta.ReasoningDetails, choice.FinishReason != nil)
				if err != nil {
					return err
				}
				stream.Delta.Reasoning, stream.Delta.ReasoningDetails = geminiReasoning(state.Resolution, details, false)
				stream.Delta.ReasoningDetails = state.gemini.details.number(stream.Delta.ReasoningDetails)
			}
		}
		state.gemini.correctUsage(state, chunk.BifrostChatResponse.Usage)
		// Core gives no chunk but the last one the usage, which Google AI Studio reports with every event.
		// Once one of Gemini's own tools has run, the events count the output anew, and only the last one has
		// the whole count and says what Gemini searched.
		if state.gemini.before.PromptTokenCount > 0 && state.Resolution.Deployment.SupportsCancellation && len(geminiBuiltInTools(state)) == 0 {
			state.MarkRunningUsage()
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
		if at := slices.IndexFunc(numbered, func(other schemas.ChatReasoningDetails) bool { return other.Index == detail.Index }); at >= 0 {
			numbered[at].Summary = schemas.Ptr(*numbered[at].Summary + *detail.Summary)
			continue
		}
		numbered = append(numbered, detail)
	}
	return numbered
}

// geminiSegmentEnd is core's reason for a reply that reached Gemini's output segment, which holds
// fewer tokens without streaming than with it. Google continues such a reply only for a request that
// repeats the whole prompt with the reply's token, which no field of OpenAI's formats carries, so the
// reply ended at an output limit.
var geminiSegmentEnd = geminiprovider.ConvertGeminiFinishReasonToBifrost(geminiprovider.FinishReasonContinuation)

// Core returns a reason that it does not know as Google wrote it: for a reply that the project's Model
// Armor filters blocked, that an escalation rule of Google's did, or that ended because Google limits the
// account for a breach of its Prohibited Use Policy, and Google's default value, which says nothing.
const (
	geminiModelArmor     geminiprovider.FinishReason = "MODEL_ARMOR"
	geminiEscalation     geminiprovider.FinishReason = "ESCALATION"
	geminiAccountLimited geminiprovider.FinishReason = "PUP_LIMITED_DISABLED"
	geminiUnspecified    geminiprovider.FinishReason = "FINISH_REASON_UNSPECIFIED"
)

func geminiFinishReason(reason *string) *string {
	if reason == nil {
		return nil
	}
	switch *reason {
	case geminiSegmentEnd:
		return schemas.Ptr(string(schemas.BifrostFinishReasonLength))
	case string(geminiModelArmor), string(geminiEscalation), string(geminiAccountLimited):
		return schemas.Ptr("content_filter")
	case string(geminiUnspecified), string(schemas.BifrostFinishReasonToolCalls):
		// Core names calls as the reason wherever a reply has any, also where that is the answer (take). The calls
		// that the client gets name it again (toolCallFinishReason).
		return schemas.Ptr(string(schemas.BifrostFinishReasonStop))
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

// take gives each function call the client's name of its function, and the ID without the thought signature that
// core joins to it, which would not fit the gateway's limit or another provider's, and which the call's reasoning
// detail carries. The arguments hold the client's form of what Gemini writes in another, and lose the line ends and
// indents in which Google writes a whole reply. A call for which Gemini states none has an empty object, as OpenAI
// gives it.
//
// The call by which Gemini gives its answer in JSON (schemaforms.ForGemini) becomes the text of the reply, and its
// signature that of the text. A client reads one answer, so the first call counts, and no text beside it.
func (r *geminiReply) take(calls []schemas.ChatAssistantMessageToolCall, details []schemas.ChatReasoningDetails) []schemas.ChatAssistantMessageToolCall {
	var asked []schemas.ChatAssistantMessageToolCall
	answer := ""
	for _, call := range calls {
		if call.ID != nil {
			call.ID = schemas.Ptr(providerutils.StripThoughtSignature(*call.ID))
		}
		var arguments bytes.Buffer
		_ = json.Compact(&arguments, []byte(call.Function.Arguments)) // Google wrote them, or nothing.
		if call.Function.Arguments = arguments.String(); arguments.Len() == 0 || arguments.String() == "null" {
			call.Function.Arguments = "{}"
		}
		if name := call.Function.Name; name != nil {
			if r.forms.GivesAnswer(*name) {
				if !r.answered {
					answer, r.answered = r.forms.Answer(call.Function.Arguments), true
				}
				for index := range details {
					if id := details[index].ID; id != nil && *id == "tool_call_"+stringValue(call.ID) {
						details[index].ID = nil
					}
				}
				continue
			}
			call.Function.Arguments = r.forms.Arguments(*name, call.Function.Arguments)
			call.Function.Name = schemas.Ptr(clientFunctionName(*name))
		}
		asked = append(asked, call)
	}
	if r.answered {
		r.text = answer
	}
	r.asked = r.asked || len(asked) > 0
	return asked
}

// prepareGeminiChatBody builds the generateContent body with core's converter, then writes what
// core leaves out or approximates: the request's exact thinking level, which the catalog lists
// per model; top_k; thought summaries as the reasoning display asks; the mode that holds calls to a
// strict function's schema; and the switch for prompt cache writes, in Google's field.
func prepareGeminiChatBody(ctx *schemas.BifrostContext, request *schemas.BifrostChatRequest, deployment catalog.Deployment) ([]byte, *schemas.BifrostError) {
	params := request.Params
	state, _ := StateFrom(ctx)
	ownTools := geminiBuiltInTools(state)
	keepRawReply(ctx)
	// Google names the calls of Gemini's own tools only to a request that asks. They say what ran and with
	// which queries, which Google bills. Each comes with a signature that holds what the tool found, which the
	// step after a function's result sends back. Without it, Gemini searches again or answers from memory, and
	// Google AI Studio refuses the two kinds of tool together (capture
	// google-cloud/generate-content-tool-combination).
	if len(ownTools) > 0 {
		params.IncludeServerSideToolInvocations = schemas.Ptr(true)
	}
	for index := range params.Tools {
		if function := params.Tools[index].Function; function != nil {
			function.Parameters = schemaforms.WithBranchProperties(function.Parameters)
		}
	}
	// Gemini's seed has 32 bits and OpenAI's 64, of which the lower ones still give equal requests an
	// equal seed.
	if params.Seed != nil {
		params.Seed = schemas.Ptr(int(int32(*params.Seed)))
	}
	body, bifrostErr := providerutils.CheckContextAndGetRequestBody(ctx, request, func() (*geminiprovider.GeminiGenerationRequest, error) {
		return geminiRequest(ctx, request, deployment)
	})
	if bifrostErr != nil {
		return nil, bifrostErr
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
	// A strict function has every call hold to its schema, which Gemini does at mode VALIDATED and
	// where a call is forced, and not at AUTO, its default beside functions alone
	// (capture google-cloud/generate-content-strict-functions).
	if slices.ContainsFunc(params.Tools, func(tool schemas.ChatTool) bool {
		return tool.Function != nil && tool.Function.Strict != nil && *tool.Function.Strict
	}) {
		const mode = "toolConfig.functionCallingConfig.mode"
		switch geminiprovider.FunctionCallingConfigMode(providerutils.GetJSONField(body, mode).String()) {
		case "", geminiprovider.FunctionCallingConfigModeAuto:
			set(mode, geminiprovider.FunctionCallingConfigModeValidated)
		}
	}
	// Google keeps the requests and replies of a project on Google AI Studio in the project's logs, for a
	// new project unless a request turns it off (https://aistudio.google.com/docs/logs-datasets). No client
	// can read a reply back from there, so none is stored, and routing refuses a request to store one.
	if request.Provider == catalog.ProviderGoogleAIStudio {
		set("store", false)
	}
	// The options reach Gemini only where they ask for no cache write
	// (catalog.ResolvedRequest.KeepCarriedPreferences). The request still reads the cache.
	if params.PromptCacheOptions != nil {
		set("cacheControl", map[string]string{"mode": "OFF"})
	}
	// The request's hosted tools, which Chat Completions cannot carry, as Gemini's own tools.
	if len(ownTools) > 0 {
		var tools []json.RawMessage
		if existing := providerutils.GetJSONField(body, "tools"); existing.Exists() {
			if unmarshalErr := sonic.UnmarshalString(existing.Raw, &tools); unmarshalErr != nil {
				return nil, providerutils.NewBifrostOperationError(schemas.ErrProviderRequestMarshal, unmarshalErr)
			}
		}
		for _, name := range ownTools {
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
	if err != nil {
		return nil, providerutils.NewBifrostOperationError(schemas.ErrProviderRequestMarshal, err)
	}
	return body, nil
}
