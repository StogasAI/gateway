package stogas

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"

	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	openaiprovider "github.com/maximhq/bifrost/core/providers/openai"
	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// PrepareProviderRequest applies the final provider-owned body policy, runs the
// provider's complete local converter and serializer, and installs those bytes
// for dispatch. It has no client or transport dependency and cannot perform
// network I/O. A later operation that can change the wire body must prepare it
// again. The request log records the parameters of the last body prepared. Nothing here may depend on
// a credential's secret, because a dry run returns the body and headers that it
// prepares; applyUpstreamCredentials adds those that do after the hold.
func PrepareProviderRequest(ctx *schemas.BifrostContext, state *State, request *schemas.BifrostRequest) error {
	if ctx == nil || request == nil {
		return catalog.ErrUnsupportedRequest
	}
	providerutils.SetPreparedRequestBody(ctx, nil)
	ctx.ClearValue(schemas.BifrostContextKeyUseRawRequestBody)
	ctx.ClearValue(schemas.BifrostContextKeySendBackRawResponse)
	request.SetRawRequestBody(nil)

	if state == nil || state.Resolution == nil {
		return catalog.ErrUnsupportedRequest
	}
	resolution := state.Resolution
	// A bridged request reaches its provider as Chat Completions.
	if request.RequestType != resolution.WireRequestType() {
		return catalog.ErrUnsupportedRequest
	}
	trustedRequestType, ok := ctx.Value(schemas.BifrostContextKeyHTTPRequestType).(schemas.RequestType)
	if !ok || trustedRequestType != request.RequestType {
		return catalog.ErrUnsupportedRequest
	}
	ctx.ClearValue(schemas.BifrostContextKeyDroppedUnsupportedTools)
	resolution.NameModel(ctx)
	if resolution.Messages {
		prepareMessagesCall(ctx, resolution)
	}

	var (
		body       []byte
		bifrostErr *schemas.BifrostError
		sent       billing.RequestParams
	)
	customerAccount := state.PreparedCredential.UsesBYOK()
	store := resolution.ProviderState().Store
	switch {
	case request.ChatRequest != nil && request.ResponsesRequest == nil:
		chat := request.ChatRequest
		if !isChatRequestType(request.RequestType) || chat.Provider != resolution.CoreProvider() || chat.Model != resolution.Model {
			return catalog.ErrUnsupportedRequest
		}
		sanitizeChatProviderFields(resolution, chat, customerAccount, store)
		applyRequiredChatOutputLimit(resolution, chat)
		sent = billing.ChatRequestParams(chat.Params)
		// Core gives the reply's calls the client's tools back through the maps that the request carries
		// (providers.Call, providers.Stream).
		request.ChatRequest = providerutils.AliasChatToolNames(chat, resolution.ToolNameLimit())
		body, bifrostErr = prepareChatProviderBody(ctx, resolution, request.ChatRequest, request.RequestType == schemas.ChatCompletionStreamRequest)
	case request.ResponsesRequest != nil && request.ChatRequest == nil:
		responses := request.ResponsesRequest
		if !isResponsesRequestType(request.RequestType) || responses.Provider != resolution.CoreProvider() || responses.Model != resolution.Model {
			return catalog.ErrUnsupportedRequest
		}
		sanitizeResponsesProviderFields(resolution, responses, customerAccount, store)
		applyRequiredResponsesOutputLimit(resolution, responses)
		// Every interface takes the tools of the namespace functions as top-level tools.
		responses, err := catalog.UnwrapDefaultNamespace(responses)
		if err != nil {
			return err
		}
		var offered billing.OfferedTools
		if responses.Params != nil {
			offered.AddResponsesTools(responses.Params.Tools)
		}
		if resolution.FlattensNamespaces() {
			if responses, err = catalog.FlattenNamespaces(ctx, responses); err != nil {
				return err
			}
		}
		// A Messages client reads Claude's own events, whose names nothing changes back.
		if !resolution.Messages {
			responses = providerutils.AliasResponsesToolNames(responses, resolution.ToolNameLimit())
		}
		request.ResponsesRequest = responses
		if resolution.UsesClaudeWire() {
			nameClaudeMCPVersion(ctx, resolution, responses)
		}
		nameAzureImageDeployment(ctx, resolution, responses)
		body, bifrostErr = prepareResponsesProviderBody(ctx, resolution, responses, request.RequestType == schemas.ResponsesStreamRequest)
		sent = billing.ResponsesRequestParams(resolution.SettingsInEffect(responses))
		offered.Record(&sent)
	default:
		return catalog.ErrUnsupportedRequest
	}
	if bifrostErr != nil || len(body) == 0 {
		return bodyRefusal(bifrostErr)
	}
	if dropped, _ := ctx.Value(schemas.BifrostContextKeyDroppedUnsupportedTools).([]string); len(dropped) > 0 {
		return droppedToolRefusal(state, dropped)
	}
	sent.ServiceTier = resolution.RequestedTier()
	if resolution.Prewarms() {
		var err error
		if body, err = keepPrewarm(body); err != nil {
			return invalidRequest("Invalid request for selected provider")
		}
	}
	if state.promptCache != "" {
		var err error
		if body, err = setGatewayPromptCache(body, state.promptCache); err != nil {
			return invalidRequest("Invalid request for selected provider")
		}
		sent.PromptCaching = state.promptCache
	}

	body, err := addGoogleLabels(ctx, resolution, body, request.ChatRequest, state.Labels, customerAccount)
	if err != nil {
		return invalidRequest("Invalid request for selected provider")
	}
	if name, value := catalog.GeminiTierHeader(resolution.Deployment); name != "" {
		editExtraHeaders(ctx, func(headers map[string][]string) { headers[name] = []string{value} })
	}
	body = padProviderBody(body)
	providerutils.SetPreparedRequestBody(ctx, body)
	// Core sends these bytes, and reads only parameters such as the service tier beside them.
	if chat := request.ChatRequest; chat != nil {
		chat.Input, chat.Params.Tools = nil, nil
	} else {
		request.ResponsesRequest.Input, request.ResponsesRequest.Params.Tools = nil, nil
	}
	// A Responses request that its provider takes on Chat Completions runs its hosted tools there.
	for _, tool := range resolution.HostedTools() {
		sent.HostedTools = append(sent.HostedTools, string(tool))
	}
	sent.ProviderState = resolution.ProviderState().Fields
	state.RequestParams = sent
	return nil
}

// droppedToolRefusal refuses the first tool of the types that core left out of the body, because the wire
// has no place for them. The gateway has already left out what the catalog says that the deployment lacks
// (catalog.builtInTools), so nothing would name this loss. Core names a tool of a namespace with the namespace
// before its type.
func droppedToolRefusal(state *State, dropped []string) error {
	for index, tool := range state.Resolution.RawTools() {
		path := "tools[" + strconv.Itoa(index) + "]"
		if slices.Contains(dropped, string(catalog.CanonicalResponsesToolType(rawString(tool["type"])))) {
			return noPlace(state, path+".type")
		}
		for member, raw := range rawjson.Items(tool["tools"]) {
			if nested, _ := rawObject(raw); slices.Contains(dropped, rawString(tool["name"])+"__"+rawString(nested["type"])) {
				return noPlace(state, path+".tools["+strconv.Itoa(member)+"].type")
			}
		}
	}
	return noPlace(state, "tools")
}

// bodyRefusal refuses a request whose provider body could not be built, in the words of the check that
// refused it: one of the gateway's own, or one of core's about what the caller sent.
func bodyRefusal(failure *schemas.BifrostError) error {
	if failure != nil && failure.Error != nil {
		if refusal, ok := errors.AsType[catalog.APIError](failure.Error.Error); ok {
			return refusal
		}
		if failure.ExtraFields.ErrorType == schemas.ErrorTypeCallerInvalidRequest {
			return invalidRequest(failure.Error.Message)
		}
	}
	return invalidRequest("Invalid request for selected provider")
}

// keepRawReply has core return the provider's own reply beside its conversion.
func keepRawReply(ctx *schemas.BifrostContext) {
	ctx.SetValue(schemas.BifrostContextKeyAllowPerRequestRawOverride, true)
	ctx.SetValue(schemas.BifrostContextKeySendBackRawResponse, true)
}

// claudeBetaOverrides allows the anthropic-beta values that Azure and the clouds take although core
// says otherwise: Anthropic lists task budgets for Google Cloud and Microsoft Foundry, and core does
// not know thinking titles. Each key is the start of a value.
var claudeBetaOverrides = map[string]bool{
	anthropicprovider.AnthropicTaskBudgetsBetaHeaderPrefix: true,
	"thinking-display-titles-":                             true,
}

// prepareMessagesCall has core keep Claude's own reply to a Messages request, which the client gets
// as Claude wrote it, and adds the request's anthropic-beta values that the hosting gets. Core checks
// them by the provider that it builds the body for, while a cloud's call runs as a custom provider,
// whose values core does not check. Each pair writes its own headers, and body preparation adds the
// values that the body needs.
func prepareMessagesCall(ctx *schemas.BifrostContext, resolution *catalog.ResolvedRequest) {
	keepRawReply(ctx)
	anthropicprovider.CarryRawEvents(ctx)
	builder := resolution.CoreProvider()
	if resolution.Provider == catalog.ProviderAWS || resolution.Provider == catalog.ProviderGoogleCloud {
		builder = cloudClaudeBuildConfig(resolution.Model, resolution.Deployment.Hosting, false).Provider
	}
	for _, value := range claudeBetas(resolution, builder) {
		addAnthropicBeta(ctx, value)
	}
}

// requestingBetas are the starts of the anthropic-beta values that ask Claude for something by themselves, or for one
// version of it. Any other value announces a field of the body.
var requestingBetas = []string{"compact-", "interleaved-thinking-", "mcp-client-", "redact-thinking-", "skills-", "thinking-display-titles-"}

// claudeBetas lists the anthropic-beta values of a Messages request that the hosting gets. Where Anthropic runs Claude, it
// gets them as the client sent them, as it asks of every gateway
// (https://code.claude.com/docs/en/llm-gateway-protocol#forward-as-open-lists): it knows its own values, and an error
// that names one makes Claude Code go on without it. Claude Code sends its whole set on every request, and a company that
// runs Claude itself refuses a request over a value that it lacks. It therefore gets only the values that ask for
// something, where core's table says that it takes them, and core adds the value of each field that the body holds.
func claudeBetas(resolution *catalog.ResolvedRequest, builder schemas.ModelProvider) []string {
	// Core knows the connector by its family of values, and names the older version for a server where the
	// request names none. A hosting that runs only that one refuses the version that lists tools.
	listsMCPTools := resolution.Deployment.HostedTools[catalog.HostedToolMCP].RunsMCPToolListing()
	return slices.DeleteFunc(anthropicprovider.FilterBetaHeadersForProvider(resolution.AnthropicBeta, builder, claudeBetaOverrides), func(value string) bool {
		return value == catalog.ClaudeMCPToolListingVersion && !listsMCPTools ||
			builder != schemas.Anthropic && !slices.ContainsFunc(requestingBetas, func(start string) bool { return strings.HasPrefix(value, start) })
	})
}

// nameClaudeMCPVersion names the newer version of Claude's MCP connector where core would name the older
// one: for a server on a deployment that runs it, unless the client names a version, as a Messages request
// does. Under it, Claude writes the tools that a server lists in a Responses reply, as OpenAI does: the
// client can then send the list back, and the connector asks the server no more.
func nameClaudeMCPVersion(ctx *schemas.BifrostContext, resolution *catalog.ResolvedRequest, request *schemas.BifrostResponsesRequest) {
	if !resolution.Messages && resolution.Deployment.HostedTools[catalog.HostedToolMCP].RunsMCPToolListing() && request.Params != nil &&
		slices.ContainsFunc(request.Params.Tools, func(tool schemas.ResponsesTool) bool { return tool.Type == schemas.ResponsesToolTypeMCP }) {
		addAnthropicBeta(ctx, catalog.ClaudeMCPToolListingVersion)
	}
}

// addAnthropicBeta adds a value to the call's anthropic-beta header once.
func addAnthropicBeta(ctx *schemas.BifrostContext, value string) {
	editExtraHeaders(ctx, func(headers map[string][]string) {
		if !slices.Contains(headers[anthropicprovider.AnthropicBetaHeader], value) {
			headers[anthropicprovider.AnthropicBetaHeader] = append(headers[anthropicprovider.AnthropicBetaHeader], value)
		}
	})
}

func resolvedOutputLimit(resolution *catalog.ResolvedRequest) int {
	if resolution == nil {
		return 0
	}
	if limit := resolution.OutputTokenLimit(); limit > 0 {
		return limit
	}
	return resolution.Deployment.MaxOutputTokens
}

func applyRequiredChatOutputLimit(resolution *catalog.ResolvedRequest, request *schemas.BifrostChatRequest) {
	if request == nil || !resolution.UsesClaudeWire() {
		return
	}
	if request.Params == nil {
		request.Params = &schemas.ChatParameters{}
	}
	if request.Params.MaxCompletionTokens != nil {
		return
	}
	if limit := resolvedOutputLimit(resolution); limit > 0 {
		request.Params.MaxCompletionTokens = new(limit)
	}
}

func applyRequiredResponsesOutputLimit(resolution *catalog.ResolvedRequest, request *schemas.BifrostResponsesRequest) {
	if request == nil || !resolution.UsesClaudeWire() {
		return
	}
	if request.Params == nil {
		request.Params = &schemas.ResponsesParameters{}
	}
	if request.Params.MaxOutputTokens != nil {
		return
	}
	if limit := resolvedOutputLimit(resolution); limit > 0 {
		request.Params.MaxOutputTokens = new(limit)
	}
}

func isChatRequestType(requestType schemas.RequestType) bool {
	return requestType == schemas.ChatCompletionRequest || requestType == schemas.ChatCompletionStreamRequest
}

func isResponsesRequestType(requestType schemas.RequestType) bool {
	return requestType == schemas.ResponsesRequest || requestType == schemas.ResponsesStreamRequest
}

// sanitizeChatProviderFields sends the request's store value to OpenAI and to Azure OpenAI models,
// the only models whose Chat Completions Azure can store, and metadata only with a request that
// stores, which it labels.
func sanitizeChatProviderFields(resolution *catalog.ResolvedRequest, request *schemas.BifrostChatRequest, customerAccount, store bool) {
	if request.Params == nil {
		request.Params = &schemas.ChatParameters{}
	}
	if !store {
		request.Params.Metadata = nil
	}
	request.Params.User, request.Params.SafetyIdentifier = resolution.EndUserIDs(customerAccount, request.Params.User, request.Params.SafetyIdentifier)
	request.Params.Store = nil
	if resolution.Provider == schemas.OpenAI || resolution.Provider == schemas.Azure && !resolution.UsesClaudeWire() && !resolution.RunsOtherModelFormat() {
		request.Params.Store = new(store)
	}
}

// sanitizeResponsesProviderFields sends the request's store value to every Responses API, which
// stores a reply unless a request turns it off, and metadata only with a request that stores, which
// it labels. Claude's Messages API has neither.
func sanitizeResponsesProviderFields(resolution *catalog.ResolvedRequest, request *schemas.BifrostResponsesRequest, customerAccount, store bool) {
	if request.Params == nil {
		request.Params = &schemas.ResponsesParameters{}
	}
	if !store {
		request.Params.Metadata = nil
	}
	request.Params.User, request.Params.SafetyIdentifier = resolution.EndUserIDs(customerAccount, request.Params.User, request.Params.SafetyIdentifier)
	request.Params.Store = nil
	// The gateway keeps state only on OpenAI and Azure, so store is false elsewhere. Google takes
	// that for Meta's models and refuses true (capture google-cloud/responses-fields).
	if !resolution.UsesClaudeWire() {
		request.Params.Store = new(store)
	}
}

// googleCloudLabelsHeader carries the labels of a request to a partner model, such as Claude, on
// Google Cloud: base64 of a JSON object.
const googleCloudLabelsHeader = "X-Vertex-AI-Labels"

// addGoogleLabels gives a customer's own Google account the request's labels, which the billing
// reports of Google Cloud show, and on Google AI Studio the client's end user as one more, unless the
// request sets that label itself. Gemini takes them in its body and Claude in a header.
func addGoogleLabels(ctx *schemas.BifrostContext, resolution *catalog.ResolvedRequest, body []byte, chat *schemas.BifrostChatRequest, labels map[string]string, customerAccount bool) ([]byte, error) {
	if !resolution.TakesLabels(customerAccount) {
		return body, nil
	}
	if resolution.Provider == catalog.ProviderGoogleAIStudio && chat != nil && chat.Params != nil {
		if user := chat.Params.User; user != nil && *user != "" {
			withUser := map[string]string{catalog.EndUserLabel: endUserLabelValue(*user)}
			maps.Copy(withUser, labels)
			labels = withUser
		}
	}
	switch {
	case len(labels) == 0:
		return body, nil
	case resolution.RunsGeminiModel():
		return providerutils.SetJSONField(body, "labels", labels)
	}
	encoded, err := json.Marshal(labels)
	if err != nil {
		return nil, err
	}
	editExtraHeaders(ctx, func(headers map[string][]string) {
		headers[googleCloudLabelsHeader] = []string{base64.StdEncoding.EncodeToString(encoded)}
	})
	return body, nil
}

// endUserLabelValue is a client's identifier of an end user as a label, which holds at most 63
// lowercase letters, digits, underscores and hyphens. An identifier that starts with a label, such
// as a longer hash, is cut to it, and any other, such as an email address, goes as the start of its
// SHA-512 in lowercase hex. The customer can match both to its user.
func endUserLabelValue(identifier string) string {
	const limit = 63
	label := identifier[:min(len(identifier), limit)]
	if strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789_-") == "" {
		return label
	}
	digest := sha512.Sum512([]byte(identifier))
	return hex.EncodeToString(digest[:])[:limit]
}

// editExtraHeaders changes the headers that core adds to the provider request, on a copy of those
// that the context holds.
func editExtraHeaders(ctx *schemas.BifrostContext, edit func(headers map[string][]string)) {
	headers := map[string][]string{}
	if existing, ok := ctx.Value(schemas.BifrostContextKeyExtraHeaders).(map[string][]string); ok {
		for name, values := range existing {
			headers[name] = slices.Clone(values)
		}
	}
	edit(headers)
	ctx.SetValue(schemas.BifrostContextKeyExtraHeaders, headers)
}

func prepareChatProviderBody(ctx *schemas.BifrostContext, resolution *catalog.ResolvedRequest, request *schemas.BifrostChatRequest, streaming bool) ([]byte, *schemas.BifrostError) {
	if resolution.UsesClaudeWire() {
		claude := *request
		claude.Params = claudeChatParameters(*request.Params, resolution.Deployment.ReasonsByDefault())
		request = &claude
	}
	return chatProviderBody(ctx, resolution, request, streaming)
}

// claudeChatParameters asks for a summary of the thinking that Claude does by itself, unless the client
// chose another display. A Chat Completions client has no other way to know that Claude thinks, and
// OpenRouter, LiteLLM, Vercel and core itself ask for the summary too. Claude writes and bills the same
// thinking whatever its display. A display alone does not turn thinking on where a model does none by itself.
func claudeChatParameters(params schemas.ChatParameters, thinks bool) *schemas.ChatParameters {
	switch reasoning := params.Reasoning; {
	case reasoning == nil && thinks:
		params.Reasoning = &schemas.ChatReasoning{Display: new("summarized")}
	case reasoning != nil && reasoning.Effort == nil && reasoning.MaxTokens == nil && reasoning.Enabled == nil && !thinks:
		params.Reasoning = nil
	}
	return &params
}

// claudeResponsesParameters does the same for a Responses request. OpenAI writes no summary that a request
// did not ask for, so neither does Claude, where core would ask for one.
func claudeResponsesParameters(params schemas.ResponsesParameters, thinks bool) *schemas.ResponsesParameters {
	switch reasoning := params.Reasoning; {
	case reasoning == nil:
	case reasoning.Effort == nil && reasoning.MaxTokens == nil && !thinks:
		params.Reasoning = nil
	case reasoning.Summary == nil:
		quiet := *reasoning
		quiet.Summary = new("none")
		params.Reasoning = &quiet
	}
	return &params
}

func chatProviderBody(ctx *schemas.BifrostContext, resolution *catalog.ResolvedRequest, request *schemas.BifrostChatRequest, streaming bool) ([]byte, *schemas.BifrostError) {
	switch request.Provider {
	case catalog.ProviderAWS, catalog.ProviderGoogleCloud:
		setCloudClaudeBase(ctx)
		return anthropicprovider.BuildAnthropicChatRequestBody(ctx, request, cloudClaudeBuildConfig(request.Model, resolution.Deployment.Hosting, streaming))
	case schemas.OpenAI, catalog.CoreProviderAWSChatCompletions:
		return prepareOpenAIChatBody(ctx, request, streaming)
	case catalog.CoreProviderGoogleCloudChatCompletions:
		// The request's extra fields reach the model's server: the chat template's reasoning switch
		// and repetition_penalty, the one extra field that the catalog takes from a client there.
		ctx.SetValue(schemas.BifrostContextKeyPassthroughExtraParams, true)
		return prepareOpenAIChatBody(ctx, request, streaming)
	case catalog.CoreProviderGoogleCloudGenerateContent, catalog.ProviderGoogleAIStudio:
		return prepareGeminiChatBody(ctx, request, resolution.Deployment)
	case schemas.Azure:
		if resolution.UsesClaudeWire() {
			setCloudClaudeBase(ctx)
			return anthropicprovider.BuildAnthropicChatRequestBody(ctx, request, anthropicprovider.AnthropicRequestBuildConfig{
				Provider:               schemas.Azure,
				Model:                  request.Model,
				IsStreaming:            streaming,
				NativeStructuredOutput: true,
			})
		}
		return prepareOpenAIChatBody(ctx, request, streaming)
	case schemas.Anthropic:
		return anthropicprovider.BuildAnthropicChatRequestBody(ctx, request, anthropicprovider.AnthropicRequestBuildConfig{
			Provider:    schemas.Anthropic,
			IsStreaming: streaming,
		})
	case catalog.ProviderChutes:
		return prepareChutesChatBody(ctx, request, streaming)
	default:
		return nil, providerutils.NewUnsupportedOperationError(requestTypeForChat(streaming), request.Provider)
	}
}

func prepareResponsesProviderBody(ctx *schemas.BifrostContext, resolution *catalog.ResolvedRequest, request *schemas.BifrostResponsesRequest, streaming bool) ([]byte, *schemas.BifrostError) {
	if !resolution.UsesClaudeWire() || resolution.Messages {
		return responsesProviderBody(ctx, resolution, request, streaming)
	}
	claude := *request
	claude.Params = claudeResponsesParameters(*request.Params, resolution.Deployment.ReasonsByDefault())
	return responsesProviderBody(ctx, resolution, &claude, streaming)
}

func responsesProviderBody(ctx *schemas.BifrostContext, resolution *catalog.ResolvedRequest, request *schemas.BifrostResponsesRequest, streaming bool) ([]byte, *schemas.BifrostError) {
	switch request.Provider {
	case catalog.ProviderAWS, catalog.ProviderGoogleCloud:
		setCloudClaudeBase(ctx)
		return prepareAnthropicResponsesBody(ctx, request, cloudClaudeBuildConfig(request.Model, resolution.Deployment.Hosting, streaming))
	case schemas.OpenAI, catalog.CoreProviderGoogleCloudMetaResponses:
		return prepareOpenAIResponsesBody(ctx, request, streaming)
	case catalog.CoreProviderGoogleCloudOpenAIResponses, catalog.CoreProviderAWSResponses, catalog.CoreProviderAWSOpenAIResponses:
		return prepareResponsesBodyAs(ctx, catalog.ResponsesBase(request.Provider), request, streaming)
	case schemas.Azure:
		if resolution.UsesClaudeWire() {
			setCloudClaudeBase(ctx)
			return prepareAnthropicResponsesBody(ctx, request, anthropicprovider.AnthropicRequestBuildConfig{
				Provider:               schemas.Azure,
				Model:                  request.Model,
				IsStreaming:            streaming,
				ValidateTools:          true,
				NativeStructuredOutput: true,
			})
		}
		return prepareOpenAIResponsesBody(ctx, request, streaming)
	case schemas.Anthropic:
		return prepareAnthropicResponsesBody(ctx, request, anthropicprovider.AnthropicRequestBuildConfig{
			Provider:    schemas.Anthropic,
			IsStreaming: streaming,
		})
	default:
		return nil, providerutils.NewUnsupportedOperationError(requestTypeForResponses(streaming), request.Provider)
	}
}

// prepareAnthropicResponsesBody sends a web search or web fetch that names no
// version at the basic one. Core would pick a newer version for recent Claude
// models, which lets code call the tool, and its container keeps data for up to
// 30 days. Core sends a code interpreter without a version at the basic one itself.
func prepareAnthropicResponsesBody(ctx *schemas.BifrostContext, request *schemas.BifrostResponsesRequest, config anthropicprovider.AnthropicRequestBuildConfig) ([]byte, *schemas.BifrostError) {
	if request.Params != nil {
		for i := range request.Params.Tools {
			switch tool := &request.Params.Tools[i]; tool.Type {
			case schemas.ResponsesToolTypeWebSearch, schemas.ResponsesToolTypeWebSearchPreview:
				if tool.ResponsesToolWebSearch == nil {
					tool.ResponsesToolWebSearch = &schemas.ResponsesToolWebSearch{}
				}
				if tool.ResponsesToolWebSearch.Version == nil {
					tool.ResponsesToolWebSearch.Version = &catalog.ClaudeToolVersions[catalog.HostedToolWebSearch][0]
				}
			case schemas.ResponsesToolTypeWebFetch:
				if tool.ResponsesToolWebFetch == nil {
					tool.ResponsesToolWebFetch = &schemas.ResponsesToolWebFetch{}
				}
				if tool.ResponsesToolWebFetch.Version == nil {
					tool.ResponsesToolWebFetch.Version = &catalog.ClaudeToolVersions[catalog.HostedToolWebFetch][0]
				}
			}
		}
	}
	return anthropicprovider.BuildAnthropicResponsesRequestBody(ctx, request, config)
}

// setCloudClaudeBase names Anthropic as the provider behind AWS, Azure and Google Cloud while core
// builds their body. Core reads Claude's capabilities by that provider, such as system messages after
// the conversation starts, which it would otherwise turn into user text.
func setCloudClaudeBase(ctx *schemas.BifrostContext) {
	ctx.SetValue(schemas.BifrostContextKeyBaseProviderType, schemas.Anthropic)
}

// cloudClaudeBuildConfig shapes the Messages body for whoever runs Claude on AWS
// or Google Cloud. Bedrock's runtime takes the body that core sends Bedrock
// Mantle: the inference profile as the model, versions as headers. Vertex AI
// takes the model in the URL and its own anthropic_version. Anthropic takes its
// own API's body. The gateway rejects URL sources for the clouds first, so
// core never fetches one to inline it. Each takes an output schema and strict tools as Anthropic
// does, where core would otherwise send the schema as a tool that Claude must call.
func cloudClaudeBuildConfig(model, hosting string, streaming bool) anthropicprovider.AnthropicRequestBuildConfig {
	config := anthropicprovider.AnthropicRequestBuildConfig{Provider: schemas.Anthropic, IsStreaming: streaming, NativeStructuredOutput: true}
	switch hosting {
	case hostingAmazon:
		config.Provider, config.Model = schemas.BedrockMantle, model
	case hostingGoogle:
		config.Provider, config.Model = schemas.Vertex, model
	}
	return config
}

// prepareOpenAIChatBody writes the body for OpenAI's Chat Completions format. Core leaves fields out
// for a provider that it does not know, such as verbosity, unless the call says that the provider is
// one of its user's own, and it writes Claude's cache marks as breakpoints only for one that it knows
// to take OpenAI's format. The catalog has already left out what a deployment does not take.
func prepareOpenAIChatBody(ctx *schemas.BifrostContext, request *schemas.BifrostChatRequest, streaming bool) ([]byte, *schemas.BifrostError) {
	if request.Provider != schemas.OpenAI && request.Provider != schemas.Azure {
		ctx.SetValue(schemas.BifrostContextKeyIsCustomProvider, true)
		ctx.SetValue(schemas.BifrostContextKeyBaseProviderType, schemas.OpenAI)
		// Core reads a reply by the same name, which no rule for OpenAI's own replies fits.
		defer ctx.ClearValue(schemas.BifrostContextKeyBaseProviderType)
	}
	return providerutils.CheckContextAndGetRequestBody(ctx, request, func() (*openaiprovider.OpenAIChatRequest, error) {
		wire := openaiprovider.ToOpenAIChatRequest(ctx, request)
		if wire != nil && streaming {
			wire.Stream = new(true)
			wire.StreamOptions = &schemas.ChatStreamOptions{IncludeUsage: new(true)}
		}
		return wire, nil
	})
}

func prepareOpenAIResponsesBody(ctx *schemas.BifrostContext, request *schemas.BifrostResponsesRequest, streaming bool) ([]byte, *schemas.BifrostError) {
	return providerutils.CheckContextAndGetRequestBody(ctx, request, func() (*openaiprovider.OpenAIResponsesRequest, error) {
		wire := openaiprovider.ToOpenAIResponsesRequest(ctx, request)
		if wire != nil && streaming {
			wire.Stream = new(true)
		}
		return wire, nil
	})
}

// prepareResponsesBodyAs writes the body for OpenAI's models on a cloud, or for others behind the same API, by
// core's rules for that cloud, which core knows as base.
func prepareResponsesBodyAs(ctx *schemas.BifrostContext, base schemas.ModelProvider, request *schemas.BifrostResponsesRequest, streaming bool) ([]byte, *schemas.BifrostError) {
	ctx.SetValue(schemas.BifrostContextKeyBaseProviderType, base)
	// As in prepareOpenAIChatBody.
	defer ctx.ClearValue(schemas.BifrostContextKeyBaseProviderType)
	return prepareOpenAIResponsesBody(ctx, request, streaming)
}

func requestTypeForChat(streaming bool) schemas.RequestType {
	if streaming {
		return schemas.ChatCompletionStreamRequest
	}
	return schemas.ChatCompletionRequest
}

func requestTypeForResponses(streaming bool) schemas.RequestType {
	if streaming {
		return schemas.ResponsesStreamRequest
	}
	return schemas.ResponsesRequest
}
