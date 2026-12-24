package stogas

import (
	"bytes"
	"cmp"
	"crypto/sha256"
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
	"github.com/maximhq/bifrost/transports/stogas/schemaforms"
	"github.com/tidwall/gjson"
)

// PrepareProviderRequest applies the final provider-owned body policy, runs the
// provider's complete local converter and serializer, and installs those bytes
// for dispatch. It has no client or transport dependency and cannot perform
// network I/O. A later operation that can change the wire body must prepare it
// again. The request log records the settings of the last body prepared. Nothing here may depend on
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
	resolution.NameModel(ctx)
	if resolution.Messages {
		prepareMessagesCall(ctx, resolution)
	}

	var (
		body       []byte
		bifrostErr *schemas.BifrostError
		settings   billing.RequestSettings
	)
	customerAccount := state.PreparedCredential.UsesBYOK()
	otherFormat := otherModelFormat(resolution)
	store := resolution.ProviderState().Store
	switch {
	case request.ChatRequest != nil && request.ResponsesRequest == nil:
		chat := request.ChatRequest
		if !isChatRequestType(request.RequestType) || chat.Provider != resolution.CoreProvider() || chat.Model != resolution.Model {
			return catalog.ErrUnsupportedRequest
		}
		sanitizeChatProviderFields(ctx, chat, customerAccount, otherFormat, store)
		if callsNamedToolAlone(ctx, resolution) {
			chat.Params.ParallelToolCalls = new(false)
		}
		applyRequiredChatOutputLimit(ctx, resolution, chat)
		if !resolution.RunsOpenAIModel() {
			chatAllowedTools(chat.Params)
			if !resolution.RunsGeminiModel() {
				wholeChatFunctions(chat.Params)
			}
		}
		if otherFormat {
			chat = systemForDeveloper(chat)
		}
		body, bifrostErr = prepareChatProviderBody(ctx, resolution, chat, request.RequestType == schemas.ChatCompletionStreamRequest)
		if bifrostErr == nil && otherFormat {
			body, bifrostErr = useModelChatFields(body)
		}
		settings = billing.ChatRequestSettings(chat.Params)
	case request.ResponsesRequest != nil && request.ChatRequest == nil:
		responses := request.ResponsesRequest
		if !isResponsesRequestType(request.RequestType) || responses.Provider != resolution.CoreProvider() || responses.Model != resolution.Model {
			return catalog.ErrUnsupportedRequest
		}
		sanitizeResponsesProviderFields(ctx, responses, customerAccount, otherFormat, store)
		if callsNamedToolAlone(ctx, resolution) {
			responses.Params.ParallelToolCalls = new(false)
		}
		applyRequiredResponsesOutputLimit(ctx, resolution, responses)
		anthropicWire := usesAnthropicWireFormat(ctx, resolution.CoreProvider(), resolution.Model)
		// Every interface takes the tools of the namespace functions as top-level tools.
		responses, err := catalog.UnwrapDefaultNamespace(responses)
		if err != nil {
			return err
		}
		if !resolution.RunsOpenAIModel() {
			responsesAllowedTools(responses.Params)
		}
		var offered billing.OfferedTools
		if responses.Params != nil {
			offered.AddResponsesTools(responses.Params.Tools)
		}
		// Core turns flat names back into the namespace and name in the reply through the map that
		// the request carries.
		if resolution.FlattensNamespaces() {
			if responses, err = catalog.FlattenNamespaces(ctx, responses); err != nil {
				return err
			}
		}
		responses, state.bedrockReply.namespaces = resolution.RenameReservedNamespaces(responses)
		if !resolution.RunsOpenAIModel() && responses.Params != nil {
			wholeResponsesFunctions(responses.Params)
		}
		request.ResponsesRequest = responses
		if anthropicWire {
			nameClaudeMCPVersion(ctx, resolution, responses)
		}
		body, bifrostErr = prepareResponsesProviderBody(ctx, resolution, responses, request.RequestType == schemas.ResponsesStreamRequest)
		if bifrostErr == nil && !anthropicWire {
			body, bifrostErr = keepDefaultStrict(body, resolution.RawTools())
		}
		settings = billing.ResponsesRequestSettings(resolution.SettingsInEffect(responses))
		offered.Record(&settings)
	default:
		return catalog.ErrUnsupportedRequest
	}
	if bifrostErr != nil || len(body) == 0 {
		return bodyRefusal(bifrostErr)
	}
	settings.ServiceTier = resolution.RequestedTier()
	state.jsonAnswer = jsonAnswer{}
	switch {
	case resolution.RunsGeminiModel():
		body, state.gemini.forms = schemaforms.ForGemini(body)
	// A Messages request holds Claude's own form of a schema, which Anthropic checks.
	case !resolution.Messages && catalog.UsesClaudeWire(resolution.Provider, resolution.Deployment.ModelID):
		body = schemaforms.ForClaude(body)
	case resolution.RunsGemmaOnBedrock():
		body = schemaforms.ForGemma(body)
	// OpenAI's models give an answer in JSON beside functions themselves.
	case request.ChatRequest != nil && !resolution.RunsOpenAIModel():
		body, state.jsonAnswer.by = schemaforms.ForChat(body, takesRequiredCall(resolution), resolution.Deployment.Capabilities.StructuredOutputs)
		body = looseFunctions(resolution, body)
	}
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
		settings.PromptCaching = state.promptCache
	}

	body, err := addGoogleLabels(ctx, resolution, body, request.ChatRequest, state.Labels, customerAccount)
	if err != nil {
		return invalidRequest("Invalid request for selected provider")
	}
	if name, value := catalog.GeminiTierHeader(resolution.Deployment); name != "" {
		editExtraHeaders(ctx, func(headers map[string][]string) { headers[name] = []string{value} })
	}
	body = padProviderBody(state, body)
	providerutils.SetPreparedRequestBody(ctx, body)
	// Core sends these bytes, and reads only parameters such as the service tier beside them.
	if chat := request.ChatRequest; chat != nil {
		chat.Input, chat.Params.Tools = nil, nil
	} else {
		request.ResponsesRequest.Input, request.ResponsesRequest.Params.Tools = nil, nil
	}
	// A Responses request that its provider takes on Chat Completions runs its hosted tools there.
	for _, tool := range resolution.HostedTools() {
		settings.HostedTools = append(settings.HostedTools, string(tool))
	}
	settings.ProviderState = resolution.ProviderState().Fields
	state.RequestSettings = settings
	return nil
}

// bodyRefusal refuses a request whose provider body could not be built, in the words of the check that
// refused it when it was one of the gateway's own.
func bodyRefusal(failure *schemas.BifrostError) error {
	var refusal catalog.APIError
	if failure != nil && failure.Error != nil && errors.As(failure.Error.Error, &refusal) {
		return refusal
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
// as Claude wrote it, and adds the anthropic-beta values that the request carries and the hosting
// takes. Core checks them by the provider that it builds the body for, while a cloud's call runs
// as a custom provider, whose values core does not check. Each pair writes its own headers, and
// body preparation adds the values that the body needs.
func prepareMessagesCall(ctx *schemas.BifrostContext, resolution *catalog.ResolvedRequest) {
	keepRawReply(ctx)
	anthropicprovider.CarryRawEvents(ctx)
	builder := resolution.CoreProvider()
	if resolution.Provider == catalog.ProviderAWS || resolution.Provider == catalog.ProviderGoogleCloud {
		builder = cloudClaudeBuildConfig(resolution.Model, resolution.Deployment.Hosting, false).Provider
	}
	carried := anthropicprovider.FilterBetaHeadersForProvider(resolution.AnthropicBeta, builder, claudeBetaOverrides)
	// Core knows the connector by its family of values. A hosting that runs only the older version
	// gets the newer value from a client that names it on every request, also on one without a
	// server, which routing does not hold to the hostings that run it.
	listsMCPTools := resolution.Deployment.HostedTools[catalog.HostedToolMCP].RunsMCPToolListing()
	for _, value := range carried {
		if value != catalog.ClaudeMCPToolListingVersion || listsMCPTools {
			addAnthropicBeta(ctx, value)
		}
	}
}

// nameClaudeMCPVersion names the version of Claude's MCP connector where core would name another or
// none. Core names the older one for a body with a server, unless the call carries a version. The
// newer one has Claude write the tools that a server lists in a Responses reply, as OpenAI does:
// the client can then send the list back, and the connector asks the server no more. A Messages
// request names its own version. Without a server, Claude takes the earlier calls of one only under
// a version (capture anthropic/mcp-calls-without-server).
func nameClaudeMCPVersion(ctx *schemas.BifrostContext, resolution *catalog.ResolvedRequest, request *schemas.BifrostResponsesRequest) {
	if request.Params != nil && slices.ContainsFunc(request.Params.Tools, func(tool schemas.ResponsesTool) bool { return tool.Type == schemas.ResponsesToolTypeMCP }) {
		if !resolution.Messages && resolution.Deployment.HostedTools[catalog.HostedToolMCP].RunsMCPToolListing() {
			addAnthropicBeta(ctx, catalog.ClaudeMCPToolListingVersion)
		}
		return
	}
	if !slices.ContainsFunc(request.Input, func(item schemas.ResponsesMessage) bool {
		return item.Type != nil && *item.Type == schemas.ResponsesMessageTypeMCPCall
	}) {
		return
	}
	headers, _ := ctx.Value(schemas.BifrostContextKeyExtraHeaders).(map[string][]string)
	if !slices.ContainsFunc(headers[anthropicprovider.AnthropicBetaHeader], func(value string) bool {
		return strings.HasPrefix(value, anthropicprovider.AnthropicMCPClientBetaHeaderPrefix)
	}) {
		addAnthropicBeta(ctx, anthropicprovider.AnthropicMCPClientBetaHeader)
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

func applyRequiredChatOutputLimit(ctx *schemas.BifrostContext, resolution *catalog.ResolvedRequest, request *schemas.BifrostChatRequest) {
	if request == nil || !usesAnthropicWireFormat(ctx, request.Provider, request.Model) {
		return
	}
	if request.Params == nil {
		request.Params = &schemas.ChatParameters{}
	}
	if request.Params.MaxCompletionTokens != nil {
		return
	}
	if limit := resolvedOutputLimit(resolution); limit > 0 {
		request.Params.MaxCompletionTokens = schemas.Ptr(limit)
	}
}

func applyRequiredResponsesOutputLimit(ctx *schemas.BifrostContext, resolution *catalog.ResolvedRequest, request *schemas.BifrostResponsesRequest) {
	if request == nil || !usesAnthropicWireFormat(ctx, request.Provider, request.Model) {
		return
	}
	if request.Params == nil {
		request.Params = &schemas.ResponsesParameters{}
	}
	if request.Params.MaxOutputTokens != nil {
		return
	}
	if limit := resolvedOutputLimit(resolution); limit > 0 {
		request.Params.MaxOutputTokens = schemas.Ptr(limit)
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
func sanitizeChatProviderFields(ctx *schemas.BifrostContext, request *schemas.BifrostChatRequest, customerAccount, otherFormat, store bool) {
	if request.Params == nil {
		request.Params = &schemas.ChatParameters{}
	}
	if !store {
		request.Params.Metadata = nil
	}
	request.Params.User, request.Params.SafetyIdentifier = providerEndUserIDs(ctx, request.Provider, request.Model, customerAccount, otherFormat, request.Params.User, request.Params.SafetyIdentifier)
	request.Params.Store = nil
	if request.Provider == schemas.OpenAI || (request.Provider == schemas.Azure && !otherFormat && !schemas.IsAnthropicModelFamily(ctx, request.Model)) {
		request.Params.Store = schemas.Ptr(store)
	}
}

// sanitizeResponsesProviderFields sends the request's store value to every Responses API, which
// stores a reply unless a request turns it off, and metadata only with a request that stores, which
// it labels. Claude's Messages API has neither.
func sanitizeResponsesProviderFields(ctx *schemas.BifrostContext, request *schemas.BifrostResponsesRequest, customerAccount, otherFormat, store bool) {
	if request.Params == nil {
		request.Params = &schemas.ResponsesParameters{}
	}
	if !store {
		request.Params.Metadata = nil
	}
	request.Params.User, request.Params.SafetyIdentifier = providerEndUserIDs(ctx, request.Provider, request.Model, customerAccount, otherFormat, request.Params.User, request.Params.SafetyIdentifier)
	request.Params.Store = nil
	// The gateway keeps state only on OpenAI and Azure, so store is false elsewhere. Google takes
	// that for Meta's models and refuses true (capture google-cloud/responses-fields).
	if !usesAnthropicWireFormat(ctx, request.Provider, request.Model) {
		request.Params.Store = schemas.Ptr(store)
	}
}

// providerEndUserIDs returns the client's user and safety_identifier that the
// provider receives. They let a provider act on one of the customer's users
// instead of the whole account, so only the customer's own account receives
// them: on our managed accounts, a client could name another customer's users.
// Anthropic's one field, metadata.user_id, is filled by core from user, so
// safety_identifier takes it when both are set. Meta documents both for its Muse models, Google
// serves OpenAI's Responses API for OpenAI's models, and Google AI Studio takes one as a label
// (addGoogleLabels). Chutes documents no such field, Azure's other model formats refuse them, and
// Bedrock documents neither on Chat Completions or Responses.
func providerEndUserIDs(ctx *schemas.BifrostContext, provider schemas.ModelProvider, model string, customerAccount, otherFormat bool, user, safetyIdentifier *string) (*string, *string) {
	switch {
	case !customerAccount:
		return nil, nil
	case usesAnthropicWireFormat(ctx, provider, model):
		if safetyIdentifier != nil {
			return safetyIdentifier, nil
		}
		return user, nil
	case provider == schemas.OpenAI || provider == catalog.CoreProviderGoogleCloudMetaResponses ||
		provider == catalog.CoreProviderGoogleCloudOpenAIResponses || provider == catalog.ProviderGoogleAIStudio ||
		provider == schemas.Azure && !otherFormat:
		return user, safetyIdentifier
	default:
		return nil, nil
	}
}

// googleCloudLabelsHeader carries the labels of a request to a partner model, such as Claude, on
// Google Cloud: base64 of a JSON object.
const googleCloudLabelsHeader = "X-Vertex-AI-Labels"

// endUserLabel is the label by which Google AI Studio takes a gateway's identifier of an end user,
// so that Google can act on that user instead of the whole project.
const endUserLabel = "safety_identifier"

// addGoogleLabels gives a customer's own Google account the request's labels, which the billing
// reports of Google Cloud show, and on Google AI Studio the client's end user as one more, unless the
// request sets that label itself. Gemini takes them in its body and Claude in a header. Google
// answers 400 to labels for a model that does not take them, and a managed account never receives
// them, because a client must not store data on our account.
func addGoogleLabels(ctx *schemas.BifrostContext, resolution *catalog.ResolvedRequest, body []byte, chat *schemas.BifrostChatRequest, labels map[string]string, customerAccount bool) ([]byte, error) {
	if !customerAccount || resolution.Provider != catalog.ProviderGoogleCloud && resolution.Provider != catalog.ProviderGoogleAIStudio ||
		resolution.Deployment.Hosting != hostingGoogle {
		return body, nil
	}
	if resolution.Provider == catalog.ProviderGoogleAIStudio && chat != nil && chat.Params != nil {
		// Anthropic's one field takes them in the same order (providerEndUserIDs).
		if user := cmp.Or(chat.Params.SafetyIdentifier, chat.Params.User); user != nil && *user != "" {
			withUser := map[string]string{endUserLabel: endUserLabelValue(*user)}
			maps.Copy(withUser, labels)
			labels = withUser
		}
	}
	switch {
	case len(labels) == 0:
	case resolution.RunsGeminiModel():
		return providerutils.SetJSONField(body, "labels", labels)
	case catalog.UsesClaudeWire(resolution.Provider, resolution.Deployment.ModelID):
		encoded, err := json.Marshal(labels)
		if err != nil {
			return nil, err
		}
		editExtraHeaders(ctx, func(headers map[string][]string) {
			headers[googleCloudLabelsHeader] = []string{base64.StdEncoding.EncodeToString(encoded)}
		})
	}
	return body, nil
}

// endUserLabelValue is a client's identifier of an end user as a label, which holds at most 63
// lowercase letters, digits, underscores and hyphens. An identifier that starts with a label, such
// as a longer hash, is cut to it, and any other, such as an email address, goes as the start of its
// SHA-256 in lowercase hex. The customer can match both to its user.
func endUserLabelValue(identifier string) string {
	const limit = 63
	label := identifier[:min(len(identifier), limit)]
	if strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789_-") == "" {
		return label
	}
	digest := sha256.Sum256([]byte(identifier))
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

// otherModelFormat reports a deployment that takes OpenAI's format for a model of another author,
// such as Grok, Kimi or Mistral, on Azure or AWS, or an open model on Google Cloud. Azure checks a
// request to such a model against the model's own fields (capture
// azure/other-model-formats-request-fields): Grok, Kimi and Mistral refused safety_identifier, and
// Mistral also refused store, user, a message's name, developer messages and, for Mistral Large 3,
// max_completion_tokens.
func otherModelFormat(resolution *catalog.ResolvedRequest) bool {
	switch resolution.Provider {
	case schemas.Azure:
		switch resolution.Deployment.Upstream.ModelFormat {
		case "Anthropic", "OpenAI", "OpenAI-OSS":
			return false
		}
		return true
	case catalog.ProviderAWS:
		return resolution.CoreProvider() != catalog.ProviderAWS && !resolution.RunsOpenAIModel()
	case catalog.ProviderGoogleCloud:
		return resolution.CoreProvider() == catalog.CoreProviderGoogleCloudChatCompletions
	}
	return false
}

// useModelChatFields writes the output limit of a Chat Completions body as max_tokens, which every
// other model format takes, because Mistral Large 3 refuses max_completion_tokens.
func useModelChatFields(body []byte) ([]byte, *schemas.BifrostError) {
	limit := providerutils.GetJSONField(body, "max_completion_tokens")
	if !limit.Exists() {
		return body, nil
	}
	body, err := providerutils.SetJSONField(body, "max_tokens", limit.Int())
	if err == nil {
		body, err = providerutils.DeleteJSONField(body, "max_completion_tokens")
	}
	if err != nil {
		return nil, providerutils.NewBifrostOperationError(schemas.ErrProviderRequestMarshal, err)
	}
	return body, nil
}

// systemForDeveloper sends developer messages as system messages, which every other model format
// takes, because Mistral's models refuse the developer role.
func systemForDeveloper(request *schemas.BifrostChatRequest) *schemas.BifrostChatRequest {
	var input []schemas.ChatMessage
	for index := range request.Input {
		if request.Input[index].Role != schemas.ChatMessageRoleDeveloper {
			continue
		}
		if input == nil {
			input = slices.Clone(request.Input)
		}
		input[index].Role = schemas.ChatMessageRoleSystem
	}
	if input == nil {
		return request
	}
	changed := *request
	changed.Input = input
	return &changed
}

func prepareChatProviderBody(ctx *schemas.BifrostContext, resolution *catalog.ResolvedRequest, request *schemas.BifrostChatRequest, streaming bool) ([]byte, *schemas.BifrostError) {
	if !usesAnthropicWireFormat(ctx, request.Provider, request.Model) {
		return chatProviderBody(ctx, request, streaming, resolution.Deployment)
	}
	claude := *request
	params := *request.Params
	claude.Params = &params
	display := separateChatDisplay(&params)
	body, bifrostErr := chatProviderBody(ctx, &claude, streaming, resolution.Deployment)
	if bifrostErr != nil {
		return nil, bifrostErr
	}
	// Core gives a Responses request's user to Claude, and a Chat request's to no one.
	if params.User != nil {
		var err error
		if body, err = providerutils.SetJSONField(body, "metadata.user_id", *params.User); err != nil {
			return nil, providerutils.NewBifrostOperationError(schemas.ErrProviderRequestMarshal, err)
		}
	}
	if body, bifrostErr = showDefaultThinking(ctx, resolution, body, display); bifrostErr != nil {
		return nil, bifrostErr
	}
	return finishClaudeBody(resolution, body)
}

// separateChatDisplay takes a display without an effort, a budget or a switch out of the request that
// core reads, because core would turn thinking off for it. It returns the display for the thinking
// that a model does by default: a summary, unless the client chose another. A Chat Completions client
// has no other way to know that Claude thinks, and OpenRouter, LiteLLM, Vercel and core itself ask
// for the summary too. Claude writes and bills the same thinking whatever its display.
func separateChatDisplay(params *schemas.ChatParameters) string {
	display := "summarized"
	if reasoning := params.Reasoning; reasoning != nil {
		if reasoning.Display != nil {
			display = *reasoning.Display
		}
		if reasoning.Effort == nil && reasoning.MaxTokens == nil && reasoning.Enabled == nil {
			params.Reasoning = nil
		}
	}
	return display
}

// separateResponsesSummary does the same for the summary of a Responses request. OpenAI writes no
// summary that a request did not ask for, so neither does Claude, where core would ask for one.
func separateResponsesSummary(params *schemas.ResponsesParameters) string {
	if params.Reasoning == nil {
		return ""
	}
	reasoning := *params.Reasoning
	display := ""
	if reasoning.Summary != nil {
		switch *reasoning.Summary {
		case "none", anthropicprovider.AnthropicThinkingDisplayUpdates:
			display = *reasoning.Summary
		default:
			display = "summarized"
		}
	} else {
		reasoning.Summary = schemas.Ptr("none")
	}
	params.Reasoning = &reasoning
	if reasoning.Effort == nil && reasoning.MaxTokens == nil {
		params.Reasoning = nil
	}
	return display
}

// showDefaultThinking has Claude return the thinking that it does without a setting in the display.
// Each model that thinks by default returns none of it unless a request asks, and adaptive thinking
// is what it does without the field, for its answer and its prompt cache alike.
func showDefaultThinking(ctx *schemas.BifrostContext, resolution *catalog.ResolvedRequest, body []byte, display string) ([]byte, *schemas.BifrostError) {
	switch display {
	case "", "none", "omitted":
		return body, nil
	}
	if !resolution.Deployment.ReasonsByDefault() || providerutils.JSONFieldExists(body, "thinking") {
		return body, nil
	}
	if display == anthropicprovider.AnthropicThinkingDisplayUpdates {
		if !anthropicprovider.SupportsThinkingDisplayUpdates(schemas.ResolveModelCaps(schemas.Anthropic, resolution.Model)) {
			return body, nil
		}
		addAnthropicBeta(ctx, anthropicprovider.AnthropicThinkingDisplayUpdatesBetaHeader)
	}
	body, err := providerutils.SetJSONField(body, "thinking", map[string]string{"type": "adaptive", "display": display})
	if err != nil {
		return nil, providerutils.NewBifrostOperationError(schemas.ErrProviderRequestMarshal, err)
	}
	return body, nil
}

func chatProviderBody(ctx *schemas.BifrostContext, request *schemas.BifrostChatRequest, streaming bool, deployment catalog.Deployment) ([]byte, *schemas.BifrostError) {
	switch request.Provider {
	case catalog.ProviderAWS, catalog.ProviderGoogleCloud:
		setCloudClaudeBase(ctx)
		body, bifrostErr := anthropicprovider.BuildAnthropicChatRequestBody(ctx, request, cloudClaudeBuildConfig(request.Model, deployment.Hosting, streaming))
		if bifrostErr != nil {
			return nil, bifrostErr
		}
		strict := map[string]bool{}
		if request.Params != nil {
			for _, tool := range request.Params.Tools {
				if tool.Function != nil && tool.Function.Strict != nil && *tool.Function.Strict {
					strict[tool.Function.Name] = true
				}
			}
		}
		return restoreStrictTools(body, deployment.Hosting, strict)
	case schemas.OpenAI, catalog.CoreProviderAWSChatCompletions:
		return prepareOpenAIChatBody(ctx, request, streaming)
	case catalog.CoreProviderGoogleCloudChatCompletions:
		// The request's extra fields reach the model's server: the chat template's reasoning switch
		// and repetition_penalty, the one extra field that the catalog takes from a client there.
		ctx.SetValue(schemas.BifrostContextKeyPassthroughExtraParams, true)
		return prepareOpenAIChatBody(ctx, request, streaming)
	case catalog.CoreProviderGoogleCloudGenerateContent, catalog.ProviderGoogleAIStudio:
		return prepareGeminiChatBody(ctx, request, deployment)
	case schemas.Azure:
		if schemas.IsAnthropicModelFamily(ctx, request.Model) {
			// Core gives Azure an output schema as a tool that Claude must call, which changes what
			// Claude writes and rules out thinking. Azure takes the schema itself, as Anthropic does.
			claude := *request
			claude.Provider = schemas.Anthropic
			return anthropicprovider.BuildAnthropicChatRequestBody(ctx, &claude, anthropicprovider.AnthropicRequestBuildConfig{
				Provider:    schemas.Azure,
				Model:       request.Model,
				IsStreaming: streaming,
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
	hosting := resolution.Deployment.Hosting
	if !usesAnthropicWireFormat(ctx, request.Provider, request.Model) {
		return responsesProviderBody(ctx, request, streaming, hosting)
	}
	if resolution.Messages {
		body, bifrostErr := responsesProviderBody(ctx, request, streaming, hosting)
		if bifrostErr != nil {
			return nil, bifrostErr
		}
		if body, bifrostErr = keepMessagesReasoning(ctx, resolution, body, request.Params.Reasoning); bifrostErr != nil {
			return nil, bifrostErr
		}
		return finishClaudeBody(resolution, body)
	}
	claude := *request
	params := *request.Params
	claude.Params = &params
	display := separateResponsesSummary(&params)
	body, bifrostErr := responsesProviderBody(ctx, &claude, streaming, hosting)
	if bifrostErr != nil {
		return nil, bifrostErr
	}
	if body, bifrostErr = showDefaultThinking(ctx, resolution, body, display); bifrostErr != nil {
		return nil, bifrostErr
	}
	return finishClaudeBody(resolution, body)
}

// finishClaudeBody gives the body that core built for Claude what core has no form for: thinking that
// is off as the model takes it, and tool arguments that stream. Claude Sonnet 5.5 takes no effort
// above high while its thinking is off (capture anthropic/thinking-between-tools).
func finishClaudeBody(resolution *catalog.ResolvedRequest, body []byte) ([]byte, *schemas.BifrostError) {
	if catalog.ClaudeFeaturesOf(resolution.Deployment.ModelID).OffBetweenTools && providerutils.GetJSONField(body, "thinking.type").String() == "disabled" {
		var err error
		switch providerutils.GetJSONField(body, "output_config.effort").String() {
		case "xhigh", "max":
			body, err = providerutils.SetJSONField(body, "output_config.effort", "high")
		}
		if err == nil {
			body, err = providerutils.SetJSONField(body, "thinking.type", "between_tools")
		}
		if err != nil {
			return nil, providerutils.NewBifrostOperationError(schemas.ErrProviderRequestMarshal, err)
		}
	}
	return streamToolInput(body)
}

// keepMessagesReasoning sends the thinking that a Messages request asks for as the client wrote it:
// adaptive thinking without an effort at the model's own, which core would turn off, and any other
// thinking in the display that the client names, or the model's own when it names none. Core knows
// only some displays, and shows the thinking of a model that hides it unless told otherwise. Where
// thinking is absent or off, core sends the client's own effort, so the deployment's nearest replaces
// it. reasoning holds the effort or budget that the deployment takes for the request.
func keepMessagesReasoning(ctx *schemas.BifrostContext, resolution *catalog.ResolvedRequest, body []byte, reasoning *schemas.ResponsesParametersReasoning) ([]byte, *schemas.BifrostError) {
	var err error
	if sent := providerutils.GetJSONField(body, "output_config.effort").String(); sent != "" {
		effort := resolution.Deployment.NearestReasoningEffort(sent)
		if reasoning != nil && reasoning.Effort != nil && *reasoning.Effort != "none" {
			effort = *reasoning.Effort
		}
		if effort != sent {
			body, err = providerutils.SetJSONField(body, "output_config.effort", effort)
		}
	}
	asked := catalog.MessagesThinking(ctx)
	written := providerutils.GetJSONField(body, "thinking.type").String()
	switch {
	case err != nil || asked == nil:
	case asked.Type == "disabled" && written == "adaptive" && resolution.Deployment.Reasoning == "optional":
		// Some models take an effort above high only while they think, and core lets them think. The
		// client turned thinking off, so the effort gives way.
		if body, err = providerutils.SetJSONField(body, "thinking", asked); err == nil {
			body, err = providerutils.SetJSONField(body, "output_config.effort", "high")
		}
	case asked.Type == "adaptive" && (reasoning == nil || reasoning.Effort == nil && reasoning.MaxTokens == nil):
		body, err = providerutils.SetJSONField(body, "thinking", asked)
	case written != "adaptive" && written != "enabled":
	case asked.Display == nil:
		body, err = providerutils.DeleteJSONField(body, "thinking.display")
	default:
		body, err = providerutils.SetJSONField(body, "thinking.display", *asked.Display)
	}
	if err != nil {
		return nil, providerutils.NewBifrostOperationError(schemas.ErrProviderRequestMarshal, err)
	}
	return body, nil
}

func responsesProviderBody(ctx *schemas.BifrostContext, request *schemas.BifrostResponsesRequest, streaming bool, hosting string) ([]byte, *schemas.BifrostError) {
	switch request.Provider {
	case catalog.ProviderAWS, catalog.ProviderGoogleCloud:
		setCloudClaudeBase(ctx)
		body, bifrostErr := prepareAnthropicResponsesBody(ctx, request, cloudClaudeBuildConfig(request.Model, hosting, streaming))
		if bifrostErr != nil {
			return nil, bifrostErr
		}
		strict := map[string]bool{}
		if request.Params != nil {
			for _, tool := range request.Params.Tools {
				if tool.Type == schemas.ResponsesToolTypeFunction && tool.Name != nil && tool.ResponsesToolFunction != nil &&
					tool.ResponsesToolFunction.Strict != nil && *tool.ResponsesToolFunction.Strict {
					strict[*tool.Name] = true
				}
			}
		}
		return restoreStrictTools(body, hosting, strict)
	case schemas.OpenAI, catalog.CoreProviderGoogleCloudMetaResponses, catalog.CoreProviderGoogleCloudOpenAIResponses:
		return prepareOpenAIResponsesBody(ctx, request, streaming)
	case catalog.CoreProviderAWSResponses, catalog.CoreProviderAWSOpenAIResponses:
		return prepareBedrockResponsesBody(ctx, request, streaming)
	case schemas.Azure:
		if schemas.IsAnthropicModelFamily(ctx, request.Model) {
			claude := *request
			claude.Provider = schemas.Anthropic // for the output schema, as on Chat Completions
			return prepareAnthropicResponsesBody(ctx, &claude, anthropicprovider.AnthropicRequestBuildConfig{
				Provider:      schemas.Azure,
				Model:         request.Model,
				IsStreaming:   streaming,
				ValidateTools: true,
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

// prepareAnthropicResponsesBody has core return Claude's thinking as OpenAI's
// reasoning items, each block whole in an item's encrypted content, which the
// client sends back because the gateway stores no reply. It sends a web search
// or web fetch that names no version at the basic one. Core would pick a newer
// version for recent Claude models, which lets code call the tool, and its
// container keeps data for up to 30 days.
func prepareAnthropicResponsesBody(ctx *schemas.BifrostContext, request *schemas.BifrostResponsesRequest, config anthropicprovider.AnthropicRequestBuildConfig) ([]byte, *schemas.BifrostError) {
	anthropicprovider.SetOpenAIReasoning(ctx)
	if request.Params != nil {
		for i := range request.Params.Tools {
			switch tool := &request.Params.Tools[i]; tool.Type {
			case schemas.ResponsesToolTypeWebSearch:
				if tool.ResponsesToolWebSearch == nil {
					tool.ResponsesToolWebSearch = &schemas.ResponsesToolWebSearch{}
				}
				if tool.ResponsesToolWebSearch.Version == nil {
					tool.ResponsesToolWebSearch.Version = &catalog.ClaudeWebToolVersions[catalog.HostedToolWebSearch][0]
				}
			case schemas.ResponsesToolTypeWebFetch:
				if tool.ResponsesToolWebFetch == nil {
					tool.ResponsesToolWebFetch = &schemas.ResponsesToolWebFetch{}
				}
				if tool.ResponsesToolWebFetch.Version == nil {
					tool.ResponsesToolWebFetch.Version = &catalog.ClaudeWebToolVersions[catalog.HostedToolWebFetch][0]
				}
			}
		}
	}
	return anthropicprovider.BuildAnthropicResponsesRequestBody(ctx, request, config)
}

// setCloudClaudeBase names Anthropic as the provider behind AWS and Google Cloud while core builds
// their body. Core reads Claude's capabilities by that provider, such as system messages after the
// conversation starts, which it would otherwise turn into user text.
func setCloudClaudeBase(ctx *schemas.BifrostContext) {
	ctx.SetValue(schemas.BifrostContextKeyBaseProviderType, schemas.Anthropic)
}

// cloudClaudeBuildConfig shapes the Messages body for whoever runs Claude on AWS
// or Google Cloud. Bedrock's runtime takes the body that core sends Bedrock
// Mantle: the inference profile as the model, versions as headers. Vertex AI
// takes the model in the URL and its own anthropic_version. Anthropic takes its
// own API's body. The gateway rejects URL sources for the clouds first, so
// core never fetches one to inline it.
func cloudClaudeBuildConfig(model, hosting string, streaming bool) anthropicprovider.AnthropicRequestBuildConfig {
	config := anthropicprovider.AnthropicRequestBuildConfig{Provider: schemas.Anthropic, IsStreaming: streaming}
	switch hosting {
	case hostingAmazon:
		config.Provider, config.Model = schemas.BedrockMantle, model
	case hostingGoogle:
		config.Provider, config.Model = schemas.Vertex, model
	}
	return config
}

// restoreStrictTools keeps each tool the client made strict where AWS or Google
// runs Claude. Core's tables mark strict tool use unsupported on both shapes it
// borrows, but Anthropic documents it as stable on Bedrock and on Google Cloud,
// and Bedrock accepted it live without a beta header.
func restoreStrictTools(body []byte, hosting string, strict map[string]bool) ([]byte, *schemas.BifrostError) {
	if hosting != hostingAmazon && hosting != hostingGoogle {
		return body, nil
	}
	return setToolFlag(body, "strict", func(tool []byte) bool {
		return claudeFunctionTool(tool) && strict[providerutils.GetJSONField(tool, "name").String()] &&
			!providerutils.JSONFieldExists(tool, "strict")
	})
}

// streamToolInput has Claude send the input of each function tool as it writes it
// (`eager_input_streaming`). Claude otherwise holds each parameter of a stream back until it is
// complete, so a long one, such as a file's content, arrives in one piece after a silence that can
// outlast the request's output idle limit. Every Claude hosting takes the field without a beta
// header, only on the tools that the client defines. A whole request carries it too, although
// Claude ignores it there: Claude compares each tool, this field included, with the tools that
// came before its earlier reasoning, so a conversation that mixes streamed and whole requests
// would otherwise lose that reasoning or get 400. The input is then not checked before it
// streams; a finished call that holds no JSON object fails the reply, as it does from every
// provider.
func streamToolInput(body []byte) ([]byte, *schemas.BifrostError) {
	return setToolFlag(body, "eager_input_streaming", claudeFunctionTool)
}

// claudeFunctionTool reports whether a tool of a Claude request is one that the client defines,
// which has no type or the type `custom`, rather than one of Anthropic's own tools.
func claudeFunctionTool(tool []byte) bool {
	toolType := providerutils.GetJSONField(tool, "type").String()
	return toolType == "" || toolType == "custom"
}

// setToolFlag sets field to true on each tool that selects.
func setToolFlag(body []byte, field string, selects func(tool []byte) bool) ([]byte, *schemas.BifrostError) {
	return editBodyTools(body, func(tool gjson.Result) ([]byte, error) {
		raw := []byte(tool.Raw)
		if !selects(raw) {
			return nil, nil
		}
		return providerutils.SetJSONField(raw, field, true)
	})
}

// keepDefaultStrict leaves `strict` out of each function tool where the client
// left it out of a Responses request. OpenAI then makes the tool strict when its
// schema allows, as it does for a direct call. Core sends `"strict": false` for a
// top-level tool and `"strict": null` for one in a namespace, which OpenAI reads
// as false. The tools of the namespace functions are top-level tools in the body.
func keepDefaultStrict(body []byte, rawTools []map[string]json.RawMessage) ([]byte, *schemas.BifrostError) {
	type toolName struct{ namespace, name string }
	omitted := map[toolName]bool{}
	for _, entry := range catalog.ResponsesToolList(rawTools) {
		tool := entry.Tool
		if _, ok := tool["strict"]; !ok && strings.TrimSpace(rawString(tool["type"])) == string(schemas.ResponsesToolTypeFunction) {
			omitted[toolName{entry.Namespace, rawString(tool["name"])}] = true
		}
	}
	if len(omitted) == 0 {
		return body, nil
	}
	within := func(namespace string) func(gjson.Result) ([]byte, error) {
		return func(tool gjson.Result) ([]byte, error) {
			if tool.Get("type").String() != string(schemas.ResponsesToolTypeFunction) ||
				!omitted[toolName{namespace, tool.Get("name").String()}] || !tool.Get("strict").Exists() {
				return nil, nil
			}
			return providerutils.DeleteJSONField([]byte(tool.Raw), "strict")
		}
	}
	topLevel := within("")
	return editBodyTools(body, func(tool gjson.Result) ([]byte, error) {
		if tool.Get("type").String() != string(schemas.ResponsesToolTypeNamespace) {
			return topLevel(tool)
		}
		members, err := editTools(tool.Get("tools"), within(tool.Get("name").String()))
		if members == nil || err != nil {
			return nil, err
		}
		return providerutils.SetRawJSONField([]byte(tool.Raw), "tools", members)
	})
}

// editBodyTools writes a body with the tools that edit changes.
func editBodyTools(body []byte, edit func(tool gjson.Result) ([]byte, error)) ([]byte, *schemas.BifrostError) {
	tools, err := editTools(providerutils.GetJSONField(body, "tools"), edit)
	if err == nil && tools != nil {
		body, err = providerutils.SetRawJSONField(body, "tools", tools)
	}
	if err != nil {
		return nil, providerutils.NewBifrostOperationError(schemas.ErrProviderRequestMarshal, err)
	}
	return body, nil
}

// editTools writes a list of tools with those that edit changes, or returns nil when it changes none.
// edit gets each tool apart and returns nil to keep it. The list is joined once, because each change
// through the whole body would copy all of it.
func editTools(list gjson.Result, edit func(tool gjson.Result) ([]byte, error)) ([]byte, error) {
	tools := list.Array()
	parts, changed := make([][]byte, len(tools)), false
	for index, tool := range tools {
		edited, err := edit(tool)
		if err != nil {
			return nil, err
		}
		if parts[index] = edited; edited == nil {
			parts[index] = []byte(tool.Raw)
		}
		changed = changed || edited != nil
	}
	if !changed {
		return nil, nil
	}
	return slices.Concat([]byte{'['}, bytes.Join(parts, []byte{','}), []byte{']'}), nil
}

func usesAnthropicWireFormat(ctx *schemas.BifrostContext, provider schemas.ModelProvider, model string) bool {
	return provider == schemas.Anthropic || provider == catalog.ProviderAWS || provider == catalog.ProviderGoogleCloud ||
		(provider == schemas.Azure && schemas.IsAnthropicModelFamily(ctx, model))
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
	body, bifrostErr := providerutils.CheckContextAndGetRequestBody(ctx, request, func() (*openaiprovider.OpenAIChatRequest, error) {
		wire := openaiprovider.ToOpenAIChatRequest(ctx, request)
		if wire != nil && streaming {
			wire.Stream = schemas.Ptr(true)
			wire.StreamOptions = &schemas.ChatStreamOptions{IncludeUsage: schemas.Ptr(true)}
		}
		return wire, nil
	})
	if bifrostErr != nil {
		return nil, bifrostErr
	}
	// Core raises a limit under 16 tokens, which only Responses refuses. The model would write and
	// bill more than the client allowed and the hold covers.
	if limit := request.Params.MaxCompletionTokens; limit != nil && *limit < openaiprovider.MinMaxCompletionTokens {
		var err error
		if body, err = providerutils.SetJSONField(body, "max_completion_tokens", *limit); err != nil {
			return nil, providerutils.NewBifrostOperationError(schemas.ErrProviderRequestMarshal, err)
		}
	}
	return keepLongUser(body, request.Params.User)
}

// keepLongUser puts back a user of more than 64 characters, which core leaves out without a word.
// OpenAI and Azure take it on Chat Completions, and their 400 on Responses tells the client why the
// provider cannot know its user (capture openai/end-user-ids).
func keepLongUser(body []byte, user *string) ([]byte, *schemas.BifrostError) {
	if user == nil || len(*user) <= openaiprovider.MaxUserFieldLength {
		return body, nil
	}
	body, err := providerutils.SetJSONField(body, "user", *user)
	if err != nil {
		return nil, providerutils.NewBifrostOperationError(schemas.ErrProviderRequestMarshal, err)
	}
	return body, nil
}

func prepareOpenAIResponsesBody(ctx *schemas.BifrostContext, request *schemas.BifrostResponsesRequest, streaming bool) ([]byte, *schemas.BifrostError) {
	// Progress updates are Claude's own form of a summary, and OpenAI refuses the value.
	if reasoning := request.Params.Reasoning; reasoning != nil && reasoning.Summary != nil && *reasoning.Summary == anthropicprovider.AnthropicThinkingDisplayUpdates {
		withoutSummary := *reasoning
		withoutSummary.Summary = nil
		params := *request.Params
		params.Reasoning = &withoutSummary
		changed := *request
		changed.Params = &params
		request = &changed
	}
	body, bifrostErr := providerutils.CheckContextAndGetRequestBody(ctx, request, func() (*openaiprovider.OpenAIResponsesRequest, error) {
		wire := openaiprovider.ToOpenAIResponsesRequest(ctx, request)
		if wire != nil && streaming {
			wire.Stream = schemas.Ptr(true)
		}
		return wire, nil
	})
	if bifrostErr != nil {
		return nil, bifrostErr
	}
	return keepLongUser(body, request.Params.User)
}

// prepareBedrockResponsesBody writes the body for Bedrock's Responses API by core's rules for it: for
// most models Bedrock refuses a summary other than auto, which core then asks for. Grok takes each
// summary, so it gets the one that the client named. Core writes null for an effort or a summary that a
// request leaves out, and AWS documents only leaving it out.
func prepareBedrockResponsesBody(ctx *schemas.BifrostContext, request *schemas.BifrostResponsesRequest, streaming bool) ([]byte, *schemas.BifrostError) {
	ctx.SetValue(schemas.BifrostContextKeyBaseProviderType, schemas.BedrockMantle)
	// As in prepareOpenAIChatBody.
	defer ctx.ClearValue(schemas.BifrostContextKeyBaseProviderType)
	body, bifrostErr := prepareOpenAIResponsesBody(ctx, withReasoningIDs(request), streaming)
	if bifrostErr != nil {
		return nil, bifrostErr
	}
	var err error
	gjson.GetBytes(body, "reasoning").ForEach(func(name, value gjson.Result) bool {
		switch field := "reasoning." + name.String(); {
		case value.Type == gjson.Null:
			body, err = providerutils.DeleteJSONField(body, field)
		case field == "reasoning.summary" && schemas.IsGrokModel(request.Model):
			body, err = providerutils.SetJSONField(body, field, *request.Params.Reasoning.Summary)
		}
		return err == nil
	})
	if err != nil {
		return nil, providerutils.NewBifrostOperationError(schemas.ErrProviderRequestMarshal, err)
	}
	return body, nil
}

// withReasoningIDs gives each reasoning item an ID. Bedrock refuses one without and takes any, and a
// client can drop the ID that came with the reasoning, because OpenAI takes it back without.
func withReasoningIDs(request *schemas.BifrostResponsesRequest) *schemas.BifrostResponsesRequest {
	named := *request
	named.Input = slices.Clone(request.Input)
	for index := range named.Input {
		item := &named.Input[index]
		if item.Type != nil && *item.Type == schemas.ResponsesMessageTypeReasoning && (item.ID == nil || *item.ID == "") {
			item.ID = new("rs_" + strconv.Itoa(index))
		}
	}
	return &named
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
