package stogas

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	openaiprovider "github.com/maximhq/bifrost/core/providers/openai"
	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// PrepareProviderRequest applies the final provider-owned body policy, runs the
// provider's complete local converter and serializer, and installs those bytes
// for dispatch. It has no client or transport dependency and cannot perform
// network I/O. A later operation that can change the wire body must invalidate
// the prepared descriptor so Bifrost performs its normal conversion. The request
// log records the settings of the last body prepared. Nothing here may depend on
// a credential's secret, because a dry run returns the body and headers that it
// prepares; applyUpstreamCredentials adds those that do after the hold.
func PrepareProviderRequest(ctx *schemas.BifrostContext, state *State, request *schemas.BifrostRequest) error {
	if ctx == nil || request == nil {
		return catalog.ErrUnsupportedRequest
	}
	ctx.ClearValue(schemas.BifrostContextKeyPreparedRequestBody)
	ctx.ClearValue(schemas.BifrostContextKeyUseRawRequestBody)
	ctx.ClearValue(schemas.BifrostContextKeyRequestModelInfo)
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
	if !schemas.SetRequestModelInfo(ctx, schemas.RequestModelInfo{
		Provider:        resolution.CoreProvider(),
		WireModel:       resolution.Model,
		CanonicalModel:  resolution.Deployment.ModelID,
		MaxOutputTokens: resolvedOutputLimit(resolution),
	}) {
		return catalog.ErrUnsupportedRequest
	}
	prepared := false
	defer func() {
		if !prepared {
			ctx.ClearValue(schemas.BifrostContextKeyRequestModelInfo)
		}
	}()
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
		body, bifrostErr = prepareChatProviderBody(ctx, chat, request.RequestType == schemas.ChatCompletionStreamRequest, resolution.Deployment.Hosting)
		if bifrostErr == nil && otherFormat {
			body, bifrostErr = useModelChatFields(body, chat.Params)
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
		// Every interface takes the tools of the namespace functions as top-level tools. Anthropic's
		// has no namespaces, and Meta's Muse models on Google Cloud take them but return a call to
		// one under the name namespace.name, which no client tool can have (capture
		// google-cloud/responses-tools). Their tools get flat names, which core turns back into the
		// namespace and name in the reply through the map that the request carries.
		anthropicWire := usesAnthropicWireFormat(ctx, resolution.CoreProvider(), resolution.Model)
		var offered billing.OfferedTools
		if responses.Params != nil {
			offered.AddResponsesTools(responses.Params.Tools)
		}
		var err error
		if anthropicWire || resolution.RunsMetaModel() {
			responses, err = catalog.FlattenNamespaces(ctx, responses)
		} else {
			responses, err = catalog.UnwrapDefaultNamespace(responses)
		}
		if err != nil {
			return err
		}
		request.ResponsesRequest = responses
		if anthropicWire {
			listClaudeMCPTools(ctx, resolution)
		}
		body, bifrostErr = prepareResponsesProviderBody(ctx, responses, request.RequestType == schemas.ResponsesStreamRequest, resolution.Deployment.Hosting)
		if bifrostErr == nil && !anthropicWire {
			body, bifrostErr = keepDefaultStrict(body, resolution.RawTools())
		}
		settings = billing.ResponsesRequestSettings(responses.Params)
		offered.Record(&settings)
	default:
		return catalog.ErrUnsupportedRequest
	}
	if bifrostErr != nil || len(body) == 0 {
		return invalidRequest("Invalid request for selected provider")
	}
	settings.ServiceTier = resolution.RequestedTier()
	if resolution.Prewarms() {
		var err error
		if body, err = keepPrewarm(body); err != nil {
			return invalidRequest("Invalid request for selected provider")
		}
	}
	if lifetime := gatewayPromptCache(state); lifetime != "" {
		var err error
		switch {
		case usesAnthropicWireFormat(ctx, resolution.CoreProvider(), resolution.Model):
			body, err = markAnthropicPromptCache(body, lifetime)
		case lifetime == policy.PromptCaching12h:
			body, err = setLongPromptCache(body)
		default:
			lifetime = ""
		}
		if err != nil {
			return invalidRequest("Invalid request for selected provider")
		}
		settings.PromptCaching = lifetime
	}

	body, err := addGoogleCloudLabels(ctx, resolution, body, state.Labels, customerAccount)
	if err != nil {
		return invalidRequest("Invalid request for selected provider")
	}
	if name, value := catalog.GeminiTierHeader(resolution.Deployment); name != "" {
		editExtraHeaders(ctx, func(headers map[string][]string) { headers[name] = []string{value} })
	}
	body = padProviderBody(state, body)
	if !providerutils.SetPreparedRequestBody(ctx, request.RequestType, resolution.CoreProvider(), resolution.Model, body) {
		return catalog.ErrUnsupportedRequest
	}
	prepared = true
	// A Responses request that its provider takes on Chat Completions runs its hosted tools there.
	for _, tool := range resolution.HostedTools() {
		settings.HostedTools = append(settings.HostedTools, string(tool))
	}
	settings.ProviderState = resolution.ProviderState().Fields
	state.RequestSettings = settings
	return nil
}

// prepareMessagesCall has core keep Claude's own reply to a Messages request, which the client gets
// as Claude wrote it, and adds the anthropic-beta values that the request carries and the hosting
// takes. Core checks them by the provider that it builds the body for, while a cloud's call runs
// as a custom provider, whose values core does not check. Each pair writes its own headers, and
// body preparation adds the values that the body needs.
func prepareMessagesCall(ctx *schemas.BifrostContext, resolution *catalog.ResolvedRequest) {
	ctx.SetValue(schemas.BifrostContextKeyAllowPerRequestRawOverride, true)
	ctx.SetValue(schemas.BifrostContextKeySendBackRawResponse, true)
	builder := resolution.CoreProvider()
	if resolution.Provider == catalog.ProviderAWS || resolution.Provider == catalog.ProviderGoogleCloud {
		builder = cloudClaudeBuildConfig(resolution.Model, resolution.Deployment.Hosting, false).Provider
	}
	carried := anthropicprovider.FilterBetaHeadersForProvider(resolution.AnthropicBeta, builder)
	if len(carried) == 0 {
		return
	}
	// Core knows the connector by its family of values. A hosting that runs only the older version
	// gets the newer value from a client that names it on every request, also on one without a
	// server, which routing does not hold to the hostings that run it.
	listsMCPTools := resolution.Deployment.HostedTools[catalog.HostedToolMCP].RunsMCPToolListing()
	editExtraHeaders(ctx, func(headers map[string][]string) {
		for _, value := range carried {
			if value == catalog.ClaudeMCPToolListingVersion && !listsMCPTools {
				continue
			}
			if !slices.Contains(headers[anthropicprovider.AnthropicBetaHeader], value) {
				headers[anthropicprovider.AnthropicBetaHeader] = append(headers[anthropicprovider.AnthropicBetaHeader], value)
			}
		}
	})
}

// listClaudeMCPTools has Claude's MCP connector write the tools that each server lists in a
// Responses reply, as OpenAI does, where the deployment runs the connector version that writes
// them. The client can then send the list back, and the connector asks the server no more. Core
// sends the older version for a body without a list, and a version that the call carries replaces
// it. A Messages request names its own version.
func listClaudeMCPTools(ctx *schemas.BifrostContext, resolution *catalog.ResolvedRequest) {
	if resolution.Messages || !slices.Contains(resolution.HostedTools(), catalog.HostedToolMCP) ||
		!resolution.Deployment.HostedTools[catalog.HostedToolMCP].RunsMCPToolListing() {
		return
	}
	editExtraHeaders(ctx, func(headers map[string][]string) {
		if !slices.Contains(headers[anthropicprovider.AnthropicBetaHeader], catalog.ClaudeMCPToolListingVersion) {
			headers[anthropicprovider.AnthropicBetaHeader] = append(headers[anthropicprovider.AnthropicBetaHeader], catalog.ClaudeMCPToolListingVersion)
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

// sanitizeResponsesProviderFields sends the request's store value to every model on OpenAI's and
// Azure's Responses API, which stores responses unless a request turns it off, and metadata only
// with a request that stores, which it labels.
func sanitizeResponsesProviderFields(ctx *schemas.BifrostContext, request *schemas.BifrostResponsesRequest, customerAccount, otherFormat, store bool) {
	if request.Params == nil {
		request.Params = &schemas.ResponsesParameters{}
	}
	if !store {
		request.Params.Metadata = nil
	}
	request.Params.User, request.Params.SafetyIdentifier = providerEndUserIDs(ctx, request.Provider, request.Model, customerAccount, otherFormat, request.Params.User, request.Params.SafetyIdentifier)
	request.Params.Store = nil
	// Meta's Responses API stores a reply by default, as OpenAI's does. Google takes store false for
	// Meta's models and refuses true (capture google-cloud/responses-fields). It stores a reply of
	// OpenAI's models unless the request turns it off, and the gateway keeps no state there.
	if request.Provider == schemas.OpenAI || request.Provider == catalog.CoreProviderGoogleCloudMetaResponses ||
		request.Provider == catalog.CoreProviderGoogleCloudOpenAIResponses ||
		request.Provider == schemas.Azure && !schemas.IsAnthropicModelFamily(ctx, request.Model) {
		request.Params.Store = schemas.Ptr(store)
	}
}

// providerEndUserIDs returns the client's user and safety_identifier that the
// provider receives. They let a provider act on one of the customer's users
// instead of the whole account, so only the customer's own account receives
// them: on our managed accounts, a client could name another customer's users.
// Anthropic's one field, metadata.user_id, is filled by core from user, so
// safety_identifier takes it when both are set. Meta documents both for its Muse models, Google
// serves OpenAI's Responses API for OpenAI's models, Chutes
// documents no such field, Azure's other model formats refuse them, and Bedrock's Chat Completions
// API documents neither.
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
		provider == catalog.CoreProviderGoogleCloudOpenAIResponses || provider == schemas.Azure && !otherFormat:
		return user, safetyIdentifier
	default:
		return nil, nil
	}
}

// googleCloudLabelsHeader carries the labels of a request to a partner model, such as Claude, on
// Google Cloud: base64 of a JSON object.
const googleCloudLabelsHeader = "X-Vertex-AI-Labels"

// addGoogleCloudLabels gives a customer's own Google Cloud account the request's labels, which its
// billing reports show. Gemini takes them in its body and Claude in a header. Google answers 400
// to labels for a model that does not take them, and a managed account never receives them,
// because a client must not store data on our account.
func addGoogleCloudLabels(ctx *schemas.BifrostContext, resolution *catalog.ResolvedRequest, body []byte, labels map[string]string, customerAccount bool) ([]byte, error) {
	if !customerAccount || len(labels) == 0 || resolution.Provider != catalog.ProviderGoogleCloud || resolution.Deployment.Hosting != hostingGoogle {
		return body, nil
	}
	switch {
	case resolution.CoreProvider() == catalog.CoreProviderGoogleCloudGenerateContent:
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
		return resolution.CoreProvider() == catalog.CoreProviderAWSChatCompletions
	case catalog.ProviderGoogleCloud:
		return resolution.CoreProvider() == catalog.CoreProviderGoogleCloudChatCompletions
	}
	return false
}

// useModelChatFields writes a Chat Completions body in the fields that every other model format
// takes: the output limit as max_tokens, because Mistral Large 3 refuses
// max_completion_tokens; developer messages as system messages, because Mistral's models refuse the
// developer role; and the reasoning effort and prompt cache options that the request carries to
// the deployment. Core corrects an effort on Azure against the efforts of OpenAI's models, which
// would send Kimi's max as high, and leaves prompt_cache_options out for a model that it does not
// know on any other provider.
func useModelChatFields(body []byte, params *schemas.ChatParameters) ([]byte, *schemas.BifrostError) {
	var err error
	if limit := providerutils.GetJSONField(body, "max_completion_tokens"); limit.Exists() {
		if body, err = providerutils.SetJSONField(body, "max_tokens", limit.Int()); err == nil {
			body, err = providerutils.DeleteJSONField(body, "max_completion_tokens")
		}
	}
	if err == nil && params != nil && params.Reasoning != nil && params.Reasoning.Effort != nil &&
		providerutils.GetJSONField(body, "reasoning_effort").Exists() {
		body, err = providerutils.SetJSONField(body, "reasoning_effort", *params.Reasoning.Effort)
	}
	if err == nil && params != nil && params.PromptCacheOptions != nil {
		body, err = providerutils.SetJSONField(body, "prompt_cache_options", params.PromptCacheOptions)
	}
	for index, message := range providerutils.GetJSONField(body, "messages").Array() {
		if err == nil && message.Get("role").String() == string(schemas.ChatMessageRoleDeveloper) {
			body, err = providerutils.SetJSONField(body, "messages."+strconv.Itoa(index)+".role", string(schemas.ChatMessageRoleSystem))
		}
	}
	if err != nil {
		return nil, providerutils.NewBifrostOperationError(schemas.ErrProviderRequestMarshal, err)
	}
	return body, nil
}

func prepareChatProviderBody(ctx *schemas.BifrostContext, request *schemas.BifrostChatRequest, streaming bool, hosting string) ([]byte, *schemas.BifrostError) {
	body, bifrostErr := chatProviderBody(ctx, request, streaming, hosting)
	if bifrostErr != nil || !usesAnthropicWireFormat(ctx, request.Provider, request.Model) {
		return body, bifrostErr
	}
	return streamToolInput(body)
}

func chatProviderBody(ctx *schemas.BifrostContext, request *schemas.BifrostChatRequest, streaming bool, hosting string) ([]byte, *schemas.BifrostError) {
	switch request.Provider {
	case catalog.ProviderAWS, catalog.ProviderGoogleCloud:
		setCloudClaudeBase(ctx)
		body, bifrostErr := anthropicprovider.BuildAnthropicChatRequestBody(ctx, request, cloudClaudeBuildConfig(request.Model, hosting, streaming))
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
		return restoreStrictTools(body, hosting, strict)
	case schemas.OpenAI, catalog.CoreProviderAWSChatCompletions:
		return prepareOpenAIChatBody(ctx, request, streaming)
	case catalog.CoreProviderGoogleCloudChatCompletions:
		// The request's extra fields reach the model's server: the chat template's reasoning switch
		// and repetition_penalty, the one extra field that the catalog takes from a client there.
		ctx.SetValue(schemas.BifrostContextKeyPassthroughExtraParams, true)
		return prepareOpenAIChatBody(ctx, request, streaming)
	case catalog.CoreProviderGoogleCloudGenerateContent:
		return prepareGeminiChatBody(ctx, request)
	case schemas.Azure:
		if schemas.IsAnthropicModelFamily(ctx, request.Model) {
			return anthropicprovider.BuildAnthropicChatRequestBody(ctx, request, anthropicprovider.AnthropicRequestBuildConfig{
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

func prepareResponsesProviderBody(ctx *schemas.BifrostContext, request *schemas.BifrostResponsesRequest, streaming bool, hosting string) ([]byte, *schemas.BifrostError) {
	body, bifrostErr := responsesProviderBody(ctx, request, streaming, hosting)
	if bifrostErr != nil || !usesAnthropicWireFormat(ctx, request.Provider, request.Model) {
		return body, bifrostErr
	}
	return streamToolInput(body)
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
	case schemas.Azure:
		if schemas.IsAnthropicModelFamily(ctx, request.Model) {
			return prepareAnthropicResponsesBody(ctx, request, anthropicprovider.AnthropicRequestBuildConfig{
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

// setCloudClaudeBase names Anthropic as the provider behind AWS and Google Cloud while core
// builds their body, as core names it only when it runs the request (cloudConfig). Core
// reads Claude's capabilities by that provider, such as system messages after the conversation
// starts, which it would otherwise turn into user text.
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

// setToolFlag sets field to true on each tool that selects. It changes each tool apart and
// writes `tools` once, because a change through the body copies all of it, once for each tool.
func setToolFlag(body []byte, field string, selects func(tool []byte) bool) ([]byte, *schemas.BifrostError) {
	tools := providerutils.GetJSONField(body, "tools").Array()
	parts := make([][]byte, len(tools))
	changed := false
	for index, tool := range tools {
		parts[index] = []byte(tool.Raw)
		if !selects(parts[index]) {
			continue
		}
		var err error
		if parts[index], err = providerutils.SetJSONField(parts[index], field, true); err != nil {
			return nil, providerutils.NewBifrostOperationError(schemas.ErrProviderRequestMarshal, err)
		}
		changed = true
	}
	if !changed {
		return body, nil
	}
	body, err := providerutils.SetRawJSONField(body, "tools", append(append([]byte{'['}, bytes.Join(parts, []byte{','})...), ']'))
	if err != nil {
		return nil, providerutils.NewBifrostOperationError(schemas.ErrProviderRequestMarshal, err)
	}
	return body, nil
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
	var paths []string
	for index, tool := range providerutils.GetJSONField(body, "tools").Array() {
		path := "tools." + strconv.Itoa(index)
		switch tool.Get("type").String() {
		case string(schemas.ResponsesToolTypeFunction):
			if omitted[toolName{"", tool.Get("name").String()}] && tool.Get("strict").Exists() {
				paths = append(paths, path+".strict")
			}
		case string(schemas.ResponsesToolTypeNamespace):
			namespace := tool.Get("name").String()
			for member, nested := range tool.Get("tools").Array() {
				if nested.Get("type").String() == string(schemas.ResponsesToolTypeFunction) &&
					omitted[toolName{namespace, nested.Get("name").String()}] && nested.Get("strict").Exists() {
					paths = append(paths, path+".tools."+strconv.Itoa(member)+".strict")
				}
			}
		}
	}
	for _, path := range paths {
		var err error
		if body, err = providerutils.DeleteJSONField(body, path); err != nil {
			return nil, providerutils.NewBifrostOperationError(schemas.ErrProviderRequestMarshal, err)
		}
	}
	return body, nil
}

func usesAnthropicWireFormat(ctx *schemas.BifrostContext, provider schemas.ModelProvider, model string) bool {
	return provider == schemas.Anthropic || provider == catalog.ProviderAWS || provider == catalog.ProviderGoogleCloud ||
		(provider == schemas.Azure && schemas.IsAnthropicModelFamily(ctx, model))
}

func prepareOpenAIChatBody(ctx *schemas.BifrostContext, request *schemas.BifrostChatRequest, streaming bool) ([]byte, *schemas.BifrostError) {
	return providerutils.CheckContextAndGetRequestBody(ctx, request, func() (*openaiprovider.OpenAIChatRequest, error) {
		wire := openaiprovider.ToOpenAIChatRequest(ctx, request)
		if wire != nil && streaming {
			wire.Stream = schemas.Ptr(true)
			wire.StreamOptions = &schemas.ChatStreamOptions{IncludeUsage: schemas.Ptr(true)}
		}
		return wire, nil
	})
}

func prepareOpenAIResponsesBody(ctx *schemas.BifrostContext, request *schemas.BifrostResponsesRequest, streaming bool) ([]byte, *schemas.BifrostError) {
	return providerutils.CheckContextAndGetRequestBody(ctx, request, func() (*openaiprovider.OpenAIResponsesRequest, error) {
		wire := openaiprovider.ToOpenAIResponsesRequest(ctx, request)
		if wire != nil && streaming {
			wire.Stream = schemas.Ptr(true)
		}
		return wire, nil
	})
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
