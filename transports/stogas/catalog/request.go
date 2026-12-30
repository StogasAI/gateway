package catalog

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	openaiprovider "github.com/maximhq/bifrost/core/providers/openai"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/inputfiles"
	"github.com/maximhq/bifrost/transports/stogas/plugins"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// ResolveRequest selects a deployment and credential, then redacts and counts
// the request once. Input-dependent failures never restart deployment selection.
func ResolveRequest(input RequestInput) (*ResolvedRequest, error) {
	input.now = time.Now().UTC()
	input.state = stateAt(input.now)
	input.policyBudget = policy.NewCELBudget()
	input.clock = &plugins.Clock{}
	input.bodyBytes = len(input.Body)

	route, ok, methodOK := routeForInput(input)
	if !ok {
		return nil, ErrRouteUnavailable
	}
	if !methodOK {
		return nil, ErrUnsupportedMethod
	}

	switch route {
	case RouteChat:
		return resolveChatRequests(input, route)
	case RouteResponses:
		return resolveResponsesRequests(input, route)
	case RouteMessages:
		return resolveMessagesRequests(input)
	default:
		return nil, ErrUnsupportedRequest
	}
}

// resolveMessagesRequests plans a Messages request in its Responses form, on the deployments whose
// routes list the messages interface.
func resolveMessagesRequests(input RequestInput) (*ResolvedRequest, error) {
	var err error
	if input.Fields == nil {
		if input.Fields, err = DecodeRequestBody(input.Body, nil); err != nil {
			return nil, err
		}
	}
	if input, err = input.inResponsesForm(); err != nil {
		return nil, err
	}
	return resolveResponsesRequests(input, RouteResponses)
}

// inResponsesForm is the input of a Messages request with its fields in their Responses form.
func (input RequestInput) inResponsesForm() (RequestInput, error) {
	responses, values, err := messagesToResponses(input.Fields)
	if err != nil {
		return input, err
	}
	input.unvetted, _ = values[unvettedKey{}].(unvetted)
	input.standardOnly = rawStringValue(input.Fields["service_tier"]) == "standard_only"
	// Nothing reads the client's form again, so the plan keeps one copy of the request.
	input.Body, input.Fields = nil, responses
	input.messages, input.messagesContext = true, values
	return input, nil
}

// ShowsItsInput reports whether the request shows all that the model reads. A file of unknown length
// and a conversation that the provider keeps hold a standard figure instead, which one can pass.
func (r *ResolvedRequest) ShowsItsInput() bool {
	return r == nil || r.inputFiles.Measured() && r.providerState.Held == ""
}

func compileRequestPolicy(rawData map[string]json.RawMessage, input RequestInput) (*policy.Request, error) {
	raw, present := rawData["policy"]
	if !present {
		return nil, nil
	}
	delete(rawData, "policy")
	// A selected credential can supply the explicit permission. Candidate checks
	// therefore use the complete saved policy once that credential is known.
	if input.CredentialPolicy == nil && (input.Policy == nil || input.Policy.RequestPermission == 0) {
		return nil, requestPolicyError(policy.ErrRequestPolicyDenied)
	}
	compile := input.CompileRequestPolicy
	if compile == nil {
		compile = func(raw []byte) (*policy.Request, error) { return policy.CompileRequest(raw, "", nil) }
	}
	request, err := compile(raw)
	return request, requestPolicyError(err)
}

// planInputRoutes decodes the body once and plans its routes.
func planInputRoutes(input RequestInput, route Route) (*requestPlan, error) {
	rawData := input.Fields
	if rawData == nil {
		var err error
		rawData, err = DecodeRequestBody(input.Body, nil)
		if err != nil {
			return nil, err
		}
	}
	if !input.messages {
		var err error
		if input.unvetted, err = checkRequestFields(rawData, route); err != nil {
			return nil, err
		}
	}
	return planRoutes(input, route, rawData)
}

// planRoutes runs the routing steps that every interface and a simulation share, from the
// request policy to catalog selection and the pair plan.
func planRoutes(input RequestInput, route Route, rawData map[string]json.RawMessage) (plan *requestPlan, err error) {
	var taken settingItems
	defer func() { err = taken.clientError(err, rawData) }()
	own := sentFields(rawData, ownFields)
	delete(rawData, "encryption_keys")
	requestPolicy, err := compileRequestPolicy(rawData, input)
	if err != nil {
		return nil, err
	}
	// Tools declared in input items are tools before the defaults that only a request without
	// tools may drop, such as tool_choice none.
	var updateItems []configurationUpdate
	if route == RouteResponses {
		if updateItems, taken, err = takeSettingItems(rawData); err != nil {
			return nil, err
		}
		taken.messages, _ = input.messagesContext[messagesPlacesKey{}].(map[string]string)
	}
	dropNoOpCompatibilityFields(rawData, route)
	if err := dropClientMetadata(rawData); err != nil {
		return nil, err
	}
	if input.responseHealing, err = takeRequestPlugins(rawData); err != nil {
		return nil, err
	}
	if err := foldReasoningNames(rawData, route); err != nil {
		return nil, err
	}
	if err := inputfiles.FoldVideos(rawData, route == RouteResponses); err != nil {
		return nil, partRefusal(err)
	}
	if route == RouteChat {
		// Every deployment takes a list of stop sequences under OpenAI's name, so a client of either API can write
		// them as it knows them.
		if stop := rawData["stop"]; rawjson.Kind(stop) == '"' {
			rawData["stop"] = joinRawArray([]json.RawMessage{stop})
		}
		if contradict(rawData["stop"], rawData["stop_sequences"]) {
			return nil, invalidRequest("stop_sequences", "stop_sequences conflicts with stop")
		}
		if sequences := rawData["stop_sequences"]; rawJSONValueSet(sequences) {
			rawData["stop"] = sequences
		}
		delete(rawData, "stop_sequences")
		if err := joinStreamedReasoningDetails(rawData); err != nil {
			return nil, err
		}
		if contradict(rawData["max_tokens"], rawData["max_completion_tokens"]) {
			return nil, invalidRequest("max_tokens", "max_tokens conflicts with max_completion_tokens")
		}
	}
	updates, err := applyConfigurationUpdates(rawData, updateItems)
	if err != nil {
		return nil, err
	}
	model, asked := rawStringValue(rawData["model"]), requestedVariant(rawData)
	if _, supplied := rawData["model"]; supplied && strings.TrimSpace(model) == "" {
		return nil, ErrModelUnavailable
	}
	providerPreference, err := requestProviderPreference(rawData)
	if err != nil {
		return nil, err
	}
	if tiers := servingTiers(asked.tier); len(tiers) > 1 {
		providerPreference.Tier = tiers[0]
	}
	// A bridged deployment serves a request only when the other interface carries it whole.
	bridgeGap := sync.OnceValue(func() string { return rawConversionGap(rawData, route) })
	attachments := sync.OnceValue(func() []Attachment { return requestAttachments(rawData, route) })
	var throughResponses func(deployment string, chat, responses compiledRoute) bool
	if route == RouteChat {
		throughResponses = input.state.chatThroughResponses(rawData, input.now, attachments, bridgeGap)
	}
	// A Messages request routes to the deployments whose routes list its own interface.
	selectionRoute := route
	if input.messages {
		selectionRoute = RouteMessages
	}
	requested, err := input.state.parseModelSelection(model)
	if err != nil {
		return nil, err
	}
	query := routingQuery{
		now: input.now, state: input.state, route: selectionRoute, selection: requested, variant: asked, throughResponses: throughResponses,
		credentials: input.AvailableCredentials, policy: input.Policy, versions: input.PolicyVersions, budget: input.policyBudget, trace: input.trace,
	}
	selections, err := query.selections()
	if err != nil {
		return nil, err
	}
	if len(selections) == 0 {
		// The variant, a credential, the interface or the key's allowed nodes left no deployment. Try
		// the model's other variants to find which field to name, then name the policies whose lists
		// removed the deployments, or the interfaces that would serve.
		err := asked.unavailable(tierField(selectionRoute), query.tiers)
		routedOut := query.routedOut()
		switch {
		case !errors.Is(err, ErrModelUnavailable):
			return nil, refusalBy(err, together(routedOut))
		case len(routedOut) > 0:
			return nil, routingRefusal(routedOut)
		}
		return nil, query.interfaceRefusal()
	}
	selections, err = filterProviderSelections(input.state, selections, providerPreference, input.trace)
	if err != nil {
		return nil, err
	}
	planner := groupPlanner{
		input: input, own: own, model: requested.Terms(), preference: providerPreference, bridgeGap: bridgeGap, tools: readBuiltInTools(route, rawData, input),
		variants: requestVariants{
			base: RequestPolicy{Config: input.Policy, Versions: input.PolicyVersions, RedactionPolicy: input.RedactionPolicy, LoadRedactionPolicy: input.LoadRedactionPolicy},
			load: input.CredentialPolicy, requestPolicy: requestPolicy, names: input.state.policyNames(), policies: map[credentialCandidate]requestPolicyResult{}, applied: map[*policy.Config]requestPolicyResult{},
			fields: rawData, route: route, reserveBody: input.ReserveBody, inputBytes: input.bodyBytes, clock: input.clock,
			pause: input.Pause, readPDF: input.ReadPDF, pdfTime: inputfiles.PDFTime,
			attachments: attachments(), settingItems: taken, updates: updates, routedOut: query.routedOut, tier: asked.tier,
			inputLanguage: sync.OnceValues(func() (string, time.Duration) {
				startedAt := time.Now()
				return newestUserLanguage(route, rawData), time.Since(startedAt)
			}),
		},
	}
	if route == RouteResponses {
		planner.variants.ciphertexts = boundCiphertexts(rawData["input"])
	}
	return planner.planGroups(selections)
}

func resolveChatRequests(input RequestInput, route Route) (*ResolvedRequest, error) {
	plan, err := planInputRoutes(input, route)
	if err != nil {
		return nil, err
	}
	variants := plan.variants
	plan.resolve = func(selection routingSelection, candidatePolicy RequestPolicy) (*ResolvedRequest, error) {
		variant, err := variants.bodyFor(selection, candidatePolicy)
		if err != nil {
			return nil, err
		}
		candidateRaw := copyRawRequestData(variant.fields)
		request := *variant.chat
		request.Reasoning = withoutChatReasoningMode(request.Reasoning)
		requestType := schemas.ChatCompletionRequest
		if request.IsStreamingRequested() {
			requestType = schemas.ChatCompletionStreamRequest
		}
		resolution, err := resolveOpenAIRequest(
			candidateRaw,
			route,
			requestType,
			&request.Model,
			&request.ChatParameters.ServiceTier,
			func() { applyChatAliases(&request) },
			func() *int { return request.ChatParameters.MaxCompletionTokens },
			&request,
			selection,
			variant.estimate,
		)
		if err == nil && request.ChatParameters.Reasoning != nil {
			err = normalizeChatReasoning(
				request.ChatParameters.Reasoning,
				resolution.Deployment,
				resolution.outputTokenLimit,
			)
		}
		if err != nil {
			return nil, err
		}
		resolution.chat = &request
		resolution.tools = variants.tools
		resolution.clientCalls = slices.ContainsFunc(request.Messages, func(message openaiprovider.OpenAIMessage) bool {
			return message.OpenAIChatAssistantMessage != nil && len(message.ToolCalls) > 0
		})
		resolution.providerState = variants.providerState.at(resolution.Provider, resolution.Deployment, resolution.Route)
		resolution.requestedTier = variants.tier
		resolution.retainVariant(variant, candidatePolicy.Config, plan.input)
		return resolution, nil
	}
	return plan.take(nil, AccountFailure)
}

// contradict reports whether a request sets one control under two of its names with different values. Agents that write
// the dialects of several providers at once send one value under both.
func contradict(one, other json.RawMessage) bool {
	return rawJSONValueSet(one) && rawJSONValueSet(other) && !bytes.Equal(bytes.TrimSpace(one), bytes.TrimSpace(other))
}

func resolveResponsesRequests(input RequestInput, route Route) (*ResolvedRequest, error) {
	plan, err := planInputRoutes(input, route)
	if err != nil {
		return nil, err
	}
	variants := plan.variants
	plan.resolve = func(selection routingSelection, candidatePolicy RequestPolicy) (*ResolvedRequest, error) {
		variant, err := variants.bodyFor(selection, candidatePolicy)
		if err != nil {
			return nil, err
		}
		candidateRaw := copyRawRequestData(variant.fields)
		request := *variant.responses
		if request.Reasoning != nil {
			reasoning := *request.Reasoning
			request.Reasoning = &reasoning
		}
		requestType := schemas.ResponsesRequest
		if request.IsStreamingRequested() {
			requestType = schemas.ResponsesStreamRequest
		}
		resolution, err := resolveOpenAIRequest(
			candidateRaw,
			route,
			requestType,
			&request.Model,
			&request.ResponsesParameters.ServiceTier,
			func() { applyResponsesAliases(candidateRaw, &request) },
			func() *int { return request.ResponsesParameters.MaxOutputTokens },
			&request,
			selection,
			variant.estimate,
		)
		// A bridged request takes Chat Completions' reasoning controls, which Translate applies
		// once the request's checks have passed.
		if err == nil && !resolution.Bridged() {
			if input.messages {
				err = resolution.carryMessageEfforts(&request)
			}
			if err == nil {
				err = normalizeResponsesReasoning(request.ResponsesParameters.Reasoning, input.messages, resolution.Deployment, resolution.outputTokenLimit)
			}
		}
		if err == nil && variants.updates != nil {
			err = variants.updates.place(resolution, &request, variant.stay)
		}
		if err != nil {
			return nil, err
		}
		request.ResponsesParameters.Reasoning = deploymentReasoning(request.ResponsesParameters.Reasoning, resolution.Deployment)
		request.ResponsesParameters.Include = resolution.includeEncryptedReasoning(request.ResponsesParameters.Include)
		resolution.responses, resolution.settingItems = &request, variants.settingItems
		resolution.keepClaudeToolVersions()
		resolution.tools = variants.tools
		resolution.clientCalls = slices.ContainsFunc(request.Input.OpenAIResponsesRequestInputArray, func(item schemas.ResponsesMessage) bool {
			return item.Type != nil && (*item.Type == schemas.ResponsesMessageTypeFunctionCall || *item.Type == schemas.ResponsesMessageTypeCustomToolCall)
		})
		resolution.providerState = variants.providerState.at(resolution.Provider, resolution.Deployment, resolution.Route)
		if container := resolution.providerState.claude.sent; container != nil {
			resolution.SetExtraParam(containerField, container)
		}
		resolution.requestedTier = variants.tier
		resolution.retainVariant(variant, candidatePolicy.Config, plan.input)
		return resolution, nil
	}
	return plan.take(nil, AccountFailure)
}

// ruledOut is a deployment that the request's own content rules out, with the error that says
// why. When the credentials reach only such deployments, that error is the request's, since
// the request needs changing rather than the credentials.
type ruledOut struct {
	selection routingSelection
	err       error
}

// Apply catalog-known parameter constraints before credential checks, redaction,
// typed message decoding or tokenization.
func filterRequestParameters(selections []routingSelection, raw map[string]json.RawMessage, route Route, messages bool, bridgeGap func() string, params *requestParams) ([]routingSelection, []ruledOut, error) {
	// logit_bias decides which tokens the reply holds, so only a deployment that applies it serves
	// the request. Others refuse it or answer without it.
	_, biased := raw["logit_bias"]
	// Core leaves an access program out for every provider but OpenAI, and no reply would say so.
	program := route == RouteResponses && selectsAccessProgram(raw["access_programs"])
	// A deployment that ran a prewarm without the field would bill for a reply that nobody asked for.
	prewarm := route == RouteResponses && prewarms(raw["prompt_cache_options"])
	// A Messages request holds nothing of OpenAI's.
	onlyOpenAI := sync.OnceValue(func() string {
		if messages || route != RouteResponses {
			return ""
		}
		return onlyOnOpenAIResponses(raw)
	})
	kept := selections[:0]
	var removed []ruledOut
	for _, selection := range selections {
		outputLimit, err := effectiveOutputTokenLimit(params.outputLimit, selection.deployment.MaxOutputTokens)
		if err == nil && params.reasoning != nil {
			_, err = params.reasoning(*selection.deployment, outputLimit)
		}
		if err == nil && biased && !selection.deployment.Sampling.LogitBias {
			err = selection.deployment.NoPlace("logit_bias")
		}
		openAIResponses := selection.deployment.speaksOpenAIResponses(selection.provider, route)
		if err == nil && program && !(openAIResponses && selection.provider == schemas.OpenAI) {
			err = selection.deployment.NoPlace("access_programs")
		}
		if err == nil && prewarm && !(openAIResponses && selection.deployment.Capabilities.ExplicitPromptCaching) {
			err = selection.deployment.NoPlace("prompt_cache_options.prewarm")
		}
		if err == nil && !openAIResponses && onlyOpenAI() != "" {
			err = selection.deployment.NoPlace(onlyOpenAI())
		}
		if err != nil {
			removed = append(removed, ruledOut{selection, err})
			continue
		}
		kept = append(kept, selection)
	}
	if len(kept) == 0 {
		return nil, removed, removed[0].err
	}
	// Small numeric/reasoning controls can remove every candidate without
	// traversing messages or schemas for broad feature selectors.
	selections = kept
	required, err := requestCapabilities(raw, route, sharedRequestCapabilities(selections))
	if err != nil {
		return nil, nil, err
	}
	// Every provider takes tool_choice none, so the request reaches a deployment whose model can break it when no
	// candidate's model keeps to it.
	required.ToolChoiceNone = required.ToolChoiceNone && slices.ContainsFunc(selections, func(selection routingSelection) bool {
		return selection.deployment.Capabilities.ToolChoiceNone
	})
	// What the interface of a deployment has no place for comes last, because every other refusal says what
	// the client can do instead.
	geminiGap := sync.OnceValues(func() (string, error) { return rawChatCompletionsGap(raw, true) })
	missingPlace := func(selection routingSelection) error {
		if !selection.deployment.bridges(route) {
			return nil
		}
		gap := bridgeGap()
		if gap != "" && route == RouteResponses && selection.deployment.runsGemini() {
			var err error
			if gap, err = geminiGap(); err != nil {
				return err
			}
		}
		if gap == "" {
			return nil
		}
		return selection.deployment.NoPlace(gap)
	}
	kept = selections[:0]
	limited := len(removed)
	for _, selection := range selections {
		err := capabilityRefusal(raw, messages, required, *selection.deployment)
		if err == nil {
			err = missingPlace(selection)
		}
		if err != nil {
			removed = append(removed, ruledOut{selection, err})
			continue
		}
		kept = append(kept, selection)
	}
	if len(kept) == 0 {
		return nil, removed, removed[limited].err
	}
	return kept, removed, nil
}

func resolveOpenAIRequest(
	rawData map[string]json.RawMessage,
	route Route,
	requestType schemas.RequestType,
	modelField *string,
	serviceTier **schemas.BifrostServiceTier,
	applyRequestAliases func(),
	requestedOutputLimit func() *int,
	extraParams requestWithSettableExtraParams,
	selection routingSelection,
	estimateTokens func(routingSelection) (int, error),
) (*ResolvedRequest, error) {
	provider := selection.provider
	deployment := *selection.deployment
	if deployment.snapshot == nil {
		return nil, ErrRouteUnavailable
	}
	if node, ok := deployment.snapshot.graph.Routes[deployment.RouteID]; !ok || !routeServes(node, route) {
		return nil, ErrRouteUnavailable
	}
	*modelField = deployment.Upstream.Model
	*serviceTier = upstreamServiceTier(provider, deployment)
	if applyRequestAliases != nil {
		applyRequestAliases()
	}
	outputTokenLimit, err := effectiveOutputTokenLimit(requestedOutputLimit(), deployment.MaxOutputTokens)
	if err != nil {
		return nil, err
	}

	filtered, err := filterRequestExtraParams(rawData, provider, route)
	if err != nil {
		return nil, err
	}
	if extraParams != nil {
		extraParams.SetExtraParams(filtered)
	}
	pricing := requestPricingContextForRaw(route, rawData)
	inputTokenEstimate, err := estimateTokens(selection)
	if err != nil {
		return nil, err
	}
	resolved := resolvedRequest(route, requestType, provider, *modelField, deployment, filtered, outputTokenLimit, inputTokenEstimate, pricing)
	resolved.CredentialIndex = selection.credential
	resolved.inputTokenEstimate = &inputTokenEstimate
	return resolved, nil
}

func resolvedRequest(
	route Route,
	requestType schemas.RequestType,
	provider schemas.ModelProvider,
	model string,
	deployment Deployment,
	extraParams map[string]any,
	outputTokenLimit int,
	inputTokenLimit int,
	pricing requestPricingContext,
) *ResolvedRequest {
	return &ResolvedRequest{
		Route:            route,
		RequestType:      requestType,
		Provider:         provider,
		Model:            model,
		Deployment:       deployment,
		inputTokenLimit:  inputTokenLimit,
		outputTokenLimit: outputTokenLimit,
		pricing:          pricing,
	}
}

func routeForInput(input RequestInput) (Route, bool, bool) {
	normalizedPath := strings.TrimSpace(input.Path)
	normalizedMethod := strings.ToUpper(strings.TrimSpace(input.Method))
	route, ok := routeByPath[normalizedPath]
	if !ok {
		return "", false, false
	}
	spec, ok := specForRoute(route)
	if !ok {
		return "", false, false
	}
	return route, true, strings.ToUpper(spec.Method) == normalizedMethod
}
