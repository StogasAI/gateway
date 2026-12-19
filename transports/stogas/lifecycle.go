package stogas

import (
	"context"
	"errors"
	"fmt"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"strconv"
	"time"

	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/azureauth"
	gatewaybilling "github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

type PublicBillingError struct {
	StatusCode int
	Code       string
	Type       string
	Message    string
}

type billingAuthorizer interface {
	Authorize(ctx context.Context, request gatewaybilling.HoldRequest) (*gatewaybilling.Authorization, error)
	FinalizeRequest(authorization *gatewaybilling.Authorization, event *gatewaybilling.RequestEvent) error
	StopAzureTarget(ctx context.Context, organizationID, bindingID, observed string) error
}

func PublicBillingErrorFor(err error) PublicBillingError {
	if errors.Is(err, context.DeadlineExceeded) {
		return PublicBillingError{504, "request_timeout", schemas.RequestTimedOut, "The request exceeded its time limit."}
	}
	if errors.Is(err, policy.ErrPolicyWorkLimit) {
		return PublicBillingError{400, "policy_work_limit_exceeded", "invalid_request_error", "A policy exceeded its expression work limit. Reduce the cost of its conditions, filters and sort expressions."}
	}
	if sections := (*policy.SectionsError)(nil); errors.As(err, &sections) && sections.Scope != "" {
		return PublicBillingError{400, "invalid_request", "invalid_request_error", fmt.Sprintf("The %s policy is invalid: %s.", sections.Scope, sections.Reason())}
	}
	if errors.Is(err, policy.ErrInvalidConfig) {
		return PublicBillingError{400, "invalid_request", "invalid_request_error", "The applicable policy configuration is invalid. Review the saved policies and encrypted plugin content."}
	}
	statusCode := gatewaybilling.ErrorStatus(err)
	errorType := "internal_error"
	message := "Internal server error"
	switch statusCode {
	case 400:
		errorType = "invalid_request_error"
		message = "Invalid request"
	case 401:
		errorType = "authentication_error"
		message = "Invalid API key"
	case 402:
		errorType = "billing_error"
		message = "Billing rejected the request"
	case 403:
		errorType = "permission_denied"
		message = "Permission denied"
	case 429:
		errorType = "rate_limit_error"
		message = "Rate limit exceeded"
	case 503:
		errorType = "service_unavailable"
		message = "The gateway is temporarily unavailable. Retry the request later."
	}

	code := errorType
	var requestError *gatewaybilling.RequestError
	var missing *customerkey.MissingError
	if errors.As(err, &requestError) {
		code, message = requestError.Code, requestError.Message
	} else if errors.As(err, &missing) {
		code, message = "encryption_key_required", missing.Error()
	} else if errors.Is(err, customerkey.ErrKey) {
		code, message = "encryption_key_required", customerkey.ErrKey.Error()
	} else if errors.Is(err, customerkey.ErrEnvelope) {
		code, message = "encrypted_content_invalid", customerkey.ErrEnvelope.Error()
	}
	return PublicBillingError{StatusCode: statusCode, Code: code, Type: errorType, Message: message}
}

// AuthorizeState places the hold for the bound pair. With a previous
// authorization, the database moves that request's hold to this pair. caller
// ends when the caller leaves; an authorization that still waits for its
// organization's statement then leaves the queue.
func AuthorizeState(ctx *schemas.BifrostContext, caller context.Context, billing billingAuthorizer, state *State, keyConfig *gatewaybilling.KeyConfigSnapshot, encryptionKeys customerkey.Keys, previous *gatewaybilling.Authorization) error {
	if billing == nil {
		return gatewaybilling.ErrGatewayUnavailable
	}
	if state == nil || state.Resolution == nil {
		return catalog.ErrUnsupportedRequest
	}
	defer func() {
		// Long inference streams retain only the selected dispatch credential.
		state.PreparedCredential.Clear()
		state.PreparedCredential = nil
	}()
	if state.StartedAt.IsZero() {
		state.StartedAt = time.Now()
	}
	state.RequestType = string(state.Resolution.RequestType)

	if state.RawAPIKey == "" && state.TokenCredential == nil {
		return gatewaybilling.ErrInvalidAPIKey
	}
	requestID, ok := ctx.Value(schemas.BifrostContextKeyRequestID).(string)
	if !ok || requestID == "" {
		return fmt.Errorf("missing request ID")
	}
	hold := state.Hold
	if hold.EstimatedUpstreamCostUSD == "" {
		var holdErr error
		hold, holdErr = baseHoldEstimate(state)
		if holdErr != nil {
			return holdErr
		}
		state.Hold = hold
	}

	textBytes, _ := state.Resolution.InputTextBytes()
	inputCostUSD, err := heldInputCostUSD(hold.Meters)
	if err != nil {
		return err
	}
	usage := gatewaybilling.UsageReservation{
		InputTokens: hold.ReservedTokens.Input, OutputTokens: hold.ReservedTokens.Output, InputTextBytes: int64(textBytes),
	}
	if state.Resolution.MayReason() {
		usage.ReasoningTokens = usage.OutputTokens
	}
	authorization, err := billing.Authorize(caller, gatewaybilling.HoldRequest{
		RawAPIKey:                state.RawAPIKey,
		Token:                    state.TokenCredential,
		RequestID:                requestID,
		ProviderKey:              hold.ProviderKey,
		ProductKey:               hold.ProductKey,
		EstimatedUpstreamCostUSD: hold.EstimatedUpstreamCostUSD,
		EstimatedInputCostUSD:    inputCostUSD,
		Usage:                    usage,
		Snapshot:                 keyConfig,
		Prepared:                 state.PreparedCredential,
		ActiveRules:              state.Resolution.ActivePolicyRules(),
		EncryptionKeys:           encryptionKeys,
		UpstreamTarget:           billingUpstreamTarget(state.Resolution),
		RequestLifetime:          state.RequestLifetime,
		Previous:                 previous,
		KeepMemory:               state.KeepMemory,
	})
	if authorization != nil {
		state.Authorization = authorization
	}
	return err
}

func billingUpstreamTarget(resolution *catalog.ResolvedRequest) *gatewaybilling.UpstreamTarget {
	if resolution == nil || resolution.Provider != schemas.Azure {
		return nil
	}
	upstream, dataHandling, places := resolution.Deployment.Upstream, resolution.Deployment.DataHandling, resolution.Deployment.Locations
	target := &gatewaybilling.UpstreamTarget{
		DeploymentType:      upstream.DeploymentType,
		Hosting:             resolution.Deployment.Hosting,
		Model:               upstream.Model,
		ModelFormat:         upstream.ModelFormat,
		ModelVersion:        upstream.ModelVersion,
		ProcessingLocations: places.Inside(dataHandling.ProcessingLocation, false),
	}
	// A catalog no-storage guarantee makes the account's placement inapplicable. Otherwise the
	// live binding must keep data within the place that routing read from the cached one, which
	// the policy accepted (catalog.ResolvedRequest.Deployment).
	if dataHandling.StorageLocation != "none" {
		target.StorageLocations = places.Inside(dataHandling.StorageLocation, true)
	}
	return target
}

type azureTokenSource interface {
	Token(context.Context, azureauth.Credential) (string, error)
}

// applyUpstreamCredentials installs the request-scoped provider credential and
// binds provider-owned target names before the provider body is serialized.
func applyUpstreamCredentials(
	ctx *schemas.BifrostContext,
	state *State,
	azureTokens azureTokenSource,
	signIns cloudSignIns,
) error {
	if ctx == nil || state == nil || state.Authorization == nil || state.Resolution == nil {
		return gatewaybilling.ErrByok
	}
	authorization := state.Authorization
	// Routing sends Stogas's own account only to deployments that the catalog serves with it.
	if authorization.UpstreamByok != gatewaybilling.ManagedUpstreamByok {
		if authorization.UpstreamByok == "" || authorization.UpstreamByokSecret == "" {
			return gatewaybilling.ErrByok
		}
		// Azure, AWS and Google Cloud secrets are JSON that their own parsers check.
		switch state.Resolution.Provider {
		case schemas.Azure, catalog.ProviderAWS, catalog.ProviderGoogleCloud:
		default:
			if !validUpstreamAPIKey(authorization.UpstreamByokSecret) {
				return gatewaybilling.ErrByok
			}
		}
		credentialID := authorization.UpstreamByok
		if credentialID == "" {
			return gatewaybilling.ErrByok
		}
		directKey := schemas.Key{
			ID:      credentialID,
			Name:    credentialID,
			Value:   literalSecret(authorization.UpstreamByokSecret),
			Models:  schemas.WhiteList{"*"},
			Weight:  1,
			Enabled: schemas.Ptr(true),
		}
		switch state.Resolution.Provider {
		case catalog.ProviderAWS, catalog.ProviderGoogleCloud:
			var err error
			if directKey, err = applyCloudRequest(ctx, state, signIns); err != nil {
				return err
			}
		case schemas.Azure:
			var err error
			var credential azureByokCredential
			directKey, credential, err = azureDirectKey(authorization, state.Resolution)
			if err != nil {
				return err
			}
			if err := state.Resolution.SetWireModel(directKey.Models[0]); err != nil {
				return gatewaybilling.ErrByok
			}
			// An API key travels in the key itself. Core's own sign-in keeps every
			// application for the life of the process, so the provider never
			// receives a client secret. It reads a token for each attempt from the
			// signer instead, where a rejected sign-in fails the attempt as the
			// provider's own 401 would.
			if credential.APIKey == "" {
				if azureTokens == nil {
					return gatewaybilling.ErrGatewayUnavailable
				}
				signIn := azureauth.Credential{
					TenantID:       credential.TenantID,
					ClientID:       credential.ClientID,
					Secret:         credential.ClientSecret,
					Scope:          azureDataScope,
					OrganizationID: authorization.OrganizationID,
				}
				ctx.SetValue(schemas.BifrostContextKeyRequestSigner, bearerSigner(func() (string, error) { return azureTokens.Token(ctx, signIn) }))
			}
		}
		ctx.SetValue(schemas.BifrostContextKeyDirectKey, directKey)
	}
	return nil
}

// literalSecret passes a credential to core exactly as given. Core's
// NewSecretVar reads "env." and "vault." values from the host, so a customer
// key such as "env.CHUTES_API_KEY" would otherwise send the gateway's own
// secret upstream.
func literalSecret(value string) schemas.SecretVar {
	return schemas.SecretVar{Val: value, SecretType: schemas.SecretTypePlainText}
}

// modelCapabilities overrides five of core's per-model defaults for every model.
//
// Speed: the catalog decides which deployments run at Fast, and the adapters send speed for no
// others. Core's own list of Fast models names them one by one and drops speed from a model it does
// not name, which would run a Fast deployment of a newer model at Standard.
//
// Fine-grained tool streaming: core opts Claude's tools into it by hosting and model name, and
// adds a beta header that no hosting needs. Claude checks that `tools` is unchanged before it
// accepts earlier reasoning, so a conversation must send the same tools on every hosting and in
// every request. The gateway sets the field itself on every Claude request (streamToolInput).
//
// Media in a tool result: the catalog decides which deployments read images and documents in a tool
// result, and routing refuses them for every other deployment. Core names the media of a Chat
// Completions tool message in text for every model, which would hide an image from Kimi on Bedrock,
// which reads it.
//
// A final assistant message: core drops it for every Gemini model, which changes what the reply
// holds, while Gemini 3.5 Flash and 3.1 Flash-Lite continue its text and Gemini 3.8 Flash and 3.5
// Flash-Lite refuse it (capture google-cloud/generate-content-trailing-model-turn). The provider
// decides, as for every other model.
//
// Custom tools: the catalog decides which deployments take them, routing sends a custom tool only
// to those, and their checks refuse a custom call for any other. Core would otherwise turn the
// custom tools of a model that it does not know into function tools, and so drop their grammars.
var modelCapabilities = schemas.ModelCapabilities{
	SupportsFastMode:             schemas.Ptr(true),
	SupportsEagerInputStreaming:  schemas.Ptr(false),
	SupportsMultimodalToolOutput: schemas.Ptr(true),
	SupportsAssistantPrefill:     schemas.Ptr(true),
	SupportsCustomTools:          schemas.Ptr(true),
}

// laterSystemCapabilities also keeps a system message in place after the conversation starts, for
// the Claude models that take one (keepsLaterSystemMessages). Core's own list gives AWS, Google
// Cloud and Azure fewer of those models than Anthropic documents, and turns the message into user
// text on the others.
var laterSystemCapabilities = func() schemas.ModelCapabilities {
	capabilities := modelCapabilities
	capabilities.SupportsNativeMidConversationSystem = schemas.Ptr(true)
	return capabilities
}()

// resolveModelCapabilities also tells core that Meta's models reason, at their efforts. Core
// judges a model on OpenAI's format by OpenAI's model names, so it would take them for models that
// do not reason, leave their encrypted reasoning out of the next turn and move their efforts to
// OpenAI's, minimal to low and max to xhigh. Core reads the record while the gateway builds the
// body (PrepareProviderRequest), by the route's own provider and the catalog's model ID.
func resolveModelCapabilities(provider schemas.ModelProvider, model string) *schemas.ModelCapabilities {
	if provider == catalog.CoreProviderGoogleCloudMetaResponses {
		if efforts, ok := catalog.RouteReasoningEfforts(string(provider), model); ok {
			capabilities := modelCapabilities
			capabilities.SupportsReasoning = schemas.Ptr(true)
			capabilities.ReasoningEffortLevels = efforts
			return &capabilities
		}
	}
	if anthropicprovider.DefaultSupportsMidConversationSystem(schemas.Anthropic, model) {
		return &laterSystemCapabilities
	}
	return &modelCapabilities
}

func init() {
	// Every upstream credential comes from the request's binding. Core must
	// never fall back to an AWS, Google or Azure identity the machine holds.
	schemas.UseHostCloudCredentials = false
	schemas.SetCapabilityResolver(resolveModelCapabilities)
}

func FinalizeState(ctx context.Context, billing billingAuthorizer, state *State) {
	defer FinalizeExportState(state)
	if billing == nil || state == nil || state.Authorization == nil || state.BillingFinalized {
		return
	}
	state.BillingFinalized = true
	event := PrepareFinalState(state)
	if event == nil {
		return
	}
	finalizeExportMetrics(state)
	// The last call ran on the bound pair, and a reply names what served it whatever became of the
	// request afterwards.
	if attempts := event.ProviderAttempts; len(attempts) > 0 {
		stopMismatchedAzureTarget(billing, state, string(attempts[len(attempts)-1].ProviderModel))
	}
	if err := billing.FinalizeRequest(state.Authorization, event); err != nil {
		reason, errorType := "finalization_failed", safeOperationalErrorType(err)
		var settlementErr *gatewaybilling.SettlementError
		if errors.As(err, &settlementErr) {
			reason = settlementErr.Reason
			if settlementErr.SQLState != "" {
				errorType = settlementErr.SQLState
			}
		}
		writeOperationalLog(operationalLogEvent{
			ErrorType:  errorType,
			Event:      "billing_settlement_failed",
			ReasonCode: reason,
			RequestID:  state.Authorization.RequestID,
			Severity:   "error",
		})
	}
}

// PrepareFinalState captures the upstream cost and request timing once. The same
// immutable values are used by the signed response proof and billing telemetry.
func PrepareFinalState(state *State) *gatewaybilling.RequestEvent {
	if state == nil || state.Authorization == nil {
		return nil
	}
	if state.FinalEvent != nil {
		return state.FinalEvent
	}
	pricingFailed := false
	if state.UpstreamCostUSD == "" {
		adapter := state.Adapter
		if adapter == nil {
			adapter = DefaultAdapter{}
		}
		if err := adapter.CalculateUpstreamCost(state); err != nil {
			markFinalPricingFailure(state, err)
			pricingFailed = true
		}
	}
	if !pricingFailed {
		if err := validateCanonicalMeterSummary(
			state.FinalMeters,
			effectivePricingForState(state),
			state.UpstreamCostUSD,
		); err != nil {
			markFinalPricingFailure(state, err)
			pricingFailed = true
		}
	}
	var cacheSavings *string
	var cacheWriteOverhead *string
	if !pricingFailed {
		var cacheSavingsErr error
		cacheSavings, cacheSavingsErr = cacheReadSavingsUSD(state)
		if cacheSavingsErr != nil {
			writeOperationalLog(operationalLogEvent{
				ErrorType:  safeOperationalErrorType(cacheSavingsErr),
				Event:      "cache_read_savings_projection_failed",
				ReasonCode: "cache_read_savings_unavailable",
				RequestID:  state.Authorization.RequestID,
				Severity:   "warn",
			})
		}
		var cacheWriteOverheadErr error
		cacheWriteOverhead, cacheWriteOverheadErr = cacheWriteOverheadUSD(state)
		if cacheWriteOverheadErr != nil {
			writeOperationalLog(operationalLogEvent{
				ErrorType:  safeOperationalErrorType(cacheWriteOverheadErr),
				Event:      "cache_write_overhead_projection_failed",
				ReasonCode: "cache_write_overhead_unavailable",
				RequestID:  state.Authorization.RequestID,
				Severity:   "warn",
			})
		}
	}
	catalogIdentity := state.Resolution.CatalogIdentity()
	clientStoppedAt := state.ClientStopped()
	event, err := gatewaybilling.NewRequestEvent(gatewaybilling.EventInput{
		UpstreamCostUSD:         state.UpstreamCostUSD,
		Authorization:           state.Authorization,
		ClientStoppedAt:         clientStoppedAt,
		CatalogVersion:          catalogIdentity.Sequence,
		PolicyVersions:          state.PolicyVersions,
		ReportOnlyRefusals:      state.ReportOnlyRefusals,
		Meters:                  metersForState(state),
		Plugins:                 state.pluginMetrics(),
		ProviderAttempts:        state.providerAttemptInputs(),
		RateLimitWait:           state.RateLimitWait,
		TTFTMS:                  state.TTFTMS,
		TTFATMS:                 state.TTFATMS,
		FirstOutputAt:           state.FirstOutputAt,
		CacheReadSavingsUSD:     cacheSavings,
		CacheWriteOverheadUSD:   cacheWriteOverhead,
		NodeID:                  state.NodeID,
		GatewayVersion:          state.GatewayVersion,
		RequestType:             state.RequestType,
		Interface:               state.Resolution.Interface(),
		RequestSettings:         state.RequestSettings,
		SessionID:               state.SessionID,
		TraceID:                 state.TraceID,
		EncryptionKeyIDs:        state.EncryptionKeyIDs,
		MissingEncryptionKeyIDs: state.MissingEncryptionKeyIDs,
		Metadata:                state.Metadata,
		AppTitle:                state.App.Title,
		AppURL:                  state.App.URL,
		AgentID:                 state.Agent.ID,
		ParentAgentID:           state.Agent.ParentID,
		AgentName:               state.Agent.Name,
		Transport:               state.Transport,
		KeyExchange:             state.KeyExchange,
		ClientCountry:           state.ClientCountry,
		Token:                   state.TokenCredential,
		StartedAt:               state.StartedAt,
		ToolCalls:               state.loggedToolCalls(),
		AnsweredCallIDs:         state.answeredCallIDs,
		PluginTimeOutsideCalls:  state.pluginTimeOutsideCalls(),
		ResponseReadyAt:         state.ResponseReadyAt,
	})
	if err != nil {
		markFinalPricingFailure(state, err)
		pricingFailed = true
		event, err = gatewaybilling.NewRequestEvent(gatewaybilling.EventInput{
			UpstreamCostUSD:         gatewaybilling.ZeroChargeUSD,
			Authorization:           state.Authorization,
			ClientStoppedAt:         clientStoppedAt,
			CatalogVersion:          catalogIdentity.Sequence,
			PolicyVersions:          state.PolicyVersions,
			ReportOnlyRefusals:      state.ReportOnlyRefusals,
			ProviderAttempts:        state.providerAttemptInputs(),
			Plugins:                 state.pluginMetrics(),
			RateLimitWait:           state.RateLimitWait,
			TTFTMS:                  state.TTFTMS,
			TTFATMS:                 state.TTFATMS,
			FirstOutputAt:           state.FirstOutputAt,
			NodeID:                  state.NodeID,
			GatewayVersion:          state.GatewayVersion,
			RequestType:             state.RequestType,
			Interface:               state.Resolution.Interface(),
			RequestSettings:         state.RequestSettings,
			SessionID:               state.SessionID,
			TraceID:                 state.TraceID,
			EncryptionKeyIDs:        state.EncryptionKeyIDs,
			MissingEncryptionKeyIDs: state.MissingEncryptionKeyIDs,
			Metadata:                state.Metadata,
			AppTitle:                state.App.Title,
			AppURL:                  state.App.URL,
			AgentID:                 state.Agent.ID,
			ParentAgentID:           state.Agent.ParentID,
			AgentName:               state.Agent.Name,
			Transport:               state.Transport,
			KeyExchange:             state.KeyExchange,
			ClientCountry:           state.ClientCountry,
			Token:                   state.TokenCredential,
			StartedAt:               state.StartedAt,
			ToolCalls:               state.loggedToolCalls(),
			AnsweredCallIDs:         state.answeredCallIDs,
			PluginTimeOutsideCalls:  state.pluginTimeOutsideCalls(),
			ResponseReadyAt:         state.ResponseReadyAt,
		})
		if err != nil {
			return nil
		}
	}
	if state.ProcessingError != nil {
		status := 500
		if state.ProcessingError.StatusCode != nil && *state.ProcessingError.StatusCode >= 400 && *state.ProcessingError.StatusCode <= 599 {
			status = *state.ProcessingError.StatusCode
		}
		code := ""
		if state.ProcessingError.Error != nil && state.ProcessingError.Error.Code != nil {
			code = *state.ProcessingError.Error.Code
		}
		event.GatewayError = &gatewaybilling.EventError{Code: gatewaybilling.NormalizeStogasErrorCode(code, status), Status: status, RefusedLimit: state.RefusedLimit}
	}
	// A local failure can interrupt a provider stream before its outcome is
	// known. Keep completed provider results; do not invent success or HTTP 500.
	if state.ProcessingError != nil && len(event.ProviderAttempts) > 0 {
		streaming := state.RequestType == string(schemas.ChatCompletionStreamRequest) || state.RequestType == string(schemas.ResponsesStreamRequest)
		completed := state.Response != nil && (!streaming || state.chatStreamFinished || state.responsesStreamEnded)
		last := &event.ProviderAttempts[len(event.ProviderAttempts)-1]
		if !completed && last.Status == "success" {
			last.Status, last.StatusCode = "unknown", nil
		}
	}
	state.FinalEvent = &event
	return state.FinalEvent
}

func markFinalPricingFailure(state *State, err error) {
	writeOperationalLog(operationalLogEvent{
		ErrorType:  safeOperationalErrorType(err),
		Event:      "billing_final_price_failed",
		ReasonCode: "price_calculation_failed",
		RequestID:  state.Authorization.RequestID,
		Severity:   "error",
	})
	statusCode := 500
	errorType := "internal_error"
	code := "billing_price_invalid"
	allowFallbacks := false
	state.ProcessingError = &schemas.BifrostError{
		IsBifrostError: true,
		StatusCode:     &statusCode,
		Type:           &errorType,
		AllowFallbacks: &allowFallbacks,
		Error: &schemas.ErrorField{
			Type:    &errorType,
			Code:    &code,
			Message: "Internal server error",
		},
	}
	// Keep observed quantities in the request log when pricing cannot be used.
	state.observedUsage, _ = state.Signals.(*StandardSignals)
	state.Signals = nil
	state.FinalMeters = nil
	state.UpstreamCostUSD = gatewaybilling.ZeroChargeUSD
}

func metersForState(state *State) gatewaybilling.EventMeters {
	out := gatewaybilling.EventMeters{}
	if state == nil {
		return out
	}
	for _, meter := range state.FinalMeters {
		key := meter.MeterKey
		if existing, ok := out[key]; ok {
			if existing.RateKey != nil && *existing.RateKey != meter.RateKey {
				key = meter.MeterKey + ":" + meter.RateKey
			}
		}
		out[key] = gatewaybilling.PricedMeter(meter.Quantity, meter.RateKey, meter.RateUSD, meter.AmountUSD)
	}
	observed := state.observedUsage
	if observed == nil {
		observed, _ = state.Signals.(*StandardSignals)
	}
	addCount := func(key string, quantity int) {
		if quantity >= 0 {
			if _, priced := out[key]; !priced {
				out[key] = gatewaybilling.EventMeter{Quantity: strconv.Itoa(quantity)}
			}
		}
	}
	if estimate, known := state.Resolution.EstimatedInputTokens(); known {
		addCount(billing.MeterEstimatedInputTokens, estimate)
	}
	if held := state.Hold.ReservedTokens.Output; held > 0 {
		addCount(billing.MeterHeldOutputTokens, int(held))
	}
	if textBytes, known := state.Resolution.InputTextBytes(); known {
		addCount(billing.MeterInputTextBytes, textBytes)
		files := state.Resolution.InputFiles()
		addCount(billing.MeterInputFileCount, files.Count)
		addCount(billing.MeterInputFileURLCount, files.URLs)
		addCount(billing.MeterInputInlineFileBytes, files.InlineBytes)
	}
	if state.textMaterialObserved {
		addCount(billing.MeterOutputTextBytes, state.textMaterial.output)
	}
	if textBytes, known := state.reasoningTextBytes(); known {
		addCount(billing.MeterReasoningTextBytes, textBytes)
	}
	if !state.ClientStopped().IsZero() {
		// A client that received no text before it stopped received none of either kind.
		material, observed := state.clientStopTextMaterial()
		addCount(billing.MeterClientStopOutputTextBytes, material.output)
		if textBytes, known := state.reasoningBytes(material, true); known || !observed {
			addCount(billing.MeterClientStopReasoningTextBytes, textBytes)
		}
	}
	if observed != nil {
		if observed.inputKnown {
			addCount(billing.MeterTotalInputTokens, observed.Prompt)
		}
		if observed.outputKnown {
			addCount(billing.MeterTotalOutputTokens, observed.Completion)
		}
		if observed.inputKnown && observed.outputKnown {
			if total, ok := addTokenCounts(observed.Prompt, observed.Completion); ok {
				addCount(billing.MeterTotalTokens, total)
			}
		}
		writes := saturatingTokenTotal(observed.CacheWrite, observed.CacheWrite5m, observed.CacheWrite1h, observed.CacheWrite12h)
		parts := map[string]int{
			billing.MeterCachedInputTokens:        observed.Cached,
			billing.MeterCacheWriteInputTokens:    observed.CacheWrite,
			billing.MeterCacheWrite5mInputTokens:  observed.CacheWrite5m,
			billing.MeterCacheWrite1hInputTokens:  observed.CacheWrite1h,
			billing.MeterCacheWrite12hInputTokens: observed.CacheWrite12h,
			billing.MeterTotalCacheWriteTokens:    writes,
		}
		for key, quantity := range parts {
			if quantity > 0 {
				addCount(key, quantity)
			}
		}
		// A provider that reports no split leaves reasoning unknown rather than 0.
		if observed.reasoningKnown {
			addCount(billing.MeterReasoningTokens, observed.Reasoning)
		}
		ordinary := observed.Prompt - observed.Cached - writes
		if ordinary >= 0 && observed.inputKnown {
			addCount(billing.MeterInputTokens, ordinary)
		}
		output := observed.Completion - observed.Reasoning
		if output >= 0 && observed.outputKnown {
			addCount(billing.MeterOutputTokens, output)
		}
	}
	// Both response validators retain one identity per observed call. Terminal
	// snapshots and stream updates reuse that identity; input results never enter it.
	clientCalls := state.responsesClientCalls + len(state.chatToolCalls)
	hostedCalls := state.responsesToolCalls - state.responsesClientCalls
	completedOutput := state.Response != nil && state.BifrostError == nil &&
		(state.RequestType == string(schemas.ChatCompletionRequest) || state.RequestType == string(schemas.ResponsesRequest) || state.chatStreamFinished || state.responsesStreamEnded)
	if clientCalls > 0 || completedOutput {
		addCount(billing.MeterClientToolCalls, clientCalls)
	}
	if hostedCalls > 0 || completedOutput {
		addCount(billing.MeterHostedToolCalls, hostedCalls)
	}
	if completedOutput {
		checks := state.checkOutputs()
		if checks.toolCalls > 0 {
			addCount(billing.MeterCheckedClientToolCalls, checks.toolCalls)
			addCount(billing.MeterInvalidClientToolCalls, checks.invalidToolCalls)
		}
		if checks.outputs > 0 {
			addCount(billing.MeterCheckedStructuredOutputs, checks.outputs)
			addCount(billing.MeterInvalidStructuredOutputs, checks.invalidOutputs)
		}
	}

	return out
}
