package stogas

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/azureauth"
	gatewaybilling "github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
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
	EndRequest(authorization *gatewaybilling.Authorization)
	FinalizeRequest(authorization *gatewaybilling.Authorization, event *gatewaybilling.RequestEvent) error
	StopAzureTarget(ctx context.Context, organizationID, bindingID, observed string) error
}

func PublicBillingErrorFor(err error) PublicBillingError {
	if errors.Is(err, context.DeadlineExceeded) {
		return PublicBillingError{504, "request_timeout", schemas.RequestTimedOut, "The request timed out."}
	}
	if sections := (*policy.SectionsError)(nil); errors.As(err, &sections) && sections.Scope != "" {
		return PublicBillingError{400, "invalid_request", "invalid_request_error", fmt.Sprintf("The %s policy is invalid: %s.", sections.Scope, sections)}
	}
	if errors.Is(err, policy.ErrInvalidConfig) {
		return PublicBillingError{400, "invalid_request", "invalid_request_error", "A saved policy of this API key is invalid. Check the policies and their encrypted values."}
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
		message = "Payment required"
	case 403:
		errorType = "permission_denied"
		message = "Permission denied"
	case 429:
		errorType = "rate_limit_error"
		message = "Rate limit exceeded"
	case 503:
		errorType = "service_unavailable"
		message = "The gateway is temporarily unavailable. Try again later."
	}

	code := errorType
	if requestError, ok := errors.AsType[*gatewaybilling.RequestError](err); ok {
		code, message = requestError.Code, requestError.Message
	} else if missing, ok := errors.AsType[*customerkey.MissingError](err); ok {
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
	defer func() {
		// Long inference streams retain only the selected dispatch credential.
		state.PreparedCredential.Clear()
		state.PreparedCredential = nil
	}()
	if state.StartedAt.IsZero() {
		state.StartedAt = time.Now()
	}
	if state.RawAPIKey == "" && state.Token == nil {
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
		Token:                    state.Token,
		RequestID:                requestID,
		ProviderKey:              hold.ProviderKey,
		ProductKey:               hold.ProductKey,
		EstimatedUpstreamCostUSD: hold.EstimatedUpstreamCostUSD,
		EstimatedInputCostUSD:    inputCostUSD,
		Unmeasured:               !state.Resolution.ShowsItsInput(),
		Usage:                    usage,
		Snapshot:                 keyConfig,
		Prepared:                 state.PreparedCredential,
		ActiveLimits:             state.Resolution.ActiveLimits(),
		Uncounted:                state.Uncounted,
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
	if ctx == nil || state.Authorization == nil {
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
		account := providerAccount{key: schemas.Key{Value: literalSecret(authorization.UpstreamByokSecret)}}
		var err error
		switch state.Resolution.Provider {
		case catalog.ProviderAWS, catalog.ProviderGoogleCloud:
			account, err = newCloudAccount(ctx, state, signIns)
		case schemas.Azure:
			account, err = newAzureAccount(authorization, state.Resolution, azureTokens)
		}
		if err != nil {
			return err
		}
		if account.signIn != nil {
			account.key.Value = literalSecret(signedByGateway)
		}
		account.key.ID = authorization.UpstreamByok
		setProviderAccount(ctx, account)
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

// EndState counts a request out of the concurrency limits. Nothing of it runs any more, and the end of its response
// leaves next. Its client can send another request as soon as it has that, before FinalizeState has settled this one.
func EndState(billing billingAuthorizer, state *State) {
	if state.Ended {
		return
	}
	state.Ended = true
	if state.Authorization != nil && !state.BillingFinalized {
		billing.EndRequest(state.Authorization)
	}
}

// FinalizeState settles a request that has ended, and returns whether its organization has paid for it.
func FinalizeState(ctx context.Context, billing billingAuthorizer, state *State) (paid bool) {
	defer FinalizeExportState(state)
	if billing == nil || state.Authorization == nil || state.BillingFinalized {
		return false
	}
	EndState(billing, state)
	state.BillingFinalized = true
	event := PrepareFinalState(state)
	if event == nil {
		return false
	}
	finalizeExportMetrics(state)
	// The last call ran on the bound pair, and a reply names what served it whatever became of the
	// request afterwards.
	if attempts := event.ProviderAttempts; len(attempts) > 0 {
		stopMismatchedAzureTarget(billing, state, string(attempts[len(attempts)-1].ProviderModel))
	}
	if err := billing.FinalizeRequest(state.Authorization, event); err != nil {
		reason, errorType := "finalization_failed", safeOperationalErrorType(err)
		if settlementErr, ok := errors.AsType[*gatewaybilling.SettlementError](err); ok {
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
		return false
	}
	return event.Paid()
}

// PrepareFinalState captures the upstream cost and request timing once. The same
// immutable values are used by the signed response proof and billing telemetry.
func PrepareFinalState(state *State) *gatewaybilling.RequestEvent {
	if state.Authorization == nil {
		return nil
	}
	if state.FinalEvent != nil {
		return state.FinalEvent
	}
	var cacheSavings, cacheWriteOverhead *string
	if err := priceReply(state); err != nil {
		markFinalPricingFailure(state, err)
	} else {
		cacheSavings = projectedUSD(state, "cache_read_savings", cacheReadSavingsUSD)
		cacheWriteOverhead = projectedUSD(state, "cache_write_overhead", cacheWriteOverheadUSD)
	}
	firstToken, firstAnswer, pacedEnd, pacing := state.clientGot()
	processed := state.processingMetrics()
	processed.Pacing = pacing
	input := gatewaybilling.EventInput{
		Arrival:               state.Arrival,
		UpstreamCostUSD:       state.UpstreamCostUSD,
		Authorization:         state.Authorization,
		ClientStoppedAt:       state.ClientStopped(),
		CatalogVersion:        state.Resolution.CatalogIdentity().Sequence,
		PolicyVersions:        state.PolicyVersions,
		ReportOnlyRules:       state.ReportOnlyRules,
		SkippedCandidates:     state.SkippedCandidates,
		Meters:                metersForState(state),
		Processing:            processed,
		ProviderAttempts:      state.providerAttemptInputs(),
		RateLimitWait:         state.RateLimitWait,
		FirstTokenAt:          firstToken,
		FirstAnswerAt:         firstAnswer,
		CacheReadSavingsUSD:   cacheSavings,
		CacheWriteOverheadUSD: cacheWriteOverhead,
		RequestType:           string(state.Resolution.RequestType),
		Interface:             state.Resolution.Interface(),
		RequestParams:         state.RequestParams,
		ToolCalls:             state.reply.loggedToolCalls(),
		AnsweredCallIDs:       state.answeredCallIDs,
		// After processingMetrics, which can classify the reply.
		ProcessingTimeOutsideCalls: state.processingTimeOutsideCalls(),
		ResponseReadyAt:            state.ResponseReadyAt,
		PacedEndAt:                 pacedEnd,
	}
	event, err := gatewaybilling.NewRequestEvent(input)
	if err != nil {
		markFinalPricingFailure(state, err)
		input.UpstreamCostUSD, input.Meters = state.UpstreamCostUSD, nil
		input.CacheReadSavingsUSD, input.CacheWriteOverheadUSD = nil, nil
		if event, err = gatewaybilling.NewRequestEvent(input); err != nil {
			return nil
		}
	}
	if state.ProcessingError != nil {
		event.GatewayError = gatewayError(state.ProcessingError)
		// A failure of the gateway's own can interrupt a provider's stream before its outcome is known.
		// The record keeps the provider's status, and claims no success.
		if count := len(event.ProviderAttempts); count > 0 && !state.repliedWhole() {
			if last := &event.ProviderAttempts[count-1]; last.Status == string(outcome.Success) {
				last.Status = string(outcome.Unknown)
			}
		}
	}
	state.FinalEvent = &event
	return state.FinalEvent
}

// priceReply calculates what the provider charges for the request, unless that is known already, and checks
// it against its meters.
func priceReply(state *State) error {
	if state.UpstreamCostUSD == "" {
		if err := state.Adapter.CalculateUpstreamCost(state); err != nil {
			return err
		}
	}
	return validateCanonicalMeterSummary(state.FinalMeters, effectivePricingForState(state), state.UpstreamCostUSD)
}

// projectedUSD is an amount that a record states beside its cost, and nil where it cannot be told.
func projectedUSD(state *State, name string, project func(*State) (*string, error)) *string {
	amount, err := project(state)
	if err != nil {
		writeOperationalLog(operationalLogEvent{
			ErrorType:  safeOperationalErrorType(err),
			Event:      name + "_projection_failed",
			ReasonCode: name + "_unavailable",
			RequestID:  state.Authorization.RequestID,
			Severity:   "warn",
		})
	}
	return amount
}

// gatewayError is a failure of the gateway's own as the record states it.
func gatewayError(failure *schemas.BifrostError) *gatewaybilling.EventError {
	status := 500
	if failure.StatusCode != nil && *failure.StatusCode >= 400 && *failure.StatusCode <= 599 {
		status = *failure.StatusCode
	}
	code := ""
	var by gatewaybilling.RefusedBy
	if field := failure.Error; field != nil {
		code = stringValue(field.Code)
		errors.As(field.Error, &by)
	}
	return &gatewaybilling.EventError{Code: gatewaybilling.NormalizeStogasErrorCode(code, status), Status: status, RefusedBy: by}
}

func markFinalPricingFailure(state *State, err error) {
	writeOperationalLog(operationalLogEvent{
		ErrorType:  safeOperationalErrorType(err),
		Event:      "billing_final_price_failed",
		ReasonCode: "price_calculation_failed",
		RequestID:  state.Authorization.RequestID,
		Severity:   "error",
	})
	state.ProcessingError = outcome.Raise(outcome.Internal("billing_price_invalid"))
	// Keep observed quantities in the request log when pricing cannot be used.
	state.observedUsage, _ = state.Signals.(*StandardSignals)
	state.Signals = nil
	state.FinalMeters = nil
	state.UpstreamCostUSD = gatewaybilling.ZeroChargeUSD
}

// metersForState is what the record counts of a request: the priced meters, and then the counts that have no
// price. A meter that has one keeps the quantity that was charged.
func metersForState(state *State) gatewaybilling.EventMeters {
	out := gatewaybilling.EventMeters{}
	for _, meter := range state.FinalMeters {
		key := meter.MeterKey
		if existing, ok := out[key]; ok {
			if existing.RateKey != nil && *existing.RateKey != meter.RateKey {
				key = meter.MeterKey + ":" + meter.RateKey
			}
		}
		out[key] = gatewaybilling.PricedMeter(meter.Quantity, meter.RateKey, meter.RateUSD, meter.AmountUSD)
	}
	count := func(key string, quantity int) {
		if quantity >= 0 {
			if _, priced := out[key]; !priced {
				out[key] = gatewaybilling.EventMeter{Quantity: strconv.Itoa(quantity)}
			}
		}
	}
	if estimate := state.Resolution.EstimatedInputTokens(); estimate > 0 {
		count(billing.MeterEstimatedInputTokens, estimate)
	}
	if held := state.Hold.ReservedTokens.Output; held > 0 {
		count(billing.MeterHeldOutputTokens, int(held))
	}
	if textBytes, known := state.Resolution.InputTextBytes(); known {
		count(billing.MeterInputTextBytes, textBytes)
		files := state.Resolution.InputFiles()
		count(billing.MeterInputFileCount, files.Count)
		count(billing.MeterInputFileURLCount, files.URLs)
		count(billing.MeterInputInlineFileBytes, files.InlineBytes)
	}
	state.countText(count)
	observed := state.observedUsage
	if observed == nil {
		observed, _ = state.Signals.(*StandardSignals)
	}
	if observed != nil {
		observed.count(count)
	}
	state.countCalls(count)
	return out
}

// countText counts the text of the reply, and what of it a client that stopped had received.
func (s *State) countText(count func(key string, quantity int)) {
	if s.text.observed {
		count(billing.MeterOutputTextBytes, s.text.output)
		if textBytes, known := s.text.reasoningBytes(s.Resolution); known {
			count(billing.MeterReasoningTextBytes, textBytes)
		}
	}
	if s.ClientStopped().IsZero() {
		return
	}
	// A client that received no text before it stopped received none of either kind.
	received := s.text.received()
	count(billing.MeterClientStopOutputTextBytes, received.output)
	if textBytes, known := received.reasoningBytes(s.Resolution); known || !received.observed {
		count(billing.MeterClientStopReasoningTextBytes, textBytes)
	}
}

// count counts the tokens that the provider reported.
func (s *StandardSignals) count(count func(key string, quantity int)) {
	if s.inputKnown {
		count(billing.MeterTotalInputTokens, s.Prompt)
	}
	if s.outputKnown {
		count(billing.MeterTotalOutputTokens, s.Completion)
	}
	if s.inputKnown && s.outputKnown {
		if total, ok := addTokenCounts(s.Prompt, s.Completion); ok {
			count(billing.MeterTotalTokens, total)
		}
	}
	writes := saturatingTokenTotal(s.CacheWrite, s.CacheWrite5m, s.CacheWrite1h, s.CacheWrite12h)
	parts := map[string]int{
		billing.MeterCachedInputTokens:        s.Cached,
		billing.MeterCacheWriteInputTokens:    s.CacheWrite,
		billing.MeterCacheWrite5mInputTokens:  s.CacheWrite5m,
		billing.MeterCacheWrite1hInputTokens:  s.CacheWrite1h,
		billing.MeterCacheWrite12hInputTokens: s.CacheWrite12h,
		billing.MeterTotalCacheWriteTokens:    writes,
	}
	for key, quantity := range parts {
		if quantity > 0 {
			count(key, quantity)
		}
	}
	// A provider that reports no split leaves reasoning unknown rather than 0.
	if s.reasoningKnown {
		count(billing.MeterReasoningTokens, s.Reasoning)
	}
	if ordinary := s.Prompt - s.Cached - writes; s.inputKnown {
		count(billing.MeterInputTokens, ordinary)
	}
	if output := s.Completion - s.Reasoning; s.outputKnown {
		count(billing.MeterOutputTokens, output)
	}
}

// countCalls counts the tool calls of the reply, and in a whole one what the gateway checked of them and of
// its structured output.
func (s *State) countCalls(count func(key string, quantity int)) {
	whole := s.BifrostError == nil && s.repliedWhole()
	if calls := s.reply.clientCalls(); calls > 0 || whole {
		count(billing.MeterClientToolCalls, calls)
	}
	if calls := s.reply.hostedCalls; calls > 0 || whole {
		count(billing.MeterHostedToolCalls, calls)
	}
	if !whole {
		return
	}
	checks := s.reply.check(s.Response)
	if checks.toolCalls > 0 {
		count(billing.MeterCheckedClientToolCalls, checks.toolCalls)
		count(billing.MeterInvalidClientToolCalls, checks.invalidToolCalls)
	}
	if checks.outputs > 0 {
		count(billing.MeterCheckedStructuredOutputs, checks.outputs)
		count(billing.MeterInvalidStructuredOutputs, checks.invalidOutputs)
	}
}
