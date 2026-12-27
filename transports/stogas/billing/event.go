package billing

import (
	"cmp"
	"crypto/sha512"
	"encoding/json"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/money"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
	"github.com/maximhq/bifrost/transports/stogas/plugins"
)

const (
	maxProviderNameBytes   = 64
	maxProviderReasonBytes = 128
	// Providers' IDs are UUIDs or prefixed random strings of up to about 60 characters, and
	// their model names are shorter still.
	maxProviderRequestIDBytes  = 128
	maxProviderResponseIDBytes = 256
	maxProviderModelBytes      = 128
	maxProviderLocationBytes   = 32
	// A provider's transport names at most this many attestation facts for a call, each with a
	// name and a value of at most these bytes that JSON writes as they are, so the largest record
	// keeps a known size.
	maxProviderAttestationFacts      = 3
	maxProviderAttestationNameBytes  = 24
	maxProviderAttestationValueBytes = 2 * sha512.Size
)

type EventInput struct {
	PolicyVersions        *LoggedPolicyVersions
	ReportOnlyRefusals    []ReportOnlyRefusal
	UpstreamCostUSD       string
	Authorization         *Authorization
	ClientStoppedAt       time.Time
	CatalogVersion        uint64
	Meters                EventMeters
	Plugins               plugins.Metrics
	ProviderAttempts      []ProviderAttemptInput
	RateLimitWait         time.Duration
	TTFTMS                *uint32
	TTFATMS               *uint32
	FirstOutputAt         time.Time
	CacheReadSavingsUSD   *string
	CacheWriteOverheadUSD *string
	NodeID                string
	GatewayVersion        string
	RequestType           string
	// Interface is the interface that the client called, where RequestType names another: a
	// Messages request runs as a Responses request.
	Interface        string
	RequestSettings  RequestSettings
	SessionID        string
	TraceID          string
	EncryptionKeyIDs []string
	// MissingEncryptionKeyIDs are the roots that the request did not send, each of which left a
	// credential or its policies out of the request's plan.
	MissingEncryptionKeyIDs []string
	Metadata                map[string]string
	AppTitle                string
	AppURL                  string
	AgentID                 string
	ParentAgentID           string
	AgentName               string
	Transport               string
	KeyExchange             string
	ClientCountry           string
	// Token is what the request carried in place of the key's secret, or nil.
	Token     *TokenCredential
	StartedAt time.Time
	ToolCalls []ToolCallInput
	// AnsweredCallIDs are the IDs that the input's results name after the latest model turn.
	AnsweredCallIDs []string
	// PluginTimeOutsideCalls is the time that plugins took before the first provider call and
	// after the last, and ResponseReadyAt when the response was ready for the client, or zero.
	// The gateway's own time leaves out both the plugins' time and any wait for the client.
	PluginTimeOutsideCalls time.Duration
	ResponseReadyAt        time.Time
}

type ProviderAttemptInput struct {
	Deployment               string
	CatalogChainHash         string
	ResolvedCatalogChainHash string
	Provider                 string
	Byok                     string
	AccountOptions           []string
	DroppedSettings          []string
	DroppedHistory           []string
	// Location is the place that the reply names, and Mismatch what the reply says of its execution
	// that differs from the deployment.
	Location string
	Mismatch []string
	// DataHandling is the JSON of the attempt's data handling in the catalog's form, or nil.
	DataHandling   json.RawMessage
	StartedAt      time.Time
	CompletedAt    time.Time
	OutputObserved bool
	// Refusal is set when the reply carries refusal content, which its finish reason need not
	// show.
	Refusal bool
	// ReservedCapacity is set when the reply says that the account's reserved capacity ran the
	// call (catalog.ReservedCapacity).
	ReservedCapacity bool
	Response         *schemas.BifrostResponse
	Error            *schemas.BifrostError
	Upstream         UpstreamRecord
}

// UpstreamRecord is what a provider said about one call, as far as it says it: the HTTP status of
// its answer, or 0 without one, the request ID that its support uses to find the call and the model
// that served it. Attestation holds what the gateway verified about the provider's machine before it
// sent the call there, as facts that the provider's transport names, because providers attest their
// machines in different ways and no set of fields fits them all. A provider whose machines the
// gateway does not attest has none.
type UpstreamRecord struct {
	Status      int
	RequestID   string
	Model       string
	Attestation map[string]string
}

func NewRequestEvent(input EventInput) (RequestEvent, error) {
	authorization := input.Authorization
	if authorization == nil {
		authorization = &Authorization{}
	}
	startedAt := input.StartedAt
	if startedAt.IsZero() {
		startedAt = time.Now()
	}
	// Keep monotonic clocks for elapsed time. Convert only persisted wall
	// timestamps to UTC; UTC() here would make NTP adjustments affect latency.
	finishedAt := time.Now()
	createdAt := startedAt
	if !authorization.CreatedAt.IsZero() {
		createdAt = authorization.CreatedAt
	}
	totalTimeMS := uint32Duration(finishedAt.Sub(startedAt))
	var clientStopMS *uint32
	if !input.ClientStoppedAt.IsZero() && !input.ClientStoppedAt.Before(startedAt) {
		value := uint32Duration(input.ClientStoppedAt.Sub(startedAt))
		if value > totalTimeMS {
			value = totalTimeMS
		}
		clientStopMS = &value
	}
	upstreamCostRaw := input.UpstreamCostUSD
	if upstreamCostRaw == "" {
		upstreamCostRaw = ZeroChargeUSD
	}
	upstreamCostUSD, err := ParseUSD(upstreamCostRaw)
	if err != nil {
		return RequestEvent{}, fmt.Errorf("invalid upstream cost: %w", err)
	}
	requestInterface, stream := requestShape(input.Interface, input.RequestType)
	pricing, err := ValidateMeters(input.Meters)
	if err != nil {
		return RequestEvent{}, err
	}
	cacheReadSavingsUSD, err := requestOptionalUSD(
		input.CacheReadSavingsUSD,
		"cache read savings",
	)
	if err != nil {
		return RequestEvent{}, err
	}
	cacheWriteOverheadUSD, err := requestOptionalUSD(
		input.CacheWriteOverheadUSD,
		"cache write overhead",
	)
	if err != nil {
		return RequestEvent{}, err
	}
	providerAttempts := requestProviderAttempts(input, startedAt, totalTimeMS)
	if len(providerAttempts) == 0 {
		// A request that reached no provider used nothing. Settlement rejects a
		// cost or meters without an attempt, including request-side counts.
		pricing = EventMeters{}
		upstreamCostUSD = new(money.USD)
	}
	billedCostUSD := calculateBilledCostUSD(authorization, upstreamCostUSD)
	stamp := RecordTime(createdAt)
	return RequestEvent{
		SchemaVersion:           RequestLogSchemaVersion,
		PolicyVersions:          input.PolicyVersions,
		ReportOnlyRefusals:      reportOnlyRefusals(input.ReportOnlyRefusals),
		RequestID:               authorization.RequestID,
		CreatedAt:               stamp,
		LastRequestAt:           stamp,
		RequestCount:            1,
		APIKeyID:                authorization.KeyID,
		MemberFolderID:          authorization.MemberFolderID,
		MemberID:                authorization.UserID,
		OrganizationID:          authorization.OrganizationID,
		Authentication:          input.Token.Authentication(),
		WorkloadIdentityID:      input.Token.workloadIdentity(),
		Interface:               requestInterface,
		Stream:                  stream,
		RequestSettings:         input.RequestSettings,
		SessionID:               input.SessionID,
		TraceID:                 input.TraceID,
		EncryptionKeyIDs:        encryptionKeyIDs(input.EncryptionKeyIDs),
		MissingEncryptionKeyIDs: encryptionKeyIDs(input.MissingEncryptionKeyIDs),
		Metadata:                requestMetadata(input.Metadata),
		AppTitle:                input.AppTitle,
		AppURL:                  input.AppURL,
		AgentID:                 input.AgentID,
		ParentAgentID:           input.ParentAgentID,
		AgentName:               input.AgentName,
		Transport:               input.Transport,
		KeyExchange:             input.KeyExchange,
		ClientCountry:           input.ClientCountry,
		ClientStopMS:            clientStopMS,
		CatalogVersion:          catalogVersion(input.CatalogVersion),
		ProviderAttempts:        providerAttempts,
		NodeID:                  strings.ToLower(strings.TrimSpace(input.NodeID)),
		Performance: RequestPerformance{
			TotalMS:         totalTimeMS,
			GatewayUS:       requestGatewayTime(input, startedAt, finishedAt),
			RateLimitWaitMS: requestRateLimitWait(input.RateLimitWait, providerAttempts, totalTimeMS),
			TTFCMS:          requestTTFC(input, stream, startedAt, providerAttempts),
			TTFTMS:          streamTime(input.TTFTMS, stream, totalTimeMS),
			TTFATMS:         streamTime(input.TTFATMS, stream, totalTimeMS),
			ToolCalls:       requestToolCalls(input.ToolCalls, startedAt, totalTimeMS),
			AnsweredCalls:   requestAnsweredCalls(input.AnsweredCallIDs),
		},
		Usage: RequestUsage{
			UpstreamCostUSD:       upstreamCostUSD.String(),
			BilledCostUSD:         billedCostUSD.String(),
			CacheReadSavingsUSD:   cacheReadSavingsUSD,
			CacheWriteOverheadUSD: cacheWriteOverheadUSD,
			Meters:                pricing,
		},
		Plugins:        input.Plugins,
		GatewayVersion: strings.TrimSpace(input.GatewayVersion),
	}, nil
}

// RecordTime writes a time as request records do, in UTC with milliseconds.
func RecordTime(at time.Time) string { return at.UTC().Format("2006-01-02T15:04:05.000Z") }

// requestMetadata keeps metadata an object in every record, including exports.
func requestMetadata(metadata map[string]string) map[string]string {
	if metadata == nil {
		return map[string]string{}
	}
	return metadata
}

func reportOnlyRefusals(refusals []ReportOnlyRefusal) []ReportOnlyRefusal {
	if refusals == nil {
		return []ReportOnlyRefusal{}
	}
	return refusals
}

// encryptionKeyIDs keeps a log's roots a list, which JSON writes as [] when
// the request has none.
func encryptionKeyIDs(ids []string) []string {
	if ids == nil {
		return []string{}
	}
	return ids
}

// requestTTFC places the provider's first output on the request clock, within the provider calls:
// the time to first chunk. A response that is not streamed arrives whole, when its last call ends,
// so only a stream records it.
func requestTTFC(input EventInput, stream bool, startedAt time.Time, attempts []ProviderAttempt) *uint32 {
	if !stream || input.FirstOutputAt.IsZero() || len(attempts) == 0 || input.FirstOutputAt.Before(input.ProviderAttempts[0].StartedAt) {
		return nil
	}
	last := attempts[len(attempts)-1]
	value := min(uint32Duration(input.FirstOutputAt.Sub(startedAt)), last.StartMS+last.LatencyMS)
	return &value
}

// streamTime is a time that the gateway measured until the client had a part of a stream, within
// the request. A response that is not streamed has none.
func streamTime(measured *uint32, stream bool, totalTimeMS uint32) *uint32 {
	if !stream || measured == nil {
		return nil
	}
	value := min(*measured, totalTimeMS)
	return &value
}

// requestGatewayTime is the gateway's own time: the time before the first provider call and after
// the last one until the response was ready for the client, without the platform request rate's
// wait and the time that plugins took there. The calls lie where the record places them.
func requestGatewayTime(input EventInput, startedAt, finishedAt time.Time) uint32 {
	total := max(finishedAt.Sub(startedAt), 0)
	span := total
	if ready := input.ResponseReadyAt; !ready.IsZero() {
		span = min(max(ready.Sub(startedAt), 0), total)
	}
	outside := span
	if attempts := input.ProviderAttempts; len(attempts) > 0 {
		at := func(reading time.Time) time.Duration { return min(max(reading.Sub(startedAt), 0), total) }
		first, start := at(attempts[0].StartedAt), time.Duration(0)
		for _, attempt := range attempts {
			start = max(at(attempt.StartedAt), start)
		}
		last := attempts[len(attempts)-1]
		end := start + min(max(last.CompletedAt.Sub(last.StartedAt), 0), total-start)
		outside = min(first, span) + max(span-end, 0)
	}
	return plugins.Microseconds(outside - max(input.RateLimitWait, 0) - max(input.PluginTimeOutsideCalls, 0))
}

// requestRateLimitWait ends by the start of the first provider call, which the wait held.
func requestRateLimitWait(wait time.Duration, attempts []ProviderAttempt, totalTimeMS uint32) uint32 {
	if len(attempts) > 0 {
		totalTimeMS = attempts[0].StartMS
	}
	return min(uint32Duration(wait), totalTimeMS)
}

func catalogVersion(value uint64) *uint64 {
	if value == 0 {
		return nil
	}
	return &value
}

func requestProviderAttempts(input EventInput, startedAt time.Time, totalTimeMS uint32) []ProviderAttempt {
	attempts := make([]ProviderAttempt, len(input.ProviderAttempts))
	// Calls follow each other, so a start never precedes the previous call's start.
	var previousStartMS uint32
	for index, observed := range input.ProviderAttempts {
		startMS := max(min(uint32Duration(observed.StartedAt.Sub(startedAt)), totalTimeMS), previousStartMS)
		previousStartMS = startMS
		attempts[index] = ProviderAttempt{
			Provider:                 NullableString(boundedTelemetryValue(observed.Provider, maxProviderNameBytes)),
			Deployment:               NullableString(observed.Deployment),
			CatalogChainHash:         NullableString(observed.CatalogChainHash),
			ResolvedCatalogChainHash: NullableString(changedCatalogResolution(observed.ResolvedCatalogChainHash, observed.CatalogChainHash)),
			Status:                   providerAttemptStatus(observed.Error, observed.Response, observed.Refusal),
			StatusCode:               answerStatus(observed.Upstream.Status),
			ErrorCode:                NullableString(outcome.Code(observed.Error)),
			StartMS:                  startMS,
			LatencyMS:                min(uint32Duration(observed.CompletedAt.Sub(observed.StartedAt)), totalTimeMS-startMS),
			OutputObserved:           observed.OutputObserved,
			ProviderRequestID:        NullableString(boundedTelemetryValue(observed.Upstream.RequestID, maxProviderRequestIDBytes)),
			ProviderResponseID:       NullableString(providerResponseID(observed.Response)),
			ProviderModel:            NullableString(boundedTelemetryValue(observed.Upstream.Model, maxProviderModelBytes)),
			ProviderLocation:         NullableString(boundedTelemetryValue(observed.Location, maxProviderLocationBytes)),
			ProviderMismatch:         append([]string{}, observed.Mismatch...),
			ProviderAttestation:      providerAttestation(observed.Upstream.Attestation),
			FinishReason:             NullableString(finishReason(observed.Response)),
			DroppedSettings:          append([]string{}, observed.DroppedSettings...),
			DroppedHistory:           append([]string{}, observed.DroppedHistory...),
			ReservedCapacity:         observed.ReservedCapacity,
			Byok:                     loggedCredentialID(observed.Byok),
			AccountOptions:           append([]string{}, observed.AccountOptions...),
			DataHandling:             observed.DataHandling,
		}
	}
	return attempts
}

func changedCatalogResolution(resolved, settled string) string {
	if resolved == settled {
		return ""
	}
	return resolved
}

// providerAttemptStatus is content_filter for a reply that stopped for a content filter and for
// one that carries a refusal, which OpenAI ends with an ordinary finish reason.
func providerAttemptStatus(failure *schemas.BifrostError, response *schemas.BifrostResponse, refusal bool) string {
	ended := outcome.Of(failure)
	if ended == outcome.Success && (refusal || providerResponseContentFiltered(response)) {
		ended = outcome.ContentFilter
	}
	return string(ended)
}

func providerResponseContentFiltered(response *schemas.BifrostResponse) bool {
	switch finishReason(response) {
	case "content_filter", "refusal":
		return true
	}
	var incomplete *schemas.ResponsesResponseIncompleteDetails
	switch {
	case response == nil:
		return false
	case response.ResponsesResponse != nil:
		incomplete = response.ResponsesResponse.IncompleteDetails
	case response.ResponsesStreamResponse != nil && response.ResponsesStreamResponse.Response != nil:
		incomplete = response.ResponsesStreamResponse.Response.IncompleteDetails
	}
	return incomplete != nil && incomplete.Reason == schemas.ResponsesResponseIncompleteReasonContentFilter
}

func requestOptionalUSD(raw *string, name string) (*string, error) {
	if raw == nil {
		return nil, nil
	}
	value, err := ParseUSD(*raw)
	if err != nil {
		return nil, fmt.Errorf("invalid %s: %w", name, err)
	}
	normalized := value.String()
	return &normalized, nil
}

func cloneUint32Pointer(value *uint32) *uint32 {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

// loggedCredentialID returns the customer's credential ID, or nil for ours.
func loggedCredentialID(upstreamByok string) *string {
	id := strings.TrimSpace(upstreamByok)
	if id == "" || id == ManagedUpstreamByok {
		return nil
	}
	return &id
}

func calculateBilledCostUSD(authorization *Authorization, upstreamCostUSD *money.USD) *money.USD {
	if loggedCredentialID(authorization.UpstreamByok) == nil {
		return new(money.USD).Set(upstreamCostUSD)
	}
	return new(money.USD).MulRatioCeil(upstreamCostUSD, big.NewInt(authorization.ByokFeeBPS), 10_000)
}

// RequestShape reads a client request type as the interface that route.acceptedInterfaces and
// policies spell, and whether the body asked for a stream. Only the Chat Completions and
// Responses paths reach inference, so a type that is not a Chat Completions one is a
// Responses one.
func RequestShape(requestType string) (string, bool) {
	switch schemas.RequestType(requestType) {
	case schemas.ChatCompletionRequest:
		return "chat_completions", false
	case schemas.ChatCompletionStreamRequest:
		return "chat_completions", true
	case schemas.ResponsesStreamRequest:
		return "responses", true
	}
	return "responses", false
}

// requestShape is RequestShape with the interface that the client called, where the input names
// one.
func requestShape(requestInterface, requestType string) (string, bool) {
	derived, stream := RequestShape(requestType)
	return cmp.Or(requestInterface, derived), stream
}

// answerStatus is the HTTP status of the provider's answer, or nil when it gave none.
func answerStatus(status int) *int {
	if status == 0 {
		return nil
	}
	return &status
}

func finishReason(resp *schemas.BifrostResponse) string {
	if resp == nil {
		return ""
	}
	choices := []schemas.BifrostResponseChoice{}
	if resp.ChatResponse != nil {
		choices = resp.ChatResponse.Choices
	} else if resp.TextCompletionResponse != nil {
		choices = resp.TextCompletionResponse.Choices
	}
	for _, choice := range choices {
		if choice.FinishReason != nil {
			return boundedTelemetryValue(*choice.FinishReason, maxProviderReasonBytes)
		}
	}
	responses := resp.ResponsesResponse
	if responses == nil && resp.ResponsesStreamResponse != nil {
		responses = resp.ResponsesStreamResponse.Response
	}
	switch {
	case responses == nil:
		return ""
	case responses.StopReason != nil:
		return boundedTelemetryValue(*responses.StopReason, maxProviderReasonBytes)
	case responses.IncompleteDetails != nil:
		// OpenAI's Responses API says why a response stopped early, such as max_output_tokens,
		// only in its incomplete details.
		return boundedTelemetryValue(responses.IncompleteDetails.Reason, maxProviderReasonBytes)
	}
	return ""
}

func providerResponseID(resp *schemas.BifrostResponse) string {
	if resp == nil {
		return ""
	}
	if resp.ChatResponse != nil {
		return boundedTelemetryValue(resp.ChatResponse.ID, maxProviderResponseIDBytes)
	}
	if resp.TextCompletionResponse != nil {
		return boundedTelemetryValue(resp.TextCompletionResponse.ID, maxProviderResponseIDBytes)
	}
	if resp.ResponsesResponse != nil && resp.ResponsesResponse.ID != nil {
		return boundedTelemetryValue(*resp.ResponsesResponse.ID, maxProviderResponseIDBytes)
	}
	if resp.ResponsesStreamResponse != nil && resp.ResponsesStreamResponse.Response != nil && resp.ResponsesStreamResponse.Response.ID != nil {
		return boundedTelemetryValue(*resp.ResponsesStreamResponse.Response.ID, maxProviderResponseIDBytes)
	}
	return ""
}

// Provider names, reasons and request IDs are short printable ASCII. Other
// values are dropped, which also keeps out NUL, which PostgreSQL JSON rejects.
// providerAttestation keeps the facts of a transport that fit the record: the first names in
// order, each with a value that a record can hold. A value is an identifier or a digest, so one
// with a quotation mark or a backslash is no fact.
func providerAttestation(facts map[string]string) map[string]string {
	var kept map[string]string
	for _, name := range slices.Sorted(maps.Keys(facts)) {
		value := boundedTelemetryValue(facts[name], maxProviderAttestationValueBytes)
		if value == "" || strings.ContainsAny(value, `"\`) || len(name) > maxProviderAttestationNameBytes || len(kept) == maxProviderAttestationFacts {
			continue
		}
		if kept == nil {
			kept = make(map[string]string, len(facts))
		}
		kept[name] = value
	}
	return kept
}

func boundedTelemetryValue(value string, maximum int) string {
	value = strings.TrimSpace(value)
	if len(value) > maximum {
		return ""
	}
	for i := range len(value) {
		if value[i] < 0x20 || value[i] > 0x7e {
			return ""
		}
	}
	return value
}

// PricedMeter records the quantity used in the charge, including a known free rate.
func PricedMeter(quantity, rateKey, rateUSD, usd string) EventMeter {
	return EventMeter{Quantity: quantity, RateKey: &rateKey, RateUSD: &rateUSD, USD: &usd}
}

// IsInformationalMeter identifies quantities that never carry prices.
func IsInformationalMeter(key string) bool {
	switch key {
	case MeterInputTextBytes, MeterInputFileCount, MeterInputFileURLCount, MeterInputInlineFileBytes, MeterOutputTextBytes, MeterReasoningTextBytes,
		MeterClientStopOutputTextBytes, MeterClientStopReasoningTextBytes, MeterEstimatedInputTokens, MeterHeldOutputTokens, MeterTotalInputTokens, MeterTotalOutputTokens, MeterTotalTokens, MeterTotalCacheWriteTokens, MeterHostedToolCalls, MeterClientToolCalls,
		MeterCheckedClientToolCalls, MeterInvalidClientToolCalls, MeterCheckedStructuredOutputs, MeterInvalidStructuredOutputs:
		return true
	default:
		return false
	}
}

func ValidateMeters(pricing EventMeters) (EventMeters, error) {
	if len(pricing) > MaxEventMeters {
		return nil, fmt.Errorf("more than %d meters", MaxEventMeters)
	}
	cloned := make(EventMeters, len(pricing))
	for key, meter := range pricing {
		if key == "" || strings.TrimSpace(key) != key {
			return nil, fmt.Errorf("invalid meter identity")
		}
		quantity, err := ParseNonnegativeInteger(meter.Quantity)
		if err != nil || !quantity.IsUint64() {
			return nil, fmt.Errorf("invalid meter quantity for %s", key)
		}
		if meter.RateKey == nil && meter.RateUSD == nil && meter.USD == nil {
			// A count without a price is not evidence of a free rate.
		} else {
			if IsInformationalMeter(key) {
				return nil, fmt.Errorf("informational meter cannot be priced: %s", key)
			}
			if meter.RateKey == nil || meter.RateUSD == nil || meter.USD == nil ||
				*meter.RateKey == "" || strings.TrimSpace(*meter.RateKey) != *meter.RateKey {
				return nil, fmt.Errorf("incomplete meter pricing for %s", key)
			}
			rate, rateErr := ParseUSD(*meter.RateUSD)
			amount, amountErr := ParseUSD(*meter.USD)
			if rateErr != nil || amountErr != nil ||
				(quantity.Sign() == 0 && amount.Sign() != 0) ||
				(quantity.Sign() > 0 && (rate.Sign() == 0) != (amount.Sign() == 0)) {
				return nil, fmt.Errorf("invalid meter amount for %s", key)
			}
		}
		cloned[key] = meter
	}
	return cloned, nil
}

func uint32Duration(value time.Duration) uint32 {
	if value <= 0 {
		return 0
	}
	return uint32FromInt64(value.Milliseconds())
}

func uint32FromInt64(value int64) uint32 {
	if value <= 0 {
		return 0
	}
	if value > int64(^uint32(0)) {
		return ^uint32(0)
	}
	return uint32(value)
}
