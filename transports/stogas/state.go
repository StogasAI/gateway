package stogas

import (
	"math"
	"sync/atomic"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/processing"
	"github.com/maximhq/bifrost/transports/stogas/processing/exporter"
	"github.com/maximhq/bifrost/transports/stogas/processing/screening"
)

type contextKey string

const stateContextKey contextKey = "stogas.state"

// GatewayVersion is populated by release builds. Development builds remain
// explicit rather than pretending to be a published release.
var GatewayVersion = "dev"

// State is one request, from its arrival to its settlement: how it came in, the pair that serves it, the
// calls that it made and what became of their reply. One goroutine at a time owns it. Any goroutine may use
// Attempts, and may note or read that the client stopped and that the call reports its usage.
type State struct {
	billing.Arrival
	Pair
	OutputTimes
	Attempts ProviderAttempts

	RequestID       string
	RequestLifetime time.Duration
	RawAPIKey       string
	// Uncounted keeps the request out of the limits of requests (billing.HoldRequest).
	Uncounted bool
	// SentMetadata is the metadata that the client sent, before that of its policies.
	SentMetadata map[string]string
	// MetadataHeader holds the values of the request's metadata header, which body validation
	// reads with the body's metadata.
	MetadataHeader []string
	// Labels are Google Cloud's request labels, which only a customer's own Google Cloud account
	// receives.
	Labels map[string]string
	// answeredCallIDs are the IDs that the input's results name after the latest model turn.
	answeredCallIDs   []string
	ReportOnlyRules   []billing.ReportOnlyRule
	SkippedCandidates []billing.SkippedCandidate
	RateLimitWait     time.Duration
	// screening keeps what the screening services of every pair answered.
	screening *screening.Run

	// Response is the reply, or the latest chunk of its stream. BifrostError is the provider's failure and
	// ProcessingError the gateway's own, which never becomes evidence about the provider's outcome.
	Response        *schemas.BifrostResponse
	BifrostError    *schemas.BifrostError
	ProcessingError *schemas.BifrostError
	clientStoppedAt atomic.Pointer[time.Time]
	// ResponseReadyAt is when the gateway handed the whole response to the client's connection, or stopped
	// delivery because the client left or its deadline passed, and zero until then. The gateway's own time
	// ends there, before any wait for the client, and processingAtReady is what the processing of the content
	// had taken by then.
	ResponseReadyAt   time.Time
	processingAtReady time.Duration
	// text counts the reply's text, and classified is what the classifiers of the pair's policy read of it.
	text       textMeter
	classified replyClassification
	// Paced says when a paced stream sends the first token, the first answer and its end, which it accepts at the given
	// times, and is nil for any other stream.
	Paced func(token, answer, end time.Time) (tokenSent, answerSent, endSent time.Time)

	// Signals are the usage that the provider reported, and observedUsage the same once pricing it failed.
	Signals       Signals
	observedUsage *StandardSignals
	// runningUsage is set by MarkRunningUsage.
	runningUsage    atomic.Bool
	UpstreamCostUSD string
	FinalMeters     []catalog.MeterEstimate
	FinalEvent      *billing.RequestEvent
	// Ended is set by EndState, and BillingFinalized by FinalizeState.
	Ended, BillingFinalized bool
	// KeepMemory keeps the request's memory charge after the request ends,
	// until the returned function runs.
	KeepMemory func() (release func())
}

// Pair holds what belongs to one deployment and credential pair. A fallback
// binds the next pair as a whole; the request's own facts stay on State.
type Pair struct {
	Export             *exporter.Capture
	Resolution         *catalog.ResolvedRequest
	Adapter            Adapter
	Hold               HoldEstimate
	PreparedCredential *billing.PreparedCredential
	PolicyVersions     *billing.LoggedPolicyVersions
	Authorization      *billing.Authorization
	RequestParams      billing.RequestParams
	ProcessingMetrics  processing.Metrics
	Execution
	// promptCache is what the gateway asks this pair's provider to cache (gatewayPromptCache).
	promptCache string
	reply       *replyReader
}

// HeldTokens is what a hold reserves under token limits. Input includes cache reads and writes,
// and output includes reasoning, as the provider's count at settlement does.
type HeldTokens struct {
	Input  int64
	Output int64
}

func (h HeldTokens) plus(other HeldTokens) HeldTokens {
	return HeldTokens{Input: h.Input + other.Input, Output: h.Output + other.Output}
}

type HoldEstimate struct {
	EstimatedUpstreamCostUSD string
	ReservedTokens           HeldTokens
	ProductKey               string
	ProviderKey              string
	Meters                   []catalog.MeterEstimate
}

// NewState is the state of a request that resolution, its first pair, is about to serve.
func NewState(resolution *catalog.ResolvedRequest, rawAPIKey string) *State {
	return &State{
		Arrival:   billing.Arrival{GatewayVersion: GatewayVersion},
		Pair:      NewPair(resolution),
		Attempts:  ProviderAttempts{clock: resolution.ProcessingClock()},
		RawAPIKey: rawAPIKey,
	}
}

// NewPair is the pair that resolution chose, of which nothing is prepared yet.
func NewPair(resolution *catalog.ResolvedRequest) Pair {
	pair := Pair{Resolution: resolution, Adapter: adapterFor(resolution), reply: newReplyReader(resolution)}
	// The record takes the time of each step from the request's processing clock.
	if files := resolution.InputFiles(); files.Extracted > 0 {
		pair.ProcessingMetrics.TextExtraction = &processing.TextExtractionMetrics{FilesExtracted: uint32(min(files.Extracted, math.MaxUint32))}
	}
	if summary := resolution.StructuredPIIRedactionSummary(); summary != nil {
		pair.ProcessingMetrics.Redaction = &processing.RedactionMetrics{ItemsRedacted: summary.ItemsRedacted, ItemsFlagged: summary.ItemsFlagged}
	}
	if added := resolution.AddedInstructions(); added != "" {
		pair.ProcessingMetrics.Instructions = &processing.InstructionsMetrics{Bytes: uint32(min(len(added), math.MaxUint32))}
	}
	return pair
}

func SetState(ctx *schemas.BifrostContext, state *State) { ctx.SetValue(stateContextKey, state) }

// StateFrom returns the state of the request that ctx serves. A call that serves none, such as the check of a
// customer's credential, has no state.
func StateFrom(ctx *schemas.BifrostContext) (*State, bool) {
	state, ok := ctx.Value(stateContextKey).(*State)
	return state, ok
}

// ResponseError preserves an upstream failure when final Stogas processing also
// fails. Processing errors never become evidence about the provider's outcome.
func (s *State) ResponseError() *schemas.BifrostError {
	if s.BifrostError != nil {
		return s.BifrostError
	}
	return s.ProcessingError
}

// MarkClientStopped notes when the client stopped the request. The first call counts.
func (s *State) MarkClientStopped() {
	s.clientStoppedAt.CompareAndSwap(nil, new(time.Now()))
}

// ClientStopped returns when the client stopped the request, or the zero time when it did not.
func (s *State) ClientStopped() time.Time {
	if at := s.clientStoppedAt.Load(); at != nil {
		return *at
	}
	return time.Time{}
}

// MarkResponseReady notes when the gateway handed the whole response to the client's connection
// or stopped delivery. The first call counts.
func (s *State) MarkResponseReady() {
	if s.ResponseReadyAt.IsZero() {
		s.ResponseReadyAt, s.processingAtReady = time.Now(), s.Resolution.ProcessingClock().Total()
	}
}

// processingTimeOutsideCalls is what the processing of the content took outside calls: before the first provider
// call, and after the last one until the response was ready. Work that only the record needs, such as naming
// the language of a reply that broke off, comes after that and keeps no client waiting.
func (s *State) processingTimeOutsideCalls() time.Duration {
	took := s.processingAtReady
	if s.ResponseReadyAt.IsZero() {
		took = s.Resolution.ProcessingClock().Total()
	}
	return s.Attempts.processingTimeOutside(took)
}

// repliedWhole reports a reply that came to its end: one that is not streamed, or a stream that ended as its
// interface ends one.
func (s *State) repliedWhole() bool {
	_, streamed := billing.RequestShape(string(s.Resolution.RequestType))
	return s.Response != nil && (!streamed || s.reply.ended())
}
