package stogas

import (
	"bytes"
	"encoding/json"
	"math"
	"sync"
	"sync/atomic"
	"time"

	bedrockprovider "github.com/maximhq/bifrost/core/providers/bedrock"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/plugins"
	"github.com/maximhq/bifrost/transports/stogas/plugins/exporter"
	"github.com/maximhq/bifrost/transports/stogas/plugins/screening"
)

type contextKey string

const stateContextKey contextKey = "stogas.state"

// GatewayVersion is populated by release builds. Development builds remain
// explicit rather than pretending to be a published release.
var GatewayVersion = "dev"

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
	RequestSettings    billing.RequestSettings
	PluginMetrics      plugins.Metrics
	// promptCache is what the gateway asks this pair's provider to cache (gatewayPromptCache).
	promptCache string
	// providerPaddingBytes is what padding added to the body of this pair's newest call.
	providerPaddingBytes uint32
}

type State struct {
	Pair
	// responsePaddingBytes is what padding added to the reply that the gateway sent, and
	// firstTokenDelay how long a padding interval held the stream's first token, which ttftAt
	// marks when the gateway passed it on.
	responsePaddingBytes uint32
	firstTokenDelay      *uint32
	ttftAt               time.Time
	observedUsage        *StandardSignals
	// screening keeps what the screening services of every pair answered.
	screening        *screening.Run
	Signals          Signals
	RawAPIKey        string
	APIKeyClaims     *billing.APIKeyClaims
	TokenCredential  *billing.TokenCredential
	BillingFinalized bool
	RequestLifetime  time.Duration
	// KeepMemory keeps the request's memory charge after the request ends,
	// until the returned function runs.
	KeepMemory  func() (release func())
	RequestID   string
	StartedAt   time.Time
	RequestType string
	SessionID   string
	// Trace is the caller's trace context.
	Trace TraceContext
	// EncryptionKeyIDs are the roots the request needs, sorted: those of
	// every pair it may try.
	EncryptionKeyIDs []string
	// MissingEncryptionKeyIDs are the roots that the request did not send,
	// sorted, each of which left a pair out of its plan.
	MissingEncryptionKeyIDs []string
	// MetadataHeader holds the values of the request's metadata header, which body validation
	// reads with the body's metadata.
	MetadataHeader []string
	Metadata       map[string]string
	// Labels are Google Cloud's request labels, which only a customer's own Google Cloud account
	// receives.
	Labels                 map[string]string
	App                    App
	Agent                  Agent
	Transport              string
	KeyExchange            string
	ClientCountry          string // as records name it (policy.Client.RecordedCountry)
	ReportOnlyRefusals     []billing.ReportOnlyRefusal
	Response               *schemas.BifrostResponse
	BifrostError           *schemas.BifrostError
	ProcessingError        *schemas.BifrostError
	RefusedLimit           billing.RefusedLimit // the policy limit behind ProcessingError, if one refused the request
	FinalEvent             *billing.RequestEvent
	UpstreamCostUSD        string
	FinalMeters            []catalog.MeterEstimate
	ProviderCompletedAt    time.Time
	RateLimitWait          time.Duration
	TTFTMS                 *uint32
	TTFATMS                *uint32
	FirstOutputAt          time.Time
	LastOutputAt           time.Time
	ProviderOutputObserved bool
	unsentOutput           outputKind // of chunks without an event (ObserveStreamOutput)
	ClientStoppedAt        time.Time
	clientStateMu          sync.RWMutex
	runningUsage           atomic.Bool
	GatewayVersion         string
	NodeID                 string
	ActualTier             string
	// ReservedCapacity is set when the reply says that the account's reserved capacity ran the
	// call (catalog.ReservedCapacity).
	ReservedCapacity        bool
	ActualModel             string
	providerStreamBytes     int
	chatStreamObserved      bool
	chatStreamRoleSeen      bool
	chatStreamFinished      bool
	chatStreamUsageEnded    bool
	responsesStreamSeen     bool
	responsesStreamEnded    bool
	responsesInProgressSeen bool
	responsesOutputStarted  bool
	responsesNextSequence   int
	chatToolCalls           map[uint16]providerChatToolCall
	chatToolCallIDs         map[string]uint16
	// streamToolCall is the index of the one tool call that a stream delivers, once the stream
	// starts it, to a client that asked for at most one (keepFirstStreamedToolCall).
	streamToolCall *uint16
	// droppedToolCalls is set once the gateway leaves out a later tool call of a reply to such a client.
	droppedToolCalls       bool
	providerToolSet        *providerToolSet
	responsesToolCallIDs   map[string]string
	responsesToolCalls     int
	responsesDeclaredCalls int
	responsesHostedCalls   int
	responsesClientCalls   int
	responsesItems         map[int]providerResponsesItem
	textMaterial           textMaterial
	textMaterialObserved   bool
	reply                  replyClassification
	responsesTextMaterial  map[int]textMaterial
	// clientStopText is the text material when the first text after a client stopped arrived,
	// which is what the client had received; clientStopTextTaken is set once it is kept.
	clientStopText         textMaterial
	clientStopTextObserved bool
	clientStopTextTaken    bool
	// ResponseReadyAt is when the gateway handed the whole response to the client's connection,
	// or stopped delivery because the client left or its deadline passed, and zero until then.
	// The gateway's own time ends there, before any wait for the client.
	ResponseReadyAt time.Time

	// toolCalls are the response's first tool calls in output order, for the request log, and
	// toolCallPositions find a Responses item's call among them. answeredCallIDs are the IDs
	// that the input's results name after the latest model turn.
	toolCalls         []observedToolCall
	toolCallPositions map[string]int
	answeredCallIDs   []string
	// asksCompaction marks a request whose reply can hold OpenAI's compaction items
	// (catalog.OpenAICompaction).
	asksCompaction bool

	// responsesHostedShellCalls holds the call IDs of the reply's hosted shell calls, whose
	// output OpenAI writes.
	responsesHostedShellCalls map[string]bool
	// hostedCalls holds each hosted tool that the reply's items call.
	hostedCalls map[catalog.HostedTool]bool

	// chatFinishReason and chatRefusal describe the validated Chat choice, and
	// chatOutput keeps streamed content for the structured output check up to
	// its size bound; chatOutputLong records content past that bound.
	chatFinishReason string
	chatRefusal      bool
	chatOutput       *bytes.Buffer
	chatOutputLong   bool
	outputFormat     *structuredOutput

	providerAttemptsMu sync.Mutex
	providerAttempts   []providerAttemptObservation

	// bedrockDSML holds back a stream's text from Bedrock while it can still be the tool call tag
	// that DeepSeek V3.2 leaves there.
	bedrockDSML *bedrockprovider.DSMLStreamFilter
}

// ResponseError preserves an upstream failure when final Stogas processing also
// fails. Processing errors never become evidence about the provider's outcome.
func (s *State) ResponseError() *schemas.BifrostError {
	if s == nil {
		return nil
	}
	if s.BifrostError != nil {
		return s.BifrostError
	}
	return s.ProcessingError
}

type providerChatToolCall struct {
	id   string
	name string
	// custom marks a call of a custom tool, whose arguments are the free text of its input.
	custom    bool
	arguments *bytes.Buffer
	// A streamed call starts with its first delta and ends with its last.
	startedAt time.Time
	doneAt    time.Time
}

type providerResponsesItem struct {
	id        string
	callID    string
	itemType  schemas.ResponsesMessageType
	name      string
	namespace string
	// mcpTool is the tool that an MCP call or approval request names, and mcpServer the label of
	// the server of an MCP item, which the request log keeps.
	mcpTool           string
	mcpServer         string
	compactionPayload string
	toolCallerPayload string
	toolActionPayload string
	// execution is where a tool search runs: server or client.
	execution      string
	parts          map[int]*providerResponsesPart
	reasoningParts map[int]*providerResponsesPart
	value          *bytes.Buffer
	valueDone      bool
	// commands holds the streamed commands of a shell call.
	commands         []*providerResponsesCommand
	completedPayload string
	stage            int
	done             bool
}

type providerResponsesCommand struct {
	value bytes.Buffer
	done  bool
}

type providerResponsesPart struct {
	blockType   schemas.ResponsesMessageContentBlockType
	value       bytes.Buffer
	annotations map[int]providerResponsesAnnotation
	valueDone   bool
	done        bool
}

type providerResponsesAnnotation struct {
	value string
	done  bool
}

type providerAttemptObservation struct {
	Deployment       string
	CatalogChainHash string
	Provider         string
	Byok             string
	AccountOptions   []string
	// DataHandling is the data handling of the request on the attempt's deployment and credential.
	DataHandling *catalog.DataHandling
	StartedAt    time.Time
	CompletedAt  time.Time
	Response     *schemas.BifrostResponse
	Error        *schemas.BifrostError
	Upstream     billing.UpstreamRecord
	// stopped says that the gateway stopped the call and recorded its outcome.
	stopped bool
	// pluginsAtStart and pluginsAtEnd are the time that the request's plugins had taken when the
	// call started and when it ended, which tell their time outside calls from the gateway's.
	pluginsAtStart, pluginsAtEnd time.Duration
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

func NewState(resolution *catalog.ResolvedRequest, rawAPIKey string, claims *billing.APIKeyClaims, adapter Adapter) *State {
	return &State{
		Pair:           NewPair(resolution, adapter),
		RawAPIKey:      rawAPIKey,
		APIKeyClaims:   claims,
		GatewayVersion: GatewayVersion,
	}
}

func NewPair(resolution *catalog.ResolvedRequest, adapter Adapter) Pair {
	pair := Pair{Resolution: resolution, Adapter: adapter}
	// The record takes each plugin's time from the request's plugin clock.
	if files := resolution.InputFiles(); files.Extracted > 0 {
		pair.PluginMetrics.TextExtraction = &plugins.TextExtractionMetrics{FilesExtracted: uint32(min(files.Extracted, math.MaxUint32))}
	}
	if summary := resolution.StructuredPIIRedactionSummary(); summary != nil {
		pair.PluginMetrics.Redaction = &plugins.RedactionMetrics{ItemsRedacted: summary.ItemsRedacted, ItemsRecorded: summary.ItemsRecorded}
	}
	return pair
}

func (s *State) SetTokenCredential(credential *billing.TokenCredential) {
	s.TokenCredential = credential
}

func (s *State) MarkProviderCompleted() {
	if s == nil {
		return
	}
	completedAt := time.Now()
	if s.ProviderCompletedAt.IsZero() {
		s.ProviderCompletedAt = completedAt
	} else {
		completedAt = s.ProviderCompletedAt
	}
	s.completeLatestProviderAttempt(completedAt)
}

// MarkProviderNotSent removes the last provider call after its transport
// proved that nothing reached the provider. A request without another call
// settles like any other failure before dispatch: no provider time and no tokens.
func (s *State) MarkProviderNotSent() {
	if s == nil {
		return
	}
	s.providerAttemptsMu.Lock()
	defer s.providerAttemptsMu.Unlock()
	if count := len(s.providerAttempts); count > 0 {
		s.providerAttempts = s.providerAttempts[:count-1]
	}
	if len(s.providerAttempts) == 0 {
		s.ProviderCompletedAt = time.Time{}
	}
}

// ProviderAttemptCount reports how many provider calls the log will show.
func (s *State) ProviderAttemptCount() int {
	if s == nil {
		return 0
	}
	s.providerAttemptsMu.Lock()
	defer s.providerAttemptsMu.Unlock()
	return len(s.providerAttempts)
}

func (s *State) MarkClientStopped() {
	if s == nil {
		return
	}
	s.clientStateMu.Lock()
	defer s.clientStateMu.Unlock()
	if s.ClientStoppedAt.IsZero() {
		s.ClientStoppedAt = time.Now()
	}
}

// ClientStopped returns when the client stopped the request, or the zero time when it did not.
func (s *State) ClientStopped() time.Time {
	if s == nil {
		return time.Time{}
	}
	s.clientStateMu.RLock()
	defer s.clientStateMu.RUnlock()
	return s.ClientStoppedAt
}

// observeTTFT records the time from the request's start until the client's stream accepted the
// first reasoning or answer of the model. This includes all gateway work, retries, provider time,
// and any backpressure before it.
func (s *State) observeTTFT(at time.Time) {
	if s == nil || s.TTFTMS != nil || s.StartedAt.IsZero() {
		return
	}
	s.ttftAt = at
	s.TTFTMS = s.sinceStart(at)
}

// observeTTFAT records the time until the client's stream accepted the first answer of the model,
// which follows any reasoning, whether or not the client can read it.
func (s *State) observeTTFAT(at time.Time) {
	if s == nil || s.TTFATMS != nil || s.StartedAt.IsZero() {
		return
	}
	s.TTFATMS = s.sinceStart(at)
}

// sinceStart is the time from the request's start until at, in whole milliseconds, or nil when a
// wall clock that moved back puts at before the start.
func (s *State) sinceStart(at time.Time) *uint32 {
	elapsed := at.Sub(s.StartedAt)
	if elapsed < 0 {
		return nil
	}
	value := uint32(min(elapsed.Milliseconds(), math.MaxUint32))
	return &value
}

func (s *State) beginProviderAttempt(startedAt time.Time) int {
	if s == nil {
		return -1
	}
	if startedAt.IsZero() {
		startedAt = time.Now()
	}
	s.providerAttemptsMu.Lock()
	defer s.providerAttemptsMu.Unlock()
	if count := len(s.providerAttempts); count > 0 {
		s.endProviderAttempt(&s.providerAttempts[count-1], startedAt)
	}
	// The request's owner binds another pair only between provider calls.
	attempt := providerAttemptObservation{StartedAt: startedAt, pluginsAtStart: s.Resolution.PluginClock().Total()}
	if s.Resolution != nil {
		attempt.Deployment, attempt.CatalogChainHash = s.Resolution.Deployment.ID, s.Resolution.Deployment.ChainHash
		attempt.AccountOptions = s.Resolution.AccountOptions()
		handling := s.Resolution.EffectiveDataHandling()
		attempt.DataHandling = &handling
	}
	if s.Authorization != nil {
		attempt.Byok = s.Authorization.UpstreamByok
	}
	s.providerAttempts = append(s.providerAttempts, attempt)
	return len(s.providerAttempts) - 1
}

// setProviderAttemptProvider records the catalog provider of the core provider that ran the attempt.
func (s *State) setProviderAttemptProvider(index int, provider string) {
	if s == nil || index < 0 {
		return
	}
	s.providerAttemptsMu.Lock()
	defer s.providerAttemptsMu.Unlock()
	if index < len(s.providerAttempts) {
		s.providerAttempts[index].Provider = string(catalog.CatalogProvider(schemas.ModelProvider(provider)))
	}
}

func (s *State) finishProviderAttempt(index int, completedAt time.Time, response *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) {
	if s == nil || index < 0 {
		return
	}
	s.providerAttemptsMu.Lock()
	defer s.providerAttemptsMu.Unlock()
	if index >= len(s.providerAttempts) {
		return
	}
	attempt := &s.providerAttempts[index]
	s.endProviderAttempt(attempt, completedAt)
	if !attempt.stopped {
		attempt.Response = response
		attempt.Error = bifrostErr
	}
}

func (s *State) setProviderAttemptUpstream(index int, record billing.UpstreamRecord) {
	if s == nil || index < 0 {
		return
	}
	s.providerAttemptsMu.Lock()
	defer s.providerAttemptsMu.Unlock()
	if index < len(s.providerAttempts) {
		s.providerAttempts[index].Upstream = record
	}
}

// setLatestProviderAttemptUpstream fills what the latest call's record lacks, so a value that
// its reply already gave is kept.
func (s *State) setLatestProviderAttemptUpstream(record billing.UpstreamRecord) {
	s.providerAttemptsMu.Lock()
	defer s.providerAttemptsMu.Unlock()
	if len(s.providerAttempts) == 0 {
		return
	}
	upstream := &s.providerAttempts[len(s.providerAttempts)-1].Upstream
	if upstream.RequestID == "" {
		upstream.RequestID = record.RequestID
	}
	if upstream.Model == "" {
		upstream.Model = record.Model
	}
	if upstream.Attestation == nil {
		upstream.Attestation = record.Attestation
	}
}

// FailLatestProviderAttempt records failure as the outcome of the latest provider call, which the
// gateway stopped. Core can finish the call's own record after the stop, as a cancellation or as a
// response that came in at that moment and that the request does not use, and that record keeps
// this outcome and the time of the stop.
func (s *State) FailLatestProviderAttempt(failure *schemas.BifrostError) {
	s.providerAttemptsMu.Lock()
	defer s.providerAttemptsMu.Unlock()
	if count := len(s.providerAttempts); count > 0 {
		attempt := &s.providerAttempts[count-1]
		if attempt.CompletedAt.IsZero() {
			attempt.CompletedAt = maxProviderAttemptTime(time.Now(), attempt.StartedAt)
		}
		attempt.Response, attempt.Error, attempt.stopped = nil, failure, true
	}
}

func (s *State) completeLatestProviderAttempt(completedAt time.Time) {
	s.providerAttemptsMu.Lock()
	defer s.providerAttemptsMu.Unlock()
	if len(s.providerAttempts) == 0 {
		return
	}
	s.endProviderAttempt(&s.providerAttempts[len(s.providerAttempts)-1], completedAt)
}

// endProviderAttempt marks when a call ended, once, with the time that plugins had taken by then.
// The caller holds providerAttemptsMu.
func (s *State) endProviderAttempt(attempt *providerAttemptObservation, completedAt time.Time) {
	if attempt.CompletedAt.IsZero() {
		attempt.CompletedAt = maxProviderAttemptTime(completedAt, attempt.StartedAt)
		attempt.pluginsAtEnd = s.Resolution.PluginClock().Total()
	}
}

// pluginTimeOutsideCalls is the time that plugins took before the first provider call and after
// the last one ended, or in the whole request when no call reached a provider.
func (s *State) pluginTimeOutsideCalls() time.Duration {
	total := s.Resolution.PluginClock().Total()
	s.providerAttemptsMu.Lock()
	defer s.providerAttemptsMu.Unlock()
	if len(s.providerAttempts) == 0 {
		return total
	}
	outside := s.providerAttempts[0].pluginsAtStart
	if last := s.providerAttempts[len(s.providerAttempts)-1]; !last.CompletedAt.IsZero() {
		outside += total - last.pluginsAtEnd
	}
	return outside
}

// MarkResponseReady notes when the gateway handed the whole response to the client's connection
// or stopped delivery. The first call counts.
func (s *State) MarkResponseReady() {
	if s != nil && s.ResponseReadyAt.IsZero() {
		s.ResponseReadyAt = time.Now()
	}
}

func (s *State) providerAttemptInputs() []billing.ProviderAttemptInput {
	if s == nil {
		return nil
	}
	s.providerAttemptsMu.Lock()
	defer s.providerAttemptsMu.Unlock()
	if len(s.providerAttempts) == 0 {
		return nil
	}
	attempts := make([]billing.ProviderAttemptInput, len(s.providerAttempts))
	for index, attempt := range s.providerAttempts {
		attempts[index] = billing.ProviderAttemptInput{
			Provider:                 attempt.Provider,
			Byok:                     attempt.Byok,
			AccountOptions:           attempt.AccountOptions,
			DataHandling:             loggedDataHandling(attempt.DataHandling),
			Deployment:               attempt.Deployment,
			CatalogChainHash:         attempt.CatalogChainHash,
			ResolvedCatalogChainHash: attempt.CatalogChainHash,
			StartedAt:                attempt.StartedAt,
			CompletedAt:              attempt.CompletedAt,
			Response:                 attempt.Response,
			Error:                    attempt.Error,
			Upstream:                 attempt.Upstream,
		}
	}
	// The final outcome belongs to the last call, which ran on the bound pair.
	finalAttempt := &attempts[len(attempts)-1]
	if s.Resolution != nil && finalAttempt.CatalogChainHash == s.Resolution.Deployment.ChainHash {
		ran := ExecutionDeployment(s)
		finalAttempt.Deployment, finalAttempt.CatalogChainHash = ran.ID, ran.ChainHash
	}
	if finalAttempt.CompletedAt.IsZero() {
		finalAttempt.CompletedAt = maxProviderAttemptTime(s.ProviderCompletedAt, finalAttempt.StartedAt)
	}
	finalAttempt.OutputObserved = s.ProviderOutputObserved
	if s.Response != nil {
		finalAttempt.Response = s.Response
	}
	if s.repliedWithEveryCall() {
		handling := s.Resolution.CalledDataHandling(func(tool catalog.HostedTool) bool { return s.hostedCalls[tool] })
		finalAttempt.DataHandling = loggedDataHandling(&handling)
	}
	finalAttempt.Refusal = s.responseRefusal()
	finalAttempt.ReservedCapacity = s.ReservedCapacity
	// A streamed call ends without the hook that reads its reply, so its model comes from the
	// final response. Azure names other models only in the header read as the stream started.
	if finalAttempt.Upstream.Model == "" && s.Resolution != nil && replyNamesModel(s.Resolution) {
		finalAttempt.Upstream.Model = replyModel(finalAttempt.Response)
	}
	if s.BifrostError != nil {
		finalAttempt.Error = s.BifrostError
	}
	return attempts
}

func maxProviderAttemptTime(value time.Time, minimum time.Time) time.Time {
	if value.IsZero() || value.Before(minimum) {
		return minimum
	}
	return value
}

func SetState(ctx *schemas.BifrostContext, state *State) {
	if ctx == nil || state == nil {
		return
	}
	ctx.SetValue(stateContextKey, state)
}

func StateFrom(ctx *schemas.BifrostContext) (*State, bool) {
	if ctx == nil {
		return nil, false
	}
	state, ok := ctx.Value(stateContextKey).(*State)
	return state, ok && state != nil
}

// repliedWithEveryCall reports a whole reply whose items show each hosted tool call: a reply to a
// Responses request, or to a Messages request, whose events core converts to the same items.
// Gemini's built-in tools leave no item.
func (s *State) repliedWithEveryCall() bool {
	return s.Resolution != nil && s.Response != nil && s.BifrostError == nil &&
		(s.RequestType == string(schemas.ResponsesRequest) || s.responsesStreamEnded) && !stateRunsGemini(s)
}

// recordHostedCall notes a hosted tool that the reply calls.
func (s *State) recordHostedCall(tool catalog.HostedTool) {
	if s.hostedCalls == nil {
		s.hostedCalls = make(map[catalog.HostedTool]bool)
	}
	s.hostedCalls[tool] = true
}

// loggedDataHandling is the JSON of an attempt's data handling for its log, or null without one.
func loggedDataHandling(handling *catalog.DataHandling) json.RawMessage {
	if handling == nil {
		return nil
	}
	encoded, err := json.Marshal(handling)
	if err != nil {
		return nil
	}
	return encoded
}
