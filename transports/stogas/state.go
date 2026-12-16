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
	Signals              Signals
	RawAPIKey            string
	APIKeyClaims         *billing.APIKeyClaims
	TokenCredential      *billing.TokenCredential
	BillingFinalized     bool
	RequestLifetime      time.Duration
	// KeepMemory keeps the request's memory charge after the request ends,
	// until the returned function runs.
	KeepMemory  func() (release func())
	RequestID   string
	StartedAt   time.Time
	RequestType string
	SessionID   string
	// TraceID and ParentSpanID are the caller's, from its traceparent header.
	TraceID, ParentSpanID string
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
	FirstOutputAt          time.Time
	LastOutputAt           time.Time
	ProviderOutputObserved bool
	providerOutputEmitted  bool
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

	// toolCalls are the response's first tool calls in output order, for the request log, and
	// toolCallPositions find a Responses item's call among them. answeredCallIDs are the IDs
	// that the input's results name after the latest model turn.
	toolCalls         []observedToolCall
	toolCallPositions map[string]int
	answeredCallIDs   []string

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
	id        string
	name      string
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
	if files := resolution.InputFiles(); files.Extracted > 0 {
		pair.PluginMetrics.TextExtraction = &plugins.TextExtractionMetrics{
			FilesExtracted: uint32(min(files.Extracted, math.MaxUint32)),
			DurationUS:     plugins.Microseconds(files.ExtractionTime),
		}
	}
	if summary := resolution.StructuredPIIRedactionSummary(); summary != nil {
		pair.PluginMetrics.Redaction = &plugins.RedactionMetrics{
			ItemsRedacted: summary.ItemsRedacted,
			ItemsRecorded: summary.ItemsRecorded,
			DurationUS:    summary.DurationUS,
		}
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

// observeTTFT records request start through the first generated token-bearing
// payload accepted by the downstream stream. This includes all gateway work,
// retries, provider time, and any backpressure before that payload.
func (s *State) observeTTFT() {
	if s == nil || s.TTFTMS != nil || s.StartedAt.IsZero() {
		return
	}
	s.ttftAt = time.Now()
	latencyMS := s.ttftAt.Sub(s.StartedAt).Milliseconds()
	if latencyMS < 0 {
		return
	}
	value := uint32(latencyMS)
	if latencyMS > int64(^uint32(0)) {
		value = ^uint32(0)
	}
	s.TTFTMS = &value
}

// Output reaches the request only from its last provider call.
func (s *State) observeProviderOutput() {
	if s != nil {
		s.ProviderOutputObserved = true
	}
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
		previous := &s.providerAttempts[count-1]
		if previous.CompletedAt.IsZero() {
			previous.CompletedAt = maxProviderAttemptTime(startedAt, previous.StartedAt)
		}
	}
	// The request's owner binds another pair only between provider calls.
	attempt := providerAttemptObservation{StartedAt: startedAt}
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
	if attempt.CompletedAt.IsZero() {
		attempt.CompletedAt = maxProviderAttemptTime(completedAt, attempt.StartedAt)
	}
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
	attempt := &s.providerAttempts[len(s.providerAttempts)-1]
	if attempt.CompletedAt.IsZero() {
		attempt.CompletedAt = maxProviderAttemptTime(completedAt, attempt.StartedAt)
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

// FirstTokenIn reports whether a stream chunk carries the stream's first token, which
// ObserveChatStreamOutput or ObserveResponsesStreamOutput times once the chunk is sent.
func (s *State) FirstTokenIn(chunk *schemas.BifrostStreamChunk) bool {
	if s == nil || s.TTFTMS != nil || chunk == nil {
		return false
	}
	if chunk.BifrostChatResponse != nil {
		return chatResponseHasToken(chunk.BifrostChatResponse)
	}
	return chunk.BifrostResponsesStreamResponse != nil && responsesEventHasToken(chunk.BifrostResponsesStreamResponse)
}

func (s *State) ObserveChatStreamOutput(response *schemas.BifrostChatResponse) {
	if chatResponseHasOutput(response) {
		s.observeProviderOutput()
	}
	if chatResponseHasToken(response) {
		s.observeTTFT()
	}
}

func (s *State) observeChatProviderOutputEmitted(response *schemas.BifrostChatResponse) {
	if s != nil && chatResponseHasProviderOutput(response) {
		s.providerOutputEmitted = true
		s.observeFirstProviderOutput()
	}
}

func (s *State) observeResponsesProviderOutputEmitted(response *schemas.BifrostResponsesStreamResponse) {
	if s != nil && responsesEventHasOutput(response) {
		s.providerOutputEmitted = true
		s.observeFirstProviderOutput()
	}
}

func (s *State) observeProviderResponseOutputEmitted(response *schemas.BifrostResponse) {
	if s != nil && providerResponseHasOutput(response) {
		s.providerOutputEmitted = true
		s.observeFirstProviderOutput()
		// A buffered response is observed as one complete provider result. Record
		// the output fact without creating TTFT, which only exists for streams.
		s.observeProviderOutput()
	}
}

func (s *State) observeFirstProviderOutput() {
	s.LastOutputAt = time.Now()
	if !s.FirstOutputAt.IsZero() {
		return
	}
	s.FirstOutputAt = s.LastOutputAt
	// Unary arrival is recorded before validated content is inspected.
	if !s.ProviderCompletedAt.IsZero() && s.ProviderCompletedAt.Before(s.FirstOutputAt) {
		s.FirstOutputAt = s.ProviderCompletedAt
	}
}

func (s *State) ObserveResponsesStreamOutput(response *schemas.BifrostResponsesStreamResponse) {
	if responsesEventHasOutput(response) {
		s.observeProviderOutput()
	}
	if responsesEventHasToken(response) {
		s.observeTTFT()
	}
}

func chatResponseHasToken(response *schemas.BifrostChatResponse) bool {
	if response == nil {
		return false
	}
	for _, choice := range response.Choices {
		stream := choice.ChatStreamResponseChoice
		if stream != nil && stream.Delta != nil {
			delta := stream.Delta
			if nonEmptyString(delta.Content) ||
				nonEmptyString(delta.Refusal) ||
				nonEmptyString(delta.Reasoning) ||
				chatAudioHasOutput(delta.Audio) ||
				chatImagesHaveOutput(delta.Images) ||
				chatReasoningDetailsHaveToken(delta.ReasoningDetails) ||
				chatToolCallsHaveToken(delta.ToolCalls) {
				return true
			}
		}
		if nonStream := choice.ChatNonStreamResponseChoice; nonStream != nil && chatMessageHasToken(nonStream.Message) {
			return true
		}
	}
	return false
}

func chatResponseHasOutput(response *schemas.BifrostChatResponse) bool {
	if response == nil {
		return false
	}
	for _, choice := range response.Choices {
		stream := choice.ChatStreamResponseChoice
		if stream != nil && stream.Delta != nil {
			delta := stream.Delta
			if nonEmptyString(delta.Content) ||
				nonEmptyString(delta.Refusal) ||
				nonEmptyString(delta.Reasoning) ||
				chatAudioHasOutput(delta.Audio) ||
				chatImagesHaveOutput(delta.Images) ||
				chatReasoningDetailsHaveOutput(delta.ReasoningDetails) ||
				chatToolCallsHaveOutput(delta.ToolCalls) ||
				chatAnnotationsHaveOutput(delta.Annotations) {
				return true
			}
		}
		if nonStream := choice.ChatNonStreamResponseChoice; nonStream != nil && chatMessageHasOutput(nonStream.Message) {
			return true
		}
	}
	return false
}

func chatResponseHasProviderOutput(response *schemas.BifrostChatResponse) bool {
	if chatResponseHasOutput(response) {
		return true
	}
	if response == nil {
		return false
	}
	for _, choice := range response.Choices {
		if stream := choice.ChatStreamResponseChoice; stream != nil && stream.Delta != nil &&
			chatReasoningDetailsHaveSignature(stream.Delta.ReasoningDetails) {
			return true
		}
		if nonStream := choice.ChatNonStreamResponseChoice; nonStream != nil && chatMessageHasOutput(nonStream.Message) {
			return true
		}
	}
	return false
}

func chatMessageHasOutput(message *schemas.ChatMessage) bool {
	if message == nil {
		return false
	}
	if message.Content != nil {
		if nonEmptyString(message.Content.ContentStr) {
			return true
		}
		for index := range message.Content.ContentBlocks {
			block := &message.Content.ContentBlocks[index]
			if nonEmptyString(block.Text) || nonEmptyString(block.Refusal) ||
				block.ImageURLStruct != nil && (block.ImageURLStruct.URL != "" || nonEmptyString(block.ImageURLStruct.FileID)) ||
				block.InputAudio != nil && block.InputAudio.Data != "" ||
				block.File != nil && (nonEmptyString(block.File.FileData) || nonEmptyString(block.File.FileURL) || nonEmptyString(block.File.FileID)) {
				return true
			}
		}
	}
	assistant := message.ChatAssistantMessage
	return assistant != nil && (nonEmptyString(assistant.Refusal) ||
		nonEmptyString(assistant.Reasoning) ||
		chatAudioHasOutput(assistant.Audio) ||
		chatImagesHaveOutput(assistant.Images) ||
		chatReasoningDetailsHaveOutput(assistant.ReasoningDetails) ||
		chatReasoningDetailsHaveSignature(assistant.ReasoningDetails) ||
		chatToolCallsHaveOutput(assistant.ToolCalls) ||
		chatAnnotationsHaveOutput(assistant.Annotations))
}

func chatMessageHasToken(message *schemas.ChatMessage) bool {
	if message == nil {
		return false
	}
	if message.Content != nil {
		if nonEmptyString(message.Content.ContentStr) {
			return true
		}
		for index := range message.Content.ContentBlocks {
			block := &message.Content.ContentBlocks[index]
			if nonEmptyString(block.Text) || nonEmptyString(block.Refusal) {
				return true
			}
		}
	}
	assistant := message.ChatAssistantMessage
	return assistant != nil && (nonEmptyString(assistant.Refusal) ||
		nonEmptyString(assistant.Reasoning) ||
		chatAudioHasOutput(assistant.Audio) ||
		chatImagesHaveOutput(assistant.Images) ||
		chatReasoningDetailsHaveToken(assistant.ReasoningDetails) ||
		chatToolCallsHaveToken(assistant.ToolCalls))
}

func chatAudioHasOutput(audio *schemas.ChatAudioMessageAudio) bool {
	return audio != nil && (audio.Data != "" || audio.Transcript != "")
}

// A generated image is output that the client shows, as text or audio is, so its first chunk
// counts toward TTFT.
func chatImagesHaveOutput(images []schemas.ChatAssistantMessageImage) bool {
	for _, image := range images {
		if image.ImageURL.URL != "" || nonEmptyString(image.ImageURL.FileID) {
			return true
		}
	}
	return false
}

func chatReasoningDetailsHaveOutput(details []schemas.ChatReasoningDetails) bool {
	for _, detail := range details {
		if nonEmptyString(detail.Summary) || nonEmptyString(detail.Text) || nonEmptyString(detail.Data) {
			return true
		}
	}
	return false
}

func chatReasoningDetailsHaveToken(details []schemas.ChatReasoningDetails) bool {
	for _, detail := range details {
		if nonEmptyString(detail.Summary) || nonEmptyString(detail.Text) {
			return true
		}
	}
	return false
}

func chatReasoningDetailsHaveSignature(details []schemas.ChatReasoningDetails) bool {
	for _, detail := range details {
		if nonEmptyString(detail.Signature) {
			return true
		}
	}
	return false
}

func chatToolCallsHaveOutput(calls []schemas.ChatAssistantMessageToolCall) bool {
	for _, call := range calls {
		if nonEmptyString(call.ID) || nonEmptyString(call.Function.Name) || call.Function.Arguments != "" {
			return true
		}
	}
	return false
}

func chatToolCallsHaveToken(calls []schemas.ChatAssistantMessageToolCall) bool {
	for _, call := range calls {
		if nonEmptyString(call.Function.Name) || call.Function.Arguments != "" {
			return true
		}
	}
	return false
}

func chatAnnotationsHaveOutput(annotations []schemas.ChatAssistantMessageAnnotation) bool {
	for _, annotation := range annotations {
		citation := annotation.URLCitation
		if nonEmptyString(citation.URL) || nonEmptyString(citation.Text) || citation.Title != "" {
			return true
		}
	}
	return false
}

func responsesEventHasOutput(response *schemas.BifrostResponsesStreamResponse) bool {
	if response == nil {
		return false
	}
	switch response.Type {
	case schemas.ResponsesStreamResponseTypeOutputTextDelta,
		schemas.ResponsesStreamResponseTypeRefusalDelta,
		schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta,
		schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta,
		schemas.ResponsesStreamResponseTypeReasoningTextDelta,
		schemas.ResponsesStreamResponseTypeMCPCallArgumentsDelta,
		schemas.ResponsesStreamResponseTypeCustomToolCallInputDelta,
		schemas.ResponsesStreamResponseTypeShellCallCommandDelta,
		schemas.ResponsesStreamResponseTypeApplyPatchCallOperationDiffDelta,
		schemas.ResponsesStreamResponseTypeCodeInterpreterCallCodeDelta:
		return nonEmptyString(response.Delta)
	case schemas.ResponsesStreamResponseTypeOutputTextDone,
		schemas.ResponsesStreamResponseTypeReasoningSummaryTextDone,
		schemas.ResponsesStreamResponseTypeReasoningTextDone:
		return nonEmptyString(response.Text)
	case schemas.ResponsesStreamResponseTypeRefusalDone:
		return nonEmptyString(response.Refusal)
	case schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDone,
		schemas.ResponsesStreamResponseTypeMCPCallArgumentsDone:
		return nonEmptyString(response.Arguments)
	case schemas.ResponsesStreamResponseTypeCustomToolCallInputDone:
		return nonEmptyString(response.Input)
	case schemas.ResponsesStreamResponseTypeShellCallCommandDone:
		return nonEmptyString(response.Command)
	case schemas.ResponsesStreamResponseTypeApplyPatchCallOperationDiffDone:
		return nonEmptyString(response.Diff)
	case schemas.ResponsesStreamResponseTypeCodeInterpreterCallCodeDone:
		return nonEmptyString(response.Code)
	case schemas.ResponsesStreamResponseTypeImageGenerationCallPartialImage:
		return nonEmptyString(response.PartialImageB64)
	case schemas.ResponsesStreamResponseTypeContentPartAdded,
		schemas.ResponsesStreamResponseTypeContentPartDone,
		schemas.ResponsesStreamResponseTypeReasoningSummaryPartAdded,
		schemas.ResponsesStreamResponseTypeReasoningSummaryPartDone:
		return responsesContentBlockHasOutput(response.Part)
	case schemas.ResponsesStreamResponseTypeOutputItemAdded,
		schemas.ResponsesStreamResponseTypeOutputItemDone:
		return responsesMessageHasOutput(response.Item)
	case schemas.ResponsesStreamResponseTypeCompleted,
		schemas.ResponsesStreamResponseTypeIncomplete:
		return responsesResponseHasOutput(response.Response)
	case schemas.ResponsesStreamResponseTypeFileSearchCallResultsAdded,
		schemas.ResponsesStreamResponseTypeFileSearchCallResultsCompleted,
		schemas.ResponsesStreamResponseTypeWebSearchCallResultsAdded,
		schemas.ResponsesStreamResponseTypeWebSearchCallResultsCompleted:
		return len(response.SearchResults) > 0 || len(response.Videos) > 0 || len(response.Citations) > 0
	case schemas.ResponsesStreamResponseTypeShellCallOutputContentDelta:
		return response.ShellOutputDelta != nil && (nonEmptyString(response.ShellOutputDelta.Stdout) || nonEmptyString(response.ShellOutputDelta.Stderr))
	case schemas.ResponsesStreamResponseTypeShellCallOutputContentDone:
		return responsesShellOutputHasText(response.Output)
	default:
		// Unknown and lifecycle-only events are not evidence that usable output
		// reached the caller. New event types must opt in with a payload check.
		return false
	}
}

func responsesEventHasToken(response *schemas.BifrostResponsesStreamResponse) bool {
	if response == nil {
		return false
	}
	switch response.Type {
	case schemas.ResponsesStreamResponseTypeOutputTextDelta,
		schemas.ResponsesStreamResponseTypeRefusalDelta,
		schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta,
		schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta,
		schemas.ResponsesStreamResponseTypeReasoningTextDelta,
		schemas.ResponsesStreamResponseTypeMCPCallArgumentsDelta,
		schemas.ResponsesStreamResponseTypeCustomToolCallInputDelta,
		schemas.ResponsesStreamResponseTypeShellCallCommandDelta,
		schemas.ResponsesStreamResponseTypeApplyPatchCallOperationDiffDelta,
		schemas.ResponsesStreamResponseTypeCodeInterpreterCallCodeDelta:
		return nonEmptyString(response.Delta)
	case schemas.ResponsesStreamResponseTypeOutputTextDone,
		schemas.ResponsesStreamResponseTypeReasoningSummaryTextDone,
		schemas.ResponsesStreamResponseTypeReasoningTextDone:
		return nonEmptyString(response.Text)
	case schemas.ResponsesStreamResponseTypeRefusalDone:
		return nonEmptyString(response.Refusal)
	case schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDone,
		schemas.ResponsesStreamResponseTypeMCPCallArgumentsDone:
		return nonEmptyString(response.Arguments)
	case schemas.ResponsesStreamResponseTypeCustomToolCallInputDone:
		return nonEmptyString(response.Input)
	case schemas.ResponsesStreamResponseTypeShellCallCommandDone:
		return nonEmptyString(response.Command)
	case schemas.ResponsesStreamResponseTypeApplyPatchCallOperationDiffDone:
		return nonEmptyString(response.Diff)
	case schemas.ResponsesStreamResponseTypeCodeInterpreterCallCodeDone:
		return nonEmptyString(response.Code)
	case schemas.ResponsesStreamResponseTypeImageGenerationCallPartialImage:
		return nonEmptyString(response.PartialImageB64)
	case schemas.ResponsesStreamResponseTypeContentPartAdded,
		schemas.ResponsesStreamResponseTypeContentPartDone,
		schemas.ResponsesStreamResponseTypeReasoningSummaryPartAdded,
		schemas.ResponsesStreamResponseTypeReasoningSummaryPartDone:
		return responsesContentBlockHasToken(response.Part)
	case schemas.ResponsesStreamResponseTypeOutputItemAdded,
		schemas.ResponsesStreamResponseTypeOutputItemDone:
		return responsesMessageHasToken(response.Item)
	case schemas.ResponsesStreamResponseTypeCompleted,
		schemas.ResponsesStreamResponseTypeIncomplete:
		return responsesResponseHasToken(response.Response)
	default:
		return false
	}
}

func responsesMessageHasOutput(message *schemas.ResponsesMessage) bool {
	if message == nil {
		return false
	}
	if message.Content != nil {
		if nonEmptyString(message.Content.ContentStr) {
			return true
		}
		for index := range message.Content.ContentBlocks {
			if responsesContentBlockHasOutput(&message.Content.ContentBlocks[index]) {
				return true
			}
		}
	}
	if message.ResponsesReasoning != nil {
		if nonEmptyString(message.ResponsesReasoning.EncryptedContent) {
			return true
		}
		for _, summary := range message.ResponsesReasoning.Summary {
			if summary.Text != "" {
				return true
			}
		}
	}
	tool := message.ResponsesToolMessage
	if tool == nil {
		return false
	}
	if nonEmptyString(tool.Name) || nonEmptyString(tool.Arguments) || responsesToolActionHasOutput(tool.Action) ||
		tool.ResponsesComputerToolCall != nil && len(tool.ResponsesComputerToolCall.Actions) > 0 {
		return true
	}
	if tool.Output != nil {
		if nonEmptyString(tool.Output.ResponsesToolCallOutputStr) || responsesComputerOutputHasOutput(tool.Output.ResponsesComputerToolCallOutput) ||
			responsesShellOutputHasText(tool.Output.ResponsesShellCallOutput) {
			return true
		}
		for index := range tool.Output.ResponsesFunctionToolCallOutputBlocks {
			if responsesContentBlockHasOutput(&tool.Output.ResponsesFunctionToolCallOutputBlocks[index]) {
				return true
			}
		}
	}
	return tool.ResponsesImageGenerationCall != nil && tool.ResponsesImageGenerationCall.Result != "" ||
		tool.ResponsesCustomToolCall != nil && tool.ResponsesCustomToolCall.Input != "" ||
		responsesPatchHasText(tool.ResponsesApplyPatchCall) ||
		tool.ResponsesCodeInterpreterToolCall != nil &&
			(nonEmptyString(tool.ResponsesCodeInterpreterToolCall.Code) || len(tool.ResponsesCodeInterpreterToolCall.Outputs) > 0) ||
		tool.ResponsesFileSearchToolCall != nil &&
			(len(tool.ResponsesFileSearchToolCall.Queries) > 0 || len(tool.ResponsesFileSearchToolCall.Results) > 0) ||
		tool.ResponsesAdvisorCall != nil &&
			(nonEmptyString(tool.ResponsesAdvisorCall.Text) || nonEmptyString(tool.ResponsesAdvisorCall.EncryptedContent)) ||
		tool.ResponsesWebFetchCall != nil &&
			(nonEmptyString(tool.ResponsesWebFetchCall.URL) ||
				tool.ResponsesWebFetchCall.Document != nil && nonEmptyString(tool.ResponsesWebFetchCall.Document.Text))
}

func providerResponseHasOutput(response *schemas.BifrostResponse) bool {
	if response == nil {
		return false
	}
	switch {
	case response.ChatResponse != nil:
		return chatResponseHasProviderOutput(response.ChatResponse)
	case response.ResponsesResponse != nil:
		return responsesResponseHasOutput(response.ResponsesResponse)
	case response.ResponsesStreamResponse != nil:
		return responsesEventHasOutput(response.ResponsesStreamResponse)
	default:
		return false
	}
}

func responsesResponseHasOutput(response *schemas.BifrostResponsesResponse) bool {
	if response == nil {
		return false
	}
	for index := range response.Output {
		if responsesMessageHasOutput(&response.Output[index]) {
			return true
		}
	}
	return len(response.SearchResults) > 0 || len(response.Videos) > 0 || len(response.Citations) > 0
}

func responsesResponseHasToken(response *schemas.BifrostResponsesResponse) bool {
	if response == nil {
		return false
	}
	for index := range response.Output {
		if responsesMessageHasToken(&response.Output[index]) {
			return true
		}
	}
	return false
}

func responsesMessageHasToken(message *schemas.ResponsesMessage) bool {
	if message == nil {
		return false
	}
	if message.Content != nil {
		if nonEmptyString(message.Content.ContentStr) {
			return true
		}
		for index := range message.Content.ContentBlocks {
			if responsesContentBlockHasToken(&message.Content.ContentBlocks[index]) {
				return true
			}
		}
	}
	if message.ResponsesReasoning != nil {
		for _, summary := range message.ResponsesReasoning.Summary {
			if summary.Text != "" {
				return true
			}
		}
	}
	tool := message.ResponsesToolMessage
	if tool == nil {
		return false
	}
	if nonEmptyString(tool.Name) || nonEmptyString(tool.Arguments) || responsesToolActionHasToken(tool.Action) ||
		tool.ResponsesComputerToolCall != nil && len(tool.ResponsesComputerToolCall.Actions) > 0 {
		return true
	}
	return tool.ResponsesImageGenerationCall != nil && tool.ResponsesImageGenerationCall.Result != "" ||
		tool.ResponsesCustomToolCall != nil && tool.ResponsesCustomToolCall.Input != "" ||
		responsesPatchHasText(tool.ResponsesApplyPatchCall) ||
		tool.ResponsesCodeInterpreterToolCall != nil && nonEmptyString(tool.ResponsesCodeInterpreterToolCall.Code) ||
		tool.ResponsesFileSearchToolCall != nil && len(tool.ResponsesFileSearchToolCall.Queries) > 0
}

// responsesShellOutputHasText reports whether the commands of a hosted shell's call wrote anything.
func responsesShellOutputHasText(output []schemas.ResponsesShellCallOutputContent) bool {
	for _, content := range output {
		if content.Stdout != "" || content.Stderr != "" {
			return true
		}
	}
	return false
}

// responsesPatchHasText reports whether a patch call names a file yet.
func responsesPatchHasText(patch *schemas.ResponsesApplyPatchCall) bool {
	return patch != nil && patch.Operation != nil && (patch.Operation.Path != "" || nonEmptyString(patch.Operation.Diff))
}

// responsesToolActionHasToken reports whether a call's action holds what the model wrote: the
// arguments of the action. The kind of a search, fetch or shell action is one of a fixed few, the
// sources of a search are its results, and the request names the server of an MCP tool, so none of
// them is generated output.
func responsesToolActionHasToken(action *schemas.ResponsesToolMessageActionStruct) bool {
	if action == nil {
		return false
	}
	if computer := action.ResponsesComputerToolCallAction; computer != nil &&
		(computer.Type != "" || computer.X != nil || computer.Y != nil || computer.Button != nil || len(computer.Path) > 0 ||
			len(computer.Keys) > 0 || computer.ScrollX != nil || computer.ScrollY != nil ||
			computer.Text != nil || len(computer.Region) > 0) {
		return true
	}
	if search := action.ResponsesWebSearchToolCallAction; search != nil &&
		(nonEmptyString(search.URL) || nonEmptyString(search.Query) || len(search.Queries) > 0 ||
			nonEmptyString(search.Pattern) || len(search.ImageQueries) > 0) {
		return true
	}
	if fetch := action.ResponsesWebFetchToolCallAction; fetch != nil && fetch.URL != "" {
		return true
	}
	if shell := action.ResponsesLocalShellToolCallAction; shell != nil &&
		(len(shell.Command) > 0 || len(shell.Env) > 0 || shell.TimeoutMS != nil ||
			shell.User != nil || shell.WorkingDirectory != nil) {
		return true
	}
	if shell := action.ResponsesShellToolCallAction; shell != nil && len(shell.Commands) > 0 {
		return true
	}
	if approval := action.ResponsesMCPApprovalRequestAction; approval != nil {
		return approval.Name != "" || approval.Arguments != ""
	}
	return false
}

func responsesToolActionHasOutput(action *schemas.ResponsesToolMessageActionStruct) bool {
	if action == nil {
		return false
	}
	if computer := action.ResponsesComputerToolCallAction; computer != nil &&
		(computer.Type != "" || computer.X != nil || computer.Y != nil || computer.Button != nil ||
			len(computer.Path) > 0 || len(computer.Keys) > 0 || computer.ScrollX != nil ||
			computer.ScrollY != nil || computer.Text != nil || len(computer.Region) > 0) {
		return true
	}
	if search := action.ResponsesWebSearchToolCallAction; search != nil &&
		(search.Type != "" || nonEmptyString(search.URL) || nonEmptyString(search.Query) ||
			len(search.Queries) > 0 || len(search.Sources) > 0 || nonEmptyString(search.Pattern) ||
			len(search.ImageQueries) > 0) {
		return true
	}
	if fetch := action.ResponsesWebFetchToolCallAction; fetch != nil && (fetch.Type != "" || fetch.URL != "") {
		return true
	}
	if shell := action.ResponsesLocalShellToolCallAction; shell != nil &&
		(shell.Type != "" || len(shell.Command) > 0 || len(shell.Env) > 0 || shell.TimeoutMS != nil ||
			shell.User != nil || shell.WorkingDirectory != nil) {
		return true
	}
	if shell := action.ResponsesShellToolCallAction; shell != nil && len(shell.Commands) > 0 {
		return true
	}
	if approval := action.ResponsesMCPApprovalRequestAction; approval != nil {
		return approval.ID != "" || approval.Type != "" || approval.Name != "" ||
			approval.ServerLabel != "" || approval.Arguments != ""
	}
	return false
}

func responsesComputerOutputHasOutput(output *schemas.ResponsesComputerToolCallOutputData) bool {
	return output != nil && (output.Type != "" || nonEmptyString(output.FileID) || nonEmptyString(output.ImageURL))
}

func responsesContentBlockHasOutput(block *schemas.ResponsesMessageContentBlock) bool {
	if block == nil {
		return false
	}
	if nonEmptyString(block.Text) || nonEmptyString(block.EncryptedContent) {
		return true
	}
	if block.ResponsesOutputMessageContentRefusal != nil && block.ResponsesOutputMessageContentRefusal.Refusal != "" {
		return true
	}
	if block.ResponsesOutputMessageContentRenderedContent != nil && block.ResponsesOutputMessageContentRenderedContent.RenderedContent != "" {
		return true
	}
	return block.ResponsesOutputMessageContentCompaction != nil && block.ResponsesOutputMessageContentCompaction.Summary != ""
}

func responsesContentBlockHasToken(block *schemas.ResponsesMessageContentBlock) bool {
	if block == nil {
		return false
	}
	if nonEmptyString(block.Text) {
		return true
	}
	if block.ResponsesOutputMessageContentRefusal != nil && block.ResponsesOutputMessageContentRefusal.Refusal != "" {
		return true
	}
	return block.ResponsesOutputMessageContentCompaction != nil && block.ResponsesOutputMessageContentCompaction.Summary != ""
}

func nonEmptyString(value *string) bool {
	return value != nil && *value != ""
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
