package stogas

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/chutese2ee"
	"github.com/maximhq/bifrost/transports/stogas/processing"
)

// ProviderAttempts are the provider calls of one request, in the order in which they started, as its record
// will show them. Any goroutine may use them.
type ProviderAttempts struct {
	mu    sync.Mutex
	calls []*providerAttempt
	// clock adds up what the processing of the request's content takes.
	clock *processing.Clock
}

// providerAttempt is one provider call. processingAtStart and processingAtEnd are what the processing of the
// content had taken when the call started and when it ended, which tell its time outside calls from the
// gateway's.
type providerAttempt struct {
	billing.ProviderAttemptInput
	processingAtStart, processingAtEnd time.Duration
}

// Count is the number of provider calls that the record will show.
func (a *ProviderAttempts) Count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.calls)
}

// RemoveLast takes the last call out after its transport proved that nothing reached the provider. A request
// without another call settles like any other failure before dispatch: no provider time and no tokens.
func (a *ProviderAttempts) RemoveLast() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if count := len(a.calls); count > 0 {
		a.calls = a.calls[:count-1]
	}
}

// FailLast records failure as the outcome of the last call, which the gateway stopped. The call's own record
// holds a cancellation, or a response that came in at that moment and that the request does not use.
func (a *ProviderAttempts) FailLast(failure *schemas.BifrostError) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if last := a.last(); last != nil {
		last.Response, last.Error = nil, failure
	}
}

// EndLast ends the last call. A call ends once, so it changes nothing for one that has.
func (a *ProviderAttempts) EndLast() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.end(a.last(), time.Now())
}

// begin adds a call that starts, which ends the one before it.
func (a *ProviderAttempts) begin(call billing.ProviderAttemptInput) *providerAttempt {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.end(a.last(), call.StartedAt)
	started := &providerAttempt{ProviderAttemptInput: call, processingAtStart: a.clock.Total()}
	a.calls = append(a.calls, started)
	return started
}

// finish records how a call ended.
func (a *ProviderAttempts) finish(call *providerAttempt, at time.Time, response *schemas.BifrostResponse, failure *schemas.BifrostError) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.end(call, at)
	call.Response, call.Error = response, failure
}

// describe records what the provider said about a call.
func (a *ProviderAttempts) describe(call *providerAttempt, record billing.UpstreamRecord) {
	a.mu.Lock()
	defer a.mu.Unlock()
	call.Upstream = record
}

// lastModel is the model that the provider named for the last call, or empty.
func (a *ProviderAttempts) lastModel() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if last := a.last(); last != nil {
		return last.Upstream.Model
	}
	return ""
}

// inputs are the calls for the request's record, of which the last ends now if nothing ended it.
func (a *ProviderAttempts) inputs() []billing.ProviderAttemptInput {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.end(a.last(), time.Now())
	inputs := make([]billing.ProviderAttemptInput, len(a.calls))
	for index, call := range a.calls {
		inputs[index] = call.ProviderAttemptInput
	}
	return inputs
}

// processingTimeOutside is the part of what the processing of the content took that lies before the first
// call and after the last one, which has nothing after it until it ends, or all of it when no call reached a
// provider.
func (a *ProviderAttempts) processingTimeOutside(took time.Duration) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	last := a.last()
	if last == nil {
		return took
	}
	outside := min(a.calls[0].processingAtStart, took)
	if !last.CompletedAt.IsZero() {
		outside += max(took-last.processingAtEnd, 0)
	}
	return outside
}

// last is the call that started last, or nil. The caller holds the lock, as it does for end.
func (a *ProviderAttempts) last() *providerAttempt {
	if len(a.calls) == 0 {
		return nil
	}
	return a.calls[len(a.calls)-1]
}

func (a *ProviderAttempts) end(call *providerAttempt, at time.Time) {
	if call == nil || !call.CompletedAt.IsZero() {
		return
	}
	call.CompletedAt, call.processingAtEnd = at, a.clock.Total()
	if at.Before(call.StartedAt) {
		call.CompletedAt = call.StartedAt
	}
}

// beginAttempt starts the record of a call to the provider of the request's pair, which its owner binds only
// between calls.
func (s *State) beginAttempt(startedAt time.Time) *providerAttempt {
	resolution, handling := s.Resolution, s.Resolution.EffectiveDataHandling()
	call := billing.ProviderAttemptInput{
		Provider: string(resolution.Provider), Deployment: resolution.Deployment.ID,
		CatalogChainHash: resolution.Deployment.ChainHash, ResolvedCatalogChainHash: resolution.Deployment.ChainHash,
		AccountOptions: resolution.AccountOptions(), DroppedParams: resolution.DroppedParams(), CappedParams: resolution.CappedParams(),
		DataHandling: loggedDataHandling(handling), StartedAt: startedAt,
	}
	if s.Authorization != nil {
		call.Byok = s.Authorization.UpstreamByok
	}
	return s.Attempts.begin(call)
}

// providerAttemptInputs are the request's provider calls for its record. What became of the request belongs to
// the last one, which ran on the bound pair.
func (s *State) providerAttemptInputs() []billing.ProviderAttemptInput {
	attempts := s.Attempts.inputs()
	if len(attempts) == 0 {
		return nil
	}
	last := &attempts[len(attempts)-1]
	last.OutputObserved = s.ProviderOutputObserved
	last.FirstOutputAt, last.FirstTokenAt, last.FirstAnswerAt = s.FirstOutputAt, s.tokenArrivedAt, s.answerArrivedAt
	if s.Response != nil {
		last.Response = s.Response
	}
	if s.BifrostError != nil {
		last.Error = s.BifrostError
	}
	last.Refusal = s.reply.refused(s.Response)
	last.ReservedCapacity = s.ReservedCapacity
	// A streamed call ends without the hook that reads its reply, so its model comes from the
	// final response. Azure names other models only in the header read as the stream started.
	if last.Upstream.Model == "" && replyNamesModel(s.Resolution) {
		last.Upstream.Model = replyModel(last.Response)
	}
	if s.OtherModel == "" && last.Upstream.Model != "" && !s.runsModel(last.Upstream.Model) {
		// Nobody read the reply, such as one whose client left.
		s.OtherModel = last.Upstream.Model
	}
	if s.OtherModel != "" {
		last.Upstream.Model = s.OtherModel
	}
	if last.CatalogChainHash == s.Resolution.Deployment.ChainHash {
		ran := *s.Resolution
		ran.Deployment = ExecutionDeployment(s)
		handling := ran.EffectiveDataHandling()
		if s.repliedWithEveryCall() {
			handling = ran.CalledDataHandling(s.reply.called)
		}
		last.DataHandling = loggedDataHandling(handling)
		last.Deployment, last.CatalogChainHash = ran.Deployment.ID, ran.Deployment.ChainHash
	}
	return attempts
}

// repliedWithEveryCall reports a whole reply that shows each hosted tool call. A Responses reply does so in its
// items, to which core also converts Claude's reply to a Messages or a Responses request. Gemini's reply does so
// in parts of its own (observeGeminiCalls), unless Google stopped it. No other Chat Completions reply does.
func (s *State) repliedWithEveryCall() bool {
	if s.BifrostError != nil || !s.repliedWhole() {
		return false
	}
	if s.Resolution.RunsGeminiModel() {
		return s.reply.gemini.Finished()
	}
	return s.Resolution.WireRoute() == catalog.RouteResponses
}

// loggedDataHandling is the JSON of an attempt's data handling for its record.
func loggedDataHandling(handling catalog.DataHandling) json.RawMessage {
	encoded, err := json.Marshal(handling)
	if err != nil {
		return nil
	}
	return encoded
}

// readUpstreamRecord reads what the provider said about the call of ctx, in its reply and in the
// head of its answer.
func readUpstreamRecord(ctx *schemas.BifrostContext, resolution *catalog.ResolvedRequest, response *schemas.BifrostResponse) billing.UpstreamRecord {
	if ctx == nil || resolution == nil {
		return billing.UpstreamRecord{}
	}
	head := providerHead(ctx)
	record := billing.UpstreamRecord{Status: head.Status}
	for _, name := range providerRequestIDHeaders(resolution.Provider) {
		if record.RequestID = head.Header(name); record.RequestID != "" {
			break
		}
	}
	switch resolution.Provider {
	case schemas.Azure:
		// Its header names the model with its version, where Azure reports it.
		if record.Model = head.Header("x-ms-served-model"); record.Model == "" && replyNamesModel(resolution) {
			record.Model = replyModel(response)
		}
	case catalog.ProviderChutes:
		// Chutes sends no request ID on encrypted calls; its records name the instance.
		record.Model = replyModel(response)
		record.Attestation = chutese2ee.InvocationInstance(ctx).Facts()
	default:
		record.Model = replyModel(response)
	}
	return record
}

// providerRequestIDHeaders are the response headers that name a call to its provider's support,
// most useful first. Azure sends apim-request-id, which its support asks for, with x-request-id.
// AWS names each call in x-amzn-requestid; Claude on AWS can also carry Anthropic's request-id.
func providerRequestIDHeaders(provider schemas.ModelProvider) []string {
	switch provider {
	case schemas.OpenAI:
		return []string{"x-request-id"}
	case schemas.Anthropic:
		return []string{"request-id"}
	case schemas.Azure:
		return []string{"apim-request-id", "x-request-id"}
	case catalog.ProviderAWS:
		return []string{"x-amzn-requestid", "request-id"}
	default:
		return []string{"x-request-id", "request-id"}
	}
}

// replyNamesModel says whether the model field of a pair's reply names the model that served. An
// Azure reply can repeat the deployment's name, which the customer chose, except Claude's, which is
// Anthropic's own reply and names the model whatever the deployment is called, without the header.
func replyNamesModel(resolution *catalog.ResolvedRequest) bool {
	return resolution.Provider != schemas.Azure || resolution.UsesClaudeWire()
}

// replyModel is the model that a reply names.
func replyModel(response *schemas.BifrostResponse) string {
	switch {
	case response == nil:
		return ""
	case response.ChatResponse != nil:
		return response.ChatResponse.Model
	case response.ResponsesResponse != nil:
		return response.ResponsesResponse.Model
	case response.ResponsesStreamResponse != nil && response.ResponsesStreamResponse.Response != nil:
		return response.ResponsesStreamResponse.Response.Model
	}
	return ""
}
