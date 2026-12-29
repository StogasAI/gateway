package stogas

import (
	"errors"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
)

// What the gateway finds in a provider's reply that it cannot use. Read them with errors.Is, and give
// the call's failure with UpstreamProtocolError.
var (
	ErrProviderResponseMalformed error = outcome.ErrInvalidAnswer
	ErrProviderResponseTooLarge  error = outcome.ErrLargeAnswer
)

type Signals interface {
	PromptTokens() int
	CompletionTokens() int
	ReasoningTokens() int
	CachedInputTokens() int
	CacheWriteInputTokens() int
	CacheWrite5mInputTokens() int
	CacheWrite1hInputTokens() int
	CacheWrite12hInputTokens() int
}

type SearchUsageSignals interface {
	WebSearchCalls() int
	FileSearchCalls() int
}

type StandardSignals struct {
	Prompt       int
	Completion   int
	Reasoning    int
	Cached       int
	CacheWrite   int
	CacheWrite5m int
	CacheWrite1h int
	// OpenAI's 12-hour writes. Its 30-minute writes take the default CacheWrite.
	CacheWrite12h int
	WebSearch     int
	// FileSearch counts OpenAI's file searches that completed, each once by its item ID.
	FileSearch int
	// Advisor is the usage of each pass of the request's advisor, which the provider lists apart from the
	// request's own (capture anthropic/advisor).
	Advisor     []*StandardSignals
	inputKnown  bool
	outputKnown bool
	// reasoningKnown is true once the provider reports how many completion tokens were
	// reasoning, 0 included. Providers that fold reasoning into completion tokens leave it false.
	reasoningKnown bool
	// reasoningRefused marks a snapshot whose reasoning count was above its completion count.
	reasoningRefused bool

	webSearchCallIDs  map[string]struct{}
	fileSearchCallIDs map[string]struct{}
}

func hasMeasuredUsage(signals Signals) bool {
	if signals == nil {
		return false
	}
	return signals.PromptTokens() > 0 ||
		signals.CompletionTokens() > 0 ||
		signals.ReasoningTokens() > 0 ||
		signals.CachedInputTokens() > 0 ||
		signals.CacheWriteInputTokens() > 0 ||
		signals.CacheWrite5mInputTokens() > 0 ||
		signals.CacheWrite1hInputTokens() > 0 ||
		signals.CacheWrite12hInputTokens() > 0
}

func HasMeasuredUsage(state *State) bool {
	return state != nil && hasMeasuredUsage(state.Signals)
}

// MarkRunningUsage records that the stream of a route that supports cancellation in the catalog has
// reported the usage so far with its output, so stopping the call bills that report. The request
// keeps the mark because a stream that reports usage has started, and no other call follows a
// started stream.
func (s *State) MarkRunningUsage() {
	if s != nil {
		s.runningUsage.Store(true)
	}
}

// RunningUsage reports that stopping the call bills what it has produced, so a call whose output no
// client receives can stop.
func (s *State) RunningUsage() bool {
	return s != nil && s.runningUsage.Load()
}

// StoppedCallChunk ends the stream of a call that the gateway stopped: a cancellation that bills the
// usage that the call reported. Core can drop its own copy on the way, so read it once the stream
// has closed, when that usage no longer changes.
func StoppedCallChunk(call *schemas.BifrostContext) *schemas.BifrostStreamChunk {
	failure := outcome.Raise(outcome.New(outcome.Cancelled))
	attachReportedUsage(call, failure)
	return &schemas.BifrostStreamChunk{BifrostError: failure}
}

func isOutputTokenMeter(meterKey string) bool {
	return meterKey == billing.MeterOutputTokens || meterKey == billing.MeterReasoningTokens
}

func isInputTokenMeter(meterKey string) bool {
	switch meterKey {
	case billing.MeterInputTokens,
		billing.MeterCachedInputTokens,
		billing.MeterCacheWriteInputTokens,
		billing.MeterCacheWrite5mInputTokens,
		billing.MeterCacheWrite1hInputTokens,
		billing.MeterCacheWrite12hInputTokens:
		return true
	default:
		return false
	}
}

func reportedUsageTokenTotals(usage *schemas.BifrostLLMUsage) (int, int) {
	if usage == nil {
		return 0, 0
	}
	promptTokens := nonnegativeTokenCount(usage.PromptTokens)
	completionTokens := nonnegativeTokenCount(usage.CompletionTokens)
	totalTokens := nonnegativeTokenCount(usage.TotalTokens)
	promptKnown := promptTokens > 0
	completionKnown := completionTokens > 0

	// Aggregate prompt and completion counts are independent billing evidence.
	// Use a coherent total only to fill one missing side; a contradictory total
	// does not invalidate the two usable aggregates.
	if totalTokens > 0 {
		if promptKnown && !completionKnown && promptTokens <= totalTokens {
			completionTokens = totalTokens - promptTokens
			completionKnown = true
		} else if completionKnown && !promptKnown && completionTokens <= totalTokens {
			promptTokens = totalTokens - completionTokens
			promptKnown = true
		}
	}
	if !promptKnown && usage.PromptTokensDetails != nil {
		promptTokens = promptTokenFallback(usage.PromptTokensDetails)
		promptKnown = promptTokens > 0
	}
	if !completionKnown && usage.CompletionTokensDetails != nil {
		completionTokens = completionTokenFallback(usage.CompletionTokensDetails)
		completionKnown = completionTokens > 0
	}
	if !promptKnown && completionKnown && completionTokens <= totalTokens {
		promptTokens = totalTokens - completionTokens
		promptKnown = true
	} else if !completionKnown && promptKnown && promptTokens <= totalTokens {
		completionTokens = totalTokens - promptTokens
		completionKnown = true
	}
	return promptTokens, completionTokens
}

// UpstreamProtocolError is the failure of a call whose reply the gateway cannot use, for the reason
// that err gives.
func UpstreamProtocolError(err error) *schemas.BifrostError {
	reason := outcome.ErrInvalidAnswer
	errors.As(err, &reason)
	return outcome.Raise(reason)
}

// ValidateCompletedExecution fails a stream that broke off before the event that ends its reply, whose
// client would otherwise take a cut reply for a whole one.
func ValidateCompletedExecution(state *State) error {
	if state == nil {
		return nil
	}
	if state.chatStreamObserved && !state.chatStreamFinished || state.responsesStreamSeen && !state.responsesStreamEnded {
		return ErrProviderResponseMalformed
	}
	return nil
}

func (s *StandardSignals) PromptTokens() int {
	if s == nil {
		return 0
	}
	return s.Prompt
}

func (s *StandardSignals) CompletionTokens() int {
	if s == nil {
		return 0
	}
	return s.Completion
}

func (s *StandardSignals) ReasoningTokens() int {
	if s == nil {
		return 0
	}
	return s.Reasoning
}

func (s *StandardSignals) CachedInputTokens() int {
	if s == nil {
		return 0
	}
	return s.Cached
}

func (s *StandardSignals) CacheWrite5mInputTokens() int {
	if s == nil {
		return 0
	}
	return s.CacheWrite5m
}

func (s *StandardSignals) CacheWriteInputTokens() int {
	if s == nil {
		return 0
	}
	return s.CacheWrite
}

func (s *StandardSignals) CacheWrite1hInputTokens() int {
	if s == nil {
		return 0
	}
	return s.CacheWrite1h
}

func (s *StandardSignals) CacheWrite12hInputTokens() int {
	if s == nil {
		return 0
	}
	return s.CacheWrite12h
}

func (s *StandardSignals) WebSearchCalls() int {
	if s == nil {
		return 0
	}
	return s.WebSearch
}

func (s *StandardSignals) FileSearchCalls() int {
	if s == nil {
		return 0
	}
	return s.FileSearch
}

// advisorPass is the type that Claude gives a pass of the request's advisor among usage's iterations.
const advisorPass = "advisor_message"

func signalsFromUsage(usage *schemas.BifrostLLMUsage) *StandardSignals {
	if usage == nil {
		return nil
	}
	promptTokens, completionTokens := reportedUsageTokenTotals(usage)

	cached := 0
	cacheWrite := 0
	cacheWrite5m := 0
	cacheWrite1h := 0
	cacheWrite12h := 0
	if details := usage.PromptTokensDetails; details != nil {
		cached = nonnegativeTokenCount(details.CachedReadTokens)
		cacheWrite = nonnegativeTokenCount(details.CachedWriteTokens)
		if lifetimes := details.CachedWriteTokenDetails; lifetimes != nil {
			cacheWrite5m = nonnegativeTokenCount(lifetimes.CachedWriteTokens5m)
			cacheWrite1h = nonnegativeTokenCount(lifetimes.CachedWriteTokens1h)
			cacheWrite12h = nonnegativeTokenCount(lifetimes.CachedWriteTokens12h)
			priced := saturatingTokenTotal(cacheWrite5m, cacheWrite1h, cacheWrite12h)
			split := saturatingTokenTotal(priced, lifetimes.CachedWriteTokens30m)
			if cacheWrite > 0 && split > cacheWrite {
				// The details exceed the usable aggregate, so their lifetimes cannot be trusted.
				cacheWrite5m, cacheWrite1h, cacheWrite12h = 0, 0, 0
			} else {
				// The default write takes OpenAI's 30-minute writes and what the details leave
				// unexplained.
				cacheWrite = max(cacheWrite, split) - priced
			}
		}
	}
	webSearch := 0
	reasoningTokens := nonnegativeTokenCount(usage.ReasoningTokens)
	if usage.CompletionTokensDetails != nil {
		if usage.CompletionTokensDetails.ReasoningTokens > 0 {
			reasoningTokens = usage.CompletionTokensDetails.ReasoningTokens
		}
		if usage.CompletionTokensDetails.NumSearchQueries != nil && *usage.CompletionTokensDetails.NumSearchQueries > 0 {
			webSearch = *usage.CompletionTokensDetails.NumSearchQueries
		}
	}
	var advisor []*StandardSignals
	for index := range usage.Iterations {
		pass := &usage.Iterations[index]
		if pass.Type == nil || *pass.Type != advisorPass {
			continue
		}
		if advice := signalsFromUsage(pass.ToBifrostLLMUsage()); advice != nil {
			advisor = append(advisor, advice)
		}
	}
	next := &StandardSignals{Advisor: advisor, Prompt: promptTokens, Completion: completionTokens, Reasoning: reasoningTokens, Cached: cached, CacheWrite: cacheWrite, CacheWrite5m: cacheWrite5m, CacheWrite1h: cacheWrite1h, CacheWrite12h: cacheWrite12h, WebSearch: webSearch}
	next.inputKnown, next.outputKnown = promptTokens > 0, completionTokens > 0
	next.reasoningKnown = reasoningTokens > 0 || reportsNoReasoning(usage.CompletionTokensDetails)
	if total, ok := addTokenCounts(promptTokens, completionTokens); ok && usage.TotalTokens > 0 && total == usage.TotalTokens {
		next.inputKnown, next.outputKnown = true, true
	}
	if !hasMeasuredUsage(next) && next.WebSearch <= 0 {
		return nil
	}
	return next
}

// reportsNoReasoning says whether a count of 0 reasoning tokens is the provider's own. A provider
// that does not split them out sends no details, and core makes details of its own to hold a count
// of web searches. A negative count reports nothing.
func reportsNoReasoning(details *schemas.ChatCompletionTokensDetails) bool {
	return details != nil && details.ReasoningTokens == 0 && details.NumSearchQueries == nil
}

func cacheWriteTokenTotal(details *schemas.ChatPromptTokensDetails) int {
	if details == nil {
		return 0
	}
	splitTotal := 0
	if lifetimes := details.CachedWriteTokenDetails; lifetimes != nil {
		splitTotal = saturatingTokenTotal(
			lifetimes.CachedWriteTokens5m,
			lifetimes.CachedWriteTokens1h,
			lifetimes.CachedWriteTokens30m,
			lifetimes.CachedWriteTokens12h,
		)
	}
	reported := nonnegativeTokenCount(details.CachedWriteTokens)
	if reported > splitTotal {
		return reported
	}
	return splitTotal
}

func promptTokenFallback(details *schemas.ChatPromptTokensDetails) int {
	if details == nil {
		return 0
	}
	return saturatingTokenTotal(
		details.TextTokens,
		details.AudioTokens,
		details.ImageTokens,
		details.CachedReadTokens,
		cacheWriteTokenTotal(details),
	)
}

func completionTokenFallback(details *schemas.ChatCompletionTokensDetails) int {
	if details == nil {
		return 0
	}
	values := []int{
		details.TextTokens,
		details.AcceptedPredictionTokens,
		details.AudioTokens,
		details.ReasoningTokens,
		details.RejectedPredictionTokens,
	}
	if details.ImageTokens != nil {
		values = append(values, *details.ImageTokens)
	}
	if details.CitationTokens != nil {
		values = append(values, *details.CitationTokens)
	}
	return saturatingTokenTotal(values...)
}

func nonnegativeTokenCount(value int) int {
	if value < 0 {
		return 0
	}
	return value
}

func saturatingTokenTotal(values ...int) int {
	maximumInt := int(^uint(0) >> 1)
	total := 0
	for _, raw := range values {
		value := nonnegativeTokenCount(raw)
		if value > maximumInt-total {
			return maximumInt
		}
		total += value
	}
	return total
}

func normalizeUsagePartitions(signals *StandardSignals) {
	if signals == nil {
		return
	}
	cachePartition, cachePartitionOK := addTokenCounts(
		signals.Cached,
		signals.CacheWrite,
		signals.CacheWrite5m,
		signals.CacheWrite1h,
		signals.CacheWrite12h,
	)
	if !cachePartitionOK || cachePartition > signals.Prompt {
		// The aggregate input count remains usable, but an inconsistent cache
		// breakdown cannot safely select discounted or premium cache rates.
		signals.Cached = 0
		signals.CacheWrite = 0
		signals.CacheWrite5m = 0
		signals.CacheWrite1h = 0
		signals.CacheWrite12h = 0
	}
	if signals.Reasoning > signals.Completion {
		// Keep the usable completion aggregate and ignore an impossible detail
		// partition instead of converting provider drift into a request failure.
		signals.Reasoning = 0
		signals.reasoningKnown = false
		signals.reasoningRefused = true
	}
}

func cachePartitionTotal(signals *StandardSignals) int {
	if signals == nil {
		return 0
	}
	return saturatingTokenTotal(
		signals.Cached,
		signals.CacheWrite,
		signals.CacheWrite5m,
		signals.CacheWrite1h,
		signals.CacheWrite12h,
	)
}

func cachePartitionSpecificity(signals *StandardSignals) int {
	if signals == nil {
		return 0
	}
	return saturatingTokenTotal(signals.CacheWrite5m, signals.CacheWrite1h, signals.CacheWrite12h)
}

func mergeCachePartition(current, next *StandardSignals) {
	if current == nil || next == nil {
		return
	}
	currentTotal := cachePartitionTotal(current)
	nextTotal := cachePartitionTotal(next)
	if nextTotal < currentTotal ||
		(nextTotal == currentTotal &&
			cachePartitionSpecificity(next) < cachePartitionSpecificity(current)) {
		return
	}
	current.Cached = next.Cached
	current.CacheWrite = next.CacheWrite
	current.CacheWrite5m = next.CacheWrite5m
	current.CacheWrite1h = next.CacheWrite1h
	current.CacheWrite12h = next.CacheWrite12h
}

func addTokenCounts(values ...int) (int, bool) {
	maximumInt := int(^uint(0) >> 1)
	total := 0
	for _, value := range values {
		if value < 0 || value > maximumInt-total {
			return 0, false
		}
		total += value
	}
	return total, true
}

func setSignalsFromUsage(state *State, usage *schemas.BifrostLLMUsage) {
	if state == nil {
		return
	}
	next := signalsFromUsage(usage)
	if next == nil {
		return
	}
	normalizeUsagePartitions(next)
	if state.Resolution != nil && stateUsesClaudeWire(state) {
		for _, pass := range append([]*StandardSignals{next}, next.Advisor...) {
			combined, ok := addTokenCounts(pass.CacheWrite5m, pass.CacheWrite)
			if !ok {
				return
			}
			pass.CacheWrite5m, pass.CacheWrite = combined, 0
		}
	}
	current, ok := state.Signals.(*StandardSignals)
	if !ok || current == nil {
		state.Signals = next
		return
	}
	mergeUsageSignals(current, next)
}

func mergeUsageSignals(current, next *StandardSignals) {
	if next.reasoningRefused && next.Completion >= current.Completion {
		// The stream's later counts replace its earlier ones, so a reasoning count from an earlier
		// snapshot does not stand in for one that the provider then reported wrongly.
		current.Reasoning, current.reasoningKnown = 0, false
	}
	current.inputKnown = current.inputKnown || next.inputKnown
	current.outputKnown = current.outputKnown || next.outputKnown
	current.reasoningKnown = current.reasoningKnown || next.reasoningKnown
	current.Prompt = max(current.Prompt, next.Prompt)
	current.Completion = max(current.Completion, next.Completion)
	current.Reasoning = max(current.Reasoning, next.Reasoning)
	mergeCachePartition(current, next)
	if next.WebSearch > current.WebSearch {
		current.WebSearch = next.WebSearch
	}
	// Each report of a stream lists every pass so far.
	if len(next.Advisor) >= len(current.Advisor) {
		current.Advisor = next.Advisor
	}
	normalizeUsagePartitions(current)
}

func setWebSearchSignals(state *State, count int) {
	if state == nil || count <= 0 {
		return
	}
	signals := standardSignals(state)
	if count > signals.WebSearch {
		signals.WebSearch = count
	}
}

func observeWebSearchCall(state *State, id string) {
	if state == nil {
		return
	}
	signals := standardSignals(state)
	id = strings.TrimSpace(id)
	if id == "" {
		signals.WebSearch++
		return
	}
	if signals.webSearchCallIDs == nil {
		signals.webSearchCallIDs = map[string]struct{}{}
	}
	if _, ok := signals.webSearchCallIDs[id]; ok {
		return
	}
	signals.webSearchCallIDs[id] = struct{}{}
	if len(signals.webSearchCallIDs) > signals.WebSearch {
		signals.WebSearch = len(signals.webSearchCallIDs)
	}
}

// observeFileSearchCall counts a file search that completed, once by its item ID.
func observeFileSearchCall(state *State, id string) {
	if state == nil || id == "" {
		return
	}
	signals := standardSignals(state)
	if _, ok := signals.fileSearchCallIDs[id]; ok {
		return
	}
	if signals.fileSearchCallIDs == nil {
		signals.fileSearchCallIDs = map[string]struct{}{}
	}
	signals.fileSearchCallIDs[id] = struct{}{}
	signals.FileSearch = len(signals.fileSearchCallIDs)
}

func standardSignals(state *State) *StandardSignals {
	signals, ok := state.Signals.(*StandardSignals)
	if !ok || signals == nil {
		signals = &StandardSignals{}
		state.Signals = signals
	}
	return signals
}
