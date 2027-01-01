package billing

import (
	"math/rand/v2"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
)

// Whatever the clock readings, a record keeps its calls in order within the request, with provider
// time from the start of the first call to the end of the last, the rate limit wait before the
// first call, what arrived first of a stream inside its call, what its client got first
// within the request, and the gateway's own time within the time outside the calls.
func TestProviderTimingFitsTheRequestForEveryClockReading(t *testing.T) {
	startedAt := time.Now().Add(-time.Second)
	// Includes missing readings, sub-millisecond boundaries, readings before the request and after
	// it ends, and saturated elapsed time.
	readings := []time.Duration{-time.Hour, 0, time.Microsecond, 999 * time.Microsecond, time.Millisecond, 500 * time.Millisecond, time.Hour, 60 * 24 * time.Hour}
	rng := rand.New(rand.NewPCG(451, 779))
	reading := func() time.Time {
		if rng.IntN(len(readings)+1) == 0 {
			return time.Time{}
		}
		return startedAt.Add(readings[rng.IntN(len(readings))])
	}
	for range 20000 {
		input := EventInput{
			StartedAt: startedAt, RateLimitWait: readings[rng.IntN(len(readings))],
			FirstTokenAt: reading(), FirstAnswerAt: reading(),
			ProcessingTimeOutsideCalls: readings[rng.IntN(len(readings))], ResponseReadyAt: reading(),
		}
		stream := rng.IntN(2) == 0
		if stream {
			input.RequestType = string(schemas.ChatCompletionStreamRequest)
		}
		for range rng.IntN(4) {
			input.ProviderAttempts = append(input.ProviderAttempts, ProviderAttemptInput{
				StartedAt: reading(), CompletedAt: reading(), FirstOutputAt: reading(), FirstTokenAt: reading(), FirstAnswerAt: reading(),
			})
		}
		event := mustNewRequestEvent(t, input)
		timing, attempts := event.Performance, event.ProviderAttempts
		end := uint32(0)
		for index, attempt := range attempts {
			end = attempt.StartMS + attempt.LatencyMS
			if end > timing.TotalMS || (index > 0 && attempt.StartMS < attempts[index-1].StartMS) {
				t.Fatalf("calls leave the request or its order: %+v in %d ms", attempts, timing.TotalMS)
			}
			for _, arrived := range []*uint32{attempt.TTFCMS, attempt.TTFTMS, attempt.TTFATMS} {
				if arrived != nil && (!stream || *arrived > attempt.LatencyMS) {
					t.Fatalf("output arrived %d ms after the start of a call of a stream %v: %+v", *arrived, stream, attempt)
				}
			}
		}
		firstStart := timing.TotalMS
		if len(attempts) > 0 {
			firstStart = attempts[0].StartMS
		}
		if timing.RateLimitWaitMS > firstStart {
			t.Fatalf("rate limit wait %d ends after the first call starts at %d", timing.RateLimitWaitMS, firstStart)
		}
		for _, measured := range []*uint32{timing.TTFTMS, timing.TTFATMS} {
			if measured != nil && (!stream || *measured > timing.TotalMS) {
				t.Fatalf("a time %d of a stream %v lies outside the request of %d ms", *measured, stream, timing.TotalMS)
			}
		}
		// The record's positions are whole milliseconds, and each may cut up to 1 ms.
		if outside := firstStart + timing.TotalMS - end; timing.GatewayUS >= (outside+2)*1000 {
			t.Fatalf("gateway time %d us exceeds the %d ms outside the calls %+v", timing.GatewayUS, outside, attempts)
		}
	}
}

// Preparation occupies [0,20), a failed call [20,120), the wait before the next call [120,150),
// that call [150,335) and finalization until the response is ready at 380 ms. Provider time
// includes the wait. What arrived first of a stream counts from the start of its call, and what the client
// got first from the request's. The gateway's own time is the time outside the calls without the rate
// limit's wait and the processing's time there. A response that is not streamed arrives whole when its
// call ends, so its record has no first chunk, token or answer token.
func TestProviderTimeSpansTheCallsOnTheRequestClock(t *testing.T) {
	startedAt := time.Now().Add(-400 * time.Millisecond)
	input := EventInput{
		RequestType:   string(schemas.ChatCompletionStreamRequest),
		StartedAt:     startedAt,
		RateLimitWait: 15 * time.Millisecond,
		FirstTokenAt:  startedAt.Add(170 * time.Millisecond),
		FirstAnswerAt: startedAt.Add(250 * time.Millisecond),
		// 2 ms before the first call and 1 ms after the last.
		ProcessingTimeOutsideCalls: 3 * time.Millisecond,
		ResponseReadyAt:            startedAt.Add(380 * time.Millisecond),
		ProviderAttempts: []ProviderAttemptInput{
			{StartedAt: startedAt.Add(20 * time.Millisecond), CompletedAt: startedAt.Add(120 * time.Millisecond)},
			{
				StartedAt: startedAt.Add(150 * time.Millisecond), CompletedAt: startedAt.Add(335 * time.Millisecond),
				FirstOutputAt: startedAt.Add(160 * time.Millisecond), FirstTokenAt: startedAt.Add(165 * time.Millisecond), FirstAnswerAt: startedAt.Add(240 * time.Millisecond),
			},
		},
	}
	event := mustNewRequestEvent(t, input)
	timing := event.Performance
	calls := event.ProviderAttempts
	if calls[0].StartMS != 20 || calls[1].StartMS+calls[1].LatencyMS != 335 || timing.RateLimitWaitMS != 15 ||
		*timing.TTFTMS != 170 || *timing.TTFATMS != 250 {
		t.Fatalf("calls %+v and timing %+v, want calls from 20 ms to 335 ms, a 15 ms wait and first token and answer at 170 and 250 ms", calls, timing)
	}
	if calls[0].TTFCMS != nil || calls[1].TTFCMS == nil || *calls[1].TTFCMS != 10 || *calls[1].TTFTMS != 15 || *calls[1].TTFATMS != 90 {
		t.Fatalf("calls %+v, want first chunk, token and answer of the second after 10, 15 and 90 ms", calls)
	}
	// (20 - 15) + (380 - 335) - 3 ms
	if timing.GatewayUS != 47000 {
		t.Fatalf("gateway time = %d us, want 47000", timing.GatewayUS)
	}
	// The wall clock can move back during a request, which then says nothing of a moment before its start, and a
	// moment after the request's end is its end.
	input.FirstTokenAt, input.FirstAnswerAt = startedAt.Add(-time.Millisecond), time.Now().Add(time.Hour)
	if timing := mustNewRequestEvent(t, input).Performance; timing.TTFTMS != nil || timing.TTFATMS == nil || *timing.TTFATMS != timing.TotalMS {
		t.Fatalf("a first token before the request and an answer after it have times %+v, want none and the whole %d ms", timing, timing.TotalMS)
	}
	input.RequestType = string(schemas.ChatCompletionRequest)
	event = mustNewRequestEvent(t, input)
	if timing, call := event.Performance, event.ProviderAttempts[1]; timing.TTFTMS != nil || timing.TTFATMS != nil || call.TTFCMS != nil || call.TTFTMS != nil || call.TTFATMS != nil {
		t.Fatalf("a response that was not streamed has times %+v and a call with %+v, want none", timing, call)
	}
}
