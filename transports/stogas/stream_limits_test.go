package stogas

import (
	"slices"
	"testing"
	"testing/synctest"
	"time"

	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
)

// The output limit ends the wait for a stream's first output, whatever came before. The start limit
// ends it only until the stream shows that its model runs, and only where another call can follow.
// started learns at most once whether the model started in time.
func TestAStreamsLimitsEndItsWait(t *testing.T) {
	event := func(kind schemas.ResponsesStreamResponseType) *schemas.BifrostStreamChunk {
		return &schemas.BifrostStreamChunk{BifrostResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{Type: kind}}
	}
	created, reasoning := event(schemas.ResponsesStreamResponseTypeCreated), event(schemas.ResponsesStreamResponseTypeOutputItemAdded)
	text := event(schemas.ResponsesStreamResponseTypeOutputTextDelta)
	text.BifrostResponsesStreamResponse.Delta = new("Hi")
	refused := &schemas.BifrostStreamChunk{BifrostError: outcome.Raise(outcome.New(outcome.ProviderOverloaded))}
	type sent struct {
		after time.Duration // since the event before
		chunk *schemas.BifrostStreamChunk
	}
	const output, start = 30 * time.Second, 5 * time.Second
	for _, test := range []struct {
		name          string
		output, start time.Duration
		ends          bool // another call can follow
		sent          []sent
		want          *outcome.Error // the limit that ends the call, or nil when the stream ends the wait
		took          time.Duration
		started       []bool
	}{
		{"no answer", output, start, true, nil, ErrSlowStart, start, []bool{false}},
		{"a receipt alone", output, start, true, []sent{{0, created}}, ErrSlowStart, start, []bool{false}},
		{"a start in time, then silence", output, start, true, []sent{{0, created}, {4 * time.Second, reasoning}}, ErrOutputTimeout, output, []bool{true}},
		{"a start in time and late output", output, start, true, []sent{{4 * time.Second, reasoning}, {25 * time.Second, text}}, nil, 29 * time.Second, []bool{true}},
		{"output in time", output, start, true, []sent{{0, created}, {4 * time.Second, text}}, nil, 4 * time.Second, []bool{true}},
		{"a refusal before the start", output, start, true, []sent{{0, created}, {time.Second, refused}}, nil, time.Second, nil},
		{"a late start that nothing can follow", output, start, false, []sent{{8 * time.Second, reasoning}, {time.Second, text}}, nil, 9 * time.Second, []bool{false}},
		{"a late start, then silence", output, start, false, []sent{{8 * time.Second, reasoning}}, ErrOutputTimeout, output, []bool{false}},
		{"a start limit alone", 0, start, true, []sent{{0, created}}, ErrSlowStart, start, []bool{false}},
		{"a start limit alone that ends nothing", 0, start, false, []sent{{time.Hour, text}}, nil, time.Hour, []bool{false}},
		{"an output limit alone", output, 0, true, []sent{{0, created}}, ErrOutputTimeout, output, nil},
		{"no limit", 0, 0, true, []sent{{time.Hour, text}}, nil, time.Hour, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := schemas.NewBifrostContextWithCancel(t.Context())
				defer cancel()
				var started []bool
				limits := LimitStream(ctx, test.output, test.start, test.ends, func(inTime bool) { started = append(started, inTime) })
				chunks, begun := make(chan *schemas.BifrostStreamChunk), time.Now()
				// Core's goroutine reads the stream until a limit ends it.
				go func() {
					defer close(chunks)
					ended := providerutils.AttemptAbortFromContext(ctx).Done()
					for _, sent := range test.sent {
						select {
						case <-time.After(sent.after):
							chunks <- sent.chunk
						case <-ended:
							return
						}
					}
					if test.want != nil {
						<-ended
					}
				}()
				_, failure := startStream(ctx, chunks)
				if took := time.Since(begun); outcome.Raised(failure) != test.want && test.want != nil || limits.End() != test.want || took != test.took {
					t.Errorf("ended after %s as %+v", took, failure)
				}
				// Nothing is left running that could still tell of the start.
				time.Sleep(2 * time.Hour)
				if synctest.Wait(); !slices.Equal(started, test.started) {
					t.Errorf("started %v, want %v", started, test.started)
				}
			})
		})
	}
}
