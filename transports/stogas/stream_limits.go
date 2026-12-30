package stogas

import (
	"cmp"
	"math"
	"sync/atomic"
	"time"

	"github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
)

// ErrOutputTimeout ends a call that sent no output within its policies' output idle limit, and
// ErrSlowStart a stream whose model did not start within their routing.fallbackAfterSeconds.
var (
	ErrOutputTimeout = outcome.New(outcome.Timeout).Saying("output_timeout", "The provider sent no output within the output idle limit.")
	ErrSlowStart     = outcome.New(outcome.Timeout).Saying("output_timeout", "The provider did not start its reply within the time of routing.fallbackAfterSeconds.")
)

// StreamLimits limit how long a stream keeps its caller waiting for its first output.
type StreamLimits struct {
	// abort ends the call in core, or is nil where no limit ends it.
	abort *utils.AttemptAbort
	// start runs until the stream shows that its model runs, and starting is set until then, or until
	// the time or the call was over first.
	start    *time.Timer
	starting atomic.Bool
	started  func(inTime bool)
	// slow says that the start timer ended the call.
	slow atomic.Bool
}

type streamLimitsKey struct{}

// LimitStream starts the limits of ctx's call, a stream. The call ends if its provider sends no output
// within output. started learns once whether the stream shows within start that its model runs, and if
// it does not and ends is set, the call ends then. A time of zero is no limit.
func LimitStream(ctx *schemas.BifrostContext, output, start time.Duration, ends bool, started func(inTime bool)) *StreamLimits {
	if output == 0 && start == 0 {
		return nil
	}
	limits := &StreamLimits{started: started}
	ends = ends && start > 0
	if output > 0 || ends {
		limits.abort = utils.NewAttemptAbort(cmp.Or(output, math.MaxInt64))
		ctx.SetValue(schemas.BifrostContextKeyStreamAttemptAbort, limits.abort)
	}
	if start > 0 {
		limits.starting.Store(true)
		limits.start = time.AfterFunc(start, func() {
			if !limits.starting.CompareAndSwap(true, false) {
				return
			}
			started(false)
			if ends {
				limits.slow.Store(true)
				limits.abort.Expire()
			}
		})
	}
	ctx.SetValue(streamLimitsKey{}, limits)
	return limits
}

// streamLimits are the limits of ctx's call, or nil where it has none.
func streamLimits(ctx *schemas.BifrostContext) *StreamLimits {
	limits, _ := ctx.Value(streamLimitsKey{}).(*StreamLimits)
	return limits
}

// noteStart notes that the stream shows that its model runs.
func (l *StreamLimits) noteStart() {
	if l != nil && l.starting.CompareAndSwap(true, false) {
		l.start.Stop()
		l.started(true)
	}
}

// End stops the limits, once the first output arrived or the call returned, and returns the error of
// the one that ended the call, or nil.
func (l *StreamLimits) End() *outcome.Error {
	if l == nil {
		return nil
	}
	if l.starting.CompareAndSwap(true, false) {
		l.start.Stop()
	}
	switch {
	case l.abort.Disarm():
		return nil
	case l.slow.Load():
		return ErrSlowStart
	}
	return ErrOutputTimeout
}
