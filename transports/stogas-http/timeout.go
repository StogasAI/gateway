package stogashttp

import (
	"context"
	"math"
	"sync"
	"time"
)

// Output progress moves the deadline without resetting a timer for every token.
// This limits client waiting, never the lifetime of dispatched provider work.
type responseDeadline struct {
	mu       sync.Mutex
	timer    *time.Timer
	total    time.Time
	deadline time.Time
	idle     time.Duration
	context  context.Context
	cancel   context.CancelFunc
	stopped  bool
	expired  bool
	calling  bool // a provider call started and has not returned
	// The provider call in flight stops itself when its idle window ends
	// without output, and the caller waits within the total deadline until it
	// returns or its first output arrives.
	limited bool
	// silent is told when the caller's wait ends before the first output of the call in flight.
	silent func()
}

func newResponseDeadline(startedAt time.Time, total time.Duration) *responseDeadline {
	ctx, cancel := context.WithCancel(context.Background())
	deadline := startedAt.Add(total)
	wait := &responseDeadline{total: deadline, deadline: deadline, context: ctx, cancel: cancel}
	wait.mu.Lock()
	wait.timer = time.AfterFunc(time.Until(deadline), wait.check)
	wait.mu.Unlock()
	return wait
}

// startOutput gives a provider call the output idle window of its pair's
// policy. Each retry and fallback call gets a new window within the total
// deadline. A call that stops, and whose window ends before the total
// deadline, is limited: it stops itself when its window ends without output,
// and a retry or a fallback can still answer the caller. silent, if any, runs when the caller's
// wait ends before the first output of a call that is not limited.
func (wait *responseDeadline) startOutput(idle time.Duration, stops bool, silent func()) (started, limited bool) {
	if wait == nil {
		return true, false
	}
	wait.mu.Lock()
	defer wait.mu.Unlock()
	// A caller that left before the deadline did not time out.
	if wait.stopped {
		return false, false
	}
	now := time.Now()
	if !now.Before(wait.deadline) {
		wait.expire()
		return false, false
	}
	wait.idle, wait.calling = idle, true
	next := now.Add(idle)
	wait.limited = stops && next.Before(wait.total)
	if wait.limited || next.After(wait.total) {
		next = wait.total
	}
	if !wait.limited {
		wait.silent = silent
	}
	wait.deadline = next
	wait.timer.Reset(next.Sub(now))
	return true, wait.limited
}

// endOutput ends a provider call's output window when the call returns. Until
// the next call starts, the caller waits within the total deadline. A window
// that ran out first timed the caller out.
func (wait *responseDeadline) endOutput() {
	if wait == nil {
		return
	}
	wait.mu.Lock()
	defer wait.mu.Unlock()
	wait.calling, wait.limited, wait.silent = false, false, nil
	if wait.stopped {
		return
	}
	now := time.Now()
	if !now.Before(wait.deadline) {
		wait.expire()
		return
	}
	wait.deadline = wait.total
	wait.timer.Reset(wait.total.Sub(now))
}

// callInFlight reports whether a provider call started and has not returned.
// Without a deadline, every call may be in flight.
func (wait *responseDeadline) callInFlight() bool {
	if wait == nil {
		return true
	}
	wait.mu.Lock()
	defer wait.mu.Unlock()
	return wait.calling
}

// remaining reports how long the caller still waits for output.
func (wait *responseDeadline) remaining() time.Duration {
	if wait == nil {
		return time.Duration(math.MaxInt64)
	}
	wait.mu.Lock()
	defer wait.mu.Unlock()
	if wait.stopped {
		return 0
	}
	return time.Until(wait.deadline)
}

// Called with mu held, including when expiry races dispatch or completion.
func (wait *responseDeadline) expire() {
	wait.expired, wait.stopped = true, true
	wait.timer.Stop()
	wait.cancel()
	if wait.silent != nil {
		wait.silent()
	}
}

func (wait *responseDeadline) check() {
	wait.mu.Lock()
	if wait.stopped {
		wait.mu.Unlock()
		return
	}
	remaining := time.Until(wait.deadline)
	if remaining > 0 {
		wait.timer.Reset(remaining)
	} else {
		wait.expire()
	}
	wait.mu.Unlock()
}

func (wait *responseDeadline) observe(at time.Time) {
	if wait == nil || at.IsZero() {
		return
	}
	wait.mu.Lock()
	if wait.stopped {
		wait.mu.Unlock()
		return
	}
	// Late output cannot revive a request while the timer callback is queued.
	if !at.Before(wait.deadline) {
		wait.expire()
	} else {
		wait.silent = nil
		next := at.Add(wait.idle)
		if next.After(wait.total) {
			next = wait.total
		}
		if wait.limited {
			// A limited call's first output starts its idle window.
			wait.limited = false
			wait.deadline = next
			wait.timer.Reset(time.Until(next))
		} else if next.After(wait.deadline) {
			wait.deadline = next
		}
	}
	wait.mu.Unlock()
}

func (wait *responseDeadline) stop() {
	if wait == nil {
		return
	}
	wait.mu.Lock()
	defer wait.mu.Unlock()
	if !wait.stopped {
		if !time.Now().Before(wait.deadline) {
			wait.expire()
		} else {
			wait.stopped = true
			wait.timer.Stop()
		}
	}
}

func (wait *responseDeadline) timedOut() bool {
	if wait == nil {
		return false
	}
	wait.mu.Lock()
	defer wait.mu.Unlock()
	return wait.expired || (!wait.stopped && !time.Now().Before(wait.deadline))
}

func (wait *responseDeadline) waiting() bool {
	if wait == nil {
		return true
	}
	wait.mu.Lock()
	defer wait.mu.Unlock()
	return !wait.stopped && time.Now().Before(wait.deadline)
}

func (wait *responseDeadline) done() <-chan struct{} {
	if wait == nil {
		return nil
	}
	return wait.context.Done()
}

func (wait *responseDeadline) deliveryContext(provider context.Context) context.Context {
	if wait == nil {
		return provider
	}
	return wait.context
}
