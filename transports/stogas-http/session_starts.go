package stogashttp

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/ingress"
)

// maxSessionStarts holds about a gigabyte of the memory budget.
const maxSessionStarts = 2048

// sessionStarts are the encrypted requests of senders that the gateway does not
// know yet, and the requests for the proof of a connection. Each holds memory
// while it waits for its client, for the hardware, for its key exchange, or for
// the one that another request of its session makes, so a flood could take all
// memory. Beyond maxSessionStarts, each new one ends another: of a few chosen at
// random, the one that has waited longest. A customer's takes a few milliseconds,
// so a flood ends its own.
type sessionStarts struct {
	mu      sync.Mutex
	waiting []*sessionStart
	ended   uint64
}

type sessionStart struct {
	// ctx ends once another request takes the place of this one.
	ctx     context.Context
	cancel  context.CancelCauseFunc
	control *http.ResponseController
	starts  *sessionStarts
	since   time.Time
	place   int // in starts.waiting, or -1 once it has left; guarded by starts.mu
}

// begin adds a request until done.
func (s *sessionStarts) begin(ctx context.Context, control *http.ResponseController) *sessionStart {
	start := &sessionStart{control: control, starts: s, since: time.Now()}
	start.ctx, start.cancel = context.WithCancelCause(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.waiting) >= maxSessionStarts {
		longest := chooseFrom(s.waiting, func(start *sessionStart) time.Time { return start.since }, time.Time.Compare)
		longest.leave()
		s.ended++
		longest.cancel(ingress.ErrBusy)
		_ = longest.control.SetReadDeadline(time.Now())
	}
	start.place = len(s.waiting)
	s.waiting = append(s.waiting, start)
	return start
}

// readUntil bounds the reads of the request's body. One that ends the request
// cancels it before it ends the reads, so either this or the read notices.
func (r *sessionStart) readUntil(deadline time.Time) error {
	err := r.control.SetReadDeadline(deadline)
	if ended := context.Cause(r.ctx); ended != nil {
		return ended
	}
	return err
}

// done ends the wait, once the gateway knows the sender or refuses the request.
// It reports whether the request may go on.
func (r *sessionStart) done() bool {
	r.starts.mu.Lock()
	defer r.starts.mu.Unlock()
	if r.place < 0 {
		return false
	}
	r.leave()
	r.cancel(nil)
	return true
}

// leave runs under starts.mu.
func (r *sessionStart) leave() {
	waiting := r.starts.waiting
	last := waiting[len(waiting)-1]
	waiting[r.place], last.place = last, r.place
	waiting[len(waiting)-1] = nil
	r.starts.waiting = waiting[:len(waiting)-1]
	r.place = -1
}
