package stogashttp

import (
	"bytes"
	"context"
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// One producer hands bounded frames to one response consumer. Closing the
// consumer does not release bytes still held by a producer that is stopping.
type sseStreamEvent struct {
	data     []byte
	reserved int
	// begins marks the events of the chunks that carry the stream's first token and its first answer.
	begins [2]bool
	// last marks the event that ends the stream.
	last bool
}

// eventWriter sends whole events, and the last ones of a stream with finish.
type eventWriter interface {
	io.Writer
	finish(last []byte) error
}

type sseStreamReader struct {
	eventCh        chan sseStreamEvent
	closeCh        chan struct{}
	closeOnce      sync.Once
	doneOnce       sync.Once
	deliveryMemory *requestMemoryLease
	// ending, if set, runs before the event that ends the stream leaves.
	ending       func()
	readMu       sync.Mutex
	consumerDone bool
	producerDone bool
	// pacing is the time between two writes of a paced stream, whose pace starts at startedAt, and zero for any other.
	// taken marks the first token, the first answer and the end once the writer has them, and sentAfter says how long
	// after the start their write ended, or zero until then.
	pacing    time.Duration
	startedAt time.Time
	taken     [3]bool
	sentAfter [3]atomic.Int64
}

func newSSEStreamReader(deliveryMemory *requestMemoryLease, pacing time.Duration) *sseStreamReader {
	return &sseStreamReader{
		eventCh:        make(chan sseStreamEvent, 1),
		closeCh:        make(chan struct{}),
		deliveryMemory: deliveryMemory,
		pacing:         pacing,
		startedAt:      time.Now(),
	}
}

// wrote notes that a write of a paced stream ended, which sent all that the writer has taken.
func (r *sseStreamReader) wrote() {
	for index, taken := range r.taken {
		if taken {
			r.sentAfter[index].CompareAndSwap(0, int64(time.Since(r.startedAt)))
		}
	}
}

// paced says when a paced stream sends the first token, the first answer and its end, which it accepts at the given
// times: when their write ended, or at the next tick while they wait for it. A closed stream sends nothing more.
func (r *sseStreamReader) paced(token, answer, end time.Time) (tokenSent, answerSent, endSent time.Time) {
	sent := func(index int, accepted time.Time) time.Time {
		if accepted.IsZero() {
			return accepted
		}
		if after := r.sentAfter[index].Load(); after != 0 {
			return r.startedAt.Add(time.Duration(after))
		}
		select {
		case <-r.closeCh:
			return accepted
		default:
			return accepted.Add(r.pacing - accepted.Sub(r.startedAt)%r.pacing)
		}
	}
	return sent(0, token), sent(1, answer), sent(2, end)
}

// collect appends to batch the events that arrive before the next tick and returns them at that tick,
// or at once when they fill limit bytes. last reports that they hold the stream's last event, which
// waits for its tick too, and ended that no event follows.
func (r *sseStreamReader) collect(batch []byte, limit int, tick <-chan time.Time) (events []byte, last, ended bool) {
	r.readMu.Lock()
	defer r.readMu.Unlock()
	for len(batch) < limit {
		select {
		case <-r.closeCh:
			r.finishConsumer()
			return batch, false, true
		default:
		}
		select {
		case event, ok := <-r.eventCh:
			if !ok {
				r.finishConsumer()
				return batch, false, true
			}
			batch = append(batch, event.data...)
			for index, marks := range [...]bool{event.begins[0], event.begins[1], event.last} {
				r.taken[index] = r.taken[index] || marks
			}
			r.releaseEvent(event)
			if event.last {
				select {
				case <-tick:
				case <-r.closeCh:
				}
				return batch, true, false
			}
		case <-r.closeCh:
			r.finishConsumer()
			return batch, false, true
		case <-tick:
			return batch, false, false
		}
	}
	return batch, false, false
}

func (r *sseStreamReader) Close() error {
	r.closeOnce.Do(func() {
		close(r.closeCh)
	})
	r.readMu.Lock()
	defer r.readMu.Unlock()
	r.finishConsumer()
	return nil
}

func (r *sseStreamReader) closed() <-chan struct{} {
	return r.closeCh
}

// sendError sends the events that end a stream with an error. When data admission is full it still
// delivers the first alone, which is small, and the reader's one-item queue bounds how many wait.
func (r *sseStreamReader) sendError(ctx context.Context, first, rest []byte) bool {
	defer clear(first)
	defer clear(rest)
	if len(first) == 0 {
		return false
	}
	whole, small := sseStreamEvent{data: slices.Concat(first, rest), last: true}, sseStreamEvent{data: slices.Clone(first), last: true}
	send := func(event sseStreamEvent) bool { return r.sendUnreserved(ctx, event) }
	if ctx.Err() != nil {
		// The client may still read, but nothing waits for it.
		send = r.trySendUnreserved
	}
	sent, capacityExceeded := r.sendReserved(whole, send)
	if capacityExceeded {
		clear(whole.data)
		return send(small)
	}
	clear(small.data)
	return sent
}

// frameSSEEvent writes an event whose data is JSON. A provider can send its JSON in several lines, which break only
// between two tokens. Such a break would end the event's line here, so a space takes its place.
func frameSSEEvent(eventType string, data []byte) []byte {
	var event []byte
	if eventType == "" {
		event = make([]byte, 0, 6+len(data)+2)
		event = append(event, "data: "...)
	} else {
		event = make([]byte, 0, 7+len(eventType)+7+len(data)+2)
		event = append(event, "event: "...)
		event = append(event, eventType...)
		event = append(event, "\ndata: "...)
	}
	start := len(event)
	event = append(event, data...)
	for _, lineEnd := range []byte("\r\n") {
		for rest := event[start:]; ; {
			at := bytes.IndexByte(rest, lineEnd)
			if at < 0 {
				break
			}
			rest[at] = ' '
			rest = rest[at+1:]
		}
	}
	return append(event, '\n', '\n')
}

func frameSSEComment(comment string) []byte {
	event := make([]byte, 0, 2+len(comment)+2)
	event = append(event, ':', ' ')
	event = append(event, comment...)
	event = append(event, '\n', '\n')
	return event
}

// sendDone ends a Chat Completions stream. Its event is as small as a comment, so it takes no memory
// that a whole reply could then lack for its end.
func (r *sseStreamReader) sendDone(ctx context.Context) bool {
	return r.sendUnreserved(ctx, sseStreamEvent{data: frameSSEDone(), last: true})
}

func frameSSEDone() []byte {
	return []byte("data: [DONE]\n\n")
}

// Send operations transfer ownership of the frame, or clear it on rejection.
// Capacity rejection alone leaves ownership with the caller for error fallback.
func (r *sseStreamReader) send(ctx context.Context, event []byte) (sent, capacityExceeded bool) {
	return r.sendEvent(ctx, sseStreamEvent{data: event})
}

func (r *sseStreamReader) sendEvent(ctx context.Context, event sseStreamEvent) (sent, capacityExceeded bool) {
	if ctx.Err() != nil {
		clear(event.data)
		return false, false
	}
	return r.sendReserved(event, func(event sseStreamEvent) bool { return r.sendUnreserved(ctx, event) })
}

// sendReserved sends an event once data admission has room for it.
func (r *sseStreamReader) sendReserved(event sseStreamEvent, send func(sseStreamEvent) bool) (sent, capacityExceeded bool) {
	select {
	case <-r.closeCh:
		clear(event.data)
		return false, false
	default:
	}
	if !r.reserveEvent(&event) {
		return false, true
	}
	return send(event), false
}

func (r *sseStreamReader) sendUnreserved(ctx context.Context, event sseStreamEvent) bool {
	r.end(event)
	select {
	case r.eventCh <- event:
		return true
	case <-r.closeCh:
	case <-ctx.Done():
	}
	r.releaseEvent(event)
	return false
}

// trySendUnreserved sends an event only if the consumer's queue has room for it now.
func (r *sseStreamReader) trySendUnreserved(event sseStreamEvent) bool {
	r.end(event)
	select {
	case r.eventCh <- event:
		return true
	default:
	}
	r.releaseEvent(event)
	return false
}

func (r *sseStreamReader) end(event sseStreamEvent) {
	if event.last && r.ending != nil {
		r.ending()
	}
}

func (r *sseStreamReader) reserveEvent(event *sseStreamEvent) bool {
	if r.deliveryMemory == nil || len(event.data) == 0 {
		return true
	}
	if !r.deliveryMemory.grow(len(event.data)) {
		return false
	}
	event.reserved = len(event.data)
	return true
}

func (r *sseStreamReader) releaseEvent(event sseStreamEvent) {
	clear(event.data)
	if r.deliveryMemory != nil {
		r.deliveryMemory.shrink(event.reserved)
	}
}

func (r *sseStreamReader) done() {
	r.doneOnce.Do(func() {
		close(r.eventCh)
		r.readMu.Lock()
		defer r.readMu.Unlock()
		r.producerDone = true
		if r.consumerDone {
			r.finishConsumer()
		}
	})
}

// Called with readMu held. A sender racing Close can still enqueue a frame;
// done repeats this cleanup after the last sender has returned.
func (r *sseStreamReader) finishConsumer() {
	r.consumerDone = true
	for {
		select {
		case event, ok := <-r.eventCh:
			if ok {
				r.releaseEvent(event)
				continue
			}
		default:
		}
		break
	}
	if r.producerDone && r.deliveryMemory != nil {
		r.deliveryMemory.release()
	}
}

// writeTo writes each event whole, and keeps its memory reserved until the write, with its flush,
// has returned.
func (r *sseStreamReader) writeTo(writer eventWriter) error {
	r.readMu.Lock()
	defer r.readMu.Unlock()
	defer r.finishConsumer()
	for {
		select {
		case <-r.closeCh:
			return nil
		case event, ok := <-r.eventCh:
			if !ok {
				return nil
			}
			var err error
			if event.last {
				err = writer.finish(event.data)
			} else {
				_, err = writer.Write(event.data)
			}
			r.releaseEvent(event)
			if err != nil {
				return err
			}
		}
	}
}
