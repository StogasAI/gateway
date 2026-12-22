// Package providerio admits provider response storage before buffering and
// decoding. Reservations belong to the inference lifecycle, not the socket.
package providerio

import (
	"bytes"
	"context"
	"io"
	"net/http"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
)

// ErrCapacity ends the read of an answer that the gateway has no memory for.
var ErrCapacity = &outcome.Error{Outcome: outcome.Unknown, Answer: outcome.Answer{
	Status: http.StatusServiceUnavailable, Type: "service_unavailable", Code: "gateway_capacity_exceeded",
	Message: "Gateway capacity is temporarily exhausted. Retry the request later.",
}}

// Budget charges a request for what the gateway holds of its reply.
type Budget interface {
	// ReserveResponse charges bytes that stay with what is decoded of them, and JSON values that
	// are decoded together, until the request ends.
	ReserveResponse(bytes, values int64) bool
	// ReserveTemporary charges the state of a decoder until release.
	ReserveTemporary(bytes int64) (release func(), ok bool)
}

type budgetKey struct{}

func WithBudget(ctx context.Context, budget Budget) context.Context {
	return context.WithValue(ctx, budgetKey{}, budget)
}

func budgetFrom(ctx context.Context) Budget {
	budget, _ := ctx.Value(budgetKey{}).(Budget)
	return budget
}

// streamTextShare is the part of a stream's bytes that stays until the stream ends. The events that
// end a reply repeat its text, so core and the bridge each keep it, while an event of a few
// characters of text takes hundreds of bytes: 2 to 9% of the bytes stayed in live measurements.
const streamTextShare = 20

// reader charges a budget for what its consumer holds of a reply, before the consumer can grow a
// buffer of its own. A whole body stays, and so do all values that are decoded of it. An event of a
// stream is garbage once the client has it, so a stream costs its text, its largest event and the
// events that core queues while a client reads slowly. A charge never falls before the request ends.
type reader struct {
	source io.Reader
	limit  int64
	total  int64
	// budget is nil where only a decoder reads the bytes, whose state is charged as a whole.
	budget Budget
	// events is nil for a whole body.
	events *eventWindow
	// opaque bytes are encrypted, and their decryption charges the values in them.
	opaque bool
	values valueCounter

	chargedBytes, chargedValues int64
}

func (r *reader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	p = p[:min(len(p), 16<<10)]
	remaining := r.limit - r.total
	if remaining <= 0 {
		var extra [1]byte
		n, err := r.source.Read(extra[:])
		if n != 0 {
			return 0, ErrTooLarge
		}
		return 0, err
	}
	p = p[:min(int64(len(p)), remaining)]
	if !r.charge(int64(len(p))) {
		return 0, ErrCapacity
	}
	n, err := r.source.Read(p)
	r.total += int64(n)
	if !r.admit(p[:n]) {
		clear(p[:n])
		return 0, ErrCapacity
	}
	return n, err
}

// admit charges the values in data, which the consumer decodes next.
func (r *reader) admit(data []byte) bool {
	if r.budget == nil {
		return true
	}
	for len(data) > 0 {
		size, ended := len(data), false
		if r.events != nil {
			size, ended = r.events.take(data)
		}
		if !r.opaque {
			r.values.add(data[:size])
		}
		if !r.charge(0) {
			return false
		}
		if ended {
			r.events.next()
			r.values = valueCounter{}
		}
		data = data[size:]
	}
	return true
}

// charge charges what the consumer holds once it has ahead bytes more, as far as that is more than
// it ever held.
func (r *reader) charge(ahead int64) bool {
	if r.budget == nil {
		return true
	}
	held := r.total + ahead
	if r.events != nil {
		held = r.events.bytes + ahead + held/streamTextShare
	}
	bytes, values := max(0, held-r.chargedBytes), max(0, r.values.count-r.chargedValues)
	if bytes == 0 && values == 0 {
		return true
	}
	if !r.budget.ReserveResponse(bytes, values) {
		return false
	}
	r.chargedBytes += bytes
	r.chargedValues += values
	return true
}

// eventWindow sums the bytes of the last events of a stream, as many as core's channel holds for a
// client that reads slowly. An event ends with a blank line.
type eventWindow struct {
	sizes [schemas.DefaultStreamBufferSize]int64
	// at is the arriving event.
	at    int
	bytes int64
	// text says that the arriving line has text, and lines that the arriving event has such a line.
	text, lines bool
}

// take adds the part of data that belongs to the arriving event, and reports whether it ends there.
func (w *eventWindow) take(data []byte) (size int, ended bool) {
	defer func() {
		w.sizes[w.at] += int64(size)
		w.bytes += int64(size)
	}()
	for size < len(data) {
		line, _, broken := bytes.Cut(data[size:], []byte("\n"))
		size += len(line)
		w.text = w.text || len(bytes.TrimRight(line, "\r")) != 0
		if !broken {
			break
		}
		size++
		if !w.text && w.lines {
			return size, true
		}
		w.lines, w.text = w.lines || w.text, false
	}
	return size, false
}

// next goes on to the event after the one that ended, which takes the place of the oldest.
func (w *eventWindow) next() {
	w.at = (w.at + 1) % len(w.sizes)
	w.bytes -= w.sizes[w.at]
	w.sizes[w.at] = 0
	w.lines = false
}

// valueCounter counts JSON containers, strings (including member names) and primitive runs
// without allocating a parse tree. This also conservatively counts SSE field
// names and comments. Syntax validation remains the provider codec's job.
type valueCounter struct {
	count                      int64
	quoted, escaped, primitive bool
}

func (v *valueCounter) add(data []byte) {
	for _, c := range data {
		// JSON strings cannot contain literal line breaks. SSE comments and
		// fields can contain unmatched quotes; they must not hide structure
		// in the next event's independently parsed JSON.
		if c == '\n' || c == '\r' {
			v.quoted, v.escaped, v.primitive = false, false, false
			continue
		}
		if v.quoted {
			if v.escaped {
				v.escaped = false
			} else if c == '\\' {
				v.escaped = true
			} else if c == '"' {
				v.quoted = false
			}
			continue
		}
		switch c {
		case '"':
			v.count++
			v.quoted = true
			v.primitive = false
		case '{', '[':
			v.count++
			v.primitive = false
		case '}', ']', ',', ':', ' ', '\t':
			v.primitive = false
		default:
			if !v.primitive {
				v.count++
				v.primitive = true
			}
		}
	}
}

// Admitted reads a whole reply of at most maximum bytes that its encryption hid from the transport,
// and charges the budget of ctx for it.
func Admitted(ctx context.Context, source io.Reader, maximum int64) io.Reader {
	return &reader{source: source, limit: maximum, budget: budgetFrom(ctx)}
}

// AdmitEvents charges the budget of ctx for the values of a stream's events that their encryption
// hid from the transport, one event at a time. Their bytes are fewer than those of the encrypted
// events, which the transport charged.
func AdmitEvents(ctx context.Context) func(event []byte) error {
	budget, charged := budgetFrom(ctx), int64(0)
	return func(event []byte) error {
		if budget == nil {
			return nil
		}
		var values valueCounter
		values.add(event)
		if more := values.count - charged; more > 0 {
			if !budget.ReserveResponse(0, more) {
				return ErrCapacity
			}
			charged = values.count
		}
		return nil
	}
}
