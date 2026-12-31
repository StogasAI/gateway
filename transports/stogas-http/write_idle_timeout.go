package stogashttp

import (
	"context"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/confidential/channel"
)

// responsePartBytes is how much of a write goes out at once: the content of one record of an
// encrypted session, whose records so are all full except the last of a write.
const responsePartBytes = channel.MaxRecordPlaintext

// Only the HTTP handler writes a response. Each pending bounded write and flush
// has a deadline on its response stream; quiet provider time has none.
type responseWriter struct {
	writer   http.ResponseWriter
	control  *http.ResponseController
	deadline time.Time
	idle     time.Duration
	// share is the request's place among the requests that prepare. Each Write of an answer gives
	// it up, so a caller that reads slowly or not at all never holds one.
	share *shareTicket
	// padding completes the size of each Write, which holds a whole JSON document or whole
	// events, to blocks of block bytes. joint is the buffer where padding and data meet, and sent
	// counts what went out.
	padding responsePadding
	block   int
	joint   []byte
	sent    int
}

// Write sends data with its padding and flushes it.
func (w *responseWriter) Write(data []byte) (int, error) {
	w.share.leave()
	return w.sendPadded(data, w.padding.missing(len(data), w.block))
}

// finish sends the last events of a stream. Their padding also completes the size of everything
// that was sent, so the end of a stream does not show how many events it had. A stream that ended
// without a last event passes nil.
func (w *responseWriter) finish(last []byte) error {
	missing := w.padding.missing(len(last), w.block)
	missing += w.padding.missing(w.sent+missing+len(last), w.block)
	_, err := w.sendPadded(last, missing)
	return err
}

// sendPadded sends data and this many bytes of padding in full parts, so that no flush, and so no
// TLS record, has the length of the data alone. It copies only the part that holds both.
func (w *responseWriter) sendPadded(data []byte, missing int) (int, error) {
	if missing == 0 {
		return w.send(data)
	}
	defer func() { clear(w.joint) }()
	if w.padding == padEvents {
		first := min(len(data), responsePartBytes-missing%responsePartBytes)
		w.joint = append(w.padding.appendTo(w.joint[:0], missing), data[:first]...)
		if n, err := w.send(w.joint); err != nil {
			return max(0, n-missing), err
		}
		n, err := w.send(data[first:])
		return first + n, err
	}
	whole := len(data) - len(data)%responsePartBytes
	if n, err := w.send(data[:whole]); err != nil {
		return n, err
	}
	w.joint = w.padding.appendTo(append(w.joint[:0], data[whole:]...), missing)
	n, err := w.send(w.joint)
	return whole + min(n, len(data)-whole), err
}

// send sends data in parts and flushes each.
func (w *responseWriter) send(data []byte) (int, error) {
	written := 0
	for part := range slices.Chunk(data, responsePartBytes) {
		deadline := time.Now().Add(w.idle)
		if !w.deadline.IsZero() && w.deadline.Before(deadline) {
			deadline = w.deadline
		}
		if err := w.control.SetWriteDeadline(deadline); err != nil {
			return written, err
		}
		n, err := w.writer.Write(part)
		written += n
		w.sent += n
		if err == nil && n != len(part) {
			err = io.ErrShortWrite
		}
		if err == nil {
			err = w.control.Flush()
		}
		if err != nil {
			return written, err
		}
		if err := w.control.SetWriteDeadline(time.Time{}); err != nil {
			return written, err
		}
	}
	return written, nil
}

// boundedResponse writes a reply whose reader skips this padding, unless the request goes without. An
// encrypted session pads its own records.
func boundedResponse(ctx *requestContext, padding responsePadding) *responseWriter {
	if ctx.encrypted != nil || ctx.unpadded {
		padding = noPadding
	}
	return &responseWriter{writer: ctx.writer, control: http.NewResponseController(ctx.writer), deadline: ctx.deliveryDeadline, idle: downstreamWriteIdleTimeout, share: ctx.share, padding: padding, block: responseBlockBytes}
}

// writeResponse sends a whole JSON document.
func (s *Server) writeResponse(ctx *requestContext, status int, data []byte) {
	ctx.writer.Header().Set("Content-Type", "application/json")
	ctx.writer.WriteHeader(status)
	_, _ = boundedResponse(ctx, padJSON).Write(data)
}

// streamBatchBytes is how much a paced stream holds before it is sent early.
const streamBatchBytes = 32 << 10

// writeStream sends an event stream, whose source gives whole events. A paced one sends once in
// every interval: what arrived in it, completed to one size, or padding of that size when nothing
// did. An observer then sees when the stream starts and ends, and nothing of its tokens.
func (s *Server) writeStream(ctx *requestContext, source *sseStreamReader) {
	stop := context.AfterFunc(ctx.request.Context(), func() { _ = source.Close() })
	defer stop()
	defer source.Close()
	writer := boundedResponse(ctx, padEvents)
	// The stream's own goroutine prepares a fallback while this one writes keepalives.
	writer.share = nil
	defer source.delivered()
	interval := time.Duration(ctx.pacing.IntervalMilliseconds) * time.Millisecond
	if interval == 0 {
		if source.writeTo(writer) == nil {
			_ = writer.finish(nil)
		}
		return
	}
	// All writes of a paced stream have one size, also where nothing else is padded. The records of an
	// encrypted session have blocks of their own, which are smaller.
	writer.padding, writer.block = padEvents, pacedBlock(interval)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	ticks := ticker.C
	batch := make([]byte, 0, writer.block)
	for {
		events, last, ended := source.collect(batch[:0], max(streamBatchBytes, writer.block), ticks)
		var err error
		switch {
		case last, ended && ticks != nil:
			// Nothing follows the end of a stream, so no further tick sends padding.
			err, ticks = writer.finish(events), nil
		case ended:
		case len(events) == 0:
			_, err = writer.sendPadded(nil, writer.block)
		default:
			_, err = writer.Write(events)
		}
		clear(events)
		if err == nil && source.firstTokenTaken && source.firstTokenWrittenAt.IsZero() {
			source.firstTokenWrittenAt = time.Now()
		}
		if err != nil || ended {
			return
		}
		batch = events
	}
}
