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
	// events. tail is the buffer that the end of a Write gets its padding in, and sent counts what
	// went out.
	padding responsePadding
	tail    []byte
	sent    int
}

// Write sends data and flushes it. Its padding goes out with its last part, so that no flush, and
// so no TLS record, has the length of the data alone.
func (w *responseWriter) Write(data []byte) (int, error) {
	w.share.leave()
	missing := w.padding.missing(len(data))
	if missing == 0 {
		return w.send(data)
	}
	whole := len(data) - len(data)%responsePartBytes
	written, err := w.send(data[:whole])
	if err != nil {
		return written, err
	}
	w.tail = w.padding.add(append(w.tail[:0], data[whole:]...), missing)
	defer clear(w.tail)
	n, err := w.send(w.tail)
	return written + min(n, len(data)-whole), err
}

// finish completes the size of everything that was sent, so the end of a stream does not show how
// many events it had.
func (w *responseWriter) finish() {
	if missing := w.padding.missing(w.sent); missing != 0 {
		_, _ = w.send(w.padding.add(nil, missing))
	}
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

// boundedResponse writes a reply whose reader skips this padding. An encrypted session pads its own
// records.
func boundedResponse(ctx *requestContext, padding responsePadding) *responseWriter {
	if ctx.encrypted != nil {
		padding = noPadding
	}
	return &responseWriter{writer: ctx.writer, control: http.NewResponseController(ctx.writer), deadline: ctx.deliveryDeadline, idle: downstreamWriteIdleTimeout, share: ctx.share, padding: padding}
}

// writeResponse sends a whole JSON document.
func (s *Server) writeResponse(ctx *requestContext, status int, data []byte) {
	ctx.writer.Header().Set("Content-Type", "application/json")
	ctx.writer.WriteHeader(status)
	_, _ = boundedResponse(ctx, padJSON).Write(data)
}

// streamBatchBytes is how much an interval holds before it is sent early.
const streamBatchBytes = 32 << 10

// writeStream sends an event stream, whose source gives whole events to each Write. With an
// interval it sends what arrived in each one together, so the time of a write does not show
// when a token arrived, and an interval without an event sends nothing.
func (s *Server) writeStream(ctx *requestContext, source *sseStreamReader) {
	stop := context.AfterFunc(ctx.request.Context(), func() { _ = source.Close() })
	defer stop()
	defer source.Close()
	writer := boundedResponse(ctx, padEvents)
	// The stream's own goroutine prepares a fallback while this one writes keepalives.
	writer.share = nil
	defer source.delivered()
	interval := time.Duration(ctx.padding.IntervalMilliseconds) * time.Millisecond
	if interval == 0 {
		if _, err := source.WriteTo(writer); err == nil {
			writer.finish()
		}
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	batch := make([]byte, 0, streamBatchBytes)
	for {
		var err error
		batch, err = source.collect(batch[:0], ticker.C)
		if len(batch) != 0 {
			_, failed := writer.Write(batch)
			clear(batch)
			if failed != nil {
				return
			}
			if source.firstTokenTaken && source.firstTokenWrittenAt.IsZero() {
				source.firstTokenWrittenAt = time.Now()
			}
		}
		if err != nil {
			writer.finish()
			return
		}
	}
}
