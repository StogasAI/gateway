package stogashttp

import (
	"bytes"
	"context"
	"github.com/maximhq/bifrost/transports/stogas"
	"io"
	"net/http"
	"time"
)

const paddingBlockBytes = stogas.PaddingBlockBytes

var paddingSpaces = bytes.Repeat([]byte{' '}, 2*paddingBlockBytes)

// padded appends what brings data to whole blocks, for a reader that skips it: spaces after a
// JSON document, or after a stream's events a comment of an event stream, which begins with a
// colon and ends the way an event does. It changes no event and no JSON value, so receipts,
// exports, logs and token counts are those of an unpadded reply.
func padded(data []byte, stream bool) []byte {
	missing := (paddingBlockBytes - len(data)%paddingBlockBytes) % paddingBlockBytes
	if !stream {
		return append(data, paddingSpaces[:missing]...)
	}
	if missing == 0 {
		return data
	}
	const frame = len(":\n\n")
	if missing < frame {
		missing += paddingBlockBytes
	}
	data = append(data, ':')
	data = append(data, paddingSpaces[:missing-frame]...)
	return append(data, "\n\n"...)
}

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
	// pads completes each Write to whole blocks, and stream says that a Write holds whole
	// events of an event stream. padding is the buffer that the last part of a Write is
	// completed in.
	pads, stream bool
	padding      []byte
	// added counts the padding of the writes that succeeded.
	added int64
}

// Write sends data in parts of at most 64 KiB, a whole number of blocks, and flushes each. A
// padded Write completes its last part and sends both in one write, so that no flush, and so
// no TLS or session record, has the length of the data alone.
func (w *responseWriter) Write(data []byte) (int, error) {
	w.share.leave()
	written := 0
	for len(data) > 0 {
		deadline := time.Now().Add(w.idle)
		if !w.deadline.IsZero() && w.deadline.Before(deadline) {
			deadline = w.deadline
		}
		if err := w.control.SetWriteDeadline(deadline); err != nil {
			return written, err
		}
		part := data[:min(len(data), 64<<10)]
		data = data[len(part):]
		sent := part
		if w.pads && len(data) == 0 {
			w.padding = padded(append(w.padding[:0], part...), w.stream)
			sent = w.padding
		}
		n, err := w.writer.Write(sent)
		written += min(n, len(part))
		if err == nil && n != len(sent) {
			err = io.ErrShortWrite
		}
		if err == nil {
			w.added += int64(len(sent) - len(part))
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

func boundedResponse(ctx *requestContext) *responseWriter {
	return &responseWriter{writer: ctx.writer, control: http.NewResponseController(ctx.writer), deadline: ctx.deliveryDeadline, idle: downstreamWriteIdleTimeout, share: ctx.share}
}

// writeResponse sends a whole body. Only a JSON document has bytes that its reader skips, so
// only it is padded.
func (s *Server) writeResponse(ctx *requestContext, status int, contentType string, data []byte) {
	ctx.writer.Header().Set("Content-Type", contentType)
	ctx.writer.WriteHeader(status)
	writer := boundedResponse(ctx)
	writer.pads = ctx.padding.Response && contentType == "application/json"
	_, _ = writer.Write(data)
	ctx.paddedBytes += writer.added
}

// streamBatchBytes is the most that an interval holds before it is sent early. It is a whole
// number of blocks, as the 32 KiB that io.Copy reads at once is, so a write that ends inside
// an event needs no padding and gets none.
const streamBatchBytes = 32 << 10

// writeStream sends an event stream, whose source gives whole events to each Write. With an
// interval it sends what arrived in each one together, so the time of a write does not show
// when a token arrived, and an interval without an event sends nothing.
func (s *Server) writeStream(ctx *requestContext, source *sseStreamReader) {
	stop := context.AfterFunc(ctx.request.Context(), func() { _ = source.Close() })
	defer stop()
	defer source.Close()
	writer := boundedResponse(ctx)
	// The stream's own goroutine prepares a fallback while this one writes keepalives.
	writer.share = nil
	writer.pads, writer.stream = ctx.padding.Response, true
	defer func() { source.delivered(writer.added) }()
	interval := time.Duration(ctx.padding.IntervalMilliseconds) * time.Millisecond
	if interval == 0 {
		_, _ = io.Copy(writer, source)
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
			return
		}
	}
}
