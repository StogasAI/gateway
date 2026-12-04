package stogashttp

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"time"
)

// paddingBlockBytes is the size that a padded reply, and each padded write of a stream, is a
// whole multiple of. An event that carries a text delta is shorter on every interface, so the
// events of an answer have one size whatever their tokens are. RFC 8467 recommends a fixed
// block over padding of a random length, which many observations average out.
const paddingBlockBytes = 512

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
	// pads completes each Write to whole blocks, and stream says that a Write holds whole
	// events of an event stream. padding is the buffer that the last part of a Write is
	// completed in.
	pads, stream bool
	padding      []byte
}

// Write sends data in parts of at most 64 KiB, a whole number of blocks, and flushes each. A
// padded Write completes its last part and sends both in one write, so that no flush, and so
// no TLS or session record, has the length of the data alone.
func (w *responseWriter) Write(data []byte) (int, error) {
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
	return &responseWriter{writer: ctx.writer, control: http.NewResponseController(ctx.writer), deadline: ctx.deliveryDeadline, idle: downstreamWriteIdleTimeout}
}

// writeResponse sends a whole body. Only a JSON document has bytes that its reader skips, so
// only it is padded.
func (s *Server) writeResponse(ctx *requestContext, status int, contentType string, data []byte) {
	ctx.writer.Header().Set("Content-Type", contentType)
	ctx.writer.WriteHeader(status)
	writer := boundedResponse(ctx)
	writer.pads = ctx.padsReplies && contentType == "application/json"
	_, _ = writer.Write(data)
}

// writeStream sends an event stream, whose source gives whole events to each Write.
func (s *Server) writeStream(ctx *requestContext, source io.ReadCloser) {
	stop := context.AfterFunc(ctx.request.Context(), func() { _ = source.Close() })
	defer stop()
	defer source.Close()
	writer := boundedResponse(ctx)
	writer.pads, writer.stream = ctx.padsReplies, true
	_, _ = io.Copy(writer, source)
}
