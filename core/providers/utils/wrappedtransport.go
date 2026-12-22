package utils

import (
	"context"
	"errors"
	"io"

	"github.com/valyala/fasthttp"
)

// This file is what a RoundTripper installed through NetworkConfig.Transport needs of the context
// transport that it wraps.

// RequestContext returns the context of the call that request belongs to, or the background
// context. Read it before the request is released, because fasthttp pools requests.
func RequestContext(request *fasthttp.Request) context.Context {
	return lookupRequestContext(request)
}

// NotSentError is a failure before the server received the whole request: no connection, a failed
// TLS handshake, or a failed write. A server that needs the whole body cannot have run such a
// request, so even a POST may go again.
type NotSentError struct{ Err error }

func (e *NotSentError) Error() string { return e.Err.Error() }

func (e *NotSentError) Unwrap() error { return e.Err }

// RequestNotSent reports whether err, or an error that it wraps, is a NotSentError.
func RequestNotSent(err error) bool {
	var notSent *NotSentError
	return errors.As(err, &notSent)
}

// notSent marks a failure before the server received the whole request. A failure after the
// request's own context ended, or after its first-token deadline, stays as it is, so that the
// caller learns why the request stopped. Go reports a dial that timed out as a deadline too, but
// that is the transport's own failure, which notSent marks.
func notSent(ctx context.Context, err error) error {
	if ctx.Err() != nil || errors.Is(err, ErrStreamFirstTokenTimeout) {
		return err
	}
	return &NotSentError{Err: err}
}

// ReadStrict reads as Read does, but reports a chunked body that ends early as
// io.ErrUnexpectedEOF, for a wrapper that buffers the body.
func (s *streamBody) ReadStrict(p []byte) (int, error) {
	if s.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	s.readLock.Lock()
	defer s.readLock.Unlock()
	if s.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	n, err := s.reader.Read(p)
	if errors.Is(err, io.EOF) {
		s.fullyRead = true
	}
	return n, err
}
