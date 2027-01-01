package stogashttp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/confidential/attest"
	"github.com/maximhq/bifrost/transports/stogas/confidential/channel"
	"github.com/maximhq/bifrost/transports/stogas/ingress"
	"golang.org/x/net/http/httpguts"
)

const sessionPath = "/v1/session"
const sessionContentType = "application/vnd.stogas.session"
const sessionNodeHeader = "Stogas-Node-ID"
const sessionSetupBudget = 15 * time.Second

// Part of the existing request reservation, retained through the final encrypted write.
const sessionAdapterRetainedBytes = 2*channel.MaxRecordBytes + (2*int(replyByteCost)+1)*serverReadBufferSize

type sessionRequestMetadata struct {
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers"`
}

type sessionResponseMetadata struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Refused bool              `json:"refused,omitempty"`
}

// The ordinary request pipeline owns authorization, buffering and provider work.
// This adapter only authenticates the first record, then replaces the body and
// response writer. Its reservation is the same lease passed to that pipeline.
func (s *Server) sessionTransport(next requestHandler) requestHandler {
	return func(ctx *requestContext) {
		if ctx.request.URL.Path != sessionPath {
			next(ctx)
			return
		}
		if ctx.request.Method == http.MethodGet && ctx.request.URL.RawQuery == "" {
			s.proveConnection(ctx)
			return
		}
		if ctx.request.Method != http.MethodPost || ctx.request.URL.RawQuery != "" ||
			len(ctx.request.Header.Values("Content-Type")) != 1 || !isContentType(ctx.request.Header.Get("Content-Type"), sessionContentType) ||
			len(ctx.request.Header.Values("Content-Encoding")) != 0 {
			ctx.writer.WriteHeader(http.StatusBadRequest)
			return
		}
		if s.sessions == nil {
			ctx.writer.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		outerBody := ctx.request.Body
		// net/http owns closing the outer body after this handler returns.
		setupDeadline := time.Now().Add(sessionSetupBudget)
		readDeadline := time.Now().Add(serverReadTimeout)
		start := s.sessionStarts.begin(ctx.request.Context(), http.NewResponseController(ctx.writer))
		defer start.done()
		if err := start.readUntil(setupDeadline); err != nil {
			writeSessionReadError(ctx, err)
			return
		}
		lease, ok := s.memory.acquire(0)
		if !ok {
			s.writeLocalError(ctx, errRequestMemoryCapacity)
			return
		}
		ctx.memory = lease
		releaseTransport, retained := lease.retain(sessionAdapterRetainedBytes)
		if !retained {
			lease.release()
			ctx.writer.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		defer releaseTransport()
		defer func() {
			if !lease.transferred {
				clearBody(ctx.body)
				ctx.body = nil
				lease.release()
			}
		}()
		var prefix [6]byte
		if _, err := io.ReadFull(outerBody, prefix[:]); err != nil {
			writeSessionReadError(ctx, err)
			return
		}
		input := io.MultiReader(bytes.NewReader(prefix[:]), outerBody)
		var caller ingress.Caller
		conn := ingressConn(ctx.request.Context())
		if conn != nil {
			caller = conn.Caller()
		}
		if helloBytes, setup := channel.ClientSetupBytes(prefix); setup {
			// The SDK never falls back to another key exchange, so this refusal is final.
			if helloBytes == 0 {
				ctx.writer.WriteHeader(http.StatusBadRequest)
				return
			}
			s.openSession(ctx, start, caller, input, helloBytes, setupDeadline)
			return
		}
		if err := start.readUntil(readDeadline); err != nil {
			writeSessionReadError(ctx, err)
			return
		}
		switch owners := ctx.request.Header.Values(sessionNodeHeader); {
		case len(owners) == 1 && owners[0] == s.sessionNodeID:
		case len(owners) == 1 && nodeIDs.MatchString(owners[0]) && conn != nil && !conn.relayed:
			s.relay(ctx, start, owners[0], prefix[:], outerBody)
			return
		default:
			ctx.writer.WriteHeader(http.StatusMisdirectedRequest)
			return
		}
		// Bound read-ahead while amortizing HTTP/2 body bookkeeping across small
		// records. Only ciphertext is buffered; authentication still precedes use.
		incoming, encoded, err := channel.Accept(start.ctx, s.sessions, caller, bufio.NewReaderSize(input, serverReadBufferSize))
		if !start.done() {
			if err == nil {
				incoming.Close()
			}
			err = ingress.ErrBusy
		}
		if err != nil {
			writeSessionReadError(ctx, err)
			return
		}
		defer incoming.Close()
		if conn != nil && conn.relayed && incoming.State.Payer != "" {
			ctx.writer.Header().Set(sessionPayerHeader, incoming.State.Payer)
		}
		writer := newSessionResponse(ctx.writer, incoming.State)
		ctx.writer = writer
		if conn != nil && conn.relayed && writer.accept() != nil {
			panic(http.ErrAbortHandler)
		}
		metadata, err := parseSessionMetadata(encoded)
		if err != nil {
			writer.WriteHeader(http.StatusBadRequest)
		} else if metadata.Method != http.MethodPost && !emptySessionBody(incoming) {
			writer.WriteHeader(http.StatusBadRequest)
		} else if metadata.Method == http.MethodDelete {
			s.sessions.Remove(incoming.ID)
			writer.WriteHeader(http.StatusNoContent)
		} else if !s.admissionReady() {
			s.rejectAdmission(ctx)
		} else {
			inner := ctx.request.Clone(ctx.request.Context())
			inner.Method, inner.URL, inner.RequestURI = metadata.Method, &url.URL{Path: metadata.Path}, metadata.Path
			inner.Header = make(http.Header, len(metadata.Headers))
			for name, value := range metadata.Headers {
				inner.Header.Set(name, value)
			}
			inner.Body, inner.ContentLength, inner.TransferEncoding = io.NopCloser(incoming), -1, nil
			ctx.encrypted = incoming.State
			ctx.request = inner
			next(ctx)
		}
		if err := writer.finish(); err != nil {
			panic(http.ErrAbortHandler)
		}
	}
}

// proveConnection answers a client that asks for the proof of the very connection that it asks on. It
// sends nothing else there before it has verified that, neither credentials nor content.
func (s *Server) proveConnection(ctx *requestContext) {
	if s.connections == nil {
		ctx.writer.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if !s.admissionReady() {
		s.rejectAdmission(ctx)
		return
	}
	ctx.deliveryDeadline = time.Now().Add(sessionSetupBudget)
	start := s.sessionStarts.begin(ctx.request.Context(), http.NewResponseController(ctx.writer))
	defer start.done()
	proving, cancel := context.WithDeadline(start.ctx, ctx.deliveryDeadline)
	defer cancel()
	evidence, release, err := s.connections.Prove(proving, ctx.request.TLS)
	switch {
	case errors.Is(err, attest.ErrConnection):
		ctx.writer.WriteHeader(http.StatusBadRequest)
		return
	case err != nil:
		ctx.writer.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	defer release()
	// The client may send its next request as soon as it has read the proof, so this comes first.
	if conn := ingressConn(ctx.request.Context()); conn != nil {
		conn.attested.Store(true)
	}
	ctx.writer.Header().Set("Content-Type", sessionContentType)
	ctx.writer.Header().Set("Cache-Control", "no-store")
	_, _ = boundedResponse(ctx, noPadding).Write(evidence)
}

func (s *Server) openSession(ctx *requestContext, start *sessionStart, caller ingress.Caller, input io.Reader, helloBytes int, deadline time.Time) {
	if len(ctx.request.Header.Values(sessionNodeHeader)) != 0 {
		ctx.writer.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if !s.admissionReady() {
		s.rejectAdmission(ctx)
		return
	}
	setupContext, cancel := context.WithDeadline(start.ctx, deadline)
	defer cancel()
	defer start.control.SetReadDeadline(time.Time{})
	// The session adapter's retained reservation covers the hello of every key exchange.
	hello := make([]byte, helloBytes+1)
	n, err := io.ReadFull(input, hello)
	if n != helloBytes || !errors.Is(err, io.ErrUnexpectedEOF) {
		writeSessionReadError(ctx, err)
		return
	}
	id, response, err := s.sessions.Open(setupContext, caller, hello[:n])
	if !start.done() && err == nil {
		s.sessions.Remove(id)
		err = ingress.ErrBusy
	}
	if err != nil {
		ctx.writer.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ctx.writer.Header().Set("Content-Type", sessionContentType)
	ctx.writer.Header().Set("Cache-Control", "no-store")
	ctx.deliveryDeadline = deadline
	if _, err := boundedResponse(ctx, noPadding).Write(response); err != nil {
		s.sessions.Remove(id)
	}
}

// temporary reports a failure after which the client may try again: memory
// pressure can end an upload, too many key exchanges can refuse one, and the
// database may not answer.
func temporary(err error) bool {
	return errors.Is(err, errRequestMemoryCapacity) || errors.Is(err, ingress.ErrBusy) || errors.Is(err, errPeersUnread)
}

// writeSessionReadError answers a request that did not begin. All failures that
// are not temporary are the client's.
func writeSessionReadError(ctx *requestContext, err error) {
	if temporary(err) {
		ctx.writer.Header().Set("Retry-After", spreadRetryAfter(0))
		ctx.writer.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ctx.writer.WriteHeader(http.StatusBadRequest)
}

// emptySessionBody reports whether the request ends without content, which also authenticates its
// end.
func emptySessionBody(body io.Reader) bool {
	var extra [1]byte
	n, err := body.Read(extra[:])
	return n == 0 && errors.Is(err, io.EOF)
}

func parseSessionMetadata(encoded []byte) (sessionRequestMetadata, error) {
	var metadata sessionRequestMetadata
	if len(encoded) > serverReadBufferSize {
		return metadata, channel.ErrRecord
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&metadata); err != nil {
		return metadata, channel.ErrRecord
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return metadata, channel.ErrRecord
	}
	// A session carries every request of the API, so a client that reaches the gateway only through one
	// reads the catalog from the verified gateway too.
	if metadata.Method != http.MethodDelete || metadata.Path != sessionPath {
		// Only a model's name can hold characters that a path carries encoded.
		path, err := url.PathUnescape(metadata.Path)
		if method, answer := endpointOf(path); err != nil || answer == nil || metadata.Method != method {
			return metadata, channel.ErrRecord
		}
		metadata.Path = path
	}
	seen := make(map[string]bool, len(metadata.Headers))
	for name, value := range metadata.Headers {
		name = strings.ToLower(name)
		if seen[name] || !httpguts.ValidHeaderFieldName(name) || !httpguts.ValidHeaderFieldValue(value) {
			return metadata, channel.ErrRecord
		}
		seen[name] = true
		switch name {
		case "host", "connection", "content-length", "transfer-encoding", "te", "trailer", "upgrade", "expect", "stogas-node-id", "forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto":
			return metadata, channel.ErrRecord
		}
	}
	return metadata, nil
}

type sessionResponse struct {
	outer   http.ResponseWriter
	stream  *channel.Outgoing
	header  http.Header
	status  int
	started bool // the metadata has gone out
	refused bool
	err     error
}

func newSessionResponse(outer http.ResponseWriter, request *channel.ServerRequest) *sessionResponse {
	outer.Header().Set("Content-Type", sessionContentType)
	outer.Header().Set("Cache-Control", "no-store")
	return &sessionResponse{outer: outer, stream: channel.NewOutgoing(request, outer), header: make(http.Header)}
}
func (w *sessionResponse) Header() http.Header         { return w.header }
func (w *sessionResponse) Unwrap() http.ResponseWriter { return w.outer }
func (w *sessionResponse) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
		if outer, ok := w.outer.(*publicResponse); ok && status >= http.StatusBadRequest {
			outer.passUpload()
		}
	}
}

// accept tells the gateway that passes the request on that it has begun, and who pays. That one
// tells its client nothing before the first record.
func (w *sessionResponse) accept() error {
	return w.flushRecord(func() error { return nil })
}

// acknowledge sends the first record of the answer, with which the client can open its next turn. It
// commits no inner status, which can take as long as the model does. All of the request has come by
// then: nginx, as other proxies, sends no more of one whose answer has begun.
func (w *sessionResponse) acknowledge() error { return w.flushRecord(w.stream.Keepalive) }

func (w *sessionResponse) start() error {
	if w.err != nil || w.started {
		return w.err
	}
	w.started = true
	if w.status == 0 {
		w.status = http.StatusOK
	}
	headers := make(map[string]string)
	// The request ID names the request for its record, its proof and support.
	for _, name := range []string{"Content-Type", "Content-Encoding", "Cache-Control", "Retry-After", "X-Should-Retry", "X-Request-ID", "Request-Id"} {
		if value := w.header.Get(name); value != "" {
			headers[name] = value
		}
	}
	encoded, err := json.Marshal(sessionResponseMetadata{Status: w.status, Headers: headers, Refused: w.refused})
	if err != nil || len(encoded) > serverReadBufferSize {
		w.err = channel.ErrRecord
		return w.err
	}
	w.err = w.stream.Metadata(encoded)
	return w.err
}
func (w *sessionResponse) Write(data []byte) (int, error) {
	if err := w.start(); err != nil {
		return 0, err
	}
	return w.stream.Write(data)
}
func (w *sessionResponse) FlushError() error {
	if err := w.start(); err != nil {
		return err
	}
	w.err = http.NewResponseController(w.outer).Flush()
	return w.err
}
func (w *sessionResponse) finish() error {
	return w.flushRecord(func() error {
		if err := w.start(); err != nil {
			return err
		}
		return w.stream.Finish()
	})
}

func (w *sessionResponse) flushRecord(write func() error) error {
	if w.err != nil {
		return w.err
	}
	control := http.NewResponseController(w.outer)
	if w.err = control.SetWriteDeadline(time.Now().Add(downstreamWriteIdleTimeout)); w.err != nil {
		return w.err
	}
	w.err = write()
	if w.err == nil {
		w.err = control.Flush()
	}
	if w.err == nil {
		w.err = control.SetWriteDeadline(time.Time{})
	}
	return w.err
}
