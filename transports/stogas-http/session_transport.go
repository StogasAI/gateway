package stogashttp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/confidential/channel"
)

const sessionPath = "/v1/session"
const sessionContentType = "application/vnd.stogas.session"
const sessionNodeHeader = "Stogas-Node-ID"
const sessionSetupBudget = 15 * time.Second

// After a response that ends before its HTTP/1 upload, net/http reads up to 256 KiB more of the
// upload, so a client that sent all of it can send its next request on the same connection. An
// upload that has not ended this long after the response closes the connection. nginx waits as
// long for more of a request body that it discards (lingering_timeout).
const unreadUploadDrainTimeout = 5 * time.Second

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
		if ctx.request.Method != http.MethodPost || ctx.request.URL.RawQuery != "" ||
			len(ctx.request.Header.Values("Content-Type")) != 1 || !isContentType(ctx.request.Header.Get("Content-Type"), sessionContentType) ||
			len(ctx.request.Header.Values("Content-Encoding")) != 0 {
			closeUnreadRequest(ctx)
			ctx.writer.WriteHeader(http.StatusBadRequest)
			return
		}
		if s.sessions == nil {
			closeUnreadRequest(ctx)
			ctx.writer.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		outerBody := ctx.request.Body
		// net/http owns closing the outer body after this handler returns.
		setupDeadline := time.Now().Add(sessionSetupBudget)
		readDeadline := time.Now().Add(serverReadTimeout)
		control := http.NewResponseController(ctx.writer)
		if err := control.SetReadDeadline(setupDeadline); err != nil {
			ctx.writer.WriteHeader(http.StatusInternalServerError)
			return
		}
		lease, ok := s.memory.acquire(0)
		if !ok {
			closeUnreadRequest(ctx)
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
		address, err := clientAddress(ctx.request.RemoteAddr)
		if err != nil {
			ctx.writer.WriteHeader(http.StatusInternalServerError)
			return
		}
		client := clientNetwork(address)
		if helloBytes, setup := channel.ClientSetupBytes(prefix); setup {
			// The SDK never falls back to another key exchange, so this refusal is final.
			if helloBytes == 0 {
				closeUnreadRequest(ctx)
				ctx.writer.WriteHeader(http.StatusBadRequest)
				return
			}
			if !s.admitIP(ctx, true) {
				return
			}
			s.openSession(ctx, client, input, helloBytes, setupDeadline)
			return
		}
		if err := control.SetReadDeadline(readDeadline); err != nil {
			ctx.writer.WriteHeader(http.StatusInternalServerError)
			return
		}
		owners := ctx.request.Header.Values(sessionNodeHeader)
		if len(owners) != 1 || owners[0] != s.sessionNodeID {
			closeUnreadRequest(ctx)
			ctx.writer.WriteHeader(http.StatusMisdirectedRequest)
			return
		}
		// Bound read-ahead while amortizing HTTP/2 body bookkeeping across small
		// records. Only ciphertext is buffered; authentication still precedes use.
		incoming, encoded, err := channel.Accept(ctx.request.Context(), s.sessions, client, bufio.NewReaderSize(input, serverReadBufferSize))
		if err != nil {
			closeUnreadRequest(ctx)
			writeSessionReadError(ctx, err)
			return
		}
		defer incoming.Close()
		writer := newSessionResponse(ctx.writer, incoming, ctx.request.ProtoMajor < 2)
		ctx.writer = writer
		if err := writer.acknowledge(); err != nil {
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
			s.requireAdmission(ctx)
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

func (s *Server) openSession(ctx *requestContext, client netip.Addr, input io.Reader, helloBytes int, deadline time.Time) {
	if len(ctx.request.Header.Values(sessionNodeHeader)) != 0 {
		closeUnreadRequest(ctx)
		ctx.writer.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if !s.requireAdmission(ctx) {
		return
	}
	setupContext, cancel := context.WithDeadline(ctx.request.Context(), deadline)
	defer cancel()
	control := http.NewResponseController(ctx.writer)
	if err := control.SetReadDeadline(deadline); err != nil {
		ctx.writer.WriteHeader(http.StatusInternalServerError)
		return
	}
	defer control.SetReadDeadline(time.Time{})
	// The session adapter's retained reservation covers the hello of every key exchange.
	hello := make([]byte, helloBytes+1)
	n, err := io.ReadFull(input, hello)
	if n != helloBytes || !errors.Is(err, io.ErrUnexpectedEOF) {
		closeUnreadRequest(ctx)
		writeSessionReadError(ctx, err)
		return
	}
	id, response, err := s.sessions.Open(setupContext, client, hello[:n])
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

// Memory pressure can end an upload, and a full session store or too many key
// exchanges can refuse one; the client may retry each. Other read failures are
// the client's.
func writeSessionReadError(ctx *requestContext, err error) {
	if errors.Is(err, errRequestMemoryCapacity) || errors.Is(err, channel.ErrSessionCapacity) {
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

// isCatalogReadPath reports whether a GET of the path reads the public catalog: the root, one part
// by its SHA-512 or the model list. A session carries these so that a client that reaches the
// gateway only through E2EE reads them from the verified gateway too.
func isCatalogReadPath(path string) bool {
	if path == "/v1/catalog" || path == "/v1/models" {
		return true
	}
	digest, ok := strings.CutPrefix(path, catalogPartsPath)
	if !ok || len(digest) != 128 {
		return false
	}
	for _, character := range []byte(digest) {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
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
	switch {
	case metadata.Method == http.MethodPost && isGatewayRequestPath(metadata.Path):
	case metadata.Method == http.MethodGet && isCatalogReadPath(metadata.Path):
	case metadata.Method == http.MethodDelete && metadata.Path == sessionPath:
	default:
		return metadata, channel.ErrRecord
	}
	seen := make(map[string]bool, len(metadata.Headers))
	for name, value := range metadata.Headers {
		name = strings.ToLower(name)
		if seen[name] || !validHTTPFieldName(name) || !validSessionHeaderValue(value) {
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

func validSessionHeaderValue(value string) bool {
	for _, character := range []byte(value) {
		if character == 127 || (character < 32 && character != '\t') {
			return false
		}
	}
	return true
}

type sessionResponse struct {
	outer   http.ResponseWriter
	stream  *channel.Outgoing
	header  http.Header
	status  int
	started bool
	refused bool
	err     error
	input   *channel.Incoming
	http1   bool
}

func newSessionResponse(outer http.ResponseWriter, input *channel.Incoming, http1 bool) *sessionResponse {
	return &sessionResponse{outer: outer, stream: channel.NewOutgoing(input.State, outer), header: make(http.Header), input: input, http1: http1}
}
func (w *sessionResponse) Header() http.Header         { return w.header }
func (w *sessionResponse) Unwrap() http.ResponseWriter { return w.outer }
func (w *sessionResponse) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

// A receipt authenticates the request start without committing its inner HTTP
// status. HTTP/1 must allow the client to finish uploading after this flush.
func (w *sessionResponse) acknowledge() error {
	if w.http1 {
		if err := http.NewResponseController(w.outer).EnableFullDuplex(); err != nil {
			return err
		}
	}
	w.outer.Header().Set("Content-Type", sessionContentType)
	w.outer.Header().Set("Cache-Control", "no-store")
	return w.flushRecord(w.stream.Keepalive)
}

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
	for _, name := range []string{"Content-Type", "Cache-Control", "Retry-After", "X-Should-Retry", "X-Request-ID", "Request-Id"} {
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
	if w.http1 && !w.input.Consumed() {
		// net/http sends the whole response before it reads the rest of the upload, and since
		// Go 1.27 it closes the connection when that read fails, so a failed read never
		// reaches the connection's next request.
		if err := http.NewResponseController(w.outer).SetReadDeadline(time.Now().Add(unreadUploadDrainTimeout)); err != nil {
			return err
		}
	}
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
