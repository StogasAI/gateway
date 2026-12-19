package stogashttp

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

var errRequestBodyTooLarge = errors.New("request body too large")
var errRequestMemoryCapacity = errors.New("request memory capacity exhausted")

// errRequestMemoryShare refuses memory to an organization that holds its part, while the gateway
// is short of it.
var errRequestMemoryShare = fmt.Errorf("%w: the organization holds its part", errRequestMemoryCapacity)

func securityHeaders(next requestHandler) requestHandler {
	return func(ctx *requestContext) {
		ctx.writer.Header().Set("X-Frame-Options", "DENY")
		ctx.writer.Header().Set("X-Content-Type-Options", "nosniff")
		ctx.writer.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		ctx.writer.Header().Set("Content-Security-Policy", "frame-ancestors 'none'")
		ctx.writer.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if string(ctx.request.Header.Get("X-Forwarded-Proto")) == "https" || (ctx.request.TLS != nil) {
			ctx.writer.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next(ctx)
	}
}

func cors(next requestHandler) requestHandler {
	return func(ctx *requestContext) {
		ctx.writer.Header().Set("Access-Control-Allow-Origin", "*")
		ctx.writer.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		ctx.writer.Header().Set("Access-Control-Max-Age", "86400")
		ctx.writer.Header().Set("Access-Control-Expose-Headers", "*")
		ctx.writer.Header().Set("Access-Control-Allow-Headers", corsAllowedHeaders(ctx))

		if ctx.request.Method == http.MethodOptions {
			closeUnreadRequest(ctx)
			ctx.writer.WriteHeader(http.StatusNoContent)
			return
		}

		next(ctx)
	}
}

func corsAllowedHeaders(ctx *requestContext) string {
	requested := strings.TrimSpace(string(ctx.request.Header.Get("Access-Control-Request-Headers")))
	if requested == "" {
		return catalog.AllClientHeadersValue()
	}
	names := make([]string, 0, strings.Count(requested, ",")+1)
	seen := make(map[string]bool, cap(names))
	for _, raw := range strings.Split(requested, ",") {
		name := strings.ToLower(strings.TrimSpace(raw))
		if !validHTTPFieldName(name) || seen[name] {
			continue
		}
		seen[name] = true
		names = append(names, name)
	}
	if len(names) == 0 {
		return catalog.AllClientHeadersValue()
	}
	ctx.writer.Header().Add("Vary", "Access-Control-Request-Headers")
	return strings.Join(names, ", ")
}

func validHTTPFieldName(name string) bool {
	if name == "" {
		return false
	}
	for index := range len(name) {
		char := name[index]
		if (char >= 'a' && char <= 'z') ||
			(char >= '0' && char <= '9') ||
			strings.ContainsRune("!#$%&'*+-.^_`|~", rune(char)) {
			continue
		}
		return false
	}
	return true
}

func closeUnreadRequest(ctx *requestContext) {
	// Do not make HTTP/1 drain a rejected upload before returning its error.
	if ctx.request.ProtoMajor < 2 {
		ctx.writer.Header().Set("Connection", "close")
		return
	}
	// HTTP/2 otherwise keeps the stream's buffered upload until the response
	// ends, which a client that stops reading can delay.
	_ = ctx.request.Body.Close()
}

func (s *Server) requestBodyAdmission(next requestHandler) requestHandler {
	if s.memory == nil {
		s.memory = newRequestMemoryAdmission()
	}
	return func(ctx *requestContext) {
		if !isGatewayRequestPath(ctx.request.URL.Path) || ctx.request.Method != http.MethodPost {
			closeUnreadRequest(ctx)
			next(ctx)
			return
		}
		credential, ok := s.requireInferenceHeaders(ctx)
		if !ok {
			closeUnreadRequest(ctx)
			return
		}
		maxBytes := s.config.MaxRequestBodyMiB * 1024 * 1024
		if ctx.request.ContentLength > int64(maxBytes) {
			closeUnreadRequest(ctx)
			s.writeRequestBodyTooLarge(ctx, maxBytes)
			return
		}
		lease, admitted := ctx.memory, true
		if lease == nil {
			lease, admitted = s.memory.acquire(0)
		}
		if !admitted {
			closeUnreadRequest(ctx)
			s.writeLocalError(ctx, errRequestMemoryCapacity)
			return
		}
		ctx.memory = lease
		defer func() {
			if !lease.transferred {
				clearBody(ctx.body)
				ctx.body = nil
				lease.release()
			}
		}()
		if !s.memory.admitOrganization(credential.shareOwner(), lease) {
			closeUnreadRequest(ctx)
			s.writeLocalError(ctx, errRequestMemoryShare)
			return
		}
		body, err := readAdmittedBody(ctx.request.Body, maxBytes, lease, 0, ctx.request.ContentLength)
		_ = ctx.request.Body.Close()
		if err != nil {
			closeUnreadRequest(ctx)
			s.writeBodyReadError(ctx, err, maxBytes)
			return
		}
		ctx.body = body
		next(ctx)
	}
}

func (s *Server) publicAdmission(next requestHandler) requestHandler {
	return func(ctx *requestContext) {
		if isGatewayRequestPath(ctx.request.URL.Path) && ctx.request.Method == http.MethodPost && !s.requireAdmission(ctx) {
			return
		}
		next(ctx)
	}
}

// bodyStep is how much of a body one copy or clear takes. Go cannot interrupt a
// goroutine inside one, and a garbage collection that starts meanwhile stops
// every other goroutine until it ends: one copy of a body of 64 MiB into new
// memory held every request up for 75 ms.
const bodyStep = 1 << 20

func copyBody(to, from []byte) {
	for at := 0; at < len(from); at += bodyStep {
		copy(to[at:], from[at:min(len(from), at+bodyStep)])
	}
}

func clearBody(body []byte) {
	for at := 0; at < len(body); at += bodyStep {
		clear(body[at:min(len(body), at+bodyStep)])
	}
}

// Reserve before allocating. Growth includes the old and new allocations until
// copying ends. An upload never waits for memory while retaining a partial body.
func readAdmittedBody(reader io.Reader, maxBytes int, lease *requestMemoryLease, retained int, sizeHint int64) ([]byte, error) {
	var body []byte
	keep := false
	defer func() {
		if !keep {
			clearBody(body)
		}
	}()
	finish := func() ([]byte, error) {
		// Unknown-length uploads can end partway through a doubled buffer. Copy
		// only when it reduces the lifetime reservation, and only if both copies
		// fit now. Compaction must never reject an otherwise valid upload.
		if requestMemoryWeight(len(body), 0) < requestMemoryWeight(cap(body), 0) && lease.resize(retained+cap(body)+len(body)) == nil {
			compact := make([]byte, len(body))
			copyBody(compact, body)
			clearBody(body)
			body = compact
			if lease.resize(retained+cap(body)) != nil {
				panic("shrinking a live body lease failed")
			}
		}
		keep = true
		return body, nil
	}
	for {
		if len(body) == maxBytes {
			var extra [1]byte
			n, err := io.ReadFull(reader, extra[:])
			if n != 0 {
				return nil, errRequestBodyTooLarge
			}
			if errors.Is(err, io.EOF) {
				return finish()
			}
			return nil, err
		}
		if len(body) == cap(body) {
			var extra [1]byte
			var read int
			if len(body) > 0 {
				var err error
				read, err = io.ReadFull(reader, extra[:])
				if errors.Is(err, io.EOF) {
					return finish()
				}
				if err != nil {
					return nil, err
				}
			}
			capacity := min(maxBytes, max(32<<10, cap(body)*2))
			if sizeHint > int64(cap(body)) && sizeHint < int64(capacity) {
				capacity = int(sizeHint)
			}
			if err := lease.resize(retained + cap(body) + capacity); err != nil {
				return nil, err
			}
			grown := make([]byte, len(body), capacity)
			copyBody(grown, body)
			clearBody(body)
			body = grown
			if lease.resize(retained+cap(body)) != nil {
				panic("shrinking a live body lease failed")
			}
			body = append(body, extra[:read]...)
		}
		n, err := reader.Read(body[len(body):cap(body)])
		body = body[:len(body)+n]
		if errors.Is(err, io.EOF) {
			return finish()
		}
		if err != nil {
			clearBody(body)
			return nil, err
		}
	}
}

func requestMemoryLeaseForInference(ctx *requestContext) *requestMemoryLease {
	lease := ctx.memory
	if lease == nil || lease.transferred {
		return nil
	}
	lease.transferred = true
	return lease
}

func (s *Server) writeBodyReadError(ctx *requestContext, err error, maxBytes int) {
	switch {
	case errors.Is(err, errRequestBodyTooLarge):
		s.writeRequestBodyTooLarge(ctx, maxBytes)
	case errors.Is(err, errRequestMemoryCapacity), cancelledLocally(err):
		s.writeLocalError(ctx, err)
	case errors.Is(err, os.ErrDeadlineExceeded):
		message := fmt.Sprintf("The request body did not arrive within %d minutes.", serverReadTimeout/time.Minute)
		s.writeError(ctx, http.StatusRequestTimeout, map[string]any{"error": map[string]any{"message": message, "type": "invalid_request_error", "code": "request_body_timeout"}})
	default:
		message := "Invalid request body"
		if ctx.request.Header.Get("Content-Encoding") != "" {
			message = "Invalid compressed request body"
		}
		s.writeError(ctx, http.StatusBadRequest, map[string]any{"error": map[string]any{"message": message, "type": "invalid_request_error"}})
	}
}

func (s *Server) writeRequestBodyTooLarge(ctx *requestContext, maxBytes int) {
	s.writeError(ctx, http.StatusRequestEntityTooLarge, map[string]any{"error": map[string]any{"message": fmt.Sprintf("Decompressed request body exceeds max allowed size of %d bytes", maxBytes), "type": "invalid_request_error"}})
}

// decodeBody gives a request its place and reads its body there. Only the upload comes before the
// place, because a compressed body of under 1 KB can hold 128 MiB, which takes a processor about
// half a second to decompress and decode. The handler keeps the place for its own work. It gives
// the place back before it waits for anything else, and when it ends. decodeBody reports false
// after it has written the response.
func (s *Server) decodeBody(ctx *requestContext, credential apiCredential) (map[string]json.RawMessage, bool) {
	if !s.enterShare(ctx, credential.shareOwner()) {
		return nil, false
	}
	maxBytes := s.config.MaxRequestBodyMiB * 1024 * 1024
	if err := decompressBody(ctx, maxBytes); err != nil {
		ctx.share.leave()
		s.writeBodyReadError(ctx, err, maxBytes)
		return nil, false
	}
	finish := s.jsonDecode.begin(len(ctx.body))
	fields, err := catalog.DecodeRequestBody(ctx.body, ctx.memory.admitJSON)
	finish()
	if err == nil {
		err = ctx.share.pause()
	}
	if err != nil {
		ctx.share.leave()
		s.writeLocalError(ctx, err)
		return nil, false
	}
	return fields, true
}

// decompressBody replaces a compressed body with what it holds.
func decompressBody(ctx *requestContext, maxBytes int) error {
	encoding := strings.ToLower(strings.TrimSpace(ctx.request.Header.Get("Content-Encoding")))
	if encoding == "" {
		return nil
	}
	body, err := decompressRequestBody(ctx.body, encoding, maxBytes, ctx.memory, ctx.share.pause)
	if err != nil {
		return err
	}
	clearBody(ctx.body)
	ctx.body = body
	_ = ctx.memory.resize(cap(body))
	ctx.share.resize(len(body))
	ctx.request.Header.Del("Content-Encoding")
	ctx.request.Header.Del("Content-Length")
	return ctx.share.pause()
}

func isInferencePath(path string) bool {
	_, ok := catalog.RouteForPath(path)
	return ok
}

func chain(handler requestHandler, middlewares ...func(requestHandler) requestHandler) requestHandler {
	for i := len(middlewares) - 1; i >= 0; i-- {
		handler = middlewares[i](handler)
	}
	return handler
}

func isGatewayRequestPath(path string) bool {
	return path == policyValidationPath || path == policySimulationPath || path == keyDeploymentsPath || path == byokCheckPath || isStoredByokPath(path) ||
		isInferencePath(path)
}
