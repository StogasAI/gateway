package providerio

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
	"github.com/valyala/fasthttp"
)

// ErrTooLarge ends the read of an answer over the transport's limit.
var ErrTooLarge = outcome.ErrLargeAnswer

type statusKey struct{}

// RecordStatus has the transport keep the HTTP status of the answer to each call of ctx, which core
// reports only for a refused call. A call that ctx makes again starts without one.
func RecordStatus(ctx interface{ SetValue(key, value any) }) {
	ctx.SetValue(statusKey{}, new(atomic.Int32))
}

// Status is the HTTP status of the answer to the last call of ctx, or 0 when none came.
func Status(ctx context.Context) int {
	if status, ok := ctx.Value(statusKey{}).(*atomic.Int32); ok {
		return int(status.Load())
	}
	return 0
}

// Brotli allows a 24-bit history and three groups of 256 Huffman tables. The
// pinned decoder uses at most 1,528 four-byte entries per table. Include old
// and new allocations during growth, plus its context and lookup buffers.
const BrotliDecoderReservation = 2*((1<<24)+(3*256*1528*4)) + (64 << 10)

// TakeBody returns the body of a call and leaves no other copy of it behind. Core copies the body that
// the gateway prepared into a buffer of fasthttp, which would hold it until the reply starts or, for
// a reply that is no stream, until it ends, and which then goes to a pool that all requests share.
func TakeBody(ctx context.Context, request *fasthttp.Request) []byte {
	body := request.Body()
	if prepared, ok := utils.PreparedRequestBody(ctx); ok && bytes.Equal(prepared, body) {
		body = prepared
	}
	request.ReleaseBody(0)
	request.SetBodyRaw(body)
	return body
}

type transport struct {
	inner     fasthttp.RoundTripper
	maximum   int64
	encrypted bool
}

// NewTransport preserves the core socket, TLS, cancellation and no-replay
// policy while reading bodies through admission before core can buffer them.
// Encrypted envelopes defer their plaintext structure charge to decryption.
// Requests leave without a User-Agent, which no provider needs; fasthttp
// clients add their own name to a request that has none.
func NewTransport(maximum int, encrypted bool) fasthttp.RoundTripper {
	return &transport{inner: utils.NewContextTransport(), maximum: int64(maximum), encrypted: encrypted}
}

func (t *transport) RoundTrip(hc *fasthttp.HostClient, request *fasthttp.Request, response *fasthttp.Response) (bool, error) {
	ctx := utils.RequestContext(request)
	upstream := fasthttp.AcquireResponse()
	upstream.SkipBody = response.SkipBody
	upstream.StreamBody = true
	request.Header.Del(fasthttp.HeaderUserAgent)
	status, recorded := ctx.Value(statusKey{}).(*atomic.Int32)
	if recorded {
		status.Store(0)
	}
	retry, err := t.inner.RoundTrip(hc, request, upstream)
	if err != nil {
		fasthttp.ReleaseResponse(upstream)
		return retry, err
	}
	if recorded {
		// A status has three digits, whatever number a server writes.
		status.Store(int32(min(max(upstream.StatusCode(), 100), 999)))
	}
	body, err := newResponseBody(ctx, upstream, t.maximum, response.StreamBody, t.encrypted)
	if err != nil {
		// newResponseBody owns upstream on both success and failure.
		return false, err
	}
	upstream.Header.CopyTo(&response.Header)
	if response.StreamBody {
		response.SetBodyStream(body, upstream.Header.ContentLength())
		return false, nil
	}
	data, err := io.ReadAll(body)
	_ = body.CloseWithError(err)
	if err != nil {
		clear(data)
		return false, err
	}
	response.SetBodyRaw(data)
	response.Header.SetContentLength(len(data))
	return false, nil
}

type responseBody struct {
	reader     io.Reader
	raw        io.Reader
	response   *fasthttp.Response
	ctx        context.Context
	readMu     sync.Mutex
	closed     atomic.Bool
	cleanup    []func()
	stopCancel func() bool
	canceled   chan struct{}
}

// newResponseBody reads a reply until ctx ends, which bounds every wait for the provider. A consumer
// that reads the reply as a stream leaves each event behind. A reply without events, such as an
// error, is all one event.
func newResponseBody(ctx context.Context, response *fasthttp.Response, maximum int64, stream, opaque bool) (_ *responseBody, err error) {
	raw := response.BodyStream()
	if raw == nil {
		fasthttp.ReleaseResponse(response)
		return nil, errors.New("provider transport did not return a response stream")
	}
	body := &responseBody{raw: raw, response: response, ctx: ctx, canceled: make(chan struct{})}
	body.stopCancel = context.AfterFunc(ctx, func() {
		body.closeRaw(ctx.Err())
		close(body.canceled)
	})
	defer func() {
		if err != nil {
			_ = body.CloseWithError(err)
		}
	}()
	budget := budgetFrom(ctx)
	var source io.Reader = raw
	if strict, ok := raw.(interface{ ReadStrict([]byte) (int, error) }); ok {
		source = strictReader{strict.ReadStrict}
	}
	stage := &reader{source: source, limit: maximum}
	encoding := strings.TrimSpace(string(response.Header.Peek("Content-Encoding")))
	if response.SkipBody || response.StatusCode() == fasthttp.StatusNoContent || response.StatusCode() == fasthttp.StatusNotModified {
		encoding = ""
	}
	encodings := strings.Split(strings.ToLower(encoding), ",")
	decoded := false
	for _, encoding := range slices.Backward(encodings) {
		coding := strings.TrimSpace(encoding)
		if coding == "" || coding == "identity" {
			continue
		}
		var scratch int64
		switch coding {
		case "gzip", "x-gzip", "deflate":
			// 32-KiB history, two <=320-symbol Huffman tables (including
			// replacement overlap), a <=64-KiB gzip extra header and reader
			// buffers. A valid complete tree has at most one overflow table
			// per two symbols, each with at most 64 four-byte entries.
			scratch = 256 << 10
		case "br":
			scratch = BrotliDecoderReservation
		case "zstd":
			// One synchronous low-memory decoder: history growth plus bounded
			// 128-KiB block input/output and entropy work buffers.
			scratch = 2*maximum + 4*(128<<10)
		default:
			return nil, fmt.Errorf("unsupported provider content encoding %q", coding)
		}
		if budget != nil {
			release, admitted := budget.ReserveTemporary(scratch)
			if !admitted {
				return nil, ErrCapacity
			}
			body.cleanup = append(body.cleanup, release)
		}
		var next io.Reader
		switch coding {
		case "gzip", "x-gzip":
			decoder, decodeErr := gzip.NewReader(stage)
			if decodeErr != nil {
				return nil, decodeErr
			}
			next = decoder
			body.cleanup = append(body.cleanup, func() { _ = decoder.Close() })
		case "deflate":
			decoder, decodeErr := zlib.NewReader(stage)
			if decodeErr != nil {
				return nil, decodeErr
			}
			next = decoder
			body.cleanup = append(body.cleanup, func() { _ = decoder.Close() })
		case "br":
			next = brotli.NewReader(stage)
		case "zstd":
			decoder, decodeErr := zstd.NewReader(stage, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true), zstd.WithDecoderMaxMemory(uint64(maximum)), zstd.WithDecoderMaxWindow(uint64(maximum)))
			if decodeErr != nil {
				return nil, decodeErr
			}
			next = decoder
			body.cleanup = append(body.cleanup, decoder.Close)
		}
		stage = &reader{source: next, limit: maximum}
		decoded = true
	}
	stage.budget, stage.opaque = budget, opaque
	if stream {
		stage.events = new(eventWindow)
	}
	body.reader = stage
	if decoded {
		response.Header.Del("Content-Encoding")
		response.Header.SetContentLength(-1)
	}
	return body, nil
}

type strictReader struct{ read func([]byte) (int, error) }

func (r strictReader) Read(p []byte) (int, error) { return r.read(p) }

func (b *responseBody) Read(p []byte) (int, error) {
	b.readMu.Lock()
	defer b.readMu.Unlock()
	if b.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := b.reader.Read(p)
	if ctxErr := b.ctx.Err(); ctxErr != nil {
		err = ctxErr
	}
	if err != nil && !errors.Is(err, io.EOF) {
		b.closeRaw(err)
	}
	return n, err
}

func (b *responseBody) closeRaw(err error) {
	if closer, ok := b.raw.(interface{ CloseWithError(error) error }); ok {
		_ = closer.CloseWithError(err)
	} else if closer, ok := b.raw.(io.Closer); ok {
		_ = closer.Close()
	}
}

func (b *responseBody) Close() error { return b.CloseWithError(nil) }

func (b *responseBody) CloseWithError(err error) error {
	if !b.closed.CompareAndSwap(false, true) {
		return nil
	}
	// Interrupt a blocked socket before waiting for the decoder's reader.
	b.closeRaw(err)
	if !b.stopCancel() {
		<-b.canceled
	}
	b.readMu.Lock()
	defer b.readMu.Unlock()
	for _, v := range slices.Backward(b.cleanup) {
		v()
	}
	b.reader = nil
	b.cleanup = nil
	fasthttp.ReleaseResponse(b.response)
	b.response = nil
	return nil
}
