package exporter

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/maximhq/bifrost/core/network"
	"github.com/maximhq/bifrost/transports/stogas/http2health"
	"github.com/maximhq/bifrost/transports/stogas/plugins/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/retry"
)

const (
	responseLimit = 64 << 10
	// Kong HTTP Log's retry time, OpenTelemetry's maximum export time and
	// APISIX's buffer duration all bound in-memory delivery to one minute.
	deliveryWindow = time.Minute
	// OpenTelemetry's default export timeout and Kong HTTP Log's default timeout.
	// It bounds connecting, TLS and waiting for response headers; large uploads
	// are bounded by the delivery window instead.
	attemptTimeout = 10 * time.Second
	// Fluent Bit's default retry limit. OTLP's retryable statuses decide whether
	// the second attempt is used.
	maxAttempts = 2
	// OpenTelemetry's initial retry interval and Fluent Bit's backoff base,
	// randomized by half in either direction as OpenTelemetry does.
	retryDelay = 5 * time.Second
	// An organization's requests start at its platform rate, 120 a second by
	// default and at most 240, and its rejections add at most 416 records a
	// minute on each gateway. HTTP/1.1 carries one delivery per connection,
	// so 128 connections keep up at 240 a second while a receiver answers
	// within about 530 ms, as one on another continent does. HTTP/2
	// multiplexes deliveries within each connection. Connections open only on
	// demand.
	maxConnsPerHost = 128
	// Idle connections stay charged until they close. This keeps the fan-out of
	// one policy at its bound, eight hosts at the per-host limit, ready for
	// reuse.
	maxIdleConns  = exportconfig.MaxDestinations * maxConnsPerHost
	shutdownDrain = 5 * time.Second
	// Go 1.27 measured about 13 KiB per delivery waiting for an HTTP/1.1
	// connection and 19 KiB per HTTP/2 stream, mostly goroutine stacks.
	deliveryStateBytes = 20 << 10
	// Go 1.27 measured about 40 KiB per idle HTTP/1.1 connection and 55 KiB per
	// HTTP/2 connection, including TLS buffers and goroutine stacks.
	connectionBytes = 64 << 10
)

var (
	errRecordReleased   = errors.New("export record released")
	errConnectionMemory = errors.New("export connection memory unavailable")
)

type deliveryClient struct {
	client    *http.Client
	transport *http.Transport
	local     bool
}

// Each open connection spends the shared budget, so receivers cannot hold
// memory that admission does not see.
func newDeliveryClient(local bool, newLease func() Lease) deliveryClient {
	safeDial := network.SSRFSafeDialContext(attemptTimeout)
	dial := func(ctx context.Context, networkName, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		lease := newLease()
		if !lease.Grow(connectionBytes) {
			lease.Release()
			return nil, errConnectionMemory
		}
		var conn net.Conn
		if ip, parseErr := netip.ParseAddr(host); local && parseErr == nil && ip.IsLoopback() {
			conn, err = (&net.Dialer{Timeout: attemptTimeout}).DialContext(ctx, networkName, address)
		} else {
			conn, err = safeDial(ctx, networkName, address)
		}
		if err != nil {
			lease.Release()
			return nil, err
		}
		return &chargedConn{Conn: conn, release: sync.OnceFunc(lease.Release)}, nil
	}
	transport := &http.Transport{DialContext: dial, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true, MaxIdleConns: maxIdleConns, MaxIdleConnsPerHost: maxConnsPerHost, MaxConnsPerHost: maxConnsPerHost, IdleConnTimeout: deliveryWindow, TLSHandshakeTimeout: attemptTimeout, ResponseHeaderTimeout: attemptTimeout, MaxResponseHeaderBytes: responseLimit, DisableCompression: true, HTTP2: http2health.Config()}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return deliveryClient{client: client, transport: transport, local: local}
}
func (c deliveryClient) close() { c.transport.CloseIdleConnections() }

type chargedConn struct {
	net.Conn
	release func()
}

func (c *chargedConn) Close() error {
	c.release()
	return c.Conn.Close()
}

// HTTP transports may still read a request body after Do returns. Every read
// takes the record lock, so releasing the record erases the payload safely.
type deliveryBody struct {
	record       *record
	form         form
	part, offset int
}

func (b *deliveryBody) Read(dst []byte) (int, error) {
	r := b.record
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.released {
		return 0, errRecordReleased
	}
	parts := r.payloads[b.form].parts
	n := 0
	for b.part < len(parts) && n < len(dst) {
		copied := copy(dst[n:], parts[b.part][b.offset:])
		n += copied
		b.offset += copied
		if b.offset == len(parts[b.part]) {
			b.part++
			b.offset = 0
		}
	}
	if n == 0 && b.part == len(parts) {
		return 0, io.EOF
	}
	return n, nil
}
func (b *deliveryBody) Close() error { return nil }

type attempt struct {
	delivered, retryable, memoryDropped bool
	retryAfter                          *time.Duration
}

// request builds one attempt's POST of the record in the destination's form.
// A signed destination gets the Standard Webhooks headers: the record's ID,
// the attempt's time, and the HMAC-SHA256 of both and the body as sent, so a
// retry signs again and its receiver's time check passes.
func (c deliveryClient) request(ctx context.Context, d destination, r *record) (*http.Request, bool) {
	form := d.form()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.URL, &deliveryBody{record: r, form: form})
	if err != nil || (!c.local && req.URL.Scheme != "https") {
		return nil, false
	}
	// The key lets receivers drop retried duplicates and lets net/http replay a
	// request whose reused connection closed before the receiver saw it.
	req.GetBody = func() (io.ReadCloser, error) { return &deliveryBody{record: r, form: form}, nil }
	for key, value := range d.Headers {
		req.Header.Set(key, value)
	}
	req.Header.Set("Content-Type", "application/json")
	if form >= formTrace141 {
		req.Header.Set("Content-Type", "application/x-protobuf")
	}
	req.Header.Set("Idempotency-Key", r.requestID)
	key := d.SigningKey()
	r.mu.Lock()
	defer r.mu.Unlock()
	req.ContentLength = r.payloads[form].size
	if key != nil && !r.released {
		timestamp := strconv.FormatInt(time.Now().Unix(), 10)
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(r.requestID + "." + timestamp + "."))
		for _, part := range r.payloads[form].parts {
			mac.Write(part)
		}
		// The specification names the headers in lower case, which HTTP/2 sends anyway.
		req.Header["webhook-id"] = []string{r.requestID}
		req.Header["webhook-timestamp"] = []string{timestamp}
		req.Header["webhook-signature"] = []string{"v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))}
	}
	return req, true
}

func (c deliveryClient) send(ctx context.Context, d destination, r *record) attempt {
	req, ok := c.request(ctx, d, r)
	if !ok {
		return attempt{}
	}
	response, err := c.client.Do(req)
	if errors.Is(err, errConnectionMemory) {
		return attempt{memoryDropped: true}
	}
	if err != nil {
		return attempt{retryable: ctx.Err() == nil}
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, responseLimit))
	switch response.StatusCode {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return attempt{retryable: true, retryAfter: retryAfter(response.Header.Get("Retry-After"))}
	}
	return attempt{delivered: response.StatusCode >= 200 && response.StatusCode < 300}
}

// retryAfter is the wait that a destination asks for, nil without one.
func retryAfter(value string) *time.Duration {
	if wait, ok := retry.After(value, time.Now()); ok {
		return &wait
	}
	return nil
}
