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
	"strings"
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
	// A trace receiver gets the records that finish within the OpenTelemetry
	// Collector batch processor's default timeout of the first in one request,
	// because receivers such as Langfuse Cloud count requests, from 1,000 a
	// minute. A request stays within the size that Activity streams send, a
	// fifth of Langfuse Cloud's limit.
	batchDelay = 200 * time.Millisecond
	batchBytes = 1_000_000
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

// entry is a record in the form that a delivery sends it.
type entry struct {
	record *record
	form   form
}

// HTTP transports may still read a request body after Do returns. Every read
// takes the record's lock, so releasing a record erases its payload safely,
// and a body whose record is released fails rather than send part of it.
type deliveryBody struct {
	entries             []entry
	entry, part, offset int
}

func (b *deliveryBody) Read(dst []byte) (int, error) {
	n := 0
	for b.entry < len(b.entries) && n < len(dst) {
		e := b.entries[b.entry]
		e.record.mu.Lock()
		if e.record.released {
			e.record.mu.Unlock()
			return n, errRecordReleased
		}
		parts := e.record.payloads[e.form].parts
		for b.part < len(parts) && n < len(dst) {
			copied := copy(dst[n:], parts[b.part][b.offset:])
			n += copied
			b.offset += copied
			if b.offset == len(parts[b.part]) {
				b.part++
				b.offset = 0
			}
		}
		e.record.mu.Unlock()
		if b.part == len(parts) {
			b.entry++
			b.part = 0
		}
	}
	if n == 0 && b.entry == len(b.entries) {
		return 0, io.EOF
	}
	return n, nil
}
func (b *deliveryBody) Close() error { return nil }

type attempt struct {
	delivered, retryable, memoryDropped bool
	retryAfter                          *time.Duration
}

// request builds one attempt's POST of the records that are not released,
// each in its form, and returns them. Only a trace receiver gets several:
// concatenated OTLP export requests are one export request of all their
// spans. A signed destination gets the Standard Webhooks headers: the record's
// ID, the attempt's time, and the HMAC-SHA256 of both and the body as sent, so
// a retry signs again and its receiver's time check passes.
func (c deliveryClient) request(ctx context.Context, d destination, entries []entry) (*http.Request, []entry) {
	live := make([]entry, 0, len(entries))
	var size int64
	for _, e := range entries {
		e.record.mu.Lock()
		if !e.record.released {
			live = append(live, e)
			size += e.record.payloads[e.form].size
		}
		e.record.mu.Unlock()
	}
	if len(live) == 0 {
		return nil, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.URL, &deliveryBody{entries: live})
	if err != nil || (!c.local && req.URL.Scheme != "https") {
		return nil, nil
	}
	// The key lets receivers drop retried duplicates and lets net/http replay a
	// request whose reused connection closed before the receiver saw it.
	req.GetBody = func() (io.ReadCloser, error) { return &deliveryBody{entries: live}, nil }
	for key, value := range d.Headers {
		req.Header.Set(key, value)
	}
	req.Header.Set("Content-Type", "application/json")
	if d.Format != "" {
		req.Header.Set("Content-Type", "application/x-protobuf")
	}
	first := live[0].record
	req.Header.Set("Idempotency-Key", first.requestID)
	req.ContentLength = size
	// Signed destinations take JSON, which goes one record at a time.
	if keys := d.SigningKeys(); keys != nil {
		first.mu.Lock()
		defer first.mu.Unlock()
		if first.released {
			return nil, nil
		}
		timestamp := strconv.FormatInt(time.Now().Unix(), 10)
		signatures := make([]string, len(keys))
		for i, key := range keys {
			mac := hmac.New(sha256.New, key)
			mac.Write([]byte(first.requestID + "." + timestamp + "."))
			for _, part := range first.payloads[live[0].form].parts {
				mac.Write(part)
			}
			signatures[i] = "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
		}
		// The specification names the headers in lower case, which HTTP/2 sends anyway, and
		// separates the signatures of several secrets with spaces.
		req.Header["webhook-id"] = []string{first.requestID}
		req.Header["webhook-timestamp"] = []string{timestamp}
		req.Header["webhook-signature"] = []string{strings.Join(signatures, " ")}
	}
	return req, live
}

// send posts the entries that are not released and returns them with the
// attempt's result.
func (c deliveryClient) send(ctx context.Context, d destination, entries []entry) (attempt, []entry) {
	req, sent := c.request(ctx, d, entries)
	if req == nil {
		return attempt{}, nil
	}
	response, err := c.client.Do(req)
	if errors.Is(err, errConnectionMemory) {
		return attempt{memoryDropped: true}, sent
	}
	if err != nil {
		return attempt{retryable: ctx.Err() == nil}, sent
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, responseLimit))
	switch response.StatusCode {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return attempt{retryable: true, retryAfter: retryAfter(response.Header.Get("Retry-After"))}, sent
	}
	return attempt{delivered: response.StatusCode >= 200 && response.StatusCode < 300}, sent
}

// retryAfter is the wait that a destination asks for, nil without one.
func retryAfter(value string) *time.Duration {
	if wait, ok := retry.After(value, time.Now()); ok {
		return &wait
	}
	return nil
}
