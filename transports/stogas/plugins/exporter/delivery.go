package exporter

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/maximhq/bifrost/core/network"
	"github.com/maximhq/bifrost/core/providers/utils/awsauth"
	"github.com/maximhq/bifrost/transports/stogas/accesstoken"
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
	// A receiver of batches gets the records that finish within the
	// OpenTelemetry Collector batch processor's default timeout of the first in
	// one request, because receivers such as Langfuse Cloud count requests, from
	// 1,000 a minute, and object stores charge for each. A request stays within
	// the size that Activity streams send, a fifth of Langfuse Cloud's limit.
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
	errRecordReleased = errors.New("export record released")
	errMemory         = errors.New("export memory unavailable")
	errAddress        = errors.New("export address refused")
	errCredentials    = errors.New("export credentials refused")
)

type deliveryClient struct {
	client    *http.Client
	transport *http.Transport
	options   Options
}

// Each open connection spends the shared budget, so receivers cannot hold
// memory that admission does not see.
func newDeliveryClient(options Options) deliveryClient {
	safeDial := network.SSRFSafeDialContext(attemptTimeout)
	dial := func(ctx context.Context, networkName, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		lease := options.NewLease()
		if !lease.Grow(connectionBytes) {
			lease.Release()
			return nil, errMemory
		}
		var conn net.Conn
		if ip, parseErr := netip.ParseAddr(host); options.Local && parseErr == nil && ip.IsLoopback() {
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
	return deliveryClient{client: client, transport: transport, options: options}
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

// entry is a record in the form that a delivery sends it, between what the
// destination's own settings add: the resource of a trace before it, and the
// end of an NDJSON line after it. Its size counts all three.
type entry struct {
	record        *record
	form          form
	before, after []byte
	size          int64
}

// part is the entry's part at an index, whose payload has the given parts.
func (e entry) part(parts [][]byte, index int) []byte {
	switch index {
	case 0:
		return e.before
	case len(parts) + 1:
		return e.after
	}
	return parts[index-1]
}

// unreleased are the entries whose records still hold their payload, and the
// bytes that they send.
func unreleased(entries []entry) ([]entry, int64) {
	live := make([]entry, 0, len(entries))
	var size int64
	for _, e := range entries {
		e.record.mu.Lock()
		if !e.record.released {
			live = append(live, e)
			size += e.size
		}
		e.record.mu.Unlock()
	}
	return live, size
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
		end := len(parts) + 2
		for b.part < end && n < len(dst) {
			part := e.part(parts, b.part)
			copied := copy(dst[n:], part[b.offset:])
			n += copied
			b.offset += copied
			if b.offset == len(part) {
				b.part++
				b.offset = 0
			}
		}
		e.record.mu.Unlock()
		if b.part == end {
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

// request builds one attempt's request of the records that are not released,
// each in its form, and returns them. A receiver of batches gets several: lines
// of JSON, or OTLP export requests, which are one export request of all their
// spans when they follow one another. The first record names the request, also
// when it is released since, so that a retry keeps the name. It returns no
// records when none is left or the URL may not be called.
func (c deliveryClient) request(ctx context.Context, d destination, entries []entry) (*http.Request, []entry, error) {
	live, size := unreleased(entries)
	if len(live) == 0 {
		return nil, nil, errRecordReleased
	}
	method := http.MethodPost
	if d.Stores() {
		method = http.MethodPut
	}
	first := entries[0].record
	req, err := http.NewRequestWithContext(ctx, method, d.Target(first.requestID, first.fields.started()), &deliveryBody{entries: live})
	if err != nil || (!c.options.Local && req.URL.Scheme != "https") {
		return nil, nil, errAddress
	}
	// The key lets receivers drop retried duplicates and lets net/http replay a
	// request whose reused connection closed before the receiver saw it.
	req.GetBody = func() (io.ReadCloser, error) { return &deliveryBody{entries: live}, nil }
	for key, value := range d.Headers {
		req.Header.Set(key, value)
	}
	switch {
	case d.Trace():
		req.Header.Set("Content-Type", "application/x-protobuf")
	case d.Format == exportconfig.FormatNDJSON:
		req.Header.Set("Content-Type", "application/x-ndjson")
	default:
		req.Header.Set("Content-Type", "application/json")
	}
	if d.Compression != "" {
		req.Header.Set("Content-Encoding", d.Compression)
	}
	req.Header.Set("Idempotency-Key", first.requestID)
	req.ContentLength = size
	if keys := d.SigningKeys(); keys != nil {
		if err := signWebhook(req, keys, live[0]); err != nil {
			return nil, live, err
		}
	}
	if d.SigV4 != nil {
		if err := c.signAWS(ctx, req, d.SigV4, first.fields.OrganizationID); err != nil {
			return nil, live, err
		}
	}
	return req, live, nil
}

// signWebhook adds the Standard Webhooks headers of the one record that a
// signed destination gets in a request: the record's ID, the attempt's time,
// and for each key the HMAC-SHA256 of both and the body as sent, so a retry
// signs again and its receiver's time check passes.
func signWebhook(req *http.Request, keys [][]byte, e entry) error {
	e.record.mu.Lock()
	defer e.record.mu.Unlock()
	if e.record.released {
		return errRecordReleased
	}
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	signatures := make([]string, len(keys))
	for i, key := range keys {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(e.record.requestID + "." + timestamp + "."))
		for _, part := range e.record.payloads[e.form].parts {
			mac.Write(part)
		}
		signatures[i] = "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
	}
	// The specification names the headers in lower case, which HTTP/2 sends anyway, and
	// separates the signatures of several secrets with spaces.
	req.Header["webhook-id"] = []string{e.record.requestID}
	req.Header["webhook-timestamp"] = []string{timestamp}
	req.Header["webhook-signature"] = []string{strings.Join(signatures, " ")}
	return nil
}

// signAWS signs the request as complete: every header and the body that it
// sends.
func (c deliveryClient) signAWS(ctx context.Context, req *http.Request, s *exportconfig.SigV4, organizationID string) error {
	credentials := aws.Credentials{AccessKeyID: s.AccessKeyID, SecretAccessKey: s.SecretAccessKey}
	if s.RoleARN != "" {
		if c.options.RoleCredentials == nil {
			return errCredentials
		}
		var err error
		if credentials, err = c.options.RoleCredentials(ctx, organizationID, s.Region, s.RoleARN); err != nil {
			return fmt.Errorf("%w: %w", errCredentials, err)
		}
	}
	hash, err := awsauth.HashBody(req)
	if err != nil {
		return err
	}
	// S3 asks for the body's hash in a header of its own.
	req.Header.Set("X-Amz-Content-Sha256", hash)
	return awsauth.Sign(ctx, req, credentials, hash, s.ServiceName(), s.Region)
}

// send makes one attempt for the entries that are not released and returns
// them with its result.
func (c deliveryClient) send(ctx context.Context, d destination, entries []entry) (attempt, []entry) {
	req, sent, err := c.request(ctx, d, entries)
	if sent == nil {
		return attempt{}, nil
	}
	if err != nil {
		// AWS refuses the role until its owner changes it. Any other failure passes.
		return attempt{retryable: ctx.Err() == nil && !errors.Is(err, accesstoken.ErrCredential)}, sent
	}
	response, err := c.client.Do(req)
	if errors.Is(err, errMemory) {
		return attempt{memoryDropped: true}, sent
	}
	if err != nil {
		return attempt{retryable: ctx.Err() == nil}, sent
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, responseLimit))
	switch response.StatusCode {
	case http.StatusInternalServerError:
		// Object stores ask for another PUT after an error of their own. Another
		// receiver may have processed the record before it failed.
		if !d.Stores() {
			break
		}
		fallthrough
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
