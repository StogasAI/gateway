package exporter

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/smithy-go/encoding/httpbinding"
	"github.com/maximhq/bifrost/core/providers/utils/awsauth"
	"github.com/maximhq/bifrost/transports/stogas/accesstoken"
	"github.com/maximhq/bifrost/transports/stogas/processing/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient"
	"github.com/maximhq/bifrost/transports/stogas/retry"
)

const (
	// Kong HTTP Log's retry time, OpenTelemetry's maximum export time and
	// APISIX's buffer duration all bound in-memory delivery to one minute.
	deliveryWindow = time.Minute
	// OpenTelemetry's default export timeout and Kong HTTP Log's default timeout.
	// It bounds the wait for an answer and reading it, as the client bounds
	// connecting; large uploads are bounded by the delivery window instead.
	attemptTimeout = 10 * time.Second
	// OpenTelemetry's exporters retry until their one minute ends, after 5
	// seconds and then 1.5 times longer each time, up to 30 seconds, each wait
	// randomized by half in either direction.
	retryDelay    = 5 * time.Second
	maxRetryDelay = 30 * time.Second
	shutdownDrain = 5 * time.Second
	// An organization's requests start at its platform rate, 120 a second by
	// default and at most 240, and its rejections add at most 416 records a
	// minute on each gateway. A connection carries one attempt at a time, so
	// 128 attempts at once keep up at 240 a second while a receiver answers
	// within about 530 ms, as one on another continent does. Each destination
	// has its own bound, and an attempt that waits delays only its
	// destination's records.
	destinationAttempts = 128
	// A receiver of batches gets the records that finish within the
	// OpenTelemetry Collector batch processor's default timeout of the first in
	// one request, because receivers such as Langfuse Cloud count requests, from
	// 1,000 a minute, and object stores charge for each. A request stays within
	// the size that Activity streams send, a fifth of Langfuse Cloud's limit.
	batchDelay = 200 * time.Millisecond
	batchBytes = 1_000_000
	// Go 1.27 measured about 13 KiB per delivery waiting for a connection,
	// mostly goroutine stacks.
	deliveryStateBytes = 20 << 10
)

var (
	errRecordReleased = errors.New("export record released")
	errCredentials    = errors.New("export credentials refused")
	// errMemory is the shared budget refusing memory for a record.
	errMemory = errors.New("export memory unavailable")
)

type deliveryClient struct {
	*webhookclient.Client
	options Options
}

func newDeliveryClient(options Options) deliveryClient {
	options.Receivers.AnswerTimeout = attemptTimeout
	return deliveryClient{webhookclient.New(options.Receivers), options}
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

// attempt is the result of one attempt. released marks one that failed
// because reclaim took one of its records, which the next attempt leaves out.
type attempt struct {
	delivered, retryable, released bool
	retryAfter                     *time.Duration
	// failed is why the receiver did not get the records, or no reason when
	// their time ended before it answered.
	failed reason
	// rejected counts the spans that it did not take of delivered records.
	rejected int64
}

// request builds one attempt's request of the records that are not released,
// each in its form, and returns them. A receiver of batches gets several: lines
// of JSON, or OTLP export requests, which are one export request of all their
// spans when they follow one another. The first record names the request, also
// when it is released since, so that a retry keeps the name. It returns no
// records when none is left. Signing hashes them all, which place is for.
func (c deliveryClient) request(ctx context.Context, place webhookclient.Place, d destination, entries []entry) (*http.Request, []entry, error) {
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
	if err != nil {
		return nil, nil, err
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
	if keys := webhook.SigningKeys(d.SigningSecret, d.PreviousSigningSecret); keys != nil {
		if err := signWebhook(req, keys, live[0]); err != nil {
			return nil, live, err
		}
	}
	if d.SigV4 != nil {
		if err := c.signAWS(ctx, place, req, d.SigV4, first.organization); err != nil {
			return nil, live, err
		}
	}
	return req, live, nil
}

// signWebhook adds the Standard Webhooks headers of the one record that a
// signed destination gets in a request, whose ID is the record's.
func signWebhook(req *http.Request, keys [][]byte, e entry) error {
	e.record.mu.Lock()
	defer e.record.mu.Unlock()
	if e.record.released {
		return errRecordReleased
	}
	maps.Copy(req.Header, webhook.Sign(keys, e.record.requestID, time.Now(), e.record.payloads[e.form].parts...))
	return nil
}

// signAWS signs the request as complete: every header and the body that it
// sends.
func (c deliveryClient) signAWS(ctx context.Context, place webhookclient.Place, req *http.Request, s *exportconfig.SigV4, organization string) error {
	credentials := aws.Credentials{AccessKeyID: s.AccessKeyID, SecretAccessKey: s.SecretAccessKey}
	if s.RoleARN != "" {
		if c.options.RoleCredentials == nil {
			return errCredentials
		}
		if err := place.Outside(func() (err error) {
			credentials, err = c.options.RoleCredentials(ctx, organization, s.Region, s.RoleARN)
			return err
		}); err != nil {
			return fmt.Errorf("%w: %w", errCredentials, err)
		}
	}
	hash, err := awsauth.HashBody(req)
	if err != nil {
		return err
	}
	// S3 asks for the body's hash in a header of its own.
	req.Header.Set("X-Amz-Content-Sha256", hash)
	service := s.ServiceName()
	if service == "s3" {
		// S3 signs an object's key escaped once, '=' of a partition as %3D, and core's signer signs
		// the path as it goes out, so the path goes out escaped as AWS's own S3 client sends it.
		req.URL.RawPath = httpbinding.EscapePath(req.URL.Path, false)
	}
	return awsauth.Sign(ctx, req, credentials, hash, service, s.Region)
}

// send makes one attempt for the entries that are not released and returns
// them with its result. OTLP's retryable statuses earn a retry, and so does
// a failure without an answer.
func (c deliveryClient) send(ctx context.Context, d destination, entries []entry) (attempt, []entry) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	organization := entries[0].record.organization
	sent, size := unreleased(entries)
	if err := c.Send(ctx, organization, size, false); err != nil {
		return heldUp(ctx, err), sent
	}
	var req *http.Request
	if err := c.Work(ctx, organization, int(size), func(place webhookclient.Place) (err error) {
		req, sent, err = c.request(ctx, place, d, entries)
		return err
	}); err != nil {
		return heldUp(ctx, err), sent
	}
	response, err := c.Do(organization, req)
	if err != nil {
		return failedAttempt(ctx, err), sent
	}
	// Reading the answer lets the connection carry another attempt, for as long
	// as a receiver gets to answer.
	stop := time.AfterFunc(attemptTimeout, cancel)
	answer := io.LimitReader(response.Body, webhookclient.AnswerLimit)
	delivered, rejected := response.StatusCode >= 200 && response.StatusCode < 300, int64(0)
	if delivered && d.Trace() {
		start, _ := io.ReadAll(io.LimitReader(answer, spansAnswer))
		rejected = rejectedSpans(start)
	}
	_, _ = io.Copy(io.Discard, answer)
	stop.Stop()
	response.Body.Close()
	if delivered {
		return attempt{delivered: true, rejected: rejected}, sent
	}
	failed := reason{webhookclient.FailedStatus, response.StatusCode}
	switch response.StatusCode {
	case http.StatusInternalServerError:
		// Object stores ask for another PUT after an error of their own. Another
		// receiver may have processed the record before it failed.
		if !d.Stores() {
			break
		}
		fallthrough
	case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return attempt{failed: failed, retryable: true, retryAfter: retryAfter(response.Header.Get("Retry-After"))}, sent
	}
	return attempt{failed: failed}, sent
}

// failedAttempt is the result of an attempt that got no answer. AWS refuses a
// role until its owner changes it, a refused address stays refused, and a
// receiver whose certificate fails verification or that does not speak TLS
// keeps doing so. Anything else passes, but for the memory that a record needs.
func failedAttempt(ctx context.Context, err error) attempt {
	var certificate *tls.CertificateVerificationError
	var header tls.RecordHeaderError
	lasting := errors.Is(err, accesstoken.ErrCredential) || errors.Is(err, webhookclient.ErrAddress) ||
		errors.As(err, &certificate) || errors.As(err, &header) || errors.Is(err, errMemory)
	return attempt{failed: reasonOf(ctx, err), retryable: ctx.Err() == nil && !lasting, released: errors.Is(err, errRecordReleased)}
}

// heldUp is the result of an attempt that found no room in the gateway, also
// one whose time ended while it waited for some.
func heldUp(ctx context.Context, err error) attempt {
	result := failedAttempt(ctx, err)
	if result.failed == (reason{}) && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		result.failed.name = failedCapacity
	}
	return result
}

// retryAfter is the wait that a destination asks for, nil without one.
func retryAfter(value string) *time.Duration {
	if wait, ok := retry.After(value, time.Now()); ok {
		return &wait
	}
	return nil
}
