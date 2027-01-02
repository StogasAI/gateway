package exporter

import (
	"bytes"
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
	// The OpenTelemetry Collector's exporters try for as long by default. So a
	// receiver can be down for some minutes and still get every record.
	deliveryWindow = 5 * time.Minute
	// OpenTelemetry's default export timeout and Kong HTTP Log's default timeout.
	// It bounds the wait for an answer and reading it, as the client bounds
	// connecting; large uploads are bounded by the delivery window instead.
	attemptTimeout = 10 * time.Second
	// The Collector's exporters retry after 5 seconds and then 1.5 times longer
	// each time, up to 30 seconds, each wait randomized by half in either
	// direction.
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
)

var errCredentials = errors.New("export credentials refused")

type deliveryClient struct {
	*webhookclient.Client
	options Options
}

func newDeliveryClient(options Options, gateway webhookclient.Gateway) deliveryClient {
	options.Receivers.AnswerTimeout, options.Receivers.Gateway = attemptTimeout, gateway
	return deliveryClient{webhookclient.New(options.Receivers), options}
}

// attempt is the result of one attempt.
type attempt struct {
	delivered, retryable bool
	retryAfter           time.Duration
	// failed is why the receiver did not get the records, or no reason when
	// their time ended before it answered.
	failed reason
	// rejected counts the spans that it did not take of delivered records.
	rejected int64
	// busy says that the gateway itself did not get to the receiver.
	busy bool
}

// signIn gets the credentials that sign a destination's requests: its access key, or those of a role that AWS signs
// the organization in to.
func (c deliveryClient) signIn(ctx context.Context, organization string, s *exportconfig.SigV4) (aws.Credentials, error) {
	switch {
	case s == nil:
		return aws.Credentials{}, nil
	case s.RoleARN == "":
		return aws.Credentials{AccessKeyID: s.AccessKeyID, SecretAccessKey: s.SecretAccessKey}, nil
	case c.options.RoleCredentials == nil:
		return aws.Credentials{}, errCredentials
	}
	credentials, err := c.options.RoleCredentials(ctx, organization, s.Region, s.RoleARN)
	if err != nil {
		return credentials, fmt.Errorf("%w: %w", errCredentials, err)
	}
	return credentials, nil
}

// request makes the request of one attempt. A receiver of batches gets several records: lines
// of JSON, or OTLP export requests, which are one export request of all their
// spans when they follow one another. The first record names the request. A compressed body takes
// about as much as packed. Compressing and signing read all of it, so pause lets others go first
// meanwhile.
func (c deliveryClient) request(ctx context.Context, d destination, entries []entry, packed int64, credentials aws.Credentials, pause func() error) (*http.Request, error) {
	body, size := func() io.Reader { return &outgoing{entries: entries} }, int64(0)
	for _, e := range entries {
		size += e.size
	}
	encoding := d.Encoding()
	if encoding != "" {
		member, err := compress(body(), packed, pause)
		if err != nil {
			return nil, err
		}
		body, size = func() io.Reader { return bytes.NewReader(member) }, int64(len(member))
	}
	method := http.MethodPost
	if d.Stores() {
		method = http.MethodPut
	}
	first := entries[0].record
	req, err := http.NewRequestWithContext(ctx, method, d.Target(first.requestID, first.fields.started()), body())
	if err != nil {
		return nil, err
	}
	// The key lets receivers drop retried duplicates and lets net/http replay a
	// request whose reused connection closed before the receiver saw it.
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(body()), nil }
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
	if encoding != "" {
		req.Header.Set("Content-Encoding", encoding)
	}
	req.Header.Set("Idempotency-Key", first.requestID)
	req.ContentLength = size
	if keys := webhook.SigningKeys(d.SigningSecret, d.PreviousSigningSecret); keys != nil {
		signature := webhook.NewSignature(keys, first.requestID, time.Now())
		if _, err := io.Copy(signature, pausedReader{body(), pause}); err != nil {
			return nil, err
		}
		maps.Copy(req.Header, signature.Headers())
	}
	if d.SigV4 != nil {
		err = signAWS(ctx, req, d.SigV4, credentials)
	}
	return req, err
}

// signAWS signs the request as complete: every header and the body that it
// sends.
func signAWS(ctx context.Context, req *http.Request, s *exportconfig.SigV4, credentials aws.Credentials) error {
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

// call sends one request. OTLP's retryable statuses earn a retry, and so does
// a failure without an answer.
func (c deliveryClient) call(ctx context.Context, organization string, d destination, req *http.Request) attempt {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	response, err := c.Do(organization, req.WithContext(ctx))
	if err != nil {
		return failedAttempt(ctx, err)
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
		return attempt{delivered: true, rejected: rejected}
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
		return attempt{failed: failed, retryable: true, retryAfter: retryAfter(response.Header.Get("Retry-After"))}
	}
	return attempt{failed: failed}
}

// failedAttempt is the result of an attempt that got no answer. AWS refuses a
// role until its owner changes it, a refused address stays refused, and a
// receiver whose certificate fails verification or that does not speak TLS
// keeps doing so. Anything else passes.
func failedAttempt(ctx context.Context, err error) attempt {
	var certificate *tls.CertificateVerificationError
	var header tls.RecordHeaderError
	lasting := errors.Is(err, accesstoken.ErrCredential) || errors.Is(err, webhookclient.ErrAddress) ||
		errors.As(err, &certificate) || errors.As(err, &header)
	return attempt{failed: reasonOf(ctx, err), retryable: ctx.Err() == nil && !lasting}
}

// busyAttempt is the result of an attempt that did not get to its receiver: the gateway had no time or no room for it,
// or could not write its request.
func busyAttempt(ctx context.Context, err error) attempt {
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return attempt{busy: true}
	case ctx.Err() != nil || errors.Is(err, webhookclient.ErrCapacity):
		return attempt{failed: reason{name: failedCapacity}, retryable: ctx.Err() == nil, busy: true}
	}
	return attempt{failed: reason{name: failedWrite}, busy: true}
}

// retryAfter is the wait that a destination asks for, if it does.
func retryAfter(value string) time.Duration {
	wait, _ := retry.After(value, time.Now())
	return wait
}
