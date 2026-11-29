package chutese2ee

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/retry"
)

func TestSafeReadRetryClassification(t *testing.T) {
	for _, status := range []int{408, 425, 429, 500, 502, 503, 504} {
		if !retry.ReadRetryable(&retry.StatusError{StatusCode: status}, false) {
			t.Fatalf("status %d was not retryable", status)
		}
	}
	for _, status := range []int{400, 401, 403, 409, 422} {
		if retry.ReadRetryable(&retry.StatusError{StatusCode: status}, true) {
			t.Fatalf("status %d was retryable", status)
		}
	}
	if retry.ReadRetryable(&retry.StatusError{StatusCode: 404}, false) ||
		!retry.ReadRetryable(&retry.StatusError{StatusCode: 404}, true) {
		t.Fatal("404 discovery-only retry policy changed")
	}
	for _, err := range []error{io.EOF, io.ErrUnexpectedEOF, &net.DNSError{IsTemporary: true}} {
		if !retry.ReadRetryable(err, false) {
			t.Fatalf("transient read error was not retryable: %v", err)
		}
	}
	for _, err := range []error{context.Canceled, context.DeadlineExceeded, errors.New("permanent")} {
		if retry.ReadRetryable(err, true) {
			t.Fatalf("terminal read error was retryable: %v", err)
		}
	}
}

func TestRetryAfterIsBounded(t *testing.T) {
	delay, ok := retry.ReadDelay(
		&retry.StatusError{StatusCode: http.StatusTooManyRequests, RetryAfter: 2 * time.Second},
		0,
		5*time.Second,
	)
	if !ok || delay != 2*time.Second {
		t.Fatalf("accepted Retry-After delay=%s ok=%t", delay, ok)
	}
	if _, ok := retry.ReadDelay(
		&retry.StatusError{StatusCode: http.StatusTooManyRequests, RetryAfter: 6 * time.Second},
		0,
		5*time.Second,
	); ok {
		t.Fatal("accepted Retry-After beyond the synchronous delay bound")
	}
}

// A retry must not wait on an HTTP/2 connection that stopped answering.
func TestPooledClientsCheckTheirHTTP2Connections(t *testing.T) {
	api, err := newAPIClient("managed-key", productionAPIBaseURL, true, true)
	if err != nil {
		t.Fatal(err)
	}
	for name, client := range map[string]*http.Client{
		"Chutes": api.client,
	} {
		transport, ok := client.Transport.(*http.Transport)
		if !ok || transport.HTTP2 == nil || transport.HTTP2.SendPingTimeout == 0 {
			t.Errorf("the %s client does not check its HTTP/2 connections", name)
		}
	}
}
