package exporter

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/plugins/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/plugins/webhook"
)

// A receiver must offer TLS 1.2 or later, which OpenTelemetry collectors and log receivers do by
// default: earlier versions are deprecated (RFC 8996).
func TestDeliveryNeedsTLS12OrLater(t *testing.T) {
	for _, tc := range []struct {
		version uint16
		want    bool
	}{{tls.VersionTLS11, false}, {tls.VersionTLS12, true}, {tls.VersionTLS13, true}} {
		t.Run(fmt.Sprint(tls.VersionName(tc.version)), func(t *testing.T) {
			var received atomic.Int32
			receiver := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				received.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			receiver.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tc.version}
			receiver.StartTLS()
			defer receiver.Close()
			e := New(context.Background(), testOptions(true, 16<<20))
			defer e.Close()
			roots := x509.NewCertPool()
			roots.AddCert(receiver.Certificate())
			e.client.Transport().TLSClientConfig.RootCAs = roots
			e.Start(testConfig(receiver.URL), "id", "", Trace{}).Finish("id", "success", testRecord("id"))
			await(t, func() bool { return e.Diagnostics().PendingDeliveries == 0 })
			if delivered := e.Diagnostics().Delivered == 1; delivered != tc.want || (received.Load() == 1) != tc.want {
				t.Fatalf("delivery over %s: %+v, %d received", tls.VersionName(tc.version), e.Diagnostics(), received.Load())
			}
		})
	}
}

// A receiver checks a signed record with the secret alone: the Standard Webhooks headers sign the
// record's ID, the attempt's time and the body as sent.
func TestSignedRecordsVerifyAsStandardWebhooks(t *testing.T) {
	server, requests := receiver(t, nil)
	key := []byte("0123456789abcdef0123456789abcdef")
	secret := webhook.SigningSecretPrefix + base64.StdEncoding.EncodeToString(key)
	destination := exportconfig.Destination{URL: server.URL, SigningSecret: secret}
	if err := destination.Validate(); err != nil {
		t.Fatal(err)
	}
	e := New(context.Background(), testOptions(true, 16<<20))
	defer e.Close()
	capture := e.Start(&exportconfig.Config{Destinations: []exportconfig.Destination{destination}}, "request-id", "", Trace{})
	capture.Finish("request-id", "success", testRecord("request-id"))
	await(t, func() bool { return e.Diagnostics().Delivered == 1 })
	got := requests()
	if len(got) != 1 {
		t.Fatalf("receiver got %d requests", len(got))
	}
	request := got[0]
	id, timestamp := request.headers["Webhook-Id"], request.headers["Webhook-Timestamp"]
	if len(id) != 1 || id[0] != request.headers.Get("Idempotency-Key") || len(timestamp) != 1 {
		t.Fatalf("signature headers %v", request.headers)
	}
	sent, err := strconv.ParseInt(timestamp[0], 10, 64)
	if err != nil || time.Since(time.Unix(sent, 0)).Abs() > time.Minute {
		t.Fatalf("timestamp %q", timestamp[0])
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id[0] + "." + timestamp[0] + "."))
	mac.Write(request.body)
	if want := "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil)); request.headers.Get("Webhook-Signature") != want {
		t.Fatalf("signature %q, want %q", request.headers.Get("Webhook-Signature"), want)
	}
}

// While a destination changes its secret, each record carries a signature for the new secret and
// one for the previous secret, so a receiver that checks either accepts it.
func TestPreviousSecretSignsBesideTheNewOne(t *testing.T) {
	server, requests := receiver(t, nil)
	keys := [][]byte{[]byte("0123456789abcdef0123456789abcdef"), []byte("the previous key of 24 b")}
	destination := exportconfig.Destination{
		URL:                   server.URL,
		SigningSecret:         webhook.SigningSecretPrefix + base64.StdEncoding.EncodeToString(keys[0]),
		PreviousSigningSecret: webhook.SigningSecretPrefix + base64.StdEncoding.EncodeToString(keys[1]),
	}
	if err := destination.Validate(); err != nil {
		t.Fatal(err)
	}
	e := New(context.Background(), testOptions(true, 16<<20))
	defer e.Close()
	capture := e.Start(&exportconfig.Config{Destinations: []exportconfig.Destination{destination}}, "request-id", "", Trace{})
	capture.Finish("request-id", "success", testRecord("request-id"))
	await(t, func() bool { return e.Diagnostics().Delivered == 1 })
	got := requests()
	if len(got) != 1 {
		t.Fatalf("receiver got %d requests", len(got))
	}
	request := got[0]
	id, timestamp := request.headers.Get("Webhook-Id"), request.headers.Get("Webhook-Timestamp")
	want := make([]string, len(keys))
	for i, key := range keys {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(id + "." + timestamp + "."))
		mac.Write(request.body)
		want[i] = "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
	}
	if got := request.headers.Get("Webhook-Signature"); got != strings.Join(want, " ") {
		t.Fatalf("signatures %q, want %q", got, strings.Join(want, " "))
	}
}
