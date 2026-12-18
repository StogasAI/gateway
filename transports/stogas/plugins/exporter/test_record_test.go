package exporter

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/plugins/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/plugins/webhook"
	"github.com/maximhq/bifrost/transports/stogas/plugins/webhook/webhookclient"
)

type receivedTest struct {
	path, contentType, key string
	headers                http.Header
	body                   []byte
}

func testReceiver(t *testing.T, status func(path string) int) (*httptest.Server, func() []receivedTest) {
	t.Helper()
	var mu sync.Mutex
	var got []receivedTest
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, receivedTest{r.URL.Path, r.Header.Get("Content-Type"), r.Header.Get("Idempotency-Key"), r.Header.Clone(), body})
		mu.Unlock()
		w.WriteHeader(status(r.URL.Path))
		_, _ = w.Write([]byte("a body that no test result repeats"))
	}))
	t.Cleanup(receiver.Close)
	return receiver, func() []receivedTest {
		mu.Lock()
		defer mu.Unlock()
		return append([]receivedTest(nil), got...)
	}
}

func testEvent(id string) TestRecord {
	return TestRecord{
		RequestID: id, Model: "stogas-test",
		Request:  []byte(`{"model":"stogas-test","messages":[{"role":"user","content":"hello"}]}`),
		Response: []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"received"},"finish_reason":"stop"}]}`),
		Event: map[string]any{"schema_version": 1, "request_id": id, "created_at": "2026-12-11T10:00:00.000Z", "interface": "chat_completions",
			"performance": map[string]any{"total_ms": 0}, "provider_attempts": []any{}},
	}
}

// A test sends each destination what delivery would, once, and reports the status of each in the
// policy's order.
func TestTestRecordReachesEachDestinationInItsForm(t *testing.T) {
	receiver, received := testReceiver(t, func(path string) int {
		return map[string]int{"/json": 200, "/metadata": 204, "/trace": 200, "/refuses": 401, "/moved": 302, "/busy": 503}[path]
	})
	e := New(context.Background(), testOptions(true, 16<<20))
	defer e.Close()
	none, rare := exportconfig.Content{}, exportconfig.Sample{0.001, 0.001, 0.001, 0.001, 0.001}
	test := testEvent("01990000-0000-7000-8000-000000000001")
	request, response := string(test.Request), string(test.Response)
	results, err := e.Test(context.Background(), []exportconfig.Destination{
		{URL: receiver.URL + "/json", Headers: map[string]string{"Authorization": "Bearer one"}},
		{URL: receiver.URL + "/metadata", Content: &none, Sample: &rare},
		{URL: receiver.URL + "/trace", Format: exportconfig.FormatOTLPGenAI01},
		{URL: receiver.URL + "/refuses"},
		{URL: receiver.URL + "/moved"},
		{URL: receiver.URL + "/busy"},
		// The same receiver as the first, which gets one record.
		{URL: receiver.URL + "/json", Headers: map[string]string{"authorization": "Bearer one"}, SampleBy: exportconfig.SampleBySession},
	}, test)
	if err != nil {
		t.Fatal(err)
	}
	// The record erases its copies when it ends, and the caller's bodies stay for the next test.
	if string(test.Request) != request || string(test.Response) != response {
		t.Fatalf("the test erased the caller's bodies: %q %q", test.Request, test.Response)
	}
	want := []TestResult{{Status: 200}, {Status: 204}, {Status: 200}, {Status: 401}, {Status: 302}, {Status: 503}, {Status: 200}}
	if len(results) != len(want) {
		t.Fatalf("results %+v", results)
	}
	for i := range want {
		if results[i] != want[i] {
			t.Fatalf("destination %d: %+v, want %+v", i, results[i], want[i])
		}
	}
	got := received()
	// One attempt each, with no retry of the 503, and one record for the receiver named twice.
	if len(got) != 6 {
		t.Fatalf("receiver got %d requests", len(got))
	}
	for _, request := range got {
		if request.key != "01990000-0000-7000-8000-000000000001" {
			t.Fatalf("%s: Idempotency-Key %q", request.path, request.key)
		}
		switch request.path {
		case "/trace":
			if request.contentType != "application/x-protobuf" || !strings.Contains(string(request.body), "stogas.test") || !strings.Contains(string(request.body), "hello") {
				t.Fatalf("trace test record: %s %q", request.contentType, request.body)
			}
			continue
		}
		var record map[string]any
		if err := json.Unmarshal(request.body, &record); err != nil || record["test"] != true || record["request_id"] != request.key {
			t.Fatalf("%s: record %s: %v", request.path, request.body, err)
		}
		if _, bodies := record["request"]; bodies != (request.path != "/metadata") {
			t.Fatalf("%s: bodies %v in %s", request.path, bodies, request.body)
		}
		if request.path == "/json" && request.headers.Get("Authorization") != "Bearer one" {
			t.Fatalf("destination headers %v", request.headers)
		}
	}
	if d := e.Diagnostics(); d.ReservedBytes != 0 || d.Delivered != 0 || d.Failed != 0 {
		t.Fatalf("a test changed delivery's counts or kept memory: %+v", d)
	}
}

// A receiver checks a signed record with the secret alone: the Standard Webhooks headers sign the
// record's ID, the attempt's time and the body as sent.
func TestSignedRecordsVerifyAsStandardWebhooks(t *testing.T) {
	receiver, received := testReceiver(t, func(string) int { return 200 })
	key := []byte("0123456789abcdef0123456789abcdef")
	secret := webhook.SigningSecretPrefix + base64.StdEncoding.EncodeToString(key)
	destination := exportconfig.Destination{URL: receiver.URL, SigningSecret: secret}
	if err := destination.Validate(); err != nil {
		t.Fatal(err)
	}
	e := New(context.Background(), testOptions(true, 16<<20))
	defer e.Close()
	if _, err := e.Test(context.Background(), []exportconfig.Destination{destination}, testEvent("test-id")); err != nil {
		t.Fatal(err)
	}
	capture := e.Start(&exportconfig.Config{Destinations: []exportconfig.Destination{destination}}, "request-id", "", Trace{})
	capture.Finish("request-id", "success", testRecord("request-id"))
	await(t, func() bool { return e.Diagnostics().Delivered == 1 })
	got := received()
	if len(got) != 2 {
		t.Fatalf("receiver got %d requests", len(got))
	}
	for _, request := range got {
		id, timestamp := request.headers["Webhook-Id"], request.headers["Webhook-Timestamp"]
		if len(id) != 1 || id[0] != request.key || len(timestamp) != 1 {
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
}

// While a destination changes its secret, each record carries a signature for the new secret and
// one for the previous secret, so a receiver that checks either accepts it.
func TestPreviousSecretSignsBesideTheNewOne(t *testing.T) {
	receiver, received := testReceiver(t, func(string) int { return 200 })
	keys := [][]byte{[]byte("0123456789abcdef0123456789abcdef"), []byte("the previous key of 24 b")}
	destination := exportconfig.Destination{
		URL:                   receiver.URL,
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
	got := received()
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

// A failed test names what its owner can change, and a hosted gateway tests no address that
// delivery would refuse.
func TestTestRecordNamesWhyNoAnswerCame(t *testing.T) {
	plain, received := testReceiver(t, func(string) int { return 200 })
	untrusted := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer untrusted.Close()
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := "http://" + closed.Addr().String()
	closed.Close()
	local := New(context.Background(), testOptions(true, 16<<20))
	defer local.Close()
	results, err := local.Test(context.Background(), []exportconfig.Destination{
		{URL: untrusted.URL}, {URL: refused}, {URL: "https://export-test.invalid/v1/traces"},
	}, testEvent("id"))
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{webhookclient.FailureTLS, webhookclient.FailureConnection, webhookclient.FailureDNS} {
		if results[i] != (TestResult{Error: want}) {
			t.Fatalf("destination %d: %+v, want %s", i, results[i], want)
		}
	}
	hosted := New(context.Background(), testOptions(false, 16<<20))
	defer hosted.Close()
	roots := x509.NewCertPool()
	roots.AddCert(untrusted.Certificate())
	hosted.client.Transport().TLSClientConfig.RootCAs = roots
	results, err = hosted.Test(context.Background(), []exportconfig.Destination{
		{URL: plain.URL}, {URL: untrusted.URL}, {URL: strings.Replace(untrusted.URL, "127.0.0.1", "localhost", 1)},
	}, testEvent("id"))
	if err != nil {
		t.Fatal(err)
	}
	for i, result := range results {
		if result != (TestResult{Error: webhookclient.FailureAddress}) {
			t.Fatalf("hosted destination %d: %+v", i, result)
		}
	}
	if len(received()) != 0 {
		t.Fatal("a hosted test reached a loopback receiver")
	}
}

func TestTestRecordStopsAtTheAttemptTimeAndTheMemoryLimit(t *testing.T) {
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer slow.Close()
	defer close(release)
	e := New(context.Background(), testOptions(true, 16<<20))
	defer e.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	results, err := e.Test(ctx, []exportconfig.Destination{{URL: slow.URL}}, testEvent("id"))
	if err != nil || results[0] != (TestResult{Error: webhookclient.FailureTimeout}) {
		t.Fatalf("slow receiver: %+v, %v", results, err)
	}
	small := New(context.Background(), testOptions(true, 1<<10))
	defer small.Close()
	if _, err := small.Test(context.Background(), []exportconfig.Destination{{URL: slow.URL}}, testEvent("id")); !errors.Is(err, webhookclient.ErrMemory) {
		t.Fatalf("memory refusal: %v", err)
	}
}
