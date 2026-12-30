package exporter

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/processing/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient/webhooktest"
)

// A receiver must offer TLS 1.2 or later, which OpenTelemetry collectors and log receivers do by
// default: earlier versions are deprecated (RFC 8996).
func TestDeliveryNeedsTLS12OrLater(t *testing.T) {
	for _, tc := range []struct {
		version uint16
		want    bool
	}{{tls.VersionTLS11, false}, {tls.VersionTLS12, true}, {tls.VersionTLS13, true}} {
		t.Run(fmt.Sprint(tls.VersionName(tc.version)), func(t *testing.T) {
			var received, hellos atomic.Int32
			receiver := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				received.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			receiver.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tc.version, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				hellos.Add(1)
				return nil, nil
			}}
			receiver.StartTLS()
			defer receiver.Close()
			options := testOptions(16 << 20)
			options.Receivers.Roots = x509.NewCertPool()
			options.Receivers.Roots.AddCert(receiver.Certificate())
			e := New(context.Background(), options)
			defer e.Close()
			e.Start(testConfig(receiver.URL), "organization", "id", "", Trace{}).Finish("id", "success", testRecord("id"))
			// A refused handshake earns retries, so the exporter's end ends them.
			await(t, func() bool { return e.Diagnostics().Delivered == 1 || !tc.want && hellos.Load() > 0 })
			e.cancel()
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
	e := New(context.Background(), testOptions(16<<20))
	defer e.Close()
	capture := e.Start(&exportconfig.Config{Destinations: []exportconfig.Destination{destination}}, "organization", "request-id", "", Trace{})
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
	e := New(context.Background(), testOptions(16<<20))
	defer e.Close()
	capture := e.Start(&exportconfig.Config{Destinations: []exportconfig.Destination{destination}}, "organization", "request-id", "", Trace{})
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

// pipeListener hands the server the connections that dial makes in memory, so
// that a test in a synctest bubble waits on its fake clock alone.
type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return &net.UnixAddr{Name: "receiver", Net: "pipe"} }

func (l *pipeListener) connect(ctx context.Context, _ string) (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case l.conns <- server:
		return client, nil
	case <-l.closed:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// memoryReceiver serves every request of an engine with the options in memory.
// The caller closes the server after the engine.
func memoryReceiver(handler http.HandlerFunc) (*http.Server, Options) {
	listener := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
	server := &http.Server{Handler: handler}
	go server.Serve(listener)
	options := testOptions(64 << 20)
	options.Receivers.Gateway = webhooktest.Gateway{Connect: listener.connect}
	return server, options
}

// attempts records the time of each request that a receiver gets.
type attempts struct {
	mu    sync.Mutex
	times []time.Time
}

func (a *attempts) add() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.times = append(a.times, time.Now())
	return len(a.times)
}

func (a *attempts) get() []time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]time.Time(nil), a.times...)
}

// OTLP's transient statuses and failures without an answer get retries until
// the record's lifetime ends, each after a longer wait, or after the
// receiver's Retry-After when it asks for longer. Every other answer ends the
// delivery, and no redirect is followed, since a receiver's credentials go with
// each request.
func TestRetryPolicyAndNoRedirect(t *testing.T) {
	for _, tc := range []struct {
		name string
		// answers are the statuses of the attempts, and the last repeats. 0 closes the connection.
		answers    []int
		retryAfter string
		// The fewest and most attempts, and the shortest and longest wait before the second.
		attempts  [2]int
		wait      [2]time.Duration
		delivered bool
	}{
		{name: "200", answers: []int{200}, attempts: [2]int{1, 1}, delivered: true},
		{name: "204", answers: []int{204}, attempts: [2]int{1, 1}, delivered: true},
		{name: "redirect", answers: []int{302}, attempts: [2]int{1, 1}},
		{name: "400", answers: []int{400}, attempts: [2]int{1, 1}},
		{name: "401", answers: []int{401}, attempts: [2]int{1, 1}},
		{name: "500", answers: []int{500}, attempts: [2]int{1, 1}},
		{name: "408 then 200", answers: []int{408, 200}, attempts: [2]int{2, 2}, wait: [2]time.Duration{2500 * time.Millisecond, 7500 * time.Millisecond}, delivered: true},
		// A Retry-After shorter than the wait leaves the wait as it is.
		{name: "429 then 202", answers: []int{429, 202}, retryAfter: "0", attempts: [2]int{2, 2}, wait: [2]time.Duration{2500 * time.Millisecond, 7500 * time.Millisecond}, delivered: true},
		{name: "502 then 200", answers: []int{502, 200}, retryAfter: "date", attempts: [2]int{2, 2}, wait: [2]time.Duration{2500 * time.Millisecond, 7500 * time.Millisecond}, delivered: true},
		{name: "503 then 200 after the receiver's wait", answers: []int{503, 200}, retryAfter: "20", attempts: [2]int{2, 2}, wait: [2]time.Duration{20 * time.Second, 20 * time.Second}, delivered: true},
		// Waits of 5, 7.5, 11.25, 16.875 and 25.3 seconds, each from half to one and a half
		// times as long, fit four to seven attempts into the minute.
		{name: "503 for the whole minute", answers: []int{503}, retryAfter: "0", attempts: [2]int{4, 7}},
		// A receiver delay past the record's lifetime ends the record without waiting.
		{name: "504 with a wait past the lifetime", answers: []int{504}, retryAfter: "120", attempts: [2]int{1, 1}},
		{name: "closed connection then 200", answers: []int{0, 200}, attempts: [2]int{2, 2}, wait: [2]time.Duration{2500 * time.Millisecond, 7500 * time.Millisecond}, delivered: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var seen attempts
				var keys sync.Map
				server, options := memoryReceiver(func(w http.ResponseWriter, r *http.Request) {
					io.Copy(io.Discard, r.Body)
					keys.Store(r.Header.Get("Idempotency-Key"), true)
					status := tc.answers[min(seen.add(), len(tc.answers))-1]
					if status == 0 {
						conn, _, _ := w.(http.Hijacker).Hijack()
						conn.Close()
						return
					}
					w.Header().Set("Location", "http://elsewhere.example/")
					if tc.retryAfter == "date" {
						w.Header().Set("Retry-After", time.Now().UTC().Format(http.TimeFormat))
					} else if tc.retryAfter != "" {
						w.Header().Set("Retry-After", tc.retryAfter)
					}
					w.WriteHeader(status)
				})
				e := New(context.Background(), options)
				start := time.Now()
				e.Start(testConfig("http://receiver.example/"), "organization", "id", "", Trace{}).Finish("id", "success", testRecord("id"))
				time.Sleep(2 * deliveryWindow)
				e.Close()
				server.Close()
				times, d := seen.get(), e.Diagnostics()
				if len(times) < tc.attempts[0] || len(times) > tc.attempts[1] || d.Retried != uint64(len(times)-1) || d.PendingDeliveries != 0 ||
					(d.Delivered == 1) != tc.delivered || (d.Failed == 1) == tc.delivered || d.ReservedBytes != 0 {
					t.Fatalf("%d attempts, diagnostics %+v", len(times), d)
				}
				if last := times[len(times)-1]; last.Sub(start) >= deliveryWindow {
					t.Fatalf("an attempt started %v after the record", last.Sub(start))
				}
				if len(times) > 1 && tc.wait[1] != 0 {
					if wait := times[1].Sub(times[0]); wait < tc.wait[0] || wait > tc.wait[1] {
						t.Fatalf("the retry waited %v", wait)
					}
				}
				if _, ok := keys.Load("id"); !ok {
					t.Fatal("missing idempotency key")
				}
			})
		})
	}
}

// A record that reclaim takes while its delivery waits to retry leaves the
// next attempt, also from a compressed body, and counts as dropped for memory.
func TestRetryLeavesOutARecordThatReclaimTook(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var seen attempts
		var mu sync.Mutex
		var bodies [][]byte
		server, options := memoryReceiver(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if seen.add() == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			mu.Lock()
			bodies = append(bodies, body)
			mu.Unlock()
		})
		e := New(context.Background(), options)
		destination := exportconfig.Destination{URL: "http://receiver.example/", Format: exportconfig.FormatNDJSON, Compression: exportconfig.CompressionGzip}
		config := &exportconfig.Config{Destinations: []exportconfig.Destination{destination}}
		for _, id := range []string{"first", "second"} {
			e.Start(config, "organization", id, "", Trace{}).Finish(id, "success", testRecord(id))
			synctest.Wait()
		}
		time.Sleep(time.Second)
		if len(seen.get()) != 1 || e.Reclaim("", 1) == 0 {
			t.Fatalf("%d attempts before the reclaim", len(seen.get()))
		}
		time.Sleep(2 * deliveryWindow)
		e.Close()
		server.Close()
		mu.Lock()
		defer mu.Unlock()
		if len(bodies) != 1 {
			t.Fatalf("%d bodies delivered", len(bodies))
		}
		lines := bytes.Split(bytes.TrimSpace(gunzip(t, bodies[0])), []byte("\n"))
		var record map[string]any
		if len(lines) != 1 || json.Unmarshal(lines[0], &record) != nil || record["request_id"] != "second" {
			t.Fatalf("the retry sent %q", lines)
		}
		if d := e.Diagnostics(); d.Delivered != 1 || d.Dropped != 1 || d.Failed != 0 || d.Retried != 1 || d.ReservedBytes != 0 {
			t.Fatalf("diagnostics %+v", d)
		}
	})
}

// An attempt that reclaim cuts short during its upload is no failure of the
// receiver, so the records that are left go again at once.
func TestReclaimDuringAnUploadRetriesAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var seen attempts
		uploading, reclaimed := make(chan struct{}), make(chan struct{})
		var mu sync.Mutex
		var delivered []byte
		server, options := memoryReceiver(func(w http.ResponseWriter, r *http.Request) {
			if seen.add() == 1 {
				io.ReadFull(r.Body, make([]byte, 1<<10))
				close(uploading)
				<-reclaimed
				io.Copy(io.Discard, r.Body)
				return
			}
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			delivered = body
			mu.Unlock()
		})
		config := &exportconfig.Config{Destinations: []exportconfig.Destination{{URL: "http://receiver.example/", Format: exportconfig.FormatNDJSON}}}
		e := New(context.Background(), options)
		// Both records fit one request, and neither fits the buffers of a connection.
		for _, id := range []string{"first", "second"} {
			c := e.Start(config, "organization", id, "", Trace{})
			c.Input(map[string]json.RawMessage{"input": json.RawMessage(`"` + strings.Repeat("x", batchBytes/3) + `"`)}, true)
			c.Finish(id, "success", testRecord(id))
			synctest.Wait()
		}
		<-uploading
		cut := time.Now()
		if e.Reclaim("", 1) == 0 {
			t.Fatal("nothing to reclaim")
		}
		close(reclaimed)
		time.Sleep(2 * deliveryWindow)
		e.Close()
		server.Close()
		times := seen.get()
		if len(times) != 2 || times[1].Sub(cut) >= retryDelay/2 {
			t.Fatalf("attempts at %v after the cut at %v", times, cut)
		}
		mu.Lock()
		defer mu.Unlock()
		var record map[string]any
		if lines := bytes.Split(bytes.TrimSpace(delivered), []byte("\n")); len(lines) != 1 || json.Unmarshal(lines[0], &record) != nil || record["request_id"] != "second" {
			t.Fatalf("the retry sent %d bytes", len(delivered))
		}
		if d := e.Diagnostics(); d.Delivered != 1 || d.Dropped != 1 || d.Failed != 0 || d.ReservedBytes != 0 {
			t.Fatalf("diagnostics %+v", d)
		}
	})
}

// A destination whose URL holds the day and hour gets the records of each hour
// at that hour's URL, also when they finish together.
func TestBatchesFollowTheURLOfEachHour(t *testing.T) {
	server, requests := receiver(t, nil)
	e := New(context.Background(), testOptions(16<<20))
	defer e.Close()
	config := &exportconfig.Config{Destinations: []exportconfig.Destination{{URL: server.URL + "/logs/{date}/{hour}.ndjson", Format: exportconfig.FormatNDJSON}}}
	for id, createdAt := range map[string]string{"late": "2026-11-20T10:59:59.900Z", "early": "2026-11-20T11:00:00.050Z", "also-early": "2026-11-20T11:00:00.100Z"} {
		record := testRecord(id)
		record["created_at"] = createdAt
		e.Start(config, "organization", id, "", Trace{}).Finish(id, "success", record)
	}
	await(t, func() bool { return e.Diagnostics().Delivered == 3 })
	lines := map[string]int{}
	for _, request := range requests() {
		lines[request.path] += bytes.Count(request.body, []byte("\n"))
	}
	if want := map[string]int{"/logs/2026-11-20/10.ndjson": 1, "/logs/2026-11-20/11.ndjson": 2}; fmt.Sprint(lines) != fmt.Sprint(want) {
		t.Fatalf("lines by URL %v, want %v", lines, want)
	}
}
