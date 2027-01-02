package exporter

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/processing"
	"github.com/maximhq/bifrost/transports/stogas/processing/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient/webhooktest"
)

// ledger counts what the leases of an engine hold, and the most that they held, for each organization and for the
// records that wait, which count for none.
type ledger struct {
	mu         sync.Mutex
	held, most map[string]int
}

func (l *ledger) lease(organization string) Lease {
	return &ledgerLease{ledger: l, organization: organization}
}

type ledgerLease struct {
	*ledger
	organization string
	bytes        int
	released     bool
}

func (l *ledgerLease) Add(bytes int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.add(bytes)
}

func (l *ledgerLease) add(bytes int) {
	if l.bytes += bytes; l.released || l.bytes < 0 {
		panic(fmt.Sprintf("%d bytes counted for %q, released %t", l.bytes, l.organization, l.released))
	}
	l.held[l.organization] += bytes
	l.most[l.organization] = max(l.most[l.organization], l.held[l.organization])
	if l.held[l.organization] == 0 {
		delete(l.held, l.organization)
	}
}

func (l *ledgerLease) Release() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.add(-l.bytes)
	l.released = true
}

// counted returns options whose leases count in the ledger.
func (o Options) counted() (Options, *ledger) {
	l := &ledger{held: map[string]int{}, most: map[string]int{}}
	o.NewLease = l.lease
	return o, l
}

// testOptions are those of an engine with room for everything.
func testOptions() Options {
	options, _ := Options{Receivers: webhookclient.Options{Local: true}, Room: 1 << 30}.counted()
	options.through(webhooktest.Gateway{})
	return options
}

// through has all calls take their share of one gateway.
func (o *Options) through(gateway webhookclient.Gateway) {
	o.Receivers.Gateway, o.Trials = gateway, gateway
}

// batched counts the entries of the batches that wait, for their time or for more records.
func batched(e *Engine) (entries int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, q := range e.queues {
		for _, b := range q.waiting {
			entries += len(b.entries)
		}
		for b := range q.paused {
			entries += len(b.entries)
		}
	}
	return entries
}

func testRecord(id string) map[string]any {
	return map[string]any{"request_id": id, "billed_cost_usd": "0.001", "meters": map[string]any{}}
}
func testMetadata() json.RawMessage {
	return json.RawMessage(`{"billed_cost_usd":"0.001","meters":{}}`)
}
func testConfig(url string) *exportconfig.Config {
	return &exportconfig.Config{Destinations: []exportconfig.Destination{{URL: url}}}
}
func await(t *testing.T, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition timed out")
}

func TestFullJSONDeliveryAndDetachedOwnership(t *testing.T) {
	for _, streaming := range []bool{false, true} {
		t.Run(fmt.Sprint(streaming), func(t *testing.T) {
			received := make(chan map[string]json.RawMessage, 2)
			receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" || r.URL.Path != "/webhook" || r.Header.Get("Authorization") != "Bearer destination-secret" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Idempotency-Key") != "record" {
					t.Error("wrong method/path/headers")
				}
				raw, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
				}
				if strings.Contains(string(raw), "destination-secret") {
					t.Error("delivery credential in payload")
				}
				var record map[string]json.RawMessage
				if err := json.Unmarshal(raw, &record); err != nil {
					t.Error(err)
				}
				received <- record
				w.WriteHeader(http.StatusAccepted)
				io.WriteString(w, "accepted")
			}))
			defer receiver.Close()
			e := New(context.Background(), testOptions())
			defer e.Close()
			config := testConfig(receiver.URL + "/webhook")
			config.Destinations[0].Headers = map[string]string{"Authorization": "Bearer destination-secret"}
			config.Destinations = append(config.Destinations, config.Destinations[0])
			c := e.Start(config, "organization", "id", "", Trace{})
			config.Destinations[0].Headers["Authorization"] = "changed"
			message, _ := json.Marshal(strings.Repeat("large prompt 世界 ", 65536))
			body := map[string]json.RawMessage{"input": message, "temperature": json.RawMessage(`0.25`), "tools": json.RawMessage(`[{"type":"custom","name":"freeform"}]`)}
			c.Input(body, true)
			expectedInput, _ := json.Marshal(body)
			clear(message)
			c.Redacted(Redaction{Format: redaction.ReplyResponses})
			const response = `{"output":[{"type":"custom_tool_call","input":"123","name":"freeform"},{"type":"reasoning","summary":[],"encrypted_content":"opaque"}],"usage":{"output_tokens":0}}`
			replies, capture := []string{`{"output":[]}`, response}, c.Response
			if streaming {
				replies, capture = []string{`{"type":"response.output_item.added","output_index":0,"item":{"type":"reasoning","encrypted_content":"opaque"}}`, `{"type":"response.completed","response":` + response + `}`}, c.Event
			}
			for _, reply := range replies {
				raw := []byte(reply)
				capture(raw)
				clear(raw)
			}
			// The response carried a receipt, whose signed metadata the record goes with.
			c.Metadata(testMetadata())
			c.Finish("record", "success", testRecord("record"))
			e.Close()
			if d := e.Diagnostics(); d.Delivered != 2 || d.ReservedBytes != 0 || d.PendingDeliveries != 0 {
				t.Fatalf("diagnostics: %+v", d)
			}
			for range 2 {
				got := <-received
				var input, want any
				json.Unmarshal(got["request"], &input)
				json.Unmarshal(expectedInput, &want)
				if !reflect.DeepEqual(input, want) {
					t.Fatal("full input changed or truncated")
				}
				if string(got["stogas"]) != string(testMetadata()) {
					t.Fatal("metadata changed")
				}
				if string(got["response"]) != response {
					t.Fatalf("full response changed: %s", got["response"])
				}
			}
		})
	}
}

// A destination without content gets the request record and metadata, and
// a capture copies content only while some destination sends it.
func TestDestinationsWithoutContent(t *testing.T) {
	var mu sync.Mutex
	received := map[string]map[string]json.RawMessage{}
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var record map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&record); err != nil {
			t.Error(err)
		}
		mu.Lock()
		received[r.URL.Path] = record
		mu.Unlock()
	}))
	defer receiver.Close()
	off := exportconfig.Content{}
	withoutContent := exportconfig.Destination{URL: receiver.URL + "/metadata", Content: &off}
	checkMetadataOnly := func() {
		t.Helper()
		got := received["/metadata"]
		keys := make([]string, 0, len(got))
		for key := range got {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		// Without a receipt the record stands alone: metadata would only repeat it.
		if !slices.Equal(keys, []string{"billed_cost_usd", "meters", "request_id"}) {
			t.Fatalf("record without content = %s", got)
		}
	}
	for _, streaming := range []bool{false, true} {
		clear(received)
		e := New(context.Background(), testOptions())
		c := e.Start(&exportconfig.Config{Destinations: []exportconfig.Destination{{URL: receiver.URL + "/content"}, withoutContent}}, "organization", "id", "", Trace{})
		c.Input(map[string]json.RawMessage{"input": json.RawMessage(`"prompt"`)}, true)
		output := `{"error":{"message":"No"}}`
		if streaming {
			c.Event([]byte(output))
		} else {
			c.Response([]byte(output))
		}
		c.Finish("record", "success", testRecord("record"))
		e.Close()
		if e.Diagnostics().Delivered != 2 {
			t.Fatalf("diagnostics = %+v", e.Diagnostics())
		}
		full := received["/content"]
		if string(full["request"]) != `{"input":"prompt"}` || string(full["response"]) != output {
			t.Fatalf("record with content = %s", full)
		}
		checkMetadataOnly()
	}
	clear(received)
	e := New(context.Background(), testOptions())
	c := e.Start(&exportconfig.Config{Destinations: []exportconfig.Destination{withoutContent}}, "organization", "id", "", Trace{})
	reserved := e.Diagnostics().ReservedBytes
	c.Input(map[string]json.RawMessage{"input": json.RawMessage(`"` + strings.Repeat("prompt ", 4096) + `"`)}, true)
	c.Response([]byte(`{"output":"answer"}`))
	if c.Active() || e.Diagnostics().ReservedBytes != reserved {
		t.Fatalf("capture without content destinations copied content: %+v", e.Diagnostics())
	}
	c.Finish("record", "success", testRecord("record"))
	e.Close()
	checkMetadataOnly()
}

// Receivers of several organizations can share a host, so each destination
// has its own bound on attempts at once, and a slow receiver delays only its
// own records.
func TestSlowReceiverDoesNotDelayOtherDestinations(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		if r.Header.Get("Authorization") != "Bearer slow" {
			return
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer server.Close()
	e := New(context.Background(), testOptions())
	defer e.Close()
	defer close(release)
	slow := &exportconfig.Config{Destinations: []exportconfig.Destination{{URL: server.URL, Headers: map[string]string{"Authorization": "Bearer slow"}}}}
	fast := &exportconfig.Config{Destinations: []exportconfig.Destination{{URL: server.URL, Headers: map[string]string{"Authorization": "Bearer fast"}}}}
	for i := range 4 * destinationAttempts {
		e.Start(slow, "organization", "id", "", Trace{}).Finish(fmt.Sprint("slow", i), "success", testRecord("slow"))
	}
	for i := range 20 {
		e.Start(fast, "organization", "id", "", Trace{}).Finish(fmt.Sprint("fast", i), "success", testRecord("fast"))
	}
	// Wait for the exporter's own counts: the receiver sees a request before its response is
	// recorded, and a delivery counts as delivered before it stops being pending.
	await(t, func() bool {
		d := e.Diagnostics()
		return d.Delivered == 20 && d.PendingDeliveries == 4*destinationAttempts
	})
}

func TestConcurrentDeliveryAndShutdownRelease(t *testing.T) {
	release := make(chan struct{})
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer receiver.Close()
	defer close(release)
	e := New(context.Background(), testOptions())
	config := testConfig(receiver.URL)
	var workers sync.WaitGroup
	for w := range 6 {
		workers.Add(1)
		go func(w int) {
			defer workers.Done()
			for i := range 120 {
				e.Start(config, "organization", "id", "", Trace{}).Finish(fmt.Sprint(w, i), "success", testRecord(fmt.Sprint(w, i)))
			}
		}(w)
	}
	workers.Wait()
	e.cancel()
	for range 3 {
		workers.Go(e.Close)
	}
	workers.Wait()
	if d := e.Diagnostics(); d.PendingDeliveries != 0 || d.ReservedBytes != 0 || d.Failed != 720 || e.Start(config, "organization", "id", "", Trace{}).Active() {
		t.Fatalf("shutdown leak: %+v", d)
	}
}

// securedReceiver serves over TLS, and returns the options of an engine that trusts it.
func securedReceiver(t *testing.T, handler http.HandlerFunc) (*httptest.Server, Options) {
	receiver := httptest.NewTLSServer(handler)
	t.Cleanup(receiver.Close)
	options := testOptions()
	options.Receivers.Roots = x509.NewCertPool()
	options.Receivers.Roots.AddCert(receiver.Certificate())
	return receiver, options
}

// What keeps a receiver from getting a record as long as it stands ends the delivery at once.
func TestLastingRefusalsGetNoRetry(t *testing.T) {
	var received atomic.Int32
	receiver, trusts := securedReceiver(t, func(w http.ResponseWriter, r *http.Request) { received.Add(1) })
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { received.Add(1) }))
	defer plain.Close()
	hosted := testOptions()
	hosted.Receivers.Local = false
	inside := testOptions()
	inside.through(webhooktest.Gateway{Connect: func(context.Context, string) (net.Conn, error) {
		return nil, fmt.Errorf("%w: localhost", webhookclient.ErrAddress)
	}})
	for name, tc := range map[string]struct {
		options Options
		url     string
		reason  string
	}{
		"a certificate of an unknown authority": {testOptions(), receiver.URL, "certificate"},
		"a certificate for another name":        {trusts, strings.Replace(receiver.URL, "127.0.0.1", "localhost", 1), "certificate"},
		"no TLS":                                {trusts, strings.Replace(plain.URL, "http://", "https://", 1), "tls"},
		"plain HTTP outside local development":  {hosted, plain.URL, "address"},
		"an address inside the network":         {inside, plain.URL, "address"},
	} {
		reported := reportsOf(&tc.options)
		e := New(context.Background(), tc.options)
		e.Start(testConfig(tc.url), "organization", "id", "", Trace{}).Finish("id", "success", testRecord("id"))
		await(t, func() bool { return e.Diagnostics().PendingDeliveries == 0 })
		e.Close()
		if d := e.Diagnostics(); d.Failed != 1 || d.Delivered != 0 || d.Retried != 0 {
			t.Errorf("%s: %+v", name, d)
		}
		if got := reported.failures(); len(got) != 1 || got[0].Reason != tc.reason {
			t.Errorf("%s: reported %+v", name, got)
		}
	}
	if received.Load() != 0 {
		t.Errorf("%d records arrived", received.Load())
	}
}

// A receiver can reject the credentials before it has read a large record. That is its answer, whatever became of
// the upload.
func TestAnAnswerBeforeTheEndOfTheUploadCounts(t *testing.T) {
	receiver, options := securedReceiver(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	reported := reportsOf(&options)
	e := New(context.Background(), options)
	const records = 32
	for i := range records {
		c := e.Start(testConfig(receiver.URL), "organization", "id", "", Trace{})
		c.Input(map[string]json.RawMessage{"input": json.RawMessage(`"` + strings.Repeat("x", 2<<20) + `"`)}, true)
		c.Finish(fmt.Sprint(i), "success", testRecord(fmt.Sprint(i)))
	}
	await(t, func() bool { return e.Diagnostics().PendingDeliveries == 0 })
	e.Close()
	if got := reported.failures(); len(got) == 0 || slices.ContainsFunc(got, func(f Failure) bool { return f.Status != http.StatusUnauthorized }) {
		t.Errorf("reported %+v", got)
	}
	if d := e.Diagnostics(); d.Failed != records || d.Retried != 0 || d.ReservedBytes != 0 {
		t.Errorf("diagnostics %+v", d)
	}
}

// Receivers are customer controlled. Their responses must not hold memory,
// stretch an attempt past its timeout, or follow requests elsewhere.
func TestHostileReceiverResponsesStayBounded(t *testing.T) {
	for _, tc := range []struct {
		name      string
		respond   func(http.ResponseWriter, *http.Request)
		attempts  [2]int
		took      time.Duration
		delivered bool
	}{
		{name: "endless body", attempts: [2]int{1, 1}, delivered: true, respond: func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			for range 1 << 12 {
				if _, err := w.Write(make([]byte, 1<<10)); err != nil {
					return
				}
			}
		}},
		// A body that never ends holds the attempt no longer than an answer may take.
		{name: "stalled body", attempts: [2]int{1, 1}, took: attemptTimeout, delivered: true, respond: func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}},
		// Headers that the gateway will not read are a failure without an answer.
		{name: "oversized headers", attempts: [2]int{10, 23}, respond: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Large", strings.Repeat("x", 2*webhookclient.AnswerLimit))
			w.WriteHeader(http.StatusOK)
		}},
		// A wait longer than the record's lifetime ends it, as one past the lifetime does,
		// and never wraps around to retry at once.
		{name: "overflowing Retry-After", attempts: [2]int{1, 1}, respond: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "99999999999999999999")
			w.WriteHeader(http.StatusServiceUnavailable)
		}},
		{name: "Retry-After past lifetime", attempts: [2]int{1, 1}, respond: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", time.Now().Add(time.Hour).UTC().Format(http.TimeFormat))
			w.WriteHeader(http.StatusTooManyRequests)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var attempts atomic.Int32
				server, options := memoryReceiver(func(w http.ResponseWriter, r *http.Request) {
					io.Copy(io.Discard, r.Body)
					attempts.Add(1)
					tc.respond(w, r)
				})
				e := New(context.Background(), options)
				start := time.Now()
				e.Start(testConfig("http://receiver.example/"), "organization", "id", "", Trace{}).Finish("id", "success", testRecord("id"))
				for e.Diagnostics().PendingDeliveries != 0 {
					time.Sleep(10 * time.Millisecond)
					// A delivery that ends at this very moment ends first.
					synctest.Wait()
				}
				took := time.Since(start)
				e.Close()
				server.Close()
				if d := e.Diagnostics(); attempts.Load() < int32(tc.attempts[0]) || attempts.Load() > int32(tc.attempts[1]) || (d.Delivered == 1) != tc.delivered || d.ReservedBytes != 0 {
					t.Fatalf("attempts %d, diagnostics %+v", attempts.Load(), d)
				}
				if took > deliveryWindow || tc.took != 0 && (took < tc.took || took > tc.took+time.Second) {
					t.Fatalf("the delivery took %v", took)
				}
			})
		})
	}
}

// A held export takes a place among the records that wait, for its destinations and response alone. It sends
// what its capture would have sent, or nothing once the exporter has closed.
func TestHeldExportKeepsOnlyWhatItSendsLater(t *testing.T) {
	received := make(chan map[string]json.RawMessage, 1)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Idempotency-Key") != "first-repeat" || r.Header.Get("Authorization") != "Bearer receiver" {
			t.Error("wrong headers")
		}
		var record map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&record); err != nil {
			t.Error(err)
		}
		received <- record
	}))
	defer receiver.Close()
	config := testConfig(receiver.URL)
	config.Destinations[0].Headers = map[string]string{"Authorization": "Bearer receiver"}
	response := []byte(`{"error":{"message":"Add credit to continue.","type":"insufficient_balance","code":"insufficient_balance","param":null}}`)
	kept := int64(recordBytes + deliveryBytes + len(response) + len(receiver.URL) + len("Authorization") + len("Bearer receiver"))
	hold := func(e *Engine) *Held {
		t.Helper()
		c := e.Start(config, "organization", "id", "", Trace{})
		c.Response(response)
		held := c.Hold()
		if held == nil || c.Active() {
			t.Fatal("holding must end the capture and keep its export")
		}
		if d := e.Diagnostics(); d.ReservedBytes != kept || d.WaitingBytes != kept {
			t.Fatalf("a held export takes %+v, want %d", d, kept)
		}
		return held
	}

	options, held := testOptions().counted()
	e := New(context.Background(), options)
	defer e.Close()
	hold(e).Finish("first-repeat", "success", map[string]any{"request_id": "first-repeat", "request_count": 6})
	record := <-received
	if string(record["request_count"]) != "6" || string(record["request"]) != "null" || string(record["response"]) != string(response) || record["stogas"] != nil {
		t.Fatalf("held record: %s", record)
	}
	await(t, func() bool { d := e.Diagnostics(); return d.Delivered == 1 && d.ReservedBytes == 0 })
	discarded := hold(e)
	discarded.Discard()
	discarded.Discard()
	discarded.Finish("first-repeat", "success", testRecord("first-repeat"))
	if d := e.Diagnostics(); d.ReservedBytes != 0 || d.WaitingBytes != 0 || d.PendingDeliveries != 0 || len(held.held) != 0 {
		t.Fatalf("a discarded export kept memory: %+v, %v", d, held.held)
	}
	if e.Start(&exportconfig.Config{}, "organization", "id", "", Trace{}).Hold() != nil {
		t.Fatal("a capture without destinations holds nothing")
	}

	closed := New(context.Background(), testOptions())
	late := hold(closed)
	closed.Close()
	late.Finish("first-repeat", "success", testRecord("first-repeat"))
	if d := closed.Diagnostics(); d.Failed != 1 || d.ReservedBytes != 0 {
		t.Fatalf("closed exporter: %+v", d)
	}

	// Without room there is nothing to hold, and the export counts as dropped.
	options = testOptions()
	options.Room = int(4*kept - 1)
	full := New(context.Background(), options)
	defer full.Close()
	c := full.Start(config, "organization", "id", "", Trace{})
	c.Response(response)
	if c.Hold() != nil || c.Active() {
		t.Fatal("an export without room is held")
	}
	if d := full.Diagnostics(); d.Dropped != 1 || d.ReservedBytes != 0 {
		t.Fatalf("an export without room: %+v", d)
	}
}

// requestAt finds a request ID whose sample position is inside [low, high).
func requestAt(t *testing.T, low, high float64) string {
	t.Helper()
	for i := range 100_000 {
		id := fmt.Sprintf("01a14a2c-7ee1-7ad7-bbf6-%012x", i)
		if position := exportconfig.Position(id); position >= low && position < high {
			return id
		}
	}
	t.Fatalf("no request ID between %v and %v", low, high)
	return ""
}

// Each destination gets the records that its sample chooses for the way the
// request ended: all of them, a share, some outcomes, or a share per outcome.
// Its content chooses in the same way which of them carry bodies.
func TestSampleChoosesRecordsByRequestAndOutcome(t *testing.T) {
	var mu sync.Mutex
	received := map[string]map[string]bool{}
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var record map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&record); err != nil {
			t.Error(err)
		}
		_, content := record["request"]
		key := r.Header.Get("Idempotency-Key")
		want := r.URL.Path != "/mixed"
		if r.URL.Path == "/failure-bodies" {
			// The ID ends in the request's number, which sets its outcome below.
			number, err := strconv.ParseInt(key[len(key)-12:], 16, 64)
			if err != nil {
				t.Error(err)
			}
			outcome := exportconfig.Outcomes[number%int64(len(exportconfig.Outcomes))]
			want = outcome == "failed" || outcome == "rejected"
		}
		if content != want {
			t.Errorf("%s got content for %s: %v", r.URL.Path, key, content)
		}
		mu.Lock()
		defer mu.Unlock()
		if received[r.URL.Path] == nil {
			received[r.URL.Path] = map[string]bool{}
		}
		if received[r.URL.Path][key] {
			t.Errorf("%s got %s twice", r.URL.Path, key)
		}
		received[r.URL.Path][key] = true
	}))
	defer receiver.Close()
	off := exportconfig.Content{}
	samples := map[string]*exportconfig.Sample{
		"/every":    nil,
		"/tenth":    {0.1, 0.1, 0.1, 0.1, 0.1},
		"/failures": {0, 1, 0, 1, 0},
		"/mixed":    {0.2, 1, 0, 0, 0.5},
		// Every record, with bodies for failures and rejections only.
		"/failure-bodies": nil,
	}
	config := &exportconfig.Config{}
	for path, sample := range samples {
		d := exportconfig.Destination{URL: receiver.URL + path, Sample: sample}
		switch path {
		case "/mixed":
			d.Content = &off
		case "/failure-bodies":
			d.Content = &exportconfig.Content{0, 1, 0, 1, 0}
		}
		config.Destinations = append(config.Destinations, d)
	}
	e := New(context.Background(), testOptions())
	want := map[string]map[string]bool{}
	deliveries := 0
	for i := range 240 {
		outcome := exportconfig.Outcomes[i%len(exportconfig.Outcomes)]
		id := fmt.Sprintf("01a14a2c-7ee1-7ad7-bbf6-%012x", i)
		position := exportconfig.Position(id)
		for _, d := range config.Destinations {
			path := strings.TrimPrefix(d.URL, receiver.URL)
			if want[path] == nil {
				want[path] = map[string]bool{}
			}
			if position < d.Rate(outcome) {
				want[path][id], deliveries = true, deliveries+1
			}
		}
		c := e.Start(config, "organization", id, "", Trace{})
		c.Input(map[string]json.RawMessage{"input": json.RawMessage(`"prompt"`)}, true)
		c.Response([]byte(`{"output":"answer"}`))
		if !c.Due(outcome) {
			t.Fatalf("%s %s: the record is due, because one destination gets every record", id, outcome)
		}
		c.Finish(id, outcome, testRecord(id))
	}
	e.Close()
	if !reflect.DeepEqual(received, want) {
		for path := range samples {
			t.Errorf("%s got %d records, want %d", path, len(received[path]), len(want[path]))
		}
		t.FailNow()
	}
	if len(want["/tenth"]) == 0 || len(want["/tenth"]) == 240 || len(want["/failures"]) != 96 || len(want["/every"]) != 240 {
		t.Fatalf("the test's requests do not exercise the samples: %d, %d, %d", len(want["/tenth"]), len(want["/failures"]), len(want["/every"]))
	}
	if d := e.Diagnostics(); d.Delivered != uint64(deliveries) || d.Failed != 0 || d.Dropped != 0 || d.ReservedBytes != 0 || d.PendingDeliveries != 0 {
		t.Fatalf("diagnostics = %+v, want %d deliveries and nothing else", d, deliveries)
	}
}

// A destination that samples by session gets every request of a session, or none of them, for
// each outcome's rate, and decides each request when it arrives. A request without a session is
// sampled alone. One receiver that is sampled both ways gets each record once, with bodies when
// either way sends them.
func TestSampleBySessionKeepsSessionsWhole(t *testing.T) {
	type got struct{ content bool }
	var mu sync.Mutex
	received := map[string]map[string]got{}
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var record map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&record); err != nil {
			t.Error(err)
		}
		_, content := record["request"]
		key := r.Header.Get("Idempotency-Key")
		mu.Lock()
		defer mu.Unlock()
		if received[r.URL.Path] == nil {
			received[r.URL.Path] = map[string]got{}
		}
		if _, twice := received[r.URL.Path][key]; twice {
			t.Errorf("%s got %s twice", r.URL.Path, key)
		}
		received[r.URL.Path][key] = got{content}
	}))
	defer receiver.Close()
	off := exportconfig.Content{}
	// Three sessions in ten, and every failure.
	sessions := exportconfig.Destination{URL: receiver.URL + "/sessions", Sample: &exportconfig.Sample{0.3, 1, 0.3, 0.3, 0.3}, SampleBy: exportconfig.SampleBySession}
	// One receiver, sampled by request without bodies and by session with them.
	fifth := exportconfig.Sample{0.2, 0.2, 0.2, 0.2, 0.2}
	bothByRequest := exportconfig.Destination{URL: receiver.URL + "/both", Sample: &fifth, Content: &off}
	bothBySession := exportconfig.Destination{URL: receiver.URL + "/both", Sample: &fifth, SampleBy: exportconfig.SampleBySession}
	config := exportconfig.Combine(
		&exportconfig.Config{Destinations: []exportconfig.Destination{sessions, bothByRequest}},
		&exportconfig.Config{Destinations: []exportconfig.Destination{bothBySession}},
	)
	if len(config.Destinations) != 3 {
		t.Fatalf("combined = %+v", config)
	}
	e := New(context.Background(), testOptions())
	want := map[string]map[string]got{"/sessions": {}, "/both": {}}
	whole, absent, alone := 0, 0, 0
	// Sessions 0 to 39 send twelve requests each; the last sixty requests name no session.
	for i := range 40*12 + 60 {
		id := fmt.Sprintf("01a14a2c-7ee1-7ad7-bbf6-%012x", i)
		session, outcome := "", "success"
		if i < 40*12 {
			session = fmt.Sprintf("session-%d", i/12)
			if i%12 == 5 {
				outcome = "failed"
			}
		}
		position, sessionPosition := exportconfig.Position(id), exportconfig.Position(id)
		if session != "" {
			sessionPosition = exportconfig.Position(session)
		}
		due := false
		if sessionPosition < sessions.Rate(outcome) {
			want["/sessions"][id], due = got{true}, true
		}
		if position < 0.2 || sessionPosition < 0.2 {
			want["/both"][id], due = got{sessionPosition < 0.2}, true
		}
		switch {
		case session == "":
			if sessionPosition < 0.3 {
				alone++
			}
		case i%12 == 0 && sessionPosition < 0.3:
			whole++
		case i%12 == 0:
			absent++
		}
		c := e.Start(config, "organization", id, session, Trace{})
		if c.Due(outcome) != due {
			t.Fatalf("%s in %q: due = %v, want %v", id, session, c.Due(outcome), due)
		}
		c.Input(map[string]json.RawMessage{"input": json.RawMessage(`"prompt"`)}, true)
		c.Response([]byte(`{"output":"answer"}`))
		c.Finish(id, outcome, testRecord(id))
	}
	e.Close()
	if !reflect.DeepEqual(received, want) {
		for path := range want {
			t.Errorf("%s got %d records, want %d", path, len(received[path]), len(want[path]))
		}
		t.FailNow()
	}
	// The whole sessions have all twelve requests and the others only their failure.
	if whole == 0 || absent == 0 || alone == 0 || alone == 60 || len(want["/sessions"]) != whole*12+absent+alone {
		t.Fatalf("the test's requests do not exercise the sample: %d whole and %d other sessions, %d of 60 single requests, %d records", whole, absent, alone, len(want["/sessions"]))
	}
	bodies, bare := 0, 0
	for _, record := range want["/both"] {
		if record.content {
			bodies++
		} else {
			bare++
		}
	}
	if bodies == 0 || bare == 0 {
		t.Fatalf("the shared receiver got %d records with bodies and %d without", bodies, bare)
	}
	deliveries := uint64(len(want["/sessions"]) + len(want["/both"]))
	if d := e.Diagnostics(); d.Delivered != deliveries || d.Failed != 0 || d.Dropped != 0 || d.ReservedBytes != 0 || d.PendingDeliveries != 0 {
		t.Fatalf("diagnostics = %+v, want %d deliveries and nothing else", d, deliveries)
	}
}

// A request whose position no destination's sample reaches has no capture, so
// it copies nothing and its record says nothing of export. A capture that
// started ends without a record when the request's outcome is not one that a
// destination gets, and counts as neither a failure nor a drop.
func TestRecordsThatNoDestinationGetsCostNothing(t *testing.T) {
	var received atomic.Int32
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { received.Add(1) }))
	defer receiver.Close()
	e := New(context.Background(), testOptions())
	defer e.Close()
	off := exportconfig.Content{}
	inside, outside := requestAt(t, 0, 0.1), requestAt(t, 0.3, 1)
	tenth := &exportconfig.Config{Destinations: []exportconfig.Destination{{URL: receiver.URL, Sample: &exportconfig.Sample{0.1, 0.1, 0.1, 0.1, 0.1}}}}

	c := e.Start(tenth, "organization", outside, "", Trace{})
	if c != nil || c.Active() || c.Timed(&processing.Clock{}) != nil || c.Hold() != nil || e.Diagnostics().ReservedBytes != 0 {
		t.Fatalf("a request outside every sample started a capture: %+v", e.Diagnostics())
	}
	for _, outcome := range exportconfig.Outcomes {
		if c.Due(outcome) {
			t.Fatalf("a request outside every sample is due a %s record", outcome)
		}
	}
	// The calls of a request's whole life are safe without a capture.
	c.Input(map[string]json.RawMessage{"input": json.RawMessage(`"prompt"`)}, true)
	c.Event([]byte(`{}`))
	c.Finish(outside, "success", testRecord(outside))
	c.Discard()

	// The highest rate of any outcome decides whether the request starts a capture.
	successes := &exportconfig.Config{Destinations: []exportconfig.Destination{{URL: receiver.URL, Sample: &exportconfig.Sample{0.3, 0, 0, 0, 0}}}}
	if e.Start(successes, "organization", outside, "", Trace{}) != nil {
		t.Fatal("a request outside the highest rate started a capture")
	}
	c = e.Start(successes, "organization", inside, "", Trace{})
	c.Input(map[string]json.RawMessage{"input": json.RawMessage(`"prompt"`)}, true)
	c.Response([]byte(`{"error":{}}`))
	if !c.Active() || !c.Due("success") || c.Due("failed") || c.Due("rejected") || c.Due("cancelled") || c.Due("unknown") || c.Due("") {
		t.Fatal("the capture is due only the outcome that its destination gets")
	}
	c.Finish(inside, "failed", testRecord(inside))
	if d := e.Diagnostics(); d.ReservedBytes != 0 || d.PendingDeliveries != 0 || d.Failed != 0 || d.Dropped != 0 || c.Active() {
		t.Fatalf("an outcome that no destination gets left something behind: %+v", d)
	}

	// Content is copied only for a destination that can get it. Here the one that sends
	// content samples a tenth, and the request is outside it.
	mixed := &exportconfig.Config{Destinations: []exportconfig.Destination{
		{URL: receiver.URL + "/content", Sample: &exportconfig.Sample{0.1, 0.1, 0.1, 0.1, 0.1}},
		{URL: receiver.URL + "/metadata", Content: &off},
	}}
	c = e.Start(mixed, "organization", outside, "", Trace{})
	reserved := e.Diagnostics().ReservedBytes
	c.Input(map[string]json.RawMessage{"input": json.RawMessage(`"` + strings.Repeat("prompt ", 4096) + `"`)}, true)
	if c == nil || c.Active() || e.Diagnostics().ReservedBytes != reserved || reserved >= 4096 {
		t.Fatalf("a request outside the content destination's sample copied content: %+v", e.Diagnostics())
	}
	c.Finish(outside, "success", testRecord(outside))
	if both := e.Start(mixed, "organization", inside, "", Trace{}); !both.Active() {
		t.Fatal("a request inside the content destination's sample copies content")
	} else {
		both.Finish(inside, "success", testRecord(inside))
	}
	await(t, func() bool { return e.Diagnostics().PendingDeliveries == 0 })
	if d := e.Diagnostics(); received.Load() != 3 || d.Delivered != 3 || d.ReservedBytes != 0 || d.Failed != 0 {
		t.Fatalf("diagnostics = %+v, received %d", d, received.Load())
	}

	// A capture of an exporter that has closed still says whether its record was due, so that the
	// request record marks only records that a destination should hold.
	closed := New(context.Background(), testOptions())
	closed.Close()
	failures := &exportconfig.Config{Destinations: []exportconfig.Destination{
		{URL: receiver.URL, Sample: &exportconfig.Sample{0, 1, 0, 1, 0}},
		{URL: receiver.URL + "/tenth", Sample: &exportconfig.Sample{0.1, 0.1, 0.1, 0.1, 0.1}},
	}}
	c = closed.Start(failures, "organization", outside, "", Trace{})
	if c == nil || c.held() || !c.Due("failed") || !c.Due("rejected") || c.Due("success") {
		t.Fatalf("late capture = %+v", c)
	}
	// The calls of a request's whole life are safe, and only the destination that the request reaches fails.
	clock := &processing.Clock{}
	c.Timed(clock).Input(map[string]json.RawMessage{"model": json.RawMessage(`"model"`)}, false)
	c.Finish(outside, "failed", testRecord(outside))
	if d := closed.Diagnostics(); d.Failed != 1 || d.ReservedBytes != 0 || clock.Took(processing.Export) != 0 {
		t.Fatalf("diagnostics = %+v after %v", d, clock.Took(processing.Export))
	}
}

// A rejection's export waits for the record that holds it, and leaves only for
// the destinations that get rejections.
func TestHeldExportFollowsTheSample(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path+" "+r.Header.Get("Idempotency-Key"))
		mu.Unlock()
	}))
	defer receiver.Close()
	inside, outside := requestAt(t, 0, 0.5), requestAt(t, 0.5, 1)
	config := &exportconfig.Config{Destinations: []exportconfig.Destination{
		{URL: receiver.URL + "/successes", Sample: &exportconfig.Sample{1, 0, 0, 0, 0}},
		{URL: receiver.URL + "/rejections", Sample: &exportconfig.Sample{0, 0, 0, 0.5, 0}},
	}}
	e := New(context.Background(), testOptions())
	for _, id := range []string{inside, outside} {
		c := e.Start(config, "organization", id, "", Trace{})
		c.Response([]byte(`{"error":{}}`))
		held := c.Hold()
		if held == nil {
			t.Fatal("the capture holds its export")
		}
		held.Finish(id, "rejected", testRecord(id))
		held.Finish(id, "rejected", testRecord(id))
	}
	e.Close()
	if d := e.Diagnostics(); !slices.Equal(paths, []string{"/rejections " + inside}) || d.Delivered != 1 || d.Failed != 0 || d.Dropped != 0 || d.ReservedBytes != 0 {
		t.Fatalf("deliveries = %v, diagnostics = %+v", paths, d)
	}
}

// TestCapturedInputReadsAsTheClientWroteIt exports a request with a tool and with blocks that nobody knows. A block is
// what the client wrote. Of the tool the export has the type and the name, because the rest can hold a credential.
func TestCapturedInputReadsAsTheClientWroteIt(t *testing.T) {
	e := New(context.Background(), testOptions())
	defer e.Close()
	c := e.Start(testConfig("https://example.com/webhook"), "organization", "id", "", Trace{})
	defer c.Discard()
	c.Input(map[string]json.RawMessage{
		"input": json.RawMessage(`[{"role":"user","content":[{"type":"as_written","as_written":{"type":"search_result","source":"s","rank":[2,1]}},{"type":"input_text","text":"hi"}]},` +
			`{"type":"function_call_output","call_id":"call_1","output":[{"type":"as_written","as_written":{"type":"browser_state","tabs":[]}}]},{"type":"clock_call","at":1}]`),
		"tools": json.RawMessage(`[{"type":"as_written","name":"oracle","as_written":{"type":"oracle_1","name":"oracle","key":"secret"}}]`),
	}, true)
	want := `{"input":[{"role":"user","content":[{"type":"search_result","source":"s","rank":[2,1]},{"type":"input_text","text":"hi"}]},` +
		`{"type":"function_call_output","call_id":"call_1","output":[{"type":"browser_state","tabs":[]}]},{"type":"clock_call","at":1}],` +
		`"tools":[{"type":"oracle_1","name":"oracle"}]}`
	var captured, wanted any
	if err := errors.Join(json.Unmarshal(c.request, &captured), json.Unmarshal([]byte(want), &wanted)); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(captured, wanted) {
		t.Fatalf("the export has %s, want %s", c.request, want)
	}
}

// A remote MCP tool's credentials reach the provider but never an export, including a token
// in the server URL's user information, path or query.
func TestCapturedInputOmitsToolCredentials(t *testing.T) {
	e := New(context.Background(), testOptions())
	defer e.Close()
	c := e.Start(testConfig("https://example.com/webhook"), "organization", "id", "", Trace{})
	defer c.Discard()
	tools := json.RawMessage(`[{"type":"mcp","server_label":"wiki","server_url":"https://user:pass@mcp.example.com:8443/s/path-secret/mcp?api_key=query-secret#x","authorization":"token-secret","headers":{"X-Api-Key":"header-secret"}},{"type":"mcp","server_label":"odd","server_url":"not a url"},{"type":"function","name":"lookup"}]`)
	body := map[string]json.RawMessage{"input": json.RawMessage(`"hi"`), "tools": tools}
	c.Input(body, true)
	if string(body["tools"]) != string(tools) {
		t.Fatal("capture changed the request that the provider receives")
	}
	var captured struct {
		Tools []map[string]any `json:"tools"`
	}
	if err := json.Unmarshal(c.request, &captured); err != nil {
		t.Fatal(err)
	}
	want := []map[string]any{
		{"type": "mcp", "server_label": "wiki", "server_url": "https://mcp.example.com:8443", "authorization": "[omitted]", "headers": map[string]any{"X-Api-Key": "[omitted]"}},
		{"type": "mcp", "server_label": "odd", "server_url": "[omitted]"},
		{"type": "function", "name": "lookup"},
	}
	if !reflect.DeepEqual(captured.Tools, want) {
		t.Fatalf("captured tools = %#v", captured.Tools)
	}
}
