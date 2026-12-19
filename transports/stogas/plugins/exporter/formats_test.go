package exporter

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/maximhq/bifrost/transports/stogas/accesstoken"
	"github.com/maximhq/bifrost/transports/stogas/plugins/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/plugins/webhook/webhookclient"
)

// received is one request as a receiver read it. The path is decoded, and wire is the path as it
// came.
type received struct {
	method, path, query string
	host                string
	length              int64
	headers             http.Header
	body                []byte
	wire                string
}

// receiver answers each request with the status that answer gives for its
// number, from 1, and 200 without one.
func receiver(t *testing.T, answer func(attempt int) int) (*httptest.Server, func() []received) {
	t.Helper()
	var mu sync.Mutex
	var got []received
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, received{r.Method, r.URL.Path, r.URL.RawQuery, r.Host, r.ContentLength, r.Header.Clone(), body, r.URL.EscapedPath()})
		attempt := len(got)
		mu.Unlock()
		if answer != nil {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(answer(attempt))
		}
	}))
	t.Cleanup(server.Close)
	return server, func() []received {
		mu.Lock()
		defer mu.Unlock()
		return append([]received(nil), got...)
	}
}

func gunzip(t *testing.T, data []byte) []byte {
	t.Helper()
	reader, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	// One member holds the whole body, as S3 Select and Athena read one.
	reader.Multistream(false)
	plain, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if rest, _ := io.ReadAll(reader); len(rest) != 0 {
		t.Fatalf("%d bytes follow the gzip member", len(rest))
	}
	return plain
}

// lines reads a body of NDJSON: each line one JSON object, and a line break after the last.
func lines(t *testing.T, body []byte) []map[string]any {
	t.Helper()
	if len(body) == 0 || body[len(body)-1] != '\n' {
		t.Fatalf("the last line does not end: %q", body)
	}
	var records []map[string]any
	for line := range bytes.SplitSeq(body[:len(body)-1], []byte{'\n'}) {
		var record map[string]any
		if err := json.Unmarshal(line, &record); err != nil {
			t.Fatalf("line %q: %v", line, err)
		}
		records = append(records, record)
	}
	return records
}

// verifySigV4 signs the request again as its receiver would: the method, path, query, host and
// signed headers that arrived, and the hash of the body that arrived.
func verifySigV4(t *testing.T, got received, credentials aws.Credentials, service, region string) {
	t.Helper()
	authorization := got.headers.Get("Authorization")
	_, list, _ := strings.Cut(authorization, "SignedHeaders=")
	list, _, _ = strings.Cut(list, ",")
	target := "http://" + got.host + got.path
	if got.query != "" {
		target += "?" + got.query
	}
	again, err := http.NewRequest(got.method, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name := range strings.SplitSeq(list, ";") {
		switch name {
		case "host":
		case "content-length":
			again.ContentLength = got.length
		default:
			if got.headers.Get(name) == "" {
				t.Fatalf("signed header %s did not arrive", name)
			}
			again.Header[http.CanonicalHeaderKey(name)] = got.headers.Values(name)
		}
	}
	for _, name := range []string{"host", "x-amz-date", "x-amz-content-sha256", "content-type", "idempotency-key"} {
		if !strings.Contains(";"+list+";", ";"+name+";") {
			t.Fatalf("signature leaves out %s: %s", name, list)
		}
	}
	digest := sha256.Sum256(got.body)
	hash := hex.EncodeToString(digest[:])
	if got.headers.Get("X-Amz-Content-Sha256") != hash {
		t.Fatalf("the body's hash is %s, and the header says %s", hash, got.headers.Get("X-Amz-Content-Sha256"))
	}
	at, err := time.Parse("20060102T150405Z", got.headers.Get("X-Amz-Date"))
	if err != nil {
		t.Fatal(err)
	}
	// S3 signs the object's key escaped once: every byte but the unreserved ones and slashes, as its
	// documentation for Signature Version 4 says. A store reads the key from the decoded path, so the
	// path must also go out in that form, as AWS's own clients send it.
	signer := v4.NewSigner()
	if service == "s3" {
		var key strings.Builder
		for _, c := range []byte(got.path) {
			if 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || strings.IndexByte("-._~/", c) >= 0 {
				key.WriteByte(c)
			} else {
				fmt.Fprintf(&key, "%%%02X", c)
			}
		}
		if got.wire != key.String() {
			t.Fatalf("the path went out as %s, and S3 reads %s", got.wire, key.String())
		}
		again.URL.RawPath = key.String()
		signer = v4.NewSigner(func(o *v4.SignerOptions) { o.DisableURIPathEscaping = true })
	}
	if err := signer.SignHTTP(context.Background(), credentials, again, hash, service, region, at); err != nil {
		t.Fatal(err)
	}
	if again.Header.Get("Authorization") != authorization {
		t.Fatalf("signature\n got %s\nwant %s", authorization, again.Header.Get("Authorization"))
	}
}

func finish(e *Engine, config *exportconfig.Config, id string) {
	event := traceEvent()
	event.RequestID = id
	e.Start(config, id, "", Trace{Model: "gpt-5.6-sol"}).Finish(id, "success", event)
}

// A URL whose path names the record makes an object for each: a PUT that the record's day and hour
// place, signed for the store with every header and the body. A store's own error gets another
// PUT, which replaces the object.
func TestObjectStoreGetsEachRecordAsASignedObject(t *testing.T) {
	server, got := receiver(t, func(attempt int) int {
		if attempt == 1 {
			return http.StatusInternalServerError
		}
		return http.StatusOK
	})
	e := New(context.Background(), testOptions(true, 16<<20))
	defer e.Close()
	none := exportconfig.Content{}
	destination := exportconfig.Destination{
		URL:     server.URL + "/bucket/stogas/dt={date}/hour={hour}/{request_id}.json?x-id=PutObject",
		Headers: map[string]string{"x-amz-storage-class": "STANDARD_IA"},
		SigV4:   &exportconfig.SigV4{Region: "auto", AccessKeyID: "AKIAEXAMPLE", SecretAccessKey: "secret/with+signs"},
		Content: &none,
	}
	if err := destination.Validate(); err != nil {
		t.Fatal(err)
	}
	finish(e, &exportconfig.Config{Destinations: []exportconfig.Destination{destination}}, "req_a")
	await(t, func() bool { return e.Diagnostics().Delivered == 1 })
	requests := got()
	if len(requests) != 2 || e.Diagnostics().Retried != 1 {
		t.Fatalf("%d requests, %+v", len(requests), e.Diagnostics())
	}
	for _, request := range requests {
		// The record started on 2026-11-20 at 10:00:00.250 UTC.
		if request.method != http.MethodPut || request.path != "/bucket/stogas/dt=2026-11-20/hour=10/req_a.json" || request.query != "x-id=PutObject" {
			t.Fatalf("%s %s?%s", request.method, request.path, request.query)
		}
		if request.headers.Get("Content-Type") != "application/json" || request.headers.Get("X-Amz-Storage-Class") != "STANDARD_IA" || request.headers.Get("X-Amz-Security-Token") != "" {
			t.Fatalf("headers %v", request.headers)
		}
		var record map[string]any
		if err := json.Unmarshal(request.body, &record); err != nil || record["request_id"] != "req_a" {
			t.Fatalf("object %s: %v", request.body, err)
		}
		verifySigV4(t, request, aws.Credentials{AccessKeyID: "AKIAEXAMPLE", SecretAccessKey: "secret/with+signs"}, "s3", "auto")
	}
	if requests[0].headers.Get("Authorization") == "" || e.Diagnostics().ReservedBytes != 0 {
		t.Fatalf("unsigned, or memory kept: %+v", e.Diagnostics())
	}
	// A record that states no time it started still goes, under the first day there is.
	e.Start(&exportconfig.Config{Destinations: []exportconfig.Destination{destination}}, "req_b", "", Trace{}).
		Finish("req_b", "success", map[string]any{"request_id": "req_b", "created_at": 7, "organization_id": []string{"org"}})
	await(t, func() bool { return e.Diagnostics().Delivered == 2 })
	if last := got()[2]; last.path != "/bucket/stogas/dt=0001-01-01/hour=00/req_b.json" || !bytes.Contains(last.body, []byte(`"created_at":7`)) {
		t.Fatalf("%s holds %s", last.path, last.body)
	}
}

// A destination that names a role signs with the credentials that AWS gives the record's
// organization for it, and sends their session token. AWS's refusal of the role ends the record,
// and a sign-in that got no answer is tried again.
func TestRoleSignsForTheRecordsOrganization(t *testing.T) {
	server, got := receiver(t, nil)
	role := aws.Credentials{AccessKeyID: "ASIAROLE", SecretAccessKey: "role-secret", SessionToken: "session-token"}
	var failure atomic.Pointer[error]
	var asked atomic.Value
	options := testOptions(true, 16<<20)
	options.RoleCredentials = func(_ context.Context, organizationID, region, roleARN string) (aws.Credentials, error) {
		asked.Store([]string{organizationID, region, roleARN})
		if err := failure.Load(); err != nil {
			return aws.Credentials{}, *err
		}
		return role, nil
	}
	e := New(context.Background(), options)
	defer e.Close()
	destination := exportconfig.Destination{
		URL:   server.URL + "/bucket/{request_id}",
		SigV4: &exportconfig.SigV4{Region: "eu-central-1", Service: "s3", RoleARN: "arn:aws:iam::123456789012:role/stogas-export"},
	}
	if err := destination.Validate(); err != nil {
		t.Fatal(err)
	}
	config := &exportconfig.Config{Destinations: []exportconfig.Destination{destination}}
	finish(e, config, "req_a")
	await(t, func() bool { return e.Diagnostics().Delivered == 1 })
	request := got()[0]
	if !reflect.DeepEqual(asked.Load(), []string{"org_1", "eu-central-1", "arn:aws:iam::123456789012:role/stogas-export"}) || request.headers.Get("X-Amz-Security-Token") != "session-token" {
		t.Fatalf("asked for %v, sent token %q", asked.Load(), request.headers.Get("X-Amz-Security-Token"))
	}
	verifySigV4(t, request, role, "s3", "eu-central-1")

	r := &record{ctx: context.Background(), cancel: func() {}, requestID: "id", fields: recordFields{OrganizationID: "org_1"}, reservation: e.reserve()}
	r.payloads[formJSONContent].parts = [][]byte{[]byte(`{}`)}
	r.seal()
	defer r.release()
	d := destination0(destination)
	for name, tc := range map[string]struct {
		err       error
		retryable bool
	}{
		"refused":     {fmt.Errorf("%w: role", accesstoken.ErrCredential), false},
		"unavailable": {accesstoken.ErrUnavailable, true},
	} {
		failure.Store(&tc.err)
		result, sent := e.client.send(context.Background(), d, []entry{r.entry(d)})
		if result.delivered || result.retryable != tc.retryable || len(sent) != 1 {
			t.Fatalf("%s: %+v, %d sent", name, result, len(sent))
		}
	}
	// A gateway that cannot sign in to AWS sends nothing unsigned.
	unsigned := New(context.Background(), testOptions(true, 16<<20))
	defer unsigned.Close()
	if result, _ := unsigned.client.send(context.Background(), d, []entry{r.entry(d)}); result.delivered || len(got()) != 1 {
		t.Fatalf("%+v after %d requests", result, len(got()))
	}
}

func destination0(d exportconfig.Destination) destination {
	return destination{Destination: d, content: d.ContentReach() > 0}
}

// Records that finish together go to an NDJSON receiver as the lines of one request, each a
// record on one line whatever line breaks its bodies hold. A URL that names the record stores each
// record as an object of its own, under its own name and day.
func TestNDJSONReceiversGetRecordsAsLines(t *testing.T) {
	server, got := receiver(t, nil)
	e := New(context.Background(), testOptions(true, 16<<20))
	defer e.Close()
	config := &exportconfig.Config{Destinations: []exportconfig.Destination{
		{URL: server.URL + "/insert?query=INSERT%20INTO%20requests%20FORMAT%20JSONEachRow", Format: exportconfig.FormatNDJSON},
		{URL: server.URL + "/bucket/{date}/{request_id}.ndjson", Format: exportconfig.FormatNDJSON, Content: &exportconfig.Content{}},
		// A JSON receiver of the same bodies gets each record alone, and reads the same JSON.
		{URL: server.URL + "/json"},
	}}
	for i := range config.Destinations {
		if err := config.Destinations[i].Validate(); err != nil {
			t.Fatal(err)
		}
	}
	ids := []string{"req_a", "req_b", "req_c"}
	for _, id := range ids {
		event := traceEvent()
		event.RequestID = id
		c := e.Start(config, id, "", Trace{Model: "gpt-5.6-sol"})
		c.Input(map[string]json.RawMessage{"messages": json.RawMessage("[\n  {\"role\": \"user\",\r\n   \"content\": \"a line\\nbreak\"}\n]")}, true)
		c.Response([]byte("{\n\"choices\": []\n}"))
		c.Finish(id, "success", event)
	}
	await(t, func() bool { return e.Diagnostics().Delivered == 9 })
	var plain int
	stored := map[string]bool{}
	for _, request := range got() {
		switch {
		case request.path == "/json":
			plain++
			var record map[string]any
			if err := json.Unmarshal(request.body, &record); err != nil || request.method != http.MethodPost || request.headers.Get("Content-Type") != "application/json" {
				t.Fatalf("%s %s: %v", request.method, request.body, err)
			}
		case request.path == "/insert":
			if request.headers.Get("Content-Type") != "application/x-ndjson" || request.headers.Get("Idempotency-Key") != "req_a" || request.method != http.MethodPost {
				t.Fatalf("%s %s: %v", request.method, request.path, request.headers)
			}
			records := lines(t, request.body)
			if len(records) != 3 {
				t.Fatalf("%s holds %d lines", request.path, len(records))
			}
			for i, record := range records {
				if record["request_id"] != ids[i] || record["request"].(map[string]any)["messages"].([]any)[0].(map[string]any)["content"] != "a line\nbreak" {
					t.Fatalf("line %d of %s: %v", i, request.path, record)
				}
			}
		case strings.HasPrefix(request.path, "/bucket/2026-11-20/"):
			id := strings.TrimSuffix(strings.TrimPrefix(request.path, "/bucket/2026-11-20/"), ".ndjson")
			records := lines(t, request.body)
			if request.method != http.MethodPut || request.headers.Get("Content-Type") != "application/x-ndjson" || request.headers.Get("Idempotency-Key") != id || len(records) != 1 || records[0]["request_id"] != id {
				t.Fatalf("%s %s: %v %s", request.method, request.path, request.headers, request.body)
			}
			if _, bodies := records[0]["request"]; bodies {
				t.Fatalf("%s holds bodies", request.path)
			}
			stored[id] = true
		default:
			t.Fatalf("unexpected %s %s", request.method, request.path)
		}
	}
	if plain != 3 || len(stored) != 3 || len(got()) != 7 {
		t.Fatalf("%d JSON requests and %d objects of %d", plain, len(stored), len(got()))
	}
}

// A compressed destination gets each request body as one gzip member that holds what the
// destination would get without it: a record, the lines of a batch, or the traces of one. Its
// memory is admitted, and a refusal counts the records as dropped for memory.
func TestCompressionSendsOneGzipMember(t *testing.T) {
	server, got := receiver(t, nil)
	e := New(context.Background(), testOptions(true, 16<<20))
	defer e.Close()
	gz := exportconfig.CompressionGzip
	config := &exportconfig.Config{Destinations: []exportconfig.Destination{
		{URL: server.URL + "/json", Compression: gz},
		{URL: server.URL + "/lines", Format: exportconfig.FormatNDJSON, Compression: gz},
		{URL: server.URL + "/traces", Format: exportconfig.FormatOTLPGenAI141, Compression: gz},
		{URL: server.URL + "/bucket/{request_id}.json.gz", Compression: gz, SigV4: &exportconfig.SigV4{Region: "us-east-1", AccessKeyID: "AKIAEXAMPLE", SecretAccessKey: "secret"}},
	}}
	for i := range config.Destinations {
		if err := config.Destinations[i].Validate(); err != nil {
			t.Fatal(err)
		}
	}
	note := strings.Repeat("a note that repeats ", 4096)
	for _, id := range []string{"req_a", "req_b"} {
		event := traceEvent()
		event.RequestID, event.Metadata = id, map[string]string{"note": note}
		e.Start(config, id, "", Trace{Model: "gpt-5.6-sol"}).Finish(id, "success", event)
	}
	await(t, func() bool { return e.Diagnostics().Delivered == 8 })
	count := map[string]int{}
	for _, request := range got() {
		count[request.path]++
		if request.headers.Get("Content-Encoding") != "gzip" || int64(len(request.body)) != request.length || len(request.body) > len(note)/4 {
			t.Fatalf("%s: encoding %q, %d bytes of %d", request.path, request.headers.Get("Content-Encoding"), len(request.body), request.length)
		}
		plain := gunzip(t, request.body)
		switch request.path {
		case "/json", "/bucket/req_a.json.gz", "/bucket/req_b.json.gz":
			var record map[string]any
			if err := json.Unmarshal(plain, &record); err != nil || record["metadata"].(map[string]any)["note"] != note {
				t.Fatalf("%s: %v", request.path, err)
			}
			if request.method == http.MethodPut {
				// The signature covers the bytes that the store keeps.
				verifySigV4(t, request, aws.Credentials{AccessKeyID: "AKIAEXAMPLE", SecretAccessKey: "secret"}, "s3", "us-east-1")
			}
		case "/lines":
			if records := lines(t, plain); len(records) != 2 || records[1]["request_id"] != "req_b" || request.headers.Get("Content-Type") != "application/x-ndjson" {
				t.Fatalf("lines %v", records)
			}
		case "/traces":
			if batch := decodeTrace(t, plain); batch.resourceSpansCount != 2 || request.headers.Get("Content-Type") != "application/x-protobuf" {
				t.Fatalf("%d traces", batch.resourceSpansCount)
			}
		default:
			t.Fatalf("unexpected path %s", request.path)
		}
	}
	if !reflect.DeepEqual(count, map[string]int{"/json": 2, "/lines": 1, "/traces": 1, "/bucket/req_a.json.gz": 1, "/bucket/req_b.json.gz": 1}) || e.Diagnostics().ReservedBytes != 0 {
		t.Fatalf("requests %v, %+v", count, e.Diagnostics())
	}

	// The compressed body needs memory of its own beside the record's.
	var spent atomic.Int64
	tight := New(context.Background(), Options{Local: true, NewLease: func() Lease { return &budgetLease{spent: &spent, budget: deliveryStateBytes + 96<<10} }})
	defer tight.Close()
	event := traceEvent()
	event.Metadata = map[string]string{"note": note}
	tight.Start(&exportconfig.Config{Destinations: config.Destinations[:1]}, "req_tight", "", Trace{}).Finish("req_tight", "success", event)
	await(t, func() bool { return tight.Diagnostics().PendingDeliveries == 0 })
	if d := tight.Diagnostics(); d.MemoryDropped != 1 || d.Delivered != 0 || d.Failed != 0 || d.ReservedBytes != 0 || spent.Load() != 0 || len(got()) != 6 {
		t.Fatalf("%+v, %d bytes spent, %d requests", d, spent.Load(), len(got()))
	}
}

// A trace's resource holds the attributes of its destination. The gateway names itself as the
// service, with its version, unless the destination names one.
func TestTraceResourceHoldsTheDestinationsAttributes(t *testing.T) {
	server, got := receiver(t, nil)
	e := New(context.Background(), testOptions(true, 16<<20))
	defer e.Close()
	config := &exportconfig.Config{Destinations: []exportconfig.Destination{
		{URL: server.URL + "/own", Format: exportconfig.FormatOTLPGenAI141, ResourceAttributes: map[string]string{"service.name": "support-bot", "deployment.environment.name": "production"}},
		{URL: server.URL + "/added", Format: exportconfig.FormatOTLPGenAI141, ResourceAttributes: map[string]string{"service.namespace": "ai", "service.version": "7"}},
		{URL: server.URL + "/default", Format: exportconfig.FormatOTLPGenAI141},
	}}
	for i := range config.Destinations {
		if err := config.Destinations[i].Validate(); err != nil {
			t.Fatal(err)
		}
	}
	finish(e, config, "req_a")
	await(t, func() bool { return e.Diagnostics().Delivered == 3 })
	want := map[string]map[string]any{
		"/own":     {"service.name": "support-bot", "deployment.environment.name": "production"},
		"/added":   {"service.name": traceService, "service.namespace": "ai", "service.version": "7"},
		"/default": {"service.name": traceService, "service.version": "v1.2.3"},
	}
	for _, request := range got() {
		trace := decodeTrace(t, request.body)
		if !reflect.DeepEqual(trace.resource, want[request.path]) || len(trace.spans) == 0 || trace.spans[0].attributes["stogas.request_id"] != "req_a" {
			t.Fatalf("%s: resource %v with %d spans", request.path, trace.resource, len(trace.spans))
		}
	}
	// The memory that a record takes for a resource covers the longest one.
	attributes := map[string]string{}
	for i := range 32 {
		attributes[fmt.Sprintf("name.%02d", i)] = strings.Repeat("v", 200)
	}
	for _, set := range []map[string]string{nil, attributes, {"a": "b"}} {
		if written := len(traceResource(set, "v1.2.3", 1<<40)); written > resourceBytes(set, "v1.2.3") {
			t.Fatalf("a resource of %d bytes was counted as %d", written, resourceBytes(set, "v1.2.3"))
		}
	}
}

// A test sends a store what delivery would: the object's name, compression and signature. A role
// that AWS refuses is named as the reason, and never the address.
func TestTestRecordReachesAStoreAsDeliveryWould(t *testing.T) {
	server, got := receiver(t, nil)
	refusal := fmt.Errorf("%w: role", accesstoken.ErrCredential)
	options := testOptions(true, 16<<20)
	options.RoleCredentials = func(_ context.Context, organizationID, _, roleARN string) (aws.Credentials, error) {
		switch {
		case organizationID != "org_test":
			return aws.Credentials{}, errors.New("wrong organization")
		case strings.HasSuffix(roleARN, "/refused"):
			return aws.Credentials{}, refusal
		case strings.HasSuffix(roleARN, "/unanswered"):
			return aws.Credentials{}, accesstoken.ErrUnavailable
		}
		return aws.Credentials{AccessKeyID: "ASIAROLE", SecretAccessKey: "role-secret", SessionToken: "session-token"}, nil
	}
	e := New(context.Background(), options)
	defer e.Close()
	role := func(name string) *exportconfig.SigV4 {
		return &exportconfig.SigV4{Region: "us-east-1", RoleARN: "arn:aws:iam::123456789012:role/" + name}
	}
	test := testEvent("01990000-0000-7000-8000-000000000002")
	test.Event.(map[string]any)["organization_id"] = "org_test"
	results, err := e.Test(context.Background(), []exportconfig.Destination{
		{URL: server.URL + "/bucket/{date}/{hour}/{request_id}.json.gz", Compression: exportconfig.CompressionGzip, SigV4: role("export")},
		{URL: server.URL + "/lines", Format: exportconfig.FormatNDJSON},
		{URL: server.URL + "/bucket/{request_id}", SigV4: role("refused")},
		{URL: server.URL + "/bucket/{request_id}", SigV4: role("unanswered")},
	}, test)
	if err != nil {
		t.Fatal(err)
	}
	if want := []TestResult{{Status: 200}, {Status: 200}, {Error: TestErrorCredentials}, {Error: webhookclient.FailureConnection}}; !reflect.DeepEqual(results, want) {
		t.Fatalf("results %+v", results)
	}
	requests := got()
	if len(requests) != 2 {
		t.Fatalf("%d requests", len(requests))
	}
	for _, request := range requests {
		switch request.path {
		case "/bucket/2026-12-11/10/01990000-0000-7000-8000-000000000002.json.gz":
			var record map[string]any
			if err := json.Unmarshal(gunzip(t, request.body), &record); err != nil || record["test"] != true || request.method != http.MethodPut {
				t.Fatalf("%s %v: %v", request.method, record, err)
			}
			verifySigV4(t, request, aws.Credentials{AccessKeyID: "ASIAROLE", SecretAccessKey: "role-secret", SessionToken: "session-token"}, "s3", "us-east-1")
		case "/lines":
			if records := lines(t, request.body); len(records) != 1 || records[0]["test"] != true || records[0]["request"] == nil {
				t.Fatalf("lines %s", request.body)
			}
		default:
			t.Fatalf("unexpected path %s", request.path)
		}
	}
	if d := e.Diagnostics(); d.ReservedBytes != 0 {
		t.Fatalf("a test kept memory: %+v", d)
	}
}

// A record that has no trace form, such as one without the time it started, fails for its trace
// destinations alone. Every other destination still gets it.
func TestARecordWithoutATraceFormReachesItsOtherDestinations(t *testing.T) {
	server, got := receiver(t, nil)
	e := New(context.Background(), testOptions(true, 16<<20))
	defer e.Close()
	config := &exportconfig.Config{Destinations: []exportconfig.Destination{
		{URL: server.URL + "/traces", Format: exportconfig.FormatOTLPGenAI141},
		{URL: server.URL + "/json"},
		{URL: server.URL + "/other-traces", Format: exportconfig.FormatOTLPGenAI141, Content: &exportconfig.Content{}},
		{URL: server.URL + "/lines", Format: exportconfig.FormatNDJSON},
	}}
	e.Start(config, "req_a", "", Trace{}).Finish("req_a", "success", map[string]any{"request_id": "req_a"})
	await(t, func() bool { return e.Diagnostics().PendingDeliveries == 0 && e.Diagnostics().Delivered == 2 })
	paths := map[string]bool{}
	for _, request := range got() {
		paths[request.path] = true
	}
	if d := e.Diagnostics(); !reflect.DeepEqual(paths, map[string]bool{"/json": true, "/lines": true}) || d.Failed != 2 || d.ReservedBytes != 0 {
		t.Fatalf("requests to %v, %+v", paths, d)
	}
	// With only trace destinations, the record ends and keeps no memory.
	e.Start(&exportconfig.Config{Destinations: config.Destinations[:1]}, "req_b", "", Trace{}).Finish("req_b", "success", map[string]any{"request_id": "req_b"})
	if d := e.Diagnostics(); d.Failed != 3 || d.ReservedBytes != 0 || d.PendingDeliveries != 0 || len(got()) != 2 {
		t.Fatalf("%+v after %d requests", d, len(got()))
	}
}
