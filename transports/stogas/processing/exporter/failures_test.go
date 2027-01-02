package exporter

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/maximhq/bifrost/transports/stogas/accesstoken"
	"github.com/maximhq/bifrost/transports/stogas/processing/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient/webhooktest"
)

// reports are what an engine reports, each time in a list of its own.
type reports struct {
	mu   sync.Mutex
	each [][]Failure
}

func reportsOf(options *Options) *reports {
	r := &reports{}
	options.Report = func(_ context.Context, failures []Failure) error {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.each = append(r.each, failures)
		return nil
	}
	return r
}

// failures are those of every report in a fixed order, without their times.
func (r *reports) failures() []Failure {
	r.mu.Lock()
	defer r.mu.Unlock()
	return timeless(slices.Concat(r.each...))
}

func timeless(failures []Failure) []Failure {
	failures = slices.Clone(failures)
	for i := range failures {
		failures[i].FirstAt, failures[i].LastAt = time.Time{}, time.Time{}
	}
	slices.SortFunc(failures, func(a, b Failure) int {
		return cmp.Or(strings.Compare(a.Organization, b.Organization), strings.Compare(a.Host, b.Host), strings.Compare(a.Reason, b.Reason), cmp.Compare(a.Status, b.Status))
	})
	return failures
}

// fullFrom is a gateway whose network has no time for an attempt and for those after it.
type fullFrom struct {
	webhooktest.Gateway
	attempt int32
	sent    *atomic.Int32
}

func (g fullFrom) Send(ctx context.Context, _ string, _ int64, _ bool) error {
	if g.attempt == 0 || g.sent.Add(1) < g.attempt {
		return nil
	}
	<-ctx.Done()
	return ctx.Err()
}

// A record that a destination did not get counts with the destination's host and the reason. What the
// destination answered says more than the end of the record's time, and a gateway without room says nothing
// about the destination.
func TestFailuresSayWhy(t *testing.T) {
	const host = "receiver.example"
	answer := func(status int, retryAfter string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", retryAfter)
			w.WriteHeader(status)
			io.WriteString(w, "the receiver's own words")
		}
	}
	silent := func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
	closes := func(w http.ResponseWriter, _ *http.Request) {
		conn, _, _ := w.(http.Hijacker).Hijack()
		conn.Close()
	}
	unreached := func(err error) func(context.Context, string) (net.Conn, error) {
		return func(context.Context, string) (net.Conn, error) { return nil, err }
	}
	role := &exportconfig.SigV4{Region: "eu-central-1", Service: "s3", RoleARN: "arn:aws:iam::123456789012:role/export"}
	for name, tc := range map[string]struct {
		// answers are those to the attempts, and the last repeats.
		answers []http.HandlerFunc
		// connect takes the place of the receiver's connections.
		connect func(context.Context, string) (net.Conn, error)
		// fullFrom is the first attempt for which the network has no time, or 0.
		fullFrom int32
		role     error
		// stops closes the engine after that, or once the time of the record is over.
		stops time.Duration
		want  Failure
	}{
		"a refusal":                             {answers: []http.HandlerFunc{answer(401, "")}, want: Failure{Host: host, Reason: "status", Status: 401}},
		"a redirect":                            {answers: []http.HandlerFunc{answer(302, "")}, want: Failure{Host: host, Reason: "status", Status: 302}},
		"unavailable for the whole time":        {answers: []http.HandlerFunc{answer(503, "")}, want: Failure{Host: host, Reason: "status", Status: 503}},
		"a wait past the time":                  {answers: []http.HandlerFunc{answer(429, "300")}, want: Failure{Host: host, Reason: "status", Status: 429}},
		"the time ends after a refusal":         {answers: []http.HandlerFunc{answer(429, "295"), silent}, want: Failure{Host: host, Reason: "status", Status: 429}},
		"no answer":                             {answers: []http.HandlerFunc{silent}, want: Failure{Host: host, Reason: "timeout"}},
		"no answer any more":                    {answers: []http.HandlerFunc{answer(503, ""), silent}, want: Failure{Host: host, Reason: "timeout"}},
		"a closed connection":                   {answers: []http.HandlerFunc{closes}, want: Failure{Host: host, Reason: "connection"}},
		"a refused connection":                  {connect: unreached(&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}), want: Failure{Host: host, Reason: "connection"}},
		"a name that does not resolve":          {connect: unreached(&net.DNSError{Err: "no such host", Name: host, IsNotFound: true}), want: Failure{Host: host, Reason: "dns"}},
		"a name that resolves too slowly":       {connect: unreached(&net.DNSError{Err: "i/o timeout", Name: host, IsTimeout: true}), want: Failure{Host: host, Reason: "dns"}},
		"a connection that takes too long":      {connect: func(ctx context.Context, _ string) (net.Conn, error) { <-ctx.Done(); return nil, ctx.Err() }, want: Failure{Host: host, Reason: "timeout"}},
		"a role that AWS refuses":               {role: fmt.Errorf("%w: role", accesstoken.ErrCredential), want: Failure{Host: host, Reason: "aws_role"}},
		"no sign-in to AWS":                     {role: accesstoken.ErrUnavailable, want: Failure{Host: host, Reason: "aws_role"}},
		"no connection left for the record":     {connect: unreached(fmt.Errorf("%w: too many", webhookclient.ErrCapacity)), want: Failure{Reason: "gateway_capacity"}},
		"a gateway that stops":                  {answers: []http.HandlerFunc{silent}, stops: time.Second, want: Failure{Reason: "gateway_stopped"}},
		"a gateway that stops after a refusal":  {answers: []http.HandlerFunc{answer(503, "")}, stops: time.Second, want: Failure{Host: host, Reason: "status", Status: 503}},
		"a gateway that stops while it is busy": {fullFrom: 1, stops: time.Second, want: Failure{Reason: "gateway_stopped"}},
		"one that is busy after a refusal":      {answers: []http.HandlerFunc{answer(503, "")}, fullFrom: 2, stops: 10 * time.Second, want: Failure{Host: host, Reason: "status", Status: 503}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				var seen attempts
				server, options := memoryReceiver(func(w http.ResponseWriter, r *http.Request) {
					io.Copy(io.Discard, r.Body)
					tc.answers[min(seen.add(), len(tc.answers))-1](w, r)
				})
				connects := options.Receivers.Gateway.(webhooktest.Gateway)
				if tc.connect != nil {
					connects.Connect = tc.connect
				}
				options.through(fullFrom{Gateway: connects, attempt: tc.fullFrom, sent: new(atomic.Int32)})
				options.RoleCredentials = func(context.Context, string, string, string) (aws.Credentials, error) {
					return aws.Credentials{}, tc.role
				}
				reported := reportsOf(&options)
				config := testConfig("http://" + host + "/records")
				if tc.role != nil {
					config.Destinations[0] = exportconfig.Destination{URL: "http://" + host + "/{request_id}", SigV4: role}
				}
				started := time.Now()
				e := New(context.Background(), options)
				e.Start(config, "organization", "id", "", Trace{}).Finish("id", "success", testRecord("id"))
				time.Sleep(cmp.Or(tc.stops, 2*deliveryWindow))
				e.Close()
				server.Close()
				tc.want.Organization, tc.want.Records = "organization", 1
				if got := reported.failures(); !slices.Equal(got, []Failure{tc.want}) {
					t.Fatalf("reported %+v, want %+v", got, tc.want)
				}
				if at := reported.each[0][0]; at.FirstAt.Before(started) || at.LastAt.After(started.Add(deliveryWindow)) || at.FirstAt != at.LastAt {
					t.Fatalf("failed from %v to %v, started %v", at.FirstAt, at.LastAt, started)
				}
			})
		})
	}
}

// Records that wait behind others for the whole time, because their receiver fails, failed for the reason of those
// before them.
func TestRecordsBehindARefusalFailForItsReason(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var seen attempts
		server, options := memoryReceiver(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			seen.add()
			time.Sleep(9 * time.Second)
			w.Header().Set("Retry-After", "300")
			w.WriteHeader(http.StatusServiceUnavailable)
		})
		reported := reportsOf(&options)
		e := New(context.Background(), options)
		const records = 10 * destinationAttempts
		for i := range records {
			id := fmt.Sprint("id", i)
			e.Start(testConfig("http://receiver.example/"), "organization", id, "", Trace{}).Finish(id, "success", testRecord(id))
		}
		time.Sleep(2 * deliveryWindow)
		e.Close()
		server.Close()
		if tried := len(seen.get()); tried >= records {
			t.Fatalf("all %d records were tried", tried)
		}
		var failed int64
		for _, failure := range reported.failures() {
			if failure.Status != http.StatusServiceUnavailable {
				t.Fatalf("reported %+v", failure)
			}
			failed += failure.Records
		}
		if failed != records {
			t.Fatalf("%d records failed of %d", failed, records)
		}
	})
}

// A receiver of traces can take a request and reject some of its spans, which it says in the answer. It
// does not say whose they were, so each counts for one record of the request.
func TestRejectedSpansCountAsFailedRecords(t *testing.T) {
	number := func(field protowire.Number, value uint64) []byte {
		return protowire.AppendVarint(protowire.AppendTag(nil, field, protowire.VarintType), value)
	}
	text := func(field protowire.Number, value []byte) []byte {
		return protowire.AppendBytes(protowire.AppendTag(nil, field, protowire.BytesType), value)
	}
	message := func(length int) []byte { return text(2, []byte(strings.Repeat("x", length))) }
	negative := int64(-2)
	for name, tc := range map[string]struct {
		answer   []byte
		rejected int64
	}{
		"nothing":                       {nil, 0},
		"an empty partial success":      {text(1, nil), 0},
		"two of them":                   {text(1, slices.Concat(number(1, 2), message(10))), 2},
		"the message first":             {text(1, slices.Concat(message(10), number(1, 2))), 2},
		"fields that nobody knows":      {slices.Concat(number(7, 9), text(8, []byte("x")), text(1, slices.Concat(number(9, 3), number(1, 2)))), 2},
		"a message past what is read":   {text(1, slices.Concat(number(1, 2), message(2*spansAnswer))), 2},
		"a warning without rejections":  {text(1, message(10)), 0},
		"fewer than none":               {text(1, number(1, uint64(negative))), -2},
		"JSON with a number":            {[]byte(`{"partialSuccess":{"rejectedSpans":2,"errorMessage":"no"}}`), 2},
		"JSON with a string":            {[]byte(`{"partialSuccess":{"rejectedSpans":"2"}}`), 2},
		"JSON without a rejection":      {[]byte(`{"partialSuccess":{}}`), 0},
		"JSON of something else":        {[]byte(`{"status":"ok"}`), 0},
		"a page":                        {[]byte("<html><body>OK</body></html>"), 0},
		"a tag that ends":               {[]byte{0x80}, 0},
		"a length that ends":            {[]byte{0x0a, 0x80}, 0},
		"a count that ends":             {[]byte{0x0a, 0x02, 0x08, 0x80}, 0},
		"a field longer than the reply": {[]byte{0x12, 0x7f, 'x'}, 0},
	} {
		if got := rejectedSpans(tc.answer[:min(len(tc.answer), spansAnswer)]); got != tc.rejected {
			t.Errorf("%s: %d rejected, want %d", name, got, tc.rejected)
		}
	}

	for name, tc := range map[string]struct {
		format    string
		rejected  uint64
		delivered uint64
	}{
		"two of three records": {exportconfig.FormatOTLPGenAI141, 2, 1},
		"more than there are":  {exportconfig.FormatOTLPGenAI141, 40, 0},
		"none":                 {exportconfig.FormatOTLPGenAI141, 0, 3},
		"not a trace receiver": {exportconfig.FormatNDJSON, 2, 3},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				server, options := memoryReceiver(func(w http.ResponseWriter, r *http.Request) {
					io.Copy(io.Discard, r.Body)
					w.Write(text(1, slices.Concat(number(1, tc.rejected), message(2*spansAnswer))))
				})
				reported := reportsOf(&options)
				e := New(context.Background(), options)
				config := &exportconfig.Config{Destinations: []exportconfig.Destination{{URL: "http://receiver.example/v1/traces", Format: tc.format}}}
				for _, id := range []string{"a", "b", "c"} {
					event := traceEvent()
					event.RequestID = id
					e.Start(config, "organization", id, "", Trace{Model: "gpt-5.6-sol"}).Finish(id, "success", event)
				}
				time.Sleep(time.Second)
				e.Close()
				server.Close()
				if d := e.Diagnostics(); d.Delivered != tc.delivered || d.Failed != 3-tc.delivered || d.Retried != 0 {
					t.Fatalf("diagnostics %+v", d)
				}
				want := []Failure{}
				if tc.delivered < 3 {
					want = []Failure{{Organization: "organization", Host: "receiver.example", Reason: "rejected_spans", Records: int64(3 - tc.delivered)}}
				}
				if got := reported.failures(); !slices.Equal(got, want) {
					t.Fatalf("reported %+v, want %+v", got, want)
				}
			})
		})
	}
}

// The report names a host as one name, however the policy writes it, and never one that nobody outside the
// gateway may read.
func TestFailuresNameTheHost(t *testing.T) {
	e := New(context.Background(), testOptions())
	defer e.Close()
	long := strings.Repeat("a", 300)
	for _, tc := range []struct {
		destination exportconfig.Destination
		host        string
	}{
		{exportconfig.Destination{URL: "https://Logs.Example:443/in?token=secret"}, "logs.example"},
		{exportconfig.Destination{URL: "https://logs.example/{date}/{request_id}"}, "logs.example"},
		{exportconfig.Destination{URL: "https://logs.example:8443/"}, "logs.example:8443"},
		{exportconfig.Destination{URL: "https://[2001:db8::1]:8443/"}, "[2001:db8::1]:8443"},
		{exportconfig.Destination{URL: "https://" + long + ".example/"}, long[:maxHostBytes]},
		{exportconfig.Destination{URL: "https://%ff.example/"}, "\ufffd.example"},
		{exportconfig.Destination{URL: "https://logs.example/", Private: true}, ""},
	} {
		e.fail("organization", &destination{Destination: tc.destination}, reason{webhookclient.FailedStatus, 401}, 1)
		if got := timeless(e.failures.take()); len(got) != 1 || got[0].Host != tc.host || got[0].Status != 401 {
			t.Errorf("%s: %+v", tc.destination.URL, got)
		}
	}
}

// The gateway reports a first failure a second later, then at most once a minute what failed since, and once
// more when it closes. A report that nobody took comes again with what failed after it, and none comes
// without failures.
func TestFailuresAreReportedOnceAMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		type report struct {
			at       time.Duration
			failures []Failure
		}
		var got []report
		var refuses bool
		started := time.Now()
		options := testOptions()
		options.Report = func(ctx context.Context, failures []Failure) error {
			if end, limited := ctx.Deadline(); !limited || time.Until(end) > reportTimeout {
				t.Errorf("a report may take until %v", end)
			}
			got = append(got, report{time.Since(started), failures})
			if refuses {
				return errors.New("no database")
			}
			return nil
		}
		e := New(context.Background(), options)
		fail := func(organization string, status, records int) {
			e.fail(organization, &destination{Destination: testConfig("https://logs.example/").Destinations[0]}, reason{webhookclient.FailedStatus, status}, records)
		}
		last := func(count int, want ...Failure) {
			t.Helper()
			synctest.Wait()
			for i := range want {
				want[i].Host, want[i].Reason = "logs.example", "status"
			}
			if len(got) != count || !slices.Equal(timeless(got[count-1].failures), timeless(want)) {
				t.Fatalf("%d reports, the last %+v, want %+v", len(got), got[len(got)-1], want)
			}
		}
		at := func(want ...time.Duration) {
			t.Helper()
			var times []time.Duration
			for _, report := range got {
				times = append(times, report.at)
			}
			if !slices.Equal(times, want) {
				t.Fatalf("reports at %v, want %v", times, want)
			}
		}
		fail("one", 401, 1)
		time.Sleep(time.Second)
		last(1, Failure{Organization: "one", Status: 401, Records: 1})
		fail("one", 401, 2)
		fail("one", 503, 1)
		fail("two", 401, 1)
		time.Sleep(10 * time.Second)
		fail("one", 401, 3)
		time.Sleep(50 * time.Second)
		last(2, Failure{Organization: "one", Status: 401, Records: 5}, Failure{Organization: "one", Status: 503, Records: 1}, Failure{Organization: "two", Status: 401, Records: 1})
		for _, failure := range got[1].failures {
			if failure.Records == 5 && (!failure.FirstAt.Equal(started.Add(time.Second)) || !failure.LastAt.Equal(started.Add(11*time.Second))) {
				t.Fatalf("failed from %v to %v", failure.FirstAt, failure.LastAt)
			}
		}
		// Nothing failed, so nothing comes, and what fails after that comes soon again.
		time.Sleep(3 * time.Minute)
		last(2, got[1].failures...)
		refuses = true
		fail("one", 401, 1)
		time.Sleep(time.Second)
		last(3, Failure{Organization: "one", Status: 401, Records: 1})
		refuses = false
		fail("one", 401, 4)
		time.Sleep(time.Minute)
		last(4, Failure{Organization: "one", Status: 401, Records: 5})
		if first := got[3].failures[0].FirstAt; !first.Equal(started.Add(4*time.Minute + time.Second)) {
			t.Fatalf("the report that came again starts at %v", first.Sub(started))
		}
		fail("two", 401, 1)
		time.Sleep(time.Second)
		e.Close()
		last(5, Failure{Organization: "two", Status: 401, Records: 1})
		at(time.Second, 61*time.Second, 242*time.Second, 302*time.Second, 303*time.Second)
	})
}

// Customers choose hosts and answers, so what waits for a report has a bound for each organization and one
// for all of them, and every organization still gets a failure of its own into it.
func TestFailuresThatWaitStayBounded(t *testing.T) {
	e := New(context.Background(), testOptions())
	defer e.Close()
	fail := func(organization string, port int) {
		e.fail(organization, &destination{Destination: exportconfig.Destination{URL: fmt.Sprintf("https://logs.example:%d/", port)}}, reason{webhookclient.FailedStatus, 401}, 1)
	}
	for port := range 2 * organizationFailures {
		fail("large", 1024+port)
	}
	fail("large", 1024)
	taken := e.failures.take()
	if len(taken) != organizationFailures || e.Diagnostics().Failed != 2*organizationFailures+1 {
		t.Fatalf("%d kinds of %d failures", len(taken), e.Diagnostics().Failed)
	}
	if !slices.ContainsFunc(taken, func(f Failure) bool { return f.Host == "logs.example:1024" && f.Records == 2 }) {
		t.Fatal("a kind past the bound pushed out one before it")
	}
	const organizations = 2 * gatewayFailures / organizationFailures
	for port := range organizationFailures {
		for organization := range organizations {
			fail(fmt.Sprint(organization), 1024+port)
		}
	}
	fail("late", 1024)
	fail("late", 1025)
	kinds := map[string]int{}
	taken = e.failures.take()
	for _, failure := range taken {
		kinds[failure.Organization]++
	}
	if len(taken) != gatewayFailures+1 || len(kinds) != organizations+1 || kinds["late"] != 1 {
		t.Fatalf("%d kinds of %d organizations, %d of the last", len(taken), len(kinds), kinds["late"])
	}
}
