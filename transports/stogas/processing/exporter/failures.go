package exporter

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/tidwall/gjson"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient"
)

// reason is why a destination did not get a record. It is a word of ours, with the status of an answer that
// took no record. Whoever runs a receiver writes the rest of its answer and its certificate, and an error
// quotes them, so none of those leaves the gateway.
type reason struct {
	name   string
	status int
}

const (
	failedStatus      = "status"
	failedTimeout     = "timeout"
	failedDNS         = "dns"
	failedAddress     = "address"
	failedConnection  = "connection"
	failedTLS         = "tls"
	failedCertificate = "certificate"
	failedAWSRole     = "aws_role"
	// A receiver of traces can take a request and reject some of its spans.
	failedSpans = "rejected_spans"
	// These are the gateway's own, whatever the destination: no room for a record, a stop before it could be
	// sent, and a record that could not be written.
	failedCapacity = "gateway_capacity"
	failedStop     = "gateway_stopped"
	failedWrite    = "gateway_error"
)

// ours reports whether the gateway failed, and not the destination.
func (r reason) ours() bool {
	return r.name == failedCapacity || r.name == failedStop || r.name == failedWrite
}

// reasonOf is why an attempt without an answer failed, or no reason when its record left or its time ended.
func reasonOf(ctx context.Context, err error) reason {
	var certificate *tls.CertificateVerificationError
	var name *net.DNSError
	var wait net.Error
	switch {
	case errors.Is(err, errRecordReleased), errors.Is(ctx.Err(), context.Canceled):
		return reason{}
	case errors.Is(err, errMemory), errors.Is(err, webhookclient.ErrCapacity):
		return reason{name: failedCapacity}
	case errors.Is(err, errCredentials):
		return reason{name: failedAWSRole}
	case ctx.Err() != nil:
		return reason{}
	case errors.Is(err, webhookclient.ErrAddress):
		return reason{name: failedAddress}
	case errors.As(err, &name):
		return reason{name: failedDNS}
	case errors.As(err, &certificate):
		return reason{name: failedCertificate}
	case errors.As(err, &wait) && wait.Timeout():
		return reason{name: failedTimeout}
	case errors.Is(err, webhookclient.ErrHandshake):
		return reason{name: failedTLS}
	}
	return reason{name: failedConnection}
}

// spansAnswer is as much of an answer to a trace export as rejectedSpans reads. The count of a Protobuf
// answer comes before its message.
const spansAnswer = 4 << 10

// rejectedSpans reads from a successful answer how many spans the receiver rejected all the same, which OTLP
// calls a partial success: rejected_spans, field 1 of partial_success, field 1 of the answer. An answer to
// Protobuf is Protobuf, but some receivers send JSON.
func rejectedSpans(answer []byte) int64 {
	if len(answer) > 0 && answer[0] == '{' {
		return gjson.GetBytes(answer, "partialSuccess.rejectedSpans").Int()
	}
	for len(answer) > 0 {
		number, kind, size := protowire.ConsumeTag(answer)
		if size < 0 {
			return 0
		}
		answer = answer[size:]
		if number == 1 && kind == protowire.VarintType {
			rejected, _ := protowire.ConsumeVarint(answer)
			return int64(rejected)
		}
		if number == 1 && kind == protowire.BytesType {
			// The count can stand in an answer whose message was cut off.
			if _, size = protowire.ConsumeVarint(answer); size < 0 {
				return 0
			}
			answer = answer[size:]
			continue
		}
		if size = protowire.ConsumeFieldValue(number, kind, answer); size < 0 {
			return 0
		}
		answer = answer[size:]
	}
	return 0
}

// Failure is how many records of an organization a destination did not get for one reason.
type Failure struct {
	Organization string `json:"organization"`
	// Host is the destination's, or empty when it is private or the gateway itself failed.
	Host string `json:"host"`
	// Status is that of the answers, or 0 for another reason.
	Reason  string    `json:"reason"`
	Status  int       `json:"status"`
	Records int64     `json:"records"`
	FirstAt time.Time `json:"first_at"`
	LastAt  time.Time `json:"last_at"`
}

const (
	// The first failure is reported soon, for whoever tries a destination that they just set up.
	reportDelay    = time.Second
	reportInterval = time.Minute
	reportTimeout  = 5 * time.Second
	// Customers choose hosts, and receivers their answers, so the kinds of failures that wait for a report
	// have a bound for each organization and one for all, below which every organization still gets one. The
	// counters of Diagnostics hold what is past it.
	organizationFailures = 100
	gatewayFailures      = 10_000
	// maxHostBytes is a DNS name's longest form with a port.
	maxHostBytes = 253 + len(":65535")
)

type failureKind struct {
	host string
	reason
}

// failures are those since the last report.
type failures struct {
	// some holds a value while there are any.
	some          chan struct{}
	mu            sync.Mutex
	organizations map[string]map[failureKind]*Failure
	kinds         int
}

func (f *failures) add(failure Failure) {
	f.mu.Lock()
	defer f.mu.Unlock()
	kept, kind := f.organizations[failure.Organization], failureKind{failure.Host, reason{failure.Reason, failure.Status}}
	if same := kept[kind]; same != nil {
		same.Records += failure.Records
		if failure.FirstAt.Before(same.FirstAt) {
			same.FirstAt = failure.FirstAt
		}
		if failure.LastAt.After(same.LastAt) {
			same.LastAt = failure.LastAt
		}
		return
	}
	if len(kept) >= organizationFailures || len(kept) > 0 && f.kinds >= gatewayFailures {
		return
	}
	if kept == nil {
		if f.organizations == nil {
			f.organizations = make(map[string]map[failureKind]*Failure)
		}
		kept = make(map[failureKind]*Failure)
		f.organizations[failure.Organization] = kept
	}
	kept[kind] = &failure
	f.kinds++
	select {
	case f.some <- struct{}{}:
	default:
	}
}

// take returns the failures and forgets them.
func (f *failures) take() []Failure {
	f.mu.Lock()
	defer f.mu.Unlock()
	taken := make([]Failure, 0, f.kinds)
	for _, kept := range f.organizations {
		for _, failure := range kept {
			taken = append(taken, *failure)
		}
	}
	f.organizations, f.kinds = nil, 0
	select {
	case <-f.some:
	default:
	}
	return taken
}

// fail counts records that a destination, or none in particular, did not get.
func (e *Engine) fail(organization string, d *destination, why reason, records int) {
	if records == 0 {
		return
	}
	if why.name == failedCapacity {
		e.dropped.Add(uint64(records))
	} else {
		e.failed.Add(uint64(records))
	}
	now, host := time.Now().UTC(), ""
	if d != nil && !d.Private && !why.ours() {
		if u, err := url.Parse(d.URL); err == nil {
			host = strings.TrimSuffix(strings.ToLower(u.Host), ":443")
			host = strings.ToValidUTF8(host[:min(len(host), maxHostBytes)], "")
		}
	}
	e.failures.add(Failure{Organization: organization, Host: host, Reason: why.name, Status: why.status, Records: int64(records), FirstAt: now, LastAt: now})
}

// report hands the failures over, and keeps them for the next time when that fails.
func (e *Engine) report() {
	taken := e.failures.take()
	if len(taken) == 0 || e.options.Report == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), reportTimeout)
	defer cancel()
	if e.options.Report(ctx, taken) != nil {
		for _, failure := range taken {
			e.failures.add(failure)
		}
	}
}

// reports hands the failures over until the engine stops, a minute apart at least. Close hands over the
// last ones.
func (e *Engine) reports() {
	defer close(e.reported)
	var next time.Time
	for {
		select {
		case <-e.failures.some:
		case <-e.ctx.Done():
			return
		}
		select {
		case <-time.After(max(reportDelay, time.Until(next))):
		case <-e.ctx.Done():
			return
		}
		next = time.Now().Add(reportInterval)
		e.report()
	}
}
