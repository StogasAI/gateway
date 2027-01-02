package exporter

import (
	"context"
	"errors"
	"hash/maphash"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/tidwall/gjson"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/maximhq/bifrost/transports/stogas/processing/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient"
)

// reason is why a destination did not get a record: a word of webhookclient or of this package, with the
// status of an answer that took no record.
type reason struct {
	name   string
	status int
}

const (
	failedAWSRole = "aws_role"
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

// reasonOf is why an attempt without an answer failed, or no reason when its time or the engine ended.
func reasonOf(ctx context.Context, err error) reason {
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		return reason{}
	case errors.Is(err, webhookclient.ErrCapacity):
		return reason{name: failedCapacity}
	case ctx.Err() != nil:
		return reason{}
	case errors.Is(err, errCredentials):
		return reason{name: failedAWSRole}
	}
	return reason{name: webhookclient.FailureReason(err)}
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
	// Host is the destination's (hostOf), or empty when the gateway itself failed.
	Host string `json:"host"`
	// Status is that of the answers, or 0 for another reason.
	Reason  string    `json:"reason"`
	Status  int       `json:"status"`
	Records int64     `json:"records"`
	FirstAt time.Time `json:"first_at"`
	LastAt  time.Time `json:"last_at"`
}

// Success is when a host got a record, which ends what it missed before.
type Success struct {
	Organization string    `json:"organization"`
	Host         string    `json:"host"`
	DeliveredAt  time.Time `json:"delivered_at"`
}

const (
	// The first failure is reported soon, for whoever tries a destination that they just set up.
	reportDelay    = time.Second
	reportInterval = time.Minute
	reportTimeout  = 5 * time.Second
	// A host that works is reported this often, because another gateway may have reported what it missed.
	successInterval = 10 * time.Minute
	// Customers choose hosts, and receivers their answers, so the kinds of failures that wait for a report
	// have a bound for each organization and one for all, below which every organization still gets one. The
	// counters of Diagnostics hold what is past it. Successes have the same bounds, and one past them comes with
	// the host's next record.
	organizationFailures = 100
	gatewayFailures      = 10_000
	// maxHostBytes is a DNS name's longest form with a port.
	maxHostBytes = 253 + len(":65535")
)

type failureKind struct {
	host string
	reason
}

// failures are those since the last report, and beside them the successes.
type failures struct {
	// some holds a value while there are any.
	some          chan struct{}
	mu            sync.Mutex
	organizations map[string]map[failureKind]*Failure
	kinds         int
	successes     map[string]map[string]time.Time // by organization and host
	hosts         int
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
	f.signal()
}

// succeed keeps when a host got a record, and reports whether there is room for it.
func (f *failures) succeed(success Success) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	kept := f.successes[success.Organization]
	if at, found := kept[success.Host]; found {
		if success.DeliveredAt.After(at) {
			kept[success.Host] = success.DeliveredAt
		}
		return true
	}
	if len(kept) >= organizationFailures || f.hosts >= gatewayFailures {
		return false
	}
	if kept == nil {
		if f.successes == nil {
			f.successes = make(map[string]map[string]time.Time)
		}
		kept = make(map[string]time.Time)
		f.successes[success.Organization] = kept
	}
	kept[success.Host] = success.DeliveredAt
	f.hosts++
	f.signal()
	return true
}

func (f *failures) signal() {
	select {
	case f.some <- struct{}{}:
	default:
	}
}

// take returns the failures and the successes, and forgets them.
func (f *failures) take() ([]Failure, []Success) {
	f.mu.Lock()
	defer f.mu.Unlock()
	failed, succeeded := make([]Failure, 0, f.kinds), make([]Success, 0, f.hosts)
	for _, kept := range f.organizations {
		for _, failure := range kept {
			failed = append(failed, *failure)
		}
	}
	for organization, kept := range f.successes {
		for host, at := range kept {
			succeeded = append(succeeded, Success{organization, host, at})
		}
	}
	f.organizations, f.kinds, f.successes, f.hosts = nil, 0, nil, 0
	select {
	case <-f.some:
	default:
	}
	return failed, succeeded
}

// hostOf is the host by which a report names a destination, as one name however the policy writes it, or
// empty for a private one.
func hostOf(d exportconfig.Destination) string {
	u, err := url.Parse(d.URL)
	if err != nil || d.Private {
		return ""
	}
	host := strings.TrimSuffix(strings.ToLower(u.Host), ":443")
	return strings.ToValidUTF8(host[:min(len(host), maxHostBytes)], "")
}

// note keeps whether a host got its last record. The first that it gets after one that it missed is a success to
// report, and while it works so is one every successInterval. It goes by host, because whoever corrects a token
// or a path makes another receiver of it. The caller holds e.mu.
func (e *Engine) note(organization, host string, got bool) {
	key, now := maphash.Comparable(e.seed, [2]string{organization, host}), time.Now().UTC()
	if !got {
		e.succeeded.Put(key, 0)
	} else if now.Unix()-e.succeeded.Get(key) >= int64(successInterval/time.Second) && e.failures.succeed(Success{organization, host, now}) {
		e.succeeded.Put(key, now.Unix())
	}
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
	if d != nil && !why.ours() {
		host = d.host
	}
	e.failures.add(Failure{Organization: organization, Host: host, Reason: why.name, Status: why.status, Records: int64(records), FirstAt: now, LastAt: now})
}

// report hands over the failures and after them the successes, which say nothing about failures that come later.
// It keeps for the next time what was not taken.
func (e *Engine) report() {
	failed, succeeded := e.failures.take()
	ctx, cancel := context.WithTimeout(context.Background(), reportTimeout)
	defer cancel()
	refused := len(failed) > 0 && e.options.Failed != nil && e.options.Failed(ctx, failed) != nil
	if refused {
		for _, failure := range failed {
			e.failures.add(failure)
		}
	}
	if len(succeeded) > 0 && e.options.Succeeded != nil && (refused || e.options.Succeeded(ctx, succeeded) != nil) {
		for _, success := range succeeded {
			e.failures.succeed(success)
		}
	}
}

// reports hands them over until the engine stops, a minute apart at least. Close hands over the last ones.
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
