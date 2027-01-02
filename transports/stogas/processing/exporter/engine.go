package exporter

import (
	"bytes"
	"cmp"
	"container/list"
	"context"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/maximhq/bifrost/transports/stogas/processing"
	"github.com/maximhq/bifrost/transports/stogas/processing/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient"
	"github.com/maximhq/bifrost/transports/stogas/replybody"
	"github.com/maximhq/bifrost/transports/stogas/retry"
)

// Lease accounts retained export allocations in the gateway's shared budget.
// Grow never waits, and one that fails drops the export, never inference.
type Lease interface {
	Grow(int) bool
	Release()
}

type Options struct {
	// Receivers is how deliveries call their destinations.
	Receivers webhookclient.Options
	// NewLease returns a lease that counts for an organization.
	NewLease func(organization string) Lease
	// RoleCredentials signs an organization in to AWS as a role that trusts it.
	RoleCredentials func(ctx context.Context, organizationID, region, roleARN string) (aws.Credentials, error)
	// Report takes the records that destinations did not get, at most once a minute and when the engine
	// closes. Those that it refuses come again.
	Report func(ctx context.Context, failures []Failure) error
}

// Counts are per destination delivery. Dropped are those that the gateway had
// no room for, and Failed those of receivers, of expiry and of shutdown.
type Diagnostics struct {
	ReservedBytes     int64  `json:"reservedBytes"`
	PendingDeliveries int64  `json:"pendingDeliveries"`
	Delivered         uint64 `json:"delivered"`
	Retried           uint64 `json:"retried"`
	Failed            uint64 `json:"failed"`
	Dropped           uint64 `json:"dropped"`
}

// Each destination delivery runs independently, so a slow receiver delays only
// its own records. Memory admission bounds retained records, and Reclaim gives
// that memory back to inference. Two organizations that name the same receiver
// share nothing: a batch goes out under the signature of one of them, and the
// receiver could refuse or accept the records of the other with it.
type Engine struct {
	options Options
	client  deliveryClient
	ctx     context.Context
	cancel  context.CancelFunc
	closed  atomic.Bool
	mu      sync.Mutex
	// records are the finished records of each organization.
	records                             map[string]*records
	batches                             map[batchKey]*batch
	gates                               map[receiverKey]*gate
	deliveries                          sync.WaitGroup
	bytes, pending                      atomic.Int64
	delivered, retried, failed, dropped atomic.Uint64
	failures                            failures
	// reported closes when the reports have ended.
	reported chan struct{}
}

// records are those of one organization, the oldest first, and the bytes that
// they reserve.
type records struct {
	list.List
	bytes int64
}

// receiverKey names a receiver of an organization.
type receiverKey struct {
	organization string
	receiver     [64]byte
}

// batch is the records that one receiver gets in one request, at the URL that
// their requests' day and hour make of the destination's.
type batch struct {
	destination destination
	entries     []entry
	bytes       int64
	timer       *time.Timer
}

type batchKey struct {
	receiverKey
	target string
}

// gate holds the attempts in flight to one receiver, at most
// destinationAttempts. users counts the deliveries that hold or wait for a
// slot, under Engine.mu, so an idle receiver's gate goes, and failed is why its
// last attempt that ended for a reason failed.
type gate struct {
	slots  chan struct{}
	users  int
	failed reason
}
type reservation struct {
	engine *Engine
	lease  Lease
	bytes  int
}

func (r *reservation) grow(n int) bool {
	if n <= 0 {
		return true
	}
	if !r.lease.Grow(n) {
		return false
	}
	r.bytes += n
	r.engine.bytes.Add(int64(n))
	return true
}
func (r *reservation) release() {
	r.lease.Release()
	r.engine.bytes.Add(-int64(r.bytes))
	r.bytes = 0
}

func (e *Engine) reserve(organization string) *reservation {
	return &reservation{engine: e, lease: e.options.NewLease(organization)}
}

// destination is one receiver of a capture, with the request's sample position
// for it. Once the outcome is known, take decides whether it gets bodies and
// names where its records go, whichever share of them it takes.
type destination struct {
	exportconfig.Destination
	position float64
	content  bool
	receiver [64]byte
}

// form is the shape of a record that a destination takes: its format, with or
// without bodies. Each trace form follows a version of the GenAI conventions.
type form int

const (
	formJSON form = iota
	formJSONContent
	formTrace141
	formTrace141Content
	formTrace01
	formTrace01Content
	forms
)

func (d destination) form() form {
	f := formJSON
	switch d.Format {
	case exportconfig.FormatOTLPGenAI141:
		f = formTrace141
	case exportconfig.FormatOTLPGenAI01:
		f = formTrace01
	}
	if d.content {
		f++
	}
	return f
}

// trace reports the conventions of a trace form, and whether it holds bodies.
func (f form) trace() (conventions, bool) {
	if f >= formTrace01 {
		return conventions01, f == formTrace01Content
	}
	return conventions141, f == formTrace141Content
}

// Trace is what a trace export needs and the request record does not hold:
// the catalog model and provider of the deployment that the request's pair
// selected, which names the provider of a request that no provider received,
// and the caller's trace context, empty without a traceparent header.
type Trace struct {
	Model, Provider       string
	TraceID, ParentSpanID string
	TraceFlags            byte
	TraceState            string
}

// Redaction is how the content of a capture is redacted before it leaves the gateway, beside what its
// destinations redact.
type Redaction struct {
	// Policy replaces what the request's policies hide from an export (redaction.Policy.ForExports), and
	// Kept says that the request still holds a match of it (redaction.Redactor.Kept).
	Policy *redaction.Policy
	Kept   bool
	// Values go back into the reply where exports keep what a redaction replaced in the request, or nil.
	Values *redaction.Restorer
	// Format and JSONOutput are those of the reply (redaction.Exchange).
	Format     redaction.ReplyShape
	JSONOutput bool
}

// Capture owns detached public JSON until Finish transfers it to delivery: the
// request as its provider got it, and the reply as its provider wrote it, which
// can hold what the client does not get until redact has read it.
// Its methods run on the request's single processing goroutine.
type Capture struct {
	engine       *Engine
	organization string
	destinations []destination
	// The outcomes whose record a destination gets, in the order of
	// exportconfig.Outcomes. It outlives a dropped capture.
	due                         [len(exportconfig.Outcomes)]bool
	content                     bool
	trace                       Trace
	redaction                   Redaction
	request, response, metadata []byte
	// stream joins the events of a streamed reply until join writes it to response, and streamed is what it
	// holds. unfinished are the texts of the response that a failure may have cut off.
	stream     *replybody.Stream
	streamed   int
	unfinished []string
	// failed says that the reply ended with an error, and withheld that the content could not be redacted.
	failed, withheld bool
	reservation      *reservation
	// clock counts the time that capture adds to the request: copying public content and
	// describing inline attachments. Event encoding and delivery come after the response.
	clock *processing.Clock
}

// Timed counts the capture's time on clock and returns the capture.
func (c *Capture) Timed(clock *processing.Clock) *Capture {
	if c != nil {
		c.clock = clock
	}
	return c
}

// Redacted sets how the content is redacted and returns the capture.
func (c *Capture) Redacted(r Redaction) *Capture {
	if c != nil {
		c.redaction = r
	}
	return c
}

// Active reports whether content is still captured, so callers can skip
// encoding output that a dropped capture or destinations without content
// would discard.
func (c *Capture) Active() bool { return c.held() && c.content }

// held reports whether the capture still owns memory for a record.
func (c *Capture) held() bool { return c != nil && c.reservation != nil }

func (c *Capture) measure(startedAt time.Time) {
	c.clock.Add(processing.Export, time.Since(startedAt))
}

// payload is a record in one form, as parts that a delivery sends in order.
type payload struct {
	parts [][]byte
	size  int64
}

// recordFields are the fields of a record that its deliveries use: the time that
// names an object, and the version of the gateway that a trace comes from.
type recordFields struct {
	CreatedAt      string `json:"created_at"`
	GatewayVersion string `json:"gateway_version"`
}

// started is when the record's request started, and the zero time for a record
// that does not say.
func (f recordFields) started() time.Time {
	at, _ := time.Parse(time.RFC3339, f.CreatedAt)
	return at
}

// record owns one finished record, in each form that its destination
// deliveries take. The JSON form without bodies shares the buffers of the
// form with them.
type record struct {
	ctx          context.Context
	cancel       context.CancelFunc
	organization string
	requestID    string
	fields       recordFields
	mu           sync.Mutex
	payloads     [forms]payload
	released     bool
	reservation  *reservation
	// Guarded by Engine.mu.
	remaining int
	element   *list.Element
	reclaimed bool
}

var lineEnd = []byte{'\n'}

// entry is the record as a destination gets it. The record's payloads are
// complete and not released.
func (r *record) entry(d destination) entry {
	e := entry{record: r, form: d.form()}
	e.size = r.payloads[e.form].size
	switch {
	case d.Trace():
		e.before = traceResource(d.ResourceAttributes, r.fields.GatewayVersion, e.size)
	case d.Format == exportconfig.FormatNDJSON:
		e.after = lineEnd
	}
	e.size += int64(len(e.before) + len(e.after))
	return e
}

// seal counts the bytes of each form once its parts are complete.
func (r *record) seal() {
	for f := range r.payloads {
		for _, part := range r.payloads[f].parts {
			r.payloads[f].size += int64(len(part))
		}
	}
}

// release erases the payload under the read lock and returns its reservation.
// Reclaim calls it for a record it takes, and the last delivery for any other.
func (r *record) release() int64 {
	r.mu.Lock()
	released, payloads := r.released, r.payloads
	r.released, r.payloads = true, [forms]payload{}
	r.mu.Unlock()
	if released {
		return 0
	}
	for _, payload := range payloads {
		for _, part := range payload.parts {
			clear(part)
		}
	}
	bytes := int64(r.reservation.bytes)
	r.reservation.release()
	return bytes
}

func New(ctx context.Context, options Options) *Engine {
	e := &Engine{options: options, client: newDeliveryClient(options), records: map[string]*records{}, batches: map[batchKey]*batch{}, gates: map[receiverKey]*gate{}, failures: failures{some: make(chan struct{}, 1)}, reported: make(chan struct{})}
	e.ctx, e.cancel = context.WithCancel(ctx)
	go e.reports()
	return e
}

// Start returns nil only when no export applies: no destination, or none whose
// sample reaches this request however it ends. Such a request copies nothing. A
// capture dropped here still marks the request record as exported, so receivers
// can find the records that never arrived. sessionID is empty for a request
// that names no session.
func (e *Engine) Start(config *exportconfig.Config, organization, requestID, sessionID string, trace Trace) *Capture {
	if e == nil || config == nil || len(config.Destinations) == 0 {
		return nil
	}
	dropped := &Capture{engine: e}
	// The measured per-destination state includes the capture and record.
	size, reached := 0, 0
	for _, d := range config.Destinations {
		position := d.Position(requestID, sessionID)
		if position >= d.Reach() {
			continue
		}
		reached++
		for i, outcome := range exportconfig.Outcomes {
			dropped.due[i] = dropped.due[i] || position < d.Rate(outcome)
		}
		size += d.Size() + deliveryStateBytes
	}
	if reached == 0 {
		return nil
	}
	if e.closed.Load() || e.ctx.Err() != nil {
		e.fail(organization, nil, reason{name: failedStop}, reached)
		return dropped
	}
	r := e.reserve(organization)
	if !r.grow(size) {
		r.release()
		e.fail(organization, nil, reason{name: failedCapacity}, reached)
		return dropped
	}
	c := &Capture{engine: e, organization: organization, due: dropped.due, trace: trace, reservation: r}
	for _, d := range config.Destinations {
		position := d.Position(requestID, sessionID)
		if position >= d.Reach() {
			continue
		}
		c.destinations = append(c.destinations, destination{Destination: d.Clone(), position: position})
		// Bodies are copied only for a request that can send them.
		c.content = c.content || position < d.ContentReach()
	}
	return c
}

// Due reports whether a destination gets the record of a request that ended
// with this outcome. It holds for a dropped capture too, whose record was due
// and did not leave.
func (c *Capture) Due(outcome string) bool {
	if c == nil {
		return false
	}
	for i, name := range exportconfig.Outcomes {
		if name == outcome {
			return c.due[i]
		}
	}
	return false
}

// take keeps the destinations that get this outcome's record, and decides
// which of them get its bodies. A receiver that two destinations name, one
// sampling by request and one by session, gets the record once, with bodies if
// either sends them. The capture's content stays as captured.
func (c *Capture) take(outcome string) {
	due := c.destinations[:0]
	named := make(map[[64]byte]int, len(c.destinations))
	for _, d := range c.destinations {
		if d.position >= d.Rate(outcome) {
			continue
		}
		d.content = d.position < d.ContentRate(outcome)
		d.receiver = d.Receiver()
		if i, found := named[d.receiver]; found && due[i].SampleBy != d.SampleBy {
			due[i].content = due[i].content || d.content
			continue
		}
		named[d.receiver] = len(due)
		due = append(due, d)
	}
	clear(c.destinations[len(due):])
	c.destinations = due
}

func (c *Capture) Discard() {
	if !c.held() {
		return
	}
	clear(c.request)
	clear(c.response)
	clear(c.metadata)
	c.request, c.response, c.metadata, c.stream, c.destinations = nil, nil, nil, nil, nil
	c.reservation.release()
	c.reservation = nil
}

// Held is an export kept for a record that is not complete yet. It keeps the
// capture's destinations and response, and memory admission for those bytes
// alone: delivery state is admitted again when it leaves.
type Held struct{ capture Capture }

// Hold ends the capture and keeps its export for Held.Finish. It returns nil
// when the capture holds nothing or admission refuses the bytes it keeps.
func (c *Capture) Hold() *Held {
	if !c.held() {
		return nil
	}
	h := &Held{Capture{engine: c.engine, organization: c.organization, destinations: c.destinations, due: c.due, content: c.content, trace: c.trace, redaction: c.redaction, response: c.response, failed: c.failed}}
	// The response is the error that refused the request before a provider got it.
	h.capture.redaction.Values = nil
	c.destinations, c.response = nil, nil
	c.Discard()
	size := len(h.capture.response)
	for _, d := range h.capture.destinations {
		size += d.Size()
	}
	h.capture.reservation = c.engine.reserve(c.organization)
	if !h.capture.grow(size) {
		return nil
	}
	return h
}

// Finish sends the export with the record, as Capture.Finish does.
func (h *Held) Finish(requestID, outcome string, event any) {
	if h != nil {
		h.capture.finish(requestID, outcome, event, deliveryStateBytes)
	}
}

func (h *Held) Discard() {
	if h != nil {
		h.capture.Discard()
	}
}

func (c *Capture) grow(n int) bool {
	if !c.held() {
		return false
	}
	if c.reservation.grow(n) {
		return true
	}
	c.end(failedCapacity)
	return false
}

// end discards the capture, which the gateway itself could not deliver.
func (c *Capture) end(why string) {
	c.engine.fail(c.organization, nil, reason{name: why}, len(c.destinations))
	c.Discard()
}

// Finish sends the record to the destinations that get this outcome's, and
// appends captured content to the canonical event. The signed metadata of a
// response that carried a receipt goes with it as the client received it; any
// other record needs none, because the metadata only repeats the record.
func (c *Capture) Finish(requestID, outcome string, event any) {
	if c != nil {
		c.finish(requestID, outcome, event, 0)
	}
}

// finish encodes the event before it returns. What its destinations get of it
// is made once the organization has a place among all work, as a large record
// in several forms takes a processor for a second. state is the memory of a
// delivery that the capture has not admitted yet.
func (c *Capture) finish(requestID, outcome string, event any, state int) {
	if !c.held() {
		return
	}
	if !c.Due(outcome) {
		c.Discard()
		return
	}
	e := c.engine
	encoded, fields, err := encodeRecord(event)
	if err != nil || !e.begin() {
		clear(encoded)
		c.take(outcome)
		why := failedStop
		if err != nil {
			why = failedWrite
		}
		c.end(why)
		return
	}
	record := *c
	*c = Capture{engine: e, due: c.due}
	go func() {
		defer e.end()
		part := &record
		if err := e.client.Work(e.ctx, record.organization, record.reservation.bytes, func(place webhookclient.Place) error {
			record.take(outcome)
			// Refused memory ends the record, and each later step does nothing.
			record.grow(len(record.destinations) * state)
			record.join()
			for {
				part = record.part()
				if err := part.redact(place.Pause); err != nil {
					return err
				}
				if part == &record {
					part.deliver(requestID, encoded, fields)
					return nil
				}
				part.deliver(requestID, bytes.Clone(encoded), fields)
			}
		}); err != nil {
			clear(encoded)
			record.take(outcome)
			why := failedStop
			if errors.Is(err, webhookclient.ErrCapacity) {
				why = failedCapacity
			}
			part.end(why)
			record.end(why)
		}
	}()
}

// part takes the destinations that redact alike, with the captured content to themselves: a copy of it
// while others remain, and at last the capture itself.
func (c *Capture) part() *Capture {
	var alike, others []destination
	first := slices.IndexFunc(c.destinations, func(d destination) bool { return d.content })
	for _, d := range c.destinations {
		if !d.content || d.RedactsAs(c.destinations[first].Destination) {
			alike = append(alike, d)
		} else {
			others = append(others, d)
		}
	}
	if len(others) == 0 {
		return c
	}
	part := *c
	part.destinations, c.destinations = alike, others
	part.reservation = c.engine.reserve(c.organization)
	size := part.contentBytes() + len(c.metadata)
	for _, d := range alike {
		size += d.Size() + deliveryStateBytes
	}
	part.request, part.response, part.metadata = nil, nil, nil
	if part.grow(size) {
		part.request, part.response, part.metadata = bytes.Clone(c.request), bytes.Clone(c.response), bytes.Clone(c.metadata)
	}
	return &part
}

// contentBytes is the size of the captured content.
func (c *Capture) contentBytes() int { return len(c.request) + len(c.response) }

// recordParts is the most parts that the JSON of a record has.
const recordParts = 9

// deliver makes the forms of the record that its destinations take, and starts
// their deliveries.
func (c *Capture) deliver(requestID string, encoded []byte, fields recordFields) {
	// Parts retain the original JSON buffers without copying the whole body.
	// Each trace starts with the resource of its destination.
	resources := 0
	for _, d := range c.destinations {
		if d.Trace() {
			resources += resourceBytes(d.ResourceAttributes, fields.GatewayVersion)
		}
	}
	if !c.grow(len(encoded) + (recordParts+4)*24 + resources) {
		clear(encoded)
		return
	}
	parts := make([][]byte, 0, recordParts)
	parts = append(parts, encoded[:len(encoded)-1])
	if c.metadata != nil {
		parts = append(parts, []byte(`,"stogas":`), c.metadata)
	}
	metadataParts := append(parts[:len(parts):len(parts)], []byte{'}'})
	if c.content {
		if c.withheld {
			parts = append(parts, []byte(withheldContent))
		}
		parts = append(parts, []byte(`,"request":`), c.request)
		if len(c.request) == 0 {
			parts[len(parts)-1] = []byte(`null`)
		}
		parts = append(parts, []byte(`,"response":`), c.response)
		if len(c.response) == 0 {
			parts[len(parts)-1] = []byte(`null`)
		}
	}
	parts = append(parts, []byte{'}'})
	r := &record{organization: c.organization, requestID: requestID, fields: fields, reservation: c.reservation}
	r.payloads[formJSON].parts, r.payloads[formJSONContent].parts = metadataParts, parts
	var lined [formTrace141]bool
	// A record that has no trace form fails for the destinations of that form
	// alone, and every other destination still gets it.
	var formless [len(r.payloads)]bool
	destinations := make([]destination, 0, len(c.destinations))
	for _, d := range c.destinations {
		f := d.form()
		if d.Format == exportconfig.FormatNDJSON && !lined[f] {
			oneLine(r.payloads[f].parts)
			lined[f] = true
		}
		if d.Trace() && r.payloads[f].parts == nil && !formless[f] {
			trace, err := c.traceForm(encoded, f)
			if err == errMemory {
				clear(encoded)
				for _, built := range r.payloads[formTrace141:] {
					for _, part := range built.parts {
						clear(part)
					}
				}
				return
			}
			if err != nil {
				formless[f] = true
			} else {
				r.payloads[f].parts = [][]byte{trace}
			}
		}
		if formless[f] {
			c.engine.fail(c.organization, nil, reason{name: failedWrite}, 1)
			continue
		}
		destinations = append(destinations, d)
	}
	if len(destinations) == 0 {
		clear(encoded)
		c.Discard()
		return
	}
	r.remaining = len(destinations)
	r.seal()
	c.request, c.response, c.metadata, c.destinations, c.reservation = nil, nil, nil, nil, nil
	c.engine.start(r, destinations)
}

// encodeRecord is a record's JSON, and the fields of it that its deliveries
// use. A field that is no text stays empty, and the record still goes.
func encodeRecord(event any) ([]byte, recordFields, error) {
	var fields recordFields
	encoded, err := json.Marshal(event)
	if err != nil || len(encoded) < 2 || encoded[0] != '{' {
		return nil, fields, errTraceRecord
	}
	_ = json.Unmarshal(encoded, &fields)
	return encoded, fields, nil
}

// oneLine puts a record's JSON on one line. Only the space between JSON tokens
// can hold a line break, as a string escapes its own.
func oneLine(parts [][]byte) {
	for _, part := range parts {
		for i, b := range part {
			if b == '\n' || b == '\r' {
				part[i] = ' '
			}
		}
	}
}

// begin counts work that Close waits for, and reports whether the engine still
// takes any. end ends it.
func (e *Engine) begin() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed.Load() || e.ctx.Err() != nil {
		return false
	}
	e.pending.Add(1)
	e.deliveries.Add(1)
	return true
}

func (e *Engine) end() {
	e.pending.Add(-1)
	e.deliveries.Done()
}

// start begins the deliveries of a record while other work of the engine
// lasts, so that Close waits for them.
func (e *Engine) start(r *record, destinations []destination) {
	r.ctx, r.cancel = context.WithTimeout(e.ctx, deliveryWindow)
	e.pending.Add(int64(len(destinations)))
	e.deliveries.Add(len(destinations))
	entries, targets := make([]entry, len(destinations)), make([]string, len(destinations))
	for i, d := range destinations {
		entries[i] = r.entry(d)
		if d.Batches() {
			targets[i] = d.Target("", r.fields.started())
		}
	}
	var full []*batch
	e.mu.Lock()
	of := e.records[r.organization]
	if of == nil {
		of = &records{}
		e.records[r.organization] = of
	}
	r.element = of.PushBack(r)
	of.bytes += int64(r.reservation.bytes)
	for i, d := range destinations {
		if d.Batches() {
			full = append(full, e.batch(entries[i], d, batchKey{receiverKey{r.organization, d.receiver}, targets[i]})...)
		}
	}
	e.mu.Unlock()
	for i, d := range destinations {
		if !d.Batches() {
			go e.deliver(r.ctx, d, entries[i:i+1])
		}
	}
	for _, b := range full {
		go e.deliverBatch(b)
	}
}

// batch adds an entry to its receiver's batch, which goes when it holds
// batchBytes or batchDelay after its first record, and returns the batches
// that are full. A record of batchBytes or more goes alone. The caller holds
// e.mu.
func (e *Engine) batch(next entry, d destination, key batchKey) []*batch {
	var full []*batch
	b := e.batches[key]
	if b != nil && b.bytes+next.size > batchBytes {
		full = append(full, e.take(key, b))
		b = nil
	}
	if b == nil {
		b = &batch{destination: d}
		e.batches[key] = b
		b.timer = time.AfterFunc(batchDelay, func() {
			e.mu.Lock()
			due := e.batches[key] == b
			if due {
				e.take(key, b)
			}
			e.mu.Unlock()
			if due {
				e.deliverBatch(b)
			}
		})
	}
	b.entries = append(b.entries, next)
	b.bytes += next.size
	if b.bytes >= batchBytes {
		full = append(full, e.take(key, b))
	}
	return full
}

// take removes a batch that is about to go. The caller holds e.mu.
func (e *Engine) take(key batchKey, b *batch) *batch {
	delete(e.batches, key)
	b.timer.Stop()
	return b
}

// deliverBatch sends a batch until its earliest record's lifetime ends. A
// record that reclaim takes leaves the batch, and the others still go.
func (e *Engine) deliverBatch(b *batch) {
	deadline, _ := b.entries[0].record.ctx.Deadline()
	for _, en := range b.entries[1:] {
		if end, _ := en.record.ctx.Deadline(); end.Before(deadline) {
			deadline = end
		}
	}
	ctx, cancel := context.WithDeadline(e.ctx, deadline)
	defer cancel()
	e.deliver(ctx, b.destination, b.entries)
}

// deliver sends entries until an attempt delivers them or ends without a
// retry, or until ctx ends. A retry waits as OpenTelemetry's exporters do, or
// as long as the receiver asks if that is longer, and follows at once an
// attempt that reclaim cut short.
func (e *Engine) deliver(ctx context.Context, d destination, entries []entry) {
	var result attempt
	sent := entries
	defer func() { e.finishDeliveries(d, entries, sent, result) }()
	receiver := receiverKey{entries[0].record.organization, d.receiver}
	interval := retryDelay
	for again := false; ; again = true {
		before := result.failed
		leave, others := e.enter(ctx, receiver)
		if leave == nil {
			result.failed = cmp.Or(before, others)
			return
		}
		result, sent = e.attempt(ctx, d, entries)
		others = leave(result)
		if ctx.Err() != nil && result.failed.status == 0 {
			// The time ended during this attempt, so those before it say more.
			result.failed = cmp.Or(before, others)
		}
		if again {
			e.retried.Add(uint64(len(sent)))
		}
		if result.delivered || !result.retryable || sent == nil {
			return
		}
		if !result.released {
			delay := interval/2 + rand.N(interval)
			interval = min(interval*3/2, maxRetryDelay)
			if result.retryAfter != nil {
				delay = max(delay, *result.retryAfter)
			}
			if deadline, _ := ctx.Deadline(); time.Until(deadline) <= delay {
				return
			}
			if !retry.Wait(ctx, delay) {
				return
			}
		}
	}
}

// attempt sends the entries whose records are not released once, compressed
// for a destination that asks for it, so that a record that reclaim takes
// leaves the next attempt.
func (e *Engine) attempt(ctx context.Context, d destination, entries []entry) (attempt, []entry) {
	if d.Compression == "" {
		return e.client.send(ctx, d, entries)
	}
	var whole *record
	held, size := unreleased(entries)
	if err := e.client.Work(ctx, entries[0].record.organization, int(size), func(place webhookclient.Place) (err error) {
		whole, held, err = e.pack(entries, place.Pause)
		return err
	}); err != nil {
		return heldUp(ctx, err), held
	}
	defer whole.release()
	result, sent := e.client.send(ctx, d, []entry{whole.entry(destination{})})
	if sent != nil {
		sent = held
	}
	return result, sent
}

// enter waits for a slot of the receiver's gate and returns the function that
// gives it back after an attempt, or nil when ctx ends first. Both return why
// the last attempt on the receiver failed that said so. The gateway's own lack
// of room says less than anything that the receiver did.
func (e *Engine) enter(ctx context.Context, receiver receiverKey) (leave func(attempt) reason, others reason) {
	e.mu.Lock()
	g := e.gates[receiver]
	if g == nil {
		g = &gate{slots: make(chan struct{}, destinationAttempts)}
		e.gates[receiver] = g
	}
	g.users++
	e.mu.Unlock()
	end := func(result attempt) reason {
		e.mu.Lock()
		defer e.mu.Unlock()
		if result.delivered || result.failed != (reason{}) && (g.failed == (reason{}) || !result.failed.ours()) {
			g.failed = result.failed
		}
		if g.users--; g.users == 0 {
			delete(e.gates, receiver)
		}
		return g.failed
	}
	select {
	case g.slots <- struct{}{}:
		if ctx.Err() == nil {
			return func(result attempt) reason {
				<-g.slots
				return end(result)
			}, reason{}
		}
		<-g.slots
	case <-ctx.Done():
	}
	return nil, end(attempt{})
}

// finishDeliveries ends a delivery of each entry. An entry that the last
// attempt left out was released, so reclaim took it. A receiver of traces does
// not say whose spans it rejected, so each one counts for a record until none
// is left.
func (e *Engine) finishDeliveries(d destination, entries, sent []entry, result attempt) {
	for _, en := range entries {
		outcome := result
		if len(sent) > 0 && sent[0].record == en.record {
			sent = sent[1:]
			if result.rejected > 0 {
				result.rejected--
				outcome.delivered, outcome.failed = false, reason{name: failedSpans}
			}
		} else {
			outcome = attempt{}
		}
		e.finishDelivery(d, en.record, outcome)
	}
}

func (e *Engine) finishDelivery(d destination, r *record, result attempt) {
	e.mu.Lock()
	why := result.failed
	switch {
	case r.reclaimed:
		why = reason{name: failedCapacity}
	case why == (reason{}) && e.ctx.Err() != nil:
		why = reason{name: failedStop}
	case why == (reason{}):
		why = reason{name: webhookclient.FailedTimeout}
	}
	if result.delivered {
		e.delivered.Add(1)
	} else {
		e.fail(r.organization, &d, why, 1)
	}
	r.remaining--
	last := r.remaining == 0
	// Reclaim releases the records it takes, so that it reports every byte it frees.
	release := last && !r.reclaimed
	if last && r.element != nil {
		e.forget(r)
	}
	e.mu.Unlock()
	if last {
		r.cancel()
	}
	if release {
		r.release()
	}
	e.end()
}

// forget takes a record from those of its organization, and returns the bytes
// that it reserves. The caller holds e.mu.
func (e *Engine) forget(r *record) int64 {
	of, bytes := e.records[r.organization], int64(r.reservation.bytes)
	of.Remove(r.element)
	r.element = nil
	if of.bytes -= bytes; of.Len() == 0 {
		delete(e.records, r.organization)
	}
	return bytes
}

// Reclaim ends the delivery of finished records until needed bytes are free:
// the oldest of the organization, or without one, of whichever organization
// holds the most. Captures for active requests stay with those requests.
func (e *Engine) Reclaim(organization string, needed int64) int64 {
	if e == nil {
		return 0
	}
	var reclaimed []*record
	var selected int64
	e.mu.Lock()
	for selected < needed {
		of, others := e.records[organization], int64(0)
		if organization == "" {
			of, others = e.most()
		}
		if of == nil {
			break
		}
		for selected < needed && of.Len() > 0 && of.bytes >= others {
			r := of.Front().Value.(*record)
			r.reclaimed = true
			selected += e.forget(r)
			reclaimed = append(reclaimed, r)
		}
	}
	e.mu.Unlock()
	var freed int64
	for _, r := range reclaimed {
		r.cancel()
		freed += r.release()
	}
	return freed
}

// most are the records of the organization whose records reserve the most, and
// how much those of the next one do. The caller holds e.mu.
func (e *Engine) most() (of *records, next int64) {
	for _, other := range e.records {
		if of == nil || other.bytes > of.bytes {
			of, other = other, of
		}
		if other != nil {
			next = max(next, other.bytes)
		}
	}
	return of, next
}

func (e *Engine) Close() {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.closed.Store(true)
	for key, b := range e.batches {
		e.take(key, b)
		go e.deliverBatch(b)
	}
	e.mu.Unlock()
	drained := make(chan struct{})
	go func() { e.deliveries.Wait(); close(drained) }()
	timer := time.AfterFunc(shutdownDrain, e.cancel)
	<-drained
	timer.Stop()
	e.cancel()
	<-e.reported
	e.report()
	e.client.Close()
}
func (e *Engine) Diagnostics() Diagnostics {
	if e == nil {
		return Diagnostics{}
	}
	return Diagnostics{ReservedBytes: e.bytes.Load(), PendingDeliveries: e.pending.Load(), Delivered: e.delivered.Load(), Retried: e.retried.Load(), Failed: e.failed.Load(), Dropped: e.dropped.Load()}
}
