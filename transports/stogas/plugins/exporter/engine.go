package exporter

import (
	"container/list"
	"context"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/maximhq/bifrost/transports/stogas/plugins"
	"github.com/maximhq/bifrost/transports/stogas/plugins/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/plugins/webhook/webhookclient"
)

// Lease accounts retained export allocations in the gateway's shared budget.
// Export admission is nonwaiting; a failed Grow drops capture, never inference.
type Lease = webhookclient.Lease

type Options struct {
	Local    bool
	NewLease func() Lease
	// UserAgent names the gateway to receivers (webhookclient.Options).
	UserAgent string
	// RoleCredentials signs an organization in to AWS as a role that trusts it.
	RoleCredentials func(ctx context.Context, organizationID, region, roleARN string) (aws.Credentials, error)
}

// Counts are per destination delivery. Memory drops separate gateway capacity
// from receiver failures, which also include expiry and shutdown.
type Diagnostics struct {
	ReservedBytes     int64  `json:"reservedBytes"`
	PendingDeliveries int64  `json:"pendingDeliveries"`
	Delivered         uint64 `json:"delivered"`
	Retried           uint64 `json:"retried"`
	Failed            uint64 `json:"failed"`
	MemoryDropped     uint64 `json:"memoryDropped"`
}

// Each destination delivery runs independently, so a slow receiver delays only
// its own records. Memory admission bounds retained records, and Reclaim gives
// that memory back to inference, oldest record first.
type Engine struct {
	options                                   Options
	client                                    deliveryClient
	ctx                                       context.Context
	cancel                                    context.CancelFunc
	mu                                        sync.Mutex
	closed                                    bool
	records                                   list.List
	batches                                   map[batchKey]*batch
	gates                                     map[[32]byte]*gate
	deliveries                                sync.WaitGroup
	bytes, pending                            atomic.Int64
	delivered, retried, failed, memoryDropped atomic.Uint64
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
	receiver [32]byte
	target   string
}

// gate holds the attempts in flight to one receiver, at most
// destinationAttempts. users counts the deliveries that hold or wait for a
// slot, under Engine.mu, so an idle receiver's gate goes.
type gate struct {
	slots chan struct{}
	users int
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

func (e *Engine) reserve() *reservation {
	return &reservation{engine: e, lease: e.options.NewLease()}
}

// destination is one receiver of a capture, with the request's sample position
// for it. take decides whether it gets bodies, once the outcome is known.
type destination struct {
	exportconfig.Destination
	position float64
	content  bool
}

// receiver identifies where the destination's records go, whichever share of
// them it takes.
func (d destination) receiver() [32]byte {
	receiver := d.Destination
	receiver.SampleBy = ""
	return receiver.Identity()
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

// Capture owns detached public JSON until Finish transfers it to delivery.
// Its methods run on the request's single processing goroutine.
type Capture struct {
	engine       *Engine
	destinations []destination
	// The outcomes whose record a destination gets, in the order of
	// exportconfig.Outcomes. It outlives a dropped capture.
	due                         [len(exportconfig.Outcomes)]bool
	content                     bool
	trace                       Trace
	request, response, metadata []byte
	events                      [][]byte
	reservation                 *reservation
	// clock counts the time that capture adds to the request: copying public content and
	// describing inline attachments. Event encoding and delivery come after the response.
	clock *plugins.Clock
}

// Timed counts the capture's time on clock and returns the capture.
func (c *Capture) Timed(clock *plugins.Clock) *Capture {
	if c != nil {
		c.clock = clock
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
	c.clock.Add(plugins.Export, time.Since(startedAt))
}

// payload is a record in one form, as parts that a delivery sends in order.
type payload struct {
	parts [][]byte
	size  int64
}

// recordFields are the fields of a record that its deliveries use: the
// organization whose AWS role signs them, the time that names an object, and
// the version of the gateway that a trace comes from.
type recordFields struct {
	OrganizationID string `json:"organization_id"`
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
	ctx         context.Context
	cancel      context.CancelFunc
	requestID   string
	fields      recordFields
	mu          sync.Mutex
	payloads    [forms]payload
	released    bool
	reservation *reservation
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
	e := &Engine{options: options, client: newDeliveryClient(options), batches: map[batchKey]*batch{}, gates: map[[32]byte]*gate{}}
	e.ctx, e.cancel = context.WithCancel(ctx)
	return e
}

// Start returns nil only when no export applies: no destination, or none whose
// sample reaches this request however it ends. Such a request copies nothing. A
// capture dropped here still marks the request record as exported, so receivers
// can find the records that never arrived. sessionID is empty for a request
// that names no session.
func (e *Engine) Start(config *exportconfig.Config, requestID, sessionID string, trace Trace) *Capture {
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
	e.mu.Lock()
	closed := e.closed || e.ctx.Err() != nil
	e.mu.Unlock()
	if closed {
		e.failed.Add(uint64(reached))
		return dropped
	}
	r := e.reserve()
	if !r.grow(size) {
		r.release()
		e.memoryDropped.Add(uint64(reached))
		return dropped
	}
	c := &Capture{engine: e, due: dropped.due, trace: trace, reservation: r}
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

// take keeps the destinations that get this outcome's record, decides which
// of them get its bodies, and reports whether one is left. A receiver that two
// destinations name, one sampling by request and one by session, gets the
// record once, with bodies if either sends them. The capture's content stays
// as captured.
func (c *Capture) take(outcome string) bool {
	due := c.destinations[:0]
next:
	for _, d := range c.destinations {
		if d.position >= d.Rate(outcome) {
			continue
		}
		d.content = d.position < d.ContentRate(outcome)
		for i := range due {
			if due[i].SampleBy != d.SampleBy && due[i].SameReceiver(d.Destination) {
				due[i].content = due[i].content || d.content
				continue next
			}
		}
		due = append(due, d)
	}
	clear(c.destinations[len(due):])
	c.destinations = due
	return len(due) > 0
}
func (c *Capture) Discard() {
	if !c.held() {
		return
	}
	clear(c.request)
	clear(c.response)
	clear(c.metadata)
	for _, event := range c.events {
		clear(event)
	}
	c.request, c.response, c.metadata, c.events, c.destinations = nil, nil, nil, nil, nil
	c.reservation.release()
	c.reservation = nil
}

// Held is an export kept for a record that is not complete yet. It keeps the
// capture's destinations and response, and memory admission for those bytes
// alone: delivery state is admitted again when it leaves.
type Held struct {
	engine       *Engine
	destinations []destination
	content      bool
	trace        Trace
	response     []byte
	reservation  *reservation
}

// Hold ends the capture and keeps its export for Held.Finish. It returns nil
// when the capture holds nothing or admission refuses the bytes it keeps.
func (c *Capture) Hold() *Held {
	if !c.held() {
		return nil
	}
	h := &Held{engine: c.engine, destinations: c.destinations, content: c.content, trace: c.trace, response: c.response}
	c.destinations, c.response = nil, nil
	c.Discard()
	size := len(h.response)
	for _, d := range h.destinations {
		size += d.Size()
	}
	h.reservation = h.engine.reserve()
	if !h.reservation.grow(size) {
		h.engine.memoryDropped.Add(uint64(len(h.destinations)))
		h.Discard()
		return nil
	}
	return h
}

// Finish sends the export with the record, as Capture.Finish does.
func (h *Held) Finish(requestID, outcome string, event any) {
	if h == nil || h.reservation == nil {
		return
	}
	c := &Capture{engine: h.engine, destinations: h.destinations, content: h.content, trace: h.trace, response: h.response, reservation: h.reservation}
	h.destinations, h.response, h.reservation = nil, nil, nil
	if !c.take(outcome) {
		c.Discard()
		return
	}
	if c.grow(len(c.destinations) * deliveryStateBytes) {
		c.finish(requestID, event)
	}
}

func (h *Held) Discard() {
	if h == nil || h.reservation == nil {
		return
	}
	clear(h.response)
	h.destinations, h.response = nil, nil
	h.reservation.release()
	h.reservation = nil
}

func (c *Capture) grow(n int) bool {
	if !c.held() {
		return false
	}
	if c.reservation.grow(n) {
		return true
	}
	c.engine.memoryDropped.Add(uint64(len(c.destinations)))
	c.Discard()
	return false
}

// Finish sends the record to the destinations that get this outcome's, and
// appends captured content to the canonical event. The signed metadata of a
// response that carried a receipt goes with it as the client received it; any
// other record needs none, because the metadata only repeats the record.
func (c *Capture) Finish(requestID, outcome string, event any) {
	if !c.held() {
		return
	}
	if !c.take(outcome) {
		c.Discard()
		return
	}
	c.finish(requestID, event)
}

func (c *Capture) finish(requestID string, event any) {
	encoded, fields, err := encodeRecord(event)
	if err != nil {
		c.engine.failed.Add(uint64(len(c.destinations)))
		c.Discard()
		return
	}
	// Parts retain the original JSON buffers without copying the whole body.
	// Each trace starts with the resource of its destination.
	capacity, resources := len(c.events)*2+10, 0
	for _, d := range c.destinations {
		if d.Trace() {
			resources += resourceBytes(d.ResourceAttributes, fields.GatewayVersion)
		}
	}
	if !c.grow(len(encoded) + (capacity+4)*24 + resources) {
		clear(encoded)
		return
	}
	parts := make([][]byte, 0, capacity)
	parts = append(parts, encoded[:len(encoded)-1])
	if c.metadata != nil {
		parts = append(parts, []byte(`,"stogas":`), c.metadata)
	}
	metadataParts := append(parts[:len(parts):len(parts)], []byte{'}'})
	if c.content {
		parts = append(parts, []byte(`,"request":`), c.request)
		if len(c.request) == 0 {
			parts[len(parts)-1] = []byte(`null`)
		}
		if c.events != nil {
			parts = append(parts, []byte(`,"events":[`))
			for i, event := range c.events {
				if i > 0 {
					parts = append(parts, []byte{','})
				}
				parts = append(parts, event)
			}
			parts = append(parts, []byte{']'})
		} else {
			parts = append(parts, []byte(`,"response":`), c.response)
			if len(c.response) == 0 {
				parts[len(parts)-1] = []byte(`null`)
			}
		}
	}
	parts = append(parts, []byte{'}'})
	r := &record{requestID: requestID, fields: fields, reservation: c.reservation}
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
			if errors.Is(err, webhookclient.ErrMemory) {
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
			c.engine.failed.Add(1)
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
	c.request, c.response, c.metadata, c.events, c.destinations, c.reservation = nil, nil, nil, nil, nil, nil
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

func (e *Engine) start(r *record, destinations []destination) {
	r.ctx, r.cancel = context.WithTimeout(e.ctx, deliveryWindow)
	e.mu.Lock()
	if e.closed || e.ctx.Err() != nil {
		e.mu.Unlock()
		e.failed.Add(uint64(len(destinations)))
		r.cancel()
		r.release()
		return
	}
	r.element = e.records.PushBack(r)
	e.pending.Add(int64(len(destinations)))
	e.deliveries.Add(len(destinations))
	var full []*batch
	entries := make([]entry, len(destinations))
	for i, d := range destinations {
		entries[i] = r.entry(d)
		if d.Batches() {
			full = append(full, e.batch(entries[i], d, batchKey{d.receiver(), d.Target("", r.fields.started())})...)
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
	var sent []entry
	defer func() { e.finishDeliveries(entries, sent, result) }()
	receiver := d.receiver()
	interval := retryDelay
	for retry := false; ; retry = true {
		leave := e.enter(ctx, receiver)
		if leave == nil {
			return
		}
		result, sent = e.attempt(ctx, d, entries)
		leave()
		if retry {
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
			timer := time.NewTimer(delay)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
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
	whole, held, err := e.pack(entries)
	if err != nil {
		return attempt{memoryDropped: errors.Is(err, webhookclient.ErrMemory)}, held
	}
	defer whole.release()
	result, sent := e.client.send(ctx, d, []entry{whole.entry(destination{})})
	if sent != nil {
		sent = held
	}
	return result, sent
}

// enter waits for a slot of the receiver's gate and returns the function that
// gives it back, or nil when ctx ends first.
func (e *Engine) enter(ctx context.Context, receiver [32]byte) func() {
	e.mu.Lock()
	g := e.gates[receiver]
	if g == nil {
		g = &gate{slots: make(chan struct{}, destinationAttempts)}
		e.gates[receiver] = g
	}
	g.users++
	e.mu.Unlock()
	leave := func() {
		e.mu.Lock()
		if g.users--; g.users == 0 {
			delete(e.gates, receiver)
		}
		e.mu.Unlock()
	}
	select {
	case g.slots <- struct{}{}:
		return func() { <-g.slots; leave() }
	case <-ctx.Done():
		leave()
		return nil
	}
}

// finishDeliveries ends a delivery of each entry. An entry that the last
// attempt left out was released, so reclaim took it.
func (e *Engine) finishDeliveries(entries, sent []entry, result attempt) {
	for _, en := range entries {
		outcome := result
		if len(sent) > 0 && sent[0].record == en.record {
			sent = sent[1:]
		} else {
			outcome = attempt{}
		}
		e.finishDelivery(en.record, outcome)
	}
}

func (e *Engine) finishDelivery(r *record, result attempt) {
	e.mu.Lock()
	switch {
	case result.delivered:
		e.delivered.Add(1)
	case r.reclaimed || result.memoryDropped:
		e.memoryDropped.Add(1)
	default:
		e.failed.Add(1)
	}
	r.remaining--
	last := r.remaining == 0
	// Reclaim releases the records it takes, so that it reports every byte it frees.
	release := last && !r.reclaimed
	if last && r.element != nil {
		e.records.Remove(r.element)
		r.element = nil
	}
	e.mu.Unlock()
	if last {
		r.cancel()
	}
	if release {
		r.release()
	}
	e.pending.Add(-1)
	e.deliveries.Done()
}

// Reclaim ends delivery of the oldest finished records until needed bytes are
// free. Captures for active requests stay with those requests.
func (e *Engine) Reclaim(needed int64) int64 {
	if e == nil {
		return 0
	}
	var reclaimed []*record
	var selected int64
	e.mu.Lock()
	for selected < needed && e.records.Len() > 0 {
		r := e.records.Remove(e.records.Front()).(*record)
		r.element, r.reclaimed = nil, true
		selected += int64(r.reservation.bytes)
		reclaimed = append(reclaimed, r)
	}
	e.mu.Unlock()
	var freed int64
	for _, r := range reclaimed {
		r.cancel()
		freed += r.release()
	}
	return freed
}

func (e *Engine) Close() {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.closed = true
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
	e.client.Close()
}
func (e *Engine) Diagnostics() Diagnostics {
	if e == nil {
		return Diagnostics{}
	}
	return Diagnostics{ReservedBytes: e.bytes.Load(), PendingDeliveries: e.pending.Load(), Delivered: e.delivered.Load(), Retried: e.retried.Load(), Failed: e.failed.Load(), MemoryDropped: e.memoryDropped.Load()}
}
