package exporter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"hash/maphash"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/maximhq/bifrost/transports/stogas/processing"
	"github.com/maximhq/bifrost/transports/stogas/processing/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient"
	"github.com/maximhq/bifrost/transports/stogas/recent"
	"github.com/maximhq/bifrost/transports/stogas/replybody"
)

// Lease counts what exports hold in the gateway's memory. It never refuses: a request starts only with room for
// several times its body, which covers its export, and what exports hold leaves less room for the next requests.
type Lease interface {
	// Add counts bytes more, or fewer when they are negative.
	Add(bytes int)
	Release()
}

type Options struct {
	// Receivers is how deliveries call their destinations, and Trials what the calls to one that has not answered
	// take of the gateway.
	Receivers webhookclient.Options
	Trials    webhookclient.Gateway
	// NewLease returns a lease that counts for an organization, or for none when it has no name.
	NewLease func(organization string) Lease
	// Room is how many bytes the finished records may take together while they wait for their destinations.
	Room int
	// RoleCredentials signs an organization in to AWS as a role that trusts it.
	RoleCredentials func(ctx context.Context, organizationID, region, roleARN string) (aws.Credentials, error)
	// Failed takes the records that destinations did not get, at most once a minute and when the engine
	// closes, and Succeeded after that the hosts that got one. What they refuse comes again.
	Failed    func(ctx context.Context, failures []Failure) error
	Succeeded func(ctx context.Context, successes []Success) error
	// Panicked learns of a panic while it unwinds. The record that caused it fails alone.
	Panicked func()
}

// Diagnostics count each destination's delivery of a record. Dropped are those that found no room, and
// Failed those of receivers, of expiry and of shutdown.
type Diagnostics struct {
	// ReservedBytes is what the exports of running requests hold, and with them the records that wait.
	ReservedBytes int64 `json:"reservedBytes"`
	// WaitingBytes of RoomBytes are taken by records that wait.
	WaitingBytes      int64  `json:"waitingBytes"`
	RoomBytes         int64  `json:"roomBytes"`
	PendingDeliveries int64  `json:"pendingDeliveries"`
	Delivered         uint64 `json:"delivered"`
	Retried           uint64 `json:"retried"`
	Failed            uint64 `json:"failed"`
	Dropped           uint64 `json:"dropped"`
}

// Engine delivers records. An export belongs to its request until that has ended, so nothing takes it away
// before. Its record then waits in a queue of each of its destinations, and all of them share a room of a fixed
// size (room). So a slow receiver delays only its own records, and none of them takes memory from a request
// that runs. Two organizations that name the same receiver share nothing: a batch goes out under the
// signature of one of them, and the receiver could refuse or accept the records of the other with it.
type Engine struct {
	options Options
	// trials calls receivers that are not up.
	client, trials deliveryClient
	ctx            context.Context
	cancel         context.CancelFunc
	closed         atomic.Bool
	mu             sync.Mutex
	room           room
	queues         map[queueKey]*queue
	// up holds the receivers whose last attempt got an answer that lasts. Those never wait for the others, which get at
	// most half of the room and, while anybody else asks for the network, an eighth of it.
	up *recent.Map[uint64, bool]
	// succeeded holds when a host was last reported to get records, in Unix seconds, or 0 once it missed one (note).
	succeeded *recent.Map[uint64, int64]
	seed      maphash.Seed
	// waiting counts what the room holds.
	waiting                             Lease
	deliveries                          sync.WaitGroup
	bytes, pending                      atomic.Int64
	delivered, retried, failed, dropped atomic.Uint64
	failures                            failures
	// reported closes when the reports have ended.
	reported chan struct{}
}

// holding is what the export of a request holds until the request has ended.
type holding struct {
	engine *Engine
	lease  Lease
	bytes  int
}

func (e *Engine) holding(organization string) *holding {
	return &holding{engine: e, lease: e.options.NewLease(organization)}
}

func (h *holding) add(bytes int) {
	h.lease.Add(bytes)
	h.bytes += bytes
	h.engine.bytes.Add(int64(bytes))
}

func (h *holding) release() {
	h.lease.Release()
	h.engine.bytes.Add(-int64(h.bytes))
	h.bytes = 0
}

// destination is one receiver of a capture, with the request's sample position
// for it. Once the outcome is known, take decides whether it gets bodies and
// names where its records go, whichever share of them it takes.
type destination struct {
	exportconfig.Destination
	position float64
	content  bool
	receiver [64]byte
	host     string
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
	holding          *holding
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
// encoding output that an ended capture or destinations without content
// would discard.
func (c *Capture) Active() bool { return c.held() && c.content }

// held reports whether the capture still makes a record.
func (c *Capture) held() bool { return c != nil && c.holding != nil }

func (c *Capture) measure(startedAt time.Time) {
	c.clock.Add(processing.Export, time.Since(startedAt))
}

func New(ctx context.Context, options Options) *Engine {
	e := &Engine{
		options: options, client: newDeliveryClient(options, options.Receivers.Gateway), trials: newDeliveryClient(options, options.Trials), room: newRoom(options.Room), queues: map[queueKey]*queue{}, up: recent.NewMap[uint64, bool](rememberedReceivers), succeeded: recent.NewMap[uint64, int64](rememberedReceivers), seed: maphash.MakeSeed(),
		waiting: options.NewLease(""), failures: failures{some: make(chan struct{}, 1)}, reported: make(chan struct{}),
	}
	e.ctx, e.cancel = context.WithCancel(ctx)
	context.AfterFunc(e.ctx, e.stop)
	go e.reports()
	return e
}

// Start returns nil only when no export applies: no destination, or none whose
// sample reaches this request however it ends. Such a request copies nothing. A
// capture of an engine that has closed still marks the request record as exported,
// so receivers can find the records that never arrived. sessionID is empty for a
// request that names no session.
func (e *Engine) Start(config *exportconfig.Config, organization, requestID, sessionID string, trace Trace) *Capture {
	if e == nil || config == nil {
		return nil
	}
	c, size := &Capture{engine: e, organization: organization, trace: trace}, 0
	for _, d := range config.Destinations {
		position := d.Position(requestID, sessionID)
		if position >= d.Reach() {
			continue
		}
		for i, outcome := range exportconfig.Outcomes {
			c.due[i] = c.due[i] || position < d.Rate(outcome)
		}
		c.destinations = append(c.destinations, destination{Destination: d.Clone(), position: position})
		size += d.Size()
		// Bodies are copied only for a request that can send them.
		c.content = c.content || position < d.ContentReach()
	}
	if len(c.destinations) == 0 {
		return nil
	}
	if e.closed.Load() || e.ctx.Err() != nil {
		e.fail(organization, nil, reason{name: failedStop}, len(c.destinations))
		return &Capture{engine: e, due: c.due}
	}
	c.holding = e.holding(organization)
	c.holding.add(size)
	return c
}

// Due reports whether a destination gets the record of a request that ended
// with this outcome. It holds for an ended capture too, whose record was due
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
		d.receiver, d.host = d.Receiver(), hostOf(d.Destination)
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
	c.holding.release()
	c.holding = nil
}

// Held is an export kept for a record that is not complete yet: the capture's destinations and response. It
// waits with the finished records and takes its place among them.
type Held struct {
	capture Capture
	bytes   int
}

// Hold ends the capture and keeps its export for Held.Finish. It returns nil
// when the capture holds nothing, or when the organization has no room for it.
func (c *Capture) Hold() *Held {
	if !c.held() {
		return nil
	}
	h := &Held{capture: Capture{engine: c.engine, organization: c.organization, destinations: c.destinations, due: c.due, content: c.content, trace: c.trace, redaction: c.redaction, response: c.response, failed: c.failed}}
	// The response is the error that refused the request before a provider got it.
	h.capture.redaction.Values = nil
	c.destinations, c.response = nil, nil
	c.Discard()
	h.bytes = recordBytes + len(h.capture.response)
	for _, d := range h.capture.destinations {
		h.bytes += deliveryBytes + d.Size()
	}
	e := c.engine
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.room.fits(c.organization, h.bytes, false) {
		e.fail(c.organization, nil, reason{name: failedCapacity}, len(h.capture.destinations))
		return nil
	}
	e.keep(c.organization, h.bytes)
	return h
}

// Finish sends the export with the record, as Capture.Finish does.
func (h *Held) Finish(requestID, outcome string, event any) {
	if bytes := h.leave(); bytes > 0 {
		h.capture.holding = h.capture.engine.holding(h.capture.organization)
		h.capture.holding.add(bytes)
		h.capture.Finish(requestID, outcome, event)
	}
}

func (h *Held) Discard() { h.leave() }

// leave gives up the export's place and returns the bytes that it took.
func (h *Held) leave() (bytes int) {
	if h == nil || h.bytes == 0 {
		return 0
	}
	e := h.capture.engine
	e.mu.Lock()
	defer e.mu.Unlock()
	bytes, h.bytes = h.bytes, 0
	e.keep(h.capture.organization, -bytes)
	return bytes
}

// end discards the capture, which the gateway itself could not deliver.
func (c *Capture) end(why string) {
	c.engine.fail(c.organization, nil, reason{name: why}, len(c.destinations))
	c.Discard()
}

var errPanicked = errors.New("the work on a record panicked")

// Finish sends the record to the destinations that get this outcome's, and
// appends captured content to the canonical event. The signed metadata of a
// response that carried a receipt goes with it as the client received it; any
// other record needs none, because the metadata only repeats the record.
//
// It encodes the event before it returns. What the destinations get of it is made once the organization
// has a place among all work, as a large record in several forms takes a processor for a second.
func (c *Capture) Finish(requestID, outcome string, event any) {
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
	record.holding.add(len(encoded))
	go func() {
		defer e.end()
		part, why := &record, failedStop
		if e.client.Work(e.ctx, record.organization, record.holding.bytes, func(place webhookclient.Place) (err error) {
			// A record holds whatever its client and its provider wrote, and must not end the gateway with it.
			defer func() {
				if recover() != nil {
					e.options.Panicked()
					why, err = failedWrite, errPanicked
				}
			}()
			record.take(outcome)
			record.join()
			for {
				part = record.part()
				if err := part.redact(place.Pause); err != nil {
					return err
				}
				own := encoded
				if part != &record {
					own = bytes.Clone(encoded)
				}
				if err := part.write(requestID, own, fields, place.Pause); err != nil || part == &record {
					return err
				}
			}
		}) != nil {
			// Nothing but the engine's end and a panic stops the work.
			clear(encoded)
			if record.take(outcome); part != &record && part.held() {
				part.end(why)
			}
			if record.held() {
				record.end(why)
			}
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
	part.holding = c.engine.holding(c.organization)
	part.holding.add(part.contentBytes() + len(c.metadata))
	part.request, part.response, part.metadata = bytes.Clone(c.request), bytes.Clone(c.response), bytes.Clone(c.metadata)
	return &part
}

// contentBytes is the size of the captured content.
func (c *Capture) contentBytes() int { return len(c.request) + len(c.response) }

// recordParts is the most parts that the JSON of a record has.
const recordParts = 9

// write makes the record in the forms that its destinations take, and hands it to their queues. Its error is that of
// pause.
func (c *Capture) write(requestID string, encoded []byte, fields recordFields, pause func() error) error {
	defer clear(encoded)
	var texts [forms][][]byte
	parts := make([][]byte, 0, recordParts)
	parts = append(parts, encoded[:len(encoded)-1])
	if c.metadata != nil {
		parts = append(parts, []byte(`,"stogas":`), c.metadata)
	}
	texts[formJSON] = append(parts[:len(parts):len(parts)], []byte{'}'})
	if c.content {
		if c.withheld {
			parts = append(parts, []byte(withheldContent))
		}
		parts = append(parts, []byte(`,"request":`), orNull(c.request), []byte(`,"response":`), orNull(c.response))
	}
	texts[formJSONContent] = append(parts, []byte{'}'})
	var lined [formTrace141]bool
	// A record that has no trace form fails for the destinations of that form
	// alone, and every other destination still gets it.
	var formless [forms]bool
	destinations := make([]destination, 0, len(c.destinations))
	for _, d := range c.destinations {
		f := d.form()
		if d.Format == exportconfig.FormatNDJSON && !lined[f] {
			oneLine(texts[f])
			lined[f] = true
		}
		if d.Trace() && texts[f] == nil && !formless[f] {
			if trace, err := c.traceForm(encoded, f); err != nil {
				formless[f] = true
			} else {
				texts[f] = [][]byte{trace}
				defer clear(trace)
			}
		}
		if formless[f] {
			c.engine.fail(c.organization, nil, reason{name: failedWrite}, 1)
			continue
		}
		destinations = append(destinations, d)
	}
	// The destinations that are left are those that have not got the record if pause ends the work.
	c.destinations = destinations
	r := &record{organization: c.organization, requestID: requestID, fields: fields, bytes: recordBytes}
	entries := make([]entry, len(destinations))
	for i, d := range destinations {
		if f := d.form(); r.texts[f].size == 0 {
			text, err := pack(texts[f], pause)
			if err != nil {
				return err
			}
			r.texts[f] = text
			r.bytes += text.held()
		}
		entries[i] = r.entry(d)
		r.bytes += deliveryBytes + d.Size() + cap(entries[i].before)
	}
	if len(destinations) > 0 {
		c.engine.start(r, destinations, entries)
	}
	c.Discard()
	return nil
}

func orNull(body []byte) []byte {
	if len(body) == 0 {
		return []byte(`null`)
	}
	return body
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

// Close sends what waits at once, and ends after shutdownDrain at the latest.
func (e *Engine) Close() {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.closed.Store(true)
	e.hurry()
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
	e.trials.Close()
}

func (e *Engine) Diagnostics() Diagnostics {
	if e == nil {
		return Diagnostics{}
	}
	e.mu.Lock()
	waiting := e.room.taken
	e.mu.Unlock()
	return Diagnostics{
		ReservedBytes: e.bytes.Load(), WaitingBytes: int64(waiting), RoomBytes: int64(e.room.limit), PendingDeliveries: e.pending.Load(),
		Delivered: e.delivered.Load(), Retried: e.retried.Load(), Failed: e.failed.Load(), Dropped: e.dropped.Load(),
	}
}
