package exporter

import (
	"cmp"
	"context"
	"hash/maphash"
	"math"
	"math/rand/v2"
	"net/http"
	"slices"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/processing/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient"
)

const (
	// What a record takes while it waits, beside its texts and the settings of its destinations, and what
	// each of its deliveries adds (TestWaitingRecordsCostWhatTheyTake).
	recordBytes   = 768
	deliveryBytes = 512
	// attemptBytes is what an attempt takes beside the block that it reads. Go 1.27 measured about 13 KiB for one that
	// waits for a connection, mostly goroutine stacks.
	attemptBytes = 20 << 10
	// rememberedReceivers is how many receivers a gateway knows at least, and as many hosts, two for each of 100,000
	// organizations. One takes about 20 bytes.
	rememberedReceivers = 256 << 10
)

// room is what finished records take while they wait for their destinations. Its size is fixed, so that receivers
// that fail take no memory from requests. An organization may hold a quarter of what is still free, as network
// switches share their buffers between ports. So one alone gets a fifth, and something is left for the next one
// however many there are.
type room struct {
	limit, taken int
	held         map[string]int // by organization
	// trials are what records take that came for a receiver that was not up.
	trials int
}

func newRoom(limit int) room { return room{limit: limit, held: map[string]int{}} }

// fits is whether an organization may hold some bytes more. Records for receivers that are not up fill at most half of
// the room, because they may wait for minutes.
func (r *room) fits(organization string, bytes int, trial bool) bool {
	free := r.limit - r.taken
	if trial {
		free = min(free, r.limit/2-r.trials)
	}
	return 4*(r.held[organization]+bytes) <= free
}

// keep counts bytes more that an organization takes of the room, or fewer when they are negative. The
// caller holds e.mu.
func (e *Engine) keep(organization string, bytes int) {
	e.room.taken += bytes
	if e.room.held[organization] += bytes; e.room.held[organization] == 0 {
		delete(e.room.held, organization)
	}
	e.waiting.Add(bytes)
	e.bytes.Add(int64(bytes))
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

// record is a finished record, in each form that its destinations take.
type record struct {
	organization, requestID string
	fields                  recordFields
	texts                   [forms]packed
	// bytes are what it takes of the room until its last delivery has ended, and left how many have not,
	// under Engine.mu. trial is whether one of its receivers was not up when it came.
	bytes, left int
	trial       bool
}

// entry is a record in the form that a destination gets, between what the destination's own settings add: the
// resource of a trace before it, and the end of an NDJSON line after it. Its size counts all three.
type entry struct {
	record        *record
	form          form
	before, after []byte
	size          int64
}

var lineEnd = []byte{'\n'}

func (r *record) entry(d destination) entry {
	e := entry{record: r, form: d.form()}
	e.size = r.texts[e.form].size
	switch {
	case d.Trace():
		e.before = traceResource(d.ResourceAttributes, r.fields.GatewayVersion, e.size)
	case d.Format == exportconfig.FormatNDJSON:
		e.after = lineEnd
	}
	e.size += int64(len(e.before) + len(e.after))
	return e
}

type queueKey struct {
	organization string
	receiver     [64]byte
	// target is the URL that the records' day and hour make of a destination's, for a receiver of batches.
	target string
}

// hash is the key under which the engine remembers a receiver of an organization.
func (e *Engine) hash(key queueKey) uint64 {
	key.target = ""
	return maphash.Comparable(e.seed, key)
}

// queue is what waits for one receiver of an organization.
type queue struct {
	key         queueKey
	destination destination
	waiting     []*batch // in the order in which they go
	// paused are the batches that wait until they go again, and sending is how many are on their way.
	paused  map[*batch]*time.Timer
	sending int
	// wake goes on with the queue once it may send its next batch, or once the time of that is over.
	wake *time.Timer
	// failed is why the last attempt that ended for a reason failed.
	failed reason
	// up is whether the receiver's last attempt got an answer that lasts (Engine.up). Until then one attempt at a time
	// tries it, and its first success lets all batches go.
	up bool
	// failures counts the attempts that failed in a way that passes, each of which began after the one before had
	// failed, which was at failedAt. From the second on the queue waits before each attempt until resumes. So a
	// receiver that is down takes few connections and little of the network's time.
	failures          int
	failedAt, resumes time.Time
}

// batch is the records that a receiver gets in one request. It keeps them from its first attempt to its last, and so
// does their Idempotency-Key, by which a receiver knows a batch that it already has.
type batch struct {
	entries []entry
	size    int64
	// joined is when its first record came, and closes when it takes no more of them.
	joined, closes time.Time
	// tries counts its attempts, which take bytes of the room while they run, and failed is why the last one failed.
	tries, bytes int
	failed       reason
}

// start puts a finished record in the queues of its destinations, as the entry for each. One for which its organization
// has no room goes to none of them, or only to those that are up when another is not.
func (e *Engine) start(r *record, destinations []destination, entries []entry) {
	type delivery struct {
		*queue
		entry entry
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	deliveries := make([]delivery, len(destinations))
	for i, d := range destinations {
		key := queueKey{organization: r.organization, receiver: d.receiver}
		if d.Batches() {
			key.target = d.Target("", r.fields.started())
		}
		q := e.queues[key]
		if q == nil {
			q = &queue{key: key, destination: d, paused: map[*batch]*time.Timer{}, up: e.up.Get(e.hash(key))}
		}
		deliveries[i], r.trial = delivery{q, entries[i]}, r.trial || !q.up
	}
	fits := e.room.fits(r.organization, r.bytes, r.trial)
	if !fits && r.trial {
		deliveries = slices.DeleteFunc(deliveries, func(d delivery) bool { return !d.up })
		r.trial, fits = false, e.room.fits(r.organization, r.bytes, false)
	}
	if !fits {
		deliveries = nil
	}
	e.fail(r.organization, nil, reason{name: failedCapacity}, len(destinations)-len(deliveries))
	if r.left = len(deliveries); r.left == 0 {
		return
	}
	e.keep(r.organization, r.bytes)
	if r.trial {
		e.room.trials += r.bytes
	}
	e.pending.Add(int64(r.left))
	e.deliveries.Add(r.left)
	for _, d := range deliveries {
		e.queues[d.key] = d.queue
		d.add(d.entry, time.Now())
		e.advance(d.queue)
	}
}

// add puts a record in the last batch, or in a new one. A batch takes what comes within batchDelay of its first
// record, up to batchBytes, and a larger record goes alone.
func (q *queue) add(next entry, now time.Time) {
	if len(q.waiting) > 0 {
		if last := q.waiting[len(q.waiting)-1]; now.Before(last.closes) {
			if last.size+next.size <= batchBytes {
				last.entries, last.size = append(last.entries, next), last.size+next.size
				return
			}
			last.closes = now
		}
	}
	b := &batch{entries: []entry{next}, size: next.size, joined: now, closes: now}
	if q.destination.Batches() && b.size < batchBytes {
		b.closes = now.Add(batchDelay)
	}
	q.waiting = append(q.waiting, b)
}

// advance starts the attempts that can begin, and ends the deliveries whose time is over. The caller holds e.mu.
func (e *Engine) advance(q *queue) {
	for len(q.waiting) > 0 {
		b, now := q.waiting[0], time.Now()
		left := b.left(now)
		over := e.ctx.Err() != nil || left <= 0
		if !over {
			// The end of an attempt goes on with the queue, so one that has an attempt can wait for room for another.
			if q.sending == destinationAttempts || q.sending > 0 && (!q.up || !e.room.fits(q.key.organization, b.attemptBytes(), false)) {
				return
			}
			if wait := max(b.closes.Sub(now), q.resumes.Sub(now)); wait > 0 && !e.closed.Load() {
				e.wake(q, min(wait, left))
				return
			}
		}
		// The others stay where they are: moving thousands of pointers takes long while the garbage collector marks.
		q.waiting[0], q.waiting = nil, q.waiting[1:]
		if over {
			e.finish(q, b, attempt{})
			continue
		}
		q.sending++
		e.take(q, b, b.attemptBytes())
		client := e.client
		if !q.up {
			client = e.trials
		}
		go e.send(q, b, client)
	}
	if q.sending == 0 && len(q.paused) == 0 {
		if q.wake != nil {
			q.wake.Stop()
		}
		delete(e.queues, q.key)
	}
}

// wake goes on with a queue after a wait, and no longer after the one that was set before. The caller holds e.mu.
func (e *Engine) wake(q *queue, wait time.Duration) {
	if q.wake != nil {
		q.wake.Reset(wait)
		return
	}
	q.wake = time.AfterFunc(wait, func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.queues[q.key] == q {
			e.advance(q)
		}
	})
}

// take counts bytes that a batch's attempt takes of the room. The caller holds e.mu.
func (e *Engine) take(q *queue, b *batch, bytes int) {
	b.bytes += bytes
	e.keep(q.key.organization, bytes)
}

// left is how much of its time a batch still has.
func (b *batch) left(now time.Time) time.Duration { return deliveryWindow - now.Sub(b.joined) }

// send makes one attempt at a batch. A failure that passes sends it again after a wait, as OpenTelemetry's exporters do,
// or after as long as the receiver asks for if that is longer.
func (e *Engine) send(q *queue, b *batch, client deliveryClient) {
	began := time.Now()
	result := e.attempt(q, b, client)
	e.mu.Lock()
	defer e.mu.Unlock()
	q.sending--
	e.take(q, b, -b.bytes)
	if b.tries++; b.tries > 1 {
		e.retried.Add(uint64(len(b.entries)))
	}
	// The gateway's own lack of room says less than anything that the receiver did.
	if result.failed.name == failedCapacity {
		result.failed = cmp.Or(b.failed, q.failed, result.failed)
	}
	if result.delivered || result.failed != (reason{}) {
		q.failed = result.failed
	}
	b.failed = cmp.Or(result.failed, b.failed)
	now := time.Now()
	switch {
	case result.busy: // says nothing about the receiver
	case result.delivered || result.failed != (reason{}) && !result.retryable:
		q.up, q.failures, q.resumes = true, 0, time.Time{}
	default:
		q.up = false
		if began.Before(q.failedAt) {
			break
		}
		if q.failures, q.failedAt = q.failures+1, now; q.failures > 1 {
			q.resumes = now.Add(max(retryWait(q.failures-1), min(result.retryAfter, maxRetryDelay)))
		}
	}
	e.up.Put(e.hash(q.key), q.up)
	if wait := max(retryWait(b.tries), result.retryAfter); result.retryable && !e.closed.Load() && wait < b.left(now) {
		q.paused[b] = time.AfterFunc(wait, func() { e.resume(q, b) })
	} else {
		e.finish(q, b, result)
	}
	e.advance(q)
}

// retryWait is the wait before the next attempt after some that failed.
func retryWait(failed int) time.Duration {
	wait := float64(retryDelay) * math.Pow(1.5, float64(failed-1))
	return time.Duration(min(wait, float64(maxRetryDelay)) * (0.5 + rand.Float64()))
}

// attempt sends a batch once.
func (e *Engine) attempt(q *queue, b *batch, client deliveryClient) attempt {
	organization, d := q.key.organization, q.destination
	ctx, cancel := context.WithDeadline(e.ctx, b.joined.Add(deliveryWindow))
	defer cancel()
	credentials, err := client.signIn(ctx, organization, d.SigV4)
	if err != nil {
		return failedAttempt(ctx, err)
	}
	bytes := b.size
	if d.Encoding() != "" {
		bytes = b.packed()
	}
	if err := client.Send(ctx, organization, bytes, false); err != nil {
		return busyAttempt(ctx, err)
	}
	var request *http.Request
	err = client.Work(ctx, organization, int(b.size), func(place webhookclient.Place) (err error) {
		if d.Encoding() != "" {
			e.mu.Lock()
			e.take(q, b, int(bytes))
			e.mu.Unlock()
		}
		request, err = client.request(ctx, d, b.entries, bytes, credentials, place.Pause)
		return err
	})
	if err != nil {
		client.Unsent(organization, bytes)
		return busyAttempt(ctx, err)
	}
	client.Unsent(organization, bytes-request.ContentLength)
	return client.call(ctx, organization, d, request)
}

// attemptBytes is what an attempt takes beside the body that it compresses.
func (b *batch) attemptBytes() int { return attemptBytes + int(min(b.size, blockBytes)) }

// packed is what the texts of the batch take, and about as much as they take as a gzip member.
func (b *batch) packed() (bytes int64) {
	for _, e := range b.entries {
		bytes += int64(e.record.texts[e.form].held())
	}
	return bytes
}

// resume sends a batch again, before those that came after it.
func (e *Engine) resume(q *queue, b *batch) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if _, pauses := q.paused[b]; pauses {
		delete(q.paused, b)
		q.waiting = slices.Insert(q.waiting, 0, b)
		e.advance(q)
	}
}

// hurry sends everything that waits now. The caller holds e.mu.
func (e *Engine) hurry() {
	for _, q := range e.queues {
		for b, timer := range q.paused {
			timer.Stop()
			q.waiting = append(q.waiting, b)
		}
		clear(q.paused)
		e.advance(q)
	}
}

// stop ends the deliveries that wait once the engine ends. Attempts end by themselves.
func (e *Engine) stop() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.hurry()
}

// finish ends the deliveries of a batch. A receiver of traces does not say whose spans it rejected, so each one
// counts for a record until none is left. The caller holds e.mu.
func (e *Engine) finish(q *queue, b *batch, result attempt) {
	why := cmp.Or(result.failed, b.failed, q.failed)
	if why == (reason{}) {
		why.name = webhookclient.FailedTimeout
		if e.ctx.Err() != nil {
			why.name = failedStop
		}
	}
	if result.delivered || !why.ours() {
		e.note(q.key.organization, q.destination.host, result.delivered && result.rejected <= 0)
	}
	for _, en := range b.entries {
		switch {
		case !result.delivered:
			e.fail(q.key.organization, &q.destination, why, 1)
		case result.rejected > 0:
			result.rejected--
			e.fail(q.key.organization, &q.destination, reason{name: failedSpans}, 1)
		default:
			e.delivered.Add(1)
		}
		if en.record.left--; en.record.left == 0 {
			e.keep(q.key.organization, -en.record.bytes)
			if en.record.trial {
				e.room.trials -= en.record.bytes
			}
		}
		e.end()
	}
}
