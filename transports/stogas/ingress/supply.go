package ingress

import (
	"context"
	"math"
	"time"
)

// Some things come back at a steady rate, and queues of clients share them: the processors' time for
// what connections send, and the network's time for what strangers and the services of customers get. A
// connection takes it before the gateway works on something that has arrived or sends something. Until
// then flow control holds the client back, so nothing is refused, and nothing piles up in the gateway's
// memory.
//
// Each queue has a part that it is sure of. What one of them leaves goes to the others.

// reading is the processors' time for what connections send. Customers are sure of half of it, and
// strangers of the other half, for their new connections and for what comes on the others. So a
// flood of new connections does not hold up a client that the gateway has let in, nor the other way
// round.
type reading struct {
	queues
	arrivals queue // of strangers
}

// traffic is the network's time for what strangers get: the gateway's part of a TLS handshake, and
// answers to requests that nobody has paid for. A flood of one of the two does not hold up the other.
type traffic struct{ greetings, answers queue }

const (
	// readingShare is the most of the processors' time that goes to what connections send.
	readingShare = 1.0 / 4
	// saved is how much of that time is left after a while without work. It is enough for a dozen
	// requests, and what comes at once after a delay holds the requests of others up for less.
	saved = 2 * time.Millisecond
	// slice is how much whoever comes first gets at once, so that somebody who comes before them does
	// not wait for longer. It is also how much work a connection does before it is counted.
	slice = 25 * time.Microsecond
	// mostOwed is the most time that a queue owes (see claim). The next turn waits until all of it has come
	// back, which would take more than a second for what the network's queues save.
	mostOwed = 2 * trafficSlice

	// byteTime is how long a byte for a stranger takes on the network. Together they get 48 Mbit/s of
	// each gateway, so two gateways leave half of what our smallest load balancer sends to customers.
	// A request of a hundred bytes can ask for a thousand times as much. What clients send counts
	// nowhere, because it has gone through the load balancer before the gateway can hold it back.
	byteTime = time.Second / (48e6 / 8)
	// savedTraffic is enough for a megabyte, so that new clients notice nothing in normal times.
	savedTraffic = 1e6 * byteTime
	trafficSlice = 4 * time.Millisecond
	// maxAnswers wait at once, because each holds the memory of its request.
	maxAnswers = 1024
)

func newReading(processors int) reading {
	rate := float64(processors) * readingShare
	all, strangers := newBudget(rate, saved), newBudget(rate/2, saved)
	r := reading{queues: newQueues(0), arrivals: newQueue(0)}
	r.customers.share(slice, newBudget(rate/2, saved), all)
	r.strangers.share(slice, newBudget(rate/4, saved), strangers, all)
	r.arrivals.share(slice, newBudget(rate/4, saved), strangers, all)
	return r
}

func newTraffic() traffic {
	all := newBudget(1, savedTraffic)
	t := traffic{greetings: newQueue(0), answers: newQueue(maxAnswers)}
	t.greetings.share(trafficSlice, newBudget(1./2, savedTraffic), all)
	t.answers.share(trafficSlice, newBudget(1./2, savedTraffic), all)
	return t
}

// share has the clients of a queue wait for time of some budgets: first one that the queue has for
// itself, and then those that it shares, which hold the time of all that share them.
func (q *queue) share(slice time.Duration, budgets ...*budget) { q.slice, q.budgets = slice, budgets }

// budget is time that comes back at a steady rate.
type budget struct {
	rate       float64 // of time that comes back to time that passes
	most, left time.Duration
	at         time.Time
}

func newBudget(rate float64, most time.Duration) *budget {
	return &budget{rate: rate, most: most, left: most, at: time.Now()}
}

func (b *budget) refill(now time.Time) {
	b.left = min(b.left+time.Duration(float64(now.Sub(b.at))*b.rate), b.most)
	b.at = now
}

// spend takes time for the queue from its first budget that has some, and from those that hold the
// time of that one too. It reports whether there was any. With owes it also takes some that
// has yet to come back.
func (q *queue) spend(work time.Duration, now time.Time, owes bool) bool {
	for i, budget := range q.budgets {
		budget.refill(now)
		if left := q.left(i); left < 0 && !(owes && left > -min(budget.most, mostOwed)) {
			continue
		}
		budget.left -= work
		for _, wider := range q.budgets[i+1:] {
			wider.refill(now)
			wider.left -= work
		}
		return true
	}
	return false
}

// left is the time that a queue may take from one of its budgets, of which it leaves some to those that share it.
func (q *queue) left(budget int) time.Duration {
	left := q.budgets[budget].left
	if budget > 0 {
		left -= q.leaves
	}
	return left
}

// reader is the queue in which a client waits until the gateway deals with what it sends.
func (t *Turns) reader(client clientStep) *queue {
	own, _ := t.reading.of(client.Client)
	if client.Step == connection && own == &t.reading.strangers {
		return &t.reading.arrivals
	}
	return own
}

// arrive returns once it is the turn of a client for a new connection, which from now on has a place
// in the order of all handshakes.
func (t *Turns) arrive(ctx context.Context, conn *Conn) error {
	t.mu.Lock()
	client, now := clientStep{t.known(conn.client), connection}, time.Now()
	own := t.reader(client)
	if !client.Customer() && !t.worked(client, now) {
		t.crowd(client.Client, 1, now)
	}
	order := t.work(own, client, arrivalWork, now)
	among := order
	if client.Customer() {
		// An organization's new connections come in the order of their addresses, so that a flood from
		// some of these does not keep out the others.
		among = t.count(own, clientStep{conn.client, connection}, arrivalWork, now)
	}
	conn.order.Store(among.UnixNano())
	return t.take(ctx, own, client, conn.Caller(), order, arrivalWork, now)
}

// read returns once it is a client's turn for some work on what it has sent.
func (t *Turns) read(ctx context.Context, from Caller, step Step, work time.Duration) error {
	t.mu.Lock()
	client, now := clientStep{t.known(from.Client), step}, time.Now()
	own := t.reader(client)
	return t.take(ctx, own, client, from, t.work(own, client, work, now), work, now)
}

// carry returns once the network has time for some bytes that a client gets. Customers never wait.
func (t *Turns) carry(ctx context.Context, from Caller, step Step, bytes int) error {
	t.mu.Lock()
	client, now := clientStep{t.known(from.Client), step}, time.Now()
	if client.Customer() {
		t.mu.Unlock()
		return nil
	}
	own := &t.traffic.answers
	if step == greeting {
		own = &t.traffic.greetings
	}
	work := time.Duration(bytes) * byteTime
	return t.take(ctx, own, client, from, t.work(own, client, work, now), work, now)
}

// take waits in a queue for some of the time that it shares. Its caller holds mu, which it releases.
func (t *Turns) take(ctx context.Context, own *queue, client clientStep, from Caller, order time.Time, work time.Duration, now time.Time) error {
	from.spend(work)
	turn := t.claim(own, client, order, from.among(client.Step), work, now)
	t.mu.Unlock()
	return t.wait(ctx, turn)
}

// claim takes some of the time that a queue shares, or returns the turn to wait for. Whoever comes before
// all that wait there does not wait for the time to come back. The queue then owes it, up to mostOwed, and
// those that wait get theirs later. Its caller holds mu.
func (t *Turns) claim(own *queue, client clientStep, order time.Time, among [2]int64, work time.Duration, now time.Time) *ticket {
	first := own.first()
	ahead := first != nil && order.Before(first.client.order)
	for work > 0 && (first == nil || ahead) && own.spend(min(work, own.slice), now, ahead) {
		work -= own.slice
	}
	if work <= 0 {
		return nil
	}
	turn := own.join(waiter{clientStep: client}, order, among, work)
	if !own.scheduled {
		t.schedule(own, now)
	}
	return turn
}

// grant gives those that come first in a queue the time that has come back.
func (t *Turns) grant(q *queue) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	for turn := q.first(); turn != nil && q.spend(min(turn.needs, q.slice), now, false); turn = q.first() {
		turn.serve(q.slice)
	}
	if q.scheduled = q.stats.Waiting > 0; q.scheduled {
		t.schedule(q, now)
	}
}

// until is the wait until one of the budgets of a queue may have time for it.
func (q *queue) until(now time.Time) time.Duration {
	next := time.Duration(math.MaxInt64)
	for i, budget := range q.budgets {
		budget.refill(now)
		next = min(next, max(0, time.Duration(math.Ceil(float64(-q.left(i))/budget.rate))))
	}
	return next
}

// schedule calls grant once there may be time for a queue. Until then others can only take some, so
// the moment never has to come earlier: Go looks through all of its timers for one that changes.
func (t *Turns) schedule(q *queue, now time.Time) {
	next := q.until(now)
	q.scheduled = true
	if q.timer == nil {
		q.timer = time.AfterFunc(next, func() { t.grant(q) })
	} else {
		q.timer.Reset(next)
	}
}
