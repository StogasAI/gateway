package ingress

import (
	"context"
	"time"
)

const (
	// maxWait is how long a client waits for a key exchange.
	maxWait = 5 * time.Second
	// maxWaiting is how many key exchanges wait at once in each of the two queues. The places get
	// through them in about a second, and each holds memory until then.
	maxWaiting = 1024
	// vainWork is what a wait in vain counts, unless it was for a new connection, which has counted
	// already. Otherwise whoever was refused would come back as a new client. In a flood that would be
	// most. It is what the refusal takes, a tenth of a key exchange, so whoever had one comes later.
	vainWork = requestWork
)

// exchanges are the key exchanges that run at once and those that wait, with the checks of unknown
// tokens among them. Each takes a processor for up to several milliseconds, a thousand times as long
// as any other start of a request, and most in native code, where each would otherwise also get a
// thread of its own beside those that run Go. So each has one of a few places until it is done.
type exchanges struct {
	places, running int
	// strangers hold half of the places at most, so that some are left for customers, or their
	// processors for other work.
	strangersRunning int
	queues
	// worked is how long the places have worked for customers more than for strangers, or less. A
	// queue in which nobody waited starts where the other one is, because nobody can save up time.
	worked time.Duration
}

func newExchanges(processors int) exchanges {
	return exchanges{places: max(1, processors/2), queues: newQueues(maxWaiting)}
}

type ExchangeDiagnostics struct {
	// Places is how many key exchanges and token checks run at once.
	Places  int `json:"places"`
	Running int `json:"running"`
	QueuesDiagnostics
}

// WithWait bounds how long a client waits, over everything that it waits for.
func WithWait(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeoutCause(ctx, maxWait, ErrBusy)
}

// Run does one key exchange of a client once it has a place.
func (t *Turns) Run(ctx context.Context, client Client, step Step, do func()) error {
	leave, err := t.Enter(ctx, client, step)
	if err != nil {
		return err
	}
	defer leave()
	do()
	return nil
}

// Enter waits for a place for a key exchange and returns what frees it.
func (t *Turns) Enter(ctx context.Context, from Client, step Step) (leave func(), err error) {
	return t.enter(ctx, from, step, nil)
}

// enter does the same for a TLS handshake, which has a connection and needs several places. All of
// them come in the order in which it arrived, so that the gateway finishes what it began.
func (t *Turns) enter(ctx context.Context, from Client, step Step, conn *Conn) (leave func(), err error) {
	t.mu.Lock()
	client, e := clientStep{t.known(from), step}, &t.exchanges
	own, _ := e.of(client.Client)
	if e.running < e.places && e.mayHold(own) {
		e.hold(own, 1)
		t.mu.Unlock()
		return t.entered(client), nil
	}
	order := t.order(client, time.Now())
	if conn != nil {
		order = conn.Order()
	}
	turn := own.join(waiter{client, conn}, order, 0)
	t.mu.Unlock()

	ctx, cancel := WithWait(ctx)
	defer cancel()
	if err := t.wait(ctx, turn); err != nil {
		if conn == nil {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.count(own, client, vainWork, time.Now())
		}
		return nil, err
	}
	return t.entered(client), nil
}

// mayHold is whether clients of a queue may hold one place more.
func (e *exchanges) mayHold(q *queue) bool {
	return q == &e.customers || e.strangersRunning < max(1, e.places/2)
}

func (e *exchanges) hold(q *queue, places int) {
	e.running += places
	if q == &e.strangers {
		e.strangersRunning += places
	}
}

func (t *Turns) entered(client clientStep) (leave func()) {
	began := time.Now()
	return func() { t.leave(client, began) }
}

// leave counts the work for its client, and gives the place to whoever comes first or frees it.
func (t *Turns) leave(client clientStep, began time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, now := &t.exchanges, time.Now()
	worked := now.Sub(began)
	own, other := e.of(client.Client)
	t.work(own, client, worked, now)
	if other.stats.Waiting == 0 {
		e.worked = 0
	} else if own == &e.customers {
		e.worked += worked
	} else {
		e.worked -= worked
	}
	e.hold(own, -1)
	first, second := e.customers.first(), e.strangers.first()
	if first == nil || second != nil && e.worked > 0 {
		first, second = second, first
	}
	for _, turn := range []*ticket{first, second} {
		if turn != nil && e.mayHold(turn.queue) {
			e.hold(turn.queue, 1)
			turn.serve(0)
			return
		}
	}
}
