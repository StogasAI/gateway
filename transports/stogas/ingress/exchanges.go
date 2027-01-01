package ingress

import (
	"context"
	"time"
)

const (
	// maxWait is how long a client waits for a key exchange, and a question that can be refused for the
	// next of the network's time.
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
func (t *Turns) Run(ctx context.Context, from Caller, step Step, do func()) error {
	leave, err := t.Enter(ctx, from, step)
	if err != nil {
		return err
	}
	defer leave()
	do()
	return nil
}

// Enter waits for a place for a key exchange and returns what frees it. A TLS handshake needs several,
// and all of them come in the order in which its connection arrived, so that the gateway finishes what
// it began.
func (t *Turns) Enter(ctx context.Context, from Caller, step Step) (leave func(), err error) {
	t.mu.Lock()
	client, e := clientStep{t.known(from.Client), step}, &t.exchanges
	own, _ := e.of(client.Client)
	if e.running < e.places && e.mayHold(own) {
		e.hold(own, 1)
		t.mu.Unlock()
		return t.entered(from, client), nil
	}
	name, order := waiter{clientStep: client}, t.order(client, time.Now())
	if from.conn != nil && step == connection && !client.Customer() {
		name.conn, order = from.conn, from.conn.Order()
	}
	turn := own.join(name, order, from.among(step), 0)
	t.mu.Unlock()

	ctx, cancel := WithWait(ctx)
	defer cancel()
	if err := t.wait(ctx, turn); err != nil {
		if step != connection {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.count(own, client, vainWork, time.Now())
			from.spend(vainWork)
		}
		return nil, err
	}
	return t.entered(from, client), nil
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

func (t *Turns) entered(from Caller, client clientStep) (leave func()) {
	began := time.Now()
	return func() { t.leave(from, client, began) }
}

// leave counts the work for its client, and gives the place to whoever comes first or frees it.
func (t *Turns) leave(from Caller, client clientStep, began time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, now := &t.exchanges, time.Now()
	worked := now.Sub(began)
	own, other := e.of(client.Client)
	t.work(own, client, worked, now)
	from.spend(worked)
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
