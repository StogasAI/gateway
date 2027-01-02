package ingress

import (
	"context"
	"math/bits"
	"net"
	"sync/atomic"
	"time"
)

// receivers is the network's time for the services that customers name: for the questions of screening,
// for exports, and for what the services answer. The policies of one request can name hundreds of them,
// so a few kilobytes from a client become megabytes, on the way out that all gateways share for their
// calls to providers. Somebody waits for a question and nobody for an export, so neither holds up the
// other. Nor do exports to services that do not answer hold up those to services that do.
type receivers struct{ questions, exports, trials, answers queue }

// Receivers get as much of the network as strangers do (byteTime), in each direction. The questions of
// a few large requests pass at once.
const savedQuestions = 4 * savedTraffic

func newReceivers() receivers {
	all := newBudget(1, savedQuestions)
	r := receivers{questions: newQueue(0), exports: newQueue(0), trials: newQueue(0), answers: newQueue(0)}
	r.questions.share(trafficSlice, newBudget(1./2, savedQuestions), all)
	r.exports.share(trafficSlice, newBudget(3./8, savedTraffic), all)
	// Trials take only what would otherwise be lost, because the others have saved all that they can.
	r.trials.share(trafficSlice, newBudget(1./8, savedTraffic), all)
	r.trials.leaves = all.most - mostOwed
	r.answers.share(trafficSlice, newBudget(1, savedTraffic))
	return r
}

// ReceiverDiagnostics are about the bytes that the services of customers get and send, each as the time
// that it takes on the network.
type ReceiverDiagnostics struct {
	Questions QueueDiagnostics `json:"questions"`
	Exports   QueueDiagnostics `json:"exports"`
	Trials    QueueDiagnostics `json:"trials"`
	Answers   QueueDiagnostics `json:"answers"`
}

// Send returns once the network has time for some bytes that services of an organization get, or once
// ctx ends. The step is Question, Export or Trial. The smaller ones of an organization come before the larger, as
// in the processors' share, so one large file does not hold up every small request beside it. Those that are
// refusable come after all others, and get ErrBusy once the network has had no time for them for maxWait.
func (t *Turns) Send(ctx context.Context, organization string, step Step, bytes int64, refusable bool) error {
	own, among := t.receivers.sends(step), [2]int64{0, int64(bits.Len64(uint64(bytes)) / 2)}
	if refusable {
		among[0] = 1
	}
	client, work, now := clientStep{Payer(organization), step}, time.Duration(bytes)*byteTime, time.Now()
	t.mu.Lock()
	turn := t.claim(own, client, t.work(own, client, work, now), among, work, now)
	if turn != nil && refusable {
		turn.late = time.AfterFunc(maxWait, func() { t.abandon(turn, ErrBusy) })
	}
	t.mu.Unlock()
	return t.wait(ctx, turn)
}

// Unsent gives back the time for bytes that Send took it for and that did not leave, because a service was down or
// answered early. Otherwise the services that are down would use up the time of all others.
func (t *Turns) Unsent(organization string, step Step, bytes int64) {
	if bytes <= 0 {
		return
	}
	own, client := t.receivers.sends(step), clientStep{Payer(organization), step}
	work, now := time.Duration(bytes)*byteTime, time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.count(own, client, -work, now)
	own.stats.WorkMicros -= uint64(work.Microseconds())
	for _, budget := range own.budgets {
		budget.refill(now)
		budget.left = min(budget.left+work, budget.most)
	}
	if own.scheduled {
		t.schedule(own, now)
	}
}

// sends is the queue for what services get in a step, which is Question, Export or Trial.
func (r *receivers) sends(step Step) *queue {
	switch step {
	case Export:
		return &r.exports
	case Trial:
		return &r.trials
	}
	return &r.questions
}

// Receiver returns the gateway's side of a connection to a service of an organization. The service can
// make the gateway work on what it sends as any client can. So the gateway deals with it once it is the
// organization's turn, among all that customers' clients send. Closing the connection calls ended.
func (t *Turns) Receiver(socket net.Conn, organization string, ended func()) net.Conn {
	r := &receiver{Conn: socket, inflow: newInflow(), turns: t, organization: Payer(organization), ended: ended}
	r.open, r.closed = context.WithCancelCause(context.Background())
	return r
}

type receiver struct {
	net.Conn
	inflow
	turns        *Turns
	organization Client
	open         context.Context // ends when the connection closes
	closed       context.CancelCauseFunc
	ended        func()
	// pieces is how often a read took all that had come, since the gateway last sent something. began is when
	// the first of those ended, emptied whether the last read was one, and later what waits before the next.
	pieces  atomic.Int64
	began   time.Time
	emptied bool
	later   *time.Timer
}

func (r *receiver) Read(data []byte) (int, error) {
	var work time.Duration
	n, err := r.inflow.read(data, &work, r.receive)
	if n == 0 {
		return n, err
	}
	return n, r.turns.read(r.open, Caller{Client: r.organization}, receiverMessage, work)
}

// promptPieces is how many pieces of an answer the gateway reads as they come. Usual answers have fewer.
const promptPieces = 16

// receive reads what the service has sent, once the network has time for it. A service can send an answer a
// byte at a time, and waking up for a byte costs the gateway more than the byte. So each later piece first waits
// for an eighth of the time since the answer began. What is left of the answer then takes a few dozen reads, and
// comes at most an eighth later. All waits of a connection share a timer, because a goroutine that allocates during
// a garbage collection has to take part in it, and with thousands of them nothing else would run until its end.
func (r *receiver) receive(data []byte) (int, error) {
	if r.emptied && r.pieces.Load() >= promptPieces {
		wait := time.Since(r.began) / 8
		if r.later == nil {
			r.later = time.NewTimer(wait)
		} else {
			r.later.Reset(wait)
		}
		select {
		case <-r.later.C:
		case <-r.open.Done():
			return 0, net.ErrClosed
		}
	}
	n, err := r.Conn.Read(data)
	if r.emptied = n < len(data); r.emptied && r.pieces.Add(1) == 1 {
		r.began = time.Now()
	}
	if n == 0 {
		return n, err
	}
	return n, r.turns.receive(r.open, r.organization, int64(n))
}

// receive returns once the network has time for some bytes that a service of an organization has sent.
func (t *Turns) receive(ctx context.Context, organization Client, bytes int64) error {
	own, client := &t.receivers.answers, clientStep{organization, receiverBytes}
	work, now := time.Duration(bytes)*byteTime, time.Now()
	t.mu.Lock()
	return t.take(ctx, own, client, Caller{Client: organization}, t.work(own, client, work, now), work, now)
}

// Write sends a question or a part of one, which what comes next answers.
func (r *receiver) Write(data []byte) (int, error) {
	r.pieces.Store(0)
	return r.Conn.Write(data)
}

func (r *receiver) Close() error {
	r.closed(net.ErrClosed)
	defer r.ended()
	return r.Conn.Close()
}
