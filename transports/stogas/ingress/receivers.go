package ingress

import (
	"context"
	"math/bits"
	"net"
	"time"
)

// receivers is the network's time for the services that customers name: for the questions of screening,
// for exports, and for what the services answer. The policies of one request can name hundreds of them,
// so a few kilobytes from a client become megabytes, on the way out that all gateways share for their
// calls to providers. Somebody waits for a question and nobody for an export, so neither holds up the
// other.
type receivers struct{ questions, exports, answers queue }

// Receivers get as much of the network as strangers do (byteTime), in each direction. The questions of
// a few large requests pass at once.
const savedQuestions = 4 * savedTraffic

func newReceivers() receivers {
	all := newBudget(1, savedQuestions)
	r := receivers{questions: newQueue(0), exports: newQueue(0), answers: newQueue(0)}
	r.questions.share(trafficSlice, newBudget(1./2, savedQuestions), all)
	r.exports.share(trafficSlice, newBudget(1./2, savedTraffic), all)
	r.answers.share(trafficSlice, newBudget(1, savedTraffic))
	return r
}

// ReceiverDiagnostics are about the bytes that the services of customers get and send, each as the time
// that it takes on the network.
type ReceiverDiagnostics struct {
	Questions QueueDiagnostics `json:"questions"`
	Exports   QueueDiagnostics `json:"exports"`
	Answers   QueueDiagnostics `json:"answers"`
}

// Send returns once the network has time for some bytes that services of an organization get, or once
// ctx ends. The step is Question or Export. The smaller ones of an organization come before the larger, as
// in the processors' share, so one large file does not hold up every small request beside it. Those that are
// refusable come after all others, and get ErrBusy once the network has had no time for them for maxWait.
func (t *Turns) Send(ctx context.Context, organization string, step Step, bytes int64, refusable bool) error {
	own, among := &t.receivers.questions, [2]int64{0, int64(bits.Len64(uint64(bytes)) / 2)}
	if step == Export {
		own = &t.receivers.exports
	}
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
	// owes is the work on what the service has sent, and owed its bytes, that no turn has counted yet.
	owes time.Duration
	owed int64
}

// uncounted is less than one packet. A service can send each byte of an answer on its own, and a turn for
// each would be more work than the byte.
const uncounted = 1 << 10

func (r *receiver) Read(data []byte) (int, error) {
	n, err := r.inflow.read(data, &r.owes, r.receive)
	if n == 0 || r.owes < slice && r.owed < uncounted {
		return n, err
	}
	work, bytes := r.owes, r.owed
	r.owes, r.owed = 0, 0
	if bytes > 0 {
		if err := r.turns.receive(r.open, r.organization, bytes); err != nil {
			return 0, err
		}
	}
	if err := r.turns.read(r.open, Caller{Client: r.organization}, receiverMessage, work); err != nil {
		return 0, err
	}
	return n, nil
}

// receive returns once the network has time for some bytes that a service of an organization has sent.
func (t *Turns) receive(ctx context.Context, organization Client, bytes int64) error {
	own, client := &t.receivers.answers, clientStep{organization, receiverBytes}
	work, now := time.Duration(bytes)*byteTime, time.Now()
	t.mu.Lock()
	return t.take(ctx, own, client, Caller{Client: organization}, t.work(own, client, work, now), work, now)
}

func (r *receiver) receive(data []byte) (int, error) {
	n, err := r.Conn.Read(data)
	r.owed += int64(n)
	return n, err
}

func (r *receiver) Close() error {
	r.closed(net.ErrClosed)
	defer r.ended()
	return r.Conn.Close()
}
