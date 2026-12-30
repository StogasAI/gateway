package ingress

import (
	"context"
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
// ctx ends. The step is Question or Export.
func (t *Turns) Send(ctx context.Context, organization string, step Step, bytes int64) error {
	own := &t.receivers.questions
	if step == Export {
		own = &t.receivers.exports
	}
	return t.convey(ctx, own, clientStep{Payer(organization), step}, bytes)
}

func (t *Turns) convey(ctx context.Context, own *queue, client clientStep, bytes int64) error {
	work, now := time.Duration(bytes)*byteTime, time.Now()
	t.mu.Lock()
	return t.take(ctx, own, client, Caller{Client: client.Client}, t.work(own, client, work, now), work, now)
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
}

func (r *receiver) Read(data []byte) (int, error) {
	var work time.Duration
	n, err := r.inflow.read(data, &work, r.receive)
	if n == 0 {
		return n, err
	}
	return n, r.turns.read(r.open, Caller{Client: r.organization}, receiverMessage, work)
}

func (r *receiver) receive(data []byte) (int, error) {
	n, err := r.Conn.Read(data)
	if n == 0 {
		return n, err
	}
	return n, r.turns.convey(r.open, &r.turns.receivers.answers, clientStep{r.organization, receiverBytes}, int64(n))
}

func (r *receiver) Close() error {
	r.closed(net.ErrClosed)
	defer r.ended()
	return r.Conn.Close()
}
