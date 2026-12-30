package ingress

import (
	"context"
	"errors"
	"math"
	"net/netip"
	"runtime"
	"sync"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/recent"
)

// ErrBusy refuses a client whose turn did not come in time, or who has had the most while too many
// wait. It may come back.
var ErrBusy = errors.New("too many clients wait for their turn")

const (
	// Of the work that counts against a client half is forgotten after each halfLife, and the rest once
	// it is less than what any step takes. So a millisecond counts for 13 minutes and an hour for one
	// hour, and among clients that never pause, whoever takes more comes later. Each address of a flood
	// comes before a new client only once in that time.
	halfLife  = 2 * time.Minute
	forgotten = 10 * time.Microsecond
	// The steps that keep their recent work, of several for each client, the organizations that stay
	// known as customers, the addresses that keep theirs, and the networks that keep the number of their
	// strangers, which is all that IPv4 has.
	rememberedSteps     = 262_144
	rememberedCustomers = 65_536
	rememberedPayers    = 65_536
	rememberedNetworks  = 65_536
)

// Turns decides whose turn it is while clients ask for more than the gateway does for them at once.
// It is about the work that comes before anyone has paid for it: exchanging keys, for connections
// and encrypted sessions, and dealing with what a connection sends. The first gets half of the
// processors at most and the second a quarter. So the rest stays for the requests that are
// admitted, whatever clients send and from however many addresses. What the gateway sends to
// strangers, and to the services that customers name, gets only a part of the network.
//
// Those that find no room wait in two queues, one for clients that have paid for a request and one
// for all others. While both wait, each gets the same time, so no number of strangers can keep
// customers out, and no customer the new ones. In a queue the client with the least recent work
// comes first, as CockroachDB's admission control orders tenants.
//
// An attacker with many addresses is a new client with each. So the work of a stranger counts as many
// times as strangers have come from its network lately without a payment. Then a flood from millions of
// addresses, whether of one network or of a botnet that has some in most, comes after a new client
// from anywhere else.
type Turns struct {
	mu        sync.Mutex
	exchanges exchanges
	reading   reading
	traffic   traffic
	receivers receivers
	// until is when the recent work of a client for a step stops counting against it.
	until *recent.Map[clientStep, time.Time]
	// customers are the organizations that have paid for a request, and payers those that paid for one
	// from an address last.
	customers *recent.Map[string, bool]
	payers    *recent.Map[netip.Addr, string]
	// crowds is until when the strangers of a network count. Half of them are forgotten after each
	// halfLife, as work is.
	crowds *recent.Map[netip.Addr, time.Time]
}

func NewTurns() *Turns { return newTurns(runtime.GOMAXPROCS(0)) }

func newTurns(processors int) *Turns {
	return &Turns{
		exchanges: newExchanges(processors), reading: newReading(processors), traffic: newTraffic(), receivers: newReceivers(),
		until:     recent.NewMap[clientStep, time.Time](rememberedSteps),
		customers: recent.NewMap[string, bool](rememberedCustomers), payers: recent.NewMap[netip.Addr, string](rememberedPayers),
		crowds: recent.NewMap[netip.Addr, time.Time](rememberedNetworks),
	}
}

// Diagnostics are what waits for each kind of work, and what each has taken.
type Diagnostics struct {
	KeyExchanges ExchangeDiagnostics `json:"keyExchanges"`
	Reading      ReadingDiagnostics  `json:"reading"`
	Traffic      TrafficDiagnostics  `json:"traffic"`
	Receivers    ReceiverDiagnostics `json:"receivers"`
}

// ReadingDiagnostics are about what connections send, the new ones of strangers on their own.
type ReadingDiagnostics struct {
	QueuesDiagnostics
	Arrivals QueueDiagnostics `json:"arrivals"`
}

// TrafficDiagnostics are about the bytes that strangers get, each as the time that it takes on the
// network: those of TLS handshakes, and those of answers that nobody has paid for.
type TrafficDiagnostics struct {
	Greetings QueueDiagnostics `json:"greetings"`
	Answers   QueueDiagnostics `json:"answers"`
}

func (t *Turns) Diagnostics() Diagnostics {
	t.mu.Lock()
	defer t.mu.Unlock()
	return Diagnostics{
		KeyExchanges: ExchangeDiagnostics{Places: t.exchanges.places, Running: t.exchanges.running, QueuesDiagnostics: t.exchanges.diagnostics()},
		Reading:      ReadingDiagnostics{QueuesDiagnostics: t.reading.diagnostics(), Arrivals: t.reading.arrivals.stats},
		Traffic:      TrafficDiagnostics{Greetings: t.traffic.greetings.stats, Answers: t.traffic.answers.stats},
		Receivers:    ReceiverDiagnostics{Questions: t.receivers.questions.stats, Exports: t.receivers.exports.stats, Answers: t.receivers.answers.stats},
	}
}

// paid remembers that an organization paid for a request of a client.
func (t *Turns) paid(client Client, organization string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.customers.Put(organization, true)
	if !client.address.IsValid() {
		return
	}
	if t.payers.Get(client.address) == "" {
		t.crowd(client, -1, time.Now())
	}
	t.payers.Put(client.address, organization)
}

// Known is the organization that last paid for a request from the address of a client, if any did.
func (t *Turns) Known(client Client) Client {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.known(client)
}

// Callers of all below hold mu.

func (t *Turns) known(client Client) Client {
	if payer := t.payers.Get(client.address); payer != "" {
		return Payer(payer)
	}
	return client
}

// crowd counts a stranger among those of its network, or no longer.
func (t *Turns) crowd(client Client, more float64, now time.Time) {
	network := client.network()
	if !network.IsValid() {
		return
	}
	size := math.Exp2(max(0, float64(t.crowds.Get(network).Sub(now)))/float64(halfLife)) + more
	t.crowds.Put(network, now.Add(time.Duration(math.Log2(max(1, size))*float64(halfLife))))
}

// order is where a client comes in a queue: the later the more recent work it has, and a stranger also
// the later the more others have come from its network, because their time is in the middle of both. All
// of it halves at the same pace, so clients stay in their order while they wait.
func (t *Turns) order(client clientStep, now time.Time) time.Time {
	order := later(t.until.Get(client), now)
	if !client.Customer() {
		order = order.Add(later(t.crowds.Get(client.network()), now).Sub(order) / 2)
	}
	return order
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// work counts what a client gets, and returns its order in the queue from now on.
func (t *Turns) work(q *queue, client clientStep, work time.Duration, now time.Time) (order time.Time) {
	q.stats.Completed++
	q.stats.WorkMicros += uint64(work.Microseconds())
	return t.count(q, client, work, now)
}

// count adds work to what counts against a client, in the queue in which it waits for more of it.
func (t *Turns) count(q *queue, client clientStep, work time.Duration, now time.Time) (order time.Time) {
	recent := float64(work) / float64(forgotten)
	if t.worked(client, now) {
		recent += math.Exp2(float64(t.until.Get(client).Sub(now)) / float64(halfLife))
	}
	t.until.Put(client, now.Add(time.Duration(math.Log2(max(1, recent))*float64(halfLife))))
	order = t.order(client, now)
	q.reorder(client, order)
	return order
}

// worked is whether recent work counts against a client.
func (t *Turns) worked(client clientStep, now time.Time) bool { return t.until.Get(client).After(now) }

// wait returns once a client has its turn, is refused it, or ctx ends.
func (t *Turns) wait(ctx context.Context, turn *ticket) (err error) {
	started := time.Now()
	select {
	case <-turn.decided:
	case <-ctx.Done():
	}
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	stats := &turn.queue.stats
	stats.WaitMicros += uint64(now.Sub(started).Microseconds())
	switch {
	case turn.admitted:
		// It has its turn, even when its wait ended in the same moment.
		return nil
	case turn.refused:
		err = ErrBusy
	default:
		turn.leave()
		err = context.Cause(ctx)
	}
	if errors.Is(err, ErrBusy) {
		stats.Refused++
		at := now.UTC()
		stats.LastRefusedAt = &at
	}
	return err
}
