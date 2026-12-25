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
	// comes before a new client only once in that time, and it takes some hundred thousand addresses to
	// keep the new clients out.
	halfLife  = 2 * time.Minute
	forgotten = 10 * time.Microsecond
	// The steps that keep their recent work, of several for each client, and the addresses that keep
	// their payer.
	rememberedSteps  = 262_144
	rememberedPayers = 65_536
)

// Turns decides whose turn it is while clients ask for more than the gateway does for them at once.
// It is about the work that comes before anyone has paid for it: exchanging keys, for connections
// and encrypted sessions, and dealing with what a connection sends. The first gets half of the
// processors at most and the second a quarter. So the rest stays for the requests that are
// admitted, whatever clients send and from however many addresses. What the gateway sends to
// strangers gets only a part of the network.
//
// Those that find no room wait in two queues, one for clients that have paid for a request and one
// for all others. While both wait, each gets the same time, so no number of strangers can keep
// customers out, and no customer the new ones. In a queue the client with the least recent work
// comes first, as CockroachDB's admission control orders tenants.
type Turns struct {
	mu        sync.Mutex
	exchanges exchanges
	reading   reading
	traffic   traffic
	// until is when the recent work of a client for a step stops counting against it.
	until *recent.Map[clientStep, time.Time]
	// payers are the organizations that paid for a request from an address last.
	payers *recent.Map[netip.Addr, string]
}

func NewTurns() *Turns { return newTurns(runtime.GOMAXPROCS(0)) }

func newTurns(processors int) *Turns {
	return &Turns{
		exchanges: newExchanges(processors), reading: newReading(processors), traffic: newTraffic(),
		until: recent.NewMap[clientStep, time.Time](rememberedSteps), payers: recent.NewMap[netip.Addr, string](rememberedPayers),
	}
}

// Diagnostics are what waits for each kind of work, and what each has taken.
type Diagnostics struct {
	KeyExchanges ExchangeDiagnostics `json:"keyExchanges"`
	Reading      ReadingDiagnostics  `json:"reading"`
	Traffic      TrafficDiagnostics  `json:"traffic"`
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
	}
}

// paid remembers that an organization paid for a request of a client.
func (t *Turns) paid(client Client, organization string) {
	if !client.address.IsValid() {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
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

// work counts what a client gets, and returns until when it and its recent work count.
func (t *Turns) work(q *queue, client clientStep, work time.Duration, now time.Time) (until time.Time) {
	q.stats.Completed++
	q.stats.WorkMicros += uint64(work.Microseconds())
	return t.count(q, client, work, now)
}

// count adds work to what counts against a client, in the queue in which it waits for more of it. The
// order in which the work of two clients is forgotten stays the same while it halves, so a queue
// stays sorted.
func (t *Turns) count(q *queue, client clientStep, work time.Duration, now time.Time) (until time.Time) {
	recent := float64(work) / float64(forgotten)
	if before := t.workUntil(client, now); !before.IsZero() {
		recent += math.Exp2(float64(before.Sub(now)) / float64(halfLife))
	}
	until = now.Add(time.Duration(math.Log2(max(1, recent)) * float64(halfLife)))
	t.until.Put(client, until)
	q.reorder(client, until)
	return until
}

// workUntil is when the recent work of a client stops counting, or zero once it has.
func (t *Turns) workUntil(client clientStep, now time.Time) time.Time {
	if until := t.until.Get(client); until.After(now) {
		return until
	}
	return time.Time{}
}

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
