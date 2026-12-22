package channel

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"time"
)

// exchangeWait is how long a client waits for a place, before it hears that it should come back.
const exchangeWait = 5 * time.Second

// exchanges runs the key exchanges of encrypted sessions: their setups, and the turns of their
// ratchets. One takes a processor for up to several milliseconds, a thousand times as long as any
// other start of a request, and comes before the gateway knows the account. So they get half of the
// processors at most, and the other half stays for what is already admitted. In native code each
// would otherwise also get a thread of its own, beside those that run Go.
//
// When more wait, the addresses of the clients take turns, so an address that sends a thousand of
// them holds another one up by a single exchange.
type exchanges struct {
	mu sync.Mutex
	// queues holds what waits for each address, and turns the addresses that wait, the next first.
	queues map[netip.Addr][]chan struct{}
	turns  []netip.Addr
	stats  ExchangeDiagnostics
}

type ExchangeDiagnostics struct {
	// Places is how many run at once.
	Places    int    `json:"places"`
	Running   int    `json:"running"`
	Waiting   int    `json:"waiting"`
	Completed uint64 `json:"completed"`
	// Waited counts those that found every place taken, and Refused those of them that got none
	// within exchangeWait.
	Waited        uint64     `json:"waited"`
	WaitMicros    uint64     `json:"waitMicros"`
	Refused       uint64     `json:"refused"`
	LastRefusedAt *time.Time `json:"lastRefusedAt,omitempty"`
}

func newExchanges() *exchanges {
	return &exchanges{queues: make(map[netip.Addr][]chan struct{}), stats: ExchangeDiagnostics{Places: max(1, runtime.GOMAXPROCS(0)/2)}}
}

// waitForExchange bounds how long a client waits, over everything that it waits for.
func waitForExchange(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeoutCause(ctx, exchangeWait, ErrSessionCapacity)
}

// run does one key exchange of a client once it has a place.
func (e *exchanges) run(ctx context.Context, client netip.Addr, do func()) error {
	ctx, cancel := waitForExchange(ctx)
	defer cancel()
	if err := e.enter(ctx, client); err != nil {
		return err
	}
	defer e.leave()
	do()
	return nil
}

func (e *exchanges) enter(ctx context.Context, client netip.Addr) error {
	e.mu.Lock()
	if e.stats.Running < e.stats.Places {
		e.stats.Running++
		e.mu.Unlock()
		return nil
	}
	ready := make(chan struct{})
	if e.queues[client] == nil {
		e.turns = append(e.turns, client)
	}
	e.queues[client] = append(e.queues[client], ready)
	e.stats.Waited++
	e.stats.Waiting++
	e.mu.Unlock()

	started := time.Now()
	select {
	case <-ready:
	case <-ctx.Done():
	}
	now := time.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stats.WaitMicros += uint64(now.Sub(started).Microseconds())
	at := slices.Index(e.queues[client], ready)
	if at < 0 {
		// It has its place, even when its wait ended in the same moment.
		return nil
	}
	e.stats.Waiting--
	if e.queues[client] = slices.Delete(e.queues[client], at, at+1); len(e.queues[client]) == 0 {
		delete(e.queues, client)
		e.turns = slices.DeleteFunc(e.turns, func(waiting netip.Addr) bool { return waiting == client })
	}
	err := context.Cause(ctx)
	if errors.Is(err, ErrSessionCapacity) {
		e.stats.Refused++
		now = now.UTC()
		e.stats.LastRefusedAt = &now
	}
	return err
}

// leave gives the place to the first exchange of the next address, or frees it.
func (e *exchanges) leave() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stats.Completed++
	if len(e.turns) == 0 {
		e.stats.Running--
		return
	}
	client := e.turns[0]
	e.turns = e.turns[1:]
	queue := e.queues[client]
	close(queue[0])
	e.stats.Waiting--
	if len(queue) == 1 {
		delete(e.queues, client)
		return
	}
	e.queues[client] = queue[1:]
	e.turns = append(e.turns, client)
}

func (e *exchanges) diagnostics() ExchangeDiagnostics {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.stats
}
