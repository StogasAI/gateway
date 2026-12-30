package ingress

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// processors is as many as a gateway's machine has, so that no result depends on the one that runs the
// tests. A quarter of them, a whole one, is for reading.
const processors = 4

// onePlace returns turns with a single place for key exchanges, so that their order shows.
func onePlace() *Turns {
	turns := newTurns(processors)
	turns.exchanges.places = 1
	return turns
}

// stranger is a client from a network of its own.
func stranger(number int) Client {
	return Client{address: netip.AddrFrom4([4]byte{10 + byte(number>>8), byte(number), 0, 1})}
}

func enter(t *testing.T, turns *Turns, client Client) (leave func()) {
	t.Helper()
	leave, err := turns.Enter(t.Context(), Caller{Client: client}, Setup)
	if err != nil {
		t.Fatal(err)
	}
	return leave
}

// work has a client use a place for a time that then counts against it.
func work(t *testing.T, turns *Turns, client Client, spent time.Duration) {
	t.Helper()
	leave := enter(t, turns, client)
	time.Sleep(spent)
	leave()
}

// line notes the order in which clients get their places.
type line struct {
	t     *testing.T
	turns *Turns
	order []string
}

// wait has a client wait for a place, which it then holds for a time.
func (l *line) wait(client Client, name string, spent time.Duration) <-chan error {
	result := make(chan error, 1)
	go func() {
		result <- l.turns.Run(l.t.Context(), Caller{Client: client}, Setup, func() {
			l.order = append(l.order, name)
			time.Sleep(spent)
		})
	}()
	synctest.Wait()
	return result
}

func idle(t *testing.T, turns *Turns) {
	t.Helper()
	turns.mu.Lock()
	defer turns.mu.Unlock()
	for _, q := range []*queue{&turns.exchanges.customers, &turns.exchanges.strangers, &turns.reading.customers, &turns.reading.strangers, &turns.reading.arrivals, &turns.traffic.greetings, &turns.traffic.answers} {
		if q.stats.Waiting != 0 || len(q.clients) != 0 || len(q.byName) != 0 {
			t.Fatalf("clients remain in the queue: %+v", q.stats)
		}
	}
	if turns.exchanges.running != 0 || turns.exchanges.strangersRunning != 0 {
		t.Fatalf("%d places are taken, %d of them by strangers", turns.exchanges.running, turns.exchanges.strangersRunning)
	}
}

func TestTheClientWithTheLeastRecentWorkComesFirst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns := onePlace()
		busy, less, new := stranger(1), stranger(2), stranger(3)
		work(t, turns, busy, 2*time.Millisecond)
		work(t, turns, less, time.Millisecond)
		free := enter(t, turns, stranger(9))
		l := &line{t: t, turns: turns}
		for i := range 3 {
			l.wait(busy, fmt.Sprint("busy ", i), time.Microsecond)
		}
		l.wait(less, "less", time.Microsecond)
		l.wait(new, "new", time.Microsecond)
		if got := turns.Diagnostics().KeyExchanges; got.Running != 1 || got.Strangers.Waiting != 5 || got.Strangers.Waited != 5 || got.Customers != (QueueDiagnostics{}) {
			t.Fatalf("%+v", got)
		}
		time.Sleep(time.Second)
		free()
		time.Sleep(time.Second)
		synctest.Wait()
		if want := []string{"new", "less", "busy 0", "busy 1", "busy 2"}; !slices.Equal(l.order, want) {
			t.Fatalf("order %v", l.order)
		}
		idle(t, turns)
		// Five waited for a second, and the last four also for those before them.
		if got := turns.Diagnostics().KeyExchanges.Strangers; got.Completed != 8 || got.Refused != 0 || got.WaitMicros != 5e6+1+2+3+4 {
			t.Fatalf("%+v", got)
		}
	})
}

// Half of a client's work is forgotten every two minutes, and all of it once less than ten
// microseconds are left.
func TestRecentWorkIsForgotten(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, test := range []struct{ spent, forgotten time.Duration }{
			{40 * time.Microsecond, 4 * time.Minute},
			{1280 * time.Microsecond, 14 * time.Minute},
			{5 * time.Second, 37*time.Minute + 52*time.Second},
		} {
			for _, early := range []time.Duration{time.Second, -time.Second} {
				turns := onePlace()
				worked, new := stranger(1), stranger(2)
				work(t, turns, worked, test.spent)
				time.Sleep(test.forgotten - early)
				free := enter(t, turns, stranger(9))
				l := &line{t: t, turns: turns}
				l.wait(worked, "worked", 0)
				l.wait(new, "new", 0)
				free()
				synctest.Wait()
				// Those without recent work come in the order in which they arrived.
				want := []string{"worked", "new"}
				if early > 0 {
					want = []string{"new", "worked"}
				}
				if !slices.Equal(l.order, want) {
					t.Fatalf("%v after %v of work: %v", test.forgotten-early, test.spent, l.order)
				}
				idle(t, turns)
			}
		}
	})
}

// However much clients have had, whoever had less comes first, and what they had lately counts more.
func TestTheHeaviestClientsComeLast(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns := onePlace()
		heavy, less, long, before := Payer("heavy"), Payer("less"), Payer("long"), Payer("before")
		work(t, turns, before, 20*time.Minute)
		work(t, turns, long, 20*time.Minute)
		for range 100 {
			work(t, turns, heavy, 30*time.Millisecond)
			work(t, turns, less, 20*time.Millisecond)
		}
		time.Sleep(halfLife)
		work(t, turns, stranger(1), time.Second)
		free := enter(t, turns, stranger(9))
		l := &line{t: t, turns: turns}
		for client, name := range map[Client]string{heavy: "heavy", less: "less", long: "long", before: "before"} {
			l.wait(client, name, 0)
		}
		free()
		synctest.Wait()
		// The first had as much as the last, but twenty minutes before, of which a second is left.
		if want := []string{"before", "less", "heavy", "long"}; !slices.Equal(l.order, want) {
			t.Fatalf("order %v", l.order)
		}
		idle(t, turns)
	})
}

// A client that has many exchanges waiting falls behind the others with each that it gets.
func TestWaitingClientsAlternate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns := onePlace()
		free := enter(t, turns, stranger(9))
		l := &line{t: t, turns: turns}
		for _, client := range []int{1, 1, 1, 2, 2, 3} {
			l.wait(stranger(client), fmt.Sprint(client), time.Millisecond)
		}
		free()
		time.Sleep(time.Second)
		synctest.Wait()
		if want := []string{"1", "2", "3", "1", "2", "1"}; !slices.Equal(l.order, want) {
			t.Fatalf("order %v", l.order)
		}
		idle(t, turns)
	})
}

// However many strangers wait, customers get as much time as they do, and the other way round.
func TestCustomersAndStrangersGetTheSameTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, test := range []struct{ customer, stranger time.Duration }{
			{time.Millisecond, time.Millisecond}, {time.Millisecond, 3 * time.Millisecond}, {5 * time.Millisecond, time.Millisecond},
		} {
			turns := onePlace()
			// Nobody saves up the time in which nobody of the other queue waited.
			for i := range 100 {
				work(t, turns, stranger(1000+i), 10*time.Millisecond)
			}
			free := enter(t, turns, stranger(999))
			var customers, strangers atomic.Int64
			for i := range 500 {
				go turns.Run(t.Context(), Caller{Client: stranger(i)}, Setup, func() { time.Sleep(test.stranger); strangers.Add(int64(test.stranger)) })
				go turns.Run(t.Context(), Caller{Client: Payer(fmt.Sprint(i))}, Setup, func() { time.Sleep(test.customer); customers.Add(int64(test.customer)) })
			}
			synctest.Wait()
			free()
			for range 200 {
				time.Sleep(time.Millisecond)
				apart := time.Duration(customers.Load() - strangers.Load()).Abs()
				if apart > max(test.customer, test.stranger)+time.Millisecond {
					t.Fatalf("one queue got %v more than the other", apart)
				}
			}
			time.Sleep(10 * time.Second)
			idle(t, turns)
		}
	})
}

// Strangers hold half of the places at most, even while nobody else needs one. Customers may hold
// them all, but give strangers their part back as soon as one is free.
func TestStrangersLeavePlacesForCustomers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for places, strangers := range map[int]int{1: 1, 2: 1, 3: 1, 4: 2, 8: 4} {
			turns := newTurns(processors)
			turns.exchanges.places = places
			var running [2]atomic.Int64
			// Each holds its place until it is told to leave it.
			begin := func(client Client, side int) (leave func()) {
				done := make(chan struct{})
				go turns.Run(t.Context(), Caller{Client: client}, Setup, func() {
					running[side].Add(1)
					<-done
					running[side].Add(-1)
				})
				synctest.Wait()
				return sync.OnceFunc(func() { close(done); synctest.Wait() })
			}
			expect := func(moment string, customersHold, strangersHold int) {
				t.Helper()
				if got := [2]int{int(running[0].Load()), int(running[1].Load())}; got != [2]int{customersHold, strangersHold} {
					t.Fatalf("%d places %s: customers hold %d and strangers %d", places, moment, got[0], got[1])
				}
			}
			var customers, others []func()
			for i := range 2 * places {
				others = append(others, begin(stranger(i), 1))
			}
			expect("while only strangers wait", 0, strangers)
			for i := range 2 * places {
				customers = append(customers, begin(Payer(fmt.Sprint(i)), 0))
			}
			expect("while all wait", places-strangers, strangers)
			for _, leave := range others {
				leave()
			}
			expect("once the strangers have gone", places, 0)
			returning := begin(stranger(99), 1)
			expect("while customers hold them all", places, 0)
			time.Sleep(time.Millisecond)
			customers[0]()
			expect("once a customer has gone", places-1, 1)
			for _, leave := range append(customers, returning) {
				leave()
			}
			idle(t, turns)
		}
	})
}

// A customer who comes while strangers fill the queue gets the next place that a key exchange frees.
func TestACustomerDoesNotWaitForStrangers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns := onePlace()
		free := enter(t, turns, stranger(999))
		l := &line{t: t, turns: turns}
		for i := range 100 {
			l.wait(stranger(i), "stranger", time.Millisecond)
		}
		free()
		time.Sleep(20*time.Millisecond + time.Microsecond)
		turns.paid(stranger(7), "customer")
		started := time.Now()
		// It is known by the address from which it paid.
		if err := turns.Run(t.Context(), Caller{Client: stranger(7)}, Setup, func() {}); err != nil || time.Since(started) > time.Millisecond {
			t.Fatal(time.Since(started), err)
		}
		time.Sleep(time.Second)
		idle(t, turns)
		if got := turns.Diagnostics().KeyExchanges; got.Customers.Completed != 1 || got.Strangers.Completed != 101 {
			t.Fatalf("%+v", got)
		}
	})
}

func TestAnAddressStandsForWhoeverPaidFromItLast(t *testing.T) {
	turns := newTurns(processors)
	address, network := At(netip.MustParseAddr("::ffff:192.0.2.1")), At(netip.MustParseAddr("2001:db8::1"))
	if address != At(netip.MustParseAddr("192.0.2.1")) || network != At(netip.MustParseAddr("2001:db8::ffff:0:0:2")) || network == At(netip.MustParseAddr("2001:db8:0:1::1")) {
		t.Fatal("one subscriber is several clients, or several are one", address, network)
	}
	if turns.known(address) != address {
		t.Fatal("a new address is a customer")
	}
	turns.paid(address, "first")
	turns.paid(address, "second")
	turns.paid(network, "second")
	if turns.known(address) != Payer("second") || turns.known(network) != Payer("second") || turns.known(stranger(1)) != stranger(1) {
		t.Fatal("the addresses of one customer are several clients")
	}
	// Whoever pays through a relay does not pay for all others behind it.
	turns.paid(At(netip.Addr{}), "third")
	if relayed := At(netip.Addr{}); turns.known(relayed) != relayed {
		t.Fatal("a relay is a customer")
	}
	for client, want := range map[Client]*queue{Payer("second"): &turns.exchanges.customers, stranger(1): &turns.exchanges.strangers} {
		if own, other := turns.exchanges.of(client); own != want || other == want {
			t.Fatal("a client waits in the wrong queue")
		}
	}
}

// The gateway finishes what it began. A new client comes before the others with each step to its
// first request, although it has work of the steps before, and even when a flood of new addresses
// fills the queue. That does not help whoever repeats a step.
func TestAClientKeepsItsTurnForTheNextStep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns := onePlace()
		free := enter(t, turns, stranger(9))
		wait := func(from Caller, step Step) <-chan error {
			result := make(chan error, 1)
			go func() {
				result <- turns.Run(t.Context(), from, step, func() { time.Sleep(time.Millisecond) })
			}()
			synctest.Wait()
			return result
		}
		addresses := 1000
		flood := func() {
			for range maxWaiting {
				addresses++
				wait(turns.arrives(t, stranger(addresses)).Caller(), connection)
			}
		}
		new := turns.arrives(t, stranger(1)).Caller()
		first := wait(new, connection)
		flood()
		free()
		if err := <-first; err != nil {
			t.Fatal(err)
		}
		for _, step := range []Step{Setup, FirstTurn} {
			// The place of the flood that this one interrupts is not over yet.
			flood()
			started := time.Now()
			if err := <-wait(new, step); err != nil || time.Since(started) > 2*time.Millisecond {
				t.Fatalf("step %d: %v after %v", step, err, time.Since(started))
			}
		}
		flood()
		if err := <-wait(new, Setup); !errors.Is(err, ErrBusy) {
			t.Fatal("a second setup came before new clients", err)
		}
		time.Sleep(time.Minute)
		idle(t, turns)
	})
}

// Whoever waited in vain does not come back as a new client, whether it was refused, gave up or left.
func TestAWaitInVainCounts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns := onePlace()
		free := enter(t, turns, stranger(9))
		l := &line{t: t, turns: turns}
		gone, leave := context.WithCancel(t.Context())
		left := make(chan error, 1)
		go func() { left <- turns.Run(gone, Caller{Client: stranger(1)}, Setup, func() {}) }()
		synctest.Wait()
		leave()
		late := l.wait(stranger(2), "late", 0)
		for i := range maxWaiting - 1 {
			l.wait(stranger(1000+i), "flood", 0)
		}
		refused := l.wait(stranger(3), "refused", 0)
		if err := <-refused; !errors.Is(err, ErrBusy) {
			t.Fatal(err)
		}
		time.Sleep(maxWait)
		if err := <-late; !errors.Is(err, ErrBusy) {
			t.Fatal(err)
		}
		if err := <-left; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		synctest.Wait()
		for client, name := range []string{1: "left", 2: "late", 3: "refused", 4: "new"} {
			if name != "" {
				l.wait(stranger(client), name, 0)
			}
		}
		free()
		synctest.Wait()
		if want := []string{"new", "left", "refused", "late"}; !slices.Equal(l.order, want) {
			t.Fatalf("order %v", l.order)
		}
		idle(t, turns)
	})
}

// A customer's own sessions do not come later because others exchange keys from its address.
func TestTheStepsOfAClientCountOnTheirOwn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns := onePlace()
		for _, step := range []Step{connection, Setup, FirstTurn} {
			if err := turns.Run(t.Context(), Caller{Client: Payer("shared")}, step, func() { time.Sleep(time.Second) }); err != nil {
				t.Fatal(err)
			}
		}
		if err := turns.Run(t.Context(), Caller{Client: Payer("other")}, Turn, func() { time.Sleep(time.Millisecond) }); err != nil {
			t.Fatal(err)
		}
		free := enter(t, turns, stranger(9))
		var order []string
		for _, customer := range []string{"other", "shared"} {
			go turns.Run(t.Context(), Caller{Client: Payer(customer)}, Turn, func() { order = append(order, customer) })
			synctest.Wait()
		}
		free()
		synctest.Wait()
		if want := []string{"shared", "other"}; !slices.Equal(order, want) {
			t.Fatalf("order %v", order)
		}
		idle(t, turns)
	})
}

// The client with the most recent work gives up its latest place in a full queue. A newcomer with
// even more finds none.
func TestAFullQueueRefusesWhoeverHasTheMostWork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns := onePlace()
		flood, worse, customer := stranger(1), stranger(2), Payer("customer")
		work(t, turns, flood, time.Millisecond)
		work(t, turns, worse, 2*time.Millisecond)
		free := enter(t, turns, stranger(9))
		l := &line{t: t, turns: turns}
		var waiting []<-chan error
		for i := range maxWaiting {
			waiting = append(waiting, l.wait(flood, fmt.Sprint("flood ", i), 0))
		}
		if err := <-l.wait(worse, "worse", 0); !errors.Is(err, ErrBusy) {
			t.Fatal(err)
		}
		new := l.wait(stranger(3), "new", 0)
		if err := <-waiting[maxWaiting-1]; !errors.Is(err, ErrBusy) {
			t.Fatal(err)
		}
		// Customers have a queue of their own.
		paid := l.wait(customer, "customer", 0)
		if got := turns.Diagnostics().KeyExchanges; got.Strangers.Waiting != maxWaiting || got.Strangers.Refused != 2 || !got.Strangers.LastRefusedAt.Equal(time.Now()) || got.Customers.Waiting != 1 || got.Customers.Refused != 0 {
			t.Fatalf("%+v", got)
		}
		free()
		for _, result := range append(waiting[:maxWaiting-1], new, paid) {
			if err := <-result; err != nil {
				t.Fatal(err)
			}
		}
		if len(l.order) != maxWaiting+1 || l.order[0] != "customer" || l.order[1] != "new" || l.order[2] != "flood 0" || l.order[maxWaiting] != fmt.Sprint("flood ", maxWaiting-2) {
			t.Fatal("wrong order", l.order[:3])
		}
		idle(t, turns)
	})
}

func TestAWaitThatEndsLeavesTheOthersTheirOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns := onePlace()
		free := enter(t, turns, stranger(9))
		run := func(ctx context.Context, client Client) <-chan error {
			result := make(chan error, 1)
			go func() { result <- turns.Run(ctx, Caller{Client: client}, Setup, func() {}) }()
			synctest.Wait()
			return result
		}
		gone, leave := context.WithCancel(t.Context())
		canceled := run(gone, stranger(1))
		late := run(t.Context(), stranger(2))
		leave()
		if err := <-canceled; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		time.Sleep(maxWait - time.Nanosecond)
		served := run(t.Context(), stranger(1))
		time.Sleep(time.Nanosecond)
		if err := <-late; !errors.Is(err, ErrBusy) {
			t.Fatal(err)
		}
		// A deadline of the caller's own is not a refusal.
		short, stop := context.WithTimeout(t.Context(), time.Second)
		defer stop()
		if err := <-run(short, stranger(3)); !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrBusy) {
			t.Fatal(err)
		}
		refusedAt := time.Now().Add(-time.Second)
		free()
		if err := <-served; err != nil {
			t.Fatal(err)
		}
		idle(t, turns)
		if got := turns.Diagnostics().KeyExchanges.Strangers; got.Waited != 4 || got.Refused != 1 || !got.LastRefusedAt.Equal(refusedAt) {
			t.Fatalf("%+v", got)
		}
	})
}

// A place that comes in the moment in which the wait ends is used, so that it is never lost.
func TestAPlaceIsNeverLost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns := onePlace()
		for range 200 {
			free := enter(t, turns, stranger(1))
			for range 3 {
				go func() { _ = turns.Run(t.Context(), Caller{Client: stranger(1)}, Setup, func() {}) }()
			}
			synctest.Wait()
			go func() {
				time.Sleep(maxWait)
				free()
			}()
			time.Sleep(maxWait + time.Second)
			idle(t, turns)
		}
	})
}

// Many clients come, give up and fill the queues at the same time.
func TestPlacesHoldUnderContention(t *testing.T) {
	turns := newTurns(processors)
	turns.exchanges.places = 5
	var running, strangers, served, refused atomic.Int64
	var clients sync.WaitGroup
	for worker := range 64 {
		clients.Go(func() {
			random := rand.New(rand.NewPCG(1, uint64(worker)))
			for range 500 {
				client, unknown := stranger(random.IntN(40)), int64(1)
				if random.IntN(2) == 0 {
					client, unknown = Payer(fmt.Sprint(random.IntN(40))), 0
				}
				ctx, cancel := context.WithTimeout(t.Context(), time.Duration(random.IntN(400))*time.Microsecond)
				err := turns.Run(ctx, Caller{Client: client}, connection+Step(random.IntN(4)), func() {
					if running.Add(1) > 5 || strangers.Add(unknown) > 2 {
						t.Error("more key exchanges than places")
					}
					for began := time.Now(); time.Since(began) < 5*time.Microsecond; {
						runtime.Gosched()
					}
					strangers.Add(-unknown)
					running.Add(-1)
				})
				cancel()
				if err == nil {
					served.Add(1)
				} else if refused.Add(1); !errors.Is(err, context.DeadlineExceeded) {
					t.Error(err)
				}
			}
		})
	}
	clients.Wait()
	idle(t, turns)
	stats := turns.Diagnostics().KeyExchanges
	if completed := stats.Customers.Completed + stats.Strangers.Completed; completed != uint64(served.Load()) || served.Load() == 0 || refused.Load() == 0 {
		t.Fatalf("%d completed, %d served, %d gave up", completed, served.Load(), refused.Load())
	}
}

// connects has a client open a connection and wait for a place for its handshake.
func (l *line) connects(client Client, name string) {
	conn := l.turns.arrives(l.t, client)
	go func() {
		leave, err := l.turns.Enter(l.t.Context(), Caller{client, conn}, connection)
		if err != nil {
			l.t.Error(err)
			return
		}
		l.order = append(l.order, name)
		leave()
	}()
	synctest.Wait()
}

// arrives has a client open a connection.
func (t *Turns) arrives(test *testing.T, client Client) *Conn {
	test.Helper()
	conn := &Conn{turns: t, client: client}
	if err := t.arrive(test.Context(), conn); err != nil {
		test.Fatal(err)
	}
	return conn
}

// A flood whose addresses never come twice is new with each. Whoever comes from a network that fewer
// others came from without a payment is served before it, even after it was refused.
func TestACrowdComesAfterAClientFromElsewhere(t *testing.T) {
	for _, test := range []struct {
		name             string
		attacker         func(number int) string
		client, neighbor string
	}{
		{"a botnet with some addresses in many networks", func(n int) string { return fmt.Sprintf("%d.7.%d.1", 20+n%64, n/64) }, "3.80.1.1", "20.7.99.9"},
		{"a network with many addresses", func(n int) string { return fmt.Sprintf("100.9.%d.%d", n/200, 1+n%200) }, "3.80.1.1", "100.9.99.9"},
		{"a network of IPv6, where every address is a subscriber's", func(n int) string { return fmt.Sprintf("2001:db8:%x:%x::1", n%16, n) }, "2001:db9::1", "2001:db8:99::1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				turns := onePlace()
				at := func(address string) Client { return At(netip.MustParseAddr(address)) }
				const attackers = 640
				for number := range attackers {
					turns.arrives(t, at(test.attacker(number)))
					time.Sleep(time.Millisecond)
				}
				free := enter(t, turns, stranger(9))
				l := &line{t: t, turns: turns}
				for number := range 20 {
					l.connects(at(test.attacker(attackers+number)), fmt.Sprint("attacker ", number))
				}
				l.connects(at(test.neighbor), "neighbor")
				client := at(test.client)
				turns.arrives(t, client)
				l.connects(client, "client that came before")
				free()
				synctest.Wait()
				if len(l.order) != 22 || l.order[0] != "client that came before" {
					t.Fatalf("order %v", l.order)
				}
				idle(t, turns)
			})
		})
	}
}

// Beside one busy address, others of its network come first, however busy that is.
func TestABusyAddressDoesNotPutItsNetworkOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns := onePlace()
		busy, neighbor, elsewhere := At(netip.MustParseAddr("3.80.1.1")), At(netip.MustParseAddr("3.80.1.2")), stranger(1)
		for range 50 {
			turns.arrives(t, busy)
			work(t, turns, busy, time.Millisecond)
		}
		for range 3 {
			turns.arrives(t, elsewhere)
		}
		free := enter(t, turns, stranger(9))
		l := &line{t: t, turns: turns}
		l.connects(busy, "busy")
		l.connects(elsewhere, "elsewhere")
		l.connects(neighbor, "neighbor")
		free()
		synctest.Wait()
		if want := []string{"neighbor", "elsewhere", "busy"}; !slices.Equal(l.order, want) {
			t.Fatalf("order %v", l.order)
		}
	})
}

// Who pays is no stranger, so a network full of customers is no crowd, and neither is one that has
// been quiet for a while.
func TestACrowdIsForgottenAndCustomersAreNone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns := newTurns(processors)
		neighbor := func(number int) Client { return At(netip.AddrFrom4([4]byte{3, 80, 0, byte(number)})) }
		halves := func() float64 { // of the crowd until it is forgotten
			turns.mu.Lock()
			defer turns.mu.Unlock()
			return math.Round(max(0, time.Until(turns.crowds.Get(neighbor(0).network())).Seconds())/halfLife.Seconds()*1e3) / 1e3
		}
		for number := range 255 {
			turns.arrives(t, neighbor(number))
			turns.arrives(t, neighbor(number)) // which counts once
		}
		if got := halves(); got != 8 {
			t.Fatalf("255 strangers count for %v half-lives", got)
		}
		for number := range 128 {
			turns.paid(neighbor(number), "organization")
			turns.paid(neighbor(number), "other")
		}
		if got := halves(); got != 7 {
			t.Fatalf("127 strangers beside 128 customers count for %v half-lives", got)
		}
		turns.arrives(t, neighbor(0))
		if got := halves(); got != 7 {
			t.Fatalf("with a customer who comes back they count for %v half-lives", got)
		}
		time.Sleep(7 * halfLife)
		if got := halves(); got != 0 {
			t.Fatalf("after a while they still count for %v half-lives", got)
		}
		turns.paid(neighbor(200), "organization")
		if got := halves(); got != 0 {
			t.Fatalf("a late payment leaves %v half-lives", got)
		}
	})
}

// ofCustomer returns connections of one customer, on each of which the gateway has worked.
func ofCustomer(turns *Turns, spent ...time.Duration) (conns []*Conn) {
	for _, spent := range spent {
		conn := &Conn{turns: turns}
		conn.Serves("customer")
		conn.Caller().spend(spent)
		conns = append(conns, conn)
	}
	return conns
}

// Of the connections of one customer, first comes the one on which the gateway has worked the least in
// vain, whatever the others wait for and however long, as when an attacker has the customer's key. All
// other work since the last payment counts after that, because a large upload is much too.
func TestWhatPaysComesFirstAmongOnesOwn(t *testing.T) {
	for name, waits := range map[string]func(*Turns, Caller) error{
		"for a key exchange": func(turns *Turns, from Caller) error {
			return turns.Run(context.Background(), from, Turn, func() { time.Sleep(time.Millisecond) })
		},
		"for its messages": func(turns *Turns, from Caller) error {
			return turns.read(context.Background(), from, paidMessage, slice)
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				turns := onePlace()
				conns := ofCustomer(turns, 2*time.Millisecond, time.Millisecond, time.Second, time.Minute, time.Hour)
				names := []string{"worse", "bad", "upload", "large upload", "paid"}
				conns[0].Unpaid()
				conns[1].Unpaid()
				conns[4].Unpaid()
				conns[4].Paid()
				leave := enter(t, turns, Payer("other"))
				drain(turns, time.Second)
				var mu sync.Mutex
				var order []string
				for _, index := range []int{0, 1, 2, 3, 4, 0, 1} {
					go func() {
						if err := waits(turns, conns[index].Caller()); err != nil {
							t.Error(err)
						}
						mu.Lock()
						defer mu.Unlock()
						order = append(order, names[index])
					}()
					synctest.Wait()
				}
				leave()
				time.Sleep(2 * time.Second)
				synctest.Wait()
				if want := []string{"paid", "upload", "large upload", "bad", "bad", "worse", "worse"}; !slices.Equal(order, want) {
					t.Fatalf("order %v", order)
				}
				idle(t, turns)
			})
		})
	}
}

// Where an attacker with a customer's key fills the queue, that customer's paying connection still gets
// in, and another one on which the gateway has worked in vain does not.
func TestAFullQueueKeepsWhatPays(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns := onePlace()
		conns := ofCustomer(turns, 2*time.Millisecond, 3*time.Millisecond, 4*time.Millisecond)
		attacker, worse, paying := conns[0], conns[1], conns[2]
		attacker.Unpaid()
		worse.Unpaid()
		leave := enter(t, turns, Payer("other"))
		wait := func(conn *Conn) <-chan error {
			result := make(chan error, 1)
			go func() { result <- turns.Run(t.Context(), conn.Caller(), Turn, func() {}) }()
			synctest.Wait()
			return result
		}
		var waiting []<-chan error
		for range maxWaiting {
			waiting = append(waiting, wait(attacker))
		}
		if err := <-wait(worse); !errors.Is(err, ErrBusy) {
			t.Fatal(err)
		}
		paid := wait(paying)
		if err := <-waiting[maxWaiting-1]; !errors.Is(err, ErrBusy) {
			t.Fatal(err)
		}
		leave()
		for _, result := range append(waiting[:maxWaiting-1], paid) {
			if err := <-result; err != nil {
				t.Fatal(err)
			}
		}
		idle(t, turns)
	})
}

// An organization has one place in line for its new connections, however many addresses these come from.
// Among them those from the address with the fewest come first, and the gateway finishes what it began.
func TestACustomersNewConnectionsComeByAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns := onePlace()
		at := func(number int, organization string) Client {
			turns.paid(stranger(number), organization)
			return stranger(number)
		}
		busy, quiet, other := at(1, "robbed"), at(2, "robbed"), at(3, "other")
		for number := range 200 {
			turns.arrives(t, busy)
			turns.arrives(t, at(100+number, "robbed"))
		}
		began := turns.arrives(t, at(4, "robbed"))
		leave := enter(t, turns, Payer("third"))
		l := &line{t: t, turns: turns}
		for number := range 3 {
			l.connects(busy, fmt.Sprint("busy ", number))
		}
		l.connects(quiet, "quiet")
		l.connects(other, "other")
		go func() {
			free, err := turns.Enter(t.Context(), began.Caller(), connection)
			if err != nil {
				t.Error(err)
				return
			}
			l.order = append(l.order, "began")
			free()
		}()
		synctest.Wait()
		leave()
		synctest.Wait()
		if want := []string{"other", "began", "quiet", "busy 0", "busy 1", "busy 2"}; !slices.Equal(l.order, want) {
			t.Fatalf("order %v", l.order)
		}
		idle(t, turns)
	})
}
