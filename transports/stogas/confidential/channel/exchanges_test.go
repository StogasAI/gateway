package channel

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	ref "github.com/StogasAI/stogas/go/reference"
	"github.com/maximhq/bifrost/transports/stogas/confidential/channel/channeltest"
)

var (
	busyClient  = netip.MustParseAddr("192.0.2.1")
	quietClient = netip.MustParseAddr("192.0.2.2")
)

// occupied returns exchanges with every place taken, and what frees one of them.
func occupied(t *testing.T, e *exchanges) (free func()) {
	t.Helper()
	for range e.stats.Places {
		if err := e.enter(t.Context(), busyClient); err != nil {
			t.Fatal(err)
		}
	}
	return e.leave
}

func TestWaitingAddressesTakeTurns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newExchanges()
		e.stats.Places = 1
		free := occupied(t, e)
		var order []string
		wait := func(client netip.Addr, name string) {
			go func() {
				if err := e.run(t.Context(), client, func() { order = append(order, name) }); err != nil {
					t.Error(err)
				}
			}()
			synctest.Wait()
		}
		wait(busyClient, "busy 1")
		wait(busyClient, "busy 2")
		wait(busyClient, "busy 3")
		wait(quietClient, "quiet 1")
		wait(quietClient, "quiet 2")
		if stats := e.diagnostics(); stats.Running != 1 || stats.Waiting != 5 || stats.Waited != 5 {
			t.Fatalf("%+v", stats)
		}
		time.Sleep(time.Second)
		free()
		synctest.Wait()
		if want := []string{"busy 1", "quiet 1", "busy 2", "quiet 2", "busy 3"}; !slices.Equal(order, want) {
			t.Fatalf("order %v", order)
		}
		if stats := e.diagnostics(); stats.Running != 0 || stats.Waiting != 0 || stats.Completed != 6 || stats.Refused != 0 || stats.WaitMicros != 5e6 {
			t.Fatalf("%+v", stats)
		}
	})
}

func TestAnExchangeThatStopsWaitingLeavesItsPlaceToTheOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newExchanges()
		e.stats.Places = 1
		free := occupied(t, e)
		run := func(ctx context.Context, client netip.Addr) <-chan error {
			result := make(chan error, 1)
			go func() { result <- e.run(ctx, client, func() {}) }()
			synctest.Wait()
			return result
		}
		gone, leave := context.WithCancel(t.Context())
		canceled := run(gone, busyClient)
		late := run(t.Context(), quietClient)
		leave()
		if err := <-canceled; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		time.Sleep(exchangeWait - time.Nanosecond)
		served := run(t.Context(), busyClient)
		time.Sleep(time.Nanosecond)
		if err := <-late; !errors.Is(err, ErrSessionCapacity) {
			t.Fatal(err)
		}
		free()
		if err := <-served; err != nil {
			t.Fatal(err)
		}
		if stats := e.diagnostics(); stats.Running != 0 || stats.Waiting != 0 || stats.Waited != 3 || stats.Refused != 1 || !stats.LastRefusedAt.Equal(time.Now()) || len(e.queues) != 0 || len(e.turns) != 0 {
			t.Fatalf("%+v", stats)
		}
	})
}

// A place that comes in the moment in which the wait ends is used, so that it is never lost.
func TestAPlaceIsNeverLost(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newExchanges()
		e.stats.Places = 1
		for range 200 {
			free := occupied(t, e)
			for range 3 {
				go func() { _ = e.run(t.Context(), busyClient, func() {}) }()
			}
			synctest.Wait()
			go func() {
				time.Sleep(exchangeWait)
				free()
			}()
			time.Sleep(exchangeWait + time.Second)
			if stats := e.diagnostics(); stats.Running != 0 || stats.Waiting != 0 {
				t.Fatalf("%+v", stats)
			}
		}
	})
}

// storedClient is a client with a session, whose starts it sends from another address than the
// exchanges that keep it waiting.
type storedClient struct {
	*channeltest.Client
	store *Store
}

func (c storedClient) accept(t *testing.T, number uint64, encoded []byte) error {
	request, _, err := c.store.AcceptStart(t.Context(), quietClient, c.ID, number, slices.Clone(encoded))
	if err == nil {
		request.Close()
	}
	return err
}

// Only the start that opens a turn, and a setup, take a place. The other requests of a session go
// on while key exchanges fill every one.
func TestOnlyKeyExchangesWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, _ := storeFixture(t, &setupReporter{})
		client := storedClient{openStoredSession(t, store), store}
		// They belong to the turn that the first of them opens.
		starts := [][]byte{client.Start(0), client.Start(1), client.Start(2)}
		free := occupied(t, store.setup.exchanges)
		if err := client.accept(t, 1, starts[1]); !errors.Is(err, ErrSessionCapacity) {
			t.Fatal("opened a turn without a place", err)
		}
		if _, _, err := store.setup.Accept(t.Context(), quietClient, channeltest.NewSetup(t, ref.MLKEM1024).Hello); !errors.Is(err, ErrSessionCapacity) {
			t.Fatal("opened a session without a place", err)
		}
		free()
		completed := store.Diagnostics().Exchanges.Completed
		if err := client.accept(t, 1, starts[1]); err != nil {
			t.Fatal("a refused start cannot come again", err)
		}
		if got := store.Diagnostics().Exchanges.Completed; got != completed+1 {
			t.Fatalf("a turn made %d key exchanges", got-completed)
		}
		if err := store.setup.exchanges.enter(t.Context(), busyClient); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		for _, number := range []uint64{0, 2} {
			if err := client.accept(t, number, starts[number]); err != nil {
				t.Fatal(err)
			}
		}
		if err := client.accept(t, 3, make([]byte, len(starts[0]))); !errors.Is(err, ErrRecord) && !errors.Is(err, ErrAuthentication) {
			t.Fatal(err)
		}
		if time.Since(started) != 0 {
			t.Fatal("a start of an open turn waited for a key exchange")
		}
		if err := client.accept(t, 1, starts[1]); !errors.Is(err, ErrReplay) {
			t.Fatal(err)
		}
	})
}

// The starts of one session that arrive before its turn is open wait for a single key exchange.
func TestASessionWaitsForOneKeyExchange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, _ := storeFixture(t, &setupReporter{})
		client := storedClient{openStoredSession(t, store), store}
		starts := [][]byte{client.Start(0), client.Start(1), client.Start(2), client.Start(3)}
		// The client's own next header on a start that it did not write.
		forged := slices.Clone(starts[0])
		forged[len(forged)-1] ^= 1
		free := occupied(t, store.setup.exchanges)
		before := store.Diagnostics().Exchanges
		errs := make([]error, len(starts))
		send := func(number uint64, encoded []byte) {
			go func() { errs[number] = client.accept(t, number, encoded) }()
			synctest.Wait()
			time.Sleep(time.Second)
		}
		send(3, starts[3])
		send(0, forged)
		send(1, starts[1])
		send(2, starts[2])
		if waiting := store.Diagnostics().Exchanges.Waiting; waiting != 1 {
			t.Fatalf("one session waits for %d places", waiting)
		}
		// Each start waits no longer than its own limit, whichever one waited for the place.
		time.Sleep(exchangeWait - 4*time.Second)
		synctest.Wait()
		if !errors.Is(errs[3], ErrSessionCapacity) || store.Diagnostics().Exchanges.Waiting != 1 {
			t.Fatal("the other starts lost their turn", errs[3])
		}
		free()
		synctest.Wait()
		if !errors.Is(errs[0], ErrAuthentication) || errs[1] != nil || errs[2] != nil {
			t.Fatal(errs)
		}
		after := store.Diagnostics().Exchanges
		// What held the place, the forged start and the one that opened the turn.
		if completed := after.Completed - before.Completed; completed != 3 || after.Waiting != 0 || after.Refused != before.Refused+1 {
			t.Fatalf("%+v", after)
		}
	})
}

// A client that leaves while another start of its session waits for the place does not hold it.
func TestAStartThatLeavesFreesItsSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, _ := storeFixture(t, &setupReporter{})
		client := storedClient{openStoredSession(t, store), store}
		starts := [][]byte{client.Start(0), client.Start(1), client.Start(2)}
		free := occupied(t, store.setup.exchanges)
		gone, leave := context.WithCancel(t.Context())
		canceled := make(chan error, 2)
		for number := range uint64(2) {
			go func() {
				_, _, err := store.AcceptStart(gone, quietClient, client.ID, number, slices.Clone(starts[number]))
				canceled <- err
			}()
			synctest.Wait()
		}
		served := make(chan error, 1)
		go func() { served <- client.accept(t, 2, starts[2]) }()
		synctest.Wait()
		leave()
		for range 2 {
			if err := <-canceled; !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		}
		free()
		if err := <-served; err != nil {
			t.Fatal(err)
		}
		if stats := store.Diagnostics().Exchanges; stats.Waiting != 0 || stats.Refused != 0 {
			t.Fatalf("%+v", stats)
		}
	})
}
