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
	"github.com/maximhq/bifrost/transports/stogas/ingress"
)

// exchangeWait is how long a key exchange waits for a place.
const exchangeWait = 5 * time.Second

// occupied takes every place for key exchanges, as only customers can, and returns what frees one.
func occupied(t *testing.T, turns *ingress.Turns) (free func()) {
	t.Helper()
	for range turns.Diagnostics().KeyExchanges.Places {
		leave, err := turns.Enter(t.Context(), ingress.Caller{Client: ingress.Payer("busy")}, ingress.Setup)
		if err != nil {
			t.Fatal(err)
		}
		free = leave
	}
	return free
}

// storedClient is a client with a session.
type storedClient struct {
	*channeltest.Client
	store *Store
}

func (c storedClient) accept(ctx context.Context, number uint64, encoded []byte) error {
	caller := ingress.Caller{Client: ingress.At(netip.MustParseAddr("192.0.2.1"))}
	request, _, err := c.store.AcceptStart(ctx, caller, c.ID, number, slices.Clone(encoded))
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
		turns := store.setup.turns
		client := storedClient{openStoredSession(t, store), store}
		// They belong to the turn that the first of them opens.
		starts := [][]byte{client.Start(0), client.Start(1), client.Start(2)}
		free := occupied(t, turns)
		if err := client.accept(t.Context(), 1, starts[1]); !errors.Is(err, ingress.ErrBusy) {
			t.Fatal("opened a turn without a place", err)
		}
		if _, _, err := store.setup.Accept(t.Context(), ingress.Caller{}, reserved, channeltest.NewSetup(ref.MLKEM1024).Hello); !errors.Is(err, ingress.ErrBusy) {
			t.Fatal("opened a session without a place", err)
		}
		free()
		completed := turns.Diagnostics().KeyExchanges.Strangers.Completed
		if err := client.accept(t.Context(), 1, starts[1]); err != nil {
			t.Fatal("a refused start cannot come again", err)
		}
		if got := turns.Diagnostics().KeyExchanges.Strangers.Completed; got != completed+1 {
			t.Fatalf("a turn made %d key exchanges", got-completed)
		}
		if _, err := turns.Enter(t.Context(), ingress.Caller{}, ingress.Setup); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		for _, number := range []uint64{0, 2} {
			if err := client.accept(t.Context(), number, starts[number]); err != nil {
				t.Fatal(err)
			}
		}
		if err := client.accept(t.Context(), 3, make([]byte, len(starts[0]))); !errors.Is(err, ErrRecord) && !errors.Is(err, ErrAuthentication) {
			t.Fatal(err)
		}
		if time.Since(started) != 0 {
			t.Fatal("a start of an open turn waited for a key exchange")
		}
		if err := client.accept(t.Context(), 1, starts[1]); !errors.Is(err, ErrReplay) {
			t.Fatal(err)
		}
	})
}

// The starts of one session that arrive before its turn is open wait for a single key exchange.
func TestASessionWaitsForOneKeyExchange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, _ := storeFixture(t, &setupReporter{})
		turns := store.setup.turns
		client := storedClient{openStoredSession(t, store), store}
		starts := [][]byte{client.Start(0), client.Start(1), client.Start(2), client.Start(3)}
		// The client's own next header on a start that it did not write.
		forged := slices.Clone(starts[0])
		forged[len(forged)-1] ^= 1
		free := occupied(t, turns)
		before := turns.Diagnostics().KeyExchanges.Strangers
		errs := make([]error, len(starts))
		send := func(number uint64, encoded []byte) {
			go func() { errs[number] = client.accept(t.Context(), number, encoded) }()
			synctest.Wait()
			time.Sleep(time.Second)
		}
		send(3, starts[3])
		send(0, forged)
		send(1, starts[1])
		send(2, starts[2])
		if waiting := turns.Diagnostics().KeyExchanges.Strangers.Waiting; waiting != 1 {
			t.Fatalf("one session waits for %d places", waiting)
		}
		// Each start waits no longer than its own limit, whichever one waited for the place.
		time.Sleep(exchangeWait - 4*time.Second)
		synctest.Wait()
		if !errors.Is(errs[3], ingress.ErrBusy) || turns.Diagnostics().KeyExchanges.Strangers.Waiting != 1 {
			t.Fatal("the other starts lost their turn", errs[3])
		}
		free()
		synctest.Wait()
		if !errors.Is(errs[0], ErrAuthentication) || errs[1] != nil || errs[2] != nil {
			t.Fatal(errs)
		}
		after := turns.Diagnostics().KeyExchanges.Strangers
		// The forged start, and the one that opened the turn.
		if completed := after.Completed - before.Completed; completed != 2 || after.Waiting != 0 || after.Refused != before.Refused+1 {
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
		free := occupied(t, store.setup.turns)
		gone, leave := context.WithCancel(t.Context())
		canceled := make(chan error, 2)
		for number := range uint64(2) {
			go func() { canceled <- client.accept(gone, number, starts[number]) }()
			synctest.Wait()
		}
		served := make(chan error, 1)
		go func() { served <- client.accept(t.Context(), 2, starts[2]) }()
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
		if stats := store.setup.turns.Diagnostics().KeyExchanges.Strangers; stats.Waiting != 0 || stats.Refused != 0 {
			t.Fatalf("%+v", stats)
		}
	})
}

// A setup that waits holds no memory for its session, so a flood of them cannot take it from others.
func TestASetupReservesItsSessionOnceItHasAPlace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, retained := storeFixture(t, &setupReporter{})
		free := occupied(t, store.setup.turns)
		opened := make(chan error, 1)
		go func() {
			_, _, err := store.Open(t.Context(), ingress.Caller{}, channeltest.NewSetup(ref.MLKEM1024).Hello)
			opened <- err
		}()
		synctest.Wait()
		if store.setup.turns.Diagnostics().KeyExchanges.Strangers.Waiting != 1 || retained.Load() != 0 {
			t.Fatal("a waiting setup took memory for its session")
		}
		free()
		if err := <-opened; err != nil || retained.Load() != 1 {
			t.Fatal(err, retained.Load())
		}
	})
}

// Once an organization has paid for a request of a session, the session's key exchanges are that
// customer's, wherever its requests come from.
func TestAPaidSessionExchangesKeysAsACustomer(t *testing.T) {
	store, _ := storeFixture(t, &setupReporter{})
	client := openStoredSession(t, store)
	turn := func(number uint64, organization string) (customers, strangers uint64) {
		t.Helper()
		before := store.setup.turns.Diagnostics().KeyExchanges
		request, _, err := store.AcceptStart(t.Context(), ingress.Caller{}, client.ID, number, client.Start(number))
		if err != nil {
			t.Fatal(err)
		}
		request.Paid(organization)
		response, err := request.Seal(Metadata, []byte("status=200"))
		if err != nil {
			t.Fatal(err)
		}
		// Reading the reply starts the client's next turn.
		if _, _, err := client.Reply(number).Open(response); err != nil {
			t.Fatal(err)
		}
		request.Close()
		after := store.setup.turns.Diagnostics().KeyExchanges
		return after.Customers.Completed - before.Customers.Completed, after.Strangers.Completed - before.Strangers.Completed
	}
	// Nobody paid for the first request, for example because its key is unknown.
	for number, want := range [][2]uint64{{0, 1}, {0, 1}, {1, 0}, {1, 0}} {
		organization := []string{"", "customer", "customer", ""}[number]
		if customers, strangers := turn(uint64(number), organization); customers != want[0] || strangers != want[1] {
			t.Fatalf("turn %d counted for %d customers and %d strangers", number, customers, strangers)
		}
	}
}
