package channel

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/ingress"
)

func TestStoreRetiresClosedCryptoStateWithoutClosingAdmittedStreams(t *testing.T) {
	var retained atomic.Int64
	store, err := NewStore(newSetup(t, &setupReporter{}), func() (func(), bool) {
		retained.Add(1)
		return func() { retained.Add(-1) }, true
	})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	client := openStoredSession(t, store)
	request, _, err := store.AcceptStart(t.Context(), ingress.Client{}, client.ID, 0, client.Start(0))
	if err != nil {
		t.Fatal(err)
	}
	defer request.Close()
	// The Rust owner reports Closed after exhausting its cryptographic budget.
	// Exercise that real boundary without a test-only limit or millions of calls.
	store.sessions[client.ID].session.core.Close()
	if _, _, err := store.AcceptStart(t.Context(), ingress.Client{}, client.ID, 1, client.Start(1)); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	if stats := store.Diagnostics(); stats.Open != 0 || stats.Retained != 1 || stats.Active != 1 || retained.Load() != 1 {
		t.Fatalf("retirement released an admitted stream's reservation: %+v", stats)
	}
	if _, err := request.Seal(Metadata, []byte("response")); err != nil {
		t.Fatal(err)
	}
	request.Close()
	if retained.Load() != 0 || store.Diagnostics().Retained != 0 {
		t.Fatal("closed cryptographic session leaked its reservation")
	}
}

func TestStoreReclaimOrdersIdleSessionsAndProtectsOwnedState(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var retained atomic.Int64
		store, err := NewStore(newSetup(t, &setupReporter{}), func() (func(), bool) {
			retained.Add(1)
			return func() { retained.Add(-1) }, true
		})
		if err != nil {
			t.Fatal(err)
		}
		defer store.Close()
		grace := time.Duration(store.setup.idleSeconds) * time.Second
		expired := openStoredSession(t, store).ID
		time.Sleep(grace + deliveryAllowance)
		old := openStoredSession(t, store)
		active := openStoredSession(t, store)
		request, _, err := store.AcceptStart(t.Context(), ingress.Client{}, active.ID, 0, active.Start(0))
		if err != nil {
			t.Fatal(err)
		}
		request2, _, err := store.AcceptStart(t.Context(), ingress.Client{}, active.ID, 1, active.Start(1))
		if err != nil {
			t.Fatal(err)
		}
		defer request.Close()
		defer request2.Close()
		pinned := openStoredSession(t, store).ID
		// Model the interval between pinning and first-record authentication.
		store.sessions[pinned].pins++
		time.Sleep(grace)
		fresh := openStoredSession(t, store).ID
		invalid := old.Start(0)
		invalid[len(invalid)-1] ^= 1
		if _, _, err := store.AcceptStart(t.Context(), ingress.Client{}, old.ID, 0, invalid); !errors.Is(err, ErrAuthentication) {
			t.Fatal(err)
		}
		if store.ReclaimIdle(0) != 0 || store.ReclaimIdle(1) != 1 || store.sessions[expired] != nil || store.sessions[old.ID] == nil {
			t.Fatal("expired sessions must be reclaimed before unused live sessions")
		}
		if store.ReclaimIdle(10) != 1 || store.sessions[old.ID] != nil || store.sessions[active.ID] == nil || store.sessions[pinned] == nil || store.sessions[fresh] == nil {
			t.Fatal("pressure must preserve active, authenticating and recently used sessions")
		}
		if _, err := request.Seal(Metadata, []byte("response")); err != nil {
			t.Fatal(err)
		}
		request.Close()
		if store.sessions[active.ID].idle != nil {
			t.Fatal("one remaining request still owns the session")
		}
		request2.Close()
		if store.ReclaimIdle(10) != 0 {
			t.Fatal("completion must give the session its full reuse grace")
		}
		store.sessions[pinned].pins--
		if store.ReclaimIdle(10) != 1 {
			t.Fatal("failed authentication must not refresh an idle session")
		}
		time.Sleep(grace)
		if store.ReclaimIdle(10) != 2 || retained.Load() != 0 || store.idle.Len() != 0 {
			t.Fatal("idle cleanup leaked memory or duplicate list entries")
		}
		if stats := store.Diagnostics(); stats.Expired != 1 || stats.Evicted != 4 || stats.Active != 0 || stats.Retained != 0 {
			t.Fatalf("unexpected pressure diagnostics: %+v", stats)
		}
	})
}

func TestStoreReclaimsTheOldestUnpaidSessionsFirst(t *testing.T) {
	store, err := NewStore(newSetup(t, &setupReporter{}), func() (func(), bool) { return func() {}, true })
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	customer := openStoredSession(t, store)
	request, _, err := store.AcceptStart(t.Context(), ingress.Client{}, customer.ID, 0, customer.Start(0))
	if err != nil {
		t.Fatal(err)
	}
	request.Close()
	if unpaid := store.Diagnostics().Unpaid; unpaid != 1 {
		t.Fatalf("%d unpaid sessions before the payment", unpaid)
	}
	// A request settles after its answer, when its session already rests.
	request.Paid("customer")
	request.Paid("customer")
	if store.Diagnostics().Unpaid != 0 || store.idle.Len() != 1 || len(store.payers) != 1 || store.payers["customer"].Len() != 1 {
		t.Fatal("a payment did not mark its session")
	}
	authenticating := openStoredSession(t, store).ID
	store.sessions[authenticating].pins++
	oldest, next := openStoredSession(t, store).ID, openStoredSession(t, store).ID
	third := openStoredSession(t, store).ID
	for range protectedSessions - 1 {
		openStoredSession(t, store)
	}
	if store.ReclaimUnpaid(0) != 0 || store.ReclaimUnpaid(1) != 1 || store.sessions[oldest] != nil || store.sessions[next] == nil {
		t.Fatal("the oldest unpaid session did not go first")
	}
	if store.ReclaimUnpaid(1_000) != 2 || store.sessions[next] != nil || store.sessions[third] != nil {
		t.Fatal("the newest unpaid sessions did not stay")
	}
	if store.sessions[authenticating] == nil || store.sessions[customer.ID] == nil {
		t.Fatal("an authenticating session or a customer's was ended")
	}
	store.sessions[authenticating].pins--
	if got := store.Diagnostics(); got.Open != protectedSessions+1 || got.Unpaid != protectedSessions || got.Evicted != 3 {
		t.Fatalf("%+v", got)
	}
	store.Close()
	request.Paid("late")
	if got := store.Diagnostics(); got.Open != 0 || got.Unpaid != 0 || got.Retained != 0 || store.idle.Len() != 0 || len(store.payers) != 0 || len(store.large) != 0 {
		t.Fatalf("closing left %+v", got)
	}
}

// A cheap request makes a session a customer's. One organization still cannot fill the memory with
// such sessions, because the one with the most gives up its oldest when nothing else is left.
func TestStoreReclaimsFromTheOrganizationWithTheMostSessions(t *testing.T) {
	store, err := NewStore(newSetup(t, &setupReporter{}), func() (func(), bool) { return func() {}, true })
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	open := func(organization string, sessions int) (ids [][32]byte) {
		for number := range sessions {
			client := openStoredSession(t, store)
			request, _, err := store.AcceptStart(t.Context(), ingress.Client{}, client.ID, 0, client.Start(0))
			if err != nil {
				t.Fatal(err)
			}
			if number%2 == 0 {
				request.Paid(organization)
			}
			request.Close()
			request.Paid(organization)
			ids = append(ids, client.ID)
		}
		return ids
	}
	left := func(ids [][32]byte) (open int) {
		for _, id := range ids {
			if store.sessions[id] != nil {
				open++
			}
		}
		return open
	}
	large := open("large", protectedSessions+3)
	small := open("small", protectedSessions)
	unpaid := open("", 2)
	middle := open("middle", protectedSessions+1)
	if store.ReclaimLargest(0) != 0 || store.ReclaimLargest(2) != 2 || store.sessions[large[0]] != nil || store.sessions[large[1]] != nil || left(middle) != len(middle) {
		t.Fatal("the largest organization did not give up its oldest sessions first")
	}
	// The oldest session of another one may be running a request.
	store.sessions[middle[0]].pins++
	if got := store.ReclaimLargest(1_000); got != 2 || store.sessions[middle[0]] == nil || store.sessions[middle[1]] != nil {
		t.Fatalf("ended %d more sessions", got)
	}
	store.sessions[middle[0]].pins--
	if left(large) != protectedSessions || left(middle) != protectedSessions || left(small) != protectedSessions || left(unpaid) != 2 {
		t.Fatal("an organization lost sessions that it may keep")
	}
	if store.ReclaimLargest(1) != 0 || store.ReclaimUnpaid(1) != 0 || store.ReclaimIdle(1) != 0 {
		t.Fatal("ended a session that nothing asks for")
	}
}

func TestStoreReclamationRacingWithStartsNeverDestroysAnAdmittedRequest(t *testing.T) {
	for range 10 {
		store, retained := storeFixture(t, &setupReporter{})
		client := openStoredSession(t, store)
		store.sessions[client.ID].lastUsed = time.Now().Add(-time.Duration(store.setup.idleSeconds) * time.Second)
		start := make(chan struct{})
		var workers sync.WaitGroup
		for number := range uint64(16) {
			wire := client.Start(number)
			workers.Go(func() {
				<-start
				request, _, err := store.AcceptStart(t.Context(), ingress.Client{}, client.ID, number, wire)
				if errors.Is(err, ErrClosed) {
					return
				}
				if err != nil {
					t.Error(err)
					return
				}
				if _, err = request.Seal(Metadata, []byte("response")); err != nil {
					t.Error("pressure destroyed active keys", err)
				}
				request.Close()
			})
		}
		workers.Go(func() { <-start; store.ReclaimIdle(1) })
		close(start)
		workers.Wait()
		store.Close()
		if retained.Load() != 0 || store.Diagnostics().Active != 0 {
			t.Fatal("racing pressure leaked ownership")
		}
	}
}
