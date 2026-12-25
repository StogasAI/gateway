package channel

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	ref "github.com/StogasAI/stogas/go/reference"
	"github.com/maximhq/bifrost/transports/stogas/confidential/channel/channeltest"
	"github.com/maximhq/bifrost/transports/stogas/ingress"
)

func storeFixture(t *testing.T, reporter *setupReporter) (*Store, *atomic.Int64) {
	t.Helper()
	retained := new(atomic.Int64)
	store, err := NewStore(newSetup(t, reporter), func() (func(), bool) {
		if !retained.CompareAndSwap(0, 1) {
			return nil, false
		}
		return func() { retained.Add(-1) }, true
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	return store, retained
}

func openStoredSession(t *testing.T, store *Store) *channeltest.Client {
	t.Helper()
	setup := channeltest.NewSetup(ref.MLKEM1024)
	id, response, err := store.Open(context.Background(), ingress.Client{}, setup.Hello)
	if err != nil {
		t.Fatal(err)
	}
	client := channeltest.NewClient(channeltest.Complete(t, setup, response, store.setup.boot.Document))
	if client.ID != id {
		t.Fatal("the store and its client disagree on the session")
	}
	return client
}

func TestStoreCapacityAndRemovalRetainActiveOwnership(t *testing.T) {
	reporter := &setupReporter{}
	store, retained := storeFixture(t, reporter)
	client := openStoredSession(t, store)
	hello := channeltest.NewSetup(ref.MLKEM1024).Hello
	if _, _, err := store.Open(context.Background(), ingress.Client{}, hello); !errors.Is(err, ErrSessionCapacity) || reporter.calls.Load() != 1 {
		t.Fatalf("capacity rejection spent quote work: %v", err)
	}
	request, _, err := store.AcceptStart(t.Context(), ingress.Client{}, client.ID, 1, client.Start(1))
	if err != nil {
		t.Fatal(err)
	}
	store.Remove(client.ID)
	store.Remove(client.ID)
	if got := store.Diagnostics(); got.Open != 0 || got.Retained != 1 || got.Active != 1 || retained.Load() != 1 {
		t.Fatalf("removal released active state: %+v", got)
	}
	if _, _, err := store.AcceptStart(t.Context(), ingress.Client{}, client.ID, 2, client.Start(2)); !errors.Is(err, ErrClosed) {
		t.Fatalf("removed session admitted a new start: %v", err)
	}
	if _, err := request.Seal(Metadata, []byte("response")); err != nil {
		t.Fatalf("removal interrupted the admitted response: %v", err)
	}
	request.Close()
	request.Close()
	if got := store.Diagnostics(); got.Retained != 0 || got.Active != 0 || retained.Load() != 0 {
		t.Fatalf("request cleanup did not release exactly once: %+v", got)
	}
	openStoredSession(t, store)
	store.Close()
	store.Close()
	if retained.Load() != 0 || store.Diagnostics().Open != 0 {
		t.Fatal("store close retained idle state")
	}
	if _, _, err := store.Open(context.Background(), ingress.Client{}, hello); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed store reopened: %v", err)
	}
}

func TestStoreIdleExpiryCountsOnlyAuthenticatedActivity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, retained := storeFixture(t, &setupReporter{})
		client := openStoredSession(t, store)
		expiry := time.Duration(store.setup.idleSeconds)*time.Second + deliveryAllowance
		time.Sleep(expiry - time.Second)
		invalid := client.Start(1)
		invalid[len(invalid)-1] ^= 1
		if _, _, err := store.AcceptStart(t.Context(), ingress.Client{}, client.ID, 1, invalid); !errors.Is(err, ErrAuthentication) {
			t.Fatal(err)
		}
		store.ExpireIdle()
		if store.Diagnostics().Open != 1 {
			t.Fatal("session expired before its idle deadline")
		}
		time.Sleep(time.Second)
		// Lookup also enforces expiry before the maintenance loop runs.
		if _, _, err := store.AcceptStart(t.Context(), ingress.Client{}, client.ID, 2, client.Start(2)); !errors.Is(err, ErrClosed) {
			t.Fatalf("invalid traffic extended idle life: %v", err)
		}
		if retained.Load() != 0 || store.Diagnostics().Expired != 1 {
			t.Fatal("expired session retained its memory")
		}
		client = openStoredSession(t, store)
		request, _, err := store.AcceptStart(t.Context(), ingress.Client{}, client.ID, 0, client.Start(0))
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * expiry)
		store.ExpireIdle()
		if store.Diagnostics().Open != 1 {
			t.Fatal("active inference was counted as idle")
		}
		request.Close()
		time.Sleep(expiry - time.Second)
		if _, _, err := store.AcceptStart(t.Context(), ingress.Client{}, client.ID, 0, client.Start(0)); !errors.Is(err, ErrReplay) {
			t.Fatalf("duplicate became usable: %v", err)
		}
		time.Sleep(time.Second)
		store.ExpireIdle()
		if retained.Load() != 0 || store.Diagnostics().Expired != 2 {
			t.Fatal("duplicate traffic extended idle life")
		}
	})
}

func TestStoreSealKeepsSessionsWithoutRefusalsExtendingThem(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, _ := storeFixture(t, &setupReporter{})
		client := openStoredSession(t, store)
		admitted, _, err := store.AcceptStart(t.Context(), ingress.Client{}, client.ID, 0, client.Start(0))
		if err != nil {
			t.Fatal(err)
		}
		store.Seal()
		hello := channeltest.NewSetup(ref.MLKEM1024).Hello
		if _, _, err := store.Open(context.Background(), ingress.Client{}, hello); !errors.Is(err, ErrClosed) {
			t.Fatalf("sealed store opened a session: %v", err)
		}
		expiry := time.Duration(store.setup.idleSeconds)*time.Second + deliveryAllowance
		time.Sleep(expiry)
		if store.ExpireIdle() != 1 {
			t.Fatal("seal ended a session with an admitted request")
		}
		// The client may reuse the session for an expiry after this request ends.
		admitted.Close()
		time.Sleep(expiry - time.Second)
		refused, _, err := store.AcceptStart(t.Context(), ingress.Client{}, client.ID, 1, client.Start(1))
		if err != nil {
			t.Fatalf("sealed store could not authenticate a refusal: %v", err)
		}
		refused.Close()
		if store.ExpireIdle() != 1 {
			t.Fatal("session expired before its idle deadline")
		}
		time.Sleep(time.Second)
		if store.ExpireIdle() != 0 || store.Diagnostics().Expired != 1 {
			t.Fatal("a request after the seal extended the session")
		}
	})
}

// A session in use has no limit of its own: the ratchet replaces its keys. It ends one idle hint
// and the delivery allowance after its last request ends.
func TestStoreKeepsASessionInUseHoweverLongItHasBeenOpen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, retained := storeFixture(t, &setupReporter{})
		client := openStoredSession(t, store)
		step := time.Duration(store.setup.idleSeconds) * time.Second / 2
		number := uint64(0)
		for elapsed := time.Duration(0); elapsed < time.Hour; elapsed += step {
			time.Sleep(step)
			request, _, err := store.AcceptStart(t.Context(), ingress.Client{}, client.ID, number, client.Start(number))
			if err != nil {
				t.Fatalf("a session in use ended %v after setup: %v", elapsed+step, err)
			}
			number++
			request.Close()
			if store.ExpireIdle() != 1 {
				t.Fatalf("the sweep ended a session in use %v after setup", elapsed+step)
			}
		}
		time.Sleep(2*step + deliveryAllowance)
		if store.ExpireIdle() != 0 || retained.Load() != 0 {
			t.Fatal("an idle session outlived its idle hint and the delivery allowance")
		}
	})
}

func TestStoreCloseDuringSetupCannotPublishSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		block := make(chan struct{})
		reporter := &setupReporter{block: block}
		store, retained := storeFixture(t, reporter)
		hello := channeltest.NewSetup(ref.MLKEM1024).Hello
		result := make(chan error, 1)
		go func() {
			_, _, err := store.Open(context.Background(), ingress.Client{}, hello)
			result <- err
		}()
		synctest.Wait()
		store.Close()
		if retained.Load() != 1 || reporter.calls.Load() != 1 {
			t.Fatal("unfinished setup lost its reservation")
		}
		close(block)
		if err := <-result; !errors.Is(err, ErrClosed) || retained.Load() != 0 || store.Diagnostics().Created != 0 {
			t.Fatalf("setup survived closing the store: %v", err)
		}
	})
}

func TestStoreFailedSetupReleasesReservation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		block := make(chan struct{})
		reporter := &setupReporter{block: block}
		store, retained := storeFixture(t, reporter)
		if _, _, err := store.Open(context.Background(), ingress.Client{}, []byte("invalid")); !errors.Is(err, ErrRecord) || retained.Load() != 0 || reporter.calls.Load() != 0 {
			t.Fatalf("malformed setup retained resources: %v", err)
		}
		hello := channeltest.NewSetup(ref.MLKEM1024).Hello
		ctx, cancel := context.WithCancel(context.Background())
		result := make(chan error, 1)
		go func() { _, _, err := store.Open(ctx, ingress.Client{}, hello); result <- err }()
		synctest.Wait()
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) || retained.Load() != 0 || store.Diagnostics().Open != 0 {
			t.Fatalf("canceled setup retained session state: %v", err)
		}
		// The batcher still owns the dispatched report; its separate reservation
		// ends only when hardware returns. No session can be published afterward.
		close(block)
		if _, _, err := store.Open(ctx, ingress.Client{}, hello); !errors.Is(err, context.Canceled) || retained.Load() != 0 {
			t.Fatalf("already canceled setup allocated state: %v", err)
		}
	})
}

func TestStoreConcurrentStartsAndCloseReleaseAllState(t *testing.T) {
	store, retained := storeFixture(t, &setupReporter{})
	client := openStoredSession(t, store)
	start := make(chan struct{})
	var workers sync.WaitGroup
	for number := range uint64(64) {
		encoded := client.Start(number)
		workers.Go(func() {
			<-start
			request, metadata, err := store.AcceptStart(t.Context(), ingress.Client{}, client.ID, number, encoded)
			if err == nil {
				request.Close()
			} else if !errors.Is(err, ErrClosed) || request != nil || metadata != nil {
				t.Errorf("invalid concurrent outcome: %v", err)
			}
		})
	}
	workers.Go(func() { <-start; store.Close() })
	close(start)
	workers.Wait()
	if got := store.Diagnostics(); retained.Load() != 0 || got.Open != 0 || got.Retained != 0 || got.Active != 0 {
		t.Fatalf("concurrent cleanup leaked ownership: %+v", got)
	}
}

func TestStoreMaintenanceErasesSkippedKeysWithoutRetiringActiveSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, _ := storeFixture(t, &setupReporter{})
		client := openStoredSession(t, store)
		request, _, err := store.AcceptStart(t.Context(), ingress.Client{}, client.ID, 2, client.Start(2))
		if err != nil {
			t.Fatal(err)
		}
		defer request.Close()
		time.Sleep(lateRequests)
		store.ExpireIdle()
		if _, _, err = store.AcceptStart(t.Context(), ingress.Client{}, client.ID, 0, client.Start(0)); !errors.Is(err, ErrReplay) {
			t.Fatal("maintenance retained expired key", err)
		}
		if got := store.Diagnostics(); got.Active != 1 || got.Open != 1 {
			t.Fatalf("skipped expiry changed active lifetime: %+v", got)
		}
		if _, err = request.Seal(Metadata, []byte("response")); err != nil {
			t.Fatal(err)
		}
	})
}
