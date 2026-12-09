package stogashttp

import (
	"errors"
	"math"
	"math/rand/v2"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// While goroutines start on time, the step admits everything at once, however
// much one organization has used.
func TestCPUShareAdmitsEverythingWhileTheGuestHasCPU(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		share := newCPUShare()
		for range 10_000 {
			ticket, err := share.enter("heavy", nil)
			if err != nil {
				t.Fatal(err)
			}
			ticket.charge(time.Second)
		}
		share.observe(shareDelayLimit - 1)
		if _, err := share.enter("heavy", nil); err != nil {
			t.Fatal(err)
		}
		if got := share.diagnostics(); got.Limit != 0 || got.Waiting != 0 || got.Waited != 0 || got.Refused != 0 {
			t.Fatalf("diagnostics %+v", got)
		}
	})
}

// With the scheduler delayed, a waiting request of an organization that used
// little is admitted before the waiting requests of one that used much, also
// when it arrived last.
func TestCPUShareAdmitsTheLeastUsedOrganizationFirst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		share := newCPUShare()
		var running []*shareTicket
		for range 4 {
			ticket, _ := share.enter("heavy", nil)
			ticket.charge(500 * time.Millisecond)
			running = append(running, ticket)
		}
		share.procs = 4
		share.observe(shareDelayLimit)
		if share.diagnostics().Limit != 0 {
			t.Fatal("one delayed sample started the step")
		}
		share.observe(shareDelayLimit)
		if got := share.diagnostics(); got.Limit != 4 || got.TopOrganization != "heavy" || got.TopShare != 1 {
			t.Fatalf("diagnostics %+v", got)
		}
		var order []string
		var mu sync.Mutex
		wait := func(org string) {
			go func() {
				ticket, err := share.enter(org, nil)
				if err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				order = append(order, org)
				mu.Unlock()
				ticket.charge(time.Millisecond)
				ticket.leave()
			}()
			synctest.Wait()
		}
		for range 3 {
			wait("heavy")
		}
		wait("light")
		if got := share.diagnostics(); got.Waiting != 4 {
			t.Fatalf("waiting %d", got.Waiting)
		}
		running[0].leave()
		synctest.Wait()
		if len(order) == 0 || order[0] != "light" {
			t.Fatalf("admitted %v first", order)
		}
		for _, ticket := range running[1:] {
			ticket.leave()
		}
		synctest.Wait()
		if len(order) != 4 || share.diagnostics().Waiting != 0 {
			t.Fatalf("admitted %v", order)
		}
	})
}

// An organization that is alone keeps the whole guest: its requests wait only
// for one another, in the order they came, and none is refused while they
// finish within the wait.
func TestCPUShareServesOneOrganizationInOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		share := newCPUShare()
		share.procs = 1
		first, _ := share.enter("only", nil)
		share.observe(shareDelayLimit)
		share.observe(shareDelayLimit)
		var order []int
		var mu sync.Mutex
		for index := range 20 {
			go func() {
				ticket, err := share.enter("only", nil)
				if err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				order = append(order, index)
				mu.Unlock()
				time.Sleep(10 * time.Millisecond)
				ticket.charge(10 * time.Millisecond)
				ticket.leave()
			}()
			synctest.Wait()
		}
		first.leave()
		synctest.Wait()
		time.Sleep(time.Second)
		synctest.Wait()
		for index, got := range order {
			if got != index {
				t.Fatalf("order %v", order)
			}
		}
		// Each request starts when the one before it ends 10 ms later, so the waits are 0 to 190 ms.
		if got := share.diagnostics(); len(order) != 20 || got.Refused != 0 || got.WaitMicros != 1_900_000 {
			t.Fatalf("admitted %d, diagnostics %+v", len(order), got)
		}
	})
}

// A request waits at most shareMaxWait, an organization queues at most
// shareOrgQueue requests, and a caller that leaves frees its place in the queue.
func TestCPUShareBoundsTheWaitAndTheQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		share := newCPUShare()
		share.procs = 1
		held, _ := share.enter("a", nil)
		share.observe(shareDelayLimit)
		share.observe(shareDelayLimit)
		errs := make(chan error, shareOrgQueue+2)
		for range shareOrgQueue {
			go func() { _, err := share.enter("a", nil); errs <- err }()
		}
		synctest.Wait()
		if _, err := share.enter("a", nil); !errors.Is(err, errCPUShare) {
			t.Fatalf("a full queue admitted: %v", err)
		}
		// Another organization still queues beside the full one.
		gone := make(chan struct{})
		go func() { _, err := share.enter("b", gone); errs <- err }()
		synctest.Wait()
		close(gone)
		synctest.Wait()
		if err := <-errs; !errors.Is(err, errRequestLeft) {
			t.Fatalf("a caller that left: %v", err)
		}
		time.Sleep(shareMaxWait)
		synctest.Wait()
		for range shareOrgQueue {
			if err := <-errs; !errors.Is(err, errCPUShare) {
				t.Fatalf("a wait past its limit: %v", err)
			}
		}
		if got := share.diagnostics(); got.Waiting != 0 || got.Refused != shareOrgQueue+1 || got.Working != 1 ||
			got.QueueFull != 1 || got.TimedOut != shareOrgQueue || got.LastRefusedAt == nil || got.WaitMicros != 0 {
			t.Fatalf("diagnostics %+v", got)
		}
		held.leave()
	})
}

// Delay lowers the limit to one and never below, samples without delay raise
// it, and the step ends once no request waits. Use halves every shareHalfLife.
func TestCPUShareLimitFollowsTheDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		share := newCPUShare()
		var tickets []*shareTicket
		for range 64 {
			ticket, _ := share.enter("a", nil)
			tickets = append(tickets, ticket)
		}
		share.observe(time.Second)
		previous := 0
		for sample := range 100 {
			share.observe(time.Second)
			limit := share.diagnostics().Limit
			if limit < 1 || sample > 0 && limit > previous {
				t.Fatalf("sample %d: limit %d after %d", sample, limit, previous)
			}
			previous = limit
		}
		if previous != 1 {
			t.Fatalf("limit %d", previous)
		}
		for _, ticket := range tickets {
			ticket.charge(time.Second)
			ticket.leave()
		}
		for range shareCalmSamples - 1 {
			share.observe(0)
			if share.diagnostics().Limit == 0 {
				t.Fatal("the step ended before its calm samples")
			}
		}
		share.observe(0)
		// The step ran from the second delayed sample to the last calm one.
		engaged := uint64((100 + shareCalmSamples - 1) * int(shareSampleEvery/time.Millisecond))
		if got := share.diagnostics(); got.Limit != 0 || got.Engaged != 1 || got.EngagedMillis != engaged {
			t.Fatalf("diagnostics %+v, want %d engaged ms", got, engaged)
		}
		share.mu.Lock()
		before := share.orgs["a"].decayed(time.Now())
		share.mu.Unlock()
		time.Sleep(shareHalfLife)
		share.mu.Lock()
		after := share.orgs["a"].decayed(time.Now())
		share.mu.Unlock()
		if ratio := after / before; ratio < 0.49 || ratio > 0.51 {
			t.Fatalf("use fell to %.3f of itself in one half-life", ratio)
		}
		// An organization that stopped is forgotten.
		time.Sleep(time.Hour)
		share.observe(0)
		share.mu.Lock()
		defer share.mu.Unlock()
		if len(share.orgs) != 0 {
			t.Fatalf("%d organizations kept", len(share.orgs))
		}
	})
}

// Places that no request uses limit nothing, so the limit stays near the
// requests that prepare however long single delayed samples keep the step from
// ending, and the next shortage takes effect within a few samples.
func TestCPUShareLimitGrowsOnlyWhileItHoldsRequestsBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		share := newCPUShare()
		share.procs = 4
		var tickets []*shareTicket
		for range 8 {
			ticket, _ := share.enter("a", nil)
			ticket.charge(time.Second)
			tickets = append(tickets, ticket)
		}
		share.observe(shareDelayLimit)
		share.observe(shareDelayLimit)
		// A delayed sample every two seconds keeps the step running for an hour.
		for range 1800 {
			for range shareCalmSamples - 1 {
				share.observe(0)
			}
			share.observe(shareDelayLimit)
			if limit := share.diagnostics().Limit; limit < 1 || limit > 16 {
				t.Fatalf("limit %d with 8 requests preparing", limit)
			}
		}
		for _, ticket := range tickets {
			ticket.leave()
		}
		for range shareCalmSamples {
			share.observe(0)
		}
		// After the step, the monitor still reads whose work it shared.
		if got := share.diagnostics(); got.Limit != 0 || got.TopOrganization != "a" || got.TopShare != 1 {
			t.Fatalf("diagnostics %+v", got)
		}
	})
}

// Random arrivals, departures and samples keep the counters consistent: every
// request is admitted or refused, no admitted request starts above the limit,
// and nothing waits once the step has ended.
func TestCPUShareKeepsItsCountsUnderRandomLoad(t *testing.T) {
	for seed := range uint64(20) {
		synctest.Test(t, func(t *testing.T) {
			random := rand.New(rand.NewPCG(seed, 7))
			share := newCPUShare()
			var admitted, refused, started atomic.Int64
			var group sync.WaitGroup
			for range 2_000 {
				org := []string{"a", "b", "c", "d"}[random.IntN(4)]
				work := time.Duration(1+random.IntN(40)) * time.Millisecond
				group.Go(func() {
					started.Add(1)
					ticket, err := share.enter(org, nil)
					if err != nil {
						refused.Add(1)
						return
					}
					admitted.Add(1)
					time.Sleep(work)
					ticket.charge(work)
					ticket.leave()
					ticket.leave()
				})
				if random.IntN(10) == 0 {
					share.observe(time.Duration(random.IntN(12)) * time.Millisecond)
				}
				time.Sleep(time.Duration(random.IntN(3)) * time.Millisecond)
			}
			group.Wait()
			for range shareCalmSamples + 64 {
				share.observe(0)
			}
			got := share.diagnostics()
			if admitted.Load()+refused.Load() != started.Load() || got.Working != 0 || got.Waiting != 0 || got.Limit != 0 {
				t.Fatalf("seed %d: admitted %d, refused %d of %d, diagnostics %+v", seed, admitted.Load(), refused.Load(), started.Load(), got)
			}
			if uint64(refused.Load()) != got.Refused {
				t.Fatalf("seed %d: refused %d, counted %d", seed, refused.Load(), got.Refused)
			}
		})
	}
}

// The scheduler's delay passes the limit when more goroutines want processors
// than the guest has, which is the shortage that the step shares out.
func TestSchedulerDelayShowsACPUShortage(t *testing.T) {
	if testing.Short() {
		t.Skip("burns every processor for a second")
	}
	var delay schedulerDelay
	delay.read()
	stop := make(chan struct{})
	var group sync.WaitGroup
	for range 8 * runtime.GOMAXPROCS(0) {
		group.Go(func() {
			for value := uint64(1); ; value = value*6364136223846793005 + 1442695040888963407 {
				if value&0xfffff == 0 {
					select {
					case <-stop:
						return
					default:
					}
				}
			}
		})
	}
	// Short goroutines are what a request's work looks like to the scheduler.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		done := make(chan struct{})
		go func() { close(done) }()
		<-done
		time.Sleep(time.Millisecond)
	}
	busy := delay.read()
	close(stop)
	group.Wait()
	if busy < shareDelayLimit {
		t.Fatalf("delay %s with every processor busy, under the limit %s", busy, shareDelayLimit)
	}
	time.Sleep(300 * time.Millisecond)
	t.Logf("delay %s while busy, %s after", busy, delay.read())
}

// A request whose organization's queue is full gets the answer of the local
// buckets before any of its work starts, and a request without an
// organization is never counted.
func TestCPUShareRefusalIsARateLimitAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &Server{share: newCPUShare()}
		server.share.procs = 1
		held, _ := server.share.enter("a", nil)
		server.share.observe(shareDelayLimit)
		server.share.observe(shareDelayLimit)
		for range shareOrgQueue {
			go func() { _, _ = server.share.enter("a", nil) }()
		}
		synctest.Wait()
		ctx := newTestRequest(t)
		if ticket, ok := server.enterShare(ctx, "a"); ok || ticket != nil {
			t.Fatal("a full queue admitted the request")
		}
		response := testResponse(ctx)
		// The writer rounds the wait up and spreads callers over a second.
		if after := response.Header().Get("Retry-After"); response.Code != 429 || after != "1" && after != "2" || !strings.Contains(response.Body.String(), `"rate_limit_exceeded"`) {
			t.Fatalf("answer %d %q %s", response.Code, response.Header().Get("Retry-After"), response.Body.String())
		}
		if ticket, ok := server.enterShare(newTestRequest(t), ""); !ok || ticket != nil {
			t.Fatal("a request without an organization waited")
		}
		// A server without the step, as tests build it, admits everything.
		if ticket, ok := (&Server{}).enterShare(newTestRequest(t), "a"); !ok || ticket != nil {
			t.Fatal("a server without the step refused")
		}
		held.leave()
		time.Sleep(shareMaxWait)
	})
}

// An organization whose requests take a second each queues only what can start
// within shareMaxWait, and the next request is refused at once instead of after
// the wait, while an organization with short requests still queues.
func TestCPUShareRefusesAtOnceWhatCannotStartInTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		share := newCPUShare()
		share.procs = 2
		var running []*shareTicket
		for range 2 {
			ticket, _ := share.enter("heavy", nil)
			ticket.charge(time.Second)
			running = append(running, ticket)
		}
		share.observe(shareDelayLimit)
		share.observe(shareDelayLimit)
		for _, ticket := range running {
			ticket.leave()
		}
		// The two places hold heavy requests again, and the step keeps its limit of two.
		running = running[:0]
		for range 2 {
			ticket, _ := share.enter("heavy", nil)
			running = append(running, ticket)
		}
		mean := share.orgs["heavy"].mean
		// A request queues while (queued - places) × mean stays under shareMaxWait × places.
		fits := int(math.Ceil(2 + shareMaxWait.Seconds()*2/mean))
		for range fits {
			go func() { _, _ = share.enter("heavy", nil) }()
		}
		synctest.Wait()
		started := time.Now()
		if _, err := share.enter("heavy", nil); !errors.Is(err, errCPUShare) || time.Since(started) != 0 {
			t.Fatalf("a request that cannot start in time: %v after %s", err, time.Since(started))
		}
		go func() { _, _ = share.enter("light", nil) }()
		synctest.Wait()
		if got := share.diagnostics(); got.Waiting != fits+1 || got.Refused != 1 {
			t.Fatalf("diagnostics %+v, want %d waiting", got, fits+1)
		}
		for _, ticket := range running {
			ticket.leave()
		}
		time.Sleep(shareMaxWait)
	})
}
