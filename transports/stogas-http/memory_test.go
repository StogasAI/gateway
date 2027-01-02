package stogashttp

import (
	"bytes"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// budgetToStart is a budget of which requests that have not started yet may fill bytes.
func budgetToStart(bytes int64) int64 { return (bytes + 14) / 15 * 16 }

// reserve takes bytes of the whole budget.
func (a *requestMemoryAdmission) reserve(class memoryReservationClass, bytes int64) bool {
	return a.reserveWithin(class, bytes, a.budgetBytes())
}

func TestJSONStructureRejectionFitsAlreadyAdmittedScanMemory(t *testing.T) {
	for _, escaped := range []bool{false, true} {
		var input strings.Builder
		input.WriteByte('{')
		for index := range 100_000 {
			if index != 0 {
				input.WriteByte(',')
			}
			if escaped {
				fmt.Fprintf(&input, `"\u006b%x":0`, index)
			} else {
				fmt.Fprintf(&input, `"%x":0`, index)
			}
		}
		input.WriteByte('}')
		body := []byte(input.String())
		admission := &requestMemoryAdmission{budget: budgetToStart(bodyMemoryWeight(len(body)))}
		lease, ok := admission.acquire(len(body))
		if !ok {
			t.Fatal("body admission failed")
		}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		fields, err := catalog.DecodeRequestBody(body, lease.admitJSON)
		runtime.ReadMemStats(&after)
		if !errors.Is(err, errRequestMemoryCapacity) || fields != nil {
			t.Fatalf("structure admission should reject: %v", err)
		}
		// Total allocation is a conservative upper bound on retained scratch.
		// Field/name maps used to exceed the body's own charge before rejection.
		if allocated := int64(after.TotalAlloc - before.TotalAlloc); allocated > lease.weight {
			t.Fatalf("escaped=%v: scan allocated %d bytes before admission, for a charge of %d", escaped, allocated, lease.weight)
		}
		lease.release()
		if admission.reserved.Load() != 0 {
			t.Fatal("rejected structure retained its reservation")
		}
	}
}

// A request costs what it holds in each of its phases, and a step that does not fit changes nothing.
func TestARequestCostsWhatItHolds(t *testing.T) {
	const values, objects, mib = 10_000, 8000, int64(1 << 20)
	const structure = objects*requestJSONObjectBytes - 2*4*mib
	admission := &requestMemoryAdmission{}
	lease, _ := admission.acquire(1024)
	costs := func(phase string, want, preparing, reply int64) {
		t.Helper()
		stats := admission.diagnostics()
		if stats.ReservedBytes != want || stats.RequestReservedBytes != want || stats.PreparingReservedBytes != preparing || stats.ReplyReservedBytes != reply {
			t.Fatalf("%s: %d bytes, %d to prepare and %d for the reply, want %d, %d and %d",
				phase, stats.ReservedBytes, stats.PreparingReservedBytes, stats.ReplyReservedBytes, want, preparing, reply)
		}
	}
	step := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	costs("a small body", minimumRequestWeightBytes, 0, 0)
	step(lease.resize(4 << 20))
	costs("a body", 8*mib, 0, 0)
	step(lease.admitJSON(values, objects))
	step(lease.admitJSON(values, objects))
	costs("a decoded body", 8*mib+structure, structure, 0)
	if err := lease.admitJSON(int(requestMemoryBudgetBytes), 0); !errors.Is(err, errRequestMemoryCapacity) {
		t.Fatalf("too much structure: %v", err)
	}
	costs("refused structure", 8*mib+structure, structure, 0)
	step(lease.prepare(4<<20, 0))
	costs("a preparation", 40*mib+structure, 32*mib+structure, 0)
	// Processing can make the body larger.
	step(lease.prepare(5<<20, 1<<20))
	costs("a larger preparation", 50*mib+structure, 42*mib+structure, 0)

	lease.hold(16 * mib)
	costs("the plan and a provider body", 16*mib+usualReplyCost, 0, usualReplyCost)
	lease.hold(10 * mib)
	costs("a provider body", 10*mib+usualReplyCost, 0, usualReplyCost)
	// What the request's own policy compiles to for a pair stays, because the reply meets the same policy.
	step(lease.compile(mib))
	costs("its own policy", 12*mib+usualReplyCost, 0, usualReplyCost)
	if err := lease.compile(requestMemoryBudgetBytes); !errors.Is(err, errRequestMemoryCapacity) {
		t.Fatalf("a policy beyond the budget: %v", err)
	}
	costs("a refused policy", 12*mib+usualReplyCost, 0, usualReplyCost)
	step(lease.prepare(4<<20, 0))
	step(lease.compile(mib))
	costs("the next pair", 46*mib+usualReplyCost+structure, 32*mib+structure, usualReplyCost)
	// What stays can cost more than the preparation did, as far as the budget has room for it.
	lease.hold(100 * mib)
	costs("a request that keeps much", 104*mib, 0, 0)
	lease.hold(1 << 40)
	costs("a request that keeps too much", 104*mib, 0, 0)
	step(lease.prepare(4<<20, 0))
	lease.hold(10 * mib)

	// A usual reply is already charged.
	if !lease.ReserveResponse(10<<10, 10) {
		t.Fatal("a usual reply was refused")
	}
	costs("a usual reply", 14*mib+usualReplyCost, 0, usualReplyCost)
	if !lease.ReserveResponse(1<<20, values) {
		t.Fatal("a long reply was refused")
	}
	reply := replyByteCost*(1<<20+10<<10) + (values+10)*requestJSONValueBytes
	costs("a long reply", 14*mib+reply, 0, reply)

	release, ok := lease.retain(100)
	if !ok {
		t.Fatal("cannot retain compact accounting")
	}
	lease.release()
	costs("an ended request", 100, 0, 0)
	if lease.admitJSON(values, objects) == nil || lease.ReserveResponse(1, 0) {
		t.Fatal("an ended request took memory")
	}
	release()
	costs("the end", 0, 0, 0)
}

// New requests leave a part of the budget to the requests that run, whose replies would otherwise
// end for want of memory.
func TestRunningRequestsGetTheMemoryThatNewOnesLeave(t *testing.T) {
	const requests = 30
	admission := &requestMemoryAdmission{budget: budgetToStart(requests * minimumRequestWeightBytes)}
	var running *requestMemoryLease
	for range requests {
		lease, ok := admission.acquire(0)
		if !ok {
			t.Fatal("refused a request that fits")
		}
		running = lease
	}
	if _, ok := admission.acquire(0); ok || !admission.saturated() {
		t.Fatal("a new request took what is left for running ones")
	}
	// Neither can a request that has made no provider body yet.
	if err := running.prepare(1<<20, 0); !errors.Is(err, errRequestMemoryCapacity) {
		t.Fatalf("a preparation: %v", err)
	}
	running.hold(0)
	left := admission.budgetBytes() - admission.reserved.Load()
	if !running.ReserveResponse((left+minimumRequestWeightBytes)/replyByteCost, 0) || running.ReserveResponse(1<<20, 0) {
		t.Fatalf("a running request got %d bytes of the %d left", running.weight-minimumRequestWeightBytes, left)
	}
	if got := admission.responseFailures.Load(); got != 1 {
		t.Fatalf("%d requests failed for their replies", got)
	}
}

// Events that wait for their client are pinned in the request's own reservation, and take more only
// where that does not cover them.
func TestPinnedBytesTakeOnlyWhatTheirRequestLeavesUncovered(t *testing.T) {
	admission := &requestMemoryAdmission{budget: 4 * minimumRequestWeightBytes}
	request, _ := admission.acquire(0)
	events := request.newRetainedLease(downstreamDeliveryMemory)
	holds := func(phase string, total, pinned int64) {
		t.Helper()
		stats := admission.diagnostics()
		if stats.ReservedBytes != total || stats.DownstreamReservedBytes != pinned || stats.RequestReservedBytes != total-pinned || request.weight != total {
			t.Fatalf("%s: %d bytes with %d pinned, want %d with %d", phase, stats.ReservedBytes, stats.DownstreamReservedBytes, total, pinned)
		}
	}
	part := int(minimumRequestWeightBytes / 4)
	if !events.grow(3 * part) {
		t.Fatal("covered events were refused")
	}
	holds("covered", minimumRequestWeightBytes, int64(3*part))
	if !events.grow(3 * part) {
		t.Fatal("events beyond the reservation were refused in an empty guest")
	}
	holds("uncovered", int64(6*part), int64(6*part))
	if events.grow(11 * part) {
		t.Fatal("events went past the budget")
	}
	holds("refused", int64(6*part), int64(6*part))
	events.shrink(part)
	holds("read in part", int64(5*part), int64(5*part))
	events.shrink(4 * part)
	holds("read", minimumRequestWeightBytes, int64(part))
	if !events.grow(5 * part) {
		t.Fatal("events were refused")
	}
	// The request ends before its client has read everything.
	request.release()
	if stats := admission.diagnostics(); stats.ReservedBytes != int64(6*part) || stats.DownstreamReservedBytes != int64(6*part) {
		t.Fatalf("after the request: %d bytes, %d pinned", stats.ReservedBytes, stats.DownstreamReservedBytes)
	}
	events.release()
	if stats := admission.diagnostics(); stats.ReservedBytes != 0 || stats.DownstreamReservedBytes != 0 || stats.RequestReservedBytes != 0 {
		t.Fatalf("left %+v", stats)
	}
}

func TestCompetingJSONStructureAdmissionsCannotOvercommit(t *testing.T) {
	const values = 10000
	admission := &requestMemoryAdmission{budget: budgetToStart(int64(values)*requestJSONValueBytes + minimumRequestWeightBytes)}
	var leases []*requestMemoryLease
	for range 2 {
		lease, ok := admission.acquire(0)
		if !ok {
			t.Fatal("byte-only request admission failed")
		}
		leases = append(leases, lease)
	}
	var admitted atomic.Int64
	var workers sync.WaitGroup
	for _, lease := range leases {
		workers.Go(func() {
			if lease.admitJSON(values, 0) == nil {
				admitted.Add(1)
			}
		})
	}
	workers.Wait()
	if admitted.Load() != 1 || admission.reserved.Load() > admission.budget {
		t.Fatal("competing structure allocations exceeded the shared budget")
	}
	for _, lease := range leases {
		lease.release()
	}
	if admission.reserved.Load() != 0 {
		t.Fatal("competing structure admission leaked reservations")
	}
}

func TestMemoryPressureReclaimsOnceAndRechecksTheSharedBudget(t *testing.T) {
	for _, release := range []bool{true, false} {
		admission := &requestMemoryAdmission{budget: 100}
		if !admission.reserve(scratchMemory, 80) {
			t.Fatal("reserve")
		}
		calls := 0
		admission.reclaim = func(needed int64) bool {
			calls++
			if needed != 30 {
				t.Fatalf("reclaimed more than needed: %d", needed)
			}
			if release {
				admission.release(scratchMemory, 30)
			}
			return true
		}
		if admission.reserve(requestLifetimeMemory, 101) || calls != 0 {
			t.Fatal("impossible reservation must not evict")
		}
		if got := admission.reserve(requestLifetimeMemory, 50); got != release || calls != 1 {
			t.Fatalf("reclamation must recheck actual free space once: admitted=%t calls=%d", got, calls)
		}
		if admission.reserved.Load() > 100 {
			t.Fatal("reclamation overcommitted the budget")
		}
		if release && (admission.classReserved[scratchMemory].Load() != 50 || admission.classReserved[requestLifetimeMemory].Load() != 50) {
			t.Fatal("reclamation changed an unrelated reservation class")
		}
	}
}

func TestMemoryPressureNeverQueuesCompetingReclamation(t *testing.T) {
	admission := &requestMemoryAdmission{budget: 100}
	admission.reserve(scratchMemory, 100)
	entered, finish, done := make(chan struct{}), make(chan struct{}), make(chan bool, 1)
	var calls atomic.Int64
	admission.reclaim = func(needed int64) bool {
		calls.Add(1)
		close(entered)
		<-finish
		admission.release(scratchMemory, needed)
		return true
	}
	go func() { done <- admission.reserve(requestLifetimeMemory, 50) }()
	<-entered
	if admission.reserve(requestLifetimeMemory, 50) {
		t.Fatal("competing pressure overcommitted memory")
	}
	close(finish)
	if !<-done || calls.Load() != 1 || admission.reserved.Load() != 100 {
		t.Fatal("pressure queued reclamation or lost accounting")
	}
}

func TestRequestMemoryRetentionTransfersUnderSaturation(t *testing.T) {
	for _, releaseFirst := range []bool{false, true} {
		t.Run(map[bool]string{false: "request finishes first", true: "retry finishes first"}[releaseFirst], func(t *testing.T) {
			admission := &requestMemoryAdmission{budget: budgetToStart(minimumRequestWeightBytes)}
			lease, ok := admission.acquire(0)
			if !ok {
				t.Fatal("admit")
			}
			if _, ok := admission.acquire(0); ok {
				t.Fatal("expected saturation")
			}
			for _, invalid := range []int{-1, 0, int(minimumRequestWeightBytes) + 1} {
				if _, ok := lease.retain(invalid); ok {
					t.Fatalf("retained invalid size %d", invalid)
				}
			}
			release, ok := lease.retain(50000)
			if !ok {
				t.Fatal("handoff tried to acquire more capacity")
			}
			if got := admission.reserved.Load(); got != minimumRequestWeightBytes {
				t.Fatalf("live work charge=%d", got)
			}
			if releaseFirst {
				release()
				if got := admission.reserved.Load(); got != minimumRequestWeightBytes {
					t.Fatalf("retry completion released live work: %d", got)
				}
				lease.release()
			} else {
				lease.release()
				if got := admission.reserved.Load(); got != 50000 {
					t.Fatalf("retained charge=%d", got)
				}
				if _, ok := lease.retain(1); ok {
					t.Fatal("retained from a released request")
				}
				release()
			}
			release()
			lease.release()
			if got := admission.reserved.Load(); got != 0 {
				t.Fatalf("reservation leak=%d", got)
			}
		})
	}
	admission := &requestMemoryAdmission{budget: budgetToStart(minimumRequestWeightBytes)}
	lease, _ := admission.acquire(0)
	release, _ := lease.retain(50000)
	var group sync.WaitGroup
	for range 20 {
		group.Go(lease.release)
		group.Go(release)
	}
	group.Wait()
	if got := admission.reserved.Load(); got != 0 {
		t.Fatalf("concurrent release left %d bytes", got)
	}
}

// A close keeps all that its request itself holds, and nothing that another
// owner retained: that owner releases its part when it ends.
func TestAClosedHoldKeepsItsRequestsOwnMemoryUntilItEnds(t *testing.T) {
	admission := &requestMemoryAdmission{budget: budgetToStart(2 * minimumRequestWeightBytes)}
	request, ok := admission.acquire(0)
	if !ok {
		t.Fatal("admit")
	}
	releaseTransport, ok := request.retain(int(minimumRequestWeightBytes / 4))
	if !ok {
		t.Fatal("retain")
	}
	release := request.keep()
	kept := minimumRequestWeightBytes * 3 / 4
	if got := admission.databaseWaitReserved.Load(); got != kept {
		t.Fatalf("database waits = %d, want %d", got, kept)
	}
	request.release()
	releaseTransport()
	if got := admission.reserved.Load(); got != kept {
		t.Fatalf("an ended request with a close holds %d bytes, want %d", got, kept)
	}
	// New requests cannot have what the close keeps.
	other, ok := admission.acquire(0)
	if !ok {
		t.Fatal("admit beside the close")
	}
	if _, ok := admission.acquire(0); ok {
		t.Fatal("a new request took the close's memory")
	}
	release()
	release()
	other.release()
	if admission.reserved.Load() != 0 || admission.databaseWaitReserved.Load() != 0 {
		t.Fatalf("reserved %d bytes, %d waiting for the database", admission.reserved.Load(), admission.databaseWaitReserved.Load())
	}
	// A request that already ended keeps nothing.
	ended, _ := admission.acquire(0)
	ended.release()
	ended.keep()()
	if admission.reserved.Load() != 0 || admission.databaseWaitReserved.Load() != 0 {
		t.Fatal("an ended request kept memory")
	}
}

func TestRequestMemoryAdmissionUsesBoundedWeightedCapacity(t *testing.T) {
	admission := &requestMemoryAdmission{}
	lease, ok := admission.acquire(16 * 1024 * 1024)
	if !ok || lease == nil {
		t.Fatal("expected normal request to be admitted")
	}
	if got, want := admission.reserved.Load(), int64(32*1024*1024); got != want {
		t.Fatalf("reserved bytes = %d, want %d", got, want)
	}
	if got, want := admission.classReserved[requestLifetimeMemory].Load(), admission.reserved.Load(); got != want {
		t.Fatalf("request reservation = %d, want %d", got, want)
	}
	lease.release()
	lease.release()
	if got := admission.reserved.Load(); got != 0 {
		t.Fatalf("release must be idempotent, reserved = %d", got)
	}

	if lease, ok := admission.acquire(int(requestMemoryBudgetBytes / 2)); ok || lease != nil {
		t.Fatal("expected an individually oversized weighted request to be rejected")
	}
	if got := admission.classFailures[requestLifetimeMemory].Load(); got != 1 {
		t.Fatalf("request reservation failures = %d, want 1", got)
	}
}

func TestRequestMemoryLeaseCanShrinkBeforeTransfer(t *testing.T) {
	admission := &requestMemoryAdmission{}
	lease, ok := admission.acquire(128 * 1024 * 1024)
	if !ok {
		t.Fatal("expected maximum request reservation")
	}
	if lease.resize(2*1024*1024) != nil {
		t.Fatal("expected reservation to shrink")
	}
	if got, want := admission.reserved.Load(), int64(4*1024*1024); got != want {
		t.Fatalf("resized bytes = %d, want %d", got, want)
	}
	lease.release()
	if got := admission.reserved.Load(); got != 0 {
		t.Fatalf("resized lease release left %d bytes", got)
	}
}

func TestRequestMemoryLeaseAccountsStreamPayloadOnce(t *testing.T) {
	admission := &requestMemoryAdmission{}
	const streamBytes = 16
	streamWeight := int64(streamBytes)
	admission.reserved.Store(requestMemoryBudgetBytes - streamWeight)
	lease := admission.newLease(scratchMemory)
	if !lease.grow(streamBytes) {
		t.Fatal("expected stream bytes up to the aggregate budget to be admitted")
	}
	if lease.grow(1) {
		t.Fatal("expected stream bytes above the aggregate budget to be rejected")
	}
	lease.release()
	lease.release()
	if got, want := admission.reserved.Load(), requestMemoryBudgetBytes-streamWeight; got != want {
		t.Fatalf("stream lease release left %d bytes, want %d", got, want)
	}
	if got := admission.classFailures[scratchMemory].Load(); got != 1 {
		t.Fatalf("stream reservation failures = %d, want 1", got)
	}
}

func TestRequestMemoryBudgetScalesDownWithGoLimit(t *testing.T) {
	if got := requestMemoryBudgetForGoLimit(0); got != 1 {
		t.Fatalf("zero-limit payload budget = %d, want 1", got)
	}
	if got, want := requestMemoryBudgetForGoLimit(5*1024*1024*1024), int64(5*1024*1024*1024); got != want {
		t.Fatalf("reduced payload budget = %d, want %d", got, want)
	}
	if got, want := requestMemoryBudgetForGoLimit(DefaultGoMemoryLimitBytes-1), requestMemoryBudgetBytes-1; got != want {
		t.Fatalf("near-default payload budget = %d, want %d", got, want)
	}
	if got := requestMemoryBudgetForGoLimit(DefaultGoMemoryLimitBytes * 2); got != requestMemoryBudgetBytes {
		t.Fatalf("payload budget grew past guest cap: %d", got)
	}
}

func TestRequestMemoryAdmissionReportsOnlyActualSaturation(t *testing.T) {
	admission := &requestMemoryAdmission{}
	admission.reserved.Store(admission.startBudgetBytes() - minimumRequestWeightBytes)
	if admission.saturated() {
		t.Fatal("one minimum request still fits")
	}
	admission.reserved.Add(1)
	if !admission.saturated() {
		t.Fatal("admission must be saturated when a minimum request cannot fit")
	}
}

func TestRequestMemoryDiagnosticsSeparateReservationClasses(t *testing.T) {
	admission := &requestMemoryAdmission{budget: budgetToStart(2 * minimumRequestWeightBytes)}
	request, ok := admission.acquire(1)
	if !ok {
		t.Fatal("expected request reservation")
	}
	stream := admission.newLease(scratchMemory)
	delivery := admission.newLease(downstreamDeliveryMemory)
	if !stream.grow(10) || !delivery.grow(20) {
		t.Fatal("expected stream reservations")
	}
	if rejected, ok := admission.acquire(1); ok || rejected != nil {
		t.Fatal("expected second minimum request to exceed remaining capacity")
	}

	diagnostics := admission.diagnostics()
	if diagnostics.RequestReservedBytes != minimumRequestWeightBytes ||
		diagnostics.ScratchReservedBytes != 10 ||
		diagnostics.DownstreamReservedBytes != 20 ||
		diagnostics.ReservedBytes != minimumRequestWeightBytes+30 {
		t.Fatalf("unexpected memory diagnostics: %#v", diagnostics)
	}
	if diagnostics.PeakReservedBytes != diagnostics.ReservedBytes ||
		diagnostics.RequestReservationFailures != 1 ||
		!diagnostics.Saturated {
		t.Fatalf("unexpected capacity diagnostics: %#v", diagnostics)
	}

	request.release()
	stream.release()
	delivery.release()
	if got := admission.reserved.Load(); got != 0 {
		t.Fatalf("reservation release left %d bytes", got)
	}
}

// Bodies are copied and cleared in steps, whatever their length.
func TestBodiesCopyAndClearWhole(t *testing.T) {
	for _, length := range []int{0, 1, bodyStep - 1, bodyStep, bodyStep + 1, 3*bodyStep + 7} {
		from := make([]byte, length)
		for index := range from {
			from[index] = byte(index%251) + 1
		}
		to := make([]byte, length, length+bodyStep)
		copyBody(to, from)
		if !bytes.Equal(to, from) {
			t.Fatalf("a copy of %d bytes differs", length)
		}
		clearBody(to)
		if bytes.Count(to, []byte{0}) != length {
			t.Fatalf("%d bytes were not cleared", length)
		}
	}
}
