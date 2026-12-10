package stogashttp

import (
	"fmt"
	"math"
	"math/rand/v2"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestMemoryShareLevelIsMaxMinFair(t *testing.T) {
	for _, test := range []struct {
		held     []int64
		capacity int64
		level    int64
	}{
		{nil, 100, math.MaxInt64},
		{[]int64{10, 20}, 100, math.MaxInt64},
		// An organization alone keeps the whole capacity.
		{[]int64{90}, 60, 60},
		// Small holders keep what they hold and the large one gets the rest.
		{[]int64{1, 97, 1, 1}, 60, 57},
		{[]int64{50, 10, 40}, 60, 25},
		// Equal holders at the level are within it.
		{[]int64{30, 30}, 60, 30},
		{[]int64{5}, 0, 0},
	} {
		if level := fairLevel(append([]int64(nil), test.held...), test.capacity); level != test.level {
			t.Errorf("fairLevel(%v, %d) = %d, want %d", test.held, test.capacity, level, test.level)
		}
	}
}

// One organization fills three quarters of the budget and is refused beyond
// them, while another organization still starts requests, until the first
// holds less again. A refused request releases its lease, as the gateway's
// handlers do.
func TestMemoryShareLeavesRoomForOtherOrganizations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		admission := &requestMemoryAdmission{budget: 16 * minimumRequestWeightBytes}
		start := func(org string) (*requestMemoryLease, bool) {
			lease, ok := admission.acquire(0)
			if !ok {
				return nil, false
			}
			if !admission.admitOrganization(lease, org) {
				lease.release()
				return nil, false
			}
			return lease, true
		}
		var heavy []*requestMemoryLease
		for range 12 {
			lease, ok := start("heavy")
			if !ok {
				t.Fatalf("refused below the shared part, at %d requests", len(heavy))
			}
			heavy = append(heavy, lease)
		}
		if _, ok := start("heavy"); ok {
			t.Fatal("an organization alone took more than the shared part")
		}
		var light []*requestMemoryLease
		for range 4 {
			lease, ok := start("light")
			if !ok {
				t.Fatalf("refused another organization after %d requests", len(light))
			}
			light = append(light, lease)
		}
		if _, ok := start("light"); ok {
			t.Fatal("admitted past the budget")
		}
		diagnostics := admission.diagnostics().Share
		if diagnostics.Organizations != 2 || diagnostics.TopOrganization != "heavy" ||
			diagnostics.TopOrganizationBytes != 12*minimumRequestWeightBytes || diagnostics.Refused != 1 ||
			diagnostics.LastRefusedAt == nil || diagnostics.LevelBytes == 0 {
			t.Fatalf("diagnostics %+v", diagnostics)
		}
		// The level holds until it is computed again.
		for _, lease := range heavy[:4] {
			lease.release()
		}
		heavy = heavy[4:]
		time.Sleep(memoryShareLevelEvery)
		if _, ok := start("heavy"); ok {
			t.Fatal("an organization above its part started a request")
		}
		// 8 of 16 held: the guest is below the shared part, so nothing is refused.
		for _, lease := range light[:4] {
			lease.release()
		}
		lease, ok := start("heavy")
		if !ok {
			t.Fatal("refused below the shared part")
		}
		heavy = append(heavy, lease)
		for _, lease := range heavy {
			lease.release()
		}
		if admission.reserved.Load() != 0 || len(admission.share.owners) != 0 {
			t.Fatalf("left %d bytes and %d organizations", admission.reserved.Load(), len(admission.share.owners))
		}
	})
}

// What a request holds counts for its organization through every change of its
// lease: its body, structure and response, the stream state and delivery bytes
// pinned in it, and what others retain until they end.
func TestMemoryShareCountsWhatTheRequestHolds(t *testing.T) {
	admission := &requestMemoryAdmission{budget: requestMemoryBudgetBytes}
	lease, _ := admission.acquire(0)
	held := func(want int64) {
		t.Helper()
		owner := admission.share.owners["a"]
		if owner == nil || owner.held.Load() != want {
			t.Fatalf("held %v, want %d", owner, want)
		}
	}
	// Bytes reserved before the organization is known count once it is.
	if !lease.resize(1 << 20) {
		t.Fatal("resize")
	}
	if !admission.admitOrganization(lease, "a") {
		t.Fatal("admit")
	}
	held(lease.weight)
	if lease.admitJSON(10_000) != nil || !lease.ReserveResponse(1<<20, 1_000) || !lease.resize(2<<20) || !lease.resize(512) {
		t.Fatal("grow")
	}
	held(lease.weight)
	stream := lease.newRetainedLease(streamStateMemory)
	if !stream.grow(4096) {
		t.Fatal("pin")
	}
	stream.shrink(1024)
	retained, ok := lease.retain(8192)
	if !ok {
		t.Fatal("retain")
	}
	held(lease.weight)
	lease.release()
	held(3072 + 8192)
	stream.release()
	held(8192)
	retained()
	if admission.share.owners["a"] != nil || admission.reserved.Load() != 0 {
		t.Fatalf("left %d bytes and %d organizations", admission.reserved.Load(), len(admission.share.owners))
	}
	// A lease counts for one organization, and a request without an
	// organization or a lease counts for none.
	lease, _ = admission.acquire(0)
	if !admission.admitOrganization(lease, "a") || !admission.admitOrganization(lease, "b") ||
		!admission.admitOrganization(lease, "") || !admission.admitOrganization(nil, "c") {
		t.Fatal("admit")
	}
	if len(admission.share.owners) != 1 {
		t.Fatalf("organizations %v", admission.share.owners)
	}
	held(minimumRequestWeightBytes)
	lease.release()
	if len(admission.share.owners) != 0 {
		t.Fatalf("organizations %v", admission.share.owners)
	}
}

// Concurrent requests of several organizations, with streams and retained
// bytes that end in any order, leave no count behind.
func TestMemoryShareKeepsItsCountsUnderRandomLoad(t *testing.T) {
	admission := &requestMemoryAdmission{budget: 64 * minimumRequestWeightBytes}
	var group sync.WaitGroup
	for worker := range 16 {
		group.Go(func() {
			random := rand.New(rand.NewPCG(uint64(worker), 0))
			for range 300 {
				lease, ok := admission.acquire(random.IntN(1 << 16))
				if !ok {
					continue
				}
				if !admission.admitOrganization(lease, fmt.Sprint(random.IntN(4))) {
					lease.release()
					continue
				}
				stream := lease.newRetainedLease(streamStateMemory)
				stream.grow(random.IntN(1 << 12))
				retained, _ := lease.retain(1 + random.IntN(1<<10))
				ends := []func(){lease.release, stream.release}
				if retained != nil {
					ends = append(ends, retained)
				}
				random.Shuffle(len(ends), func(i, j int) { ends[i], ends[j] = ends[j], ends[i] })
				var ending sync.WaitGroup
				for _, end := range ends {
					ending.Go(end)
				}
				ending.Wait()
			}
		})
	}
	group.Wait()
	if admission.reserved.Load() != 0 || len(admission.share.owners) != 0 {
		t.Fatalf("left %d bytes and %d organizations", admission.reserved.Load(), len(admission.share.owners))
	}
}

// An organization over its part gets the answer of the local buckets, and the
// refusal and the gateway's own capacity refusals show in diagnostics.
func TestMemoryShareRefusalIsARateLimitAnswer(t *testing.T) {
	server := &Server{memory: &requestMemoryAdmission{budget: 4 * minimumRequestWeightBytes}}
	for range 3 {
		lease, _ := server.memory.acquire(0)
		server.memory.admitOrganization(lease, "a")
	}
	ctx := newTestRequest(t)
	ctx.memory, _ = server.memory.acquire(0)
	if ticket, ok := server.enterShare(ctx, "a"); ok || ticket != nil {
		t.Fatal("admitted an organization over its part")
	}
	response := testResponse(ctx)
	if after := response.Header().Get("Retry-After"); response.Code != 429 || after != "1" && after != "2" || !strings.Contains(response.Body.String(), `"rate_limit_exceeded"`) {
		t.Fatalf("answer %d %q %s", response.Code, response.Header().Get("Retry-After"), response.Body.String())
	}
	if _, ok := server.enterShare(ctx, "b"); !ok {
		t.Fatal("refused an organization that holds nothing")
	}
	full := newTestRequest(t)
	server.writeRequestMemoryCapacity(full)
	diagnostics := server.memory.diagnostics()
	if diagnostics.Share.Refused != 1 || diagnostics.Share.TopOrganization != "a" ||
		diagnostics.CapacityRefusals != 1 || diagnostics.LastCapacityRefusedAt == nil {
		t.Fatalf("diagnostics %+v", diagnostics)
	}
}

// The share's cost for each request: a map read while the guest holds less
// than three quarters of its budget, and the level's computation over every
// organization that holds memory at most every memoryShareLevelEvery beyond.
func BenchmarkMemoryShare(b *testing.B) {
	for _, organizations := range []int{1, 100, 10_000} {
		for _, pressed := range []bool{false, true} {
			b.Run(fmt.Sprintf("organizations=%d/pressed=%t", organizations, pressed), func(b *testing.B) {
				admission := &requestMemoryAdmission{budget: requestMemoryBudgetBytes}
				for index := range organizations {
					lease, _ := admission.acquire(0)
					admission.admitOrganization(lease, fmt.Sprint(index))
				}
				if pressed {
					admission.reserved.Add(admission.sharedBytes())
				}
				lease, _ := admission.acquire(0)
				b.ResetTimer()
				for b.Loop() {
					admission.admitOrganization(lease, "0")
					admission.share.levelAt = time.Time{}
				}
			})
		}
	}
}
