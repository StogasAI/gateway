package stogashttp

import (
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

func TestMemoryShareLevelIsMaxMinFair(t *testing.T) {
	for _, test := range []struct {
		held     []int64
		capacity int64
		level    int64
	}{
		// Where everything fits, the level is what the largest may grow to.
		{nil, 100, 100},
		{[]int64{10, 20}, 100, 90},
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

// holdFloor takes as much memory as an organization may hold however many others do.
func holdFloor(admission *requestMemoryAdmission) (*requestMemoryLease, bool) {
	return admission.acquire(int(memoryShareFloor / heldByteCost))
}

// One organization fills three quarters of the budget and is refused beyond
// them, while another organization still starts requests, until the first
// holds less again. A refused request releases its lease, as the gateway's
// handlers do.
func TestMemoryShareLeavesRoomForOtherOrganizations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		admission := &requestMemoryAdmission{budget: budgetToStart(16 * memoryShareFloor)}
		start := func(org string) (*requestMemoryLease, bool) {
			lease, ok := holdFloor(admission)
			if !ok {
				return nil, false
			}
			if !admission.admitOrganization(org, lease) {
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
			diagnostics.TopOrganizationBytes != 12*memoryShareFloor || diagnostics.Refused != 1 ||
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

// However many organizations hold memory, an agent's request of each fits
// until the guest is full.
func TestMemoryShareAlwaysFitsAnAgentsRequest(t *testing.T) {
	const requests = 16
	admission := &requestMemoryAdmission{budget: budgetToStart(requests * memoryShareFloor)}
	for index := range requests {
		lease, ok := holdFloor(admission)
		if !ok || !admission.admitOrganization(fmt.Sprint(index), lease) {
			t.Fatalf("refused organization %d", index)
		}
		admission.share.levelAt = time.Time{}
	}
	if _, ok := admission.acquire(0); ok || admission.share.refused != 0 {
		t.Fatalf("admitted past the budget, or %d refusals", admission.share.refused)
	}
}

// What a request holds counts for its organization through every change of its
// lease: its body, preparation and reply, the delivery bytes pinned in it, and
// what others retain until they end.
func TestMemoryShareCountsWhatTheRequestHolds(t *testing.T) {
	admission := &requestMemoryAdmission{budget: requestMemoryBudgetBytes}
	lease, _ := admission.acquire(0)
	org := "a"
	held := func(want int64) {
		t.Helper()
		owner := admission.share.owners[org]
		if owner == nil || owner.held.Load() != want || len(admission.share.owners) != 1 {
			t.Fatalf("held %v of %v, want %d", owner, admission.share.owners, want)
		}
	}
	// Bytes reserved before the organization is known count once it is.
	if err := lease.resize(1 << 20); err != nil {
		t.Fatal(err)
	}
	if !admission.admitOrganization("a", lease) {
		t.Fatal("admit")
	}
	held(lease.weight)
	for _, step := range []func() error{
		func() error { return lease.resize(2 << 20) },
		func() error { return lease.admitJSON(10_000, 0) },
		func() error { return lease.prepare(2<<20, 0) },
		func() error { lease.hold(1 << 20); return nil },
		func() error { lease.ReserveResponse(1<<20, 1_000); return nil },
	} {
		if err := step(); err != nil {
			t.Fatal(err)
		}
		held(lease.weight)
	}
	stream := lease.newRetainedLease(downstreamDeliveryMemory)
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
	// A lease counts for one organization, the last that it was given, and a
	// request without an organization or a lease counts for none.
	lease, _ = admission.acquire(0)
	if !admission.admitOrganization("a session", lease) || !admission.admitOrganization("b", lease) || !admission.admitOrganization("b", lease) ||
		!admission.admitOrganization("", lease) || !admission.admitOrganization("c", nil) {
		t.Fatal("admit")
	}
	org = "b"
	held(minimumRequestWeightBytes)
	lease.release()
	// A request that has ended counts for nobody, whoever names it later.
	if admission.admitOrganization("b", lease); len(admission.share.owners) != 0 {
		t.Fatalf("organizations %v", admission.share.owners)
	}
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
				if !admission.admitOrganization(fmt.Sprint(random.IntN(4)), lease) {
					lease.release()
					continue
				}
				stream := lease.newRetainedLease(downstreamDeliveryMemory)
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

// An upload counts for its organization from its first byte. While the guest is
// short of memory, an organization that holds its part gets no more, whether its
// upload starts or grows, and the uploads of another organization go on.
func TestUploadsCountForTheirOrganization(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &Server{config: stogas.Config{MaxRequestBodyMiB: 128}, memory: &requestMemoryAdmission{budget: budgetToStart(16 * memoryShareFloor)}}
		type upload struct {
			ctx  *requestContext
			body *io.PipeWriter
			ends chan bool
		}
		start := func(org string) upload {
			ctx := newTestRequest(t)
			testRequestURI(ctx, mustCatalogPath(t, catalog.RouteChat))
			ctx.request.Method = http.MethodPost
			ctx.credential = &apiCredential{Claims: &billing.APIKeyClaims{OrganizationID: org}}
			reader, writer := io.Pipe()
			testRequestBodyStream(ctx, reader, -1)
			ctx.request.Body = reader
			u := upload{ctx, writer, make(chan bool, 1)}
			go func() {
				arrived := false
				server.requestBodyAdmission(func(*requestContext) { arrived = true })(ctx)
				_ = reader.Close() // as net/http does
				u.ends <- arrived
			}()
			synctest.Wait()
			return u
		}
		refused := func(name string, u upload) {
			t.Helper()
			if arrived, response := <-u.ends, testResponse(u.ctx); arrived || response.Code != http.StatusTooManyRequests || !strings.Contains(response.Body.String(), `"rate_limit_exceeded"`) {
				t.Fatalf("%s: arrived: %t, answer %d %s", name, arrived, response.Code, response.Body)
			}
		}
		// The organization has room for two small uploads beside its other requests.
		shared := server.memory.sharedBytes()
		others, _ := server.memory.acquire(int((shared - 2*minimumRequestWeightBytes) / heldByteCost))
		server.memory.admitOrganization("heavy", others)
		heavy := []upload{start("heavy"), start("heavy")}
		if share := server.memory.diagnostics().Share; share.TopOrganization != "heavy" || share.TopOrganizationBytes != shared {
			t.Fatalf("diagnostics %+v", share)
		}
		refused("a new upload", start("heavy"))
		time.Sleep(memoryShareLevelEvery)
		light := start("light")
		part := make([]byte, 200<<10)
		go func() { _, _ = heavy[0].body.Write(part) }()
		refused("an upload that grows", heavy[0])
		if _, err := light.body.Write(part); err != nil {
			t.Fatal(err)
		}
		for _, u := range []upload{heavy[1], light} {
			u.body.Close()
			if !<-u.ends {
				t.Fatalf("answer %d %s", testResponse(u.ctx).Code, testResponse(u.ctx).Body)
			}
		}
		others.release()
		if server.memory.reserved.Load() != 0 || len(server.memory.share.owners) != 0 || server.memory.share.refused != 2 {
			t.Fatalf("left %d bytes and %d organizations after %d refusals", server.memory.reserved.Load(), len(server.memory.share.owners), server.memory.share.refused)
		}
	})
}

// A request that waits for its place holds its body alone. Once it has the
// place, the memory of its preparation is charged before any work starts, and a
// guest without that memory refuses the request.
func TestPreparationIsChargedOnceTheRequestHasItsPlace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &Server{share: newCPUShare(), memory: &requestMemoryAdmission{}}
		server.share.places, server.share.beside = 1, 0
		ctx := newTestRequest(t)
		ctx.memory.release()
		testRequestBody(ctx, strings.Repeat("a", 1<<20))
		body, prepared := heldByteCost*int64(cap(ctx.body)), heldByteCost*int64(cap(ctx.body))+(preparationByteCost-heldByteCost)*int64(len(ctx.body))
		ctx.memory, _ = server.memory.acquire(cap(ctx.body))
		other, _ := shareRequest(smallRequest)
		held, err := server.share.enter(other, "other", len(other.body))
		if err != nil {
			t.Fatal(err)
		}
		admitted := make(chan bool, 1)
		go func() { admitted <- server.admitPreparation(ctx, "a") }()
		synctest.Wait()
		if got := server.memory.reserved.Load(); got != body || server.share.diagnostics().Waiting != 1 {
			t.Fatalf("a waiting request holds %d bytes, want %d", got, body)
		}
		held.leave()
		if !<-admitted || server.memory.reserved.Load() != prepared || server.memory.share.owners["a"].held.Load() != prepared {
			t.Fatalf("a preparation holds %d bytes, want %d", server.memory.reserved.Load(), prepared)
		}
		ctx.share.leave()
		if err := ctx.memory.resize(cap(ctx.body)); err != nil {
			t.Fatal(err)
		}
		server.memory.budget = budgetToStart(prepared) - 16
		// Nobody else holds memory, so the guest and not the organization's part ends it.
		ctx.share, ctx.memory.owner = nil, nil
		if server.admitPreparation(ctx, "") {
			t.Fatal("a preparation started without its memory")
		}
		if response := testResponse(ctx); response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), `"gateway_capacity_exceeded"`) || server.memory.reserved.Load() != body {
			t.Fatalf("answer %d %s, %d bytes held", response.Code, response.Body, server.memory.reserved.Load())
		}
	})
}

// An organization over its part gets the answer of the local buckets, and the
// refusal and the gateway's own capacity refusals show in diagnostics.
func TestMemoryShareRefusalIsARateLimitAnswer(t *testing.T) {
	server := &Server{memory: &requestMemoryAdmission{budget: budgetToStart(4 * memoryShareFloor)}}
	lease, _ := server.memory.acquire(int(server.memory.sharedBytes() / heldByteCost))
	server.memory.admitOrganization("a", lease)
	ctx := newTestRequest(t)
	ctx.memory, _ = server.memory.acquire(0)
	if server.enterShare(ctx, "a") || ctx.share != nil {
		t.Fatal("admitted an organization over its part")
	}
	// Both refusals ask for a wait in which the answers of other requests end.
	waits := func(response *httptest.ResponseRecorder) bool {
		seconds, err := strconv.Atoi(response.Header().Get("Retry-After"))
		return err == nil && seconds >= 5 && seconds <= 21
	}
	if response := testResponse(ctx); response.Code != 429 || !waits(response) || !strings.Contains(response.Body.String(), `"rate_limit_exceeded"`) {
		t.Fatalf("answer %d %q %s", response.Code, response.Header().Get("Retry-After"), response.Body.String())
	}
	if !server.enterShare(ctx, "b") {
		t.Fatal("refused an organization that holds nothing")
	}
	full := newTestRequest(t)
	server.writeLocalError(full, errRequestMemoryCapacity)
	if response := testResponse(full); response.Code != 503 || !waits(response) || !strings.Contains(response.Body.String(), `"gateway_capacity_exceeded"`) {
		t.Fatalf("answer %d %q %s", response.Code, response.Header().Get("Retry-After"), response.Body.String())
	}
	diagnostics := server.memory.diagnostics()
	if diagnostics.Share.Refused != 1 || diagnostics.Share.TopOrganization != "a" ||
		diagnostics.CapacityRefusals != 1 || diagnostics.LastCapacityRefusedAt == nil {
		t.Fatalf("diagnostics %+v", diagnostics)
	}
}

// The share's cost for each request: two map reads while the guest holds less
// than three quarters of its budget, and the level's computation over every
// organization that holds memory at most every memoryShareLevelEvery beyond.
func BenchmarkMemoryShare(b *testing.B) {
	for _, organizations := range []int{1, 100, 10_000} {
		for _, pressed := range []bool{false, true} {
			b.Run(fmt.Sprintf("organizations=%d/pressed=%t", organizations, pressed), func(b *testing.B) {
				admission := &requestMemoryAdmission{budget: requestMemoryBudgetBytes}
				for index := range organizations {
					lease, _ := admission.acquire(0)
					admission.admitOrganization(fmt.Sprint(index), lease)
				}
				if pressed {
					admission.reserved.Add(admission.sharedBytes())
				}
				lease, _ := admission.acquire(0)
				b.ResetTimer()
				for index := 0; b.Loop(); index++ {
					// The lease moves between two organizations, so each call counts it anew.
					admission.admitOrganization(fmt.Sprint(index%2), lease)
					admission.share.levelAt = time.Time{}
				}
			})
		}
	}
}
