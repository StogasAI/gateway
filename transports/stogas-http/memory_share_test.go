package stogashttp

import (
	"errors"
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

// Requests of an organization share what its policies keep in memory, so each part costs the organization once,
// from the first request that holds it until the last one ends. Another organization pays for itself.
func TestAnOrganizationPaysOnceForItsPolicies(t *testing.T) {
	admission := &requestMemoryAdmission{budget: requestMemoryBudgetBytes}
	requests := map[string]int64{}
	start := func(org string) *requestMemoryLease {
		t.Helper()
		lease, ok := admission.acquire(0)
		if !ok || !admission.admitOrganization(org, lease) {
			t.Fatal("refused")
		}
		requests[org]++
		return lease
	}
	end := func(org string, lease *requestMemoryLease) {
		lease.release()
		requests[org]--
	}
	hold := func(lease *requestMemoryLease, parts []billing.PolicyPart) {
		t.Helper()
		if err := lease.holdPolicies(parts); err != nil {
			t.Fatal(err)
		}
	}
	// costs checks what the policies of each organization cost beside its requests.
	costs := func(step string, want map[string]int64) {
		t.Helper()
		total := int64(0)
		for org, policies := range want {
			held := policies*heldByteCost + requests[org]*minimumRequestWeightBytes
			if owner := admission.share.owners[org]; owner == nil || owner.held.Load() != held {
				t.Fatalf("%s: %q holds %+v, want %d", step, org, owner, held)
			}
			total += held
		}
		if reserved := admission.reserved.Load(); reserved != total || len(admission.share.owners) != len(want) {
			t.Fatalf("%s: %d bytes for %d organizations, want %d for %d", step, reserved, len(admission.share.owners), total, len(want))
		}
	}
	const dictionary = 1 << 20
	part := func(of *string, bytes int64) billing.PolicyPart { return billing.PolicyPart{Of: of, Bytes: bytes} }
	firstKey, secondKey, shared, late := new(string), new(string), new(string), new(string)
	settings := []billing.PolicyPart{part(firstKey, 1000), part(shared, dictionary)}

	one, two, three, foreign := start("a"), start("a"), start("a"), start("b")
	costs("before any policy", map[string]int64{"a": 0, "b": 0})
	hold(one, settings)
	costs("the first request", map[string]int64{"a": 1000 + dictionary, "b": 0})
	hold(two, settings)
	hold(one, settings)
	costs("another request of the key", map[string]int64{"a": 1000 + dictionary, "b": 0})
	hold(three, []billing.PolicyPart{part(secondKey, 500), part(shared, dictionary)})
	costs("a request of another key", map[string]int64{"a": 1500 + dictionary, "b": 0})
	hold(foreign, []billing.PolicyPart{part(shared, dictionary)})
	costs("another organization", map[string]int64{"a": 1500 + dictionary, "b": dictionary})

	// A dictionary grows when it is built, and a request can load more policies as it goes on.
	built := []billing.PolicyPart{part(firstKey, 1000), part(shared, 3*dictionary), part(late, 200)}
	hold(one, built)
	hold(two, built)
	costs("a dictionary that was built", map[string]int64{"a": 1700 + 3*dictionary, "b": dictionary})
	// A request can know only its size from before.
	before := start("a")
	hold(before, settings)
	costs("settings from before the build", map[string]int64{"a": 1700 + 3*dictionary, "b": dictionary})
	end("a", before)

	end("a", one)
	costs("the end of one of two", map[string]int64{"a": 1700 + 3*dictionary, "b": dictionary})
	end("a", two)
	costs("the last request of a key", map[string]int64{"a": 500 + 3*dictionary, "b": dictionary})
	end("a", three)
	delete(requests, "a")
	costs("the end of an organization", map[string]int64{"b": dictionary})
	if err := three.holdPolicies(settings); err == nil {
		t.Fatal("a request that had ended took memory")
	}
	// A request counts for the last organization that it was given, with its policies.
	if !admission.admitOrganization("c", foreign) {
		t.Fatal("refused")
	}
	requests = map[string]int64{"c": 1}
	costs("another organization's request", map[string]int64{"c": 0})
	hold(foreign, settings)
	costs("its policies", map[string]int64{"c": 1000 + dictionary})
	foreign.release()
	if admission.reserved.Load() != 0 || len(admission.share.owners) != 0 {
		t.Fatalf("left %d bytes and %d organizations", admission.reserved.Load(), len(admission.share.owners))
	}
}

// While the guest is short of memory, a request whose policies no longer fit its organization's part is refused
// and holds no more than before, and one that needs nothing new goes on.
func TestPoliciesBeyondAnOrganizationsPartAreRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		admission := &requestMemoryAdmission{budget: budgetToStart(16 * memoryShareFloor)}
		start := func(org string, body int64) *requestMemoryLease {
			t.Helper()
			lease, ok := admission.acquire(int(body / heldByteCost))
			if !ok || !admission.admitOrganization(org, lease) {
				t.Fatal("refused")
			}
			return lease
		}
		known := []billing.PolicyPart{{Of: new(string), Bytes: 1 << 20}}
		first := start("heavy", admission.sharedBytes()-memoryShareFloor/2)
		if err := first.holdPolicies(known); err != nil {
			t.Fatal(err)
		}
		second, others := start("heavy", 0), start("others", memoryShareFloor)
		reserved := admission.reserved.Load()
		more := append([]billing.PolicyPart{{Of: new(string), Bytes: 1 << 20}}, known...)
		if err := second.holdPolicies(more); !errors.Is(err, errRequestMemoryShare) || admission.reserved.Load() != reserved {
			t.Fatalf("%v with %d bytes, want a refusal with %d", err, admission.reserved.Load(), reserved)
		}
		if err := second.holdPolicies(known); err != nil || admission.reserved.Load() != reserved {
			t.Fatalf("%v with %d bytes for what its organization holds, want %d", err, admission.reserved.Load(), reserved)
		}
		// Beyond the budget, every organization is refused.
		full := start("light", 0)
		if err := full.holdPolicies([]billing.PolicyPart{{Of: new(string), Bytes: admission.budgetBytes()}}); err == nil || admission.reserved.Load() != reserved+minimumRequestWeightBytes {
			t.Fatalf("%v with %d bytes", err, admission.reserved.Load())
		}
		for _, lease := range []*requestMemoryLease{first, second, others, full} {
			lease.release()
		}
		if admission.reserved.Load() != 0 || len(admission.share.owners) != 0 {
			t.Fatalf("left %d bytes and %d organizations", admission.reserved.Load(), len(admission.share.owners))
		}
	})
}

// Concurrent requests of several organizations, with policies that they share and with streams and
// retained bytes that end in any order, leave no count behind.
func TestMemoryShareKeepsItsCountsUnderRandomLoad(t *testing.T) {
	admission := &requestMemoryAdmission{budget: 64 * minimumRequestWeightBytes}
	policies := make([]billing.PolicyPart, 8)
	for index := range policies {
		policies[index] = billing.PolicyPart{Of: new(string), Bytes: int64(1) << (10 + index)}
	}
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
				for range random.IntN(4) {
					from := random.IntN(len(policies))
					_ = lease.holdPolicies(policies[from : from+1+random.IntN(len(policies)-from)])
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
			testRequestURI(ctx, "/v1/chat/completions")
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
