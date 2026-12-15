package chutese2ee

import (
	"context"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/maximhq/bifrost/transports/stogas/retry"
)

const (
	testChuteID    = "11111111-1111-4111-8111-111111111111"
	testInstanceID = "22222222-2222-4222-8222-222222222222"
	testGPUCount   = 8
)

var testModelTarget = ModelTarget{ChuteID: testChuteID, GPUCount: testGPUCount}

// Chutes owns the form of its tickets and how much an answer holds, so the gateway goes on when
// Chutes changes them. Until December 15, 2026 it took only tickets of 32 characters, and could call
// no instance once Chutes put a prefix before them.
func TestUsableDiscoveryLeavesChutesItsForms(t *testing.T) {
	requestedAt := time.Unix(1_800_000_000, 0)
	many := func(count int) []string {
		tickets := make([]string, count)
		for index := range tickets {
			tickets[index] = ticketForTest(index)
		}
		return tickets
	}
	for name, test := range map[string]struct {
		change    func(*discoveryResponse)
		instances int
		tickets   int
		lifetime  time.Duration
	}{
		"current ticket": {func(*discoveryResponse) {}, 1, 1, 55 * time.Second},
		"earlier ticket": {func(value *discoveryResponse) { value.Instances[0].Tickets = []string{strings.Repeat("A", 32)} }, 1, 1, 55 * time.Second},
		"longest ticket": {func(value *discoveryResponse) {
			value.Instances[0].Tickets = []string{strings.Repeat("~", maximumTicketLength)}
		}, 1, 1, 55 * time.Second},
		"more tickets":       {func(value *discoveryResponse) { value.Instances[0].Tickets = many(40) }, 1, 40, 55 * time.Second},
		"a shorter lifetime": {func(value *discoveryResponse) { value.ExpiresIn = 6 }, 1, 1, time.Second},
		"a longer lifetime":  {func(value *discoveryResponse) { value.ExpiresIn = 3600 }, 1, 1, 70 * time.Second},
		"more instances": {func(value *discoveryResponse) {
			for index := range maximumInstancesPerChute + 1 {
				instance := value.Instances[0]
				instance.ID = fmt.Sprintf("10000000-0000-4000-8000-%012d", index)
				value.Instances = append(value.Instances, instance)
			}
		}, maximumInstancesPerChute, maximumInstancesPerChute, 55 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			answer := validDiscoveryForTest(t)
			test.change(&answer)
			instances, expiresAt, err := usableDiscovery(answer, requestedAt)
			tickets := 0
			for _, instance := range instances {
				tickets += len(instance.Tickets)
			}
			if err != nil || len(instances) != test.instances || tickets != test.tickets || !expiresAt.Equal(requestedAt.Add(test.lifetime)) {
				t.Fatalf("instances=%d tickets=%d lifetime=%s error=%v", len(instances), tickets, expiresAt.Sub(requestedAt), err)
			}
		})
	}
}

// One instance that the gateway cannot use leaves the others usable, and the answer keeps the reason.
func TestUsableDiscoveryLeavesOutUnusableInstances(t *testing.T) {
	requestedAt := time.Unix(1_800_000_000, 0)
	for name, test := range map[string]struct {
		change func(*discoveredInstance)
		reason string
	}{
		"ID":              {func(value *discoveredInstance) { value.ID = "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA" }, "an instance ID is not a UUID"},
		"repeated":        {func(value *discoveredInstance) { value.ID = testInstanceID }, "an instance is listed twice"},
		"key":             {func(value *discoveredInstance) { value.PublicKey = "bad" }, "an instance has no ML-KEM-768 key"},
		"shorter key":     {func(value *discoveredInstance) { value.PublicKey = value.PublicKey[4:] }, "an instance has no ML-KEM-768 key"},
		"no ticket":       {func(value *discoveredInstance) { value.Tickets = nil }, "an instance has no usable ticket"},
		"empty ticket":    {func(value *discoveredInstance) { value.Tickets = []string{""} }, "an instance has no usable ticket"},
		"too long ticket": {func(value *discoveredInstance) { value.Tickets = []string{strings.Repeat("A", maximumTicketLength+1)} }, "an instance has no usable ticket"},
		"ticket that adds a header": {func(value *discoveredInstance) {
			value.Tickets = []string{"a\r\nX-Chute-Id: b", "a b", "a\x00", "é"}
		}, "an instance has no usable ticket"},
	} {
		t.Run(name, func(t *testing.T) {
			answer := validDiscoveryForTest(t)
			good := answer.Instances[0]
			bad := validDiscoveryForTest(t).Instances[0]
			bad.ID = "33333333-3333-4333-8333-333333333333"
			test.change(&bad)
			want := ErrInvalidE2EEResponse.Error() + ": " + test.reason

			answer.Instances = []discoveredInstance{good, bad}
			instances, _, err := usableDiscovery(answer, requestedAt)
			if len(instances) != 1 || instances[0].PublicKey != good.PublicKey || !errors.Is(err, ErrInvalidE2EEResponse) || err.Error() != want {
				t.Fatalf("beside a usable instance: instances=%d error=%v", len(instances), err)
			}
			if name == "repeated" {
				return
			}
			answer.Instances = []discoveredInstance{bad}
			if instances, _, err := usableDiscovery(answer, requestedAt); len(instances) != 0 || err == nil || err.Error() != want {
				t.Fatalf("alone: instances=%d error=%v", len(instances), err)
			}
		})
	}
	answer := validDiscoveryForTest(t)
	answer.Instances[0].Tickets = []string{"a b", ticketForTest(1)}
	if instances, _, err := usableDiscovery(answer, requestedAt); err != nil || len(instances) != 1 || len(instances[0].Tickets) != 1 {
		t.Fatalf("a usable ticket beside another: instances=%v error=%v", instances, err)
	}
	if _, _, err := usableDiscovery(discoveryResponse{ExpiresIn: 60}, requestedAt); !errors.Is(err, ErrNoUsableTicket) {
		t.Fatalf("no instance: %v", err)
	}
	// The last one times a second overflows to a lifetime of a minute.
	for _, seconds := range []int{5, 0, -1, math.MinInt, -18_446_744_013} {
		answer := validDiscoveryForTest(t)
		answer.ExpiresIn = seconds
		if instances, _, err := usableDiscovery(answer, requestedAt); len(instances) != 0 || !errors.Is(err, ErrInvalidE2EEResponse) {
			t.Fatalf("tickets for %d seconds: instances=%d error=%v", seconds, len(instances), err)
		}
	}
}

// The diagnostics say what the gateway could not use in an answer, also while other instances
// serve, and forget it once an answer is whole.
func TestDiscoveryDiagnosticsNameWhatTheGatewayCannotUse(t *testing.T) {
	whole := validDiscoveryForTest(t)
	mixed := cloneDiscoveryForTest(whole)
	mixed.Instances = append(mixed.Instances, discoveredInstance{
		ID: "33333333-3333-4333-8333-333333333333", PublicKey: "bad", Tickets: []string{ticketForTest(2)},
	})
	var answer any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if err := json.NewEncoder(w).Encode(answer); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	api, err := newAPIClient("managed-key", server.URL, false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer api.close()
	state := newPoolState(api, nil, &diagnostics{})
	defer state.close()
	for _, test := range []struct {
		answer    any
		instances int
		class     string
		reason    string
	}{
		{answer: whole, instances: 1},
		{answer: mixed, instances: 1, class: "protocol", reason: "invalid Chutes E2EE response: an instance has no ML-KEM-768 key"},
		{answer: map[string]any{"instances": "none"}, class: "protocol", reason: "invalid Chutes E2EE response: json: cannot unmarshal string"},
		{answer: discoveryResponse{ExpiresIn: 60}, class: "capacity"},
		{answer: whole, instances: 1},
	} {
		answer = test.answer
		instances, _, err := state.discover(testModelTarget)
		got := state.diagnostics.snapshot(state.health()).Chutes[0]
		if len(instances) != test.instances || (err == nil) != (test.instances > 0) || got.LastDiscovery.Status != http.StatusOK ||
			got.LastDiscovery.Error != test.class || !strings.HasPrefix(got.LastDiscovery.Reason, test.reason) ||
			(got.LastDiscovery.Reason == "") != (test.reason == "") || (got.Discovery.FailingSince == nil) != (test.class == "") {
			t.Fatalf("answer %v: instances=%d error=%v diagnostics=%+v failing since %v",
				test.answer, len(instances), err, got.LastDiscovery, got.Discovery.FailingSince)
		}
	}
	if got := state.diagnostics.snapshot(state.health()).Chutes[0]; got.Discovery.Calls != 5 || got.Discovery.Failures != 3 || got.Tickets.Received != 3 {
		t.Fatalf("discovery totals = %+v, tickets = %+v", got.Discovery, got.Tickets)
	}
}

func TestTicketReservationIsAtomicAndNeverReusesTicket(t *testing.T) {
	now := time.Now()
	state := newPoolState(nil, nil, &diagnostics{})
	defer state.close()
	state.verified[testChuteID] = map[string]verifiedInstance{
		testInstanceID: {
			InstanceID: testInstanceID,
			PublicKey:  "key",
			GPUCount:   testGPUCount,
			VerifiedAt: now,
			ValidUntil: now.Add(time.Minute),
		},
	}
	values := make([]string, 50)
	for index := range values {
		values[index] = fmt.Sprintf("ticket-%02d", index)
	}
	state.pools[testChuteID] = &ticketPool{
		Instances: map[string]*instanceTickets{
			testInstanceID: {PublicKey: "key", Values: pooledTicketsForTest(now.Add(time.Minute), values...)},
		},
		Order: []string{testInstanceID},
	}

	reserved := make(chan string, len(values))
	var wait sync.WaitGroup
	for range values {
		wait.Add(1)
		go func() {
			defer wait.Done()
			ticket, ok := state.take(testModelTarget, now)
			if ok {
				reserved <- ticket.Value
			}
		}()
	}
	wait.Wait()
	close(reserved)
	seen := make(map[string]struct{}, len(values))
	for value := range reserved {
		if _, duplicate := seen[value]; duplicate {
			t.Fatalf("ticket %q was reserved more than once", value)
		}
		seen[value] = struct{}{}
	}
	if len(seen) != len(values) {
		t.Fatalf("reserved %d tickets, want %d", len(seen), len(values))
	}
	if _, ok := state.take(testModelTarget, now); ok {
		t.Fatal("expected the exhausted pool to reject another reservation")
	}
}

func TestColdBurstReservesEveryTicketAcrossSharedRefills(t *testing.T) {
	instanceKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	publicKey := base64.StdEncoding.EncodeToString(instanceKey.EncapsulationKey().Bytes())
	var discoveryCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != discoveryPathPrefix+testChuteID {
			response.WriteHeader(http.StatusNotFound)
			return
		}
		call := int(discoveryCalls.Add(1))
		tickets := make([]string, 10)
		for index := range tickets {
			tickets[index] = ticketForTest(call*100 + index)
		}
		response.Header().Set("Content-Type", "application/json")
		if encodeErr := json.NewEncoder(response).Encode(discoveryResponse{
			Instances: []discoveredInstance{{
				ID:        testInstanceID,
				PublicKey: publicKey,
				Tickets:   tickets,
			}},
			ExpiresIn: 60,
		}); encodeErr != nil {
			t.Errorf("encode discovery: %v", encodeErr)
		}
	}))
	defer server.Close()

	api, err := newAPIClient("managed-key", server.URL, false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer api.close()
	state := newPoolState(api, nil, &diagnostics{})
	defer state.close()
	state.verified[testChuteID] = map[string]verifiedInstance{
		testInstanceID: {
			InstanceID: testInstanceID,
			PublicKey:  publicKey,
			GPUCount:   testGPUCount,
			ValidUntil: time.Now().Add(time.Minute),
		},
	}
	// Keep this test focused on synchronous burst refill. Production can also
	// start the normal low-water background refill.
	state.warming[testChuteID] = true

	const requests = 120
	start := make(chan struct{})
	results := make(chan reservedTicket, requests)
	errorsFound := make(chan error, requests)
	var wait sync.WaitGroup
	for range requests {
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			ticket, reserveErr := state.reserve(t.Context(), testModelTarget)
			if reserveErr != nil {
				errorsFound <- reserveErr
				return
			}
			results <- ticket
		}()
	}
	close(start)
	wait.Wait()
	close(results)
	close(errorsFound)
	for reserveErr := range errorsFound {
		t.Errorf("reserve cold burst ticket: %v", reserveErr)
	}
	seen := make(map[string]struct{}, requests)
	for ticket := range results {
		if _, duplicate := seen[ticket.Value]; duplicate {
			t.Errorf("ticket %q was reserved twice", ticket.Value)
		}
		seen[ticket.Value] = struct{}{}
	}
	if len(seen) != requests {
		t.Fatalf("reserved %d burst tickets, want %d", len(seen), requests)
	}
	if got := discoveryCalls.Load(); got != requests/10 {
		t.Fatalf("discovery calls = %d, want %d", got, requests/10)
	}

	snapshot := state.diagnostics.snapshot(state.health()).Chutes[0]
	var discoveries, waits uint64
	for _, count := range snapshot.Discovery.LatencyMSBuckets {
		discoveries += count
	}
	for _, count := range snapshot.TicketWait.LatencyMSBuckets {
		waits += count
	}
	if discoveries != snapshot.Discovery.Calls || waits != snapshot.TicketWait.Calls {
		t.Fatal("latency observations were lost")
	}
	if snapshot.Discovery.Calls != requests/10 || snapshot.Discovery.Failures != 0 ||
		snapshot.Tickets.Received != requests || snapshot.Tickets.Installed != requests || snapshot.Tickets.Reserved != requests ||
		snapshot.Tickets.Expired != 0 || snapshot.Tickets.Discarded != 0 || snapshot.PooledTickets != 0 ||
		snapshot.TicketWait.Calls == 0 || snapshot.TicketWait.Calls > requests || snapshot.TicketWait.Failures != 0 {
		t.Fatalf("cold burst accounting: %+v", snapshot)
	}
}

func TestTicketReservationStopsWaitingAtRequestDeadline(t *testing.T) {
	state := newPoolState(nil, nil, &diagnostics{})
	defer state.close()
	started := make(chan struct{})
	release := make(chan struct{})
	flight := state.refills.DoChan(modelTargetKey(testModelTarget), func() (any, error) {
		close(started)
		<-release
		return nil, nil
	})
	<-started

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	startedAt := time.Now()
	_, err := state.reserve(ctx, testModelTarget)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("reservation error = %v, want deadline exceeded", err)
	}
	if elapsed := time.Since(startedAt); elapsed > 200*time.Millisecond {
		t.Fatalf("reservation deadline took %s, want a bounded wait", elapsed)
	}
	close(release)
	<-flight
}

func TestSuccessfulDiscoveryWithoutEligibleTicketsDoesNotLoop(t *testing.T) {
	discovered := validDiscoveryForTest(t)
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if err := json.NewEncoder(w).Encode(discovered); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	api, err := newAPIClient("managed-key", server.URL, false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer api.close()
	state := newPoolState(api, nil, &diagnostics{})
	defer state.close()
	state.verified[testChuteID] = map[string]verifiedInstance{
		testInstanceID: {
			InstanceID: testInstanceID,
			PublicKey:  discovered.Instances[0].PublicKey,
			GPUCount:   testGPUCount,
			ValidUntil: time.Now().Add(time.Minute),
		},
	}
	state.cooldowns[testChuteID] = map[string]time.Time{testInstanceID: time.Now().Add(time.Minute)}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, err := state.reserve(ctx, testModelTarget); !errors.Is(err, ErrNoUsableTicket) {
		t.Fatalf("reservation error = %v, want no eligible ticket", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("discovery calls = %d, want 1", got)
	}
}

func TestTicketReservationUsesRoundRobinAcrossVerifiedInstances(t *testing.T) {
	now := time.Now()
	state := newPoolState(nil, nil, &diagnostics{})
	defer state.close()
	secondInstance := "33333333-3333-4333-8333-333333333333"
	state.verified[testChuteID] = map[string]verifiedInstance{
		testInstanceID: {GPUCount: testGPUCount, PublicKey: "key-a", ValidUntil: now.Add(time.Minute)},
		secondInstance: {GPUCount: testGPUCount, PublicKey: "key-b", ValidUntil: now.Add(time.Minute)},
	}
	state.pools[testChuteID] = &ticketPool{
		Instances: map[string]*instanceTickets{
			testInstanceID: {PublicKey: "key-a", Values: pooledTicketsForTest(now.Add(time.Minute), "a1", "a2")},
			secondInstance: {PublicKey: "key-b", Values: pooledTicketsForTest(now.Add(time.Minute), "b1", "b2")},
		},
		Order: []string{testInstanceID, secondInstance},
	}
	for index, want := range []string{testInstanceID, secondInstance, testInstanceID, secondInstance} {
		ticket, ok := state.take(testModelTarget, now)
		if !ok || ticket.InstanceID != want {
			t.Fatalf("reservation %d instance = %q, want %q", index, ticket.InstanceID, want)
		}
	}
}

func TestInvokeOutcomeInvalidatesOnlyUnsafeState(t *testing.T) {
	tests := []struct {
		name                string
		status              int
		retryAfter          time.Duration
		err                 error
		ticketRejected      bool
		wantTickets         bool
		wantVerification    bool
		wantCooldown        bool
		wantCooldownAtLeast time.Duration
	}{
		{name: "success", status: http.StatusOK, wantTickets: true, wantVerification: true},
		{name: "bad request burns only reserved ticket", status: http.StatusBadRequest, wantTickets: true, wantVerification: true},
		{name: "a rejected ticket invalidates the issued tickets", status: http.StatusForbidden, ticketRejected: true, wantVerification: true},
		{name: "another refusal keeps the tickets", status: http.StatusForbidden, wantTickets: true, wantVerification: true},
		{name: "not found invalidates instance", status: http.StatusNotFound, wantCooldown: true, wantCooldownAtLeast: 25 * time.Second},
		{name: "gone invalidates instance", status: http.StatusGone, wantCooldown: true, wantCooldownAtLeast: 25 * time.Second},
		{name: "rate limited keeps tickets", status: http.StatusTooManyRequests, wantTickets: true, wantVerification: true, wantCooldown: true},
		{name: "rate limit honors long provider delay", status: http.StatusTooManyRequests, retryAfter: 2 * time.Minute, wantTickets: true, wantVerification: true, wantCooldown: true, wantCooldownAtLeast: 119 * time.Second},
		{name: "upstream unavailable keeps tickets", status: http.StatusServiceUnavailable, wantTickets: true, wantVerification: true, wantCooldown: true},
		{name: "ambiguous transport failure invalidates tickets", err: errors.New("connection reset"), wantVerification: true, wantCooldown: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			now := time.Now()
			state := newPoolState(nil, nil, &diagnostics{})
			defer state.close()
			if err := state.rememberTarget(testModelTarget); err != nil {
				t.Fatal(err)
			}
			state.verified[testChuteID] = map[string]verifiedInstance{
				testInstanceID: {GPUCount: testGPUCount, PublicKey: "key", ValidUntil: now.Add(time.Minute)},
			}
			state.pools[testChuteID] = &ticketPool{
				Instances: map[string]*instanceTickets{
					testInstanceID: {PublicKey: "key", Values: pooledTicketsForTest(now.Add(time.Minute), "remaining")},
				},
				Order: []string{testInstanceID},
			}
			state.observeInvoke(
				reservedTicket{ChuteID: testChuteID, InstanceID: testInstanceID},
				test.status,
				test.retryAfter,
				test.err,
				test.ticketRejected,
			)
			state.mu.Lock()
			hasTickets := false
			if pool := state.pools[testChuteID]; pool != nil {
				_, hasTickets = pool.Instances[testInstanceID]
			}
			_, hasVerification := state.verified[testChuteID][testInstanceID]
			cooldownUntil := state.cooldowns[testChuteID][testInstanceID]
			state.mu.Unlock()
			if hasTickets != test.wantTickets {
				t.Fatalf("has tickets = %t, want %t", hasTickets, test.wantTickets)
			}
			if hasVerification != test.wantVerification {
				t.Fatalf("has verification = %t, want %t", hasVerification, test.wantVerification)
			}
			if cooldownUntil.After(now) != test.wantCooldown {
				t.Fatalf("has cooldown = %t, want %t", cooldownUntil.After(now), test.wantCooldown)
			}
			if test.wantCooldownAtLeast > 0 && time.Until(cooldownUntil) < test.wantCooldownAtLeast {
				t.Fatalf("cooldown = %s, want at least %s", time.Until(cooldownUntil), test.wantCooldownAtLeast)
			}
		})
	}
}

func TestForbiddenInvokeInvalidatesTheWholeIssuedBatch(t *testing.T) {
	now := time.Now()
	state := newPoolState(nil, nil, &diagnostics{})
	defer state.close()
	if err := state.rememberTarget(testModelTarget); err != nil {
		t.Fatal(err)
	}
	secondInstance := "33333333-3333-4333-8333-333333333333"
	state.verified[testChuteID] = map[string]verifiedInstance{
		testInstanceID: {GPUCount: testGPUCount, PublicKey: "key-a", ValidUntil: now.Add(time.Minute)},
		secondInstance: {GPUCount: testGPUCount, PublicKey: "key-b", ValidUntil: now.Add(time.Minute)},
	}
	state.pools[testChuteID] = &ticketPool{
		Instances: map[string]*instanceTickets{
			testInstanceID: {PublicKey: "key-a", Values: pooledTicketsForTest(now.Add(time.Minute), "remaining-a")},
			secondInstance: {PublicKey: "key-b", Values: pooledTicketsForTest(now.Add(time.Minute), "remaining-b")},
		},
		Order: []string{testInstanceID, secondInstance},
	}

	state.observeInvoke(
		reservedTicket{ChuteID: testChuteID, InstanceID: testInstanceID},
		http.StatusForbidden,
		0,
		nil,
		true,
	)
	state.mu.Lock()
	_, hasPool := state.pools[testChuteID]
	verifiedCount := len(state.verified[testChuteID])
	state.mu.Unlock()
	if hasPool {
		t.Fatal("forbidden nonce response retained sibling tickets from the issued batch")
	}
	if verifiedCount != 2 {
		t.Fatalf("verified instances = %d, want 2", verifiedCount)
	}
}

func TestTicketPoolRejectsChangedOrExpiredAttestation(t *testing.T) {
	now := time.Now()
	state := newPoolState(nil, nil, &diagnostics{})
	defer state.close()
	state.pools[testChuteID] = &ticketPool{
		Instances: map[string]*instanceTickets{
			testInstanceID: {PublicKey: "new-key", Values: pooledTicketsForTest(now.Add(time.Minute), "ticket")},
		},
		Order: []string{testInstanceID},
	}
	state.verified[testChuteID] = map[string]verifiedInstance{
		testInstanceID: {GPUCount: testGPUCount, PublicKey: "old-key", ValidUntil: now.Add(time.Minute)},
	}
	if _, ok := state.take(testModelTarget, now); ok {
		t.Fatal("expected changed public key to require new attestation")
	}
	state.verified[testChuteID][testInstanceID] = verifiedInstance{GPUCount: testGPUCount, PublicKey: "new-key", ValidUntil: now.Add(-time.Second)}
	if _, ok := state.take(testModelTarget, now); ok {
		t.Fatal("expected expired attestation to reject ticket")
	}
}

// A chute whose run failed waits before its next run, even for an instance key that it has not
// seen: discovery returns instances at random, so new keys arrive all the time, and the wait
// keeps the gateway within Chutes' limit on evidence calls.
func TestNewInstanceKeyWaitsForTheChutesRetry(t *testing.T) {
	attestor := &attestor{
		cache:    make(map[string]verifiedInstance),
		observed: make(map[string]map[string]observedAttestationInstance),
		refresh:  make(map[string]*attestationRefreshState),
		failures: make(map[string]instanceFailure),
		policies: &policyCache{},
	}
	attestor.observe(testModelTarget, []discoveredInstance{{ID: testInstanceID, PublicKey: "known-key"}})
	failure := fmt.Errorf("%w: fetch Chutes evidence", ErrVerifierUnavailable)
	now := time.Now()
	attestor.recordRefreshResult(testModelTarget, failure, now)
	changed := []discoveredInstance{{ID: testInstanceID, PublicKey: "changed-key"}}
	attestor.observe(testModelTarget, changed)
	if err := attestor.waiting(testModelTarget, changed, now.Add(time.Second)); !errors.Is(err, failure) {
		t.Fatalf("a changed key skipped the wait: %v", err)
	}
	if err := attestor.waiting(testModelTarget, changed, now.Add(attestationRetryMinimum)); err != nil {
		t.Fatalf("the wait outlasted the retry: %v", err)
	}
	if batches := attestor.dueRefreshes(now.Add(time.Second)); len(batches) != 0 {
		t.Fatalf("a changed key started a run during the wait: %#v", batches)
	}
}

func TestTicketBatchesMergeWithIndependentExpiry(t *testing.T) {
	now := time.Now()
	state := newPoolState(nil, nil, &diagnostics{})
	defer state.close()
	firstExpiry := now.Add(30 * time.Second)
	secondExpiry := now.Add(time.Minute)
	state.install(testModelTarget, []discoveredInstance{{
		ID: testInstanceID, PublicKey: "key", Tickets: []string{"first"},
	}}, firstExpiry)
	state.install(testModelTarget, []discoveredInstance{{
		ID: testInstanceID, PublicKey: "key", Tickets: []string{"second"},
	}}, secondExpiry)
	state.mu.Lock()
	tickets := append([]pooledTicket(nil), state.pools[testChuteID].Instances[testInstanceID].Values...)
	state.mu.Unlock()
	if len(tickets) != 2 || tickets[0].Value != "first" || tickets[1].Value != "second" ||
		!tickets[0].ExpiresAt.Equal(firstExpiry) || !tickets[1].ExpiresAt.Equal(secondExpiry) {
		t.Fatalf("merged tickets = %#v", tickets)
	}
}

// A shared attestation makes stored tickets usable until the measurement list withdraws the
// record that accepted the instance.
func TestSharedAttestationServesUntilItsMeasurementIsWithdrawn(t *testing.T) {
	now := time.Now()
	shared := &attestor{
		cache:    make(map[string]verifiedInstance),
		policies: &policyCache{value: &policySnapshot{records: map[string]struct{}{"record-a": {}}, ExpiresAt: now.Add(time.Hour)}},
	}
	state := newPoolState(nil, shared, &diagnostics{})
	defer state.close()
	state.install(testModelTarget, []discoveredInstance{{
		ID: testInstanceID, PublicKey: "key", Tickets: []string{"first", "second"},
	}}, now.Add(time.Minute))
	if _, ok := state.take(testModelTarget, now); ok {
		t.Fatal("ticket was usable before attestation")
	}
	shared.storeCachedInstances(testModelTarget, map[string]verifiedInstance{
		testInstanceID: {
			InstanceID:        testInstanceID,
			PublicKey:         "key",
			GPUCount:          testGPUCount,
			MeasurementRecord: "record-a",
			VerifiedAt:        now,
			ValidUntil:        now.Add(time.Hour),
		},
	})
	if ticket, ok := state.take(testModelTarget, now); !ok || ticket.Value != "first" {
		t.Fatalf("ticket after shared attestation = %#v usable=%t", ticket, ok)
	}
	shared.policies.value = &policySnapshot{records: map[string]struct{}{"record-b": {}}, ExpiresAt: now.Add(time.Hour)}
	if _, ok := state.take(testModelTarget, now); ok {
		t.Fatal("a withdrawn measurement still served")
	}
}

// An instance that fails a later check serves no further request, in every pool that held its
// verification, although the verification had time left.
func TestRevokedInstanceStopsServingInEveryPool(t *testing.T) {
	now := time.Now()
	shared := &attestor{
		cache:    make(map[string]verifiedInstance),
		policies: &policyCache{value: &policySnapshot{records: map[string]struct{}{"record-a": {}}, ExpiresAt: now.Add(time.Hour)}},
	}
	instance := discoveredInstance{ID: testInstanceID, PublicKey: "key", Tickets: []string{"first", "second"}}
	pools := []*poolState{newPoolState(nil, shared, &diagnostics{}), newPoolState(nil, shared, &diagnostics{})}
	shared.storeCachedInstances(testModelTarget, map[string]verifiedInstance{testInstanceID: {
		InstanceID: testInstanceID, PublicKey: "key", GPUCount: testGPUCount, MeasurementRecord: "record-a",
		VerifiedAt: now, ValidUntil: now.Add(time.Hour),
	}})
	for _, pool := range pools {
		defer pool.close()
		pool.install(testModelTarget, []discoveredInstance{instance}, now.Add(time.Minute))
		if _, ok := pool.take(testModelTarget, now); !ok {
			t.Fatal("a verified instance did not serve")
		}
	}
	shared.revoke(testModelTarget, instance)
	for _, pool := range pools {
		if _, ok := pool.take(testModelTarget, now); ok || pool.hasUsable(testModelTarget, now) {
			t.Fatal("a revoked instance still served")
		}
		if len(pool.servingVerified(testModelTarget, []discoveredInstance{instance}, now)) != 0 {
			t.Fatal("a revoked instance still counted as verified")
		}
	}
}

func TestAdaptiveRefillHandlesLowAndHighDemand(t *testing.T) {
	now := time.Now()
	state := newPoolState(nil, nil, &diagnostics{})
	defer state.close()
	state.verified[testChuteID] = map[string]verifiedInstance{
		testInstanceID: {GPUCount: testGPUCount, PublicKey: "key", ValidUntil: now.Add(time.Minute)},
	}
	state.pools[testChuteID] = &ticketPool{
		Instances: map[string]*instanceTickets{
			testInstanceID: {PublicKey: "key", Values: pooledTicketsForTest(now.Add(14*time.Second), "one", "two")},
		},
		Order: []string{testInstanceID},
	}
	state.activity[testChuteID] = &ticketActivity{
		Target:       testModelTarget,
		LastDemandAt: now,
		LastRefillAt: now.Add(-time.Second),
		Takes:        []time.Time{now},
	}
	if !state.shouldWarmLocked(testChuteID, now) {
		t.Fatal("low-volume pool did not refresh before its last tickets expired")
	}
	state.activity[testChuteID].LastRefillAt = now.Add(time.Millisecond)
	if state.shouldWarmLocked(testChuteID, now) {
		t.Fatal("pool refilled again without demand after its last refill")
	}
	state.activity[testChuteID].LastRefillAt = now.Add(-time.Second)
	state.pools[testChuteID].Instances[testInstanceID].Values = pooledTicketsForTest(
		now.Add(time.Minute), "one", "two",
	)
	state.activity[testChuteID].Takes = []time.Time{
		now.Add(-2 * time.Second), now.Add(-time.Second), now,
	}
	if !state.shouldWarmLocked(testChuteID, now) {
		t.Fatal("high-demand pool did not refill before projected depletion")
	}
}

func TestTicketRefillBackoffStopsRetryStorms(t *testing.T) {
	state := newPoolState(nil, nil, &diagnostics{})
	defer state.close()
	rateLimit := &retry.StatusError{
		Operation:  "GET discovery",
		StatusCode: http.StatusTooManyRequests,
		RetryAfter: 2 * time.Minute,
	}
	state.recordRefillResult(testChuteID, rateLimit)

	state.mu.Lock()
	refill := state.refillState[testChuteID]
	allowed := state.canRefillLocked(testChuteID, time.Now())
	state.mu.Unlock()
	if refill == nil || allowed || time.Until(refill.NotBefore) < 119*time.Second {
		t.Fatalf("refill backoff = %#v allowed=%t", refill, allowed)
	}

	err := state.refill(testModelTarget)
	var backoff *ticketRefillBackoffError
	var retainedStatus *retry.StatusError
	if !errors.As(err, &backoff) || backoff.RetryAfter <= 0 ||
		!errors.As(err, &retainedStatus) || retainedStatus.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("backoff error = %v", err)
	}
	// The monitor alerts on the gateway's own account, so a customer's rate-limited account
	// reports a pool that waits and no wait of the managed one.
	if health := state.health()[testChuteID]; health.CredentialPoolsInRefillBackoff != 1 || health.ManagedRefillBackoffSeconds != 0 {
		t.Fatalf("customer pool health = %#v", health)
	}
	state.managed = true
	health := state.health()[testChuteID]
	if health.ManagedRefillBackoffSeconds < 119 || health.ManagedRefillBackoffSeconds > 120 || health.ManagedUsableTickets != 0 {
		t.Fatalf("reported refill backoff = %d", health.ManagedRefillBackoffSeconds)
	}
	// An empty, rate-limited pool rejects instead of retaining requests for the
	// provider's full delay. A nil API also makes any attempted network refill fail.
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, err := state.reserve(ctx, testModelTarget); !errors.As(err, &backoff) {
		t.Fatalf("rate-limited reservation must fail immediately: %v", err)
	}

	state.recordRefillResult(testChuteID, nil)
	state.mu.Lock()
	_, retained := state.refillState[testChuteID]
	state.mu.Unlock()
	if retained {
		t.Fatal("successful refill did not clear backoff")
	}
}

func TestColdReservationWaitsForShortTransientRefillBackoff(t *testing.T) {
	instanceKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	publicKey := base64.StdEncoding.EncodeToString(instanceKey.EncapsulationKey().Bytes())
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != discoveryPathPrefix+testChuteID {
			response.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(response).Encode(discoveryResponse{
			Instances: []discoveredInstance{{
				ID:        testInstanceID,
				PublicKey: publicKey,
				Tickets:   []string{ticketForTest(1)},
			}},
			ExpiresIn: 60,
		})
	}))
	defer server.Close()
	api, err := newAPIClient("managed-key", server.URL, false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer api.close()
	state := newPoolState(api, nil, &diagnostics{})
	defer state.close()
	state.verified[testChuteID] = map[string]verifiedInstance{
		testInstanceID: {
			InstanceID: testInstanceID,
			PublicKey:  publicKey,
			GPUCount:   testGPUCount,
			ValidUntil: time.Now().Add(time.Minute),
		},
	}
	state.refillState[testChuteID] = &ticketRefillState{
		Failures:  1,
		LastError: &retry.StatusError{StatusCode: http.StatusServiceUnavailable},
		NotBefore: time.Now().Add(25 * time.Millisecond),
	}

	started := time.Now()
	ticket, err := state.reserve(t.Context(), testModelTarget)
	if err != nil || ticket.Value != ticketForTest(1) {
		t.Fatalf("reserve after short backoff: ticket=%#v error=%v", ticket, err)
	}
	if time.Since(started) < 20*time.Millisecond {
		t.Fatal("reservation did not honor the active refill backoff")
	}
}

// ticketForTest is a ticket in the form that Chutes gives since December 2026: a prefix of 8
// hexadecimal digits, a dot and 32 random characters.
func ticketForTest(number int) string {
	return fmt.Sprintf("1a2b3c4d.%032d", number)
}

func validDiscoveryForTest(t *testing.T) discoveryResponse {
	t.Helper()
	key, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	return discoveryResponse{
		Instances: []discoveredInstance{{
			ID:        testInstanceID,
			PublicKey: base64.StdEncoding.EncodeToString(key.EncapsulationKey().Bytes()),
			Tickets:   []string{ticketForTest(0)},
		}},
		ExpiresIn: 60,
	}
}

func cloneDiscoveryForTest(value discoveryResponse) discoveryResponse {
	clone := value
	clone.Instances = append([]discoveredInstance(nil), value.Instances...)
	for index := range clone.Instances {
		clone.Instances[index].Tickets = append([]string(nil), value.Instances[index].Tickets...)
	}
	return clone
}

func pooledTicketsForTest(expiresAt time.Time, values ...string) []pooledTicket {
	tickets := make([]pooledTicket, 0, len(values))
	for _, value := range values {
		tickets = append(tickets, pooledTicket{Value: value, ExpiresAt: expiresAt})
	}
	return tickets
}

func TestTicketLifecycleDiagnostics(t *testing.T) {
	now := time.Now()
	state := newPoolState(nil, nil, &diagnostics{})
	defer state.close()
	state.verified[testChuteID] = map[string]verifiedInstance{testInstanceID: {
		InstanceID: testInstanceID, PublicKey: "first", GPUCount: testGPUCount, ValidUntil: now.Add(time.Minute),
	}}
	state.install(testModelTarget, []discoveredInstance{{ID: testInstanceID, PublicKey: "first", Tickets: []string{"used", "expired"}}}, now.Add(time.Second))
	if _, ok := state.take(testModelTarget, now); !ok {
		t.Fatal("missing first ticket")
	}
	state.mu.Lock()
	state.pruneLocked(testChuteID, now.Add(2*time.Second))
	state.mu.Unlock()
	state.install(testModelTarget, []discoveredInstance{{ID: testInstanceID, PublicKey: "first", Tickets: []string{"rekeyed"}}}, now.Add(time.Minute))
	state.install(testModelTarget, []discoveredInstance{{ID: testInstanceID, PublicKey: "second", Tickets: []string{"rejected", "rejected2"}}}, now.Add(time.Minute))
	state.observeInvoke(reservedTicket{ChuteID: testChuteID, InstanceID: testInstanceID}, 403, 0, nil, true)
	state.install(testModelTarget, []discoveredInstance{{ID: testInstanceID, PublicKey: "second", Tickets: []string{"closed"}}}, now.Add(time.Minute))
	state.close()
	got := state.diagnostics.snapshot(state.health()).Chutes[0]
	want := TicketTotals{Installed: 6, Reserved: 1, Expired: 1, Discarded: 4}
	if got.Tickets != want || got.PooledTickets != 0 {
		t.Fatalf("ticket lifecycle = %+v, pooled=%d; want %+v", got.Tickets, got.PooledTickets, want)
	}
}

// A verdict keeps the check that failed, so the alert on it names the cause, within a fixed size.
func TestVerdictKeepsItsReason(t *testing.T) {
	state := newPoolState(nil, nil, &diagnostics{})
	defer state.close()
	state.diagnostics.recordVerdict(testChuteID, fmt.Errorf("%w: %w", ErrGPUAttestationFailed, errors.New("invalid NVIDIA token")))
	got := state.diagnostics.snapshot(state.health()).Chutes[0].LastAttestationFailure
	if got.Error != "gpu_attestation" || got.Reason != "NVIDIA GPU attestation failed: invalid NVIDIA token" {
		t.Fatalf("verdict = %+v", got)
	}
	state.diagnostics.recordVerdict(testChuteID, fmt.Errorf("%w: %s", ErrGPUAttestationFailed, strings.Repeat("é", 200)))
	got = state.diagnostics.snapshot(state.health()).Chutes[0].LastAttestationFailure
	if len(got.Reason) < maximumReasonBytes-1 || len(got.Reason) > maximumReasonBytes || !utf8.ValidString(got.Reason) {
		t.Fatalf("long reason kept %d bytes, valid UTF-8 %t", len(got.Reason), utf8.ValidString(got.Reason))
	}
}

// The monitor alerts on failures that go on, so a success ends a run and later failures start a new one.
func TestOperationTotalsTrackTheCurrentRunOfFailures(t *testing.T) {
	var totals operationTotals
	totals.record(http.StatusTooManyRequests, time.Millisecond, nil)
	first := totals.snapshot()
	totals.record(0, time.Millisecond, errors.New("connection reset"))
	failing := totals.snapshot()
	if first.FailingSince == nil || failing.FailingSince == nil || !failing.FailingSince.Equal(*first.FailingSince) ||
		failing.LastFailureStatus != 0 || failing.RateLimited != 1 || failing.Failures != 2 {
		t.Fatalf("failing run = %+v after %+v", failing, first)
	}
	totals.record(http.StatusOK, time.Millisecond, nil)
	recovered := totals.snapshot()
	if recovered.FailingSince != nil || recovered.LastFailedAt == nil || !recovered.LastFailedAt.Equal(*failing.LastFailedAt) {
		t.Fatalf("recovered = %+v", recovered)
	}
}
