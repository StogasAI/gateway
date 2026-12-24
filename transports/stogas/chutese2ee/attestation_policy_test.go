package chutese2ee

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/retry"
)

func TestMeasurementPolicyValidationAndMatching(t *testing.T) {
	measurement := validMeasurementForTest()
	policy := supportedMeasurements(measurementRecordsForTest(t, measurement))
	measurements, digest := policy.Measurements, policy.Digest
	if len(digest) != sha512.Size*2 {
		t.Fatalf("policy digest length = %d", len(digest))
	}
	quote := quoteForMeasurementForTest(measurements[0])
	matched, err := matchMeasurement(quote, &policySnapshot{Measurements: measurements, Digest: digest})
	if err != nil {
		t.Fatalf("match measurement: %v", err)
	}
	if matched.Name != measurement.Name || matched.Version != measurement.Version {
		t.Fatalf("matched policy = %#v", matched)
	}
	// The record names the matched measurement by the hash of the registers that the quote holds.
	registers := sha512.Sum512(slices.Concat(quote[:]...))
	if matched.registersSHA512() != hex.EncodeToString(registers[:]) {
		t.Fatalf("registers hash = %s", matched.registersSHA512())
	}

	quote[4][0] ^= 1
	if _, err := matchMeasurement(quote, &policySnapshot{Measurements: measurements}); err == nil {
		t.Fatal("expected changed runtime measurement to be rejected")
	}
}

// Records use the published /servers/tdx/measurements shape. A record the gateway
// cannot decode or use is skipped without disabling the others, and the digest
// ignores order.
func TestMeasurementPolicyReadsPublishedRecords(t *testing.T) {
	register := func(value byte) string { return strings.Repeat(fmt.Sprintf("%02X", value), 48) }
	record := func(version string, gpus []string, mrtd string) map[string]any {
		return map[string]any{
			"version":       version,
			"name":          "8xh200 [10.2.1, flat-188c-1128g-nvsw4]",
			"expected_gpus": gpus,
			"gpu_count":     8,
			"fingerprints":  []string{strings.Repeat("a", 64)},
			"mrtd":          mrtd,
			"rtmr0":         register(0x20),
			"rtmr1":         register(0x21),
			"rtmr2":         register(0x22),
			"rtmr3":         register(0x23),
		}
	}
	current := record("1.5.0", []string{"h200"}, register(0x11))
	previous := record("1.4.1", []string{"h200"}, register(0x12))
	unverifiableGPU := record("1.5.0", []string{"h100"}, register(0x13))
	malformed := record("1.5.0", []string{"h200"}, "00")
	retyped := record("1.5.0", []string{"h200"}, register(0x14))
	retyped["gpu_count"] = "8"

	policy := supportedMeasurements(measurementRecordsForTest(t, current, unverifiableGPU, malformed, retyped, previous))
	measurements := policy.Measurements
	if len(measurements) != 2 || measurements[0].RTMR3 != strings.ToLower(register(0x23)) || policy.Skipped != 3 {
		t.Fatalf("policy = %#v", policy)
	}
	if reordered := supportedMeasurements(measurementRecordsForTest(t, previous, malformed, current)); reordered.Digest != policy.Digest {
		t.Fatalf("reordered digest = %q; want %q", reordered.Digest, policy.Digest)
	}
	for _, measurement := range measurements {
		if _, err := matchMeasurement(quoteForMeasurementForTest(measurement), &policySnapshot{Measurements: measurements}); err != nil {
			t.Fatalf("match %s: %v", measurement.Version, err)
		}
	}
	for _, mrtd := range []string{register(0x13), register(0x14)} {
		skipped := measurementPolicy{MRTD: mrtd, RTMR0: register(0x20), RTMR1: register(0x21), RTMR2: register(0x22), RTMR3: register(0x23)}
		if _, err := matchMeasurement(quoteForMeasurementForTest(skipped), &policySnapshot{Measurements: measurements}); err == nil {
			t.Fatal("expected a skipped record to match no quote")
		}
	}
}

// From guest release 1.6.0 a record states how many NVSwitches its host class passes through, and
// its quotes must bind the workload. A record that does not say which release it is, or a record
// of 1.6.0 without a switch count, is skipped. Records of the same registers that disagree on
// either leave a quote ambiguous.
func TestMeasurementPolicyReadsGuestReleases(t *testing.T) {
	count := func(value int) *int { return &value }
	record := func(version string, switches *int, mrtd byte) measurementPolicy {
		measurement := validMeasurementForTest()
		measurement.Version = version
		measurement.NVSwitchCount = switches
		measurement.MRTD = hex.EncodeToString(bytes.Repeat([]byte{mrtd}, 48))
		return measurement
	}
	for name, test := range map[string]struct {
		record   measurementPolicy
		binds    bool
		switches *int
		skipped  bool
	}{
		"1.6.0 with NVSwitches":        {record("1.6.0", count(4), 0x31), true, count(4), false},
		"a later release candidate":    {record("1.6.1-rc.2", count(0), 0x32), true, count(0), false},
		"a later major release":        {record("2.0.0", count(0), 0x33), true, count(0), false},
		"1.5.0 with a switch count":    {record("1.5.0", count(4), 0x34), false, nil, false},
		"1.6.0 without a switch count": {record("1.6.0", nil, 0x35), false, nil, true},
		"a negative switch count":      {record("1.6.0", count(-1), 0x36), false, nil, true},
		"two numbers":                  {record("1.6", count(4), 0x37), false, nil, true},
		"a prefixed version":           {record("v1.6.0", count(4), 0x38), false, nil, true},
	} {
		policy := supportedMeasurements(measurementRecordsForTest(t, test.record))
		if test.skipped {
			if len(policy.Measurements) != 0 || policy.Skipped != 1 {
				t.Errorf("%s: %#v", name, policy)
			}
			continue
		}
		if len(policy.Measurements) != 1 {
			t.Errorf("%s: skipped", name)
			continue
		}
		got := policy.Measurements[0]
		if got.BindsWorkload != test.binds || (got.NVSwitchCount == nil) != (test.switches == nil) ||
			got.NVSwitchCount != nil && *got.NVSwitchCount != *test.switches {
			t.Errorf("%s: binds the workload %t with NVSwitches %v", name, got.BindsWorkload, got.NVSwitchCount)
		}
	}

	older := supportedMeasurements(measurementRecordsForTest(t, record("1.5.0", nil, 0x41))).Measurements[0]
	newer := supportedMeasurements(measurementRecordsForTest(t, record("1.6.0", count(4), 0x41))).Measurements[0]
	moreSwitches := supportedMeasurements(measurementRecordsForTest(t, record("1.6.0", count(8), 0x41))).Measurements[0]
	if older.record() == newer.record() || newer.record() == moreSwitches.record() {
		t.Fatal("records that accept different quotes share a name")
	}
	for name, pair := range map[string][]measurementPolicy{"layouts": {older, newer}, "NVSwitch counts": {newer, moreSwitches}} {
		if _, err := matchMeasurement(quoteForMeasurementForTest(newer), &policySnapshot{Measurements: pair}); !errors.Is(err, ErrMeasurementPolicy) {
			t.Errorf("records that differ in %s: %v", name, err)
		}
	}
}

func TestMeasurementPolicySkipsUnsupportedGPUFamilies(t *testing.T) {
	future := validMeasurementForTest()
	future.Version = "2.0.0"
	future.ExpectedGPUs = []string{"future_gpu"}
	measurements := supportedMeasurements(measurementRecordsForTest(t, future, validMeasurementForTest())).Measurements
	if len(measurements) != 1 || measurements[0].Version != "1.3.1" {
		t.Fatalf("measurements = %#v", measurements)
	}
	if _, err := matchMeasurement(quoteForMeasurementForTest(future), &policySnapshot{Measurements: measurements}); err != nil {
		t.Fatalf("supported record with the same measurement: %v", err)
	}
}

func TestMeasurementPolicySkipsMalformedRecordsAndRejectsAmbiguousMatches(t *testing.T) {
	tests := map[string]func(*measurementPolicy){
		"only unknown GPU": func(value *measurementPolicy) { value.ExpectedGPUs = []string{"future_gpu"} },
		"zero GPUs":        func(value *measurementPolicy) { value.GPUCount = 0 },
		"bad MRTD":         func(value *measurementPolicy) { value.MRTD = "00" },
		"missing RTMR":     func(value *measurementPolicy) { value.RTMR3 = "" },
		"duplicate GPU": func(value *measurementPolicy) {
			value.ExpectedGPUs = []string{"h200", "H200"}
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			measurement := validMeasurementForTest()
			mutate(&measurement)
			if alone := supportedMeasurements(measurementRecordsForTest(t, measurement)); len(alone.Measurements) != 0 || alone.Skipped != 1 {
				t.Fatalf("list without usable records = %#v", alone)
			}
			policy := supportedMeasurements(measurementRecordsForTest(t, measurement, validMeasurementForTest()))
			if len(policy.Measurements) != 1 || policy.Skipped != 1 {
				t.Fatalf("valid sibling = %#v", policy)
			}
		})
	}

	first := validMeasurementForTest()
	second := validMeasurementForTest()
	second.Name = "same-measurement-different-policy"
	second.GPUCount = 4
	snapshot := &policySnapshot{Measurements: []measurementPolicy{first, second}}
	if _, err := matchMeasurement(quoteForMeasurementForTest(first), snapshot); err == nil {
		t.Fatal("expected ambiguous GPU policy to be rejected")
	}
}

// A TD passes only with SEPT_VE_DISABLE and no other attribute, which every Chutes instance
// reported: debug, profiling, migration and bits without a reviewed meaning all fail.
func TestAttestationCacheRequiresAnExactFreshBinding(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	targetA := ModelTarget{ChuteID: "chute-a", GPUCount: testGPUCount}
	targetB := ModelTarget{ChuteID: "chute-b", GPUCount: testGPUCount}
	verification := verifiedInstance{
		InstanceID:        "instance-a",
		PublicKey:         "public-key-a",
		GPUCount:          testGPUCount,
		MeasurementRecord: "record-a",
		ValidUntil:        now.Add(time.Minute),
	}
	listing := &policySnapshot{records: map[string]struct{}{"record-a": {}}}
	cache := &attestor{cache: make(map[string]verifiedInstance)}
	cache.storeCachedInstances(targetA, map[string]verifiedInstance{verification.InstanceID: verification})

	matching := cache.cachedInstances(
		targetA,
		[]discoveredInstance{{ID: verification.InstanceID, PublicKey: verification.PublicKey}},
		listing,
		now,
	)
	if got, ok := matching[verification.InstanceID]; !ok || got != verification {
		t.Fatalf("matching attestation cache entry = %#v, %t", got, ok)
	}
	rotatedKey := cache.cachedInstances(
		targetA,
		[]discoveredInstance{{ID: verification.InstanceID, PublicKey: "public-key-b"}},
		listing,
		now,
	)
	if len(rotatedKey) != 0 {
		t.Fatal("rotated instance key reused cached attestation")
	}
	otherChute := cache.cachedInstances(
		targetB,
		[]discoveredInstance{{ID: verification.InstanceID, PublicKey: verification.PublicKey}},
		listing,
		now,
	)
	if len(otherChute) != 0 {
		t.Fatal("attestation cache entry crossed chute boundaries")
	}
	differentGPUCount := cache.cachedInstances(
		ModelTarget{ChuteID: targetA.ChuteID, GPUCount: 1},
		[]discoveredInstance{{ID: verification.InstanceID, PublicKey: verification.PublicKey}},
		listing,
		now,
	)
	if len(differentGPUCount) != 0 {
		t.Fatal("attestation cache entry crossed assigned GPU-count boundaries")
	}

	withdrawn := cache.cachedInstances(
		targetA,
		[]discoveredInstance{{ID: verification.InstanceID, PublicKey: verification.PublicKey}},
		&policySnapshot{records: map[string]struct{}{"record-b": {}}},
		now,
	)
	if len(withdrawn) != 0 || len(cache.cache) != 0 {
		t.Fatal("a measurement list without the record did not revoke the cached attestation")
	}

	cache.storeCachedInstances(targetA, map[string]verifiedInstance{verification.InstanceID: verification})
	expired := cache.cachedInstances(
		targetA,
		[]discoveredInstance{{ID: verification.InstanceID, PublicKey: verification.PublicKey}},
		listing,
		verification.ValidUntil,
	)
	if len(expired) != 0 || len(cache.cache) != 0 {
		t.Fatal("expired attestation remained cached")
	}
}

func TestAttestationCacheIsBounded(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	target := ModelTarget{ChuteID: "chute-a", GPUCount: testGPUCount}
	cache := &attestor{cache: make(map[string]verifiedInstance)}
	for index := 0; index <= maximumAttestationCacheEntries; index++ {
		verification := verifiedInstance{
			InstanceID:        fmt.Sprintf("instance-%04d", index),
			PublicKey:         fmt.Sprintf("public-key-%04d", index),
			GPUCount:          testGPUCount,
			MeasurementDigest: "policy-a",
			ValidUntil:        now.Add(time.Duration(index+1) * time.Second),
		}
		cache.storeCachedInstances(target, map[string]verifiedInstance{verification.InstanceID: verification})
	}

	if len(cache.cache) != maximumAttestationCacheEntries {
		t.Fatalf("attestation cache entries = %d, want %d", len(cache.cache), maximumAttestationCacheEntries)
	}
	if _, ok := cache.cache[attestationCacheKey(target, "instance-0000", "public-key-0000")]; ok {
		t.Fatal("earliest attestation cache entry was not evicted")
	}
	if _, ok := cache.cache[attestationCacheKey(
		target,
		fmt.Sprintf("instance-%04d", maximumAttestationCacheEntries),
		fmt.Sprintf("public-key-%04d", maximumAttestationCacheEntries),
	)]; !ok {
		t.Fatal("new attestation cache entry was not stored")
	}
}

func TestBYOKDiscoveryUsesCustomerKeyWhileEvidenceUsesManagedKey(t *testing.T) {
	instanceKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	publicKey := base64.StdEncoding.EncodeToString(instanceKey.EncapsulationKey().Bytes())
	now := time.Now()
	policy := listedPolicyForTest(t, validMeasurementForTest())
	var discoveryAuthorization string
	var evidenceAuthorization string
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case discoveryPathPrefix + testChuteID:
			discoveryAuthorization = request.Header.Get("Authorization")
			_ = json.NewEncoder(response).Encode(discoveryResponse{
				Instances: []discoveredInstance{{
					ID:        testInstanceID,
					PublicKey: publicKey,
					Tickets:   []string{ticketForTest(1)},
				}},
				ExpiresIn: 60,
			})
		case evidencePathPrefix + testChuteID + "/evidence":
			evidenceAuthorization = request.Header.Get("Authorization")
			_ = json.NewEncoder(response).Encode(evidenceResponse{
				FailedInstanceIDs: []string{testInstanceID},
			})
		default:
			response.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	managedAPI, err := newAPIClient("managed-key", server.URL, false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer managedAPI.close()
	byokAPI, err := managedAPI.withAPIKey("customer-key")
	if err != nil {
		t.Fatal(err)
	}
	defer byokAPI.close()
	attestor := &attestor{
		ctx:          context.Background(),
		api:          managedAPI,
		refreshSlots: make(chan struct{}, maximumConcurrentEvidenceRefreshes),
		diagnostics:  &diagnostics{},
		policies:     &policyCache{api: managedAPI, value: &policy},
		cache:        make(map[string]verifiedInstance),
		observed:     make(map[string]map[string]observedAttestationInstance),
		refresh:      make(map[string]*attestationRefreshState),
		failures:     make(map[string]instanceFailure),
	}
	// The verification is valid and due for renewal.
	verification := verifiedInstance{
		InstanceID:        testInstanceID,
		PublicKey:         publicKey,
		GPUCount:          testGPUCount,
		MeasurementDigest: policy.Digest,
		MeasurementRecord: policy.Measurements[0].record(),
		VerifiedAt:        now.Add(-time.Minute),
		ValidUntil:        now.Add(time.Minute),
		RenewAt:           now,
	}
	attestor.storeCachedInstances(testModelTarget, map[string]verifiedInstance{testInstanceID: verification})
	pool := newPoolState(byokAPI, attestor, &diagnostics{})
	defer pool.close()
	discovered, _, err := pool.discover(testModelTarget)
	if err != nil {
		t.Fatalf("discover with BYOK key: %v", err)
	}

	cached, err := attestor.verify(context.Background(), testModelTarget, discovered, false)
	if _, ok := cached.Instances[testInstanceID]; err != nil || !ok || len(cached.Covered) != 0 {
		t.Fatalf("use fresh cached attestation: result=%#v err=%v", cached, err)
	}
	if evidenceAuthorization != "" {
		t.Fatal("fresh cache caused an evidence request")
	}
	for range maximumConcurrentEvidenceRefreshes {
		attestor.refreshSlots <- struct{}{}
	}
	if _, err := attestor.verify(context.Background(), testModelTarget, discovered, true); !errors.Is(err, errVerificationBusy) || evidenceAuthorization != "" {
		t.Fatalf("full evidence capacity allowed a renewal: %v", err)
	}
	attestor.cacheMu.Lock()
	clear(attestor.cache)
	attestor.cacheMu.Unlock()
	if _, err := attestor.verify(context.Background(), testModelTarget, discovered, false); !errors.Is(err, errVerificationBusy) || evidenceAuthorization != "" {
		t.Fatalf("cold attestation bypassed full evidence capacity: %v", err)
	}
	// Busy runs asked Chutes nothing, so they delay no later run.
	attestor.refreshMu.Lock()
	if state := attestor.refresh[testChuteID]; state != nil && !state.NextAttempt.IsZero() {
		t.Fatalf("a busy run delayed the chute: %#v", state)
	}
	attestor.refreshMu.Unlock()
	if attestor.diagnostics.evidenceRejected.Load() != 2 {
		t.Fatal("missing evidence rejections")
	}
	for range maximumConcurrentEvidenceRefreshes {
		<-attestor.refreshSlots
	}
	attestor.storeCachedInstances(testModelTarget, map[string]verifiedInstance{testInstanceID: verification})
	// Chutes collected no evidence of the instance, which says nothing against it: the
	// instance waits 15 to 30 seconds, and the chute's run did not fail.
	refreshed, err := attestor.verify(context.Background(), testModelTarget, discovered, true)
	if err != nil || refreshed == nil || !errors.Is(refreshed.FirstFailure, errEvidenceMissing) ||
		refreshed.FailureCounts["evidence_unavailable"] != 1 {
		t.Fatalf("renewal without evidence: result=%#v err=%v", refreshed, err)
	}
	if discoveryAuthorization != "Bearer customer-key" {
		t.Fatalf("discovery authorization = %q", discoveryAuthorization)
	}
	if evidenceAuthorization != "Bearer managed-key" {
		t.Fatalf("evidence authorization = %q", evidenceAuthorization)
	}
	if len(attestor.refreshSlots) != 0 || attestor.diagnostics.evidenceInFlight.Load() != 0 {
		t.Fatal("evidence slot leaked")
	}
	retained, ok := attestor.cachedInstance(testModelTarget, discovered[0], time.Now())
	if !ok || !retained.ValidUntil.Equal(verification.ValidUntil) {
		t.Fatal("failed evidence refresh extended or removed the valid fallback")
	}
	attestor.refreshMu.Lock()
	failure, waiting := attestor.failureLocked(testModelTarget, discovered[0], policy.Digest, time.Now())
	attestor.refreshMu.Unlock()
	if until := time.Until(failure.Until); !waiting || until < missingEvidenceWaitMinimum/2-time.Second ||
		until > missingEvidenceWaitMinimum {
		t.Fatalf("missing evidence waits %s, want 15 to 30 seconds", until)
	}
}

func TestEvidenceRefreshHonorsProviderDelayAndClearsAfterSuccess(t *testing.T) {
	now := time.Now()
	attestor := &attestor{refresh: make(map[string]*attestationRefreshState)}
	err := &retry.StatusError{StatusCode: http.StatusTooManyRequests, RetryAfter: 2 * time.Minute}
	attestor.recordRefreshResult(testModelTarget, err, now)
	state := attestor.refresh[testChuteID]
	if state == nil || !state.NextAttempt.Equal(now.Add(2*time.Minute)) || state.LastError != err {
		t.Fatalf("provider cooldown was shortened: %#v", state)
	}
	attestor.recordRefreshResult(testModelTarget, nil, now)
	if state.Failures != 0 || !state.NextAttempt.IsZero() || state.LastError != nil {
		t.Fatalf("successful renewal kept the failure delay: %#v", state)
	}
}

// A chute in use renews when an instance has no verification, passed its renewal time or lost
// its measurement record, and not while a failed renewal delays it.
func TestRenewalIsDueOnlyWhenAnInstanceNeedsIt(t *testing.T) {
	policy := listedPolicyForTest(t, validMeasurementForTest())
	attestor := &attestor{
		ctx:      context.Background(),
		policies: &policyCache{value: &policy},
		cache:    make(map[string]verifiedInstance),
		observed: make(map[string]map[string]observedAttestationInstance),
		refresh:  make(map[string]*attestationRefreshState),
		failures: make(map[string]instanceFailure),
	}
	instance := discoveredInstance{ID: testInstanceID, PublicKey: "key"}
	attestor.observe(testModelTarget, []discoveredInstance{instance})
	now := time.Now()
	due := func(at time.Time) bool {
		attestor.refreshMu.Lock()
		attestor.observed[testChuteID][testInstanceID] = observedAttestationInstance{Instance: instance, LastSeen: at}
		attestor.refreshMu.Unlock()
		_, ok := attestor.dueRefreshes(at)[testChuteID]
		attestor.refreshMu.Lock()
		attestor.refresh[testChuteID].Refreshing = false
		attestor.refreshMu.Unlock()
		return ok
	}
	if !due(now) {
		t.Fatal("an instance without a verification was not renewed")
	}

	attestor.refreshMu.Lock()
	share := attestor.renewAfterLocked(testModelTarget)
	attestor.refreshMu.Unlock()
	verification := verifiedInstance{
		InstanceID:        testInstanceID,
		PublicKey:         "key",
		GPUCount:          testGPUCount,
		MeasurementRecord: policy.Measurements[0].record(),
		VerifiedAt:        now,
		ValidUntil:        now.Add(time.Hour),
		RenewAt:           renewalTime(now, now.Add(time.Hour), share),
	}
	// The chute renews after a half to three quarters of the hour, at a point of its own.
	if verification.RenewAt.Before(now.Add(30*time.Minute)) || verification.RenewAt.After(now.Add(45*time.Minute)) {
		t.Fatalf("renewal after %s, want between 30 and 45 minutes", verification.RenewAt.Sub(now))
	}
	attestor.storeCachedInstances(testModelTarget, map[string]verifiedInstance{testInstanceID: verification})
	if due(now.Add(time.Minute)) {
		t.Fatal("a fresh verification was renewed")
	}
	if !due(verification.RenewAt) {
		t.Fatal("a verification past its renewal time was not renewed")
	}

	attestor.recordRefreshResult(testModelTarget, errors.New("evidence unavailable"), verification.RenewAt)
	if due(verification.RenewAt.Add(time.Second)) {
		t.Fatal("a failed renewal was retried without a delay")
	}
	if !due(verification.RenewAt.Add(attestationRetryMaximum)) {
		t.Fatal("a failed renewal was not retried")
	}

	attestor.recordRefreshResult(testModelTarget, nil, now)
	attestor.storeCachedInstances(testModelTarget, map[string]verifiedInstance{testInstanceID: verification})
	withdrawn := listedPolicyForTest(t)
	withdrawn.records = map[string]struct{}{"another-record": {}}
	attestor.policies.value = &withdrawn
	if !due(now.Add(time.Minute)) {
		t.Fatal("a withdrawn measurement did not require a new verification")
	}

	// An instance whose evidence failed a check waits, so its chute does not run again for it.
	attestor.policies.value = &policy
	attestor.cacheMu.Lock()
	clear(attestor.cache)
	attestor.cacheMu.Unlock()
	attestor.recordInstanceFailure(testModelTarget, instance, policy.Digest, ErrAttestationFailed, now)
	if due(now.Add(time.Minute)) {
		t.Fatal("an instance that failed a check was checked again at once")
	}
	if !due(now.Add(failedInstanceWait)) {
		t.Fatal("an instance that failed a check was never checked again")
	}
}

// A list without a measurement that the gateway can use ends every verification. A list that
// cannot be read keeps the last one for a while, and the reads that follow back off.
func TestMeasurementListOutagesAndWithdrawals(t *testing.T) {
	measurement := validMeasurementForTest()
	var status int
	var records []any
	var reads int
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		reads++
		if status != http.StatusOK {
			response.WriteHeader(status)
			return
		}
		response.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(response).Encode(records)
	}))
	defer server.Close()
	api, err := newAPIClient("managed-key", server.URL, false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer api.close()
	var observed []int
	cache := &policyCache{api: api, ctx: context.Background(), observe: func(status int, _ time.Duration, _ error) {
		observed = append(observed, status)
	}}
	status, records = http.StatusOK, []any{measurement}
	listed, err := cache.current(context.Background())
	if err != nil || len(listed.Measurements) != 1 || cache.digest() != listed.Digest {
		t.Fatalf("first read = %#v, %v", listed, err)
	}
	record := listed.Measurements[0].record()
	if !cache.lists(record) {
		t.Fatal("the list lacks its measurement")
	}

	// Chutes fails, and the last list serves until it expires.
	status = http.StatusServiceUnavailable
	cache.mu.Lock()
	cache.value.RefreshAt = time.Now().Add(-time.Second)
	cache.mu.Unlock()
	readsBefore := reads
	if served, err := cache.current(context.Background()); err != nil || served != listed {
		t.Fatalf("outage = %#v, %v", served, err)
	}
	if reads-readsBefore != 3 || cache.due(time.Now()) {
		t.Fatalf("an outage read %d times and is due again at once", reads-readsBefore)
	}
	readsBefore = reads
	if served, err := cache.current(context.Background()); err != nil || served != listed || reads != readsBefore {
		t.Fatal("a read during the wait reached Chutes")
	}
	cache.mu.Lock()
	cache.value.ExpiresAt = time.Now().Add(-time.Second)
	cache.mu.Unlock()
	if _, err := cache.current(context.Background()); !errors.Is(err, ErrVerifierUnavailable) || cache.lists(record) {
		t.Fatalf("an expired list served: %v", err)
	}

	// Chutes answers with no measurement that the gateway can use, which revokes at once.
	status, records = http.StatusOK, []any{}
	cache.mu.Lock()
	cache.retryAt = time.Time{}
	cache.mu.Unlock()
	if _, err := cache.current(context.Background()); !errors.Is(err, ErrMeasurementPolicy) {
		t.Fatalf("an empty list = %v", err)
	}
	if cache.lists(record) || cache.due(time.Now()) {
		t.Fatal("an empty list kept a measurement or is due again at once")
	}
	if _, err := cache.current(context.Background()); !errors.Is(err, ErrMeasurementPolicy) {
		t.Fatalf("the empty list served: %v", err)
	}
	if len(observed) != reads || observed[0] != http.StatusOK || observed[1] != http.StatusServiceUnavailable {
		t.Fatalf("observed reads = %v", observed)
	}
}

func measurementRecordsForTest(t *testing.T, records ...any) []json.RawMessage {
	t.Helper()
	encoded := make([]json.RawMessage, 0, len(records))
	for _, record := range records {
		value, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		encoded = append(encoded, value)
	}
	return encoded
}

// listedPolicyForTest is a list of the measurements that was read just now.
func listedPolicyForTest(t *testing.T, measurements ...any) policySnapshot {
	t.Helper()
	policy := supportedMeasurements(measurementRecordsForTest(t, measurements...))
	policy.FetchedAt = time.Now()
	policy.RefreshAt = policy.FetchedAt.Add(measurementPolicyRefresh)
	policy.ExpiresAt = policy.RefreshAt.Add(measurementPolicyStaleFor)
	return policy
}

func validMeasurementForTest() measurementPolicy {
	return measurementPolicy{
		Version:      "1.3.1",
		Name:         "8xh200",
		MRTD:         hex.EncodeToString(bytes.Repeat([]byte{0x11}, 48)),
		RTMR0:        hex.EncodeToString(bytes.Repeat([]byte{0x20}, 48)),
		RTMR1:        hex.EncodeToString(bytes.Repeat([]byte{0x21}, 48)),
		RTMR2:        hex.EncodeToString(bytes.Repeat([]byte{0x22}, 48)),
		RTMR3:        hex.EncodeToString(bytes.Repeat([]byte{0x23}, 48)),
		ExpectedGPUs: []string{"H200"},
		GPUCount:     8,
	}
}

func quoteForMeasurementForTest(measurement measurementPolicy) [5][]byte {
	var registers [5][]byte
	for index, value := range measurement.registers() {
		registers[index], _ = decodeMeasurementHex(value)
	}
	return registers
}
