package chutese2ee

import (
	"bytes"
	"context"
	"crypto/mlkem"
	"crypto/sha256"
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
	policy, err := supportedMeasurements(measurementRecordsForTest(t, measurement))
	if err != nil {
		t.Fatalf("validate policy: %v", err)
	}
	measurements, digest := policy.Measurements, policy.Digest
	if len(digest) != sha256.Size*2 {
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
	registers := sha256.Sum256(slices.Concat(quote[:]...))
	if matched.registersSHA256() != hex.EncodeToString(registers[:]) {
		t.Fatalf("registers hash = %s", matched.registersSHA256())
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

	policy, err := supportedMeasurements(measurementRecordsForTest(t, current, unverifiableGPU, malformed, retyped, previous))
	if err != nil {
		t.Fatalf("read policy: %v", err)
	}
	measurements := policy.Measurements
	if len(measurements) != 2 || measurements[0].RTMR3 != strings.ToLower(register(0x23)) || policy.Skipped != 3 {
		t.Fatalf("policy = %#v", policy)
	}
	reordered, err := supportedMeasurements(measurementRecordsForTest(t, previous, malformed, current))
	if err != nil || reordered.Digest != policy.Digest {
		t.Fatalf("reordered digest = %q, %v; want %q", reordered.Digest, err, policy.Digest)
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

func TestMeasurementPolicySkipsUnsupportedGPUFamilies(t *testing.T) {
	future := validMeasurementForTest()
	future.Version = "2.0.0"
	future.ExpectedGPUs = []string{"future_gpu"}
	policy, err := supportedMeasurements(measurementRecordsForTest(t, future, validMeasurementForTest()))
	if err != nil {
		t.Fatalf("validate policy: %v", err)
	}
	measurements := policy.Measurements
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
			if _, err := supportedMeasurements(measurementRecordsForTest(t, measurement)); err == nil {
				t.Fatal("expected a list without usable records to fail")
			}
			policy, err := supportedMeasurements(measurementRecordsForTest(t, measurement, validMeasurementForTest()))
			if err != nil || len(policy.Measurements) != 1 || policy.Skipped != 1 {
				t.Fatalf("valid sibling = %#v, %v", policy, err)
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
	policy, err := supportedMeasurements(measurementRecordsForTest(t, validMeasurementForTest()))
	if err != nil {
		t.Fatal(err)
	}
	policy.FetchedAt, policy.ExpiresAt = now, now.Add(time.Minute)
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
					Tickets:   []string{"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
				}},
				ExpiresIn:     60,
				ExpiresAtUnix: time.Now().Add(time.Minute).Unix(),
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
		api:          managedAPI,
		refreshSlots: make(chan struct{}, maximumConcurrentEvidenceRefreshes),
		diagnostics:  &diagnostics{},
		policies:     &policyCache{api: managedAPI, value: &policy},
		cache:        make(map[string]verifiedInstance),
		observed:     make(map[string]map[string]observedAttestationInstance),
		refresh:      make(map[string]*attestationRefreshState),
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
	if err != nil || !cached.Complete {
		t.Fatalf("use fresh cached attestation: result=%#v err=%v", cached, err)
	}
	if evidenceAuthorization != "" {
		t.Fatal("fresh cache caused an evidence request")
	}
	for range maximumConcurrentEvidenceRefreshes {
		attestor.refreshSlots <- struct{}{}
	}
	if _, err := attestor.verify(context.Background(), testModelTarget, discovered, true); err == nil || evidenceAuthorization != "" {
		t.Fatal("full evidence capacity allowed a renewal")
	}
	attestor.cacheMu.Lock()
	clear(attestor.cache)
	attestor.cacheMu.Unlock()
	if _, err := attestor.verify(context.Background(), testModelTarget, discovered, false); err == nil || evidenceAuthorization != "" {
		t.Fatal("cold attestation bypassed full evidence capacity")
	}
	if attestor.diagnostics.evidenceRejected.Load() != 2 {
		t.Fatal("missing evidence rejections")
	}
	for range maximumConcurrentEvidenceRefreshes {
		<-attestor.refreshSlots
	}
	attestor.storeCachedInstances(testModelTarget, map[string]verifiedInstance{testInstanceID: verification})
	refreshed, err := attestor.verify(context.Background(), testModelTarget, discovered, true)
	if err == nil || refreshed == nil || refreshed.Complete {
		t.Fatalf("failed renewal was accepted: result=%#v err=%v", refreshed, err)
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
	nextAttempt := attestor.refresh[testChuteID].NextAttempt
	attestor.refreshMu.Unlock()
	if until := time.Until(nextAttempt); until < 0 || until > attestationRetryMaximum+time.Second {
		t.Fatalf("failed refresh retry = %s, want at most %s", until, attestationRetryMaximum)
	}
}

func TestEvidenceRefreshHonorsProviderDelayAndClearsAfterSuccess(t *testing.T) {
	now := time.Now()
	attestor := &attestor{refresh: make(map[string]*attestationRefreshState)}
	err := &retry.StatusError{StatusCode: http.StatusTooManyRequests, RetryAfter: 2 * time.Minute}
	attestor.recordRefreshResult(testModelTarget, nil, err, true, now)
	state := attestor.refresh[testChuteID]
	if state == nil || !state.NextAttempt.Equal(now.Add(2*time.Minute)) {
		t.Fatalf("provider cooldown was shortened: %#v", state)
	}
	attestor.recordRefreshResult(testModelTarget, &attestationResult{Complete: true}, nil, true, now)
	if state.Failures != 0 || !state.NextAttempt.IsZero() {
		t.Fatalf("successful renewal kept the failure delay: %#v", state)
	}
}

// A chute in use renews when an instance has no verification, passed its renewal time or lost
// its measurement record, and not while a failed renewal delays it.
func TestRenewalIsDueOnlyWhenAnInstanceNeedsIt(t *testing.T) {
	policy, err := supportedMeasurements(measurementRecordsForTest(t, validMeasurementForTest()))
	if err != nil {
		t.Fatal(err)
	}
	attestor := &attestor{
		policies: &policyCache{value: &policy},
		cache:    make(map[string]verifiedInstance),
		observed: make(map[string]map[string]observedAttestationInstance),
		refresh:  make(map[string]*attestationRefreshState),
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

	verification := verifiedInstance{
		InstanceID:        testInstanceID,
		PublicKey:         "key",
		GPUCount:          testGPUCount,
		MeasurementRecord: policy.Measurements[0].record(),
		VerifiedAt:        now,
		ValidUntil:        now.Add(time.Hour),
		RenewAt:           renewalTime(now, now.Add(time.Hour)),
	}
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

	attestor.recordRefreshResult(testModelTarget, nil, errors.New("evidence unavailable"), true, verification.RenewAt)
	if due(verification.RenewAt.Add(time.Second)) {
		t.Fatal("a failed renewal was retried without a delay")
	}
	if !due(verification.RenewAt.Add(attestationRetryMaximum)) {
		t.Fatal("a failed renewal was not retried")
	}

	attestor.recordRefreshResult(testModelTarget, &attestationResult{Complete: true}, nil, true, now)
	attestor.storeCachedInstances(testModelTarget, map[string]verifiedInstance{testInstanceID: verification})
	attestor.policies.value = &policySnapshot{records: map[string]struct{}{"another-record": {}}}
	if !due(now.Add(time.Minute)) {
		t.Fatal("a withdrawn measurement did not require a new verification")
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
