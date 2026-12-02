package tee

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	tdxpb "github.com/google/go-tdx-guest/proto/tdx"
)

func TestTDXAttributesRequireAProductionTD(t *testing.T) {
	attributes := func(bits uint64) []byte { return binary.LittleEndian.AppendUint64(nil, bits) }
	if err := validateTDAttributes(attributes(tdAttributeSEPTVEDisable)); err != nil {
		t.Fatalf("production attributes rejected: %v", err)
	}
	for name, bits := range map[string]uint64{
		"debug":                   tdAttributeSEPTVEDisable | 1<<0,
		"performance profiling":   tdAttributeSEPTVEDisable | 1<<5,
		"a reserved bit":          tdAttributeSEPTVEDisable | 1<<40,
		"without SEPT_VE_DISABLE": 0,
		"migratable":              tdAttributeSEPTVEDisable | 1<<29,
		"Key Locker":              tdAttributeSEPTVEDisable | 1<<31,
		"performance monitoring":  tdAttributeSEPTVEDisable | 1<<63,
	} {
		if err := validateTDAttributes(attributes(bits)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := validateTDAttributes(make([]byte, 7)); err == nil {
		t.Fatal("expected malformed TDX attributes to be rejected")
	}
}

// The host sets MRCONFIGID, MROWNER and MROWNERCONFIG, and no published measurement covers them,
// so a quote passes only while all three are zero.
func TestTDXOwnerFieldsMustBeZero(t *testing.T) {
	zero := make([]byte, 48)
	set := append(make([]byte, 47), 1)
	if err := validateTDOwnerFields(&tdxpb.TDQuoteBody{MrConfigId: zero, MrOwner: zero, MrOwnerConfig: zero}); err != nil {
		t.Fatalf("zero owner fields rejected: %v", err)
	}
	for name, body := range map[string]*tdxpb.TDQuoteBody{
		"a configuration ID":     {MrConfigId: set, MrOwner: zero, MrOwnerConfig: zero},
		"an owner":               {MrConfigId: zero, MrOwner: set, MrOwnerConfig: zero},
		"an owner configuration": {MrConfigId: zero, MrOwner: zero, MrOwnerConfig: set},
		"a missing field":        {MrConfigId: zero, MrOwner: zero},
	} {
		if err := validateTDOwnerFields(body); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPinnedIntelRootCA(t *testing.T) {
	block, rest := pem.Decode(intelSGXRootCAPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("invalid pinned Intel root PEM")
	}
	fingerprint := sha256.Sum256(block.Bytes)
	if got, want := hex.EncodeToString(fingerprint[:]), "44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3"; got != want {
		t.Fatalf("Intel root fingerprint = %s, want %s", got, want)
	}
	if roots, err := loadIntelTrustedRoots(); err != nil || roots == nil {
		t.Fatalf("load Intel trusted roots: roots=%v err=%v", roots, err)
	}
}

func TestCollateralCacheIsBoundedAndPrunesExpiredEntries(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	getter := &collateralGetter{cache: make(map[string]collateralEntry)}
	getter.cache["expired"] = collateralEntry{expiresAt: now}
	for index := 0; index < maxCollateralEntries; index++ {
		key := fmt.Sprintf("entry-%02d", index)
		getter.store(key, collateralEntry{expiresAt: now.Add(time.Duration(index+1) * time.Minute)}, now)
	}
	getter.store("new", collateralEntry{expiresAt: now.Add(time.Hour)}, now)

	if len(getter.cache) != maxCollateralEntries {
		t.Fatalf("collateral cache entries = %d, want %d", len(getter.cache), maxCollateralEntries)
	}
	if _, ok := getter.cache["expired"]; ok {
		t.Fatal("expired collateral was not pruned")
	}
	if _, ok := getter.cache["entry-00"]; ok {
		t.Fatal("earliest collateral entry was not evicted")
	}
	if _, ok := getter.cache["new"]; !ok {
		t.Fatal("new collateral entry was not cached")
	}
}

func TestCollateralFetchRetriesOnlyTransientFailures(t *testing.T) {
	var calls atomic.Int32
	getter := &collateralGetter{
		client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			status := http.StatusOK
			body := []byte("collateral")
			if calls.Add(1) == 1 {
				status = http.StatusServiceUnavailable
				body = []byte("temporarily unavailable")
			}
			return &http.Response{
				StatusCode: status,
				Header:     make(http.Header),
				Body:       io.NopCloser(bytes.NewReader(body)),
			}, nil
		})},
		cache: make(map[string]collateralEntry),
	}
	_, body, err := getter.get(
		context.Background(),
		"https://api.trustedservices.intel.com/tdx/certification/v4/pckcrl?ca=platform",
	)
	if err != nil || string(body) != "collateral" || calls.Load() != 2 {
		t.Fatalf("collateral body=%q calls=%d error=%v", body, calls.Load(), err)
	}
}

// While Intel cannot be read, verification goes on with the copy that Intel signed, for a day.
func TestCollateralServesItsCachedCopyWhileIntelCannotBeRead(t *testing.T) {
	const address = "https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity"
	var calls atomic.Int32
	var down atomic.Bool
	getter := &collateralGetter{
		client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			calls.Add(1)
			if down.Load() {
				return nil, errors.New("connection refused")
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(bytes.NewReader([]byte("collateral"))),
			}, nil
		})},
		cache: make(map[string]collateralEntry),
	}
	read := func() (string, error) {
		_, body, err := getter.get(context.Background(), address)
		return string(body), err
	}
	age := func(by time.Duration) {
		entry := getter.cache[address]
		entry.refreshAt = entry.refreshAt.Add(-by)
		entry.expiresAt = entry.expiresAt.Add(-by)
		getter.cache[address] = entry
	}
	if body, err := read(); err != nil || body != "collateral" {
		t.Fatalf("first read: %q, %v", body, err)
	}
	if entry := getter.cache[address]; entry.refreshAt.Sub(time.Now()) > collateralRefreshAfter ||
		entry.refreshAt.Sub(time.Now()) < collateralRefreshAfter/2-time.Second {
		t.Fatalf("refresh in %s, want 15 to 30 minutes", entry.refreshAt.Sub(time.Now()))
	}
	// Due for a refresh that fails: the copy serves, and the next use does not ask again at once.
	down.Store(true)
	age(collateralRefreshAfter)
	if body, err := read(); err != nil || body != "collateral" {
		t.Fatalf("read while Intel is down: %q, %v", body, err)
	}
	failed := calls.Load()
	if body, err := read(); err != nil || body != "collateral" || calls.Load() != failed {
		t.Fatalf("next read while Intel is down: %q, %v, %d more calls", body, err, calls.Load()-failed)
	}
	if time.Now().Unix() >= getter.staleUntil.Load() {
		t.Fatal("the cached copy in use was not reported")
	}
	// After a day without a successful read the copy is not used.
	age(collateralStaleFor)
	if _, err := read(); err == nil {
		t.Fatal("collateral served more than a day after its last read")
	}
}

func TestGPUHardwarePolicyMappings(t *testing.T) {
	tests := []struct {
		model        string
		family       string
		architecture string
	}{
		{model: "NVIDIA H200 NVL", family: "h200", architecture: "HOPPER"},
		{model: "NVIDIA B200", family: "b200", architecture: "BLACKWELL"},
		{model: "NVIDIA B300", family: "b300", architecture: "BLACKWELL"},
		{model: "GB110", family: "b300", architecture: "BLACKWELL"},
		{model: "NVIDIA RTX PRO 6000 Blackwell Server Edition", family: "pro_6000", architecture: "BLACKWELL"},
	}
	for _, test := range tests {
		family, ok := gpuFamilyForHardwareModel(test.model)
		if !ok || family != test.family {
			t.Fatalf("model %q mapped to %q, %t", test.model, family, ok)
		}
		if !gpuFamilyMatchesArchitecture(family, test.architecture) {
			t.Fatalf("family %q did not match %q", family, test.architecture)
		}
	}
	if _, ok := gpuFamilyForHardwareModel("NVIDIA future GPU"); ok {
		t.Fatal("unknown GPU model must fail closed")
	}
	if gpuFamilyMatchesArchitecture("h200", "BLACKWELL") {
		t.Fatal("H200 must not match the Blackwell architecture")
	}
	if architecture, ok := gpuArchitectureForHardwareModel("GB20X"); !ok || architecture != "BLACKWELL" {
		t.Fatalf("GB20X architecture = %q, %t", architecture, ok)
	}
	if !gpuPolicyAllowsArchitecture(map[string]struct{}{"pro_6000": {}}, "BLACKWELL") {
		t.Fatal("Blackwell policy did not accept its signed hardware architecture")
	}
}

func TestNVIDIARemoteAttestationClaims(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	nonce := hex.EncodeToString(bytes.Repeat([]byte{0x5a}, sha256.Size))
	privateKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	detachedClaims := validDetachedClaimsForTest(now, nonce)
	// The result holds until the first of its tokens expires.
	detachedExpiry := now.Add(9 * time.Minute)
	detachedClaims["exp"] = detachedExpiry.Unix()
	detached := signNRASClaimsForTest(t, privateKey, detachedClaims)
	detachedDigest := sha256.Sum256([]byte(detached))
	overallClaims := jwt.MapClaims{
		"iss":                         nrasIssuer,
		"sub":                         "NVIDIA-PLATFORM-ATTESTATION",
		"iat":                         now.Add(-10 * time.Second).Unix(),
		"nbf":                         now.Add(-10 * time.Second).Unix(),
		"exp":                         now.Add(10 * time.Minute).Unix(),
		"eat_nonce":                   nonce,
		"x-nvidia-ver":                "2.0",
		"x-nvidia-overall-att-result": true,
		"submods": map[string]any{
			"GPU-0": []any{"DIGEST", []any{"SHA-256", hex.EncodeToString(detachedDigest[:])}},
		},
	}
	overall := signNRASClaimsForTest(t, privateKey, overallClaims)
	envelope, err := json.Marshal([]any{
		[]string{"JWT", overall},
		map[string]string{"GPU-0": detached},
	})
	if err != nil {
		t.Fatal(err)
	}

	var requests, withKey atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			t.Errorf("NRAS method = %s", request.Method)
		}
		// NVIDIA refuses an expired service key, and answers evidence that has none.
		if authorization := request.Header.Get("Authorization"); authorization != "" {
			if authorization != "Bearer expired-key" {
				t.Errorf("NRAS authorization = %q", authorization)
			}
			withKey.Add(1)
			response.WriteHeader(http.StatusUnauthorized)
			return
		}
		var payload struct {
			Nonce         string              `json:"nonce"`
			Architecture  string              `json:"arch"`
			ClaimsVersion string              `json:"claims_version"`
			Evidence      []map[string]string `json:"evidence_list"`
		}
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Errorf("decode NRAS request: %v", err)
		}
		if payload.Nonce != nonce || payload.Architecture != "HOPPER" || payload.ClaimsVersion != "2.0" || len(payload.Evidence) != 1 {
			t.Errorf("unexpected NRAS request: %#v", payload)
		}
		if requests.Add(1) == 1 {
			response.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		response.Header().Set("Content-Type", "application/json")
		_, _ = response.Write(envelope)
	}))
	defer server.Close()

	var observedMu sync.Mutex
	var observed []int
	verifier := NewNVIDIA("expired-key", func(status int, _ time.Duration, _ error) {
		observedMu.Lock()
		observed = append(observed, status)
		observedMu.Unlock()
	})
	defer verifier.Close()
	verifier.endpoint = server.URL
	verifier.keys["test-key"] = &privateKey.PublicKey
	verifier.keysUntil = now.Add(time.Hour)
	verify := func() error {
		expiresAt, err := verifier.Verify(
			context.Background(),
			[]map[string]any{{"arch": "HOPPER", "evidence": "gpu-evidence", "certificate": "gpu-certificate"}},
			nonce,
			1,
			[]string{"h200"},
			now,
		)
		if err == nil && !expiresAt.Equal(detachedExpiry) {
			t.Errorf("NVIDIA result expires at %s, want %s", expiresAt, detachedExpiry)
		}
		return err
	}
	if err := verify(); err != nil {
		t.Fatalf("verify NVIDIA claims: %v", err)
	}
	if requests.Load() != 2 {
		t.Fatalf("NRAS requests = %d, want 2", requests.Load())
	}
	// The refused key is not sent again within the hour, and diagnostics report it.
	if err := verify(); err != nil {
		t.Fatalf("verify NVIDIA claims again: %v", err)
	}
	if withKey.Load() != 1 || !verifier.ServiceKeyRefused() {
		t.Fatalf("requests with the refused key = %d, refused = %t", withKey.Load(), verifier.ServiceKeyRefused())
	}
	// Diagnostics see every call, retries and the refused key included.
	if want := []int{http.StatusUnauthorized, http.StatusServiceUnavailable, http.StatusOK, http.StatusOK}; !slices.Equal(observed, want) {
		t.Fatalf("observed NVIDIA calls = %v, want %v", observed, want)
	}
}

func TestNVIDIAClaimHelpersFailClosed(t *testing.T) {
	if !emptyAttestationWarning(nil) || !emptyAttestationWarning("") || !emptyAttestationWarning([]any{}) {
		t.Fatal("empty warning forms must be accepted")
	}
	if emptyAttestationWarning("warning") || emptyAttestationWarning([]any{"warning"}) || emptyAttestationWarning(map[string]any{}) {
		t.Fatal("non-empty or unknown warning forms must be rejected")
	}
	if err := validateGPULabels(map[string]any{"GPU-0": nil, "GPU-2": nil}, 2); err == nil {
		t.Fatal("expected non-contiguous GPU labels to be rejected")
	}
	if validSubmoduleDigest([]any{"DIGEST", []any{"SHA-256", "00"}}, "token") {
		t.Fatal("expected malformed submodule digest to be rejected")
	}

	now := time.Unix(1_800_000_000, 0)
	claims := jwt.MapClaims{
		"iat": now.Add(-10 * time.Minute).Unix(),
		"nbf": now.Add(-10 * time.Minute).Unix(),
		"exp": now.Add(time.Minute).Unix(),
	}
	if _, err := validateTokenTimes(claims, now); err == nil {
		t.Fatal("expected stale NVIDIA token to be rejected")
	}
}

func validDetachedClaimsForTest(now time.Time, nonce string) jwt.MapClaims {
	claims := jwt.MapClaims{
		"iss":                          nrasIssuer,
		"sub":                          "NVIDIA-GPU-ATTESTATION",
		"iat":                          now.Add(-10 * time.Second).Unix(),
		"nbf":                          now.Add(-10 * time.Second).Unix(),
		"exp":                          now.Add(10 * time.Minute).Unix(),
		"eat_nonce":                    nonce,
		"dbgstat":                      "disabled",
		"measres":                      "success",
		"secboot":                      true,
		"hwmodel":                      "NVIDIA H200 NVL",
		"ueid":                         "gpu-identity-1",
		"x-nvidia-gpu-driver-version":  "driver",
		"x-nvidia-gpu-vbios-version":   "vbios",
		"x-nvidia-attestation-warning": []any{},
	}
	for _, name := range requiredGPUBooleanClaims {
		claims[name] = true
	}
	return claims
}

func signNRASClaimsForTest(t *testing.T, key *ecdsa.PrivateKey, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodES384, claims)
	token.Header["kid"] = "test-key"
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (function roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

// A retry must not wait on an HTTP/2 connection that stopped answering.
func TestPooledClientsCheckTheirHTTP2Connections(t *testing.T) {
	for name, client := range map[string]*http.Client{
		"NVIDIA attestation": NewNVIDIA("", nil).client, "Intel collateral": newCollateralGetter().client,
	} {
		transport, ok := client.Transport.(*http.Transport)
		if !ok || transport.HTTP2 == nil || transport.HTTP2.SendPingTimeout == 0 {
			t.Errorf("the %s client does not check its HTTP/2 connections", name)
		}
	}
}

// The collateral cache at its bounds: every entry of the largest size.
func BenchmarkCollateralCacheRetainedMemory(b *testing.B) {
	for range b.N {
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		getter := newCollateralGetter()
		now := time.Now()
		for index := range maxCollateralEntries {
			body := make([]byte, maxCollateralSize)
			for offset := 0; offset < len(body); offset += 4096 {
				body[offset] = byte(index + 1)
			}
			getter.store(fmt.Sprintf("https://api.trustedservices.intel.com/fixture/%d", index), collateralEntry{body: body, expiresAt: now.Add(collateralStaleFor)}, now)
		}
		runtime.GC()
		runtime.ReadMemStats(&after)
		b.ReportMetric(float64(after.HeapAlloc-before.HeapAlloc), "retained-B")
		b.ReportMetric(float64(len(getter.cache)), "entries")
		runtime.KeepAlive(getter)
		getter.close()
	}
}
