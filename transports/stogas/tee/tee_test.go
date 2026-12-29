package tee

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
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
	if root, err := loadIntelRoot(); err != nil || root.Subject.CommonName != "Intel SGX Root CA" {
		t.Fatalf("load Intel root: root=%v err=%v", root, err)
	}
}

func TestCollateralCacheIsBoundedAndPrunesExpiredEntries(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	getter := &collateralGetter{cache: make(map[string]collateralEntry)}
	getter.cache["expired"] = collateralEntry{expiresAt: now}
	for index := range maxCollateralEntries {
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
		ctx:   context.Background(),
		cache: make(map[string]collateralEntry),
		check: acceptCollateral,
	}
	_, body, err := getter.get(
		context.Background(),
		"https://api.trustedservices.intel.com/tdx/certification/v4/pckcrl?ca=platform",
	)
	if err != nil || string(body) != "collateral" || calls.Load() != 2 {
		t.Fatalf("collateral body=%q calls=%d error=%v", body, calls.Load(), err)
	}
}

// While Intel cannot be read, or answers with something that does not verify, verification goes
// on with the copy that Intel signed, for a day.
func TestCollateralServesItsCachedCopyWhileIntelCannotBeRead(t *testing.T) {
	const address = "https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity"
	var calls, failures atomic.Int32
	var down, damaged, older atomic.Bool
	getter := &collateralGetter{
		client: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			calls.Add(1)
			if down.Load() {
				return nil, errors.New("connection refused")
			}
			body := "collateral"
			switch {
			case damaged.Load():
				body = "<html>maintenance</html>"
			case older.Load():
				body = "older collateral"
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(bytes.NewReader([]byte(body))),
			}, nil
		})},
		ctx:   context.Background(),
		cache: make(map[string]collateralEntry),
		observe: func(_ int, _ time.Duration, err error) {
			if err != nil {
				failures.Add(1)
			}
		},
		check: func(_ string, _ http.Header, body []byte, now time.Time) (collateralDates, error) {
			switch string(body) {
			case "collateral":
				return collateralDates{issued: now, nextUpdate: now.Add(30 * 24 * time.Hour)}, nil
			case "older collateral":
				return collateralDates{issued: now.Add(-24 * time.Hour), nextUpdate: now.Add(29 * 24 * time.Hour)}, nil
			}
			return collateralDates{}, errors.New("not Intel collateral")
		},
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
	if wait := time.Until(getter.cache[address].refreshAt); wait > collateralRefreshAfter || wait < collateralRefreshAfter/2-time.Second {
		t.Fatalf("refresh in %s, want 1 to 2 hours", wait)
	}
	// Due for a refresh that returns a document that Intel issued earlier: the newer copy stays,
	// and the read counts as good.
	older.Store(true)
	age(collateralRefreshAfter)
	if body, err := read(); err != nil || body != "collateral" || getter.stale(time.Now()) || failures.Load() != 0 {
		t.Fatalf("read of an older document: %q, %v, stale %t, %d failed calls", body, err, getter.stale(time.Now()), failures.Load())
	}
	older.Store(false)
	// Due for a refresh that returns a damaged page: the verified copy serves and is reported.
	damaged.Store(true)
	age(collateralRefreshAfter)
	if body, err := read(); err != nil || body != "collateral" || !getter.stale(time.Now()) {
		t.Fatalf("read of a damaged answer: %q, %v, stale %t", body, err, getter.stale(time.Now()))
	}
	// Intel answered 200, but the answer does not verify, so the alert counts a failed call.
	if failures.Load() != 1 {
		t.Fatalf("a damaged answer counted as %d failed calls, want 1", failures.Load())
	}
	// Due again while Intel is down: the copy serves, and the next use does not ask again at once.
	damaged.Store(false)
	down.Store(true)
	age(collateralRetryAfter)
	if body, err := read(); err != nil || body != "collateral" {
		t.Fatalf("read while Intel is down: %q, %v", body, err)
	}
	failed := calls.Load()
	if body, err := read(); err != nil || body != "collateral" || calls.Load() != failed {
		t.Fatalf("next read while Intel is down: %q, %v, %d more calls", body, err, calls.Load()-failed)
	}
	// The copy stays reported for as long as no read succeeds, past the wait for the next try.
	age(collateralRetryAfter / 4)
	if !getter.stale(time.Now()) {
		t.Fatal("the cached copy in use was not reported")
	}
	// A read that succeeds clears it.
	down.Store(false)
	age(collateralRetryAfter)
	if body, err := read(); err != nil || body != "collateral" || getter.stale(time.Now()) {
		t.Fatalf("read after Intel recovered: %q, %v, stale %t", body, err, getter.stale(time.Now()))
	}
	// After a day without a successful read the copy is not used.
	down.Store(true)
	age(collateralStaleFor)
	if _, err := read(); err == nil {
		t.Fatal("collateral served more than a day after its last read")
	}
}

// A real quote passes with the documents that Intel signed for its platform. It fails once a byte of
// it is not the one that the platform signed, and cannot be checked without Intel's own current
// documents. The quote is a Chutes instance's of December 18, 2026, and the documents are what Intel
// served for its platform a week later.
func TestVerifyChecksARealQuote(t *testing.T) {
	encoded, err := os.ReadFile("testdata/tdx-verification.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		ReadAt    time.Time `json:"read_at"`
		Quote     []byte    `json:"quote"`
		Documents map[string]struct {
			Header map[string]string `json:"header"`
			Body   []byte            `json:"body"`
		} `json:"documents"`
	}
	if err := json.Unmarshal(encoded, &fixture); err != nil {
		t.Fatal(err)
	}
	unchanged := func(_ string, body []byte) []byte { return body }
	// with runs use at a time, with a verifier that reads the documents as change leaves them.
	with := func(at time.Time, change func(address string, body []byte) []byte, use func(verify func(quote []byte) error)) {
		synctest.Test(t, func(t *testing.T) {
			time.Sleep(time.Until(at))
			verifier, err := NewTDX(nil)
			if err != nil {
				t.Fatal(err)
			}
			defer verifier.Close()
			verifier.collateral.client.Transport = roundTripFunc(func(request *http.Request) (*http.Response, error) {
				document, recorded := fixture.Documents[request.URL.String()]
				body := change(request.URL.String(), slices.Clone(document.Body))
				if !recorded || body == nil {
					return nil, errors.New("connection refused")
				}
				header := make(http.Header)
				for name, value := range document.Header {
					header.Set(name, value)
				}
				return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(bytes.NewReader(body))}, nil
			})
			use(func(raw []byte) error {
				quote, err := ParseQuote(raw)
				if err != nil {
					return err
				}
				return verifier.Verify(t.Context(), quote, time.Now())
			})
		})
	}
	with(fixture.ReadAt, unchanged, func(verify func([]byte) error) {
		if err := verify(fixture.Quote); err != nil {
			t.Fatalf("the recorded quote: %v", err)
		}
		// The header, the TD's report and the key that signed them, then the enclave's report on that
		// key with its signature, then the platform's certificate.
		const signedEnd, enclaveEnd, certificateStart = 764, 1218, 1400
		for offset := 0; offset < enclaveEnd; offset += 11 {
			if offset >= signedEnd && offset < signedEnd+6 {
				continue // The type and the size of what follows, which the parser checks.
			}
			changed := slices.Clone(fixture.Quote)
			changed[offset] ^= 0x01
			if err := verify(changed); !errors.Is(err, ErrTDX) {
				t.Errorf("a quote with another byte %d: %v", offset, err)
			}
		}
		changed := slices.Clone(fixture.Quote)
		changed[certificateStart] ^= 0x01
		if err := verify(changed); !errors.Is(err, ErrTDX) {
			t.Errorf("a quote with another certificate: %v", err)
		}
	})
	isLevels := func(address string) bool { return strings.Contains(address, "/tcb?") }
	outdated := func(body []byte) []byte { return bytes.ReplaceAll(body, []byte("UpToDate"), []byte("OutOfDate")) }
	for name, test := range map[string]struct {
		at     time.Time
		change func(address string, body []byte) []byte
		want   error
	}{
		// Someone between Intel and the gateway can add fields to a document, but not sign them.
		"an unsigned copy of the levels beside the signed one": {fixture.ReadAt, func(address string, body []byte) []byte {
			if !isLevels(address) {
				return body
			}
			var document struct {
				Levels json.RawMessage `json:"tcbInfo"`
			}
			if err := json.Unmarshal(body, &document); err != nil {
				t.Fatal(err)
			}
			return fmt.Appendf(nil, `%s,"TCBINFO":%s}`, bytes.TrimSuffix(bytes.TrimSpace(body), []byte("}")), outdated(document.Levels))
		}, nil},
		"levels that Intel did not sign": {fixture.ReadAt, func(address string, body []byte) []byte {
			if isLevels(address) {
				return outdated(body)
			}
			return body
		}, ErrCollateral},
		"documents past their next update": {fixture.ReadAt.Add(31 * 24 * time.Hour), unchanged, ErrCollateral},
		"no answer from Intel":             {fixture.ReadAt, func(string, []byte) []byte { return nil }, ErrCollateral},
	} {
		with(test.at, test.change, func(verify func([]byte) error) {
			if err := verify(fixture.Quote); !errors.Is(err, test.want) {
				t.Errorf("%s: %v, want %v", name, err, test.want)
			}
		})
	}
}

func acceptCollateral(_ string, _ http.Header, _ []byte, now time.Time) (collateralDates, error) {
	return collateralDates{issued: now, nextUpdate: now.Add(30 * 24 * time.Hour)}, nil
}

// Intel's collateral is kept only when Intel's signature from the pinned root covers it and its
// next update is still ahead.
func TestCheckCollateralVerifiesIntelsSignatures(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	rootKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signingKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	certificate := func(serial int64, name string, key *ecdsa.PrivateKey, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) *x509.Certificate {
		template := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		}
		if parent == nil {
			parent, parentKey = template, key
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		parsed, _ := x509.ParseCertificate(der)
		return parsed
	}
	root := certificate(1, "Intel SGX Root CA", rootKey, nil, nil)
	signer := certificate(2, "Intel SGX TCB Signing", signingKey, root, rootKey)
	stranger := certificate(3, "Intel SGX TCB Signing", otherKey, nil, nil)
	chain := func(certificates ...*x509.Certificate) http.Header {
		var encoded []byte
		for _, item := range certificates {
			encoded = append(encoded, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: item.Raw})...)
		}
		header := make(http.Header)
		header.Set("Tcb-Info-Issuer-Chain", url.QueryEscape(string(encoded)))
		return header
	}
	document := func(nextUpdate time.Time, key *ecdsa.PrivateKey) []byte {
		info := fmt.Sprintf(`{"id":"TDX","version":3,"issueDate":%q,"nextUpdate":%q}`, now.Format(time.RFC3339), nextUpdate.Format(time.RFC3339))
		digest := sha256.Sum256([]byte(info))
		r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		signature := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
		return []byte(fmt.Sprintf(`{"tcbInfo":%s,"signature":%q}`, info, hex.EncodeToString(signature)))
	}
	const tcb = "https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=00806F050000"
	nextUpdate := now.Add(30 * 24 * time.Hour)
	if got, err := checkCollateral(tcb, chain(signer, root), document(nextUpdate, signingKey), root, now); err != nil ||
		!got.nextUpdate.Equal(nextUpdate) || !got.issued.Equal(now) {
		t.Fatalf("signed collateral: dates %v, %v", got, err)
	}
	for name, test := range map[string]struct {
		header http.Header
		body   []byte
	}{
		"a body that someone changed": {chain(signer, root), bytes.Replace(document(nextUpdate, signingKey), []byte(`"version":3`), []byte(`"version":4`), 1)},
		"a signer outside the root":   {chain(stranger), document(nextUpdate, otherKey)},
		"no issuer chain":             {make(http.Header), document(nextUpdate, signingKey)},
		"a page that is not JSON":     {chain(signer, root), []byte("<html>maintenance</html>")},
		"a past next update":          {chain(signer, root), document(now.Add(-time.Minute), signingKey)},
	} {
		if _, err := checkCollateral(tcb, test.header, test.body, root, now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	list := func(key *ecdsa.PrivateKey, issuer *x509.Certificate, nextUpdate time.Time) []byte {
		der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number: big.NewInt(1), ThisUpdate: now.Add(-time.Hour), NextUpdate: nextUpdate,
		}, issuer, key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	const rootList = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der"
	if _, err := checkCollateral(rootList, nil, list(rootKey, root, nextUpdate), root, now); err != nil {
		t.Fatalf("root revocation list: %v", err)
	}
	if _, err := checkCollateral(rootList, nil, list(otherKey, stranger, nextUpdate), root, now); err == nil {
		t.Fatal("a revocation list from another key was accepted")
	}
	if _, err := checkCollateral(rootList, nil, list(rootKey, root, now.Add(-time.Minute)), root, now); err == nil {
		t.Fatal("a revocation list past its next update was accepted")
	}
	if _, err := checkCollateral("https://api.trustedservices.intel.com/other", nil, nil, root, now); err == nil {
		t.Fatal("an unknown document was accepted")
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
		if request.URL.Path != "/v4/attest/gpu" || payload.Nonce != nonce || payload.Architecture != "HOPPER" ||
			payload.ClaimsVersion != "2.0" || len(payload.Evidence) != 1 {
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
	}, nil)
	defer verifier.Close()
	verifier.origin = server.URL
	verifier.now = func() time.Time { return now }
	verifier.keys["test-key"] = &privateKey.PublicKey
	verifier.keysUntil = now.Add(time.Hour)
	verify := func() error {
		checkedAt, validUntil, err := verifier.Verify(
			context.Background(),
			[]map[string]any{{"arch": "HOPPER", "evidence": "gpu-evidence", "certificate": "gpu-certificate"}},
			nonce,
			1,
			[]string{"h200"},
		)
		if err == nil && (!validUntil.Equal(detachedExpiry.Add(-nrasExpiryMargin)) || !checkedAt.Equal(now)) {
			t.Errorf("NVIDIA result checked at %s and serving until %s, want %s and %s",
				checkedAt, validUntil, now, detachedExpiry.Add(-nrasExpiryMargin))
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

// NVSwitch evidence goes to NVIDIA's switch verifier, and every switch's token must hold the
// switch claims, the nonce and the switch model that the verifier takes.
func TestNVIDIARemoteSwitchClaims(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	nonce := hex.EncodeToString(bytes.Repeat([]byte{0x5a}, sha256.Size))
	privateKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	switchClaims := func(identity string, changes ...any) jwt.MapClaims {
		claims := jwt.MapClaims{
			"iss":                          nrasIssuer,
			"iat":                          now.Add(-10 * time.Second).Unix(),
			"nbf":                          now.Add(-10 * time.Second).Unix(),
			"exp":                          now.Add(10 * time.Minute).Unix(),
			"eat_nonce":                    nonce,
			"dbgstat":                      "disabled",
			"measres":                      "success",
			"secboot":                      true,
			"hwmodel":                      "LS_10",
			"ueid":                         identity,
			"x-nvidia-switch-bios-version": "96.10.73.00.01",
			"x-nvidia-attestation-warning": nil,
		}
		for _, name := range requiredSwitchBooleanClaims {
			claims[name] = true
		}
		for index := 0; index+1 < len(changes); index += 2 {
			claims[changes[index].(string)] = changes[index+1]
		}
		return claims
	}
	answer := func(detached map[string]jwt.MapClaims) []byte {
		tokens := make(map[string]string, len(detached))
		submods := make(map[string]any, len(detached))
		for label, claims := range detached {
			token := signNRASClaimsForTest(t, privateKey, claims)
			digest := sha256.Sum256([]byte(token))
			tokens[label] = token
			submods[label] = []any{"DIGEST", []any{"SHA-256", hex.EncodeToString(digest[:])}}
		}
		overall := signNRASClaimsForTest(t, privateKey, jwt.MapClaims{
			"iss":                         nrasIssuer,
			"sub":                         "NVIDIA-PLATFORM-ATTESTATION",
			"iat":                         now.Add(-10 * time.Second).Unix(),
			"nbf":                         now.Add(-10 * time.Second).Unix(),
			"exp":                         now.Add(10 * time.Minute).Unix(),
			"eat_nonce":                   nonce,
			"x-nvidia-ver":                "2.0",
			"x-nvidia-overall-att-result": true,
			"submods":                     submods,
		})
		envelope, err := json.Marshal([]any{[]string{"JWT", overall}, tokens})
		if err != nil {
			t.Fatal(err)
		}
		return envelope
	}

	var answerMu sync.Mutex
	var body []byte
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		var payload struct {
			Nonce         string              `json:"nonce"`
			Architecture  string              `json:"arch"`
			ClaimsVersion string              `json:"claims_version"`
			Evidence      []map[string]string `json:"evidence_list"`
		}
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Errorf("decode NRAS request: %v", err)
		}
		if request.URL.Path != "/v4/attest/switch" || payload.Nonce != nonce || payload.Architecture != "LS10" ||
			payload.ClaimsVersion != "2.0" || len(payload.Evidence) != 2 ||
			payload.Evidence[1]["evidence"] != "switch-evidence-1" || len(payload.Evidence[1]) != 2 {
			t.Errorf("unexpected NRAS request to %s: %#v", request.URL.Path, payload)
		}
		answerMu.Lock()
		defer answerMu.Unlock()
		response.Header().Set("Content-Type", "application/json")
		_, _ = response.Write(body)
	}))
	defer server.Close()
	verifier := NewNVIDIA("", nil, nil)
	defer verifier.Close()
	verifier.origin = server.URL
	verifier.now = func() time.Time { return now }
	verifier.keys["test-key"] = &privateKey.PublicKey
	verifier.keysUntil = now.Add(time.Hour)
	evidence := []map[string]any{
		{"evidence": "switch-evidence-0", "certificate": "switch-certificate"},
		{"evidence": "switch-evidence-1", "certificate": "switch-certificate", "position": 1},
	}
	verify := func(detached map[string]jwt.MapClaims) error {
		answerMu.Lock()
		body = answer(detached)
		answerMu.Unlock()
		_, validUntil, err := verifier.VerifySwitches(context.Background(), evidence, nonce, 2)
		if err == nil && !validUntil.Equal(now.Add(10*time.Minute-nrasExpiryMargin)) {
			t.Errorf("NVSwitch result serves until %s", validUntil)
		}
		return err
	}
	if err := verify(map[string]jwt.MapClaims{"SWITCH-0": switchClaims("switch-1"), "SWITCH-1": switchClaims("switch-2")}); err != nil {
		t.Fatalf("verify NVSwitch claims: %v", err)
	}
	for name, detached := range map[string]map[string]jwt.MapClaims{
		"unknown model": {"SWITCH-0": switchClaims("switch-1", "hwmodel", "LS_20"), "SWITCH-1": switchClaims("switch-2")},
		"false claim": {
			"SWITCH-0": switchClaims("switch-1", "x-nvidia-switch-bios-rim-signature-verified", false),
			"SWITCH-1": switchClaims("switch-2"),
		},
		"debug mode":       {"SWITCH-0": switchClaims("switch-1", "dbgstat", "enabled"), "SWITCH-1": switchClaims("switch-2")},
		"no BIOS version":  {"SWITCH-0": switchClaims("switch-1", "x-nvidia-switch-bios-version", ""), "SWITCH-1": switchClaims("switch-2")},
		"other nonce":      {"SWITCH-0": switchClaims("switch-1", "eat_nonce", strings.Repeat("00", sha256.Size)), "SWITCH-1": switchClaims("switch-2")},
		"same switch":      {"SWITCH-0": switchClaims("switch-1"), "SWITCH-1": switchClaims("switch-1")},
		"GPU labels":       {"GPU-0": switchClaims("switch-1"), "GPU-1": switchClaims("switch-2")},
		"one switch short": {"SWITCH-0": switchClaims("switch-1")},
	} {
		if err := verify(detached); !errors.Is(err, ErrGPU) {
			t.Errorf("%s: %v, want %v", name, err, ErrGPU)
		}
	}
	// A host passes through all of its switches, so evidence of fewer, or of none, is refused
	// before NVIDIA is asked.
	for _, count := range []int{1, 0} {
		if _, _, err := verifier.VerifySwitches(context.Background(), evidence[:count], nonce, 2); !errors.Is(err, ErrGPU) {
			t.Errorf("%d of 2 switches: %v", count, err)
		}
	}
	if _, _, err := verifier.VerifySwitches(context.Background(), nil, nonce, 0); !errors.Is(err, ErrGPU) {
		t.Errorf("no switches to check: %v", err)
	}
}

// NVIDIA's signing keys are read once an hour, and at once for a token whose key the cached keys
// lack, because each of NVIDIA's servers signs with its own: two new ones within a minute once made
// healthy GPUs look refused. A key that cannot be read again keeps checking tokens for a day, and
// while NVIDIA cannot be read, the keys are read at most once a minute.
func TestNVIDIASigningKeys(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	privateKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk := func(kid string) map[string]any {
		encoded, _ := privateKey.PublicKey.Bytes()
		return map[string]any{"kty": "EC", "crv": "P-384", "kid": kid,
			"x": base64.RawURLEncoding.EncodeToString(encoded[1:49]), "y": base64.RawURLEncoding.EncodeToString(encoded[49:])}
	}
	var reads atomic.Int32
	var down, unusable atomic.Bool
	listed := []string{"listed"}
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		reads.Add(1)
		// A key of a type that the gateway does not use stands beside the one it does.
		other := map[string]any{"kty": "RSA", "kid": "other", "n": "AQAB", "e": "AQAB"}
		switch {
		case down.Load():
			response.WriteHeader(http.StatusServiceUnavailable)
		case unusable.Load():
			_ = json.NewEncoder(response).Encode(map[string]any{"keys": []any{other}})
		default:
			keys := []any{other}
			for _, kid := range listed {
				keys = append(keys, jwk(kid))
			}
			_ = json.NewEncoder(response).Encode(map[string]any{"keys": keys})
		}
	}))
	defer server.Close()
	var keyReads, failedKeyReads atomic.Int32
	verifier := NewNVIDIA("", nil, func(_ int, _ time.Duration, err error) {
		keyReads.Add(1)
		if err != nil {
			failedKeyReads.Add(1)
		}
	})
	defer verifier.Close()
	verifier.jwksEndpoint = server.URL
	clock := now
	verifier.now = func() time.Time { return clock }
	if _, err := verifier.key(context.Background(), "listed"); err != nil || reads.Load() != 1 {
		t.Fatalf("first read: %v, %d reads", err, reads.Load())
	}
	if keyReads.Load() != 1 || verifier.KeysStale() {
		t.Fatalf("observed %d key reads, want 1; stale %t", keyReads.Load(), verifier.KeysStale())
	}
	// Two of NVIDIA's servers start within the same second. The first token of each reads the keys
	// again, and later ones do not.
	for index, kid := range []string{"started", "started-next"} {
		listed = append(listed, kid)
		for range 2 {
			if _, err := verifier.key(context.Background(), kid); err != nil || reads.Load() != int32(index+2) {
				t.Fatalf("key of a new server: %v, %d reads", err, reads.Load())
			}
		}
	}
	// A token whose key NVIDIA does not list yet is no verdict on the GPUs, and it passes as soon
	// as NVIDIA lists the key.
	token := jwt.NewWithClaims(jwt.SigningMethodES384, jwt.MapClaims{
		"iss": nrasIssuer, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	})
	token.Header["kid"] = "unlisted"
	signed, err := token.SignedString(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.parseToken(context.Background(), signed, clock); !errors.Is(err, ErrNVIDIAUnavailable) || errors.Is(err, ErrGPU) {
		t.Fatalf("token with a key that NVIDIA does not list: %v", err)
	}
	listed = append(listed, "unlisted")
	if _, err := verifier.parseToken(context.Background(), signed, clock); err != nil {
		t.Fatalf("token with a key that NVIDIA listed since: %v", err)
	}
	// Past the hour, NVIDIA answers 200 with no key that the gateway can use: the read counts as
	// failed for the alert, and the listed key still checks tokens.
	unusable.Store(true)
	clock = clock.Add(nrasKeyTTL)
	if _, err := verifier.key(context.Background(), "listed"); err != nil || failedKeyReads.Load() != 1 || !verifier.KeysStale() {
		t.Fatalf("listed key after an unusable answer: %v, %d failed reads, stale %t", err, failedKeyReads.Load(), verifier.KeysStale())
	}
	// NVIDIA cannot be read: the listed key checks tokens for a day, and a token does not wait for
	// another read within a minute of the last one.
	unusable.Store(false)
	down.Store(true)
	failed := reads.Load()
	if _, err := verifier.key(context.Background(), "listed"); err != nil || reads.Load() != failed {
		t.Fatalf("listed key within a minute of a failed read: %v, %d more reads", err, reads.Load()-failed)
	}
	clock = clock.Add(nrasFailedKeyReadWait)
	if _, err := verifier.key(context.Background(), "listed"); err != nil || reads.Load() == failed {
		t.Fatalf("listed key a minute after a failed read: %v, %d more reads", err, reads.Load()-failed)
	}
	failed = reads.Load()
	if _, err := verifier.key(context.Background(), "new"); !errors.Is(err, ErrNVIDIAUnavailable) || reads.Load() != failed {
		t.Fatalf("unknown key within a minute of a failed read: %v, %d more reads", err, reads.Load()-failed)
	}
	clock = clock.Add(nrasKeyStaleFor)
	if _, err := verifier.key(context.Background(), "listed"); !errors.Is(err, ErrNVIDIAUnavailable) {
		t.Fatalf("listed key a day after the last read: %v", err)
	}
	// Once NVIDIA answers again, a key that it no longer lists checks nothing.
	down.Store(false)
	listed = []string{"new"}
	clock = clock.Add(nrasFailedKeyReadWait)
	if _, err := verifier.key(context.Background(), "new"); err != nil || verifier.KeysStale() {
		t.Fatalf("listed key after the outage: %v, stale %t", err, verifier.KeysStale())
	}
	if _, err := verifier.key(context.Background(), "listed"); !errors.Is(err, ErrNVIDIAUnavailable) {
		t.Fatalf("key that NVIDIA no longer lists: %v", err)
	}
}

// NVIDIA signs its tokens during the call, so a slow call does not make them look early, and a
// verifier that cannot be reached is not a verdict on the GPUs.
func TestNVIDIAChecksTokenTimesAfterTheCall(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	claims := jwt.MapClaims{"iat": float64(now.Unix()), "nbf": float64(now.Unix()), "exp": float64(now.Add(time.Hour).Unix())}
	if validUntil, err := validateTokenTimes(claims, now.Add(-nrasClockLeeway)); err != nil ||
		!validUntil.Equal(now.Add(time.Hour-nrasExpiryMargin)) {
		t.Fatalf("token signed within the leeway: %s, %v", validUntil, err)
	}
	if _, err := validateTokenTimes(claims, now.Add(-nrasClockLeeway-time.Second)); err == nil {
		t.Fatal("a token signed after the call ended was accepted")
	}
	if _, err := validateTokenTimes(claims, now.Add(time.Hour-nrasExpiryMargin)); err == nil {
		t.Fatal("a token within the expiry margin was accepted")
	}
	for status, want := range map[int]error{
		http.StatusBadRequest:         ErrGPU,
		http.StatusTooManyRequests:    ErrNVIDIAUnavailable,
		http.StatusServiceUnavailable: ErrNVIDIAUnavailable,
	} {
		server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
			response.WriteHeader(status)
		}))
		verifier := NewNVIDIA("", nil, nil)
		verifier.origin = server.URL
		_, _, err := verifier.Verify(
			context.Background(),
			[]map[string]any{{"arch": "HOPPER", "evidence": "gpu-evidence", "certificate": "gpu-certificate"}},
			strings.Repeat("5a", sha256.Size), 1, []string{"h200"},
		)
		if !errors.Is(err, want) {
			t.Errorf("status %d: %v, want %v", status, err, want)
		}
		verifier.Close()
		server.Close()
	}
}

func TestNVIDIAClaimHelpersFailClosed(t *testing.T) {
	if !emptyAttestationWarning(nil) || !emptyAttestationWarning("") || !emptyAttestationWarning([]any{}) {
		t.Fatal("empty warning forms must be accepted")
	}
	if emptyAttestationWarning("warning") || emptyAttestationWarning([]any{"warning"}) || emptyAttestationWarning(map[string]any{}) {
		t.Fatal("non-empty or unknown warning forms must be rejected")
	}
	if err := validateLabels(map[string]any{"GPU-0": nil, "GPU-2": nil}, nrasGPU, 2); err == nil {
		t.Fatal("expected non-contiguous GPU labels to be rejected")
	}
	if err := validateLabels(map[string]any{"GPU-0": nil, "GPU-1": nil}, nrasSwitch, 2); err == nil {
		t.Fatal("expected GPU labels in a switch answer to be rejected")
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

// validDetachedClaimsForTest are the claims of NVIDIA's version 2.0 GPU token, which names no
// subject: the overall token's GPU label for its digest says what it attests.
func validDetachedClaimsForTest(now time.Time, nonce string) jwt.MapClaims {
	claims := jwt.MapClaims{
		"iss":                          nrasIssuer,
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
		"NVIDIA attestation": NewNVIDIA("", nil, nil).client, "Intel collateral": newCollateralGetter().client,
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
