package runtime

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	verifier "github.com/StogasAI/stogas/go"
	"github.com/maximhq/bifrost/transports/stogas/confidential/attest"
	"github.com/maximhq/bifrost/transports/stogas/confidential/boottest"
	"github.com/maximhq/bifrost/transports/stogas/confidential/identity"
	"github.com/maximhq/bifrost/transports/stogas/confidential/provision"
)

// maintenanceCertificates installs the certificates of the given kinds and returns both chains.
func maintenanceCertificates(t *testing.T, fixtureNow time.Time, installed ...identity.Kind) (*identity.CertificateStore, [2][]byte) {
	t.Helper()
	material, err := identity.Generate()
	if err != nil {
		t.Fatal(err)
	}
	// Installation uses the real clock; appraisal uses the recorded evidence's
	// clock. The certificate must cover both, regardless of when this test runs.
	start, end := time.Now(), time.Now()
	if fixtureNow.Before(start) {
		start = fixtureNow
	}
	if fixtureNow.After(end) {
		end = fixtureNow
	}
	var chains [2][]byte
	roots := x509.NewCertPool()
	for kind, key := range material {
		template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "api-staging.stogas.ai"}, DNSNames: []string{"api-staging.stogas.ai"}, NotBefore: start.Add(-24 * time.Hour), NotAfter: end.Add(365 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.Private.PublicKey, key.Private)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		roots.AddCert(leaf)
		chains[kind] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	store, err := identity.NewBootCertificateStore(material, roots)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range installed {
		if err := store.InstallBootChain(chains[kind], "api-staging.stogas.ai"); err != nil {
			t.Fatal(err)
		}
	}
	return store, chains
}

func maintenanceCertificate(t *testing.T, fixtureNow time.Time) *identity.CertificateStore {
	store, _ := maintenanceCertificates(t, fixtureNow, identity.P384)
	return store
}

// fixtureSnapshot verifies sample evidence at the evidence clock, as refresh does.
func fixtureSnapshot(t *testing.T, evidence *currentEvidence, delivered []byte) (*verifier.EvidenceSnapshot, evidenceSummary) {
	t.Helper()
	snapshot, err := evidence.verifier.RefreshAt(delivered, evidence.now())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = snapshot.Close() })
	summary, err := summarize(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot, summary
}

// evidenceReasons is readiness apart from the catalog: the samples approve
// catalogs without shipping their bytes, and catalog admission has its own tests.
func evidenceReasons(m *bootMaintenance) []string {
	return slices.DeleteFunc(m.readiness().Reasons, func(reason string) bool { return reason == catalogReason(nil) })
}

func sampleOrigin(t *testing.T, delivered json.RawMessage) (*httptest.Server, *atomic.Value, *atomic.Bool) {
	t.Helper()
	var delivery atomic.Value
	delivery.Store(delivered)
	var blocked atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if blocked.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write(delivery.Load().(json.RawMessage))
	}))
	t.Cleanup(server.Close)
	return server, &delivery, &blocked
}

// An online key change publishes a key manifest that makes a new key active and
// retires the boot's key, then one that omits it. Admission stays open through the
// first while requests read it; the second closes it, so gateways are replaced in between.
func TestMaintenanceKeyChangeKeepsAdmissionUntilTheOldKeyIsOmitted(t *testing.T) {
	fixture := evidenceFixture(t)
	server, delivery, _ := sampleOrigin(t, fixture.Evidence)
	evidence := fixtureEvidence(t, fixture, server.URL)
	m := &bootMaintenance{evidence: evidence, boot: attest.BootEvidence{Document: fixture.Boot.document(t), Inclusion: fixture.Inclusion}, certs: maintenanceCertificate(t, evidence.now())}
	if err := evidence.refresh(t.Context(), m.appraise); err != nil {
		t.Fatal(err)
	}
	if reasons := evidenceReasons(m); len(reasons) != 0 {
		t.Fatal(reasons)
	}
	var closed atomic.Value
	stop := make(chan struct{})
	var group sync.WaitGroup
	for range 4 {
		group.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if reasons := evidenceReasons(m); len(reasons) != 0 {
					closed.Store(reasons)
				}
			}
		})
	}
	initial := evidence.snapshot
	delivery.Store(fixture.Rotated)
	err := evidence.refresh(t.Context(), m.appraise)
	close(stop)
	group.Wait()
	if err != nil || evidence.snapshot == initial {
		t.Fatalf("the new key manifest was not installed: %v", err)
	}
	if reasons := closed.Load(); reasons != nil {
		t.Fatalf("the key change closed admission: %v", reasons)
	}
	delivery.Store(fixture.Pruned)
	if err := evidence.refresh(t.Context(), m.appraise); err == nil || !slices.Equal(evidenceReasons(m), []string{"required evidence is not valid"}) {
		t.Fatalf("omitting the boot's key kept admission open: %v %v", err, m.readiness().Reasons)
	}
}

// Blocked downloads keep admission open until the key manifest expires, close it at
// that instant without network I/O, and the next newer copy reopens it.
func TestMaintenanceEvidenceExpiryClosesAdmissionUntilANewerCopyArrives(t *testing.T) {
	fixture := evidenceFixture(t)
	server, delivery, blocked := sampleOrigin(t, fixture.Expiring.Evidence)
	evidence := fixtureEvidence(t, fixture, server.URL)
	now := time.UnixMilli(fixture.Expiring.Now)
	evidence.now = func() time.Time { return now }
	m := &bootMaintenance{evidence: evidence, boot: attest.BootEvidence{Document: fixture.Boot.document(t), Inclusion: fixture.Inclusion}, certs: maintenanceCertificate(t, now)}
	if err := evidence.refresh(t.Context(), m.appraise); err != nil {
		t.Fatal(err)
	}
	expiry := evidence.summary.expires()
	if m.identity.ValidUntilUnixMS != expiry.UnixMilli() {
		t.Fatal("the sample's AMD collateral expires before its key manifest; make the samples again")
	}
	if reasons := evidenceReasons(m); len(reasons) != 0 {
		t.Fatal(reasons)
	}
	blocked.Store(true)
	now = expiry.Add(-time.Millisecond)
	if err := evidence.refresh(t.Context(), m.appraise); err == nil {
		t.Fatal("a blocked download succeeded")
	}
	if reasons := evidenceReasons(m); len(reasons) != 0 {
		t.Fatalf("blocked downloads closed admission before expiry: %v", reasons)
	}
	now = expiry
	if reasons := evidenceReasons(m); !slices.Equal(reasons, []string{"current evidence has expired"}) {
		t.Fatalf("expiry waited for a network refresh: %v", reasons)
	}

	// A gateway without newer evidence refuses the expired copy outright.
	fresh := fixtureEvidence(t, fixture, server.URL)
	fresh.now = evidence.now
	blocked.Store(false)
	var failure *verifier.VerificationError
	if err := fresh.refresh(t.Context(), fixtureAppraisal(t, fixture)); !errors.As(err, &failure) || failure.Code != "expired_key_authorization" || fresh.snapshot != nil {
		t.Fatalf("an expired copy was accepted: %v", err)
	}

	delivery.Store(fixture.Rotated)
	if err := evidence.refresh(t.Context(), m.appraise); err != nil {
		t.Fatal(err)
	}
	if reasons := evidenceReasons(m); len(reasons) != 0 {
		t.Fatalf("a newer copy did not reopen admission: %v", reasons)
	}
}

func TestMaintenanceLocalExpiryClockPolicyRecoveryAndTerminalDrain(t *testing.T) {
	fixture := evidenceFixture(t)
	evidence := fixtureEvidence(t, fixture)
	snapshot, summary := fixtureSnapshot(t, evidence, fixture.Evidence)
	document := fixture.Boot.document(t)
	m := &bootMaintenance{evidence: evidence, boot: attest.BootEvidence{Document: document, Inclusion: fixture.Inclusion}, certs: maintenanceCertificate(t, evidence.now())}
	if m.readiness().Ready {
		t.Fatal("unappraised node became ready")
	}
	if err := m.appraise(snapshot, summary); err != nil {
		t.Fatal(err)
	}
	// Artifact loading has separate hash/compatibility tests. This isolates admission
	// transitions once an approved catalog is installed.
	m.catalogReady = true
	if !m.readiness().Ready {
		t.Fatal(m.readiness())
	}
	initial := m.identity
	evidence.now = func() time.Time { return time.UnixMilli(initial.ValidUntilUnixMS) }
	if !slices.Contains(m.readiness().Reasons, "required collateral is not valid") {
		t.Fatal("expiry waited for a network refresh")
	}
	evidence.now = func() time.Time { return time.UnixMilli(fixture.Now) }
	evidence.synchronized = func() bool { return false }
	if !slices.Contains(m.readiness().Reasons, "clock is not synchronized") {
		t.Fatal("an unsynchronized clock kept admission open")
	}
	evidence.synchronized = func() bool { return true }
	m.boot.Inclusion = []byte(`{}`)
	if err := m.appraise(snapshot, summary); err == nil || m.readiness().Ready {
		t.Fatal("rejected boot did not close admission")
	}
	m.boot.Inclusion = fixture.Inclusion
	if err := m.appraise(snapshot, summary); err != nil {
		t.Fatal(err)
	}
	m.catalogReady = true
	if !m.readiness().Ready {
		t.Fatal("policy recovery did not reopen admission")
	}
	m.drain()
	if err := m.appraise(snapshot, summary); err != nil {
		t.Fatal(err)
	}
	m.catalogReady = true
	if m.readiness().Ready || !slices.Contains(m.readiness().Reasons, "node is draining") {
		t.Fatal("evidence refresh undid terminal drain")
	}
}

func TestMaintenanceAdmissionReadsRaceSafelyWithAppraisalAndDrain(t *testing.T) {
	fixture := evidenceFixture(t)
	evidence := fixtureEvidence(t, fixture)
	snapshot, summary := fixtureSnapshot(t, evidence, fixture.Evidence)
	document := fixture.Boot.document(t)
	m := &bootMaintenance{evidence: evidence, boot: attest.BootEvidence{Document: document, Inclusion: fixture.Inclusion}, certs: maintenanceCertificate(t, evidence.now())}
	var group sync.WaitGroup
	for range 4 {
		group.Go(func() {
			for range 25 {
				_ = m.readiness()
			}
		})
	}
	group.Go(func() {
		for range 5 {
			if err := m.appraise(snapshot, summary); err != nil {
				t.Error(err)
			}
		}
	})
	group.Go(m.drain)
	group.Wait()
	if m.readiness().Ready {
		t.Fatal("terminal drain was lost")
	}
}

func TestCertificateRenewalRetainsInstalledStateAndRespectsTerminalDrain(t *testing.T) {
	keys := boottest.Shared(t).Keys
	both := []identity.Kind{identity.P384, identity.P256}
	for _, tc := range []struct {
		name               string
		installed, ordered []identity.Kind
		status             string
		notDue, terminal   bool
		done, failed       bool
	}{
		{name: "not due", installed: both, notDue: true, done: true},
		{name: "terminal drain", installed: both, terminal: true, done: true},
		{name: "pending", installed: both, ordered: both, status: "pending"},
		{name: "unavailable", installed: both, ordered: both, status: "unavailable", failed: true},
		{name: "invalid certificate", installed: both, ordered: both, status: "invalid", failed: true},
		{name: "ready certificates", installed: both, ordered: both, status: "ready", done: true},
		// A boot registers with its P-384 certificate and orders the other one here.
		{name: "missing certificate pending", installed: both[:1], ordered: both[1:], status: "pending", notDue: true},
		{name: "missing certificate ready", installed: both[:1], ordered: both[1:], status: "ready", notDue: true, done: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, chains := maintenanceCertificates(t, time.Now(), tc.installed...)
			before := [2]identity.CertificateState{store.State(identity.P384), store.State(identity.P256)}
			now := before[identity.P384].ExpiresAt.Add(-29 * 24 * time.Hour)
			if tc.notDue {
				now = before[identity.P384].NotBefore.Add(time.Hour)
			}
			var ordered []identity.Kind
			node := "amber-anchor-01"
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				kind := identity.P384
				if csr, err := csrOf(r); err != nil {
					t.Error(err)
				} else if csr.PublicKey.(*ecdsa.PublicKey).Curve == elliptic.P256() {
					kind = identity.P256
				}
				ordered = append(ordered, kind)
				if tc.status == "unavailable" {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				response := provision.BootCertificateResponse{Status: tc.status, NodeID: node}
				if tc.status == "ready" {
					response.CertificatePEM = string(chains[kind])
				} else if tc.status == "invalid" {
					response.Status, response.CertificatePEM = "ready", "invalid certificate"
				}
				_ = json.NewEncoder(w).Encode(response)
			}))
			defer server.Close()
			m := &bootMaintenance{
				certs: store, evidence: &currentEvidence{now: func() time.Time { return now }},
				client:   provision.Client{BaseURL: server.URL, AllowInsecureLocal: true},
				hostname: "api-staging.stogas.ai", keys: keys, terminal: tc.terminal,
			}
			m.identity.NodeID = node
			if done := m.renewCertificates(t.Context()); done != tc.done || m.renewalFailed != tc.failed {
				t.Fatalf("renewal done %t and failed %t", done, m.renewalFailed)
			}
			if !slices.Equal(ordered, tc.ordered) || m.terminal != tc.terminal {
				t.Fatalf("ordered %v, want %v", ordered, tc.ordered)
			}
			for _, kind := range identity.Kinds {
				want := before[kind]
				if tc.done && slices.Contains(tc.ordered, kind) {
					want = before[identity.P384] // Both chains have the same dates.
				}
				if store.State(kind) != want {
					t.Fatal("renewal changed the installed certificates unexpectedly")
				}
			}
		})
	}
}

// csrOf reads the certificate request that a boot sends to Control.
func csrOf(r *http.Request) (*x509.CertificateRequest, error) {
	var request struct {
		CSRDER string `json:"csr_der"`
	}
	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		return nil, err
	}
	der, err := base64.RawURLEncoding.DecodeString(request.CSRDER)
	if err != nil {
		return nil, err
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, err
	}
	return csr, csr.CheckSignature()
}

func TestRegistrationAcknowledgementRetriesWithoutChangingLocalAdmission(t *testing.T) {
	fixture := evidenceFixture(t)
	evidence := fixtureEvidence(t, fixture)
	snapshot, summary := fixtureSnapshot(t, evidence, fixture.Evidence)
	document := fixture.Boot.document(t)
	keys := boottest.Shared(t).Keys
	for _, terminal := range []bool{false, true} {
		t.Run(map[bool]string{false: "retry recovers", true: "drain cancels retry"}[terminal], func(t *testing.T) {
			m := &bootMaintenance{evidence: evidence, boot: attest.BootEvidence{Document: document, Inclusion: fixture.Inclusion}, certs: maintenanceCertificate(t, evidence.now()), keys: keys}
			if err := m.appraise(snapshot, summary); err != nil {
				t.Fatal(err)
			}
			m.catalogReady = true
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/fleet/registration/complete" {
					t.Error("unexpected maintenance request")
				}
				if calls.Add(1) == 1 {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]string{"status": "complete", "node_id": m.identity.NodeID})
			}))
			defer server.Close()
			m.client = provision.Client{BaseURL: server.URL, AllowInsecureLocal: true}
			if err := m.completeRegistration(t.Context()); err == nil || !m.readiness().Ready || m.registrationComplete {
				t.Fatal("failed acknowledgement changed admission or completion")
			}
			if terminal {
				m.drain()
			}
			if err := m.completeRegistration(t.Context()); err != nil {
				t.Fatal(err)
			}
			if terminal {
				if calls.Load() != 1 || m.registrationComplete || m.readiness().Ready {
					t.Fatal("draining boot retried completion")
				}
			} else {
				if !m.registrationComplete || !m.readiness().Ready {
					t.Fatal("retry failed to acknowledge while preserving admission")
				}
				if err := m.completeRegistration(t.Context()); err != nil || calls.Load() != 2 {
					t.Fatal("completed registration kept polling Control")
				}
			}
		})
	}
}
