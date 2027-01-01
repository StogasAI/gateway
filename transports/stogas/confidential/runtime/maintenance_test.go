package runtime

import (
	"context"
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
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	verifier "github.com/StogasAI/stogas/go"
	"github.com/maximhq/bifrost/transports/stogas/confidential/attest"
	"github.com/maximhq/bifrost/transports/stogas/confidential/boottest"
	"github.com/maximhq/bifrost/transports/stogas/confidential/channel"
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
	m := &bootMaintenance{evidence: evidence, archive: fixture.Archive, certs: maintenanceCertificate(t, evidence.now())}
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
	m := &bootMaintenance{evidence: evidence, archive: fixture.Archive, certs: maintenanceCertificate(t, now)}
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

func TestMaintenanceLocalExpiryClockPolicyRecoveryAndDrain(t *testing.T) {
	fixture := evidenceFixture(t)
	evidence := fixtureEvidence(t, fixture)
	snapshot, summary := fixtureSnapshot(t, evidence, fixture.Evidence)
	m := &bootMaintenance{evidence: evidence, archive: fixture.Archive, certs: maintenanceCertificate(t, evidence.now())}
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
	m.archive = []byte(`{}`)
	if err := m.appraise(snapshot, summary); err == nil || m.readiness().Ready {
		t.Fatal("rejected boot did not close admission")
	}
	m.archive = fixture.Archive
	if err := m.appraise(snapshot, summary); err != nil {
		t.Fatal(err)
	}
	m.catalogReady = true
	if !m.readiness().Ready {
		t.Fatal("policy recovery did not reopen admission")
	}
	m.drain()
	if !m.readiness().Ready {
		t.Fatal("a drain closed the gateway to the connections that it has")
	}
}

func TestMaintenanceAdmissionReadsRaceSafelyWithAppraisalAndDrain(t *testing.T) {
	fixture := evidenceFixture(t)
	evidence := fixtureEvidence(t, fixture)
	snapshot, summary := fixtureSnapshot(t, evidence, fixture.Evidence)
	m := &bootMaintenance{evidence: evidence, archive: fixture.Archive, certs: maintenanceCertificate(t, evidence.now())}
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
	if !m.terminal {
		t.Fatal("the drain was lost")
	}
}

// certificateControl answers the questions of a boot for the certificates of its two keys.
type certificateControl func(kind identity.Kind) (status int, retryAfter time.Duration, answer provision.BootCertificateResponse)

func (control certificateControl) RoundTrip(r *http.Request) (*http.Response, error) {
	recorder := httptest.NewRecorder()
	if r.URL.Path != "/api/fleet/registration/certificate" {
		recorder.WriteHeader(http.StatusServiceUnavailable)
		return recorder.Result(), nil
	}
	csr, err := csrOf(r)
	if err != nil {
		return nil, err
	}
	kind := identity.P384
	if csr.PublicKey.(*ecdsa.PublicKey).Curve == elliptic.P256() {
		kind = identity.P256
	}
	status, retryAfter, answer := control(kind)
	if retryAfter > 0 {
		recorder.Header().Set("Retry-After", strconv.Itoa(int(retryAfter/time.Second)))
	}
	recorder.WriteHeader(status)
	if err := json.NewEncoder(recorder).Encode(answer); err != nil {
		return nil, err
	}
	return recorder.Result(), nil
}

// certificateMaintenance returns a boot that holds the certificates of these kinds, and both chains.
func certificateMaintenance(t *testing.T, control certificateControl, installed ...identity.Kind) (*bootMaintenance, [2][]byte) {
	t.Helper()
	store, chains := maintenanceCertificates(t, time.Now(), installed...)
	m := &bootMaintenance{
		certs: store, evidence: &currentEvidence{now: time.Now}, hostname: "api-staging.stogas.ai", keys: boottest.Shared(t).Keys,
		client: provision.Client{BaseURL: "https://control.test", HTTPClient: &http.Client{Transport: control}},
	}
	m.identity.NodeID = "amber-anchor-01"
	return m, chains
}

func TestCertificateRenewalInstallsWhatControlAnswersAndKeepsTheRest(t *testing.T) {
	both := []identity.Kind{identity.P384, identity.P256}
	for _, tc := range []struct {
		name      string
		installed []identity.Kind
		status    [2]string // for each kind
		terminal  bool
		want      []identity.Kind
		wait      time.Duration
		failed    bool
	}{
		{name: "terminal drain", installed: both, terminal: true, want: both},
		{name: "current certificates", installed: both, status: [2]string{"ready", "ready"}, want: both, wait: time.Hour},
		// A boot registers with its P-384 certificate and orders the other one here.
		{name: "missing certificate pending", installed: both[:1], status: [2]string{"ready", "pending"}, want: both[:1], wait: 5 * time.Second},
		{name: "missing certificate ready", installed: both[:1], status: [2]string{"ready", "ready"}, want: both, wait: time.Hour},
		{name: "both pending", installed: both, status: [2]string{"pending", "pending"}, want: both, wait: 5 * time.Second},
		{name: "one unavailable", installed: both[:1], status: [2]string{"unavailable", "ready"}, want: both, failed: true},
		{name: "one invalid", installed: both, status: [2]string{"ready", "invalid"}, want: both, failed: true},
		{name: "one without a delay", installed: both, status: [2]string{"ready", "no delay"}, want: both, failed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var asked []identity.Kind
			var chains [2][]byte
			m, issued := certificateMaintenance(t, func(kind identity.Kind) (int, time.Duration, provision.BootCertificateResponse) {
				asked = append(asked, kind)
				answer := provision.BootCertificateResponse{Status: "ready", NodeID: "amber-anchor-01", CertificatePEM: string(chains[kind])}
				switch tc.status[kind] {
				case "pending":
					return http.StatusAccepted, 5 * time.Second, provision.BootCertificateResponse{Status: "pending", NodeID: answer.NodeID}
				case "unavailable":
					return http.StatusServiceUnavailable, 0, provision.BootCertificateResponse{}
				case "invalid":
					answer.CertificatePEM = "invalid certificate"
				case "no delay":
					return http.StatusOK, 0, answer
				}
				return http.StatusOK, time.Hour, answer
			}, tc.installed...)
			chains, m.terminal = issued, tc.terminal
			if wait := m.renewCertificates(t.Context()); wait != tc.wait || m.renewalFailingSince.IsZero() == tc.failed {
				t.Fatalf("waits %s and fails since %s", wait, m.renewalFailingSince)
			}
			if want := map[bool][]identity.Kind{false: both}[tc.terminal]; !slices.Equal(asked, want) || m.terminal != tc.terminal {
				t.Fatalf("asked for %v, want %v", asked, want)
			}
			for _, kind := range identity.Kinds {
				if installed := m.certs.State(kind) != (identity.CertificateState{}); installed != slices.Contains(tc.want, kind) {
					t.Fatalf("certificate %d is installed: %t", kind, installed)
				}
			}
		})
	}
}

// A boot asks again when Control says and never before. It asks at growing intervals while an order
// runs or Control does not answer, and reports a failure that lasts an hour.
func TestCertificateRenewalFollowsControlsTimes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const hour = time.Hour
		type step struct {
			p384, p256 time.Duration // what Control asks to wait for; zero when it does not answer
			next       time.Duration // the boot's wait until its next question
		}
		steps := []step{
			{hour, 5 * time.Second, 5 * time.Second},  // the order of the second certificate starts
			{hour, 5 * time.Second, 10 * time.Second}, // and the authority needs some time
			{hour - 15*time.Second, hour, hour - 15*time.Second},
			{8 * hour, 8 * hour, 8 * hour},
			{5 * time.Second, 8 * hour, 5 * time.Second}, // the authority asks for a new one
			{0, 8 * hour, 10 * time.Second},
			{8 * hour, 8 * hour, 8 * hour},
			{0, 0, 5 * time.Second},
			{0, 0, 10 * time.Second},
			{0, 0, 20 * time.Second},
			{0, 0, 40 * time.Second},
			{0, 0, 80 * time.Second},
			{0, 0, 2 * time.Minute},
			{0, 0, 2 * time.Minute},
			{24 * hour, 8 * hour, 8 * hour},
		}
		var asked []time.Time // the first question of each step
		var chains [2][]byte
		ctx, cancel := context.WithCancel(t.Context())
		m, issued := certificateMaintenance(t, func(kind identity.Kind) (int, time.Duration, provision.BootCertificateResponse) {
			if kind == identity.P384 {
				asked = append(asked, time.Now())
			}
			var wait time.Duration
			if len(asked) > len(steps) {
				cancel()
			} else {
				now := steps[len(asked)-1]
				wait = [2]time.Duration{now.p384, now.p256}[kind]
			}
			if wait == 0 {
				return http.StatusServiceUnavailable, 0, provision.BootCertificateResponse{}
			}
			return http.StatusOK, wait, provision.BootCertificateResponse{Status: "ready", NodeID: "amber-anchor-01", CertificatePEM: string(chains[kind])}
		}, identity.P384)
		chains = issued
		r := &Runtime{Sessions: &channel.Store{}, maintenance: m, done: make(chan struct{})}
		r.run(ctx)
		for i, step := range steps {
			// Up to a tenth more, so that the boots of a fleet do not ask together.
			if gap := asked[i+1].Sub(asked[i]); gap < step.next || gap > step.next*11/10 {
				t.Errorf("question %d came %s after the one before, want %s", i+2, gap, step.next)
			}
		}
	})
}

func TestCertificateRenewalReportsAFailureOfAnHour(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		available := false
		var chains [2][]byte
		m, issued := certificateMaintenance(t, func(kind identity.Kind) (int, time.Duration, provision.BootCertificateResponse) {
			if !available {
				return http.StatusServiceUnavailable, 0, provision.BootCertificateResponse{}
			}
			return http.StatusOK, time.Hour, provision.BootCertificateResponse{Status: "ready", NodeID: "amber-anchor-01", CertificatePEM: string(chains[kind])}
		}, identity.P384, identity.P256)
		chains = issued
		failed := func() bool {
			m.renewCertificates(t.Context())
			return (&Runtime{maintenance: m, batcher: &attest.Batcher{}, Sessions: &channel.Store{}}).Diagnostics().CertificateRenewalFailed
		}
		if failed() {
			t.Fatal("one unanswered question is not yet a failed renewal")
		}
		time.Sleep(time.Hour - time.Second)
		if failed() {
			t.Fatal("reported a Control that was away for less than an hour")
		}
		time.Sleep(time.Second)
		if !failed() {
			t.Fatal("did not report an hour without an answer")
		}
		if available = true; failed() {
			t.Fatal("still reports a renewal that succeeded")
		}
		if available = false; failed() {
			t.Fatal("the next failure inherited the time of the last one")
		}
	})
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
	keys := boottest.Shared(t).Keys
	for _, terminal := range []bool{false, true} {
		t.Run(map[bool]string{false: "retry recovers", true: "drain cancels retry"}[terminal], func(t *testing.T) {
			m := &bootMaintenance{evidence: evidence, archive: fixture.Archive, certs: maintenanceCertificate(t, evidence.now()), keys: keys}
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
				if calls.Load() != 1 || m.registrationComplete {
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
