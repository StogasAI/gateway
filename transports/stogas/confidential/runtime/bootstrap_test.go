package runtime

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	verifier "github.com/StogasAI/stogas/go"
	ref "github.com/StogasAI/stogas/go/reference"
	"github.com/maximhq/bifrost/transports/stogas/confidential/attest"
	"github.com/maximhq/bifrost/transports/stogas/confidential/identity"
	"github.com/maximhq/bifrost/transports/stogas/confidential/provision"
	secretstore "github.com/maximhq/bifrost/transports/stogas/confidential/secrets"
	"github.com/maximhq/bifrost/transports/stogas/ingress"
	"github.com/maximhq/bifrost/transports/stogas/retry"
)

type bootReporter struct {
	report     []byte
	calls      int
	commitment [64]byte
}

func (r *bootReporter) Quote(_ context.Context, commitment [64]byte) ([]byte, error) {
	r.calls++
	r.commitment = commitment
	return attest.EncodeEnvelope(attest.Envelope{Provider: attest.ProviderSEVGuest, Report: base64.RawURLEncoding.EncodeToString(r.report)})
}

func TestBootPreparationUsesOneQuoteAndAppraisesBeforeRegistration(t *testing.T) {
	fixture := evidenceFixture(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(fixture.Evidence) }))
	defer server.Close()
	material, keys := bootFixtureKeys(t, fixture)
	report, err := base64.RawURLEncoding.DecodeString(fixture.Boot.Report)
	if err != nil {
		t.Fatal(err)
	}
	reporter := &bootReporter{report: report}
	e := fixtureEvidence(t, fixture, server.URL)
	quoted, err := quoteBoot(t.Context(), attest.Staging, material, keys, fixture.Boot.ReportData.RegistrationChallenge, reporter)
	if err != nil {
		t.Fatal(err)
	}
	boot, err := quoted.prepare(t.Context(), e, attest.Staging, material, keys)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := quoted.prepare(t.Context(), e, attest.Staging, material, keys); err != nil {
		t.Fatal(err)
	}
	if reporter.calls != 1 || !bytes.Equal(reporter.commitment[:], report[0x50:0x90]) {
		t.Fatal("boot made extra quotes or changed report binding")
	}
	if !bytes.Equal(boot.document, fixture.Boot.document(t)) || boot.identity.NodeID == "" {
		t.Fatal("prepared boot differs from verified hardware fixture")
	}
	other, err := quoteBoot(t.Context(), attest.Staging, material, keys, strings.Repeat("33", 32), reporter)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.prepare(t.Context(), e, attest.Staging, material, keys); err == nil {
		t.Fatal("old report passed a fresh challenge")
	}
	reporter.report = bytes.Clone(report)
	reporter.report[0x90] ^= 1
	other, err = quoteBoot(t.Context(), attest.Staging, material, keys, fixture.Boot.ReportData.RegistrationChallenge, reporter)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.prepare(t.Context(), e, attest.Staging, material, keys); err == nil {
		t.Fatal("unapproved measurement reached registration")
	}
}

func TestControlReadyCannotReplaceVerificationOfTheLoggedBoot(t *testing.T) {
	fixture := evidenceFixture(t)
	e := fixtureEvidence(t, fixture)
	snapshot, err := e.verifier.RefreshAt(fixture.Evidence, e.now())
	if err != nil {
		t.Fatal(err)
	}
	defer snapshot.Close()
	document := fixture.Boot.document(t)
	checked, err := snapshot.VerifyLoggedBootAt(fixture.Archive, e.now())
	if err != nil {
		t.Fatal(err)
	}
	boot := &preparedBoot{document: document, identity: checked}
	material, keys := bootFixtureKeys(t, fixture)
	roots, chains := bootFixtureCertificates(t, material)
	_, otherChains := bootFixtureCertificates(t, material)
	certs, err := identity.NewBootCertificateStore(material, roots)
	if err != nil {
		t.Fatal(err)
	}
	secrets := secretstore.NewStore()
	sealed := json.RawMessage(`{"sealed":true}`)
	for _, response := range []*provision.RegistrationResponse{
		{Status: "pending", NodeID: checked.NodeID},
		{Status: "ready", NodeID: "other", Secrets: sealed},
		{Status: "ready", NodeID: checked.NodeID, Archive: []byte(`{}`), Secrets: sealed},
		// Another CA's certificate for the key, and a payload that the boot's key does not open.
		{Status: "ready", NodeID: checked.NodeID, Archive: fixture.Archive, CertificatePEM: otherChains[identity.P384], Secrets: sealed},
		{Status: "ready", NodeID: checked.NodeID, Archive: fixture.Archive, CertificatePEM: chains[identity.P384], Secrets: sealed},
	} {
		if _, err := installBootCompletion(boot, response, snapshot, e.now(), keys, certs, secrets, "api-staging.stogas.ai"); err == nil {
			t.Fatal("Control ready bypassed guest completion checks")
		}
		if secrets.Ready() {
			t.Fatal("failed completion installed secrets")
		}
	}
	// An unappraised boot keeps the node that Control names; its logged boot must agree.
	unappraised := &preparedBoot{document: document, identity: verifier.BootIdentity{NodeID: "other", BootSHA512: checked.BootSHA512}}
	response := &provision.RegistrationResponse{Status: "ready", NodeID: "other", Archive: fixture.Archive, CertificatePEM: chains[identity.P384], Secrets: sealed}
	if _, err := installBootCompletion(unappraised, response, snapshot, e.now(), keys, certs, secrets, "api-staging.stogas.ai"); err == nil || secrets.Ready() {
		t.Fatal("Control named the node of an unappraised boot")
	}
}

// This uses a real SNP report and logged evidence. Only Control's delivery and
// the test CA are local; no verifier success path is mocked. Without collateral
// for its platform, the boot registers unappraised and serves only after the
// revision that adds the collateral verifies its logged boot.
func TestBootRuntimeRetainsIdentityAcrossPolicyRejectionAndPendingRegistration(t *testing.T) {
	fixture := evidenceFixture(t)
	for _, test := range []struct {
		name string
		// Origins serve before until Control first answers a registration.
		before, after json.RawMessage
	}{
		{"appraised boot", fixture.Evidence, fixture.Evidence},
		{"boot without platform collateral", fixture.WithoutCollateral, fixture.CollateralAdded},
	} {
		t.Run(test.name, func(t *testing.T) {
			material, keys := bootFixtureKeys(t, fixture)
			report, err := base64.RawURLEncoding.DecodeString(fixture.Boot.Report)
			if err != nil {
				t.Fatal(err)
			}
			reporter := &bootReporter{report: report}
			digest := sha512.Sum512(fixture.Boot.document(t))
			roots, chains := bootFixtureCertificates(t, material)
			settings := map[string]string{"DATABASE_SCHEMA": "public", "INFERENCE_TOKEN_KEY": "public keys"}
			plain, err := json.Marshal(map[string]string{"API_KEY_PEPPER": "pepper", "BYOK_ENCRYPTION_SECRET": "key", "CHUTES_API_KEY": "cpk", "DATABASE_URL": "postgres://"})
			if err != nil {
				t.Fatal(err)
			}
			// The SDK's independent Go client seals as whoever keeps the secrets does.
			encapsulated, ciphertext := ref.SealBootSecrets(mustBase64(t, fixture.Boot.ReportData.ProvisioningPublicKey), digest, plain, ref.SystemRandom)
			sealed, err := json.Marshal(map[string]string{"schema": "stogas.boot-provisioning.v1", "boot_sha512": hex.EncodeToString(digest[:]), "encapsulated_key": base64.RawURLEncoding.EncodeToString(encapsulated), "ciphertext": base64.RawURLEncoding.EncodeToString(ciphertext)})
			if err != nil {
				t.Fatal(err)
			}
			nodeID := ref.SNPNodeID([32]byte(report[0x140:0x160]))
			var calls atomic.Int32
			var first []byte
			control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/fleet/registration/challenge":
					_ = json.NewEncoder(w).Encode(provision.RegistrationChallenge{Challenge: fixture.Boot.ReportData.RegistrationChallenge, ExpiresAt: time.Now().Add(time.Hour)})
				case "/api/fleet/registration/complete":
					_ = json.NewEncoder(w).Encode(map[string]string{"status": "complete", "node_id": nodeID})
				case "/api/fleet/registration/certificate":
					csr, err := csrOf(r)
					if err != nil {
						t.Error(err)
						return
					}
					kind := identity.P384
					if sha512.Sum512(csr.RawSubjectPublicKeyInfo) == material[identity.P256].SPKISHA512 {
						kind = identity.P256
					}
					w.Header().Set("Retry-After", "3600")
					_ = json.NewEncoder(w).Encode(provision.BootCertificateResponse{Status: "ready", NodeID: nodeID, CertificatePEM: chains[kind]})
				case "/api/fleet/registration":
					body, _ := io.ReadAll(r.Body)
					count := calls.Add(1)
					if count == 1 {
						first = bytes.Clone(body)
						w.WriteHeader(http.StatusForbidden)
						_, _ = w.Write([]byte(`{"error":"not_approved"}`))
						return
					}
					if !bytes.Equal(first, body) {
						t.Error("registration changed its exact boot or CSR after policy rejection or pending reply")
					}
					if count == 2 {
						w.Header().Set("Retry-After", "1")
						_ = json.NewEncoder(w).Encode(provision.RegistrationResponse{Status: "pending", NodeID: nodeID})
						return
					}
					_ = json.NewEncoder(w).Encode(provision.RegistrationResponse{Status: "ready", NodeID: nodeID, Archive: fixture.Archive, CertificatePEM: chains[identity.P384], Region: provision.RegionUSVA, Settings: settings, Secrets: sealed})
				default:
					t.Error("unexpected Control maintenance request", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer control.Close()
			evidenceServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/evidence/latest.json" {
					if calls.Load() == 0 {
						_, _ = w.Write(test.before)
					} else {
						_, _ = w.Write(test.after)
					}
					return
				}
				http.NotFound(w, r) // Catalog unavailable: remain registered but locally unready.
			}))
			defer evidenceServer.Close()
			evidence := fixtureEvidence(t, fixture, evidenceServer.URL)
			reserve := func() (func(), bool) { return func() {}, true }
			// A boot that cannot register retries until its context ends.
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			runtime, err := startBoot(ctx, stogas.ConfidentialConfig{Environment: "staging", ControlURL: control.URL, ControlAllowHTTP: true, InstanceID: "00000000-0000-4000-8000-000000000001"}, Resources{Quote: reserve, Session: reserve, Turns: ingress.NewTurns()}, evidence, material, keys, reporter, roots)
			if err != nil {
				t.Fatal(err)
			}
			defer runtime.Close()
			if calls.Load() != 3 || reporter.calls != 1 || runtime.NodeID() != nodeID {
				t.Fatal("boot repeated hardware work or changed identity")
			}
			if !runtime.Secrets.Ready() || runtime.Sessions == nil || runtime.Connections == nil || runtime.Proofs == nil {
				t.Fatal("incomplete boot runtime")
			}
			for name, want := range map[string]string{"DATABASE_SCHEMA": "public", "API_KEY_PEPPER": "pepper"} {
				if value, ok := runtime.Secrets.Get(name); !ok || string(value.Value) != want {
					t.Fatalf("%s is %q", name, value.Value)
				}
			}
			if runtime.Readiness().Ready {
				t.Fatal("catalog delivery failure opened admission")
			}
			for runtime.Certs.State(identity.P256) == (identity.CertificateState{}) {
				if !retry.Wait(ctx, time.Millisecond) {
					t.Fatal("boot did not order its second certificate at once")
				}
			}
			if _, err := keys.OpenProvisioning(digest, sealed); err == nil {
				t.Fatal("provisioning decryption key retained")
			}
			if runtime.Diagnostics() == nil || runtime.Diagnostics().Region != provision.RegionUSVA {
				t.Fatal("missing provisioned region in maintenance diagnostics")
			}
			runtime.Close()
			runtime.Close()
			if runtime.Secrets.Ready() || runtime.Readiness().Ready {
				t.Fatal("closed runtime retained serving state")
			}
			content := make(verifier.ContentDigest, 64)
			if _, err := keys.SignReceipt(digest, content, content, nil, []byte(`{}`)); !errors.Is(err, verifier.ErrClosed) {
				t.Fatal("receipt signer retained after close")
			}
		})
	}
}

// bootFixtureKeys rebuilds the seeded keys committed by the real hardware report.
func bootFixtureKeys(t *testing.T, fixture bootEvidenceFixture) (*identity.Material, *verifier.NodeKeys) {
	t.Helper()
	material := new(identity.Material)
	for kind, curve := range [...]elliptic.Curve{identity.P384: elliptic.P384(), identity.P256: elliptic.P256()} {
		scalar := make([]byte, curve.Params().BitSize/8)
		scalar[len(scalar)-1] = 1
		private, err := ecdsa.ParseRawPrivateKey(curve, scalar)
		if err != nil {
			t.Fatal(err)
		}
		spki, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		material[kind] = identity.TLSKey{Private: private, SPKISHA512: sha512.Sum512(spki)}
	}
	seeds := bytes.Repeat([]byte{42}, ref.SecretBytes)
	for i := range 32 {
		seeds = append(seeds, byte(i))
	}
	keys, err := verifier.GenerateNodeKeys(bytes.NewReader(seeds))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.Close)
	challenge := [32]byte(mustHex(t, fixture.Boot.ReportData.RegistrationChallenge))
	data, err := keys.ReportData(byte(attest.Staging), tlsKeyDigests(material), challenge)
	if err != nil || !bytes.Equal(data[:], mustBase64(t, fixture.Boot.Report)[0x50:0x90]) {
		t.Fatal("test keys differ from hardware report", err)
	}
	return material, keys
}

func mustBase64(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func mustHex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

// bootFixtureCertificates returns a certificate for each of the boot's TLS keys, by its kind.
func bootFixtureCertificates(t *testing.T, material *identity.Material) (*x509.CertPool, [2]string) {
	t.Helper()
	roots, chains := x509.NewCertPool(), [2]string{}
	for kind, key := range material {
		template := &x509.Certificate{SerialNumber: big.NewInt(5), Subject: pkix.Name{CommonName: "api-staging.stogas.ai"}, DNSNames: []string{"api-staging.stogas.ai"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.Private.PublicKey, key.Private)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		roots.AddCert(leaf)
		chains[kind] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	return roots, chains
}
