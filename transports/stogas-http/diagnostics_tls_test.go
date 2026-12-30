package stogashttp

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	stogas "github.com/maximhq/bifrost/transports/stogas"
)

// clientCertificate has the kind of key that both private clients have. Its dates are over and it
// names no use, because a gateway reads nothing of it but the key.
func clientCertificate(t *testing.T, key *mldsa.PrivateKey) (tls.Certificate, [sha512.Size]byte) {
	t.Helper()
	if key == nil {
		generated, err := mldsa.GenerateKey(mldsa.MLDSA87())
		if err != nil {
			t.Fatal(err)
		}
		key = generated
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(-time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, sha512.Sum512(leaf.RawSubjectPublicKeyInfo)
}

func TestDiagnosticsTLSRejectsUnauthorizedClientsBeforeHTTP(t *testing.T) {
	observer, observerKey := clientCertificate(t, nil)
	actuator, actuatorKey := clientCertificate(t, nil)
	other, _ := clientCertificate(t, nil)
	renewed, _ := clientCertificate(t, observer.PrivateKey.(*mldsa.PrivateKey))
	server := &Server{config: stogas.Config{DiagnosticsClientKey: observerKey, DrainClientKey: actuatorKey}}
	config := server.diagnosticsTLSConfig()
	fixture := httptest.NewTLSServer(http.NotFoundHandler())
	config.GetCertificate = nil
	config.Certificates = fixture.TLS.Certificates
	roots := x509.NewCertPool()
	roots.AddCert(fixture.Certificate())
	fixture.Close()
	var requests atomic.Int32
	endpoint := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	endpoint.Config.ErrorLog = log.New(io.Discard, "", 0)
	endpoint.TLS = config
	endpoint.StartTLS()
	defer endpoint.Close()
	for _, test := range []struct {
		name        string
		certificate *tls.Certificate
		maxVersion  uint16
		groups      []tls.CurveID
		allowed     bool
	}{
		{name: "missing"},
		{name: "observer", certificate: &observer, allowed: true},
		{name: "actuator", certificate: &actuator, allowed: true},
		{name: "renewed certificate of the same key", certificate: &renewed, allowed: true},
		{name: "other key", certificate: &other},
		{name: "TLS 1.2", certificate: &observer, maxVersion: tls.VersionTLS12},
		{name: "classical TLS 1.3", certificate: &observer, groups: []tls.CurveID{tls.X25519}},
		{name: "classical P-384", certificate: &observer, groups: []tls.CurveID{tls.CurveP384}},
		{name: "hybrid of a 256-bit curve", certificate: &observer, groups: []tls.CurveID{tls.X25519MLKEM768}},
	} {
		t.Run(test.name, func(t *testing.T) {
			clientTLS := &tls.Config{RootCAs: roots, ServerName: "example.com", MaxVersion: test.maxVersion}
			clientTLS.CurvePreferences = test.groups
			if test.certificate != nil {
				clientTLS.Certificates = []tls.Certificate{*test.certificate}
			}
			transport := &http.Transport{TLSClientConfig: clientTLS}
			defer transport.CloseIdleConnections()
			before := requests.Load()
			response, err := (&http.Client{Transport: transport}).Get(endpoint.URL)
			if response != nil {
				response.Body.Close()
			}
			if (err == nil) != test.allowed || (requests.Load() > before) != test.allowed {
				t.Fatalf("allowed=%t HTTP reached=%t error=%v", test.allowed, requests.Load() > before, err)
			}
		})
	}
}

// A gateway whose secrets have not arrived names no key, so nobody gets in.
func TestDiagnosticsRefusesEveryoneWithoutReleasedKeys(t *testing.T) {
	certificate, _ := clientCertificate(t, nil)
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if (&Server{}).diagnosticsTLSConfig().VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}) == nil {
		t.Fatal("a gateway without released keys accepted a client")
	}
}
