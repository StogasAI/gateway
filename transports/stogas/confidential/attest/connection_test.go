package attest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"testing"
	"time"

	verifier "github.com/StogasAI/stogas/go"
	ref "github.com/StogasAI/stogas/go/reference"
)

// The digest of a synthetic boot; this package checks what a proof binds, not hardware.
var testBoot = sha512.Sum512([]byte(`{"boot":"connection"}`))

// testCertificate is what every connection of a test has, as a gateway's have its web certificate.
func testCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"gateway.test"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// connect opens a TLS connection and returns the state of both of its ends.
func connect(t *testing.T, server, client *tls.Config) (gateway, peer tls.ConnectionState) {
	t.Helper()
	near, far := net.Pipe()
	defer near.Close()
	defer far.Close()
	accepted := make(chan tls.ConnectionState, 1)
	go func() {
		conn := tls.Server(far, server)
		if _, err := conn.Write([]byte{1}); err != nil {
			t.Error(err)
		}
		accepted <- conn.ConnectionState()
	}()
	conn := tls.Client(near, client)
	// The client takes the tickets for a later connection with the first byte.
	if _, err := conn.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	return <-accepted, conn.ConnectionState()
}

func exported(t *testing.T, connection tls.ConnectionState) [64]byte {
	t.Helper()
	value, err := connection.ExportKeyingMaterial(verifier.TLSExporterLabel, nil, 64)
	if err != nil {
		t.Fatal(err)
	}
	return [64]byte(value)
}

// The independent reference decides what a client accepts.
func proves(t *testing.T, evidence []byte, environment Environment, boot, exported [64]byte) bool {
	t.Helper()
	parsed, err := ref.ParseSessionEvidence(evidence)
	if err != nil {
		t.Fatal(err)
	}
	leaf := ref.TLSLeaf(byte(environment), boot, exported)
	return parsed.BootSHA512 == boot && ref.VerifyBatchProof(leaf, parsed.Proof, [64]byte(parsed.Report[0x50:0x90])) == nil
}

func TestAProofIsForOneConnectionOfThisBoot(t *testing.T) {
	// The batcher may hold on to one proof for a moment after its client has given it back.
	resources := &testReservations{limit: 2}
	b := newTestBatcher(t, quoteFunc(func(_ context.Context, data [64]byte) ([]byte, error) { return testReport(data), nil }), resources)
	prover, err := NewConnectionProver(Production, testBoot, b)
	if err != nil {
		t.Fatal(err)
	}
	server := &tls.Config{
		Certificates:     []tls.Certificate{testCertificate(t)},
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.MLKEM1024, tls.CurveP384},
	}
	client := func(edit func(*tls.Config)) *tls.Config {
		config := &tls.Config{InsecureSkipVerify: true, ServerName: "gateway.test"}
		if edit != nil {
			edit(config)
		}
		return config
	}
	// What a stranger's connection exports, over the same certificate key.
	_, stranger := connect(t, server, client(nil))
	tickets := tls.NewLRUClientSessionCache(1)
	connections := []struct {
		name    string
		client  *tls.Config
		resumed bool
	}{
		{name: "the default key exchange", client: client(func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.SecP384r1MLKEM1024} })},
		{name: "ML-KEM-1024 alone", client: client(func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.MLKEM1024} })},
		{name: "a curve alone", client: client(func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveP384} })},
		{name: "a first visit", client: client(func(c *tls.Config) { c.ClientSessionCache = tickets })},
		{name: "a resumed connection", client: client(func(c *tls.Config) { c.ClientSessionCache = tickets }), resumed: true},
	}
	seen := map[[64]byte]bool{exported(t, stranger): true}
	for _, connection := range connections {
		gateway, peer := connect(t, server, connection.client)
		if gateway.DidResume != connection.resumed {
			t.Fatalf("%s: resumed is %v", connection.name, gateway.DidResume)
		}
		own := exported(t, peer)
		if seen[own] || own != exported(t, gateway) {
			t.Fatalf("%s: both ends must export the same bytes, which no other connection has", connection.name)
		}
		seen[own] = true
		evidence, release, err := prover.Prove(t.Context(), &gateway)
		if err != nil {
			t.Fatalf("%s: %v", connection.name, err)
		}
		other := testBoot
		other[63] ^= 1
		if !proves(t, evidence, Production, testBoot, own) || proves(t, evidence, Staging, testBoot, own) || proves(t, evidence, Production, other, own) {
			t.Fatalf("%s: the proof is not for this environment's boot alone", connection.name)
		}
		for export := range seen {
			if export != own && proves(t, evidence, Production, testBoot, export) {
				t.Fatalf("%s: the proof is for another connection too", connection.name)
			}
		}
		if resources.used.Load() == 0 {
			t.Fatalf("%s: the evidence is not charged", connection.name)
		}
		release()
	}
	// Each proof has its own copy of what the batch shares.
	gateway, _ := connect(t, server, client(nil))
	first, release, err := prover.Prove(t.Context(), &gateway)
	if err != nil {
		t.Fatal(err)
	}
	release()
	second, release, err := prover.Prove(t.Context(), &gateway)
	if err != nil {
		t.Fatal(err)
	}
	release()
	if &first[0] == &second[0] || bytes.Equal(first, make([]byte, len(first))) {
		t.Fatal("two proofs share their bytes")
	}
	if err := b.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if resources.used.Load() != 0 {
		t.Fatal("the evidence stayed charged")
	}
}

func TestOnlyALiveConnectionOfTLS13GetsAProof(t *testing.T) {
	resources := &testReservations{limit: 1}
	reports := 0
	failure := errors.New("the hardware failed")
	b := newTestBatcher(t, quoteFunc(func(context.Context, [64]byte) ([]byte, error) { reports++; return nil, failure }), resources)
	defer b.Close(context.Background())
	prover, err := NewConnectionProver(Staging, testBoot, b)
	if err != nil {
		t.Fatal(err)
	}
	server := &tls.Config{Certificates: []tls.Certificate{testCertificate(t)}}
	older, _ := connect(t, server, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12})
	for name, connection := range map[string]*tls.ConnectionState{"no TLS": nil, "TLS 1.2": &older, "no handshake": {}} {
		if _, _, err := prover.Prove(t.Context(), connection); !errors.Is(err, ErrConnection) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if reports != 0 || resources.peak.Load() != 0 {
		t.Fatal("a connection that cannot have a proof took work of the hardware or memory")
	}
	gateway, _ := connect(t, server, &tls.Config{InsecureSkipVerify: true})
	if _, _, err := prover.Prove(t.Context(), &gateway); !errors.Is(err, failure) {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := prover.Prove(canceled, &gateway); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if err := b.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if resources.used.Load() != 0 {
		t.Fatal("a failed proof stayed charged")
	}
	for name, make := range map[string]func() (*ConnectionProver, error){
		"no environment": func() (*ConnectionProver, error) { return NewConnectionProver(0, testBoot, b) },
		"no hardware":    func() (*ConnectionProver, error) { return NewConnectionProver(Production, testBoot, nil) },
	} {
		if _, err := make(); err == nil {
			t.Fatalf("%s: made a prover", name)
		}
	}
}
