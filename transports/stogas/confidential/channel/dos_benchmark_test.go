package channel

// What a TLS handshake and the setup of an encrypted session cost the gateway, with real
// cryptography. Only the hardware report is synthetic. TestFloodProbe in stogas-http measures what
// floods of them do to others, and the SDK's sessions benchmark what each step of a session costs.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/confidential/attest"
	"github.com/maximhq/bifrost/transports/stogas/confidential/boottest"
	"github.com/maximhq/bifrost/transports/stogas/confidential/channel/channeltest"
	"github.com/maximhq/bifrost/transports/stogas/ingress"
)

func dosCPUSeconds() float64 {
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		panic(err)
	}
	return float64(usage.Utime.Sec+usage.Stime.Sec) + float64(usage.Utime.Usec+usage.Stime.Usec)/1e6
}

type dosWire struct {
	*bytes.Reader
	output  bytes.Buffer
	written int
	capture bool
}

func (w *dosWire) Write(p []byte) (int, error) {
	w.written += len(p)
	if w.capture {
		return w.output.Write(p)
	}
	return len(p), nil
}
func (*dosWire) Close() error                     { return nil }
func (*dosWire) LocalAddr() net.Addr              { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443} }
func (*dosWire) RemoteAddr() net.Addr             { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345} }
func (*dosWire) SetDeadline(time.Time) error      { return nil }
func (*dosWire) SetReadDeadline(time.Time) error  { return nil }
func (*dosWire) SetWriteDeadline(time.Time) error { return nil }

type dosSetup struct {
	e2ee        *ServerSetup
	connections *attest.ConnectionProver
}

func newDoSSetup(t testing.TB) *dosSetup {
	t.Helper()
	reporter := &setupReporter{}
	batcher, err := attest.NewBatcher(reporter, boottest.Shared(t).Keys, func() (func(), bool) { return func() {}, true })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := batcher.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	connections, err := attest.NewConnectionProver(attest.Production, testBoot, batcher)
	if err != nil {
		t.Fatal(err)
	}
	e2ee, err := NewServerSetup(attest.Production, testBoot, time.Minute, batcher, ingress.NewTurns())
	if err != nil {
		t.Fatal(err)
	}
	return &dosSetup{e2ee: e2ee, connections: connections}
}

func BenchmarkAdmission(b *testing.B) {
	// Replaying one genuine ClientHello and abandoning the handshake measures the
	// server's work without charging repeated client key generation. Attested TLS
	// begins with the same handshake, over SecP384r1MLKEM1024.
	for _, profile := range []struct {
		curve tls.CurveID
		ecdsa bool
	}{{tls.X25519, false}, {tls.X25519MLKEM768, false}, {tls.X25519, true}, {tls.X25519MLKEM768, true}, {tls.SecP384r1MLKEM1024, true}} {
		b.Run(fmt.Sprintf("ordinary_tls_abandoned/%s/ecdsa=%t", profile.curve, profile.ecdsa), func(b *testing.B) {
			fixture := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			defer fixture.Close()
			config := fixture.TLS.Clone()
			if fixture.Certificate().PublicKeyAlgorithm != x509.RSA {
				b.Fatal("ordinary TLS baseline expects the httptest RSA certificate")
			}
			if profile.ecdsa {
				key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
				if err != nil {
					b.Fatal(err)
				}
				template := *fixture.Certificate()
				template.SignatureAlgorithm = x509.ECDSAWithSHA256
				template.PublicKey = &key.PublicKey
				template.PublicKeyAlgorithm = x509.ECDSA
				certificate, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
				if err != nil {
					b.Fatal(err)
				}
				config.Certificates = []tls.Certificate{{Certificate: [][]byte{certificate}, PrivateKey: key}}
			}
			config.MinVersion = tls.VersionTLS13
			config.MaxVersion = tls.VersionTLS13
			config.CurvePreferences = []tls.CurveID{profile.curve}
			client := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{profile.curve}}
			capture := &dosWire{Reader: bytes.NewReader(nil), capture: true}
			if err := tls.Client(capture, client).Handshake(); err == nil || capture.output.Len() == 0 {
				b.Fatal("ClientHello capture failed", err)
			}
			hello := slices.Clone(capture.output.Bytes())
			b.ReportAllocs()
			b.ResetTimer()
			cpu := dosCPUSeconds()
			for range b.N {
				wire := &dosWire{Reader: bytes.NewReader(hello)}
				err := tls.Server(wire, config).Handshake()
				if (!errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF)) || wire.written < 500 {
					b.Fatal("expected ordinary TLS server flight followed by EOF", wire.written, err)
				}
			}
			b.ReportMetric((dosCPUSeconds()-cpu)*1e9/float64(b.N), "cpu-ns/op")
			b.ReportMetric(float64(len(hello)), "request-B/op")
		})
	}
	b.Run("tls_proof_software_only", func(b *testing.B) {
		probe := newDoSSetup(b)
		fixture := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
			b.ReportAllocs()
			b.ResetTimer()
			cpu := dosCPUSeconds()
			for range b.N {
				evidence, release, err := probe.connections.Prove(context.Background(), request.TLS)
				if err != nil {
					b.Error(err)
					return
				}
				b.ReportMetric(float64(len(evidence)), "response-B/op")
				release()
			}
			b.ReportMetric((dosCPUSeconds()-cpu)*1e9/float64(b.N), "cpu-ns/op")
		}))
		defer fixture.Close()
		response, err := fixture.Client().Get(fixture.URL)
		if err != nil {
			b.Fatal(err)
		}
		response.Body.Close()
	})
	for _, exchange := range channeltest.KeyExchanges {
		hello := channeltest.NewSetup(exchange).Hello
		b.Run("e2ee_setup_software_only/"+exchange.Name(), func(b *testing.B) {
			probe := newDoSSetup(b)
			b.ReportAllocs()
			b.ResetTimer()
			cpu := dosCPUSeconds()
			for range b.N {
				session, _, err := probe.e2ee.Accept(context.Background(), ingress.Caller{}, reserved, hello)
				if err != nil {
					b.Fatal(err)
				}
				session.Close()
			}
			b.ReportMetric((dosCPUSeconds()-cpu)*1e9/float64(b.N), "cpu-ns/op")
			b.ReportMetric(float64(len(hello)), "request-B/op")
		})
	}
}
