package attest

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	verifier "github.com/StogasAI/stogas/go"
	ref "github.com/StogasAI/stogas/go/reference"
)

// The digest of a synthetic boot; this package checks binding and size, not hardware appraisal.
var testBoot = sha512.Sum512([]byte(`{"boot":"native"}`))

func TestNativeIssuerBindsActualTLSKeyAndBoot(t *testing.T) {
	resources := &testReservations{limit: 1}
	b := newTestBatcher(t, quoteFunc(func(_ context.Context, data [64]byte) ([]byte, error) { return testReport(data), nil }), resources)
	defer b.Close(context.Background())
	issuer, err := NewNativeIssuer(Production, "gateway.test", testBoot, b)
	if err != nil {
		t.Fatal(err)
	}
	server, err := ConfigureTLS(&tls.Config{}, func() bool { return true }, issuer)
	if err != nil {
		t.Fatal(err)
	}
	client := testNativeClient()
	client.VerifyPeerCertificate = func(chain [][]byte, _ [][]*x509.Certificate) error {
		if len(chain) != 1 {
			return errors.New("expected a single native certificate")
		}
		certificate, err := x509.ParseCertificate(chain[0])
		if err != nil {
			return err
		}
		for _, wrong := range []time.Duration{-59 * time.Minute, 59 * time.Minute} {
			if clock := time.Now().Add(wrong); clock.Before(certificate.NotBefore) || clock.After(certificate.NotAfter) {
				return fmt.Errorf("a client whose clock is off by %v cannot connect", wrong)
			}
		}
		for _, extension := range certificate.Extensions {
			if !extension.Id.Equal(cmwExtensionOID) {
				continue
			}
			evidence, err := ref.ParseCertificateExtension(extension.Value)
			if err != nil {
				return err
			}
			if evidence.BootSHA512 != testBoot {
				return errors.New("the certificate names another boot")
			}
			leaf := ref.TLSLeaf(byte(Production), testBoot, [32]byte{1}, sha512.Sum512(certificate.RawSubjectPublicKeyInfo))
			return ref.VerifyBatchProof(leaf, evidence.Proof, [64]byte(evidence.Report[0x50:0x90]))
		}
		return errors.New("missing attestation")
	}
	_, clientErr, serverErr := testTLSExchange(server, client, nil)
	if clientErr != nil || serverErr != nil {
		t.Fatal(clientErr, serverErr)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := issuer(ctx, [32]byte{2}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	// Result delivery can finish before the worker releases its shared batch
	// storage. Closing joins that worker before checking physical ownership.
	if err := b.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if resources.used.Load() != 0 || b.Diagnostics().Batches != 1 {
		t.Fatal(resources.used.Load(), b.Diagnostics())
	}
}

// An SDK reads a certificate of at most 24 KiB. A handshake of a full batch carries the longest proof,
// beside the longest DNS name here.
func TestLargestNativeCertificateFitsTheClientsBound(t *testing.T) {
	b := newTestBatcher(t, quoteFunc(func(_ context.Context, data [64]byte) ([]byte, error) { return testReport(data), nil }), &testReservations{limit: 1})
	defer b.Close(context.Background())
	hostname := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	issuer, err := NewNativeIssuer(Production, hostname, testBoot, b)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := issuer(context.Background(), [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	_, proofs, err := verifier.QuoteBatch(make([][64]byte, MaxBatchLeaves))
	if err != nil {
		t.Fatal(err)
	}
	extension, err := verifier.SessionEvidence(make([]byte, snpReportSize), testBoot, new([verifier.QuoteSignatureBytes]byte), proofs[0], true)
	if err != nil {
		t.Fatal(err)
	}
	leaf.ExtraExtensions = []pkix.Extension{{Id: cmwExtensionOID, Value: extension}}
	certificate.Certificate[0], err = x509.CreateCertificate(rand.Reader, leaf, leaf, leaf.PublicKey, certificate.PrivateKey)
	if err != nil || len(certificate.Certificate[0]) > 24*1024 {
		t.Fatalf("the longest proof makes a certificate of %d bytes: %v", len(certificate.Certificate[0]), err)
	}
	// Exercise the actual wire parser too, rather than only comparing constants.
	config, err := ConfigureTLS(&tls.Config{}, func() bool { return true }, func(context.Context, [32]byte) (*tls.Certificate, error) { return certificate, nil })
	if err != nil {
		t.Fatal(err)
	}
	_, clientErr, serverErr := testTLSExchange(config, testNativeClient(), nil)
	if clientErr != nil || serverErr != nil {
		t.Fatal(clientErr, serverErr)
	}
}

func TestNativeTLSStillRequiresCertificatePrivateKeyPossession(t *testing.T) {
	certificate, other := testTLSCertificate(t), testTLSCertificate(t)
	certificate.PrivateKey = other.PrivateKey
	config, err := ConfigureTLS(&tls.Config{}, func() bool { return true }, func(context.Context, [32]byte) (*tls.Certificate, error) { return certificate, nil })
	if err != nil {
		t.Fatal(err)
	}
	_, clientErr, _ := testTLSExchange(config, testNativeClient(), nil)
	if clientErr == nil {
		t.Fatal("accepted incorrect CertificateVerify signer")
	}
}

// BenchmarkNativeTLSSigner measures one handshake's fresh signer: key generation,
// the certificate signature and CertificateVerify, excluding X.509 and the quote.
func BenchmarkNativeTLSSigner(b *testing.B) {
	certificate, transcript := make([]byte, 16*1024), make([]byte, 130)
	for b.Loop() {
		key, err := newTLSSigner()
		if err != nil {
			b.Fatal(err)
		}
		for _, message := range [][]byte{certificate, transcript} {
			if _, err := key.Sign(nil, message, crypto.Hash(0)); err != nil {
				b.Fatal(err)
			}
		}
	}
}
