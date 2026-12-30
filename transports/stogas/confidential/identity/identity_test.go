package identity

import (
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"slices"
	"testing"
	"time"
)

func TestGenerateCreatesDistinctInMemoryKeys(t *testing.T) {
	seen := map[[64]byte]bool{}
	for range 2 {
		material, err := Generate()
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range material {
			if seen[key.SPKISHA512] {
				t.Fatal("tls spki hashes should be unique per kind and generation")
			}
			seen[key.SPKISHA512] = true
		}
	}
}

func TestCertificateStoreCreatesCSRWithExistingTLSKeys(t *testing.T) {
	material, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewBootCertificateStore(material, nil)
	if err != nil {
		t.Fatal(err)
	}

	for _, kind := range Kinds {
		csrDER, err := store.CreateCSR(kind, "gateway.stogas.ai")
		if err != nil {
			t.Fatal(err)
		}
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			t.Fatal(err)
		}
		if err := csr.CheckSignature(); err != nil {
			t.Fatalf("csr signature did not verify: %v", err)
		}
		if sha512.Sum512(csr.RawSubjectPublicKeyInfo) != material[kind].SPKISHA512 {
			t.Fatal("csr did not use existing TLS key")
		}
		if csr.Subject.CommonName != "gateway.stogas.ai" || !slices.Equal(csr.DNSNames, []string{"gateway.stogas.ai"}) {
			t.Fatalf("csr names %q and %q", csr.Subject.CommonName, csr.DNSNames)
		}
	}
}

func TestCertificateStoreRejectsInvalidRenewedCertificatesWithoutChangingState(t *testing.T) {
	material, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tests := []struct {
		dnsNames  []string
		name      string
		notAfter  time.Time
		notBefore time.Time
		roots     bool
		usages    []x509.ExtKeyUsage
	}{
		{
			dnsNames:  []string{"other.stogas.ai"},
			name:      "wrong DNS name",
			notAfter:  now.Add(24 * time.Hour),
			notBefore: now.Add(-time.Hour),
			roots:     true,
			usages:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		},
		{
			dnsNames:  []string{"gateway.stogas.ai"},
			name:      "expired",
			notAfter:  now.Add(-time.Minute),
			notBefore: now.Add(-24 * time.Hour),
			roots:     true,
			usages:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		},
		{
			dnsNames:  []string{"gateway.stogas.ai"},
			name:      "not yet valid",
			notAfter:  now.Add(48 * time.Hour),
			notBefore: now.Add(time.Hour),
			roots:     true,
			usages:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		},
		{
			dnsNames:  []string{"gateway.stogas.ai"},
			name:      "missing server auth",
			notAfter:  now.Add(24 * time.Hour),
			notBefore: now.Add(-time.Hour),
			roots:     true,
			usages:    []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		},
		{
			dnsNames:  []string{"gateway.stogas.ai"},
			name:      "untrusted chain",
			notAfter:  now.Add(24 * time.Hour),
			notBefore: now.Add(-time.Hour),
			roots:     false,
			usages:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		},
	}
	for index, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			chainPEM, leafDER := selfSignedLeafWithValidity(
				t,
				material[P384],
				int64(10+index),
				test.notBefore,
				test.notAfter,
				test.usages,
			)
			var roots *x509.CertPool
			if test.roots {
				roots = rootsForCertificate(t, leafDER)
			} else {
				roots = x509.NewCertPool()
			}
			store, err := NewBootCertificateStore(material, roots)
			if err != nil {
				t.Fatal(err)
			}
			if err := store.InstallBootChain(chainPEM, test.dnsNames[0]); err == nil {
				t.Fatal("expected renewed certificate rejection")
			}
			if _, err := store.Certificate(&tls.ClientHelloInfo{}); err == nil || store.State(P384) != (CertificateState{}) {
				t.Fatal("invalid renewal changed installed state")
			}
		})
	}
}

func selfSignedLeaf(t *testing.T, key TLSKey, serial int64, notAfter time.Time) ([]byte, []byte) {
	return selfSignedLeafWithValidity(
		t,
		key,
		serial,
		time.Now().Add(-time.Hour),
		notAfter,
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	)
}

func selfSignedLeafWithValidity(t *testing.T, key TLSKey, serial int64, notBefore, notAfter time.Time, usages []x509.ExtKeyUsage) ([]byte, []byte) {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "gateway.stogas.ai"},
		DNSNames:              []string{"gateway.stogas.ai"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           usages,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.Private.PublicKey, key.Private)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), der
}

func rootsForCertificate(t *testing.T, der []byte) *x509.CertPool {
	t.Helper()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return roots
}
