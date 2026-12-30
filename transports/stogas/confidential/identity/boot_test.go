package identity

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"sync"
	"testing"
	"time"
)

func TestBootCertificateInstallationAndRenewal(t *testing.T) {
	material, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	first, firstDER := selfSignedLeaf(t, material[P384], 1, time.Now().Add(24*time.Hour))
	next, nextDER := selfSignedLeaf(t, material[P384], 2, time.Now().Add(48*time.Hour))
	weaker, weakerDER := selfSignedLeaf(t, material[P256], 3, time.Now().Add(72*time.Hour))
	roots := rootsForCertificate(t, firstDER)
	for _, der := range [][]byte{nextDER, weakerDER} {
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		roots.AddCert(parsed)
	}
	store, err := NewBootCertificateStore(material, roots)
	if err != nil {
		t.Fatal(err)
	}
	// A client that lists P-384 gets its certificate, and only one of TLS 1.2 that lists P-256
	// alone needs the other.
	strong := &tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS13}, SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256, tls.ECDSAWithP384AndSHA384}}
	weak := &tls.ClientHelloInfo{
		SupportedVersions: []uint16{tls.VersionTLS12}, SupportedCurves: []tls.CurveID{tls.CurveP256}, SupportedPoints: []uint8{0},
		CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}, SignatureSchemes: strong.SignatureSchemes,
	}
	shows := func(hello *tls.ClientHelloInfo, der []byte) bool {
		certificate, err := store.Certificate(hello)
		return err == nil && bytes.Equal(certificate.Certificate[0], der)
	}
	if err := store.InstallBootChain(weaker, "gateway.stogas.ai"); err != nil {
		t.Fatal(err)
	}
	if store.State(P384) != (CertificateState{}) || store.State(P256) == (CertificateState{}) {
		t.Fatal("one certificate stands for the other")
	}
	for _, chain := range [][]byte{first, first, next, next} {
		if err := store.InstallBootChain(chain, "gateway.stogas.ai"); err != nil {
			t.Fatal(err)
		}
	}
	if !shows(strong, nextDER) || !shows(weak, weakerDER) || !shows(&tls.ClientHelloInfo{}, nextDER) {
		t.Fatal("a client got a certificate that it cannot check, or a weaker one than it can")
	}
	before := store.State(P384)
	for _, chain := range [][]byte{nil, []byte("invalid"), bytes.Repeat([]byte{'x'}, 32*1024+1)} {
		if err := store.InstallBootChain(chain, "gateway.stogas.ai"); err == nil {
			t.Fatal("invalid chain accepted")
		}
		if store.State(P384) != before {
			t.Fatal("failed renewal changed certificate")
		}
	}
	if err := store.InstallBootChain(next, "wrong.stogas.ai"); err == nil {
		t.Fatal("wrong hostname accepted")
	}
	other, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	wrong, _ := selfSignedLeaf(t, other[P384], 4, time.Now().Add(48*time.Hour))
	if err := store.InstallBootChain(wrong, "gateway.stogas.ai"); err == nil {
		t.Fatal("another guest key accepted")
	}
	var group sync.WaitGroup
	for range 8 {
		group.Go(func() {
			for range 20 {
				if err := store.InstallBootChain(next, "gateway.stogas.ai"); err != nil {
					t.Error(err)
				}
				if !shows(strong, nextDER) {
					t.Error("partial certificate installation")
				}
			}
		})
	}
	group.Wait()
}
