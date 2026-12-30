package identity

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

const maxCertificateChainBytes = 32 * 1024
const maxCertificateChainLength = 16

// CertificateStore holds the installed certificate of each of the boot's TLS keys.
type CertificateStore struct {
	mu                sync.RWMutex
	material          *Material
	verificationRoots *x509.CertPool
	certificates      [len(Kinds)]*tls.Certificate
}
type CertificateState struct {
	ExpiresAt time.Time
	NotBefore time.Time
}

func NewBootCertificateStore(material *Material, roots *x509.CertPool) (*CertificateStore, error) {
	if material == nil || material[P384].Private == nil || material[P256].Private == nil {
		return nil, errors.New("TLS identity keys are required")
	}
	if roots != nil {
		roots = roots.Clone()
	}
	return &CertificateStore{material: material, verificationRoots: roots}, nil
}

// InstallBootChain appraises the complete chain before it replaces the certificate of the same key.
// The TLS keys stay in this guest; renewal does not alter boot/session identity.
func (s *CertificateStore) InstallBootChain(chain []byte, hostname string) error {
	if s == nil || s.material == nil || hostname == "" {
		return errors.New("invalid certificate installation")
	}
	certs, err := parseCertificateChain(chain)
	if err != nil {
		return err
	}
	leaf := certs[0]
	if leaf.IsCA {
		return errors.New("server certificate cannot be a CA")
	}
	spki, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
	if err != nil {
		return err
	}
	digest := sha512.Sum512(spki)
	kind := slices.IndexFunc(s.material[:], func(key TLSKey) bool { return key.SPKISHA512 == digest })
	if kind < 0 {
		return errors.New("certificate must reuse a guest TLS key")
	}
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	if _, err = leaf.Verify(x509.VerifyOptions{DNSName: hostname, Intermediates: intermediates, Roots: s.verificationRoots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return err
	}
	der := make([][]byte, len(certs))
	for i, cert := range certs {
		der[i] = cert.Raw
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.certificates[kind] = &tls.Certificate{Certificate: der, PrivateKey: s.material[kind].Private, Leaf: leaf}
	return nil
}

// State is zero while the key of this kind has no certificate.
func (s *CertificateStore) State(kind Kind) CertificateState {
	if s == nil {
		return CertificateState{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	certificate := s.certificates[kind]
	if certificate == nil {
		return CertificateState{}
	}
	return CertificateState{ExpiresAt: certificate.Leaf.NotAfter, NotBefore: certificate.Leaf.NotBefore}
}

// Certificate is the strongest one that the client can check. A client that can check none gets the
// first, and its own alert then says why. The result is shared and never changes.
func (s *CertificateStore) Certificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if s == nil {
		return nil, errors.New("certificate store is not initialized")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	// The name does not matter to the choice, because the certificates have the same one.
	client := *hello
	client.ServerName = ""
	for _, certificate := range s.certificates {
		if certificate != nil && client.SupportsCertificate(certificate) == nil {
			return certificate, nil
		}
	}
	if first := s.certificates[P384]; first != nil {
		return first, nil
	}
	return nil, errors.New("active TLS certificate is not available")
}

// CreateCSR asks for a certificate of this kind's key for exactly one name.
func (s *CertificateStore) CreateCSR(kind Kind, hostname string) ([]byte, error) {
	if s == nil || s.material == nil || s.material[kind].Private == nil {
		return nil, errors.New("certificate store is not initialized")
	}
	return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: hostname}, DNSNames: []string{hostname}}, s.material[kind].Private)
}

func parseCertificateChain(input []byte) ([]*x509.Certificate, error) {
	if len(input) == 0 {
		return nil, errors.New("certificate chain is required")
	}
	if len(input) > maxCertificateChainBytes {
		return nil, errors.New("certificate chain is too large")
	}
	rest := input
	var certs []*x509.Certificate
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("certificate chain contains unexpected %q PEM block", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate PEM block: %w", err)
		}
		certs = append(certs, cert)
		if len(certs) > maxCertificateChainLength {
			return nil, errors.New("certificate chain contains too many certificates")
		}
		rest = next
	}
	if len(certs) == 0 {
		cert, err := x509.ParseCertificate(input)
		if err != nil {
			return nil, fmt.Errorf("parse certificate chain: %w", err)
		}
		certs = append(certs, cert)
	} else if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("certificate chain contains trailing non-PEM data")
	}
	return certs, nil
}
