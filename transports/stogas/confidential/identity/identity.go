package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"fmt"
	"io"
)

// Material is the boot's Web PKI TLS key. Its SPKI digest is committed by the
// boot quote; the boot's signing and provisioning keys stay in the verifier.
type Material struct {
	TLSPrivateKey *ecdsa.PrivateKey
	TLSSPKISHA512 [64]byte
}

func Generate(reader io.Reader) (*Material, error) {
	if reader == nil {
		reader = rand.Reader
	}
	tlsKey, err := ecdsa.GenerateKey(elliptic.P384(), reader)
	if err != nil {
		return nil, fmt.Errorf("generate tls key: %w", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&tlsKey.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("marshal tls spki: %w", err)
	}
	return &Material{TLSPrivateKey: tlsKey, TLSSPKISHA512: sha512.Sum512(spki)}, nil
}
