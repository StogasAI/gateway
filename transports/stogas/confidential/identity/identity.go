package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"fmt"
)

// Kind names one of the boot's Web PKI TLS keys. A client gets the certificate of the first kind
// that it can check, and only one that lists no P-384 gets the other, as Envoy by default: a client
// of TLS 1.2 refuses a certificate on a curve that it does not list. Its key exchange then rests on
// a 256-bit curve as well, so the weaker certificate takes nothing from it.
type Kind int

const (
	P384 Kind = iota
	P256
)

// Kinds holds every kind, the strongest first.
var Kinds = [...]Kind{P384, P256}

// Material holds the boot's Web PKI TLS keys by kind. The boot quote commits each one's SPKI
// digest; the boot's signing and provisioning keys stay in the verifier.
type Material [len(Kinds)]TLSKey

type TLSKey struct {
	Private    *ecdsa.PrivateKey
	SPKISHA512 [64]byte
}

func Generate() (*Material, error) {
	material := new(Material)
	for kind, curve := range [len(Kinds)]elliptic.Curve{P384: elliptic.P384(), P256: elliptic.P256()} {
		private, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate tls key: %w", err)
		}
		spki, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("marshal tls spki: %w", err)
		}
		material[kind] = TLSKey{Private: private, SPKISHA512: sha512.Sum512(spki)}
	}
	return material, nil
}
