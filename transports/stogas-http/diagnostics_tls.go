package stogashttp

import (
	"crypto/sha512"
	"crypto/tls"
	"errors"
)

const privateDiagnosticsPort = "5187"

// diagnosticsTLSConfig lets in the two private clients of a gateway, both programs of ours: one
// reads its state, the other may also stop it. Their keys come with the released secrets, so a host
// cannot name another.
func (s *Server) diagnosticsTLSConfig() *tls.Config {
	config := s.ordinaryTLSConfig()
	config.MinVersion = tls.VersionTLS13
	// Both clients are our own code, so the one group is the strongest that Go has, with no hybrid
	// of a 256-bit curve beside it.
	config.CurvePreferences = []tls.CurveID{tls.SecP384r1MLKEM1024}
	config.ClientAuth = tls.RequireAnyClientCert
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if key := clientKey(state); key != s.config.DiagnosticsClientKey && key != s.config.DrainClientKey {
			return errors.New("client key is not authorized")
		}
		return nil
	}
	return config
}

// clientKey is the whole identity of a private client, as with a key of SSH or WireGuard. Whoever
// holds the key can write a certificate with any dates and uses, so nothing else in one is read.
func clientKey(state tls.ConnectionState) [sha512.Size]byte {
	return sha512.Sum512(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
}
