// Package keyexchange states which TLS key exchanges the gateway's own connections take.
package keyexchange

import (
	"crypto/tls"
	"errors"
	"slices"
)

var (
	// PostQuantum are every post-quantum hybrid group of TLS 1.3 that Go has. A connection that
	// requires one takes whichever the server selects, so no code names the group of one provider.
	// Go ignores a list's order: it sends its own first choice's key share and the server decides.
	PostQuantum = []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.SecP256r1MLKEM768}

	// Strongest is the hybrid with the largest parameters, and the only one without a 256-bit
	// curve. A server that has several can select a weaker one whenever a client offers it, as AWS
	// and PlanetScale do, so this one has to be the only offer.
	Strongest = []tls.CurveID{tls.SecP384r1MLKEM1024}

	// HybridOrP384 are the groups for a server that may offer no post-quantum hybrid: a hybrid
	// where it has one, and otherwise P-384, never a 256-bit curve alone. A client offers only its
	// listed groups, so a connection has one of these or fails.
	HybridOrP384 = append(slices.Clone(PostQuantum), tls.CurveP384)
)

// RequirePostQuantum returns config, or a new configuration, for TLS 1.3 connections that offer
// only the post-quantum hybrids and fail unless they use one.
func RequirePostQuantum(config *tls.Config) *tls.Config {
	config = RequireTLS13(config, PostQuantum)
	previous := config.VerifyConnection
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if previous != nil {
			if err := previous(state); err != nil {
				return err
			}
		}
		if state.Version != tls.VersionTLS13 || !slices.Contains(PostQuantum, state.CurveID) {
			return errors.New("TLS did not negotiate TLS 1.3 with a post-quantum hybrid key exchange")
		}
		return nil
	}
	return config
}

// RequireHybridOrP384 returns config, or a new configuration, for TLS 1.3 connections that use one
// of HybridOrP384.
func RequireHybridOrP384(config *tls.Config) *tls.Config {
	return RequireTLS13(config, HybridOrP384)
}

// RequireTLS13 returns config, or a new configuration, for TLS 1.3 connections that offer groups, or
// Go's own choice without any.
func RequireTLS13(config *tls.Config, groups []tls.CurveID) *tls.Config {
	if config == nil {
		config = &tls.Config{}
	} else {
		config = config.Clone()
	}
	config.MinVersion, config.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
	config.CurvePreferences = groups
	return config
}
