package attest

import (
	"context"
	"crypto/tls"
	"errors"
)

// ErrConnection refuses a connection that cannot have a proof. Before TLS 1.3, what a connection
// exports does not depend on all of its handshake.
var ErrConnection = errors.New("only a connection of TLS 1.3 can have a proof")

// ConnectionProver proves to clients that their TLS connections end in the gateway's one verified
// boot. Whoever stands between the two has one connection with each, which export different bytes, and
// a stolen certificate key tells nothing about either.
type ConnectionProver struct {
	environment Environment
	bootSHA512  [64]byte
	batcher     *Batcher
}

// NewConnectionProver takes the digest of the boot that the runtime has verified.
func NewConnectionProver(environment Environment, bootSHA512 [64]byte, batcher *Batcher) (*ConnectionProver, error) {
	if environment != Production && environment != Staging || batcher == nil {
		return nil, errors.New("invalid connection prover configuration")
	}
	return &ConnectionProver{environment: environment, bootSHA512: bootSHA512, batcher: batcher}, nil
}

// Prove returns the evidence for one connection of this gateway, whose memory is charged until
// release.
func (p *ConnectionProver) Prove(ctx context.Context, connection *tls.ConnectionState) (evidence []byte, release func(), err error) {
	leaf, err := TLSConnectionLeaf(p.environment, p.bootSHA512, connection)
	if err != nil {
		return nil, nil, err
	}
	quote, err := p.batcher.Quote(ctx, leaf)
	if err != nil {
		return nil, nil, err
	}
	if evidence, err = quote.Evidence(p.bootSHA512); err != nil {
		quote.Close()
		return nil, nil, err
	}
	return evidence, quote.Close, nil
}
