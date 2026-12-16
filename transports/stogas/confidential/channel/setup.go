package channel

import (
	"context"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"math"
	"slices"
	"time"

	verifier "github.com/StogasAI/stogas/go"
	"github.com/maximhq/bifrost/transports/stogas/confidential/attest"
)

// A setup message starts with "STGS", its key exchange and its kind. The key exchange selects
// the complete cryptographic profile, which the linked SDK core owns: 1 is MLKEM1024-P384, and
// 2 adds a second exchange, FrodoKEM-1344 with X448, whose public keys end the hello and whose
// ciphertext and server key end the response prefix. This package admits their sizes.
const (
	setupHeader        = "STGS\x01\x01"
	clientSetupMessage = 1
	// An MLKEM1024-P384 public key or encapsulation: 1,568 bytes of ML-KEM-1024, then an
	// uncompressed P-384 point.
	hybridKEMBytes   = 1568 + 97
	clientSetupBytes = len(setupHeader) + 1 + 32 + hybridKEMBytes
	// The second exchange: a FrodoKEM-1344 public key and an X448 key from the client, and a
	// FrodoKEM-1344 ciphertext and an X448 key in reply.
	x448Bytes        = 56
	secondHelloBytes = 21520 + x448Bytes
	secondReplyBytes = 21696 + x448Bytes
	// The response prefix of key exchange 1: the header, the session ID, the idle time and
	// lifetime, the hybrid encapsulation and the ratchet key, a P-384 and an ML-KEM-1024 key.
	// Key exchange 2's ratchet key adds an X448 key, and its prefix ends with the second
	// exchange's reply.
	serverSetupPrefixBytes = len(setupHeader) + 32 + 4 + 4 + hybridKEMBytes + verifier.ChannelPublicKeyBytes
	MaxServerSetupBytes    = serverSetupPrefixBytes + x448Bytes + secondReplyBytes + 32 + 4 + attest.MaxSessionEvidenceBytes
)

// The key exchanges of a session's setup, by their number in its header.
const (
	KeyExchangeMLKEM1024P384                 = 1
	KeyExchangeMLKEM1024P384FrodoKEM1344X448 = 2
)

// ClientSetupBytes reports whether a request's first six bytes open a session setup, and the
// size of its hello: zero for a key exchange that this release does not have.
func ClientSetupBytes(prefix [6]byte) (int, bool) {
	if string(prefix[:4]) != setupHeader[:4] || prefix[5] != clientSetupMessage {
		return 0, false
	}
	switch prefix[4] {
	case KeyExchangeMLKEM1024P384:
		return clientSetupBytes, true
	case KeyExchangeMLKEM1024P384FrodoKEM1344X448:
		return clientSetupBytes + secondHelloBytes, true
	}
	return 0, true
}

// ServerSetup retains verified immutable boot evidence, not session secrets.
// Aggregate setup memory and deadline admission surround Accept at the listener.
type ServerSetup struct {
	environment     attest.Environment
	boot            attest.BootEvidence
	bootHash        [64]byte
	idleSeconds     uint32
	lifetimeSeconds uint32
	batcher         *attest.Batcher
}

// NewServerSetup takes the idle time after which a session ends, and the lifetime after which
// it admits no request however busy it is, both in whole seconds.
func NewServerSetup(environment attest.Environment, boot attest.BootEvidence, idle, lifetime time.Duration, batcher *attest.Batcher) (*ServerSetup, error) {
	seconds := func(duration time.Duration) bool {
		return duration >= time.Second && duration%time.Second == 0 && duration/time.Second <= math.MaxUint32
	}
	if environment != attest.Production && environment != attest.Staging || batcher == nil || !seconds(idle) || !seconds(lifetime) {
		return nil, errors.New("invalid encrypted session setup configuration")
	}
	// A busy batch must fit the same evidence bound as native certificates.
	if err := boot.CheckSize(); err != nil {
		return nil, err
	}
	boot = attest.BootEvidence{Document: slices.Clone(boot.Document), Inclusion: slices.Clone(boot.Inclusion)}
	return &ServerSetup{environment: environment, boot: boot, bootHash: sha512.Sum512(boot.Document), idleSeconds: uint32(idle / time.Second), lifetimeSeconds: uint32(lifetime / time.Second), batcher: batcher}, nil
}

// Accept creates the exchange locally, then quotes that exact exchange through
// the typed batcher. A caller must publish the returned session before sending
// its response and remove/close it if response publication fails. The client
// verifies evidence and possession confirmation before sending credentials.
func (s *ServerSetup) Accept(ctx context.Context, hello []byte) (*ServerSession, []byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	prepared, err := verifier.PrepareChannelSetup(byte(s.environment), s.idleSeconds, s.lifetimeSeconds, s.bootHash, hello)
	if err != nil {
		return nil, nil, err
	}
	owned := true
	defer func() {
		if owned {
			prepared.Session.Close()
		}
	}()
	leaf, err := attest.E2EESessionLeaf(s.environment, s.bootHash, prepared.Transcript)
	if err != nil {
		return nil, nil, err
	}
	quote, err := s.batcher.Quote(ctx, leaf)
	if err != nil {
		return nil, nil, err
	}
	defer quote.Close()
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	evidence, err := quote.Evidence(s.boot, false)
	if err != nil {
		return nil, nil, err
	}
	response := make([]byte, 0, len(prepared.ResponsePrefix)+4+len(evidence))
	response = append(response, prepared.ResponsePrefix...)
	response = binary.BigEndian.AppendUint32(response, uint32(len(evidence)))
	response = append(response, evidence...)
	owned = false
	// The core accepted the hello, so its header names a key exchange of this release.
	return &ServerSession{core: prepared.Session, id: prepared.ID, keyExchange: hello[4]}, response, nil
}

func (s *ServerSession) ID() [32]byte { return s.id }
