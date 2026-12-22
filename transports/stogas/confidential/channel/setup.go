package channel

import (
	"context"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"math"
	"net/netip"
	"slices"
	"time"

	verifier "github.com/StogasAI/stogas/go"
	"github.com/maximhq/bifrost/transports/stogas/confidential/attest"
)

// A setup message starts with "STGS", its key exchange and its kind. The key exchange selects the
// complete cryptographic profile, which the linked SDK core owns.
const (
	setupMagic         = "STGS"
	clientSetupMessage = 1
)

// The key exchanges of a session, by their number in the header of its setup.
const (
	KeyExchangeMLKEM1024 = 1 + iota
	KeyExchangeMLKEM1024P384
	// KeyExchangeFull adds X448, FrodoKEM-1344 and sntrup1277.
	KeyExchangeFull
)

// ClientSetupBytes reports whether a request's first six bytes open a session setup, and the
// size of its hello: zero for a key exchange that this release does not have.
func ClientSetupBytes(prefix [6]byte) (int, bool) {
	if string(prefix[:4]) != setupMagic || prefix[5] != clientSetupMessage {
		return 0, false
	}
	return verifier.ChannelClientSetupBytes(prefix[4]), true
}

// ServerSetup retains verified immutable boot evidence, not session secrets.
// Aggregate setup memory and deadline admission surround Accept at the listener.
type ServerSetup struct {
	environment attest.Environment
	boot        attest.BootEvidence
	bootHash    [64]byte
	idleSeconds uint32
	batcher     *attest.Batcher
	exchanges   *exchanges
}

// NewServerSetup takes the idle time after which a session ends, in whole seconds.
func NewServerSetup(environment attest.Environment, boot attest.BootEvidence, idle time.Duration, batcher *attest.Batcher) (*ServerSetup, error) {
	if environment != attest.Production && environment != attest.Staging || batcher == nil || idle < time.Second || idle%time.Second != 0 || idle/time.Second > math.MaxUint32 {
		return nil, errors.New("invalid encrypted session setup configuration")
	}
	// A busy batch must fit the same evidence bound as native certificates.
	if err := boot.CheckSize(); err != nil {
		return nil, err
	}
	boot = attest.BootEvidence{Document: slices.Clone(boot.Document), Inclusion: slices.Clone(boot.Inclusion)}
	return &ServerSetup{environment: environment, boot: boot, bootHash: sha512.Sum512(boot.Document), idleSeconds: uint32(idle / time.Second), batcher: batcher, exchanges: newExchanges()}, nil
}

// Accept creates the exchange locally, then quotes that exact exchange through
// the typed batcher. A caller must publish the returned session before sending
// its response and remove/close it if response publication fails. The client
// verifies evidence and possession confirmation before sending credentials.
func (s *ServerSetup) Accept(ctx context.Context, client netip.Addr, hello []byte) (*ServerSession, []byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	var prepared *verifier.ChannelSetup
	var err error
	if waited := s.exchanges.run(ctx, client, func() {
		prepared, err = verifier.PrepareChannelSetup(byte(s.environment), s.idleSeconds, s.bootHash, hello)
	}); waited != nil {
		return nil, nil, waited
	}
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
