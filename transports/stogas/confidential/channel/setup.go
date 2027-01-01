package channel

import (
	"context"
	"errors"
	"math"
	"time"

	verifier "github.com/StogasAI/stogas/go"
	"github.com/maximhq/bifrost/transports/stogas/confidential/attest"
	"github.com/maximhq/bifrost/transports/stogas/ingress"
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
	KeyExchangeMLKEM1024X448SNTRUP1277
)

// ClientSetupBytes reports whether a request's first six bytes open a session setup, and the
// size of its hello: zero for a key exchange that this release does not have.
func ClientSetupBytes(prefix [6]byte) (int, bool) {
	if string(prefix[:4]) != setupMagic || prefix[5] != clientSetupMessage {
		return 0, false
	}
	return verifier.ChannelClientSetupBytes(prefix[4]), true
}

// ServerSetup answers the setups of the gateway's one verified boot. It retains no session secrets.
// Aggregate setup memory and deadline admission surround Accept at the listener.
type ServerSetup struct {
	environment attest.Environment
	bootSHA512  [64]byte
	idleSeconds uint32
	batcher     *attest.Batcher
	turns       *ingress.Turns
}

// NewServerSetup takes the digest of the boot that the runtime has verified, and the idle time after
// which a session ends, in whole seconds.
func NewServerSetup(environment attest.Environment, bootSHA512 [64]byte, idle time.Duration, batcher *attest.Batcher, turns *ingress.Turns) (*ServerSetup, error) {
	if environment != attest.Production && environment != attest.Staging || batcher == nil || turns == nil || idle < time.Second || idle%time.Second != 0 || idle/time.Second > math.MaxUint32 {
		return nil, errors.New("invalid encrypted session setup configuration")
	}
	return &ServerSetup{environment: environment, bootSHA512: bootSHA512, idleSeconds: uint32(idle / time.Second), batcher: batcher, turns: turns}, nil
}

// Accept creates the exchange locally, then quotes that exact exchange through
// the typed batcher. A caller must publish the returned session before sending
// its response and remove/close it if response publication fails. The client
// verifies evidence and possession confirmation before sending credentials.
// It calls reserve once the exchange has its place, so one that waits needs no
// memory for its session.
func (s *ServerSetup) Accept(ctx context.Context, caller ingress.Caller, reserve func() error, hello []byte) (*ServerSession, []byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	var prepared *verifier.ChannelSetup
	var err error
	if waited := s.turns.Run(ctx, caller, ingress.Setup, func() {
		if err = reserve(); err == nil {
			prepared, err = verifier.PrepareChannelSetup(byte(s.environment), s.idleSeconds, s.bootSHA512, hello)
		}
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
	leaf, err := attest.E2EESessionLeaf(s.environment, s.bootSHA512, prepared.Transcript)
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
	evidence, err := quote.Evidence(s.bootSHA512, false)
	if err != nil {
		return nil, nil, err
	}
	// The evidence is the rest of the response, so nothing else names its length.
	response := append(prepared.ResponsePrefix, evidence...)
	owned = false
	// The core accepted the hello, so its header names a key exchange of this release.
	return &ServerSession{core: prepared.Session, id: prepared.ID, keyExchange: hello[4]}, response, nil
}

func (s *ServerSession) ID() [32]byte { return s.id }
