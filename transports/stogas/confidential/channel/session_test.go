package channel

import (
	"bytes"
	"crypto/sha512"
	"errors"
	"slices"
	"sync"
	"testing"

	verifier "github.com/StogasAI/stogas/go"
	ref "github.com/StogasAI/stogas/go/reference"
	"github.com/maximhq/bifrost/transports/stogas/confidential/channel/channeltest"
)

// testServerSession establishes a session through the production setup entry point. The
// independent client derives the root that the Rust core keeps.
func testServerSession(t testing.TB, exchange ref.Exchange) (*ServerSession, *channeltest.Client) {
	t.Helper()
	setup, boot := channeltest.NewSetup(t, exchange), []byte("gateway channel test")
	prepared, err := verifier.PrepareChannelSetup(1, 600, sha512.Sum512(boot), setup.Hello)
	if err != nil {
		t.Fatal(err)
	}
	client := channeltest.NewClient(channeltest.Complete(t, setup, prepared.ResponsePrefix, boot))
	return &ServerSession{core: prepared.Session, id: prepared.ID, keyExchange: byte(exchange)}, client
}

func TestSessionOnlyAuthenticatedFirstClaimantOwnsResponse(t *testing.T) {
	session, client := testServerSession(t, ref.MLKEM1024P384)
	defer session.Close()
	encoder := client.Request(42)
	response := client.Reply(42)
	first := encoder.Seal(byte(Metadata), []byte("credentials"))
	forged := slices.Clone(first)
	forged[len(forged)-1] ^= 1
	if request, _, err := session.AcceptStart(42, forged); request != nil || !errors.Is(err, ErrAuthentication) {
		t.Fatalf("invalid start was admitted: %v", err)
	}
	const parallel = 64
	winners := make(chan *ServerRequest, parallel)
	errorsSeen := make(chan error, parallel)
	var workers sync.WaitGroup
	for range parallel {
		workers.Go(func() {
			request, metadata, err := session.AcceptStart(42, slices.Clone(first))
			if err != nil {
				if request != nil || metadata != nil {
					errorsSeen <- errors.New("rejected claimant received state")
				} else {
					errorsSeen <- err
				}
				return
			}
			if !bytes.Equal(metadata, []byte("credentials")) {
				errorsSeen <- errors.New("metadata changed")
			}
			winners <- request
		})
	}
	workers.Wait()
	close(winners)
	close(errorsSeen)
	if len(winners) != 1 || len(errorsSeen) != parallel-1 {
		t.Fatalf("claimants: winners=%d rejected=%d", len(winners), len(errorsSeen))
	}
	for err := range errorsSeen {
		if !errors.Is(err, ErrReplay) {
			t.Fatal(err)
		}
	}
	request := <-winners
	defer request.Close()
	// Closing the reusable session cannot destroy
	// an admitted request's cipher or permit a duplicate response writer.
	session.Close()
	if request, _, err := session.AcceptStart(42, slices.Clone(first)); request != nil || !errors.Is(err, ErrClosed) {
		t.Fatalf("closed session admitted a start: %v", err)
	}
	for _, record := range []struct {
		kind Kind
		data []byte
	}{{Data, []byte("prompt")}, {Finished, nil}} {
		if _, _, err := request.Open(encoder.Seal(byte(record.kind), record.data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := request.Complete(); err != nil {
		t.Fatal(err)
	}
	encoded, err := request.Seal(Metadata, []byte("status=200"))
	if err != nil {
		t.Fatal(err)
	}
	if _, metadata, err := response.Open(encoded); err != nil || string(metadata) != "status=200" {
		t.Fatalf("admitted response did not survive session close: %v", err)
	}
}

func TestSessionOutOfOrderAndRetiredStarts(t *testing.T) {
	session, client := testServerSession(t, ref.MLKEM1024P384)
	defer session.Close()
	for _, number := range []uint64{100, 98, 99, 1_000} {
		request, _, err := session.AcceptStart(number, client.Start(number))
		if err != nil {
			t.Fatalf("out of order fresh start %d: %v", number, err)
		}
		request.Close()
	}
	for _, number := range []uint64{98, 99, 100, 1_000} {
		request, metadata, err := session.AcceptStart(number, client.Start(number))
		if !errors.Is(err, ErrReplay) || request != nil || metadata != nil {
			t.Fatalf("retired/duplicate start %d received cipher: %v", number, err)
		}
	}
}
