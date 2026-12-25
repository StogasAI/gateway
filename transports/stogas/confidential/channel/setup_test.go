package channel

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	verifier "github.com/StogasAI/stogas/go"
	ref "github.com/StogasAI/stogas/go/reference"
	"github.com/maximhq/bifrost/transports/stogas/confidential/attest"
	"github.com/maximhq/bifrost/transports/stogas/confidential/channel/channeltest"
	"github.com/maximhq/bifrost/transports/stogas/ingress"
)

type setupReporter struct {
	calls atomic.Int64
	block <-chan struct{}
}

func (s *setupReporter) Quote(_ context.Context, data [64]byte) ([]byte, error) {
	s.calls.Add(1)
	if s.block != nil {
		<-s.block
	}
	report := make([]byte, 1184)
	binary.LittleEndian.PutUint32(report, 3)
	binary.LittleEndian.PutUint32(report[0x34:], 1)
	copy(report[0x50:0x90], data[:])
	return attest.EncodeEnvelope(attest.Envelope{Provider: attest.ProviderSEVGuest, Report: base64.RawURLEncoding.EncodeToString(report)})
}

func testBatchSigner(t testing.TB) *verifier.NodeKeys {
	t.Helper()
	keys, err := verifier.GenerateNodeKeys(nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keys.Close)
	return keys
}

// reserved is the reservation of a session whose memory the test does not count.
func reserved() error { return nil }

func newSetup(t *testing.T, reporter *setupReporter) *ServerSetup {
	t.Helper()
	batcher, err := attest.NewBatcher(reporter, testBatchSigner(t), func() (func(), bool) { return func() {}, true })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := batcher.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	setup, err := NewServerSetup(attest.Production, attest.BootEvidence{Document: []byte(`{"fixture":"synthetic boot record"}`), Inclusion: []byte(`{"fixture":"synthetic inclusion"}`)}, time.Minute, batcher, ingress.NewTurns())
	if err != nil {
		t.Fatal(err)
	}
	return setup
}

func TestSetupEstablishesReusableUniqueSession(t *testing.T) {
	for _, exchange := range channeltest.KeyExchanges {
		t.Run(exchange.Name(), func(t *testing.T) {
			setup, reporter := channeltest.NewSetup(exchange), &setupReporter{}
			server := newSetup(t, reporter)
			var lastID [32]byte
			for range 2 {
				session, response, err := server.Accept(context.Background(), ingress.Client{}, reserved, setup.Hello)
				if err != nil {
					t.Fatal(err)
				}
				defer session.Close()
				if session.ID() == lastID {
					t.Fatal("reused identity")
				}
				lastID = session.ID()
				if !bytes.Equal(response[:6], []byte{'S', 'T', 'G', 'S', byte(exchange), 2}) || binary.BigEndian.Uint32(response[38:42]) != 60 {
					t.Fatal("wrong setup metadata")
				}
				completed := channeltest.Complete(t, setup, response, server.boot.Document)
				// The quoted evidence must commit this exact transcript and boot.
				evidence, err := ref.ParseSessionEvidence(response[exchange.SetupPrefixBytes()+32+4:])
				if err != nil || !bytes.Equal(evidence.Document, server.boot.Document) {
					t.Fatal("setup evidence differs", err)
				}
				leaf := ref.E2EELeaf(byte(attest.Production), sha512.Sum512(server.boot.Document), completed.Transcript)
				if err := ref.VerifyBatchProof(leaf, evidence.Proof, [64]byte(evidence.Report[0x50:0x90])); err != nil {
					t.Fatal(err)
				}
				client := channeltest.NewClient(completed)
				for _, number := range []uint64{0, 2, 1} {
					request, metadata, err := session.AcceptStart(number, client.Start(number))
					if err != nil || string(metadata) != "credentials" || request.KeyExchange != byte(exchange) {
						t.Fatalf("request establishment: %v", err)
					}
					request.Close()
				}
			}
			if reporter.calls.Load() != 2 {
				t.Fatalf("quotes generated for requests: %d", reporter.calls.Load())
			}
		})
	}
}

func TestRequestPrefixBindsFullIdentityAndNumber(t *testing.T) {
	id := [32]byte{1, 2, 3}
	prefix := append([]byte(requestHeader), id[:]...)
	prefix = binary.BigEndian.AppendUint64(prefix, 0x1000000000000042)
	actual, number, err := ParseRequestPrefix(prefix)
	if err != nil || actual != id || number != 0x1000000000000042 {
		t.Fatalf("prefix identity/number: %v", err)
	}
	for index := range len(requestHeader) {
		changed := slices.Clone(prefix)
		changed[index] ^= 1
		if _, _, err := ParseRequestPrefix(changed); err == nil {
			t.Fatal("accepted another operation/profile")
		}
	}
	for _, invalid := range [][]byte{nil, prefix[:len(prefix)-1], append(slices.Clone(prefix), 0)} {
		if _, _, err := ParseRequestPrefix(invalid); err == nil {
			t.Fatal("accepted malformed prefix")
		}
	}
}

func TestSetupRejectsInvalidHelloBeforeQuote(t *testing.T) {
	hello := channeltest.NewSetup(ref.MLKEM1024P384).Hello
	reporter := &setupReporter{}
	setup := newSetup(t, reporter)
	change := func(index int, value byte) []byte {
		changed := slices.Clone(hello)
		changed[index] = value
		return changed
	}
	noncanonical := change(39, 0xff)
	noncanonical[40] = 0xff
	for name, invalid := range map[string][]byte{
		"magic":        change(0, 'T'),
		"key exchange": change(4, byte(ref.MLKEM1024)),
		"kind":         change(5, 2),
		"environment":  change(6, byte(attest.Staging)),
		"ML-KEM key":   noncanonical,
		"P-384 key":    change(len(hello)-1, hello[len(hello)-1]^1),
		"nothing":      nil,
		"too short":    hello[:len(hello)-1],
		"too long":     append(slices.Clone(hello), 0),
	} {
		if session, _, err := setup.Accept(context.Background(), ingress.Client{}, reserved, invalid); err == nil || session != nil {
			t.Fatalf("accepted a hello with an invalid %s", name)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if session, _, err := setup.Accept(ctx, ingress.Client{}, reserved, hello); !errors.Is(err, context.Canceled) || session != nil {
		t.Fatal("accepted canceled setup")
	}
	if reporter.calls.Load() != 0 {
		t.Fatal("invalid hello reached report hardware")
	}
}

func TestSetupAcceptsEachKeyExchangeByItsHeader(t *testing.T) {
	setup := newSetup(t, &setupReporter{})
	for _, exchange := range channeltest.KeyExchanges {
		hello := channeltest.NewSetup(exchange).Hello
		size, ok := ClientSetupBytes([6]byte(hello))
		if !ok || size != len(hello) {
			t.Fatalf("setup header %x names %d bytes", hello[:6], size)
		}
		session, response, err := setup.Accept(context.Background(), ingress.Client{}, reserved, hello)
		if err != nil {
			t.Fatal(err)
		}
		session.Close()
		prefix := exchange.SetupPrefixBytes()
		evidence := int(binary.BigEndian.Uint32(response[prefix+32:]))
		if session.keyExchange != byte(exchange) || !bytes.Equal(response[:6], []byte{'S', 'T', 'G', 'S', byte(exchange), 2}) || len(response) != prefix+32+4+evidence {
			t.Fatalf("setup header %x got a reply of %d bytes", hello[:6], len(response))
		}
		// A hello of one key exchange under another's header fails before any quote.
		for _, other := range channeltest.KeyExchanges {
			mixed := slices.Clone(hello)
			mixed[4] = byte(other)
			if session, _, err := setup.Accept(context.Background(), ingress.Client{}, reserved, mixed); other != exchange && (err == nil || session != nil) {
				t.Fatalf("accepted a hello of %s as %s", exchange.Name(), other.Name())
			}
		}
	}
	for _, prefix := range []string{"STGS\x02\x03", "STGS\x02\x02", "STGT\x02\x01"} {
		if _, ok := ClientSetupBytes([6]byte([]byte(prefix))); ok {
			t.Fatalf("%q opened a session setup", prefix)
		}
	}
	for _, prefix := range []string{"STGS\x04\x01", "STGS\x00\x01"} {
		if size, ok := ClientSetupBytes([6]byte([]byte(prefix))); !ok || size != 0 {
			t.Fatalf("%q names a key exchange", prefix)
		}
	}
}

func TestCanceledSetupNeverPublishesSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hello := channeltest.NewSetup(ref.MLKEM1024).Hello
		block := make(chan struct{})
		reporter := &setupReporter{block: block}
		setup := newSetup(t, reporter)
		ctx, cancel := context.WithCancel(context.Background())
		result := make(chan error, 1)
		go func() {
			session, response, err := setup.Accept(ctx, ingress.Client{}, reserved, hello)
			if session != nil || response != nil {
				result <- errors.New("canceled setup published state")
			} else {
				result <- err
			}
		}()
		synctest.Wait()
		if reporter.calls.Load() != 1 {
			t.Fatal("report did not start")
		}
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		close(block)
	})
}

// The idle time reaches the client as whole seconds of the authenticated setup, and it may not be
// zero.
func TestSetupConfigurationTakesWholeSecondsOfIdleTime(t *testing.T) {
	batcher, err := attest.NewBatcher(&setupReporter{}, testBatchSigner(t), func() (func(), bool) { return func() {}, true })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = batcher.Close(context.Background()) })
	boot := attest.BootEvidence{Document: []byte(`{}`), Inclusion: []byte(`{}`)}
	for _, invalid := range []time.Duration{0, time.Second - 1, 1500 * time.Millisecond, (1 << 32) * time.Second} {
		if _, err := NewServerSetup(attest.Production, boot, invalid, batcher, ingress.NewTurns()); err == nil {
			t.Fatalf("accepted an idle time of %v", invalid)
		}
	}
	if _, err := NewServerSetup(attest.Production, boot, (1<<32-1)*time.Second, batcher, ingress.NewTurns()); err != nil {
		t.Fatal(err)
	}
}
