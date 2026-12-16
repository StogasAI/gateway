package channel

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	verifier "github.com/StogasAI/stogas/go"
	ref "github.com/StogasAI/stogas/go/reference"
	"github.com/maximhq/bifrost/transports/stogas/confidential/attest"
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

type setupFixture struct {
	Seed     string `json:"seed_hex"`
	Hello    string `json:"hello_hex"`
	Response string `json:"response_hex"`
	Root     string `json:"root_hex"`
}

func setupVector(t *testing.T) (setupFixture, []byte) {
	t.Helper()
	var vector setupFixture
	encoded, err := os.ReadFile("testdata/setup.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(encoded, &vector); err != nil {
		t.Fatal(err)
	}
	hello, err := hex.DecodeString(vector.Hello)
	if err != nil {
		t.Fatal(err)
	}
	return vector, hello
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
	setup, err := NewServerSetup(attest.Production, attest.BootEvidence{Document: []byte(`{"fixture":"synthetic boot record"}`), Inclusion: []byte(`{"fixture":"synthetic inclusion"}`)}, time.Minute, 2*time.Minute, batcher)
	if err != nil {
		t.Fatal(err)
	}
	return setup
}

// setupClient completes a reply with the verifier's independent Go client, which pins the public
// setup contract.
func setupClient(t *testing.T, seed, hello, response, boot []byte) *ref.Session {
	t.Helper()
	client, err := ref.NewSetup(1, seed)
	if err != nil || !bytes.Equal(client.Hello, hello) {
		t.Fatal("the reference hello differs from the vector", err)
	}
	session, err := client.Complete(response[:serverSetupPrefixBytes+32], sha512.Sum512(boot))
	if err != nil {
		t.Fatal(err)
	}
	return session
}

func TestSetupEstablishesReusableUniqueSession(t *testing.T) {
	vector, hello := setupVector(t)
	seed, _ := hex.DecodeString(vector.Seed)
	reporter := &setupReporter{}
	setup := newSetup(t, reporter)
	var lastID [32]byte
	for range 2 {
		session, response, err := setup.Accept(context.Background(), hello)
		if err != nil {
			t.Fatal(err)
		}
		defer session.Close()
		if session.ID() == lastID || len(response) > MaxServerSetupBytes {
			t.Fatal("reused identity or oversized setup")
		}
		lastID = session.ID()
		if !bytes.Equal(response[:6], []byte("STGS\x01\x02")) || binary.BigEndian.Uint32(response[38:42]) != 60 || binary.BigEndian.Uint32(response[42:46]) != 120 {
			t.Fatal("wrong setup metadata")
		}
		client := setupClient(t, seed, hello, response, setup.boot.Document)
		// The quoted evidence must commit this exact transcript and boot.
		evidence, err := ref.ParseSessionEvidence(response[serverSetupPrefixBytes+32+4:])
		if err != nil || !bytes.Equal(evidence.Document, setup.boot.Document) {
			t.Fatal("setup evidence differs", err)
		}
		leaf := ref.E2EELeaf(byte(attest.Production), sha512.Sum512(setup.boot.Document), client.Transcript)
		if err := ref.VerifyBatchProof(leaf, evidence.Proof, [64]byte(evidence.Report[0x50:0x90])); err != nil {
			t.Fatal(err)
		}
		for _, number := range []uint64{0, 2, 1} {
			encoder := newRecords(requestMessage(client, number), session.ID(), number, requestDirection)
			request, metadata, err := session.AcceptStart(number, sealRecord(t, encoder, Metadata, []byte("credentials")))
			if err != nil || string(metadata) != "credentials" {
				t.Fatalf("request establishment: %v", err)
			}
			request.Close()
		}
	}
	if reporter.calls.Load() != 2 {
		t.Fatalf("quotes generated for requests: %d", reporter.calls.Load())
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
	_, hello := setupVector(t)
	reporter := &setupReporter{}
	setup := newSetup(t, reporter)
	for _, index := range []int{0, 4, 5, 6, clientSetupBytes - 32} {
		changed := slices.Clone(hello)
		if index == clientSetupBytes-32 {
			clear(changed[index:])
		} else {
			changed[index] ^= 1
		}
		if session, _, err := setup.Accept(context.Background(), changed); err == nil || session != nil {
			t.Fatalf("accepted invalid hello %d", index)
		}
	}
	for _, malformed := range [][]byte{nil, hello[:len(hello)-1], append(slices.Clone(hello), 0)} {
		if session, _, err := setup.Accept(context.Background(), malformed); err == nil || session != nil {
			t.Fatal("accepted wrong hello size")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if session, _, err := setup.Accept(ctx, hello); !errors.Is(err, context.Canceled) || session != nil {
		t.Fatal("accepted canceled setup")
	}
	if reporter.calls.Load() != 0 {
		t.Fatal("invalid hello reached report hardware")
	}
}

// The linked SDK core owns the second key exchange, whose client the SDK's own tests run. Here
// the gateway admits its sizes and returns the larger reply, whose ratchet key adds an X448 key
// before the second exchange's reply; every 21,520 bytes are a FrodoKEM public key, and the X448
// key is the curve's base point, because the core refuses a point of low order such as zero.
func TestSetupAcceptsEachKeyExchangeByItsHeader(t *testing.T) {
	_, hello := setupVector(t)
	setup := newSetup(t, &setupReporter{})
	frodo := append(slices.Clone(hello), make([]byte, secondHelloBytes)...)
	frodo[4], frodo[len(frodo)-x448Bytes] = 2, 5
	for _, test := range []struct {
		hello  []byte
		header string
		extra  int
	}{{hello, "STGS\x01\x02", 0}, {frodo, "STGS\x02\x02", x448Bytes + secondReplyBytes}} {
		size, ok := ClientSetupBytes([6]byte(test.hello))
		if !ok || size != len(test.hello) {
			t.Fatalf("setup header %x names %d bytes", test.hello[:6], size)
		}
		session, response, err := setup.Accept(context.Background(), test.hello)
		if err != nil {
			t.Fatal(err)
		}
		session.Close()
		evidence := int(binary.BigEndian.Uint32(response[serverSetupPrefixBytes+test.extra+32:]))
		if string(response[:6]) != test.header || len(response) != serverSetupPrefixBytes+test.extra+32+4+evidence {
			t.Fatalf("setup header %x got a reply of %d bytes", test.hello[:6], len(response))
		}
	}
	for _, prefix := range []string{"STGS\x01\x03", "STGS\x02\x02", "STGT\x01\x01"} {
		if _, ok := ClientSetupBytes([6]byte([]byte(prefix))); ok {
			t.Fatalf("%q opened a session setup", prefix)
		}
	}
	for _, prefix := range []string{"STGS\x03\x01", "STGS\x00\x01"} {
		if size, ok := ClientSetupBytes([6]byte([]byte(prefix))); !ok || size != 0 {
			t.Fatalf("%q names a key exchange", prefix)
		}
	}
	// A hello of one key exchange under the other's header fails before any quote.
	for _, mixed := range [][]byte{append([]byte("STGS\x02\x01"), hello[6:]...), append([]byte("STGS\x01\x01"), frodo[6:]...)} {
		if session, _, err := setup.Accept(context.Background(), mixed); err == nil || session != nil {
			t.Fatal("accepted a hello under another key exchange's header")
		}
	}
}

func TestCanceledSetupNeverPublishesSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, hello := setupVector(t)
		block := make(chan struct{})
		reporter := &setupReporter{block: block}
		setup := newSetup(t, reporter)
		ctx, cancel := context.WithCancel(context.Background())
		result := make(chan error, 1)
		go func() {
			session, response, err := setup.Accept(ctx, hello)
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

// Both limits reach the client as whole seconds of the authenticated setup, and neither may be
// zero.
func TestSetupConfigurationTakesWholeSecondsOfIdleTimeAndLifetime(t *testing.T) {
	batcher, err := attest.NewBatcher(&setupReporter{}, testBatchSigner(t), func() (func(), bool) { return func() {}, true })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = batcher.Close(context.Background()) })
	boot := attest.BootEvidence{Document: []byte(`{}`), Inclusion: []byte(`{}`)}
	for _, invalid := range []time.Duration{0, time.Second - 1, 1500 * time.Millisecond, (1 << 32) * time.Second} {
		if _, err := NewServerSetup(attest.Production, boot, invalid, time.Minute, batcher); err == nil {
			t.Fatalf("accepted an idle time of %v", invalid)
		}
		if _, err := NewServerSetup(attest.Production, boot, time.Minute, invalid, batcher); err == nil {
			t.Fatalf("accepted a lifetime of %v", invalid)
		}
	}
	if _, err := NewServerSetup(attest.Production, boot, time.Second, (1<<32-1)*time.Second, batcher); err != nil {
		t.Fatal(err)
	}
}
