// Package channeltest is the client of encrypted sessions for the gateway's tests, made from the
// SDK's independent Go client. The SDK's own tests compare whole transcripts with that client.
package channeltest

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"io"
	"slices"
	"sync"
	"testing"

	verifier "github.com/StogasAI/stogas/go"
	ref "github.com/StogasAI/stogas/go/reference"
)

// NewSetup starts a setup in the production environment, with a fixed key.
func NewSetup(t testing.TB, exchange ref.Exchange) *ref.Setup {
	t.Helper()
	// The size of what a key exchange derives its private key from.
	size := 32
	if exchange == ref.MLKEM1024 {
		size = 64
	}
	setup, err := ref.NewSetup(exchange, 1, bytes.Repeat([]byte{7}, size))
	if err != nil {
		t.Fatal(err)
	}
	return setup
}

// FullHello is a hello of the full key exchange. It has FrodoKEM, which Go lacks, so the SDK's own
// tests run its client, and a gateway test only sees that the reply comes. Every 21,520 bytes are a
// FrodoKEM public key. The X448 key is the curve's base point, because the core refuses a point of
// low order.
func FullHello(t testing.TB) []byte {
	t.Helper()
	hello := append(slices.Clone(NewSetup(t, ref.MLKEM1024P384).Hello), make([]byte, 21520+56)...)
	hello[4], hello[len(hello)-56] = byte(ref.Full), 5
	return hello
}

// Complete checks a reply up to its evidence.
func Complete(t testing.TB, setup *ref.Setup, reply, boot []byte) *ref.Session {
	t.Helper()
	size := ref.Exchange(setup.Hello[4]).SetupPrefixBytes() + 32
	if len(reply) < size {
		t.Fatalf("a setup reply of %d bytes", len(reply))
	}
	session, err := setup.Complete(reply[:size], sha512.Sum512(boot))
	if err != nil {
		t.Fatal(err)
	}
	return session
}

// Client is the client of one session. It numbers its requests in their order, and a test delivers
// them in any.
type Client struct {
	ID     [32]byte
	mutex  sync.Mutex
	client *ref.Client
	sent   []ref.Message
}

func NewClient(session *ref.Session) *Client {
	return &Client{ID: session.ID, client: session.Client()}
}

// Message is the header and the key of a request, the same however often a test asks.
func (c *Client) Message(number uint64) ref.Message {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	for uint64(len(c.sent)) <= number {
		c.sent = append(c.sent, c.client.Request())
	}
	return c.sent[number]
}

const (
	requestDirection = 1
	replyDirection   = 2

	metadataRecord = 1
	dataRecord     = 2
	finishedRecord = 3
)

// Request seals the records of a request.
func (c *Client) Request(number uint64) *Records {
	message := c.Message(number)
	keys := ref.NewRecordKeys(message.Secret, c.ID[:], number, requestDirection)
	return &Records{client: c, number: number, keys: keys, header: message.Header}
}

// Start is the first record of a request.
func (c *Client) Start(number uint64) []byte {
	return c.Request(number).Seal(metadataRecord, []byte("credentials"))
}

// Wire is a whole request, with a body in records of the given size.
func (c *Client) Wire(number uint64, metadata, body []byte, recordSize int) []byte {
	records := c.Request(number)
	wire := append([]byte("STGS\x01\x03"), c.ID[:]...)
	wire = binary.BigEndian.AppendUint64(wire, number)
	wire = append(wire, records.Seal(metadataRecord, metadata)...)
	for content := range slices.Chunk(body, recordSize) {
		wire = append(wire, records.Seal(dataRecord, content)...)
	}
	return append(wire, records.Seal(finishedRecord, nil)...)
}

// Reply opens the records of the reply to a request. The first one brings its header.
func (c *Client) Reply(number uint64) *Records {
	return &Records{client: c, number: number}
}

// Records are the records of one request or reply, in their order.
type Records struct {
	client   *Client
	number   uint64
	keys     *ref.RecordKeys
	header   []byte
	started  bool
	Finished bool
}

func (r *Records) Seal(kind byte, content []byte) []byte {
	prefix := make([]byte, 4)
	if !r.started {
		prefix = binary.BigEndian.AppendUint16(prefix, uint16(len(r.header)))
		prefix = append(prefix, r.header...)
	}
	binary.BigEndian.PutUint32(prefix, uint32(len(prefix)+1+len(content)+16))
	aead, nonce := r.keys.Next()
	r.started = true
	return aead.Seal(prefix, nonce[:], append([]byte{kind}, content...), prefix)
}

func (r *Records) Open(encoded []byte) (kind byte, content []byte, err error) {
	offset := 4
	if !r.started {
		if len(encoded) < 6 {
			return 0, nil, verifier.ErrChannelRecord
		}
		offset = 6 + int(binary.BigEndian.Uint16(encoded[4:]))
	}
	if len(encoded) < offset+17 {
		return 0, nil, verifier.ErrChannelRecord
	}
	if !r.started {
		r.client.mutex.Lock()
		secret, err := r.client.client.Reply(r.number, encoded[6:offset])
		r.client.mutex.Unlock()
		if err != nil {
			return 0, nil, err
		}
		r.keys = ref.NewRecordKeys(secret, r.client.ID[:], r.number, replyDirection)
		r.started = true
	}
	aead, nonce := r.keys.Next()
	plain, err := aead.Open(nil, nonce[:], encoded[offset:], encoded[:offset])
	if err != nil {
		return 0, nil, verifier.ErrChannelAuthentication
	}
	r.Finished = plain[0] == finishedRecord
	return plain[0], plain[1:], nil
}

// Read opens the next record of a stream. It returns io.EOF at the end of the stream.
func (r *Records) Read(input io.Reader) (kind byte, content []byte, err error) {
	encoded := make([]byte, 4)
	if _, err := io.ReadFull(input, encoded); err != nil {
		return 0, nil, err
	}
	size := binary.BigEndian.Uint32(encoded)
	if size < 4 || size > 1<<16 {
		return 0, nil, verifier.ErrChannelRecord
	}
	encoded = append(encoded, make([]byte, size-4)...)
	if _, err := io.ReadFull(input, encoded[4:]); err != nil {
		return 0, nil, err
	}
	return r.Open(encoded)
}
