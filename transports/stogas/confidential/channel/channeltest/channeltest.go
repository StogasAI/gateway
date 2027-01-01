// Package channeltest is the client of encrypted sessions for the gateway's tests, made from the
// SDK's independent Go client. The SDK's own tests compare whole transcripts with that client.
package channeltest

import (
	"encoding/binary"
	"io"
	"slices"
	"sync"
	"testing"

	verifier "github.com/StogasAI/stogas/go"
	ref "github.com/StogasAI/stogas/go/reference"
)

// KeyExchanges are all that a session can have.
var KeyExchanges = []ref.Exchange{ref.MLKEM1024, ref.MLKEM1024P384, ref.MLKEM1024X448SNTRUP1277}

// NewSetup starts a setup in the production environment.
func NewSetup(exchange ref.Exchange) *ref.Setup {
	return ref.NewSetup(exchange, 1, ref.SystemRandom)
}

// Complete checks a reply up to its evidence, for the boot of this digest.
func Complete(t testing.TB, setup *ref.Setup, reply []byte, bootSHA512 [64]byte) *ref.Session {
	t.Helper()
	size := ref.Exchange(setup.Hello[4]).SetupPrefixBytes() + 32
	if len(reply) < size {
		t.Fatalf("a setup reply of %d bytes", len(reply))
	}
	session, err := setup.Complete(reply[:size], bootSHA512)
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
	return &Client{ID: session.ID, client: session.Client(ref.SystemRandom)}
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
func (c *Client) Request(number uint64) *ref.RecordWriter {
	message := c.Message(number)
	return ref.NewRecordWriter(message.Secret, c.ID[:], number, requestDirection, message.Header)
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
func (c *Client) Reply(number uint64) *Reply {
	return &Reply{client: c, number: number}
}

// Reply opens the records of one reply in their order.
type Reply struct {
	client   *Client
	number   uint64
	keys     *ref.RecordKeys
	Finished bool
}

func (r *Reply) Open(encoded []byte) (kind byte, content []byte, err error) {
	authenticated := 4
	if r.keys == nil {
		if len(encoded) < 6 {
			return 0, nil, verifier.ErrChannelRecord
		}
		authenticated = 6 + int(binary.BigEndian.Uint16(encoded[4:]))
	}
	if len(encoded) < authenticated+17 {
		return 0, nil, verifier.ErrChannelRecord
	}
	if r.keys == nil {
		r.client.mutex.Lock()
		secret, err := r.client.client.Reply(r.number, encoded[6:authenticated])
		r.client.mutex.Unlock()
		if err != nil {
			return 0, nil, err
		}
		r.keys = ref.NewRecordKeys(secret, r.client.ID[:], r.number, replyDirection)
	}
	kind, content, err = r.keys.Open(encoded, authenticated)
	if err != nil {
		return 0, nil, verifier.ErrChannelAuthentication
	}
	r.Finished = kind == finishedRecord
	return kind, content, nil
}

// Read opens the next record of a stream. It returns io.EOF at the end of the stream.
func (r *Reply) Read(input io.Reader) (kind byte, content []byte, err error) {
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
