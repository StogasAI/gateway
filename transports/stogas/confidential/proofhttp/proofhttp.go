package proofhttp

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	verifier "github.com/StogasAI/stogas/go"
	"github.com/maximhq/bifrost/transports/stogas/confidential/proof"
)

type Service struct {
	keys   *verifier.NodeKeys
	boot   [64]byte
	nodeID string
}

type Input = proof.Input
type Output struct {
	// Commitments commit the request and the response, in that order, for the request's record.
	Commitments [2][64]byte
	// JSON is the bag that the caller receives, salts included, or nil without a receipt.
	JSON []byte
	// Export is the bag for logs and exports, which never hold the salts.
	Export []byte
	Object proof.Object
}

// New binds receipts to the logged boot that commits these keys, after the
// runtime has verified it and taken its node identity from that verification.
func New(bootSHA512 [64]byte, nodeID string, keys *verifier.NodeKeys) (*Service, error) {
	if keys == nil || nodeID == "" {
		return nil, errors.New("invalid receipt identity")
	}
	return &Service{keys: keys, boot: bootSHA512, nodeID: nodeID}, nil
}

// NodeID names the attested node whose key signs receipts and log batches.
func (s *Service) NodeID() string { return s.nodeID }

// LogRowLeaf hashes one request log row for its signed batch.
func (s *Service) LogRowLeaf(row []byte) ([64]byte, error) { return verifier.LogRowLeaf(row) }

// SignLogBatch signs one batch of this boot's request log rows, with the hash-based signature
// as well when it is lasting. It fails once the runtime has closed and erased the key.
func (s *Service) SignLogBatch(sequence uint32, openedAt, sealedAt time.Time, leaves [][64]byte, lasting bool) ([]byte, error) {
	keys := s.keys
	if keys == nil {
		return nil, errors.New("the boot's signing key is closed")
	}
	return keys.SignLogBatch(s.boot, s.nodeID, sequence, openedAt, sealedAt, leaves, lasting)
}

func (s *Service) Build(ctx context.Context, input Input) (*Output, error) {
	if s == nil {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if input.RequestDigest == nil || len(input.ResponseBody) == 0 {
		return nil, errors.New("receipt content is empty")
	}
	response, err := verifier.ResponseDigest(input.ResponseBody)
	if err != nil {
		return nil, err
	}
	return s.output(input.Metadata, verifier.ContentDigest(*input.RequestDigest), response, input.Receipt, input.Salts)
}

// output signs the receipt that the request asked for, or only commits its content under the
// salts of its proof key.
func (s *Service) output(metadata proof.Metadata, request, response verifier.ContentDigest, receipt bool, salts *[2][32]byte) (*Output, error) {
	if !receipt {
		if salts == nil {
			return nil, errors.New("content commitments need a receipt or a proof key")
		}
		commitments, err := verifier.Commitments(salts, request, response)
		if err != nil {
			return nil, err
		}
		return &Output{Commitments: commitments}, nil
	}
	if s.nodeID == "" || !proof.ValidMetadata(metadata) {
		return nil, errors.New("receipt metadata or identity is invalid")
	}
	object := proof.Object{Metadata: metadata, NodeID: s.nodeID}
	unsigned, err := json.Marshal(object)
	if err != nil {
		return nil, err
	}
	signed, err := s.keys.SignReceipt(s.boot, request, response, salts, unsigned)
	if err != nil {
		return nil, err
	}
	var parts struct {
		Receipt proof.Receipt `json:"receipt"`
		Salts   proof.Salts   `json:"salts"`
	}
	if err := json.Unmarshal(signed, &parts); err != nil {
		return nil, err
	}
	object.Receipt = parts.Receipt
	var commitments [2][64]byte
	for index, encoded := range []string{parts.Receipt.RequestCommitment, parts.Receipt.ResponseCommitment} {
		decoded, err := hex.DecodeString(encoded)
		if err != nil || len(decoded) != len(commitments[index]) {
			return nil, errors.New("receipt commitment is invalid")
		}
		copy(commitments[index][:], decoded)
	}
	export, err := json.Marshal(object)
	if err != nil {
		return nil, err
	}
	object.Salts = &parts.Salts
	encoded, err := json.Marshal(object)
	if err != nil {
		return nil, err
	}
	if len(encoded) > proof.MaxObjectBytes {
		return nil, errors.New("response metadata exceeds its encoded size limit")
	}
	return &Output{Commitments: commitments, JSON: encoded, Export: export, Object: object}, nil
}

// Stream belongs to one response writer. It retains digests and the response that the
// stream's events carry, never request bodies. Close it when the stream ends.
type Stream struct {
	request  verifier.ContentDigest
	content  *verifier.StreamContent
	err      error
	metadata proof.Metadata
	receipt  bool
	salts    *[2][32]byte
	finished bool
	// chunk holds what every chunk of a Chat Completions stream repeats, read from the first.
	chunk     chatChunk
	chunkRead bool
}

type chatChunk struct {
	ID      string           `json:"id,omitempty"`
	Object  string           `json:"object"`
	Created int64            `json:"created,omitempty"`
	Model   string           `json:"model,omitempty"`
	Choices []struct{}       `json:"choices"`
	Stogas  *json.RawMessage `json:"stogas,omitempty"`
}

var (
	sseData     = []byte("data: ")
	sseEventEnd = []byte("\n\n")
)

func (s *Service) NewStream(ctx context.Context, input Input) (*Stream, error) {
	if s == nil {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.nodeID == "" || s.keys == nil || input.RequestDigest == nil {
		return nil, errors.New("receipt context is incomplete")
	}
	return &Stream{request: verifier.ContentDigest(*input.RequestDigest), content: verifier.NewStreamContent(), metadata: input.Metadata, receipt: input.Receipt, salts: input.Salts}, nil
}

// SentEvent reads one complete event as the caller receives it. A block of comments, such as
// a keepalive, changes nothing.
func (s *Stream) SentEvent(event []byte) {
	if s == nil || s.finished || s.err != nil {
		return
	}
	if !s.chunkRead {
		s.chunkRead = true
		if data, found := bytes.CutPrefix(event, sseData); found {
			// A stream of another API, or the final [DONE], leaves the fields empty.
			_ = json.Unmarshal(bytes.TrimSuffix(data, sseEventEnd), &s.chunk)
		}
	}
	s.err = s.content.Push(event)
}

// ReceiptChunk is the event that carries a Chat Completions stream's stogas object: one more
// chunk without choices, which the gateway sends before [DONE]. Clients of the API read such
// a chunk as they read the one that carries usage.
func (s *Stream) ReceiptChunk(object []byte) ([]byte, error) {
	chunk := chatChunk{ID: s.chunk.ID, Object: "chat.completion.chunk", Created: s.chunk.Created, Model: s.chunk.Model, Choices: []struct{}{}}
	chunk.Stogas = (*json.RawMessage)(&object)
	encoded, err := json.Marshal(chunk)
	if err != nil {
		return nil, err
	}
	return bytes.Join([][]byte{sseData, encoded, sseEventEnd}, nil), nil
}

// TerminalEvent adds the stogas object to the terminal event of a Responses or Messages
// stream, as the last field of the event's data.
func TerminalEvent(event, object []byte) ([]byte, error) {
	data, found := bytes.CutSuffix(event, []byte("}\n\n"))
	if !found || len(data) == 0 || bytes.IndexByte(data, '{') < 0 {
		return nil, errors.New("terminal event has no JSON object")
	}
	field := `,"stogas":`
	if data[len(data)-1] == '{' {
		field = field[1:]
	}
	signed := make([]byte, 0, len(data)+len(field)+len(object)+3)
	signed = append(signed, data...)
	signed = append(signed, field...)
	signed = append(signed, object...)
	return append(signed, "}\n\n"...), nil
}

// Close releases the response that the stream's events assembled to.
func (s *Stream) Close() {
	if s != nil {
		s.content.Close()
	}
}
func (s *Stream) SetMetadata(metadata proof.Metadata) {
	if s != nil && !s.finished {
		s.metadata = metadata
	}
}
func (s *Service) FinishStream(ctx context.Context, stream *Stream) (*Output, error) {
	if s == nil || stream == nil {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if stream.finished {
		return nil, errors.New("receipt stream is already finished")
	}
	stream.finished = true
	defer stream.Close()
	if stream.err != nil {
		return nil, stream.err
	}
	response, err := stream.content.Digest()
	if err != nil {
		return nil, err
	}
	return s.output(stream.metadata, stream.request, response, stream.receipt, stream.salts)
}

// Close is called after all admitted requests finish.
func (s *Service) Close() {
	if s != nil {
		s.keys = nil
	}
}
