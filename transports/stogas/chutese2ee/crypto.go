package chutese2ee

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/klauspost/compress/gzip"
	"github.com/maximhq/bifrost/transports/stogas/providerio"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	requestKeyInfo  = "e2e-req-v1"
	responseKeyInfo = "e2e-resp-v1"
	streamKeyInfo   = "e2e-stream-v1"
	nonceSize       = chacha20poly1305.NonceSize
)

// responseKeyField names the key that an instance encrypts its reply to.
const responseKeyField = "e2e_response_pk"

// plainRequest is a request before its encryption.
type plainRequest struct {
	body   []byte
	model  string
	stream bool
}

func readPlainRequest(body []byte) (plainRequest, error) {
	fields, err := rawjson.Object(body)
	if err != nil {
		return plainRequest{}, fmt.Errorf("%w: body must be a JSON object", ErrInvalidE2EERequest)
	}
	if _, exists := fields[responseKeyField]; exists {
		return plainRequest{}, fmt.Errorf("%w: reserved response key field", ErrInvalidE2EERequest)
	}
	model, _ := rawjson.String(fields["model"])
	if strings.TrimSpace(model) == "" {
		return plainRequest{}, fmt.Errorf("%w: body has no model", ErrInvalidE2EERequest)
	}
	return plainRequest{body: body, model: model, stream: string(fields["stream"]) == "true"}, nil
}

type encryptedRequest struct {
	Body        []byte
	ResponseKey *mlkem.DecapsulationKey768
}

// encryptRequest encrypts request for the instance with a public key. The body is written and
// encrypted in one buffer, so that a large one is not copied again.
func encryptRequest(publicKeyBase64 string, request plainRequest) (*encryptedRequest, error) {
	publicKeyBytes, err := base64.StdEncoding.Strict().DecodeString(publicKeyBase64)
	if err != nil || len(publicKeyBytes) != mlkem.EncapsulationKeySize768 {
		return nil, fmt.Errorf("%w: invalid instance public key", ErrInvalidE2EERequest)
	}
	publicKey, err := mlkem.NewEncapsulationKey768(publicKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid instance public key", ErrInvalidE2EERequest)
	}
	responseKey, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, fmt.Errorf("generate response key: %w", err)
	}
	sharedKey, kemCiphertext := publicKey.Encapsulate()
	defer clear(sharedKey)

	symmetricKey, err := deriveKey(sharedKey, kemCiphertext, requestKeyInfo)
	if err != nil {
		return nil, err
	}
	defer clear(symmetricKey)
	aead, err := chacha20poly1305.New(symmetricKey)
	if err != nil {
		return nil, fmt.Errorf("initialize request encryption: %w", err)
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate request nonce: %w", err)
	}

	var buffer bytes.Buffer
	// The response key, the format and the tag add a little to the body.
	buffer.Grow(len(kemCiphertext) + len(request.body) + len(request.body)/1024 + 4<<10)
	buffer.Write(kemCiphertext)
	buffer.Write(nonce)
	header := buffer.Len()
	if err := compressRequest(&buffer, request, responseKey.EncapsulationKey().Bytes()); err != nil {
		return nil, fmt.Errorf("compress encrypted request: %w", err)
	}
	body := buffer.Bytes()
	return &encryptedRequest{Body: aead.Seal(body[:header], nonce, body[header:], nil), ResponseKey: responseKey}, nil
}

// compressRequest writes the request's object with the key for the reply as its first field. Chutes
// takes the gzip format, whose stored blocks leave each byte as it is. Compressed, the padding of the
// body would vanish, and the size of the ciphertext would show how well the prompt compresses.
func compressRequest(writer io.Writer, request plainRequest, responseKey []byte) error {
	compressor, err := gzip.NewWriterLevel(writer, gzip.NoCompression)
	if err != nil {
		return err
	}
	fields := request.body[bytes.IndexByte(request.body, '{')+1:]
	for _, part := range [...][]byte{
		[]byte(`{"` + responseKeyField + `":"` + base64.StdEncoding.EncodeToString(responseKey) + `",`), fields,
	} {
		if _, err := compressor.Write(part); err != nil {
			return err
		}
	}
	return compressor.Close()
}

// decryptResponse returns the reply in body, for which it charges the budget of ctx.
func decryptResponse(ctx context.Context, responseKey *mlkem.DecapsulationKey768, body []byte) ([]byte, error) {
	minimum := mlkem.CiphertextSize768 + nonceSize + chacha20poly1305.Overhead
	if responseKey == nil || len(body) < minimum {
		return nil, ErrInvalidE2EEResponse
	}
	kemCiphertext := body[:mlkem.CiphertextSize768]
	nonce := body[mlkem.CiphertextSize768 : mlkem.CiphertextSize768+nonceSize]
	ciphertext := body[mlkem.CiphertextSize768+nonceSize:]
	sharedKey, err := responseKey.Decapsulate(kemCiphertext)
	if err != nil {
		return nil, fmt.Errorf("%w: response key exchange failed", ErrInvalidE2EEResponse)
	}
	defer clear(sharedKey)
	symmetricKey, err := deriveKey(sharedKey, kemCiphertext, responseKeyInfo)
	if err != nil {
		return nil, err
	}
	defer clear(symmetricKey)
	aead, err := chacha20poly1305.New(symmetricKey)
	if err != nil {
		return nil, fmt.Errorf("initialize response decryption: %w", err)
	}
	compressed, err := aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: response authentication failed", ErrInvalidE2EEResponse)
	}
	defer clear(compressed)
	plaintext, err := gunzipBounded(ctx, compressed, maxDecryptedResponse)
	if errors.Is(err, providerio.ErrCapacity) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("%w: invalid compressed response", ErrInvalidE2EEResponse)
	}
	if !json.Valid(plaintext) {
		clear(plaintext)
		return nil, fmt.Errorf("%w: decrypted response is not JSON", ErrInvalidE2EEResponse)
	}
	return plaintext, nil
}

func deriveStreamKey(responseKey *mlkem.DecapsulationKey768, ciphertextBase64 string) ([]byte, error) {
	if responseKey == nil {
		return nil, ErrInvalidE2EEResponse
	}
	kemCiphertext, err := base64.StdEncoding.Strict().DecodeString(ciphertextBase64)
	if err != nil || len(kemCiphertext) != mlkem.CiphertextSize768 {
		return nil, fmt.Errorf("%w: invalid stream initialization", ErrInvalidE2EEResponse)
	}
	sharedKey, err := responseKey.Decapsulate(kemCiphertext)
	if err != nil {
		return nil, fmt.Errorf("%w: stream key exchange failed", ErrInvalidE2EEResponse)
	}
	defer clear(sharedKey)
	return deriveKey(sharedKey, kemCiphertext, streamKeyInfo)
}

func decryptStreamEvent(aead cipher.AEAD, valueBase64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(valueBase64)
	if err != nil || len(raw) < nonceSize+chacha20poly1305.Overhead {
		return nil, fmt.Errorf("%w: invalid stream event", ErrInvalidE2EEResponse)
	}
	plaintext, err := aead.Open(raw[nonceSize:nonceSize], raw[:nonceSize], raw[nonceSize:], nil)
	if err != nil {
		return nil, fmt.Errorf("%w: stream event authentication failed", ErrInvalidE2EEResponse)
	}
	return plaintext, nil
}

func deriveKey(sharedKey, kemCiphertext []byte, info string) ([]byte, error) {
	if len(kemCiphertext) < 16 {
		return nil, ErrInvalidE2EEResponse
	}
	key := make([]byte, chacha20poly1305.KeySize)
	reader := hkdf.New(sha256.New, sharedKey, kemCiphertext[:16], []byte(info))
	if _, err := io.ReadFull(reader, key); err != nil {
		return nil, fmt.Errorf("derive E2EE key: %w", err)
	}
	return key, nil
}

func gunzipBounded(ctx context.Context, compressed []byte, maximum int64) ([]byte, error) {
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	plaintext, err := io.ReadAll(providerio.Admitted(ctx, reader, maximum))
	if err != nil {
		clear(plaintext)
		return nil, err
	}
	return plaintext, nil
}
