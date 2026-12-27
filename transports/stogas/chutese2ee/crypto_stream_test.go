package chutese2ee

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

func TestRequestAndUnaryResponseCryptoInteroperability(t *testing.T) {
	instanceKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"model":"example","stream":true,"messages":[{"role":"user","content":"private"}]}`)
	request, err := readPlainRequest(payload)
	if err != nil || request.model != "example" || !request.stream {
		t.Fatalf("request = %+v, %v", request, err)
	}
	encrypted, err := encryptRequest(
		base64.StdEncoding.EncodeToString(instanceKey.EncapsulationKey().Bytes()),
		request,
	)
	if err != nil {
		t.Fatalf("encrypt request: %v", err)
	}

	requestObject := decryptRequestForTest(t, instanceKey, encrypted.Body)
	if len(requestObject) != 4 || string(requestObject["model"]) != `"example"` ||
		string(requestObject["stream"]) != "true" || string(requestObject["messages"]) != `[{"role":"user","content":"private"}]` {
		t.Fatalf("decrypted request = %s", requestObject)
	}
	var responsePublicKey string
	if err := json.Unmarshal(requestObject["e2e_response_pk"], &responsePublicKey); err != nil {
		t.Fatalf("decode response key: %v", err)
	}

	upstreamResponse := []byte(`{"id":"chatcmpl-private","choices":[]}`)
	responseBody := encryptUnaryResponseForTest(t, responsePublicKey, upstreamResponse)
	decrypted, err := decryptResponse(t.Context(), encrypted.ResponseKey, responseBody)
	if err != nil {
		t.Fatalf("decrypt response: %v", err)
	}
	if string(decrypted) != string(upstreamResponse) {
		t.Fatalf("decrypted response = %s", decrypted)
	}
}

// The size of a ciphertext follows the size of the body alone, so the body's padding holds, and a
// prompt that repeats itself looks like any other.
func TestEncryptedRequestsHaveTheSizeOfTheirBody(t *testing.T) {
	instanceKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	sealed := func(content string, size int) int {
		t.Helper()
		body := []byte(`{"model":"example","messages":[{"role":"user","content":"` + content + `"}]}`)
		request, err := readPlainRequest(append(body, bytes.Repeat([]byte{' '}, size-len(body))...))
		if err != nil {
			t.Fatal(err)
		}
		encrypted, err := encryptRequest(base64.StdEncoding.EncodeToString(instanceKey.EncapsulationKey().Bytes()), request)
		if err != nil {
			t.Fatal(err)
		}
		if got := decryptRequestForTest(t, instanceKey, encrypted.Body); !strings.Contains(string(got["messages"]), content) {
			t.Fatalf("the instance reads %s", got["messages"])
		}
		return len(encrypted.Body)
	}
	mixed := make([]byte, 60_000)
	if _, err := rand.Read(mixed); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{4_096, 131_072} {
		want := sealed("", size)
		for name, content := range map[string]string{"repeats": strings.Repeat("a", size/2), "mixed": base64.StdEncoding.EncodeToString(mixed)[:size/2]} {
			if got := sealed(content, size); got != want || got < size {
				t.Errorf("a prompt that %s takes %d bytes of a body of %d, an empty one %d", name, got, size, want)
			}
		}
	}
}

func TestRequestCryptoRejectsReservedFieldAndNonObject(t *testing.T) {
	for _, body := range []string{
		`[]`,
		`null`,
		`{}`,
		`{"model":" "}`,
		`{"model":"example","e2e_response_pk":"attacker"}`,
		`{"model":"example","e2e_response_\u0070k":"attacker"}`,
	} {
		if _, err := readPlainRequest([]byte(body)); !errors.Is(err, ErrInvalidE2EERequest) {
			t.Fatalf("readPlainRequest(%s) error = %v", body, err)
		}
	}
}

func TestUnaryResponseRejectsTamperingAndDecompressionBomb(t *testing.T) {
	responseKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	body := encryptUnaryResponseForTest(
		t,
		base64.StdEncoding.EncodeToString(responseKey.EncapsulationKey().Bytes()),
		[]byte(`{"ok":true}`),
	)
	body[len(body)-1] ^= 1
	if _, err := decryptResponse(t.Context(), responseKey, body); !errors.Is(err, ErrInvalidE2EEResponse) {
		t.Fatalf("tampered response error = %v", err)
	}

	compressed := gzipForTest(t, make([]byte, 1025))
	if _, err := gunzipBounded(t.Context(), compressed, 1024); err == nil {
		t.Fatal("expected bounded decompression to reject oversized plaintext")
	}
}

func TestEncryptedStreamInteroperability(t *testing.T) {
	responseKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	initialization, streamKey := streamInitializationForTest(t, responseKey)
	event := encryptStreamEventForTest(t, streamKey, `data: {"id":"chunk","choices":[]}`)
	completion := encryptStreamEventForTest(t, streamKey, "data: [DONE]\n\n")
	outer := sseEnvelopeForTest(t, map[string]any{"e2e_init": initialization}) +
		sseEnvelopeForTest(t, map[string]any{"e2e": event}) +
		sseEnvelopeForTest(t, map[string]any{"e2e": completion}) +
		"data: [DONE]\n\n"

	var failures atomic.Int32
	reader := newStreamReader(strings.NewReader(outer), responseKey, func() { failures.Add(1) })
	decrypted, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read encrypted stream: %v", err)
	}
	want := "data: {\"id\":\"chunk\",\"choices\":[]}\n\ndata: [DONE]\n\n"
	if string(decrypted) != want {
		t.Fatalf("decrypted stream = %q, want %q", decrypted, want)
	}
	if failures.Load() != 0 {
		t.Fatalf("protocol failure callback count = %d", failures.Load())
	}
}

func TestEncryptedStreamAcceptsAuthenticatedCompletionMarker(t *testing.T) {
	responseKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	initialization, streamKey := streamInitializationForTest(t, responseKey)
	completion := encryptStreamEventForTest(t, streamKey, "data: [DONE]\n\n")
	outer := sseEnvelopeForTest(t, map[string]any{"e2e_init": initialization}) +
		sseEnvelopeForTest(t, map[string]any{"e2e": completion})
	decrypted, err := io.ReadAll(newStreamReader(strings.NewReader(outer), responseKey, nil))
	if err != nil {
		t.Fatalf("read encrypted completion marker: %v", err)
	}
	if string(decrypted) != "data: [DONE]\n\n" {
		t.Fatalf("decrypted completion = %q", decrypted)
	}
}

func TestEncryptedStreamClosesTransportAtAuthenticatedCompletionWithOuterMarker(t *testing.T) {
	responseKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	initialization, streamKey := streamInitializationForTest(t, responseKey)
	completion := encryptStreamEventForTest(t, streamKey, "data: [DONE]\n\n")
	stream := &completionTrackingReader{Reader: strings.NewReader(
		sseEnvelopeForTest(t, map[string]any{"e2e_init": initialization}) +
			sseEnvelopeForTest(t, map[string]any{"e2e": completion}) +
			"data: [DONE]\n\n",
	)}
	decrypted, err := io.ReadAll(newStreamReader(stream, responseKey, nil))
	if err != nil {
		t.Fatalf("read encrypted stream: %v", err)
	}
	if string(decrypted) != "data: [DONE]\n\n" || !stream.closed {
		t.Fatalf("completed stream = %q closed=%t", decrypted, stream.closed)
	}
}

func TestEncryptedStreamDiscardsPlaintextUsageAfterAuthenticatedCompletion(t *testing.T) {
	responseKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	initialization, streamKey := streamInitializationForTest(t, responseKey)
	completion := encryptStreamEventForTest(t, streamKey, "data: [DONE]\n\n")
	stream := &completionTrackingReader{Reader: strings.NewReader(
		sseEnvelopeForTest(t, map[string]any{"e2e_init": initialization}) +
			sseEnvelopeForTest(t, map[string]any{"e2e": completion}) +
			sseEnvelopeForTest(t, map[string]any{"usage": map[string]any{"total_tokens": 3}}) +
			"data: [DONE]\n\n",
	)}
	decrypted, err := io.ReadAll(newStreamReader(stream, responseKey, nil))
	if err != nil {
		t.Fatalf("read encrypted stream: %v", err)
	}
	if string(decrypted) != "data: [DONE]\n\n" || !stream.closed {
		t.Fatalf("completed stream = %q closed=%t", decrypted, stream.closed)
	}
}

func TestEncryptedStreamEmitsAuthenticatedUsageBeforeCompletion(t *testing.T) {
	responseKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	initialization, streamKey := streamInitializationForTest(t, responseKey)
	completion := encryptStreamEventForTest(t, streamKey, "data: [DONE]\n\n")
	usage := encryptStreamEventForTest(t, streamKey, `data: {"choices":[],"usage":{"total_tokens":3}}`)
	stream := &completionTrackingReader{Reader: strings.NewReader(
		sseEnvelopeForTest(t, map[string]any{"e2e_init": initialization}) +
			sseEnvelopeForTest(t, map[string]any{"e2e": usage}) +
			sseEnvelopeForTest(t, map[string]any{"e2e": completion}) +
			"data: [DONE]\n\n",
	)}
	decrypted, err := io.ReadAll(newStreamReader(stream, responseKey, nil))
	if err != nil {
		t.Fatalf("read encrypted stream: %v", err)
	}
	want := "data: {\"choices\":[],\"usage\":{\"total_tokens\":3}}\n\ndata: [DONE]\n\n"
	if string(decrypted) != want || !stream.closed {
		t.Fatalf("completed stream = %q closed=%t", decrypted, stream.closed)
	}
}

func TestEncryptedStreamRejectsUnauthenticatedCompletion(t *testing.T) {
	responseKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	initialization, _ := streamInitializationForTest(t, responseKey)
	outer := sseEnvelopeForTest(t, map[string]any{"e2e_init": initialization}) + "data: [DONE]\n\n"
	if _, err := io.ReadAll(newStreamReader(strings.NewReader(outer), responseKey, nil)); !errors.Is(err, ErrInvalidE2EEResponse) {
		t.Fatalf("unauthenticated completion error = %v", err)
	}
}

func TestEncryptedStreamDiscardsDataAfterAuthenticatedCompletion(t *testing.T) {
	responseKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	initialization, streamKey := streamInitializationForTest(t, responseKey)
	completion := encryptStreamEventForTest(t, streamKey, "data: [DONE]\n\n")
	stream := &completionTrackingReader{Reader: strings.NewReader(
		sseEnvelopeForTest(t, map[string]any{"e2e_init": initialization}) +
			sseEnvelopeForTest(t, map[string]any{"e2e": completion}) +
			"data: [DONE]\n\ndata: {\"unexpected\":true}\n\n",
	)}
	decrypted, err := io.ReadAll(newStreamReader(stream, responseKey, nil))
	if err != nil {
		t.Fatalf("read encrypted stream: %v", err)
	}
	if string(decrypted) != "data: [DONE]\n\n" || !stream.closed {
		t.Fatalf("completed stream = %q closed=%t", decrypted, stream.closed)
	}
}

type completionTrackingReader struct {
	*strings.Reader
	closed bool
}

func (r *completionTrackingReader) Close() error {
	r.closed = true
	return nil
}

func TestEncryptedStreamFailsClosed(t *testing.T) {
	responseKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	initialization, streamKey := streamInitializationForTest(t, responseKey)
	validInit := sseEnvelopeForTest(t, map[string]any{"e2e_init": initialization})
	validEvent := encryptStreamEventForTest(t, streamKey, `data: {"id":"chunk"}`)

	tests := map[string]string{
		"plaintext usage":  validInit + sseEnvelopeForTest(t, map[string]any{"usage": map[string]any{"prompt_tokens": 1}}),
		"plaintext error":  validInit + sseEnvelopeForTest(t, map[string]any{"e2e_error": map[string]any{"message": "private"}}),
		"unknown field":    validInit + "data: {\"unknown\":true}\n\n",
		"extra field":      validInit + "data: {\"e2e\":\"" + validEvent + "\",\"unknown\":true}\n\n",
		"duplicate init":   validInit + validInit,
		"data before init": sseEnvelopeForTest(t, map[string]any{"e2e": validEvent}),
		"truncated":        validInit,
		"done before init": "data: [DONE]\n\n",
		"newline injection": validInit + sseEnvelopeForTest(t, map[string]any{
			"e2e": encryptStreamEventForTest(t, streamKey, "data: {\"id\":\"x\"}\n\ndata: {\"id\":\"y\"}"),
		}),
		"non-object plaintext": validInit + sseEnvelopeForTest(t, map[string]any{
			"e2e": encryptStreamEventForTest(t, streamKey, "data: null"),
		}),
	}
	for name, outer := range tests {
		t.Run(name, func(t *testing.T) {
			var failures atomic.Int32
			reader := newStreamReader(strings.NewReader(outer), responseKey, func() { failures.Add(1) })
			if _, err := io.ReadAll(reader); !errors.Is(err, ErrInvalidE2EEResponse) {
				t.Fatalf("stream error = %v", err)
			}
			if failures.Load() != 1 {
				t.Fatalf("protocol failure callback count = %d", failures.Load())
			}
		})
	}
}

func TestEncryptedStreamBoundsOuterEvent(t *testing.T) {
	responseKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	outer := "data: " + strings.Repeat("x", maxEncryptedSSELine) + "\n"
	reader := newStreamReader(strings.NewReader(outer), responseKey, nil)
	if _, err := io.ReadAll(reader); !errors.Is(err, ErrInvalidE2EEResponse) {
		t.Fatalf("oversized event error = %v", err)
	}
}

func TestEncryptedStreamReportsRunningUsageOnce(t *testing.T) {
	responseKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		events []string
		want   int32
	}{
		"usage with output": {[]string{
			`data: {"choices":[{"delta":{"role":"assistant"}}],"usage":{"prompt_tokens":9,"completion_tokens":0}}`,
			`data: {"choices":[{"delta":{"content":"a"}}],"usage":{"prompt_tokens":9,"completion_tokens":1}}`,
		}, 1},
		"usage only at the end": {[]string{
			`data: {"choices":[{"delta":{"content":"a"}}],"usage":null}`,
			`data: {"choices":[],"usage":{"prompt_tokens":9,"completion_tokens":1}}`,
		}, 0},
		"usage without output tokens": {[]string{
			`data: {"choices":[{"delta":{"content":"a"}}],"usage":{"prompt_tokens":9}}`,
		}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			initialization, streamKey := streamInitializationForTest(t, responseKey)
			outer := sseEnvelopeForTest(t, map[string]any{"e2e_init": initialization})
			for _, event := range append(test.events, "data: [DONE]\n\n") {
				outer += sseEnvelopeForTest(t, map[string]any{"e2e": encryptStreamEventForTest(t, streamKey, event)})
			}
			var reports atomic.Int32
			reader := newStreamReader(strings.NewReader(outer), responseKey, nil)
			reader.observeUsage = func() { reports.Add(1) }
			if _, err := io.ReadAll(reader); err != nil {
				t.Fatal(err)
			}
			if reports.Load() != test.want {
				t.Fatalf("running usage reports = %d, want %d", reports.Load(), test.want)
			}
		})
	}
}

func TestEncryptedStreamCloseEndsAWaitingRead(t *testing.T) {
	responseKey, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	initialization, streamKey := streamInitializationForTest(t, responseKey)
	start := sseEnvelopeForTest(t, map[string]any{"e2e_init": initialization}) +
		sseEnvelopeForTest(t, map[string]any{"e2e": encryptStreamEventForTest(t, streamKey, `data: {"choices":[]}`)})
	source, upstream := io.Pipe()
	go func() { _, _ = io.WriteString(upstream, start) }()
	var failures atomic.Int32
	reader := newStreamReader(source, responseKey, func() { failures.Add(1) })
	buffer := make([]byte, 64*1024)
	if _, err := reader.Read(buffer); err != nil {
		t.Fatal(err)
	}
	read := make(chan error, 1)
	go func() {
		_, err := reader.Read(buffer)
		read <- err
	}()
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-read; !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("interrupted read = %v, want a closed stream", err)
	}
	if failures.Load() != 0 || reader.aead != nil {
		t.Fatalf("closing the stream counted %d protocol failures or kept its key", failures.Load())
	}
}

func decryptRequestForTest(t *testing.T, key *mlkem.DecapsulationKey768, body []byte) map[string]json.RawMessage {
	t.Helper()
	object, err := decryptRequestObjectForTest(key, body)
	if err != nil {
		t.Fatal(err)
	}
	return object
}

func decryptRequestObjectForTest(key *mlkem.DecapsulationKey768, body []byte) (map[string]json.RawMessage, error) {
	minimum := mlkem.CiphertextSize768 + nonceSize + chacha20poly1305.Overhead
	if len(body) < minimum {
		return nil, fmt.Errorf("encrypted request is too short: %d", len(body))
	}
	kemCiphertext := body[:mlkem.CiphertextSize768]
	nonce := body[mlkem.CiphertextSize768 : mlkem.CiphertextSize768+nonceSize]
	sharedKey, err := key.Decapsulate(kemCiphertext)
	if err != nil {
		return nil, err
	}
	symmetricKey, err := deriveKey(sharedKey, kemCiphertext, requestKeyInfo)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.New(symmetricKey)
	if err != nil {
		return nil, err
	}
	compressed, err := aead.Open(nil, nonce, body[mlkem.CiphertextSize768+nonceSize:], nil)
	if err != nil {
		return nil, err
	}
	plaintext, err := gunzipBounded(context.Background(), compressed, maxDecryptedResponse)
	if err != nil {
		return nil, err
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(plaintext, &object); err != nil {
		return nil, err
	}
	return object, nil
}

func gzipForTest(t *testing.T, plaintext []byte) []byte {
	t.Helper()
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return compressed.Bytes()
}

func encryptUnaryResponseForTest(t *testing.T, publicKeyBase64 string, plaintext []byte) []byte {
	t.Helper()
	publicKeyBytes, err := base64.StdEncoding.Strict().DecodeString(publicKeyBase64)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := mlkem.NewEncapsulationKey768(publicKeyBytes)
	if err != nil {
		t.Fatal(err)
	}
	sharedKey, kemCiphertext := publicKey.Encapsulate()
	symmetricKey, err := deriveKey(sharedKey, kemCiphertext, responseKeyInfo)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := chacha20poly1305.New(symmetricKey)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	compressed := gzipForTest(t, plaintext)
	body := append([]byte(nil), kemCiphertext...)
	body = append(body, nonce...)
	return aead.Seal(body, nonce, compressed, nil)
}

func streamInitializationForTest(t *testing.T, responseKey *mlkem.DecapsulationKey768) (string, []byte) {
	t.Helper()
	sharedKey, kemCiphertext := responseKey.EncapsulationKey().Encapsulate()
	streamKey, err := deriveKey(sharedKey, kemCiphertext, streamKeyInfo)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(kemCiphertext), streamKey
}

func encryptStreamEventForTest(t *testing.T, streamKey []byte, plaintext string) string {
	t.Helper()
	aead, err := chacha20poly1305.New(streamKey)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	sealed := aead.Seal(append([]byte(nil), nonce...), nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(sealed)
}

func sseEnvelopeForTest(t *testing.T, value map[string]any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return "data: " + string(encoded) + "\n\n"
}
