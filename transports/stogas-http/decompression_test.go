package stogashttp

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
)

var requestCodecs = []string{"gzip", "deflate", "br", "zstd"}

func encodeBody(t *testing.T, encoding string, body []byte) []byte {
	t.Helper()
	var encoded bytes.Buffer
	var writer io.WriteCloser
	var err error
	switch encoding {
	case "gzip":
		writer = gzip.NewWriter(&encoded)
	case "deflate":
		writer = zlib.NewWriter(&encoded)
	case "br":
		writer = brotli.NewWriter(&encoded)
	case "zstd":
		writer, err = zstd.NewWriter(&encoded)
	}
	if err == nil {
		_, err = writer.Write(body)
	}
	if err == nil {
		err = writer.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	return encoded.Bytes()
}

func TestRequestCodecsBoundDecodedOutputAndReleaseScratch(t *testing.T) {
	payload := bytes.Repeat([]byte("private text "), 10000)
	for _, encoding := range requestCodecs {
		t.Run(encoding, func(t *testing.T) {
			encoded := encodeBody(t, encoding, payload)
			for _, maximum := range []int{len(payload) - 1, len(payload), len(payload) + 1} {
				admission := newRequestMemoryAdmission()
				lease, ok := admission.acquire(cap(encoded))
				if !ok {
					t.Fatal("initial reservation")
				}
				decoded, err := decompressRequestBody(encoded, encoding, maximum, lease, func() error { return nil })
				if maximum < len(payload) {
					if !errors.Is(err, errRequestBodyTooLarge) {
						t.Fatalf("oversize %s=%v", encoding, err)
					}
				} else if err != nil || !bytes.Equal(decoded, payload) {
					t.Fatalf("decoded %s=%d bytes, %v", encoding, len(decoded), err)
				}
				if got := admission.reserved.Load(); got != lease.weight {
					t.Fatalf("decoder retained scratch: total=%d body=%d", got, lease.weight)
				}
				lease.release()
				if admission.reserved.Load() != 0 {
					t.Fatal("decoder leaked memory admission")
				}
			}
		})
	}
}

// A zstd body of any size and content arrives whole, also where its frame does not name its size, as
// a client that compresses while it sends writes it. A broken or cut one is never read as valid.
func TestZstdBodiesOfEverySizeArriveWhole(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	words := strings.Fields("the model answers a question about private data with tools and text in many languages")
	text, noise := make([]byte, 0, 3<<20), make([]byte, 3<<20)
	for len(text) < cap(text)-16 {
		text = append(append(text, words[random.IntN(len(words))]...), ' ')
	}
	for i := range noise {
		noise[i] = byte(random.Uint32())
	}
	writer, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	decode := func(encoded []byte, maximum int) ([]byte, error) {
		lease, _ := newRequestMemoryAdmission().acquire(cap(encoded))
		defer lease.release()
		return decompressRequestBody(encoded, "zstd", maximum, lease, func() error { return nil })
	}
	for name, source := range map[string][]byte{"text": text, "noise": noise, "zeros": make([]byte, 3<<20)} {
		sizes := []int{1, 1000, 2_500_000}
		for capacity := 32 << 10; capacity <= 2<<20; capacity *= 2 {
			sizes = append(sizes, capacity-1, capacity, capacity+1, capacity+zstdBlockBytes/2)
		}
		for _, size := range sizes {
			body := source[:size]
			// A flush after the first byte leaves the size of the frame unknown.
			var stream bytes.Buffer
			writer.Reset(&stream)
			_, _ = writer.Write(body[:1])
			_ = writer.Flush()
			_, _ = writer.Write(body[1:])
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			for form, encoded := range map[string][]byte{"with its size": writer.EncodeAll(body, nil), "without its size": stream.Bytes()} {
				for _, maximum := range []int{size, size + 1, 128 << 20} {
					if decoded, err := decode(encoded, maximum); err != nil || !bytes.Equal(decoded, body) {
						t.Errorf("%d bytes of %s %s, at most %d: %d bytes, %v", size, name, form, maximum, len(decoded), err)
					}
				}
				if _, err := decode(encoded, size-1); size > 1 && !errors.Is(err, errRequestBodyTooLarge) {
					t.Errorf("%d bytes of %s %s, at most %d: %v", size, name, form, size-1, err)
				}
				if decoded, err := decode(encoded[:len(encoded)-1], 128<<20); err == nil {
					t.Errorf("%d bytes of %s %s, cut: read %d bytes", size, name, form, len(decoded))
				}
				broken := bytes.Clone(encoded)
				broken[len(broken)*2/3] ^= 0x10
				if decoded, err := decode(broken, 128<<20); err == nil && !bytes.Equal(decoded, body) {
					t.Errorf("%d bytes of %s %s, broken: read %d other bytes", size, name, form, len(decoded))
				}
			}
		}
	}
}

// Decompression pauses between its steps, and ends where a pause does, such as when the caller left.
func TestDecompressionEndsAtAPause(t *testing.T) {
	payload := bytes.Repeat([]byte("private text "), 300_000)
	for _, encoding := range requestCodecs {
		encoded := encodeBody(t, encoding, payload)
		admission := newRequestMemoryAdmission()
		lease, _ := admission.acquire(cap(encoded))
		pauses := 0
		decoded, err := decompressRequestBody(encoded, encoding, 128<<20, lease, func() error {
			if pauses++; pauses == 4 {
				return context.Canceled
			}
			return nil
		})
		if decoded != nil || !errors.Is(err, context.Canceled) || pauses != 4 {
			t.Errorf("%s: %d bytes after %d pauses, %v", encoding, len(decoded), pauses, err)
		}
		if lease.release(); admission.reserved.Load() != 0 {
			t.Errorf("%s: left %d bytes of memory reserved", encoding, admission.reserved.Load())
		}
	}
}

// decodeBody reads the fields of a body in any encoding, and answers one that it cannot read. The
// request keeps its place only with its fields.
func TestDecodeBody(t *testing.T) {
	body := `{"model":"gpt-5"}`
	tests := []struct {
		name, encoding string
		body           []byte
		status         int
		message        string
	}{
		{"no encoding", "", []byte(body), http.StatusOK, ""},
		{"spaces and capitals around the encoding", " GZIP ", gzipBody(t, body), http.StatusOK, ""},
		{"a body in another encoding than it names", "gzip", []byte(body), http.StatusBadRequest, "The compressed request body is invalid."},
		{"a body over the size limit", "gzip", gzipBody(t, strings.Repeat("a", 4<<20+1)), http.StatusRequestEntityTooLarge, "The request body is too large. The maximum is 4 MiB after decompression."},
		{"too many messages", "", []byte(`{"messages":[` + strings.Repeat("0,", 100_000) + `0]}`), http.StatusRequestEntityTooLarge, "The request has too many messages or input items. The maximum is 100,000."},
		{"too many JSON values", "", []byte(`{"tools":[` + strings.Repeat("0,", 1_000_000) + `0]}`), http.StatusRequestEntityTooLarge, "The request has too many JSON values. The maximum is 1,000,000."},
		{"JSON that nests too deep", "", []byte(`{"tools":` + strings.Repeat("[", 128) + "0" + strings.Repeat("]", 128) + `}`), http.StatusRequestEntityTooLarge, "The JSON of the request is nested too deeply. The maximum is 128 levels."},
		{"an empty body", "gzip", gzipBody(t, ""), http.StatusBadRequest, "invalid_json"},
		{"JSON without fields", "gzip", gzipBody(t, `[]`), http.StatusBadRequest, "invalid_json"},
	}
	for _, encoding := range requestCodecs {
		tests = append(tests, struct {
			name, encoding string
			body           []byte
			status         int
			message        string
		}{encoding, encoding, encodeBody(t, encoding, []byte(body)), http.StatusOK, ""})
	}
	for _, test := range tests {
		server := &Server{config: stogas.Config{MaxRequestBodyMiB: 4}, share: newCPUShare()}
		refused := aboveLimits()
		ctx := newTestRequest(t)
		testRequestBody(ctx, test.body)
		ctx.request.Header.Set("Content-Encoding", test.encoding)
		fields, ok := server.decodeBody(ctx, apiCredential{Claims: &billing.APIKeyClaims{OrganizationID: "a"}})
		working := server.share.diagnostics().Working
		if test.status == http.StatusOK {
			if !ok || string(fields["model"]) != `"gpt-5"` || string(ctx.body) != body || ctx.request.Header.Get("Content-Encoding") != "" || working != 1 {
				t.Errorf("%s: fields %q, body %q, %d places taken", test.name, fields, ctx.body, working)
			}
			continue
		}
		if response := testResponse(ctx); ok || working != 0 || response.Code != test.status || !strings.Contains(response.Body.String(), test.message) {
			t.Errorf("%s: read: %t, %d places taken, answer %d %s", test.name, ok, working, response.Code, response.Body)
		}
		if counted := aboveLimits() - refused; counted == 1 != (test.status == http.StatusRequestEntityTooLarge) {
			t.Errorf("%s: counted %d requests above a limit", test.name, counted)
		}
	}
}

// aboveLimits is how many requests the diagnostics count above a limit on the size of a request.
func aboveLimits() (count uint64) {
	for _, series := range stogas.OperationalLogDiagnostics() {
		if series.Event == "request_above_limit" {
			count += series.Occurrences
		}
	}
	return count
}

// A compressed body of a few bytes can hold megabytes, so the request decompresses it only once it
// has its place, and counts from then on as the size that it has.
func TestCompressedBodyWaitsForItsPlace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := &Server{config: stogas.Config{MaxRequestBodyMiB: 128}, share: newCPUShare(), memory: newRequestMemoryAdmission()}
		share := server.share
		share.places, share.beside = 1, 0
		other, _ := shareRequest(smallRequest)
		held, err := share.enter(other, "other", len(other.body))
		if err != nil {
			t.Fatal(err)
		}
		ctx := newTestRequest(t)
		ctx.memory.release()
		body := gzipBody(t, `{"input":"`+strings.Repeat("a", largeRequest)+`"}`)
		testRequestBody(ctx, body)
		ctx.memory, _ = server.memory.acquire(cap(body))
		ctx.request.Header.Set("Content-Encoding", "gzip")
		read := make(chan bool, 1)
		go func() {
			_, ok := server.decodeBody(ctx, apiCredential{Claims: &billing.APIKeyClaims{OrganizationID: "a"}})
			read <- ok
		}()
		synctest.Wait()
		if got := share.diagnostics(); got.Waiting != 1 || len(ctx.body) > 1<<16 || server.memory.reserved.Load() != minimumRequestWeightBytes {
			t.Fatalf("before its place: body of %d bytes, %d bytes of memory, diagnostics %+v", len(ctx.body), server.memory.reserved.Load(), got)
		}
		held.leave()
		if !<-read || len(ctx.body) < largeRequest || server.memory.reserved.Load() < bodyMemoryWeight(largeRequest) {
			t.Fatalf("body of %d bytes, %d bytes of memory: %s", len(ctx.body), server.memory.reserved.Load(), testResponse(ctx).Body)
		}
		if working := share.orgs["a"].working; working[shareClass(smallRequest)] != 0 || working[shareClass(largeRequest)] != 1 {
			t.Fatalf("places by size %v", working)
		}
		// A place that a smaller request took is free for the next one.
		ctx.share.leave()
		if got := share.diagnostics(); got.Working != 0 || share.orgs["a"].runs(shareClasses-1) != 0 {
			t.Fatalf("diagnostics %+v, places by size %v", got, share.orgs["a"].working)
		}
		ctx.memory.release()
	})
}
