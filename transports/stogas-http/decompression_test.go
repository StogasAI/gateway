package stogashttp

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

func TestRequestCodecsBoundDecodedOutputAndReleaseScratch(t *testing.T) {
	payload := bytes.Repeat([]byte("private text "), 10000)
	for _, encoding := range []string{"gzip", "deflate", "br", "zstd"} {
		t.Run(encoding, func(t *testing.T) {
			var encoded bytes.Buffer
			var writer io.WriteCloser
			switch encoding {
			case "gzip":
				writer = gzip.NewWriter(&encoded)
			case "deflate":
				writer = zlib.NewWriter(&encoded)
			case "br":
				writer = brotli.NewWriter(&encoded)
			case "zstd":
				var err error
				writer, err = zstd.NewWriter(&encoded)
				if err != nil {
					t.Fatal(err)
				}
			}
			if _, err := writer.Write(payload); err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			for _, maximum := range []int{len(payload) - 1, len(payload), len(payload) + 1} {
				admission := newRequestMemoryAdmission()
				lease, ok := admission.acquire(encoded.Cap())
				if !ok {
					t.Fatal("initial reservation")
				}
				decoded, err := decompressRequestBody(encoded.Bytes(), encoding, maximum, lease)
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
		return decompressRequestBody(encoded, "zstd", maximum, lease)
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
