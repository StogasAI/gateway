package stogashttp

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"github.com/maximhq/bifrost/transports/stogas/providerio"
)

// decompressRequestBody calls pause between its steps, and ends with the error that pause returns.
func decompressRequestBody(encoded []byte, encoding string, maximum int, lease *requestMemoryLease, pause func() error) ([]byte, error) {
	if encoding == "zstd" {
		return decodeZstdBody(encoded, maximum, lease, pause)
	}
	raw := bytes.NewReader(encoded)
	var decoded io.Reader
	switch encoding {
	case "gzip":
		reader, err := gzip.NewReader(raw)
		if err != nil {
			return nil, err
		}
		defer reader.Close()
		decoded = reader
	case "deflate":
		reader, err := zlib.NewReader(raw)
		if err != nil {
			return nil, err
		}
		defer reader.Close()
		decoded = reader
	case "br":
		scratch := lease.admission.newLease(requestLifetimeMemory)
		if !scratch.growWithin(providerio.BrotliDecoderReservation, lease.admission.startBudgetBytes()) {
			return nil, errRequestMemoryCapacity
		}
		defer scratch.release()
		decoded = brotli.NewReader(raw)
	default:
		return nil, errors.New("unsupported content encoding")
	}
	// Decoder state and its reference to encoded bytes end before the caller
	// releases the compressed-body reservation and enters provider processing.
	return readAdmittedBody(pausingReader{decoded, pause}, maximum, lease, cap(encoded), -1)
}

// pausingReader pauses before each read of at most 1 MiB, which Brotli, the slowest codec,
// decompresses in about 3 ms.
type pausingReader struct {
	reader io.Reader
	pause  func() error
}

func (r pausingReader) Read(data []byte) (int, error) {
	if err := r.pause(); err != nil {
		return 0, err
	}
	return r.reader.Read(data[:min(len(data), 1<<20)])
}

const (
	// zstdBlockBytes is the most that one block of a frame holds.
	zstdBlockBytes = 128 << 10
	// zstdWindowBytes is the window that a frame of an HTTP body may name, whatever its size (RFC 9659).
	zstdWindowBytes = 8 << 20
)

// decodeZstdBody decodes into the body itself, which also serves as the decoder's window.
func decodeZstdBody(encoded []byte, maximum int, lease *requestMemoryLease, pause func() error) ([]byte, error) {
	decoder, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true), zstd.WithDecoderMaxMemory(uint64(max(maximum, zstdWindowBytes))), zstd.WithDecodeAllCapLimit(true))
	if err != nil {
		return nil, err
	}
	defer decoder.Close()
	var output []byte
	for capacity := min(32<<10, maximum); ; capacity = min(maximum, capacity*2) {
		if err := lease.resize(cap(encoded) + cap(output) + capacity); err != nil {
			return nil, err
		}
		output = make([]byte, 0, capacity)
		if lease.resize(cap(encoded)+cap(output)) != nil {
			panic("shrinking a live body lease failed")
		}
		decoded, err := decoder.DecodeAll(encoded, output)
		if err == nil {
			return decoded, nil
		}
		clearBody(output[:cap(output)])
		// The decoder can report a block that does not fit the output as a broken one. With room for a
		// whole block, only a broken one stops it.
		if !errors.Is(err, zstd.ErrDecoderSizeExceeded) && capacity-len(decoded) >= zstdBlockBytes {
			return nil, err
		}
		if capacity == maximum {
			return nil, errRequestBodyTooLarge
		}
		if err := pause(); err != nil {
			return nil, err
		}
	}
}
