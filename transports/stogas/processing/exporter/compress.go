package exporter

import (
	"io"

	"github.com/klauspost/compress/gzip"
)

const (
	// Compressed output grows in pieces of this size, each admitted before it is
	// written.
	compressedPiece = 32 << 10
	// The compressor keeps nothing between writes, so no pool holds text of a
	// record. With the buffer that copies the records, it takes 64 KiB where the
	// fastest level with state takes 850, and reached 85 percent or more of that
	// level's ratio on recorded replies.
	compressorBytes = 64 << 10
)

// pack compresses what a delivery sends into one gzip member, held by a record
// of its own that every attempt sends, and returns it with the entries that it
// holds. It fails when no record is left or memory admission refuses it. pause
// lets others go first between two pieces of a large record, and ends the work
// with its error.
func (e *Engine) pack(entries []entry, pause func() error) (*record, []entry, error) {
	first := entries[0].record
	scratch := e.reserve(first.organization)
	defer scratch.release()
	if !scratch.grow(compressorBytes) {
		return nil, entries, errMemory
	}
	for {
		live, _ := unreleased(entries)
		if len(live) == 0 {
			return nil, nil, errRecordReleased
		}
		packed := &record{organization: first.organization, requestID: first.requestID, fields: first.fields, reservation: e.reserve(first.organization)}
		output := pieces{reservation: packed.reservation}
		writer, err := gzip.NewWriterLevel(&output, gzip.StatelessCompression)
		if err == nil {
			_, err = io.Copy(writer, pausedReader{&deliveryBody{entries: live}, pause})
		}
		if err == nil {
			err = writer.Close()
		}
		packed.payloads[formJSON].parts = output.parts
		packed.seal()
		if err == nil {
			return packed, live, nil
		}
		packed.release()
		// Reclaim can take a record while it is read. The others still go.
		if err != errRecordReleased {
			return nil, live, err
		}
	}
}

// pausedReader pauses before each piece that it reads.
type pausedReader struct {
	io.Reader
	pause func() error
}

func (r pausedReader) Read(data []byte) (int, error) {
	if err := r.pause(); err != nil {
		return 0, err
	}
	return r.Reader.Read(data)
}

// pieces collects output in admitted memory.
type pieces struct {
	reservation *reservation
	parts       [][]byte
}

func (p *pieces) Write(data []byte) (int, error) {
	written := 0
	for written < len(data) {
		last := len(p.parts) - 1
		if last < 0 || len(p.parts[last]) == compressedPiece {
			if !p.reservation.grow(compressedPiece) {
				return written, errMemory
			}
			p.parts = append(p.parts, make([]byte, 0, compressedPiece))
			last++
		}
		piece := p.parts[last]
		n := copy(piece[len(piece):compressedPiece], data[written:])
		p.parts[last] = piece[:len(piece)+n]
		written += n
	}
	return written, nil
}
