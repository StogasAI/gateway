package exporter

import (
	"bytes"
	"io"

	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/s2"
)

// blockBytes is as much of a text as one block of it packs. Blocks of twice as much make a coding agent's requests
// 4 percent smaller, and whoever reads one holds it whole.
const blockBytes = 64 << 10

// packed is a text in blocks that S2 compressed each by itself, in which records wait for their destinations. A
// coding agent's requests take 0.42 of their size so, and gzip makes them a fifth smaller still, but takes 2.4 times as long
// to write and 3 times as long to read.
type packed struct {
	blocks [][]byte
	size   int64 // of the text
}

// pack packs a text that has several parts. Its error is that of pause, which lets others go first between two blocks.
func pack(parts [][]byte, pause func() error) (packed, error) {
	var text packed
	for _, part := range parts {
		text.size += int64(len(part))
	}
	block := make([]byte, 0, min(text.size, blockBytes))
	scratch := make([]byte, s2.MaxEncodedLen(cap(block)))
	left := text.size
	for _, part := range parts {
		for len(part) > 0 {
			n := min(len(part), cap(block)-len(block))
			block, part, left = append(block, part[:n]...), part[n:], left-int64(n)
			if len(block) < cap(block) && left > 0 {
				continue
			}
			text.blocks = append(text.blocks, bytes.Clone(s2.Encode(scratch, block)))
			clear(block)
			block = block[:0]
			if err := pause(); err != nil {
				return packed{}, err
			}
		}
	}
	return text, nil
}

// held is what the packed text takes.
func (p packed) held() (bytes int) {
	for _, block := range p.blocks {
		bytes += cap(block)
	}
	return bytes
}

// outgoing reads what a request sends of some records, one after another.
type outgoing struct {
	entries []entry
	part    int    // the next one of the first entry
	rest    []byte // what is left of the part before
	block   []byte
}

func (o *outgoing) Read(data []byte) (int, error) {
	for len(o.rest) == 0 {
		if len(o.entries) == 0 {
			return 0, io.EOF
		}
		if err := o.next(); err != nil {
			return 0, err
		}
	}
	n := copy(data, o.rest)
	o.rest = o.rest[n:]
	return n, nil
}

func (o *outgoing) next() (err error) {
	e := o.entries[0]
	blocks := e.record.texts[e.form].blocks
	o.part++
	switch at := o.part - 2; {
	case at < 0:
		o.rest = e.before
	case at < len(blocks):
		o.block, err = s2.Decode(o.block[:cap(o.block)], blocks[at])
		o.rest = o.block
	default:
		o.rest, o.entries, o.part = e.after, o.entries[1:], 0
	}
	return err
}

// compress makes one gzip member of a text, which takes about as many bytes as expected. The compressor keeps
// nothing between two writes, so it takes 64 KiB with its buffer, where the fastest level that does takes 850, and
// reached 85 percent or more of that level's ratio on recorded replies.
func compress(text io.Reader, expected int64, pause func() error) ([]byte, error) {
	var member bytes.Buffer
	member.Grow(int(expected))
	writer, err := gzip.NewWriterLevel(&member, gzip.StatelessCompression)
	if err != nil {
		return nil, err
	}
	if _, err := io.Copy(writer, pausedReader{text, pause}); err != nil {
		return nil, err
	}
	err = writer.Close()
	return member.Bytes(), err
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
