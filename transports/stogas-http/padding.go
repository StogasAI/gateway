package stogashttp

import (
	"bytes"
	"slices"
	"time"

	"github.com/maximhq/bifrost/transports/stogas"
)

// responseBlockBytes is what the size of a reply is rounded up to a multiple of, over ordinary HTTPS
// and attested TLS as in an encrypted session. An event that carries a text delta is shorter on every
// interface, so the events of an answer have one size whatever their tokens are.
const responseBlockBytes = 512

// pacedBytesPerSecond is what a paced stream sends whether or not tokens arrive. It holds about 130
// tokens a second in the events of Chat Completions, which are the longest. In an interval with more
// than that, the stream sends two or more blocks.
const pacedBytesPerSecond = 40 << 10

// pacedBlock is the size of each write of a stream that is written once in every interval.
func pacedBlock(interval time.Duration) int {
	size := int(pacedBytesPerSecond * interval / time.Second)
	return (size + responseBlockBytes - 1) / responseBlockBytes * responseBlockBytes
}

// responsePadding is what the reader of a reply skips.
type responsePadding int

const (
	// Nothing: the reader skips no byte, the reply is public, an encrypted session pads it, or its
	// request goes without.
	noPadding responsePadding = iota
	// Spaces after a JSON document.
	padJSON
	// Comments before the events of an event stream. A stream ends with its last event, and some
	// clients refuse what follows it.
	padEvents
)

// commentLineBytes bounds a line of padding, because some readers bound the lines of a stream.
const commentLineBytes = 4 << 10

// missing is how many bytes complete a write, or a whole reply, of this size to blocks of this size.
// It changes no event and no JSON value, so receipts, exports, logs and token counts are those of an
// unpadded reply.
func (p responsePadding) missing(size, block int) int {
	if p == noPadding {
		return 0
	}
	missing := stogas.PaddedSize(size, block) - size
	if p == padEvents && missing != 0 && missing < len(":\n\n") {
		// No comment is that short.
		missing = stogas.PaddedSize(size+len(":\n\n"), block) - size
	}
	return missing
}

// appendTo appends this many bytes of padding to data.
func (p responsePadding) appendTo(data []byte, missing int) []byte {
	data = slices.Grow(data, missing)
	if p != padEvents || missing == 0 {
		return append(data, bytes.Repeat([]byte{' '}, missing)...)
	}
	for missing > 0 {
		// A comment begins with a colon and ends the way an event does, so the last line needs
		// three bytes.
		line := missing
		if line > commentLineBytes {
			line = min(commentLineBytes, missing-len(":\n\n"))
		}
		missing -= line
		end := "\n"
		if missing == 0 {
			end = "\n\n"
		}
		data = append(data, ':')
		data = append(data, bytes.Repeat([]byte{' '}, line-len(end)-1)...)
		data = append(data, end...)
	}
	return data
}
