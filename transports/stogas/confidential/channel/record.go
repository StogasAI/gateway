// Package channel carries binary encrypted sessions. The public Rust verifier
// owns cryptography, ratcheting, record rules and authenticated request admission.
package channel

import (
	"encoding/binary"
	verifier "github.com/StogasAI/stogas/go"
)

const (
	MaxRecordBytes      = 64 * 1024
	RecordOverhead      = 4 + 1 + 16
	MaxRecordPlaintext  = MaxRecordBytes - RecordOverhead
	MaxRequestBodyBytes = 128 * 1024 * 1024
)

var (
	ErrRecord         = verifier.ErrChannelRecord
	ErrAuthentication = verifier.ErrChannelAuthentication
	ErrRecordLimit    = verifier.ErrChannelLimit
	ErrClosed         = verifier.ErrClosed
	ErrTruncated      = verifier.ErrChannelTruncated
)

type Kind byte

const (
	Metadata Kind = 1
	Data     Kind = 2
	Finished Kind = 3
	// Padding is a record without content. Its zeros complete the size of a message, and without any
	// it only keeps the connection alive.
	Padding Kind = 4
)

// RecordSize bounds the transport's read allocation before calling the core.
func RecordSize(prefix []byte) (int, error) {
	if len(prefix) != 4 {
		return 0, ErrRecord
	}
	size := binary.BigEndian.Uint32(prefix)
	if size < RecordOverhead || size > MaxRecordBytes {
		return 0, ErrRecord
	}
	return int(size), nil
}
