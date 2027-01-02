package stogas

import (
	"bytes"
	"math/bits"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/processing"
)

// providerRequestBlock is the size that a provider request is a whole multiple of, as the requests
// of an encrypted session are, so that short prompts have one size.
const providerRequestBlock = 4096

// PaddedSize is the size that padding gives to content of this size: a whole number of blocks, or
// of the steps of Padmé (https://doi.org/10.2478/popets-2019-0056) where those are larger, which
// add at most a sixteenth. Fixed blocks would show the length of long content. The records of
// encrypted sessions follow the same rule. RFC 8467 recommends blocks over padding of a random
// length, which many observations average out.
func PaddedSize(size, block int) int {
	if size <= 0 {
		return 0
	}
	exponent := bits.Len(uint(size)) - 1
	step := max(block, 1<<max(0, exponent-bits.Len(uint(exponent))))
	return (size + step - 1) / step * step
}

// padProviderBody completes a provider request's JSON body with spaces after the document, which
// every JSON reader skips and no tokenizer sees. Without them, its size on the way to the provider
// would show what the padding of the client's own request hides.
func padProviderBody(body []byte) []byte {
	size := PaddedSize(len(body), providerRequestBlock)
	if cap(body) < size {
		// Growing the slice would reserve a quarter more, which the request holds until it ends.
		body = append(make([]byte, 0, size), body...)
	}
	return append(body, bytes.Repeat([]byte{' '}, size-len(body))...)
}

// clientGot is when the client got the first token and the first answer of its stream, when it gets the end of a paced
// one that ends now, and how long pacing held the first token, or nil where no pace held anything. Any other stream
// sends each event as it comes.
func (s *State) clientGot() (token, answer, end time.Time, pacing *processing.PacingMetrics) {
	if s.Paced == nil {
		return s.FirstTokenAt, s.FirstAnswerAt, time.Time{}, nil
	}
	now := time.Now()
	token, answer, end = s.Paced(s.FirstTokenAt, s.FirstAnswerAt, now)
	if !token.IsZero() || end.After(now) {
		pacing = &processing.PacingMetrics{FirstTokenDelayUS: processing.Microseconds(token.Sub(s.FirstTokenAt))}
	}
	return token, answer, end, pacing
}
