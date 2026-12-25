package stogas

import (
	"bytes"
	"math/bits"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/plugins"
)

// providerRequestBlock is the size that a padded provider request is a whole multiple of, as the
// requests of an encrypted session are, so that short prompts have one size.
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
// every JSON reader skips and no tokenizer sees.
func padProviderBody(state *State, body []byte) []byte {
	state.providerPaddingBytes = 0
	if !state.Resolution.Padding().ProviderRequest {
		return body
	}
	missing := PaddedSize(len(body), providerRequestBlock) - len(body)
	state.providerPaddingBytes = uint32(missing)
	return append(body, bytes.Repeat([]byte{' '}, missing)...)
}

// SetFirstTokenWrite records when the write that held a stream's first token for a padding
// interval ended. A stream without an interval writes each event as it comes and passes the
// zero time.
func (s *State) SetFirstTokenWrite(at time.Time) {
	if at.IsZero() || s.ttftAt.IsZero() {
		return
	}
	delay := plugins.Microseconds(at.Sub(s.ttftAt))
	s.firstTokenDelay = &delay
	if event := s.FinalEvent; event != nil && event.Plugins.Padding != nil {
		event.Plugins.Padding.FirstTokenDelayUS = s.firstTokenDelay
	}
}
