package stogas

import (
	"bytes"
	"math"
)

// PaddingBlockBytes is the size that padded data is a whole multiple of. An event that
// carries a text delta is shorter on every interface, so the events of an answer have one
// size whatever their tokens are. RFC 8467 recommends a fixed block over padding of a random
// length, which many observations average out.
const PaddingBlockBytes = 512

var paddingSpaces = bytes.Repeat([]byte{' '}, PaddingBlockBytes)

// padProviderBody completes a provider request's JSON body to whole blocks with spaces after
// the document, which every JSON reader skips and no tokenizer sees.
func padProviderBody(state *State, body []byte) []byte {
	state.providerPaddingBytes = 0
	if !state.Resolution.Padding().ProviderRequest {
		return body
	}
	missing := (PaddingBlockBytes - len(body)%PaddingBlockBytes) % PaddingBlockBytes
	state.providerPaddingBytes = uint32(missing)
	return append(body, paddingSpaces[:missing]...)
}

// SetResponsePadding records the bytes that padding added to the reply, which the record
// takes when the reply is sent.
func (s *State) SetResponsePadding(added int64) {
	s.responsePaddingBytes = uint32(min(max(added, 0), math.MaxUint32))
	if event := s.FinalEvent; event != nil && event.Plugins.Padding != nil {
		event.Plugins.Padding.ResponseBytes = s.responsePaddingBytes
	}
}
