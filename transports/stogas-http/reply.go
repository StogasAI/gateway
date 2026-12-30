package stogashttp

import (
	"errors"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/plugins/redaction"
)

var errReplyMemory = errors.New("gateway memory cannot hold the changed reply")

// replyGrowth bounds the bytes that a redaction adds to a reply when it puts values back: the
// response limit, and the request's memory.
func replyGrowth(memory *requestMemoryLease) func(int) error {
	charged := 0
	return func(total int) error {
		if total > maxInferenceStreamResponseBytes {
			return stogas.ErrProviderResponseTooLarge
		}
		if !memory.ReserveResponse(int64(total-charged), 0) {
			return errReplyMemory
		}
		charged = total
		return nil
	}
}

// replyRedactionFailure is the failure of a request whose reply its redaction could not change or
// refused. An export keeps nothing of a refused reply.
func replyRedactionFailure(state *stogas.State, err error) *schemas.BifrostError {
	if errors.Is(err, errReplyMemory) {
		return streamMemoryCapacityError()
	}
	if refused := (*redaction.RefusedError)(nil); errors.As(err, &refused) {
		state.Export.Refused()
	}
	return stogas.ReplyRedactionError(state.Resolution, err)
}

// unaryReplyPayload is the response of a request that is no stream, as the caller gets it: the
// provider's reply, with its JSON text repaired when the request asks for that, and changed when
// a redaction of the request's policies changes replies. The export keeps the reply as it was before
// that redaction. A failure is the request's, and its state keeps it.
func unaryReplyPayload(state *stogas.State, memory *requestMemoryLease, reply *schemas.BifrostResponse) (encoded []byte, failure *schemas.BifrostError) {
	// A repaired text is JSON, which the redaction of a JSON reply expects.
	reply = stogas.HealReply(state, reply, replyGrowth(memory))
	var err error
	if state.Resolution.Messages {
		encoded, err = messagesReply(reply.ResponsesResponse, state.ServedModel())
	} else {
		encoded, err = marshalPayload(unaryResponsePayload(reply, state.ServedModel()))
	}
	if err != nil {
		failure := responseEncodingFailure()
		retainResponseFailure(state, failure)
		return nil, failure
	}
	state.Export.Response(encoded)
	replyRedaction := stogas.NewReplyRedaction(state, replyGrowth(memory))
	if replyRedaction == nil {
		return encoded, nil
	}
	changed, err := replyRedaction.Response(encoded)
	if err != nil {
		clear(encoded)
		failure := replyRedactionFailure(state, err)
		retainResponseFailure(state, failure)
		return nil, failure
	}
	if len(changed) == 0 || &changed[0] != &encoded[0] {
		clear(encoded)
	}
	return changed, nil
}
