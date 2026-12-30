package stogashttp

import (
	"errors"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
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

// unaryReplyPayload is the response of a request that is no stream: the provider's reply, with its JSON
// text repaired when the request asks for that, and as the caller gets it, which is changed when a
// redaction of the request's policies changes replies. The export keeps the reply as it was before that
// redaction. A failure is the request's, and its state keeps it.
func unaryReplyPayload(state *stogas.State, memory *requestMemoryLease, response *schemas.BifrostResponse) (reply, payload []byte, failure *schemas.BifrostError) {
	// A repaired text is JSON, which the redaction of a JSON reply expects.
	response = stogas.HealReply(state, response, replyGrowth(memory))
	var err error
	if state.Resolution.Messages {
		reply, err = messagesReply(state, response.ResponsesResponse)
	} else {
		reply, err = marshalPayload(unaryResponsePayload(response, state.ServedModel()))
	}
	if err != nil {
		failure = responseEncodingFailure()
		retainResponseFailure(state, failure)
		return nil, nil, failure
	}
	state.Export.Response(reply)
	replyRedaction := stogas.NewReplyRedaction(state, replyGrowth(memory))
	if replyRedaction == nil {
		return reply, reply, nil
	}
	if payload, err = replyRedaction.Response(reply); err != nil {
		clear(reply)
		failure = replyRedactionFailure(state, err)
		retainResponseFailure(state, failure)
		return nil, nil, failure
	}
	return reply, payload, nil
}
