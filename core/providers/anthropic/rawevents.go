package anthropic

import "github.com/maximhq/bifrost/core/schemas"

type rawEventsKeyType struct{}

var rawEventsKey = rawEventsKeyType{}

// CarryRawEvents has a Responses stream that captures raw replies carry each of Claude's events in
// its place, one to a chunk: an event that becomes no chunk, such as a signature, goes on a chunk
// of its own (response.provider_raw_event). Core otherwise attaches such an event to a later chunk
// or leaves it out, so a caller that gives a client Claude's own stream would change its order.
func CarryRawEvents(ctx *schemas.BifrostContext) {
	ctx.SetValue(rawEventsKey, true)
}

func carriesRawEvents(ctx *schemas.BifrostContext) bool {
	carries, _ := ctx.Value(rawEventsKey).(bool)
	return carries
}

func rawEventChunk(sequence int) []*schemas.BifrostResponsesStreamResponse {
	return []*schemas.BifrostResponsesStreamResponse{{
		Type: schemas.ResponsesStreamResponseTypeProviderRawEvent, SequenceNumber: sequence,
	}}
}
