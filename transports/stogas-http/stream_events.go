package stogashttp

import (
	"encoding/json"

	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// streamEvent is an event of a provider chunk. The export keeps payload. The
// client gets it without usage when withoutUsage is set, and nothing for an
// export-only event.
type streamEvent struct {
	name         string
	payload      any
	withoutUsage bool
	exportOnly   bool
	// responses is the Responses event that payload holds, or the chunk whose Claude event a
	// Messages stream's payload holds.
	responses *schemas.BifrostResponsesStreamResponse
}

// endsStream reports the last event of a Responses or Messages stream. A Chat Completions stream
// ends with [DONE], and each one that fails with an error.
func endsStream(event streamEvent) bool {
	switch event.name {
	case string(schemas.ResponsesStreamResponseTypeCompleted), string(schemas.ResponsesStreamResponseTypeIncomplete), "message_stop":
		return true
	default:
		return false
	}
}

// clientStreamChunks returns the chunks that the client gets for a chunk that the state took:
// the chunk itself, or the chunks that convert it for a bridged request.
func clientStreamChunks(bridge *stogas.BridgedStream, chunk *schemas.BifrostStreamChunk) ([]*schemas.BifrostStreamChunk, error) {
	if bridge == nil {
		return []*schemas.BifrostStreamChunk{chunk}, nil
	}
	return bridge.Convert(chunk)
}

// clientStreamEvents returns the events of the client's chunks.
func clientStreamEvents(state *stogas.State, chunks []*schemas.BifrostStreamChunk, includeChatUsage bool) []streamEvent {
	model, messages := state.ServedModel(), usesMessages(state)
	events := make([]streamEvent, 0, len(chunks))
	for _, chunk := range chunks {
		var event streamEvent
		var ok bool
		if messages && chunk.BifrostResponsesStreamResponse != nil {
			event, ok = messagesStreamEvent(chunk.BifrostResponsesStreamResponse, model)
		} else {
			event, ok = clientStreamEvent(chunk, model, includeChatUsage)
		}
		if ok {
			events = append(events, event)
		}
	}
	return events
}

// clientStreamEvent returns the event of a chunk on the client's interface,
// unless the chunk says nothing or is one that only core uses.
func clientStreamEvent(chunk *schemas.BifrostStreamChunk, model string, includeChatUsage bool) (streamEvent, bool) {
	switch {
	case chunk.BifrostChatResponse != nil:
		chat := chunk.BifrostChatResponse
		if chat.Usage == nil && len(chat.Choices) > 0 && stogas.EmptyChatChoices(chat) {
			return streamEvent{}, false
		}
		event := streamEvent{payload: publicResponsePayload(chat, model)}
		// Exports retain forced upstream usage even when the caller omits it.
		if !includeChatUsage && chat.Usage != nil {
			if len(chat.Choices) == 0 {
				event.exportOnly = true
			} else {
				event.withoutUsage = true
			}
		}
		return event, true
	case chunk.BifrostResponsesStreamResponse != nil:
		payload := responsesStreamPayload(chunk.BifrostResponsesStreamResponse, model)
		return streamEvent{name: string(chunk.BifrostResponsesStreamResponse.Type), payload: payload, responses: chunk.BifrostResponsesStreamResponse}, payload != nil
	default:
		return streamEvent{}, false
	}
}

// responsesStreamPayload is a Responses event as the client gets it, or nil
// for an event that only core uses.
func responsesStreamPayload(event *schemas.BifrostResponsesStreamResponse, model string) any {
	normalized := event.WithDefaults()
	if normalized == nil || stogas.SignatureEvent(event) {
		return nil
	}
	withStated(normalized.Response, event.Response)
	normalized.PartialImageBackground, normalized.PartialImageOutputFormat = event.PartialImageBackground, event.PartialImageOutputFormat
	normalized.PartialImageQuality, normalized.PartialImageSize = event.PartialImageQuality, event.PartialImageSize
	return publicResponsePayload(normalized, model)
}

func clientRequestedChatStreamUsage(state *stogas.State) bool {
	if state == nil || state.Resolution == nil || state.Resolution.Route != catalog.RouteChat {
		return false
	}
	optionsRaw := state.Resolution.RawBody()["stream_options"]
	if len(optionsRaw) == 0 {
		return false
	}
	var options struct {
		IncludeUsage *bool `json:"include_usage"`
	}
	return json.Unmarshal(optionsRaw, &options) == nil && options.IncludeUsage != nil && *options.IncludeUsage
}
