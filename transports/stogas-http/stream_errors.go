package stogashttp

import (
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// A stream that fails after its headers left ends with an error in the form of the client's
// interface: an event without a name on Chat Completions, Anthropic's error event on Messages, and
// on Responses the two that OpenAI sends, error and response.failed. OpenAI's SDKs raise the first,
// while clients such as Codex read only the second.

// openedResponse is the response that the events of a Responses stream have told its client of.
type openedResponse struct {
	id        string
	createdAt int
	// next is the sequence number that follows the last event that the client got.
	next int
}

// told keeps what an event that the client got says of its response.
func (r *openedResponse) told(event *schemas.BifrostResponsesStreamResponse) {
	if event == nil {
		return
	}
	r.next = event.SequenceNumber + 1
	if response := event.Response; response != nil && response.ID != nil && r.id == "" {
		r.id, r.createdAt = *response.ID, response.CreatedAt
	}
}

func usesResponses(state *stogas.State) bool {
	return state.Resolution.Route == catalog.RouteResponses && !state.Resolution.Messages
}

// streamErrorPayload is an error as the event that ends the client's stream states it.
func streamErrorPayload(state *stogas.State, opened openedResponse, response errorResponse) map[string]any {
	payload := clientErrorPayload(state, response.status, response.payload)
	if !usesResponses(state) {
		return payload
	}
	return map[string]any{"type": string(schemas.ResponsesStreamResponseTypeError), "sequence_number": opened.next, "error": payload["error"]}
}

// streamErrorFrames returns the event that ends the client's stream with an error, and what follows
// it on Responses. The second repeats what the client asked for, as every response does, so it can
// be large.
func streamErrorFrames(state *stogas.State, opened openedResponse, response errorResponse) (first, rest []byte) {
	payload := streamErrorPayload(state, opened, response)
	encoded, err := marshalPayload(payload)
	if err != nil {
		return nil, nil
	}
	defer clear(encoded)
	name, _ := payload["type"].(string)
	first = frameSSEEvent(name, encoded)
	if !usesResponses(state) {
		return first, nil
	}
	detail, _ := payload["error"].(map[string]any)
	code, _ := detail["code"].(string)
	message, _ := detail["message"].(string)
	failed, err := stogas.FailedResponse(state, schemas.ResponsesResponseError{Code: code, Message: message})
	if err != nil {
		return first, nil
	}
	if opened.id == "" {
		opened.id, opened.createdAt = "resp_"+state.RequestID, int(state.StartedAt.Unix())
	}
	failed.ID, failed.CreatedAt = &opened.id, opened.createdAt
	event := &schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeFailed, SequenceNumber: opened.next + 1, Response: failed}
	whole, err := marshalPayload(responsesStreamPayload(event, state.ServedModel()))
	if err != nil {
		return first, nil
	}
	defer clear(whole)
	return first, frameSSEEvent(string(event.Type), whole)
}

// exportStreamError adds the error that ends a stream to the events that an export keeps.
func exportStreamError(state *stogas.State, opened openedResponse, response errorResponse) {
	if !state.Export.Active() {
		return
	}
	encoded, err := marshalPayload(streamErrorPayload(state, opened, response))
	if err == nil {
		state.Export.ErrorEvent(encoded)
		clear(encoded)
	}
}
