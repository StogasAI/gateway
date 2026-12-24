package stogas

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// bedrockResponses reports whether a request runs on Bedrock's Responses API.
func bedrockResponses(state *State) bool {
	if state == nil || state.Resolution == nil {
		return false
	}
	switch state.Resolution.CoreProvider() {
	case catalog.CoreProviderAWSResponses, catalog.CoreProviderAWSOpenAIResponses:
		return true
	}
	return false
}

// bedrockReply gives a reply of Bedrock's Responses API the form of every other provider's
// (nameCall, drops). Each index is one of the provider's output.
type bedrockReply struct {
	// namespaces holds the client's own name of each namespace that Bedrock got under another
	// (catalog.ResolvedRequest.RenameReservedNamespaces).
	namespaces map[string]string
	// id is the reply's own ID, which the first event of a stream brings.
	id string
	// itemIDs holds the ID of each call that came without one.
	itemIDs map[int]string
	// call is the tool call that a client gets that asked for at most one, once the reply starts it,
	// and dropped are the calls after it, in order.
	call    *int
	dropped []int
}

// correct corrects a whole reply, or the reply that an event of a stream holds.
func (r *bedrockReply) correct(state *State, reply *schemas.BifrostResponsesResponse) {
	if reply.ID != nil {
		r.id = *reply.ID
	}
	kept := make([]schemas.ResponsesMessage, 0, len(reply.Output))
	endsDropped := false
	for index := range reply.Output {
		item := &reply.Output[index]
		r.nameCall(index, item)
		if endsDropped = r.drops(state, index, item); !endsDropped {
			kept = append(kept, *item)
		}
	}
	if len(kept) == len(reply.Output) {
		return
	}
	reply.Output = kept
	// The output limit then cut a call that the client does not get, or ended the reply after it, so
	// the client has the whole reply that it asked for (toolCallFinishReason).
	if endsDropped && reply.IncompleteDetails != nil && reply.IncompleteDetails.Reason == "max_output_tokens" {
		reply.Status, reply.IncompleteDetails = schemas.Ptr(schemas.ResponsesResponseStatusCompleted), nil
	}
}

// correctEvent corrects an event of a stream. The event of a dropped call becomes a ping, which
// reaches no client (eventWithoutResponsesForm).
func (r *bedrockReply) correctEvent(state *State, event *schemas.BifrostResponsesStreamResponse) {
	if reply := event.Response; reply != nil {
		r.correct(state, reply)
		if event.Type == schemas.ResponsesStreamResponseTypeIncomplete && reply.Status != nil && *reply.Status == schemas.ResponsesResponseStatusCompleted {
			event.Type = schemas.ResponsesStreamResponseTypeCompleted
		}
		return
	}
	if event.OutputIndex == nil {
		return
	}
	index := *event.OutputIndex
	r.nameCall(index, event.Item)
	if id, ok := r.itemIDs[index]; ok && event.ItemID != nil {
		event.ItemID = &id
	}
	if r.drops(state, index, event.Item) {
		*event = schemas.BifrostResponsesStreamResponse{
			Type: schemas.ResponsesStreamResponseTypePing, SequenceNumber: event.SequenceNumber, ExtraFields: event.ExtraFields,
		}
		return
	}
	before, _ := slices.BinarySearch(r.dropped, index)
	event.OutputIndex = schemas.Ptr(index - before)
}

// numberedCalls are the calls that Bedrock numbers, with the prefix of their items' IDs. A computer
// call comes with an ID of its own.
var numberedCalls = map[schemas.ResponsesMessageType]string{
	schemas.ResponsesMessageTypeFunctionCall:   "fc_",
	schemas.ResponsesMessageTypeCustomToolCall: "ctc_",
	schemas.ResponsesMessageTypeToolSearchCall: "tsc_",
}

// nameCall gives a tool call the client's own namespace, and an ID that no other call of its
// conversation has. Bedrock numbers the calls of each reply anew, as call_0 and call_1, so the second
// reply of an agent's turn repeats the first one's, and a request with two calls under one ID is
// refused. Bedrock also returns calls without the ID of their item. The same reply always gets the
// same IDs, and Bedrock takes any ID back.
func (r *bedrockReply) nameCall(index int, item *schemas.ResponsesMessage) {
	if item == nil || item.Type == nil || item.ResponsesToolMessage == nil {
		return
	}
	prefix, numbered := numberedCalls[*item.Type]
	if !numbered {
		return
	}
	// Core sends a tool search call on as the bytes that it read, unless they are gone.
	*item = item.WithoutPreservedBytes()
	call := item.ResponsesToolMessage
	if call.Namespace != nil {
		if own, ok := r.namespaces[*call.Namespace]; ok {
			call.Namespace = &own
		}
	}
	sum := sha256.Sum256([]byte(r.id + "\x00" + strconv.Itoa(index)))
	name := hex.EncodeToString(sum[:12])
	call.CallID = schemas.Ptr("call_" + name)
	if item.ID == nil || *item.ID == "" {
		if r.itemIDs == nil {
			r.itemIDs = map[int]string{}
		}
		r.itemIDs[index] = prefix + name
		item.ID = schemas.Ptr(prefix + name)
	}
}

// drops reports whether the client does not get an item: a tool call after the first, when it asked
// for at most one, as in keepFirstToolCall.
func (r *bedrockReply) drops(state *State, index int, item *schemas.ResponsesMessage) bool {
	if slices.Contains(r.dropped, index) {
		return true
	}
	if !clientToolCall(item) || !oneToolCall(state) {
		return false
	}
	if r.call == nil {
		r.call = &index
	}
	if *r.call == index {
		return false
	}
	r.dropped = append(r.dropped, index)
	state.droppedToolCalls = true
	return true
}

func clientToolCall(item *schemas.ResponsesMessage) bool {
	return item != nil && item.Type != nil &&
		(*item.Type == schemas.ResponsesMessageTypeFunctionCall || *item.Type == schemas.ResponsesMessageTypeCustomToolCall)
}
