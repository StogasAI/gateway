package stogas

import (
	"crypto/sha512"
	"encoding/hex"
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

// bedrockReply names the calls of a reply of Bedrock's Responses API.
type bedrockReply struct {
	// id is the reply's own ID, which the first event of a stream brings.
	id string
	// itemIDs holds the ID of each call that came without one, by its place in the output.
	itemIDs map[int]string
}

// nameCalls names the calls of a whole reply, or of the reply that an event of a stream holds.
func (r *bedrockReply) nameCalls(reply *schemas.BifrostResponsesResponse) {
	if reply.ID != nil {
		r.id = *reply.ID
	}
	for index := range reply.Output {
		r.nameCall(index, &reply.Output[index])
	}
}

// nameEventCalls names the calls of an event of a stream.
func (r *bedrockReply) nameEventCalls(event *schemas.BifrostResponsesStreamResponse) {
	if event.Response != nil {
		r.nameCalls(event.Response)
	}
	if event.OutputIndex == nil {
		return
	}
	r.nameCall(*event.OutputIndex, event.Item)
	if id, ok := r.itemIDs[*event.OutputIndex]; ok && event.ItemID != nil {
		event.ItemID = &id
	}
}

// numberedCalls are the calls that Bedrock numbers, with the prefix of their items' IDs. A computer
// call comes with an ID of its own.
var numberedCalls = map[schemas.ResponsesMessageType]string{
	schemas.ResponsesMessageTypeFunctionCall:   "fc_",
	schemas.ResponsesMessageTypeCustomToolCall: "ctc_",
	schemas.ResponsesMessageTypeToolSearchCall: "tsc_",
}

// nameCall gives a tool call an ID that no other call of its conversation has. Bedrock numbers the
// calls of each reply anew, as call_0 and call_1, so the second reply of an agent's turn repeats the
// first one's, and a request with two calls under one ID is refused. Bedrock also returns calls
// without the ID of their item. The same reply always gets the same IDs, and Bedrock takes any ID
// back.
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
	sum := sha512.Sum512([]byte(r.id + "\x00" + strconv.Itoa(index)))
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
