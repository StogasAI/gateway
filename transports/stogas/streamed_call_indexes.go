package stogas

import (
	"slices"

	"github.com/maximhq/bifrost/core/schemas"
)

// streamedCallIndexes numbers apart the tool calls of a Chat Completions stream whose server streams
// several calls at one index, as Gemma 4's on Google Cloud does at index 0: the first delta of each
// call names the function under its own ID, and the arguments follow in deltas with neither (capture
// google-cloud/chat-completions-fields). A client joins deltas by index, as the API defines, so it
// would get such calls as one call with their arguments run together. A delta that names a function
// under an ID other than the one at its index starts a new call at the next free index, and the
// later deltas at that index follow it there. The indexes of a server that numbers its calls apart
// stay as they are. A stream has one choice, because the gateway refuses n other than 1.
type streamedCallIndexes struct {
	calls map[uint16]streamedCallIndex // by the index that the server sent
	next  uint16                       // above every index that the client has seen
}

type streamedCallIndex struct {
	id    string
	index uint16 // as the client sees it
}

func (indexes *streamedCallIndexes) number(response *schemas.BifrostChatResponse) {
	if response == nil {
		return
	}
	for _, choice := range response.Choices {
		stream := choice.ChatStreamResponseChoice
		if stream == nil || stream.Delta == nil || len(stream.Delta.ToolCalls) == 0 {
			continue
		}
		if indexes.calls == nil {
			indexes.calls = map[uint16]streamedCallIndex{}
		}
		for position := range stream.Delta.ToolCalls {
			call := &stream.Delta.ToolCalls[position]
			id := ""
			if call.ID != nil {
				id = *call.ID
			}
			current, known := indexes.calls[call.Index]
			switch {
			case !known:
				current = streamedCallIndex{id: id, index: max(call.Index, indexes.next)}
			case id != "" && current.id == "":
				current.id = id
			case id != "" && id != current.id && call.Function.Name != nil && *call.Function.Name != "":
				current = streamedCallIndex{id: id, index: indexes.next}
			}
			indexes.calls[call.Index] = current
			indexes.next = max(indexes.next, current.index+1)
			call.Index = current.index
		}
		stream.Delta.ToolCalls = joinCallDeltas(stream.Delta.ToolCalls)
	}
}

// joinCallDeltas leaves a chunk with one delta for each call. Qwen3 on Amazon Bedrock sends a call
// and the start of its arguments as two deltas of one chunk (capture
// aws/chat-completions-in-region-fields), which a client that takes the list of a chunk for its
// calls, as earlier releases of OpenAI's Python client do, would read as two calls.
func joinCallDeltas(calls []schemas.ChatAssistantMessageToolCall) []schemas.ChatAssistantMessageToolCall {
	joined := calls[:0]
	for _, call := range calls {
		at := slices.IndexFunc(joined, func(other schemas.ChatAssistantMessageToolCall) bool { return other.Index == call.Index })
		onlyArguments := call.Function.Name == nil && call.Custom == nil && len(call.ExtraContent) == 0 &&
			(call.ID == nil || at >= 0 && joined[at].ID != nil && *call.ID == *joined[at].ID)
		if at >= 0 && onlyArguments {
			joined[at].Function.Arguments += call.Function.Arguments
			continue
		}
		joined = append(joined, call)
	}
	return joined
}
