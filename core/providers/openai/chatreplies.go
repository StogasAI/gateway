package openai

import (
	"slices"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
)

// joinTextParts makes one text of a whole reply whose content is a list of parts, as Mistral Medium 3.5
// writes it on Azure when it refers to a tool or a tool's result. Chat Completions has no part for such a
// reference, and Azure itself leaves the references of Mistral Large 3 out of a whole reply.
// schemas/contentparts.go joins the parts of a stream.
func joinTextParts(reply *schemas.BifrostChatResponse) {
	for index := range reply.Choices {
		choice := reply.Choices[index].ChatNonStreamResponseChoice
		if choice == nil || choice.Message == nil || choice.Message.Content == nil || choice.Message.Content.ContentBlocks == nil {
			continue
		}
		var text strings.Builder
		for _, part := range choice.Message.Content.ContentBlocks {
			if part.Type == schemas.ChatContentBlockTypeText && part.Text != nil {
				text.WriteString(*part.Text)
			}
		}
		choice.Message.Content = &schemas.ChatMessageContent{ContentStr: schemas.Ptr(text.String())}
	}
}

// streamedCallIndexes numbers the tool calls of each choice of a stream from 0 in the order in which they
// start. Gemma 4's server on Google Cloud gives a call the place of its function among the request's tools
// instead, so a lone call of the second function has the index 1, and two calls of one function share an
// index. A client joins deltas by index, as the API defines, so it would get those two as one call with
// their arguments run together. The first delta of a call has its ID and its function, and the arguments
// can follow in deltas without either: a delta with an ID other than the one at its index starts a new
// call, and the later deltas at that index follow it.
type streamedCallIndexes map[int]*choiceCalls // by the index of the choice

type choiceCalls struct {
	calls map[uint16]streamedCall // by the index that the server sent
	next  uint16                  // how many calls the client has seen
}

type streamedCall struct {
	id    string
	index uint16 // as the client sees it
}

func (indexes streamedCallIndexes) number(chunk *schemas.BifrostChatResponse) {
	for index := range chunk.Choices {
		choice := &chunk.Choices[index]
		stream := choice.ChatStreamResponseChoice
		if stream == nil || stream.Delta == nil || len(stream.Delta.ToolCalls) == 0 {
			continue
		}
		seen := indexes[choice.Index]
		if seen == nil {
			seen = &choiceCalls{calls: map[uint16]streamedCall{}}
			indexes[choice.Index] = seen
		}
		for position := range stream.Delta.ToolCalls {
			call := &stream.Delta.ToolCalls[position]
			id := ""
			if call.ID != nil {
				id = *call.ID
			}
			current, known := seen.calls[call.Index]
			switch {
			case !known, id != "" && current.id != "" && id != current.id:
				current = streamedCall{id: id, index: seen.next}
				seen.next++
			case current.id == "":
				current.id = id
			}
			seen.calls[call.Index] = current
			call.Index = current.index
		}
		stream.Delta.ToolCalls = joinCallDeltas(stream.Delta.ToolCalls)
	}
}

// joinCallDeltas leaves a chunk with one delta for each call. Qwen3 on Amazon Bedrock sends a call and the
// start of its arguments as two deltas of one chunk, which a client that takes the list of a chunk for its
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
