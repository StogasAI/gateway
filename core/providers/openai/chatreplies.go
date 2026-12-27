package openai

import (
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/tidwall/gjson"
)

// joinTextParts makes one text of a whole reply whose content is a list of parts, as Mistral Medium 3.5
// writes it on Azure when it reasons, or refers to a tool or a tool's result. The reasoning goes to its own
// field. Chat Completions has no part for such a reference, and Azure itself leaves the references of
// Mistral Large 3 out of a whole reply. schemas/contentparts.go joins the parts of a stream.
func joinTextParts(reply *schemas.BifrostChatResponse) {
	for index := range reply.Choices {
		choice := reply.Choices[index].ChatNonStreamResponseChoice
		if choice == nil || choice.Message == nil || choice.Message.Content == nil || choice.Message.Content.ContentBlocks == nil {
			continue
		}
		text, reasoning := joinedParts(choice.Message.Content.ContentBlocks)
		choice.Message.Content = &schemas.ChatMessageContent{ContentStr: &text}
		if reasoning == "" {
			continue
		}
		assistant := choice.Message.ChatAssistantMessage
		if assistant == nil {
			assistant = &schemas.ChatAssistantMessage{}
			choice.Message.ChatAssistantMessage = assistant
		}
		if assistant.Reasoning == nil {
			assistant.Reasoning = &reasoning
			assistant.ReasoningDetails = []schemas.ChatReasoningDetails{{Type: schemas.BifrostReasoningDetailsTypeText, Text: &reasoning}}
		}
	}
}

// joinedParts joins the texts among parts of a message's content, and those of its reasoning.
func joinedParts(parts []schemas.ChatContentBlock) (text, reasoning string) {
	var words, thoughts strings.Builder
	for _, part := range parts {
		switch {
		case part.Type == schemas.ChatContentBlockTypeText && part.Text != nil:
			words.WriteString(*part.Text)
		case part.Type == schemas.ChatContentBlockTypeThinking:
			for _, piece := range gjson.ParseBytes(part.Thinking).Array() {
				thoughts.WriteString(piece.Get("text").String())
			}
		}
	}
	return words.String(), thoughts.String()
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
	}
}
