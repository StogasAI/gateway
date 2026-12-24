package stogas

import (
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/schemaforms"
	"github.com/tidwall/gjson"
)

// jsonAnswer turns the call by which an open model gives its answer in JSON beside functions (schemaforms.ForChat)
// into the text that the client asked for. As with Gemini, a client reads one answer, so the first counts, and no
// text beside it. An answer behind a call of the client's can't know what that brings, so it is none. A stream keeps
// its text until the end, because an answer can still follow it.
type jsonAnswer struct {
	by schemaforms.Answer
	// calls hold the index that the client gets for each call of the provider's, or what the call is instead, asked
	// is how many the client gets, and given reports that one gave the answer.
	calls map[uint16]int
	asked int
	given bool
	// text is what a stream has brought beside the calls, and answer what the client does not have yet of the answer.
	text, answer strings.Builder
}

const (
	givesAnswer = -1 // The call that gives the answer,
	givesNone   = -2 // and one that gives another, or gives it too early.
)

// read changes a whole reply.
func (a *jsonAnswer) read(response *schemas.BifrostChatResponse) {
	if a.by.Function == "" || response == nil {
		return
	}
	for index := range response.Choices {
		choice := &response.Choices[index]
		if choice.ChatNonStreamResponseChoice == nil || choice.Message == nil {
			continue
		}
		message := choice.Message
		if message.ChatAssistantMessage != nil {
			for position := range message.ToolCalls {
				message.ToolCalls[position].Index = uint16(position) // Google Cloud's servers number them otherwise.
			}
			message.ToolCalls = a.take(message.ToolCalls)
		}
		if a.given {
			text := a.rest(choice)
			message.Content = &schemas.ChatMessageContent{ContentStr: &text}
		} else if content := message.Content; content != nil && content.ContentStr != nil {
			text := a.by.ReadText(*content.ContentStr)
			message.Content = &schemas.ChatMessageContent{ContentStr: &text}
		}
	}
}

// readChunk changes a chunk of a stream.
func (a *jsonAnswer) readChunk(response *schemas.BifrostChatResponse) {
	if a.by.Function == "" || response == nil {
		return
	}
	for index := range response.Choices {
		choice := &response.Choices[index]
		if choice.ChatStreamResponseChoice == nil || choice.Delta == nil {
			continue
		}
		delta := choice.Delta
		if delta.Content != nil {
			a.text.WriteString(*delta.Content)
			delta.Content = nil
		}
		delta.ToolCalls = a.take(delta.ToolCalls)
		text, ended := "", choice.FinishReason != nil
		switch {
		case a.given && (ended || !a.by.InText):
			text = a.rest(choice)
		case ended && !a.given:
			text = a.by.ReadText(drain(&a.text))
		}
		if text != "" {
			delta.Content = &text
		}
	}
}

// take returns the calls that the client gets, and keeps what the others hold of the answer.
func (a *jsonAnswer) take(calls []schemas.ChatAssistantMessageToolCall) []schemas.ChatAssistantMessageToolCall {
	var asked []schemas.ChatAssistantMessageToolCall
	for _, call := range calls {
		index, known := a.calls[call.Index]
		if !known {
			switch {
			case stringValue(call.Function.Name) != a.by.Function:
				index = a.asked
				a.asked++
			case a.given || a.asked > 0:
				index = givesNone
			default:
				index, a.given = givesAnswer, true
			}
			if a.calls == nil {
				a.calls = map[uint16]int{}
			}
			a.calls[call.Index] = index
		}
		switch index {
		case givesAnswer:
			a.answer.WriteString(call.Function.Arguments)
		case givesNone:
		default:
			call.Index = uint16(index)
			asked = append(asked, call)
		}
	}
	return asked
}

// rest returns what the client does not have yet of the answer, and ends a reply that holds it as one without calls,
// which toolCallFinishReason takes back where the client got one beside it.
func (a *jsonAnswer) rest(choice *schemas.BifrostResponseChoice) string {
	if reason := choice.FinishReason; reason != nil && *reason == string(schemas.BifrostFinishReasonToolCalls) {
		choice.FinishReason = schemas.Ptr(string(schemas.BifrostFinishReasonStop))
	}
	written := drain(&a.answer)
	if a.by.InText && stringValue(choice.FinishReason) == string(schemas.BifrostFinishReasonLength) && !gjson.Valid(written) {
		return "" // The output limit cut the text that holds the answer.
	}
	return a.by.Read(written)
}

func drain(text *strings.Builder) string {
	defer text.Reset()
	return text.String()
}
