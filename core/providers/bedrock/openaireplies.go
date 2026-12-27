package bedrock

import (
	"crypto/sha512"
	"encoding/hex"
	"strconv"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
)

// OpenAIReplies gives the reply to one call of Bedrock's Chat Completions or Responses API the form of
// every other provider's: a model's reasoning in its own field, the text without markup that
// DeepSeek V3.2 leaves there (dsml.go), and calls under IDs that no other call of the conversation has.
// The OpenAI provider reads these APIs, which share its format, and its caller hands each reply on here.
type OpenAIReplies struct {
	leaks bool // the model leaves markup in its text
	dsml  *DSMLStreamFilter
	// id is the ID of a Responses reply, which the first event of a stream brings, and itemIDs the ID
	// of each call that came without one, by its place in the output.
	id      string
	itemIDs map[int]string
}

// NewOpenAIReplies returns the reader of the reply to one call of a model.
func NewOpenAIReplies(ctx *schemas.BifrostContext, model string) *OpenAIReplies {
	return &OpenAIReplies{leaks: IsDSMLLeakModel(ctx, model), dsml: NewDSMLStreamFilter(ctx, model)}
}

// ReadChat reads a whole reply of Chat Completions. A reply that holds nothing but reasoning or a tool
// call has no content, as OpenAI's has none.
func (r *OpenAIReplies) ReadChat(reply *schemas.BifrostChatResponse) {
	if r == nil || reply == nil {
		return
	}
	for index := range reply.Choices {
		choice := reply.Choices[index].ChatNonStreamResponseChoice
		if choice == nil || choice.Message == nil || choice.Message.Content == nil || choice.Message.Content.ContentStr == nil {
			continue
		}
		message, assistant := choice.Message, choice.Message.ChatAssistantMessage
		text := *message.Content.ContentStr
		reasoning, answer, tagged := TaggedReasoning(text)
		if r.leaks && assistant != nil && len(assistant.ToolCalls) > 0 {
			answer = StripDSMLLeak(answer)
		}
		if !tagged && answer == text {
			continue
		}
		if message.Content.ContentStr = &answer; answer == "" {
			message.Content = nil
		}
		if reasoning != "" {
			if assistant == nil {
				assistant = &schemas.ChatAssistantMessage{}
				message.ChatAssistantMessage = assistant
			}
			assistant.Reasoning, assistant.ReasoningDetails = reasoningText(reasoning)
		}
	}
}

// ReadChatChunk reads a chunk of a Chat Completions stream.
func (r *OpenAIReplies) ReadChatChunk(chunk *schemas.BifrostChatResponse) {
	if r == nil || chunk == nil {
		return
	}
	for index := range chunk.Choices {
		choice := chunk.Choices[index].ChatStreamResponseChoice
		if choice == nil || choice.Delta == nil || choice.Delta.Content == nil {
			continue
		}
		reasoning, answer, tagged := TaggedReasoning(*choice.Delta.Content)
		if !tagged {
			continue
		}
		if choice.Delta.Content = &answer; answer == "" {
			choice.Delta.Content = nil
		}
		if reasoning != "" {
			choice.Delta.Reasoning, choice.Delta.ReasoningDetails = reasoningText(reasoning)
		}
	}
	r.dsml.FilterChatChunk(chunk)
}

// ReadResponses reads a whole reply of the Responses API, or the one that an event of a stream holds.
func (r *OpenAIReplies) ReadResponses(reply *schemas.BifrostResponsesResponse) {
	if r == nil || reply == nil {
		return
	}
	if reply.ID != nil {
		r.id = *reply.ID
	}
	for index := range reply.Output {
		r.nameCall(index, &reply.Output[index])
	}
}

// ReadResponsesEvent reads an event of a Responses stream.
func (r *OpenAIReplies) ReadResponsesEvent(event *schemas.BifrostResponsesStreamResponse) {
	if r == nil || event == nil {
		return
	}
	r.ReadResponses(event.Response)
	if event.OutputIndex == nil {
		return
	}
	r.nameCall(*event.OutputIndex, event.Item)
	if id, ok := r.itemIDs[*event.OutputIndex]; ok && event.ItemID != nil {
		event.ItemID = &id
	}
}

// Bedrock's Chat Completions API writes the reasoning of a model that has no reasoning field of its
// own into the text, in these tags before the answer: around all of it in a reply, and around each
// piece in a stream. AWS documents the tags for InvokeModel, which takes the same body.
const (
	reasoningOpen  = "<reasoning>"
	reasoningClose = "</reasoning>"
)

// TaggedReasoning splits text that starts with tagged reasoning into the reasoning and the answer after
// it. Text cut off inside the reasoning is all reasoning.
func TaggedReasoning(text string) (reasoning, answer string, tagged bool) {
	answer = text
	for strings.HasPrefix(answer, reasoningOpen) {
		rest := answer[len(reasoningOpen):]
		end := strings.Index(rest, reasoningClose)
		if end < 0 {
			return reasoning + rest, "", true
		}
		reasoning, answer, tagged = reasoning+rest[:end], rest[end+len(reasoningClose):], true
	}
	return reasoning, answer, tagged
}

// reasoningText returns the two fields of a reply that core fills where a provider returns its reasoning
// in a field.
func reasoningText(reasoning string) (*string, []schemas.ChatReasoningDetails) {
	text := reasoning
	return &reasoning, []schemas.ChatReasoningDetails{{Index: 0, Type: schemas.BifrostReasoningDetailsTypeText, Text: &text}}
}

// numberedCalls are the calls that Bedrock numbers, with the prefix of their items' IDs. A computer call
// comes with an ID of its own.
var numberedCalls = map[schemas.ResponsesMessageType]string{
	schemas.ResponsesMessageTypeFunctionCall:   "fc_",
	schemas.ResponsesMessageTypeCustomToolCall: "ctc_",
	schemas.ResponsesMessageTypeToolSearchCall: "tsc_",
}

// nameCall gives a call an ID that no other call of its conversation has. Bedrock numbers the calls of
// each reply anew, as call_0 and call_1, so the second reply of an agent's turn repeats the first one's,
// and a request with two calls under one ID is refused. Bedrock also returns calls without the ID of
// their item. The same reply always gets the same IDs, and Bedrock takes any ID back.
func (r *OpenAIReplies) nameCall(index int, item *schemas.ResponsesMessage) {
	if item == nil || item.Type == nil || item.ResponsesToolMessage == nil {
		return
	}
	prefix, numbered := numberedCalls[*item.Type]
	if !numbered {
		return
	}
	// A tool search call goes on as the bytes that were read, unless they are gone.
	*item = item.WithoutPreservedBytes()
	sum := sha512.Sum512([]byte(r.id + "\x00" + strconv.Itoa(index)))
	name := hex.EncodeToString(sum[:12])
	item.ResponsesToolMessage.CallID = schemas.Ptr("call_" + name)
	if item.ID == nil || *item.ID == "" {
		if r.itemIDs == nil {
			r.itemIDs = map[int]string{}
		}
		r.itemIDs[index] = prefix + name
		item.ID = schemas.Ptr(prefix + name)
	}
}
