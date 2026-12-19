package stogas

import (
	"slices"
	"time"

	"github.com/bytedance/sonic"
	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	"github.com/maximhq/bifrost/core/schemas"
)

// outputKind is what a part of a reply gives the client. The first generated output of a stream
// ends its time to first token. Output of either kind restarts the policy's output idle limit and
// marks the provider's call as one that had output.
//
// These functions read what an event holds and not its type, because the checks of a provider's
// reply run first and let each event hold its own fields alone. What those checks refuse is left
// out here (output_test.go names every field and item).
type outputKind uint8

const (
	// noOutput is a part that describes the reply or its progress: an ID, a role, a status, a
	// setting, usage, or the start of a text.
	noOutput outputKind = iota
	// otherOutput is what the model did not write, such as a citation or the result of a hosted
	// tool, and reasoning that only its provider can read.
	otherOutput
	// generatedOutput is what the model made: text, a refusal, readable reasoning, an image or a
	// tool call.
	generatedOutput
)

// generated is the kind of texts that the model writes, which a stream can send empty.
func generated(texts ...*string) outputKind {
	return kindOf(generatedOutput, hasText(texts...))
}

func kindOf(kind outputKind, present bool) outputKind {
	if present {
		return kind
	}
	return noOutput
}

func hasText(texts ...*string) bool {
	for _, text := range texts {
		if text != nil && *text != "" {
			return true
		}
	}
	return false
}

// FirstTokenIn reports whether the events of a chunk give the client the first output that the
// model generated, which ObserveStreamOutput times.
func (s *State) FirstTokenIn(chunk *schemas.BifrostStreamChunk) bool {
	return s != nil && s.TTFTMS == nil && max(s.unsentOutput, streamOutput(chunk)) == generatedOutput
}

// ObserveStreamOutput notes the output of a chunk once the client has its events. Output of a
// chunk without an event reaches the client with the next one: core can make several chunks of one
// of Claude's events, and attaches the event, which is all that a Messages client gets, to the last.
func (s *State) ObserveStreamOutput(chunk *schemas.BifrostStreamChunk, delivered bool) {
	if s == nil {
		return
	}
	s.unsentOutput = max(s.unsentOutput, streamOutput(chunk))
	if !delivered || s.unsentOutput == noOutput {
		return
	}
	if s.unsentOutput == generatedOutput {
		s.observeTTFT()
	}
	s.ProviderOutputObserved = true
	s.unsentOutput = noOutput
}

// StreamStarting reports whether a chunk comes before the first output of a provider's stream and
// does not end it.
func StreamStarting(chunk *schemas.BifrostStreamChunk) bool {
	return chunk != nil && chunk.BifrostError == nil && streamOutput(chunk) == noOutput && !endsStream(chunk)
}

func endsStream(chunk *schemas.BifrostStreamChunk) bool {
	if response := chunk.BifrostChatResponse; response != nil {
		return slices.ContainsFunc(response.Choices, func(choice schemas.BifrostResponseChoice) bool { return choice.FinishReason != nil })
	}
	event := chunk.BifrostResponsesStreamResponse
	return event != nil && (event.Type == schemas.ResponsesStreamResponseTypeCompleted ||
		event.Type == schemas.ResponsesStreamResponseTypeIncomplete || event.Type == schemas.ResponsesStreamResponseTypeFailed)
}

// observeProviderOutput notes output that arrived from the provider, whether or not the client gets
// it.
func (s *State) observeProviderOutput(kind outputKind) {
	if s == nil || kind == noOutput {
		return
	}
	s.LastOutputAt = time.Now()
	if s.FirstOutputAt.IsZero() {
		s.FirstOutputAt = s.LastOutputAt
	}
}

// streamOutput is the output of one chunk of a provider's stream.
func streamOutput(chunk *schemas.BifrostStreamChunk) outputKind {
	switch {
	case chunk == nil:
		return noOutput
	case chunk.BifrostChatResponse != nil:
		return chatOutput(chunk.BifrostChatResponse)
	default:
		return responsesEventOutput(chunk.BifrostResponsesStreamResponse)
	}
}

// wholeOutput is the output of a reply that is not streamed.
func wholeOutput(reply *schemas.BifrostResponse) outputKind {
	switch {
	case reply == nil:
		return noOutput
	case reply.ChatResponse != nil:
		return chatOutput(reply.ChatResponse)
	default:
		return responsesOutput(reply.ResponsesResponse)
	}
}

func chatOutput(response *schemas.BifrostChatResponse) outputKind {
	kind := noOutput
	for index := range response.Choices {
		choice := &response.Choices[index]
		if stream := choice.ChatStreamResponseChoice; stream != nil && stream.Delta != nil {
			delta := stream.Delta
			kind = max(kind, generated(delta.Content), assistantOutput(&schemas.ChatAssistantMessage{
				Refusal: delta.Refusal, Reasoning: delta.Reasoning, ReasoningDetails: delta.ReasoningDetails,
				Images: delta.Images, Annotations: delta.Annotations, ToolCalls: delta.ToolCalls,
			}))
		}
		if whole := choice.ChatNonStreamResponseChoice; whole != nil && whole.Message != nil {
			kind = max(kind, assistantOutput(whole.Message.ChatAssistantMessage))
			if content := whole.Message.Content; content != nil {
				kind = max(kind, generated(content.ContentStr))
				for part := range content.ContentBlocks {
					kind = max(kind, generated(content.ContentBlocks[part].Text, content.ContentBlocks[part].Refusal))
				}
			}
		}
	}
	return kind
}

func assistantOutput(message *schemas.ChatAssistantMessage) outputKind {
	if message == nil {
		return noOutput
	}
	kind := max(generated(message.Refusal, message.Reasoning), kindOf(otherOutput, len(message.Annotations) > 0))
	for index := range message.ReasoningDetails {
		detail := &message.ReasoningDetails[index]
		// Claude's signature holds the thinking that its reply leaves out.
		kind = max(kind, generated(detail.Summary, detail.Text), kindOf(otherOutput, hasText(detail.Data, detail.Signature)))
	}
	for index := range message.Images {
		image := &message.Images[index].ImageURL
		kind = max(kind, generated(&image.URL, image.FileID))
	}
	for index := range message.ToolCalls {
		call := &message.ToolCalls[index]
		kind = max(kind, generated(call.Function.Name, &call.Function.Arguments))
		if custom := call.Custom; custom != nil {
			kind = max(kind, generated(custom.Name, &custom.Input))
		}
	}
	return kind
}

func responsesEventOutput(event *schemas.BifrostResponsesStreamResponse) outputKind {
	if event == nil {
		return noOutput
	}
	if event.Type == schemas.ResponsesStreamResponseTypeProviderRawEvent {
		return claudeEventOutput(event.ExtraFields.RawResponse)
	}
	item := responsesItemOutput(event.Item)
	if event.Type == schemas.ResponsesStreamResponseTypeOutputItemAdded && item == otherOutput {
		// Such an item gives the client nothing until its end, which holds all of it: a listing
		// starts without its tools, and OpenAI and Azure start a reasoning item with encrypted
		// content before the model has reasoned.
		item = noOutput
	}
	kind := max(
		item,
		generated(event.Delta, event.Text, event.Refusal, event.Arguments, event.Input, event.Command, event.Diff, event.Code, event.PartialImageB64),
		responsesBlockOutput(event.Part),
		responsesOutput(event.Response),
		kindOf(otherOutput, event.Annotation != nil || len(event.Output) > 0),
	)
	if shell := event.ShellOutputDelta; shell != nil {
		kind = max(kind, kindOf(otherOutput, hasText(shell.Stdout, shell.Stderr)))
	}
	return kind
}

// claudeEventOutput is the output of one of Claude's own events that core keeps for a later event,
// such as the input or the result of a hosted tool, a citation or a signature. A Messages client
// gets the event as Claude sent it.
func claudeEventOutput(raw any) outputKind {
	var event anthropicprovider.AnthropicStreamEvent
	if data, _ := raw.(string); data == "" || sonic.UnmarshalString(data, &event) != nil {
		return noOutput
	}
	kind := noOutput
	if block := event.ContentBlock; block != nil {
		// A text or thinking block starts empty and fills with deltas. A call starts with the
		// name of the tool that the model called, and every other block holds what the model did
		// not write, such as a tool's result or reasoning that only Anthropic can read.
		kind = generated(block.Name, block.Text, block.Thinking)
		if kind == noOutput && block.Type != anthropicprovider.AnthropicContentBlockTypeText &&
			block.Type != anthropicprovider.AnthropicContentBlockTypeThinking {
			kind = otherOutput
		}
	}
	if delta := event.Delta; delta != nil {
		kind = max(kind, generated(delta.Text, delta.Thinking, delta.PartialJSON, delta.Content),
			kindOf(otherOutput, hasText(delta.Signature) || delta.Citation != nil))
	}
	return kind
}

func responsesOutput(response *schemas.BifrostResponsesResponse) outputKind {
	kind := noOutput
	if response != nil {
		for index := range response.Output {
			kind = max(kind, responsesItemOutput(&response.Output[index]))
		}
	}
	return kind
}

func responsesBlockOutput(block *schemas.ResponsesMessageContentBlock) outputKind {
	if block == nil {
		return noOutput
	}
	kind := generated(block.Text)
	if refusal := block.ResponsesOutputMessageContentRefusal; refusal != nil {
		kind = max(kind, generated(&refusal.Refusal))
	}
	if compaction := block.ResponsesOutputMessageContentCompaction; compaction != nil {
		kind = max(kind, generated(&compaction.Summary))
	}
	return kind
}

// responsesItemOutput is the output of one item of a reply once it ends. A tool call counts from its
// start, when its type and its name say which tool the model called, so that the time a hosted tool
// runs stays out of the time to first token.
func responsesItemOutput(item *schemas.ResponsesMessage) outputKind {
	if item == nil || item.Type == nil {
		return noOutput
	}
	switch *item.Type {
	case schemas.ResponsesMessageTypeMessage, schemas.ResponsesMessageTypeReasoning:
		kind := noOutput
		if content := item.Content; content != nil {
			kind = generated(content.ContentStr)
			for index := range content.ContentBlocks {
				kind = max(kind, responsesBlockOutput(&content.ContentBlocks[index]))
			}
		}
		if reasoning := item.ResponsesReasoning; reasoning != nil {
			kind = max(kind, kindOf(otherOutput, hasText(reasoning.EncryptedContent)))
			for index := range reasoning.Summary {
				kind = max(kind, generated(&reasoning.Summary[index].Text))
			}
		}
		return kind
	case schemas.ResponsesMessageTypeMCPListTools, schemas.ResponsesMessageTypeShellCallOutput,
		schemas.ResponsesMessageTypeToolSearchOutput, schemas.ResponsesMessageTypeCompaction:
		// OpenAI's compaction is encrypted, so no client can read what the model wrote there.
		return otherOutput
	default:
		// The checks let no other item through than a tool call and the result alone of a call that
		// waited in Claude's last reply.
		if call, result := anthropicprovider.ServerCallBlocks(item); result && !call {
			return otherOutput
		}
		return generatedOutput
	}
}
