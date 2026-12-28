package stogas

import (
	"slices"
	"strings"
	"time"

	"github.com/bytedance/sonic"
	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	geminiprovider "github.com/maximhq/bifrost/core/providers/gemini"
	"github.com/maximhq/bifrost/core/schemas"
)

// outputKind is what a part of a reply gives the client. Output of any kind ends a stream's time
// to first chunk when it arrives from the provider, restarts the policy's output idle limit and
// marks the provider's call as one that had output. Once the client has it, the first reasoning or
// answer ends the time to first token, and the first answer the time to first answer token.
//
// These functions read what an event holds. They look at its type only to tell reasoning from an answer
// and a call from its result, so an event or item that the gateway does not know counts too
// (output_test.go names every field and item).
type outputKind uint8

const (
	// noOutput is a part that describes the reply or its progress: an ID, a role, a status, a
	// setting, usage, or the start of a text.
	noOutput outputKind = iota
	// otherOutput is what the model did not write, such as a citation or the result of a hosted
	// tool, and reasoning that only its provider can read.
	otherOutput
	// reasoningOutput is what the model writes before its answer that a client can read: its
	// reasoning, a summary of it, and the summary of a compaction.
	reasoningOutput
	// answerOutput is the model's answer: text, a refusal, an image or a tool call.
	answerOutput
)

// answer is the kind of texts of the model's answer, which a stream can send empty.
func answer(texts ...*string) outputKind {
	return kindOf(answerOutput, hasText(texts...))
}

// reasoning is the kind of texts that the model writes before its answer.
func reasoning(texts ...*string) outputKind {
	return kindOf(reasoningOutput, hasText(texts...))
}

// asReasoning is the kind of a part that belongs to reasoning, whatever text it holds.
func asReasoning(kind outputKind) outputKind { return min(kind, reasoningOutput) }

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

// FirstTokenIn reports whether the events of a chunk give the client the first reasoning or answer
// of the model, which ObserveStreamOutput times.
func (s *State) FirstTokenIn(chunk *schemas.BifrostStreamChunk) bool {
	return s != nil && s.TTFTMS == nil && max(s.unsentOutput, streamOutput(chunk)) >= reasoningOutput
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
	// One reading keeps the first token at or before the first answer.
	now := time.Now()
	if s.unsentOutput >= reasoningOutput {
		s.observeTTFT(now)
	}
	if s.unsentOutput == answerOutput {
		s.observeTTFAT(now)
	}
	s.ProviderOutputObserved = true
	s.unsentOutput = noOutput
}

// StreamStarting reports whether a chunk comes before the first output of a provider's stream and
// does not end it.
func StreamStarting(chunk *schemas.BifrostStreamChunk) bool {
	return chunk != nil && chunk.BifrostError == nil && streamOutput(chunk) == noOutput && !endsStream(chunk) &&
		(chunk.BifrostChatResponse == nil || !geminiprovider.CallsOwnTool(chunk.BifrostChatResponse))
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
			kind = max(kind, answer(delta.Content), assistantOutput(&schemas.ChatAssistantMessage{
				Refusal: delta.Refusal, Reasoning: delta.Reasoning, ReasoningDetails: delta.ReasoningDetails,
				Images: delta.Images, Annotations: delta.Annotations, ToolCalls: delta.ToolCalls,
			}))
		}
		if whole := choice.ChatNonStreamResponseChoice; whole != nil && whole.Message != nil {
			kind = max(kind, assistantOutput(whole.Message.ChatAssistantMessage))
			if content := whole.Message.Content; content != nil {
				kind = max(kind, answer(content.ContentStr))
				for part := range content.ContentBlocks {
					kind = max(kind, answer(content.ContentBlocks[part].Text, content.ContentBlocks[part].Refusal))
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
	kind := max(answer(message.Refusal), reasoning(message.Reasoning), kindOf(otherOutput, len(message.Annotations) > 0))
	for index := range message.ReasoningDetails {
		detail := &message.ReasoningDetails[index]
		// Claude's signature holds the thinking that its reply leaves out.
		kind = max(kind, reasoning(detail.Summary, detail.Text), kindOf(otherOutput, hasText(detail.Data, detail.Signature)))
	}
	for index := range message.Images {
		image := &message.Images[index].ImageURL
		kind = max(kind, answer(&image.URL, image.FileID))
	}
	for index := range message.ToolCalls {
		call := &message.ToolCalls[index]
		kind = max(kind, answer(call.Function.Name, &call.Function.Arguments))
		if custom := call.Custom; custom != nil {
			kind = max(kind, answer(custom.Name, &custom.Input))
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
	text := max(answer(event.Delta, event.Text), responsesBlockOutput(event.Part))
	if reasoningEvent(event.Type) {
		text = asReasoning(text)
	}
	kind := max(
		item,
		text,
		answer(event.Refusal, event.Arguments, event.Input, event.Command, event.Diff, event.Code, event.PartialImageB64),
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
		// A text, thinking or compaction block starts empty and fills with deltas. A call starts
		// with the name of the tool that the model called, and every other block holds what the
		// model did not write, such as a tool's result or reasoning that only Anthropic can read.
		kind = max(answer(block.Name, block.Text), reasoning(block.Thinking))
		switch block.Type {
		case anthropicprovider.AnthropicContentBlockTypeText, anthropicprovider.AnthropicContentBlockTypeThinking,
			anthropicprovider.AnthropicContentBlockTypeCompaction:
		default:
			kind = max(kind, otherOutput)
		}
	}
	if delta := event.Delta; delta != nil {
		// A compaction's delta holds its summary.
		kind = max(kind, answer(delta.Text, delta.PartialJSON), reasoning(delta.Thinking, delta.Content),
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
	kind := answer(block.Text)
	switch block.Type {
	case schemas.ResponsesOutputMessageContentTypeReasoning, schemas.ResponsesOutputMessageContentTypeSummaryText:
		kind = asReasoning(kind)
	}
	if refusal := block.ResponsesOutputMessageContentRefusal; refusal != nil {
		kind = max(kind, answer(&refusal.Refusal))
	}
	if compaction := block.ResponsesOutputMessageContentCompaction; compaction != nil {
		kind = max(kind, reasoning(&compaction.Summary))
	}
	return kind
}

// reasoningEvent reports whether the texts of an event of the type are reasoning or its summary.
func reasoningEvent(kind schemas.ResponsesStreamResponseType) bool {
	switch kind {
	case schemas.ResponsesStreamResponseTypeReasoningSummaryPartAdded, schemas.ResponsesStreamResponseTypeReasoningSummaryPartDone,
		schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta, schemas.ResponsesStreamResponseTypeReasoningSummaryTextDone,
		schemas.ResponsesStreamResponseTypeReasoningTextDelta, schemas.ResponsesStreamResponseTypeReasoningTextDone:
		return true
	}
	return false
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
			kind = answer(content.ContentStr)
			for index := range content.ContentBlocks {
				kind = max(kind, responsesBlockOutput(&content.ContentBlocks[index]))
			}
		}
		if thought := item.ResponsesReasoning; thought != nil {
			kind = max(kind, kindOf(otherOutput, hasText(thought.EncryptedContent)))
			for index := range thought.Summary {
				kind = max(kind, reasoning(&thought.Summary[index].Text))
			}
		}
		if *item.Type == schemas.ResponsesMessageTypeReasoning {
			kind = asReasoning(kind)
		}
		return kind
	case schemas.ResponsesMessageTypeConfigurationUpdate:
		return noOutput
	}
	calls := *item.Type == schemas.ResponsesMessageTypeMCPApprovalRequest || *item.Type == schemas.ResponsesMessageTypeProgram ||
		strings.HasSuffix(string(*item.Type), "_call")
	// Claude's reply can hold the result alone of a call that waited in its last one.
	if call, result := anthropicprovider.ServerCallBlocks(item); !calls || result && !call {
		// What a tool returned or a server lists, and OpenAI's compaction, which is encrypted, so that no client can
		// read what the model wrote there.
		return otherOutput
	}
	return answerOutput
}
