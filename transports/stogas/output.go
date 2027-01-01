package stogas

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/bytedance/sonic"
	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	geminiprovider "github.com/maximhq/bifrost/core/providers/gemini"
	"github.com/maximhq/bifrost/core/schemas"
)

// outputKind is what a part of a reply gives the client. Output of any kind ends the time to first
// chunk of a stream's provider call when it arrives, restarts the policy's output idle limit and marks
// the call as one that had output. The first step or answer ends the time to first token, and the first
// answer the time to first answer token: the call's when it arrives, and the request's once the client
// has it.
//
// These functions read what an event holds. They look at its type only to tell a step from an answer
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
	// stepOutput is what the model writes on the way to its answer that a client can read: its
	// reasoning, a summary of it, the summary of a compaction, and its calls of tools that the
	// provider runs, whose results it reads before it goes on.
	stepOutput
	// answerOutput is the model's answer: text, a refusal, an image or a call that the client answers.
	answerOutput
)

// answer is the kind of texts of the model's answer, which a stream can send empty.
func answer(texts ...*string) outputKind {
	return kindOf(answerOutput, hasText(texts...))
}

// step is the kind of texts that the model writes before its answer.
func step(texts ...*string) outputKind {
	return kindOf(stepOutput, hasText(texts...))
}

// asStep is the kind of a part that belongs to a step, whatever text it holds.
func asStep(kind outputKind) outputKind { return min(kind, stepOutput) }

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

// OutputTimes are the moments at which the output of a reply arrived and reached the client.
type OutputTimes struct {
	// FirstOutputAt and LastOutputAt are when the first and the latest output arrived from the provider,
	// whether or not the client gets it.
	FirstOutputAt, LastOutputAt time.Time
	// tokenArrivedAt is when the first step or answer of the model arrived from the provider, and answerArrivedAt its
	// first answer, which follows any reasoning, whether or not the client can read it, and any hosted tools.
	tokenArrivedAt, answerArrivedAt time.Time
	// FirstTokenAt and FirstAnswerAt are when the client's stream accepted the same two. They come after all of the
	// gateway's work, retries, the provider's time and any backpressure before them.
	FirstTokenAt, FirstAnswerAt time.Time
	// RedactedAt is when the redactions of a reply let go of the output that the client gets next, and zero in a
	// stream without any. tokenRedactedAt is when they let go of the first step or answer.
	RedactedAt, tokenRedactedAt time.Time
	// ProviderOutputObserved says that the client had output of the last provider call.
	ProviderOutputObserved bool
	// unsent is the output of the chunks that gave the client no event yet (ObserveStreamOutput).
	unsent outputKind
}

// Begins reports whether the events of a chunk give the client the first step or answer of the model, and its first
// answer, which ObserveStreamOutput times.
func (t *OutputTimes) Begins(chunk *schemas.BifrostStreamChunk) (token, answer bool) {
	kind := max(t.unsent, streamOutput(chunk))
	return kind >= stepOutput && t.FirstTokenAt.IsZero(), kind == answerOutput && t.FirstAnswerAt.IsZero()
}

// Beginnings are the two moments of a stream that its client waits for: the first step or answer of the model, and its
// first answer.
type Beginnings struct{ reached outputKind }

// In reports whether what the client gets for a chunk holds one of the two for the first time.
func (b *Beginnings) In(state *State, client []*schemas.BifrostStreamChunk) bool {
	before := b.reached
	for _, chunk := range client {
		kind := streamOutput(chunk)
		if event := chunk.BifrostResponsesStreamResponse; event != nil && state.Resolution.Messages {
			// A Messages client gets Claude's own event alone.
			kind = claudeEventOutput(event.ExtraFields.RawResponse)
		}
		b.reached = max(b.reached, kind)
	}
	return b.reached > before && b.reached >= stepOutput
}

// ObserveStreamOutput notes the output of a chunk once the client has its events. Output of a
// chunk without an event reaches the client with the next one: core can make several chunks of one
// of Claude's events, and attaches the event, which is all that a Messages client gets, to the last.
func (t *OutputTimes) ObserveStreamOutput(chunk *schemas.BifrostStreamChunk, delivered bool) {
	t.unsent = max(t.unsent, streamOutput(chunk))
	if !delivered || t.unsent == noOutput {
		return
	}
	// One reading keeps the first token at or before the first answer.
	now := time.Now()
	if t.unsent >= stepOutput && t.FirstTokenAt.IsZero() {
		t.FirstTokenAt, t.tokenRedactedAt = now, t.RedactedAt
	}
	if t.unsent == answerOutput && t.FirstAnswerAt.IsZero() {
		t.FirstAnswerAt = now
	}
	t.ProviderOutputObserved = true
	t.unsent = noOutput
}

// StreamStarting reports whether a chunk comes before the first output of a provider's stream and
// does not end it.
func StreamStarting(chunk *schemas.BifrostStreamChunk) bool {
	return chunk != nil && chunk.BifrostError == nil && streamOutput(chunk) == noOutput && !endsStream(chunk) &&
		(chunk.BifrostChatResponse == nil || !geminiprovider.CallsOwnTool(chunk.BifrostChatResponse))
}

// modelRuns reports whether a chunk that comes before the first output shows that the model runs,
// which can be long before that output: many models start an item or a message, then reason in
// silence. What a provider sends as it takes a request shows nothing yet, such as a created response
// or the results of Azure's content filter, which come without a choice. Usage does, because the
// provider has read the prompt then.
func modelRuns(chunk *schemas.BifrostStreamChunk) bool {
	if chat := chunk.BifrostChatResponse; chat != nil {
		return len(chat.Choices) > 0 || chat.Usage != nil
	}
	event := chunk.BifrostResponsesStreamResponse
	if event == nil {
		return false
	}
	switch event.Type {
	case schemas.ResponsesStreamResponseTypeCreated, schemas.ResponsesStreamResponseTypeQueued,
		schemas.ResponsesStreamResponseTypeInProgress, schemas.ResponsesStreamResponseTypePing:
		return event.Response != nil && event.Response.Usage != nil
	}
	return true
}

func endsStream(chunk *schemas.BifrostStreamChunk) bool {
	if response := chunk.BifrostChatResponse; response != nil {
		return slices.ContainsFunc(response.Choices, func(choice schemas.BifrostResponseChoice) bool { return choice.FinishReason != nil })
	}
	event := chunk.BifrostResponsesStreamResponse
	return event != nil && (event.Type == schemas.ResponsesStreamResponseTypeCompleted ||
		event.Type == schemas.ResponsesStreamResponseTypeIncomplete || event.Type == schemas.ResponsesStreamResponseTypeFailed)
}

// outputArrived notes output that arrived from the provider.
func (t *OutputTimes) outputArrived(kind outputKind) {
	if kind == noOutput {
		return
	}
	t.LastOutputAt = time.Now()
	if t.FirstOutputAt.IsZero() {
		t.FirstOutputAt = t.LastOutputAt
	}
	if kind >= stepOutput && t.tokenArrivedAt.IsZero() {
		t.tokenArrivedAt = t.LastOutputAt
	}
	if kind == answerOutput && t.answerArrivedAt.IsZero() {
		t.answerArrivedAt = t.LastOutputAt
	}
}

// firstTokenHolds are how long the redactions of a reply held the first token of a stream, and what came after them,
// which is the services that check it.
func (t *OutputTimes) firstTokenHolds() (redactions, services time.Duration) {
	if t.FirstTokenAt.IsZero() || t.tokenArrivedAt.IsZero() {
		return 0, 0
	}
	redacted := cmp.Or(t.tokenRedactedAt, t.tokenArrivedAt)
	return redacted.Sub(t.tokenArrivedAt), t.FirstTokenAt.Sub(redacted)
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
	kind := max(answer(message.Refusal), step(message.Reasoning), kindOf(otherOutput, len(message.Annotations) > 0))
	for index := range message.ReasoningDetails {
		detail := &message.ReasoningDetails[index]
		// Claude's signature holds the thinking that its reply leaves out.
		kind = max(kind, step(detail.Summary, detail.Text), kindOf(otherOutput, hasText(detail.Data, detail.Signature)))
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
	if stepEvent(event.Type) {
		text = asStep(text)
	}
	kind := max(
		item,
		text,
		// What the model writes into a call starts nothing: the item that began it said whose call it is.
		step(event.Arguments, event.Input, event.Command, event.Diff, event.Code),
		answer(event.Refusal, event.PartialImageB64),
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
		kind = max(answer(block.Name, block.Text), step(block.Thinking))
		switch block.Type {
		case anthropicprovider.AnthropicContentBlockTypeText, anthropicprovider.AnthropicContentBlockTypeThinking,
			anthropicprovider.AnthropicContentBlockTypeCompaction:
		case anthropicprovider.AnthropicContentBlockTypeServerToolUse, anthropicprovider.AnthropicContentBlockTypeMCPToolUse:
			kind = stepOutput
		default:
			kind = max(kind, otherOutput)
		}
	}
	if delta := event.Delta; delta != nil {
		// A compaction's delta holds its summary, and partial JSON the input of a call that has begun.
		kind = max(kind, answer(delta.Text), step(delta.Thinking, delta.Content, delta.PartialJSON),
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
		kind = asStep(kind)
	}
	if refusal := block.ResponsesOutputMessageContentRefusal; refusal != nil {
		kind = max(kind, answer(&refusal.Refusal))
	}
	if compaction := block.ResponsesOutputMessageContentCompaction; compaction != nil {
		kind = max(kind, step(&compaction.Summary))
	}
	return kind
}

// stepEvent reports whether the texts of an event of the type are reasoning, its summary or the input
// of a call.
func stepEvent(kind schemas.ResponsesStreamResponseType) bool {
	switch kind {
	case schemas.ResponsesStreamResponseTypeReasoningSummaryPartAdded, schemas.ResponsesStreamResponseTypeReasoningSummaryPartDone,
		schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta, schemas.ResponsesStreamResponseTypeReasoningSummaryTextDone,
		schemas.ResponsesStreamResponseTypeReasoningTextDelta, schemas.ResponsesStreamResponseTypeReasoningTextDone,
		schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta, schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDone,
		schemas.ResponsesStreamResponseTypeCustomToolCallInputDelta, schemas.ResponsesStreamResponseTypeCustomToolCallInputDone,
		schemas.ResponsesStreamResponseTypeMCPCallArgumentsDelta, schemas.ResponsesStreamResponseTypeMCPCallArgumentsDone,
		schemas.ResponsesStreamResponseTypeCodeInterpreterCallCodeDelta, schemas.ResponsesStreamResponseTypeCodeInterpreterCallCodeDone,
		schemas.ResponsesStreamResponseTypeShellCallCommandAdded, schemas.ResponsesStreamResponseTypeShellCallCommandDelta,
		schemas.ResponsesStreamResponseTypeShellCallCommandDone,
		schemas.ResponsesStreamResponseTypeApplyPatchCallOperationDiffDelta, schemas.ResponsesStreamResponseTypeApplyPatchCallOperationDiffDone:
		return true
	}
	return false
}

// responsesItemOutput is the output of one item of a reply once it ends. A tool call counts from its
// start, when its type and its name say which tool the model called, so that the time a hosted tool
// runs stays out of the time to first token. Only a call that waits for the client is an answer, and
// a generated image once its call holds it.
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
				kind = max(kind, step(&thought.Summary[index].Text))
			}
		}
		if *item.Type == schemas.ResponsesMessageTypeReasoning {
			kind = asStep(kind)
		}
		return kind
	case schemas.ResponsesMessageTypeConfigurationUpdate:
		return noOutput
	case schemas.ResponsesMessageTypeMCPApprovalRequest:
		return answerOutput
	case schemas.ResponsesMessageTypeImageGenerationCall:
		if tool := item.ResponsesToolMessage; tool != nil && tool.ResponsesImageGenerationCall != nil && tool.ResponsesImageGenerationCall.Result != "" {
			return answerOutput
		}
		return stepOutput
	}
	calls := *item.Type == schemas.ResponsesMessageTypeProgram || strings.HasSuffix(string(*item.Type), "_call")
	// Claude's reply can hold the result alone of a call that waited in its last one.
	if call, result := anthropicprovider.ServerCallBlocks(item); !calls || result && !call {
		// What a tool returned or a server lists, and OpenAI's compaction, which is encrypted, so that no client can
		// read what the model wrote there.
		return otherOutput
	}
	if clientCall(item) {
		return answerOutput
	}
	return stepOutput
}
