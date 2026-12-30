package stogas

import (
	"github.com/maximhq/bifrost/core/bridge"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// Text material is independent of billing usage. Keep exact UTF-8 byte counts;
// presentation divides by four. Summaries and ciphertext cannot measure reasoning.
type textMaterial struct {
	output, reasoning int
	visible, opaque   int
}

// countedText is the text material of a reply. observed is false until the reply holds something that could
// have text, so that a record tells no text from a reply that never came.
type countedText struct {
	textMaterial
	observed bool
}

// textMeter counts the text material of a reply as it arrives.
type textMeter struct {
	countedText
	// items holds what the item at each place of a Responses stream has given so far, which its end states anew.
	items map[int]textMaterial
	// atStop is what had arrived when the client stopped, once more could have.
	atStop *countedText
}

// clientStopped keeps what a client that stopped had received. It runs before the text of what arrives after
// that counts, and the first call counts.
func (m *textMeter) clientStopped() {
	if m.atStop == nil {
		m.atStop = new(m.countedText)
	}
}

// received is what a client that stopped had received: all of the text when nothing arrived afterwards.
func (m *textMeter) received() countedText {
	if m.atStop != nil {
		return *m.atStop
	}
	return m.countedText
}

func (m *textMaterial) add(other textMaterial, sign int) {
	m.output += sign * other.output
	m.reasoning += sign * other.reasoning
	m.visible += sign * other.visible
	m.opaque += sign * other.opaque
}

func textBytes(text *string) int {
	return len(stringValue(text))
}

func stringValue(text *string) string {
	if text == nil {
		return ""
	}
	return *text
}

// textSource names one text of a response, which its pieces continue: the content, a refusal or
// a tool call of a Chat choice, or a part, a tool value, a patch's path or the text that a computer
// action types of a Responses item.
type textSource struct {
	kind       textSourceKind
	item, part int
}

type textSourceKind uint8

const (
	chatContent textSourceKind = iota
	chatRefusal
	chatCall
	responsesPart
	responsesValue
	responsesPath
)

// chatOutputText visits the output text of a Chat choice: the content and refusals that a person
// reads, the reply, and what its tool calls pass.
func chatOutputText(choice *schemas.BifrostResponseChoice, visit func(source textSource, text string, reply bool)) {
	if stream := choice.ChatStreamResponseChoice; stream != nil && stream.Delta != nil {
		delta := stream.Delta
		visit(textSource{kind: chatContent, part: -1}, stringValue(delta.Content), true)
		visit(textSource{kind: chatRefusal, part: -1}, stringValue(delta.Refusal), true)
		for _, call := range delta.ToolCalls {
			visit(textSource{kind: chatCall, item: int(call.Index)}, chatCallInput(call), false)
		}
	}
	if unary := choice.ChatNonStreamResponseChoice; unary != nil && unary.Message != nil {
		message := unary.Message
		if content := message.Content; content != nil {
			visit(textSource{kind: chatContent, part: -1}, stringValue(content.ContentStr), true)
			for i, block := range content.ContentBlocks {
				visit(textSource{kind: chatContent, part: i}, stringValue(block.Text), true)
				visit(textSource{kind: chatRefusal, part: i}, stringValue(block.Refusal), true)
			}
		}
		if assistant := message.ChatAssistantMessage; assistant != nil {
			visit(textSource{kind: chatRefusal, part: -1}, stringValue(assistant.Refusal), true)
			for i, call := range assistant.ToolCalls {
				visit(textSource{kind: chatCall, item: i}, chatCallInput(call), false)
			}
		}
	}
}

// chatCallInput is what a Chat tool call passes to its tool: a function's arguments, or a custom
// tool's input.
func chatCallInput(call schemas.ChatAssistantMessageToolCall) string {
	if call.Custom != nil {
		return call.Custom.Input
	}
	return call.Function.Arguments
}

// responsesItemOutputText visits the output text of the Responses item at index: the text and
// refusals of a message, the reply, and the values of a tool call, such as the prompt that the
// model wrote for an image.
func responsesItemOutputText(index int, item *schemas.ResponsesMessage, visit func(source textSource, text string, reply bool)) {
	if item == nil || item.Type == nil {
		return
	}
	if item.Content != nil {
		for i, block := range item.Content.ContentBlocks {
			source := textSource{kind: responsesPart, item: index, part: i}
			switch block.Type {
			case schemas.ResponsesOutputMessageContentTypeText:
				visit(source, stringValue(block.Text), true)
			case schemas.ResponsesOutputMessageContentTypeRefusal:
				if block.ResponsesOutputMessageContentRefusal != nil {
					visit(source, block.Refusal, true)
				}
			}
		}
	}
	tool := item.ResponsesToolMessage
	if tool == nil {
		return
	}
	source := textSource{kind: responsesValue, item: index}
	switch *item.Type {
	case schemas.ResponsesMessageTypeFunctionCall:
		visit(source, stringValue(tool.Arguments), false)
	case schemas.ResponsesMessageTypeCustomToolCall:
		if tool.ResponsesCustomToolCall != nil {
			visit(source, tool.ResponsesCustomToolCall.Input, false)
		}
	case schemas.ResponsesMessageTypeShellCall:
		if tool.Action != nil && tool.Action.ResponsesShellToolCallAction != nil {
			for i, command := range tool.Action.ResponsesShellToolCallAction.Commands {
				visit(textSource{kind: responsesValue, item: index, part: i}, command, false)
			}
		}
	case schemas.ResponsesMessageTypeApplyPatchCall:
		if call := tool.ResponsesApplyPatchCall; call != nil && call.Operation != nil {
			visit(textSource{kind: responsesPath, item: index}, call.Operation.Path, false)
			visit(source, stringValue(call.Operation.Diff), false)
		}
	case schemas.ResponsesMessageTypeComputerCall:
		for i, action := range providerComputerActions(tool) {
			visit(textSource{kind: responsesValue, item: index, part: i}, stringValue(action.Text), false)
		}
	case schemas.ResponsesMessageTypeCodeInterpreterCall, schemas.ResponsesMessageTypeProgram:
		if call := tool.ResponsesCodeInterpreterToolCall; call != nil {
			visit(source, stringValue(call.Code), false)
		}
	case schemas.ResponsesMessageTypeImageGenerationCall:
		if call := tool.ResponsesImageGenerationCall; call != nil {
			visit(source, stringValue(call.RevisedPrompt), false)
		}
	}
}

// responsesOutputDelta reports whether a Responses stream event's delta continues output text,
// and whether that text is the reply.
func responsesOutputDelta(eventType schemas.ResponsesStreamResponseType) (output, reply bool) {
	switch eventType {
	case schemas.ResponsesStreamResponseTypeOutputTextDelta, schemas.ResponsesStreamResponseTypeRefusalDelta:
		return true, true
	case schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta,
		schemas.ResponsesStreamResponseTypeCustomToolCallInputDelta,
		schemas.ResponsesStreamResponseTypeShellCallCommandDelta,
		schemas.ResponsesStreamResponseTypeApplyPatchCallOperationDiffDelta,
		schemas.ResponsesStreamResponseTypeCodeInterpreterCallCodeDelta:
		return true, false
	}
	return false, false
}

// readChat counts the text of a Chat Completions reply, or of one chunk of its stream, and of the calls of
// Gemini's own tools that came with it.
func (m *textMeter) readChat(response *schemas.BifrostChatResponse, hosted []bridge.HostedCall) {
	if response == nil || len(response.Choices) == 0 {
		return
	}
	var material textMaterial
	for _, call := range hosted {
		responsesItemOutputText(0, call.Item, func(_ textSource, text string, _ bool) { material.output += len(text) })
	}
	for i := range response.Choices {
		choice := &response.Choices[i]
		chatOutputText(choice, func(_ textSource, text string, _ bool) { material.output += len(text) })
		var details []schemas.ChatReasoningDetails
		var reasoning *string
		if stream := choice.ChatStreamResponseChoice; stream != nil && stream.Delta != nil {
			details, reasoning = stream.Delta.ReasoningDetails, stream.Delta.Reasoning
		}
		if unary := choice.ChatNonStreamResponseChoice; unary != nil && unary.Message != nil && unary.Message.ChatAssistantMessage != nil {
			assistant := unary.Message.ChatAssistantMessage
			details, reasoning = assistant.ReasoningDetails, assistant.Reasoning
		}
		// The reasoning string repeats the text of its details, then holds Claude's thinking
		// that has no detail, so the longer of the two counts.
		detailText := 0
		for _, detail := range details {
			switch detail.Type {
			case schemas.BifrostReasoningDetailsTypeText:
				if detail.Text != nil {
					detailText += len(*detail.Text)
					material.visible = 1
				}
			case schemas.BifrostReasoningDetailsTypeSummary, schemas.BifrostReasoningDetailsTypeEncrypted:
				material.opaque = 1
			}
		}
		if textBytes(reasoning) > 0 {
			material.visible = 1
		}
		material.reasoning += max(detailText, textBytes(reasoning))
	}
	m.add(material, 1)
	m.observed = true
}

func responsesItemTextMaterial(item *schemas.ResponsesMessage) textMaterial {
	var material textMaterial
	if item == nil || item.Type == nil {
		return material
	}
	responsesItemOutputText(0, item, func(_ textSource, text string, _ bool) { material.output += len(text) })
	if item.Content != nil {
		for _, block := range item.Content.ContentBlocks {
			if block.Type == schemas.ResponsesOutputMessageContentTypeReasoning {
				material.reasoning += textBytes(block.Text)
				material.visible = 1
			}
		}
	}
	if item.ResponsesReasoning != nil && (len(item.ResponsesReasoning.Summary) > 0 || item.ResponsesReasoning.EncryptedContent != nil) {
		material.opaque = 1
	}
	return material
}

// readResponses counts the text of a whole Responses reply, in place of what its events have given.
func (m *textMeter) readResponses(response *schemas.BifrostResponsesResponse) {
	if response == nil {
		return
	}
	m.textMaterial = textMaterial{}
	for i := range response.Output {
		m.add(responsesItemTextMaterial(&response.Output[i]), 1)
	}
	m.observed = true
	m.items = nil
}

// readEvent counts the text that an event of a Responses stream adds.
func (m *textMeter) readEvent(event *schemas.BifrostResponsesStreamResponse) {
	if event.Type == schemas.ResponsesStreamResponseTypeCompleted || event.Type == schemas.ResponsesStreamResponseTypeIncomplete {
		// The validated terminal snapshot replaces accumulated deltas, so echoes
		// and item-done snapshots never count the same text twice.
		m.readResponses(event.Response)
		return
	}
	if event.OutputIndex == nil {
		return
	}
	index := *event.OutputIndex
	previous := m.items[index]
	current := previous
	switch output, _ := responsesOutputDelta(event.Type); {
	case output:
		current.output += textBytes(event.Delta)
	case event.Type == schemas.ResponsesStreamResponseTypeOutputItemAdded, event.Type == schemas.ResponsesStreamResponseTypeOutputItemDone:
		current = responsesItemTextMaterial(event.Item)
	case event.Type == schemas.ResponsesStreamResponseTypeReasoningSummaryPartAdded,
		event.Type == schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta:
		current.opaque = 1
	case event.Type == schemas.ResponsesStreamResponseTypeReasoningTextDelta:
		current.reasoning += textBytes(event.Delta)
		current.visible = 1
	case event.Type == schemas.ResponsesStreamResponseTypeContentPartAdded:
		if event.Part != nil && event.Part.Type == schemas.ResponsesOutputMessageContentTypeReasoning {
			current.visible = 1
		}
	default:
		return
	}
	if m.items == nil {
		m.items = make(map[int]textMaterial)
	}
	m.items[index] = current
	m.add(previous, -1)
	m.add(current, 1)
	m.observed = true
}

// reasoningBytes is the size of the reasoning that the text of a reply to the request shows, where all of it is shown.
func (m textMaterial) reasoningBytes(resolution *catalog.ResolvedRequest) (size int, known bool) {
	switch reasons := resolution.Deployment.ReasoningSupported; {
	case m.opaque > 0:
		return 0, false
	// Native Claude thinking is summarized even when core labels it text.
	case resolution.UsesClaudeWire() && (m.visible > 0 || reasons):
		return 0, false
	case m.visible > 0:
		return m.reasoning, true
	default:
		return 0, !reasons
	}
}
