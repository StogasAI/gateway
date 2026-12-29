package anthropic

import (
	providerUtils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
)

// Claude binds each thinking block to everything before it, the earlier blocks of its own
// reply included, and refuses a block whose earlier content changed or moved ("The block is
// bound to a different conversation"). Chat Completions returns reasoning apart from the text
// and tool calls, so it cannot keep a block's place among them. Anthropic accepts history that
// leaves out the newest thinking blocks of a reply, so a Chat reply returns in
// reasoning_details only the thinking that starts it. Later thinking, such as a progress update
// before a tool call, stays readable in the reply's reasoning text.

// thinkingBlockSeparator comes between the texts of two thinking blocks in a Chat reply's
// reasoning text, whole or streamed. Claude writes each progress update as a block of its own,
// and without a blank line one update runs into the next. The text of a reasoning detail stays
// exactly the block's own.
const thinkingBlockSeparator = "\n\n"

func isAnthropicThinkingBlock(blockType AnthropicContentBlockType) bool {
	return blockType == AnthropicContentBlockTypeThinking || blockType == AnthropicContentBlockTypeRedactedThinking
}

// chatReasoning is a Chat reply's reasoning: details for the thinking that starts it, and the
// text of all of its thinking.
func chatReasoning(blocks []AnthropicContentBlock) (details []schemas.ChatReasoningDetails, text string) {
	answered := false
	for _, block := range blocks {
		if !isAnthropicThinkingBlock(block.Type) {
			answered = true
			continue
		}
		if block.Thinking != nil && *block.Thinking != "" {
			if text != "" {
				text += thinkingBlockSeparator
			}
			text += *block.Thinking
		}
		switch {
		case answered:
		case block.Type == AnthropicContentBlockTypeThinking:
			details = append(details, schemas.ChatReasoningDetails{
				Index: len(details), Type: schemas.BifrostReasoningDetailsTypeText, Text: block.Thinking, Signature: block.Signature,
			})
		case block.Data != nil && *block.Data != "":
			details = append(details, schemas.ChatReasoningDetails{
				Index: len(details), Type: schemas.BifrostReasoningDetailsTypeEncrypted, Data: new(providerUtils.LabelClaudeRedactedData(*block.Data)),
			})
		}
	}
	return details, text
}

// chatStreamThinking gives a Chat stream's chunks the reasoning that chatReasoning gives a whole
// reply. Claude streams one block at a time, so a block's deltas arrive before the next starts.
type chatStreamThinking struct {
	answered bool // a block other than thinking has started
	streamed bool // some thinking text has streamed, of the block at index
	index    int
}

// fit changes the chunk that an event became. It returns nil for one that would carry only what
// cannot come back.
func (t *chatStreamThinking) fit(event *AnthropicStreamEvent, chunk *schemas.BifrostChatResponse) *schemas.BifrostChatResponse {
	if event.Type == AnthropicStreamEventTypeContentBlockStart && event.ContentBlock != nil {
		if t.answered && event.ContentBlock.Type == AnthropicContentBlockTypeRedactedThinking {
			return nil
		}
		t.answered = t.answered || !isAnthropicThinkingBlock(event.ContentBlock.Type)
	}
	if chunk == nil || event.Type != AnthropicStreamEventTypeContentBlockDelta || event.Delta == nil || event.Index == nil {
		return chunk
	}
	switch event.Delta.Type {
	case AnthropicStreamDeltaTypeSignature:
		if t.answered {
			return nil
		}
	case AnthropicStreamDeltaTypeThinking:
		delta := chunk.Choices[0].ChatStreamResponseChoice.Delta
		if t.answered {
			delta.ReasoningDetails = nil
		}
		if t.streamed && t.index != *event.Index {
			delta.Reasoning = schemas.Ptr(thinkingBlockSeparator + *delta.Reasoning)
		}
		t.streamed, t.index = true, *event.Index
	}
	return chunk
}
