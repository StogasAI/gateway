package anthropic

import "github.com/maximhq/bifrost/core/schemas"

// Claude binds each thinking block to everything before it, the earlier blocks of its own
// reply included, and refuses a block whose earlier content changed or moved ("The block is
// bound to a different conversation"). History in OpenAI's shapes cannot keep a block's place
// among the other blocks of a reply: Chat Completions returns reasoning apart from the text and
// tool calls, and a Responses client or a proxy can leave out or rewrite an item, such as a
// hosted tool call, before a later reasoning item. Anthropic accepts history that leaves out
// the newest thinking blocks of a reply, so a Chat reply returns in reasoning_details, and a
// request with OpenAI's reasoning items (SetOpenAIReasoning) sends, only the thinking that
// starts each reply, unless the request came in as Anthropic's own body, which keeps each block
// in its place. Later thinking, such as a progress update before a tool call, stays readable in
// a Chat reply's reasoning text and in Responses summaries.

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
				Index: len(details), Type: schemas.BifrostReasoningDetailsTypeEncrypted, Data: block.Data,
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

// leaveOutLaterThinking leaves out each thinking and redacted_thinking block that follows
// another block of its assistant turn, and an assistant message that holds nothing else.
// Anthropic reads consecutive assistant messages as one turn. The MCP connector's tool listing
// comes before the thinking that starts a reply and is no part of what the thinking is bound to
// (capture anthropic/mcp-tool-listing), so thinking after it still starts the reply.
func leaveOutLaterThinking(messages []AnthropicMessage) []AnthropicMessage {
	kept := messages[:0]
	answered := false
	for _, message := range messages {
		switch {
		case message.Role != AnthropicMessageRoleAssistant:
			answered = false
		case message.Content.ContentStr != nil:
			answered = answered || *message.Content.ContentStr != ""
		default:
			blocks := message.Content.ContentBlocks
			message.Content.ContentBlocks, answered = withoutLaterThinking(blocks, answered)
			if len(message.Content.ContentBlocks) == 0 && len(blocks) > 0 {
				continue
			}
		}
		kept = append(kept, message)
	}
	return kept
}

// withoutLaterThinking returns blocks without the thinking that follows another block, or
// any thinking when the turn has already answered, and whether the turn has answered after
// them. It copies blocks only when it leaves one out.
func withoutLaterThinking(blocks []AnthropicContentBlock, answered bool) ([]AnthropicContentBlock, bool) {
	var kept []AnthropicContentBlock
	for i, block := range blocks {
		thinking := isAnthropicThinkingBlock(block.Type)
		if thinking && answered {
			if kept == nil {
				kept = append(make([]AnthropicContentBlock, 0, len(blocks)-1), blocks[:i]...)
			}
			continue
		}
		answered = answered || !thinking && block.Type != AnthropicContentBlockTypeMCPToolListing
		if kept != nil {
			kept = append(kept, block)
		}
	}
	if kept == nil {
		return blocks, answered
	}
	return kept, answered
}
