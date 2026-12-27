package anthropic

import "slices"

// joinConsecutiveTurns joins each user or assistant message to the one before it when both have
// the same role. The loop above starts a message at each group of tool calls or tool results, so a
// turn such as [tool_result, text] or [thinking, tool_use, thinking, text] left as two messages.
// Anthropic reads them as one turn, but a client of the Messages API must find its own turns
// upstream, where errors index messages. Two messages that each hold a message item of the client
// (clientTurns) stay apart, as the client sent them, and a user message that holds a tool result
// stays apart from one before it that holds anything else, since tool results lead a turn.
func joinConsecutiveTurns(messages []AnthropicMessage, clientTurns []bool) []AnthropicMessage {
	joined := messages[:0]
	// last is what the message at the end of joined holds. Its blocks are copied before the first join, because
	// others can hold the same.
	var last struct{ clientTurn, otherThanResults, copied bool }
	for i, message := range messages {
		blocks := message.Content.ContentBlocks
		clientTurn, results := i < len(clientTurns) && clientTurns[i], 0
		for b := range blocks {
			if blocks[b].Type == AnthropicContentBlockTypeToolResult {
				results++
			}
		}
		n := len(joined)
		if n > 0 && !(last.clientTurn && clientTurn) && canShareATurn(&joined[n-1], &message) &&
			!(message.Role == AnthropicMessageRoleUser && results > 0 && last.otherThanResults) {
			turn := &joined[n-1].Content
			if !last.copied {
				turn.ContentBlocks = slices.Clip(turn.ContentBlocks)
			}
			turn.ContentBlocks = append(turn.ContentBlocks, blocks...)
			last.clientTurn = last.clientTurn || clientTurn
			last.otherThanResults = last.otherThanResults || results < len(blocks)
			last.copied = true
			continue
		}
		joined = append(joined, message)
		last.clientTurn, last.otherThanResults, last.copied = clientTurn, results < len(blocks), false
	}
	return joined
}

// canShareATurn reports whether two messages have one role, the user's or the assistant's, and hold blocks.
func canShareATurn(one, other *AnthropicMessage) bool {
	return one.Role == other.Role && (one.Role == AnthropicMessageRoleAssistant || one.Role == AnthropicMessageRoleUser) &&
		one.Content.ContentStr == nil && other.Content.ContentStr == nil
}
