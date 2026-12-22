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
	isClientTurn := func(i int) bool { return i < len(clientTurns) && clientTurns[i] }
	joined := messages[:0]
	lastIsClientTurn := false
	for i, message := range messages {
		if n := len(joined); n > 0 && !(lastIsClientTurn && isClientTurn(i)) && continuesTurn(&joined[n-1], &message) {
			previous := &joined[n-1]
			previous.Content.ContentBlocks = append(slices.Clip(previous.Content.ContentBlocks), message.Content.ContentBlocks...)
			lastIsClientTurn = lastIsClientTurn || isClientTurn(i)
			continue
		}
		joined = append(joined, message)
		lastIsClientTurn = isClientTurn(i)
	}
	return joined
}

// continuesTurn reports whether next can join the turn of previous, the message before it.
func continuesTurn(previous, next *AnthropicMessage) bool {
	if previous.Role != next.Role || previous.Content.ContentStr != nil || next.Content.ContentStr != nil {
		return false
	}
	switch next.Role {
	case AnthropicMessageRoleAssistant:
		return true
	case AnthropicMessageRoleUser:
		isToolResult := func(block AnthropicContentBlock) bool { return block.Type == AnthropicContentBlockTypeToolResult }
		return !slices.ContainsFunc(next.Content.ContentBlocks, isToolResult) ||
			!slices.ContainsFunc(previous.Content.ContentBlocks, func(block AnthropicContentBlock) bool { return !isToolResult(block) })
	}
	return false
}
