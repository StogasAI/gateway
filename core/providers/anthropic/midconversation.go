package anthropic

import "github.com/maximhq/bifrost/core/schemas"

// chatMidConvPlacementOK reports whether the system message at index i sits where Anthropic
// accepts role:"system". Tool messages become the user message that carries their results,
// and consecutive system messages form one section that the rule judges as a whole, so both
// clauses look past the system messages beside it.
func chatMidConvPlacementOK(messages []schemas.ChatMessage, i int) bool {
	isSystem := func(role schemas.ChatMessageRole) bool {
		return role == schemas.ChatMessageRoleSystem || role == schemas.ChatMessageRoleDeveloper
	}
	prev := i - 1
	for prev >= 0 && isSystem(messages[prev].Role) {
		prev--
	}
	if prev < 0 || (messages[prev].Role != schemas.ChatMessageRoleUser && messages[prev].Role != schemas.ChatMessageRoleTool) {
		return false
	}
	next := i + 1
	for next < len(messages) && isSystem(messages[next].Role) {
		next++
	}
	return next == len(messages) || messages[next].Role == schemas.ChatMessageRoleAssistant
}
