package anthropic

import (
	"slices"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
)

// chatSystemPlacements reports for each message whether it is a system message that stands where Anthropic
// accepts role:"system". Tool messages become the user message that carries their results,
// and consecutive system messages form one section that the rule judges as a whole, so both
// clauses look past the system messages beside it.
func chatSystemPlacements(messages []schemas.ChatMessage) []bool {
	isSystem := func(role schemas.ChatMessageRole) bool {
		return role == schemas.ChatMessageRoleSystem || role == schemas.ChatMessageRoleDeveloper
	}
	accepted := make([]bool, len(messages))
	for start := 0; start < len(messages); {
		end := start
		for end < len(messages) && isSystem(messages[end].Role) {
			end++
		}
		if start > 0 && (messages[start-1].Role == schemas.ChatMessageRoleUser || messages[start-1].Role == schemas.ChatMessageRoleTool) &&
			(end == len(messages) || messages[end].Role == schemas.ChatMessageRoleAssistant) {
			for i := start; i < end; i++ {
				accepted[i] = true
			}
		}
		start = end + 1
	}
	return accepted
}

// clearAtNextUserMessage is the clear_at of a system message for one turn. Claude reads it until a
// user message follows it, and a turn of tool results counts as one.
const clearAtNextUserMessage = "next_user_message"

// clearedBy reports whether Claude no longer reads the system message at index i, where lastUser is the
// index of the last user message.
func clearedBy(clearAt *string, i, lastUser int) bool {
	return clearAt != nil && *clearAt == clearAtNextUserMessage && i < lastUser
}

// lastUserItem returns the index of the last item that goes out in a user message, or -1: the user's own
// or a result of the client's tools.
func lastUserItem(items []schemas.ResponsesMessage) int {
	for i := len(items) - 1; i >= 0; i-- {
		if items[i].Role != nil && *items[i].Role == schemas.ResponsesInputMessageRoleUser ||
			items[i].Type != nil && strings.HasSuffix(string(*items[i].Type), "_output") {
			return i
		}
	}
	return -1
}

// WithoutClearedMessages returns items as a model reads them that knows no system message for one turn: without those that
// Claude would no longer read, and without the field, which no other provider has.
func WithoutClearedMessages(items []schemas.ResponsesMessage) []schemas.ResponsesMessage {
	if !slices.ContainsFunc(items, func(item schemas.ResponsesMessage) bool { return item.ClearAt != nil }) {
		return items
	}
	lastUser := lastUserItem(items)
	read := make([]schemas.ResponsesMessage, 0, len(items))
	for i, item := range items {
		if !clearedBy(item.ClearAt, i, lastUser) {
			item.ClearAt = nil
			read = append(read, item)
		}
	}
	return read
}

// lastUserMessage returns the index of the last user message, or -1.
func lastUserMessage(messages []AnthropicMessage) int {
	for i := len(messages) - 1; i >= 0; i-- {
		if messages[i].Role == AnthropicMessageRoleUser {
			return i
		}
	}
	return -1
}

// systemRunChangesTools reports whether a run of system messages adds or withdraws a tool. A misplaced one
// goes out as the caller wrote it, because without the change the model would answer with other tools and
// nothing would say so, while Anthropic's refusal names what is wrong with it.
func systemRunChangesTools(run []AnthropicMessage) bool {
	for i := range run {
		if slices.ContainsFunc(run[i].Content.ContentBlocks, func(block AnthropicContentBlock) bool { return isToolChangeBlock(block.Type) }) {
			return true
		}
	}
	return false
}
