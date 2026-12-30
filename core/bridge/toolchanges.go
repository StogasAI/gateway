package bridge

import (
	"slices"

	"github.com/maximhq/bifrost/core/schemas"
)

// ChangesTools reports whether a system message offers the model a tool or withdraws one (tool_addition, tool_removal).
func ChangesTools(item *schemas.ResponsesMessage) bool {
	return item.Content != nil && slices.ContainsFunc(item.Content.ContentBlocks, func(block schemas.ResponsesMessageContentBlock) bool { return block.ToolChange != nil })
}

// ApplyToolChanges gives a request the tools that hold at the end of its conversation, where the reply comes, for a model
// that reads one list of them. Claude alone reads a change in its place, which keeps the prompt cache of what stands before
// it (https://platform.claude.com/docs/en/build-with-claude/mid-conversation-system-messages#mid-conversation-tool-changes):
// a message offers a tool that the list holds back (defer_loading), defines one of its own or withdraws one. Core leaves
// such a block out for any other model. A line of text takes its place here, which explains the calls around it, as LLM
// Gateway writes it. searched says that the request has a search, which finds the tools that no message offers.
func ApplyToolChanges(params *schemas.ResponsesParameters, input []schemas.ResponsesMessage, searched bool) []schemas.ResponsesMessage {
	offered, defined := map[string]bool{}, map[string]schemas.ResponsesTool{}
	var names []string // The names of defined, in the order of the conversation.
	shared := true
	for index := range input {
		if !ChangesTools(&input[index]) {
			continue
		}
		if shared {
			input, shared = slices.Clone(input), false
		}
		blocks := slices.Clone(input[index].Content.ContentBlocks)
		for at, block := range blocks {
			change := block.ToolChange
			if change == nil {
				continue
			}
			name := change.Name
			if change.Definition != nil {
				name = change.Definition.Name
			}
			if name == nil {
				continue
			}
			if _, known := defined[*name]; change.Definition != nil {
				if defined[*name] = *change.Definition; !known {
					names = append(names, *name)
				}
			}
			text := "Tool no longer available: " + *name
			if offered[*name] = block.Type == schemas.ResponsesInputMessageContentBlockTypeToolAddition; offered[*name] {
				text = "Tool now available: " + *name
			}
			blocks[at] = schemas.ResponsesMessageContentBlock{Type: schemas.ResponsesInputMessageContentBlockTypeText, Text: &text, CacheControl: block.CacheControl}
		}
		input[index].Content = &schemas.ResponsesMessageContent{ContentBlocks: blocks}
	}
	tools := make([]schemas.ResponsesTool, 0, len(params.Tools)+len(names))
	for _, tool := range params.Tools {
		if tool.Name != nil {
			if definition, redefined := defined[*tool.Name]; redefined {
				tool = definition
				delete(defined, *tool.Name)
			}
			switch offers, changed := offered[*tool.Name]; {
			case changed && offers:
				tool.DeferLoading = nil
			case changed, !searched && tool.DeferLoading != nil && *tool.DeferLoading:
				continue
			}
		}
		tools = append(tools, tool)
	}
	for _, name := range names {
		if tool, own := defined[name]; own && offered[name] {
			tools = append(tools, tool)
		}
	}
	switch {
	case len(tools) > 0:
		params.Tools = tools
	case len(params.Tools) > 0:
		// A choice between no tools is an error to OpenAI. One that asks for a tool stays, because no reply can hold its call.
		params.Tools, params.ParallelToolCalls = nil, nil
		if choice := params.ToolChoice; choice != nil && choice.ResponsesToolChoiceStr != nil && slices.Contains([]string{"auto", "none"}, *choice.ResponsesToolChoiceStr) {
			params.ToolChoice = nil
		}
	}
	return input
}
