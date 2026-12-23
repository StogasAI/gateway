package stogas

import (
	"github.com/maximhq/bifrost/core/schemas"
)

// Only OpenAI's models take a tool_choice of type allowed_tools (captures openai/chat-allowed-tools
// and openai/responses-allowed-tools): the model reads every declared tool, so its cached prompt
// outlives a change of the list, and calls only the tools that the list names. Meta's Muse models
// refuse the choice, Claude and Gemini have none like it, and the servers of open models know none.
// Each of them gets only the tools that the list names, which are all that a model can then call,
// and the list's mode as its tool_choice. The request's checks have read the list, and the
// checks of the reply hold the model to it, whatever its provider got.

// chatAllowedTools leaves a Chat Completions request with the tools that its allowed_tools names. A
// function and a custom tool never share a name.
func chatAllowedTools(params *schemas.ChatParameters) {
	if params == nil || params.ToolChoice == nil || params.ToolChoice.ChatToolChoiceStruct == nil ||
		params.ToolChoice.ChatToolChoiceStruct.AllowedTools == nil {
		return
	}
	allowed := params.ToolChoice.ChatToolChoiceStruct.AllowedTools
	names := make(map[string]bool, len(allowed.Tools))
	for _, tool := range allowed.Tools {
		if tool.Custom != nil {
			names[tool.Custom.Name] = true
		} else {
			names[tool.Function.Name] = true
		}
	}
	var kept []schemas.ChatTool
	for _, tool := range params.Tools {
		if tool.Function != nil && names[tool.Function.Name] || tool.Custom != nil && names[tool.Custom.Name] {
			kept = append(kept, tool)
		}
	}
	params.Tools = kept
	params.ToolChoice = &schemas.ChatToolChoice{ChatToolChoiceStr: &allowed.Mode}
}

// responsesAllowedTools leaves a Responses request with the tools that its allowed_tools names. An
// entry names a function or a custom tool by its name, a remote MCP server by its label, and any
// other tool by its type. None names a tool of a namespace, except of functions, whose tools the
// request already holds as top-level tools.
func responsesAllowedTools(params *schemas.ResponsesParameters) {
	if params == nil || params.ToolChoice == nil || params.ToolChoice.ResponsesToolChoiceStruct == nil ||
		params.ToolChoice.ResponsesToolChoiceStruct.Type != schemas.ResponsesToolChoiceTypeAllowedTools {
		return
	}
	choice := params.ToolChoice.ResponsesToolChoiceStruct
	names, servers, types := map[string]bool{}, map[string]bool{}, map[schemas.ResponsesToolType]bool{}
	for _, tool := range choice.Tools {
		switch {
		case tool.ServerLabel != nil:
			servers[*tool.ServerLabel] = true
		case tool.Name != nil:
			names[*tool.Name] = true
		default:
			types[schemas.CanonicalResponsesToolType(tool.Type)] = true
		}
	}
	var kept []schemas.ResponsesTool
	for _, tool := range params.Tools {
		switch {
		case tool.Type == schemas.ResponsesToolTypeNamespace:
		case tool.Type == schemas.ResponsesToolTypeMCP:
			if tool.ResponsesToolMCP != nil && servers[tool.ResponsesToolMCP.ServerLabel] {
				kept = append(kept, tool)
			}
		case types[tool.Type], tool.Name != nil && names[*tool.Name]:
			kept = append(kept, tool)
		}
	}
	params.Tools = kept
	params.ToolChoice = &schemas.ResponsesToolChoice{ResponsesToolChoiceStr: choice.Mode}
}
