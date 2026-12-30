package schemas

// Only OpenAI's models take a tool_choice of type allowed_tools: the model reads every declared
// tool, so its cached prompt outlives a change of the list, and calls only the tools that the list
// names. Meta's Muse models refuse the choice, Claude and Gemini have none like it, and the servers
// of open models know none. The narrowing below gives each of them the tools that the list names,
// which are all that a model may then call, and the list's mode as its tool choice. It changes
// neither the caller's request nor its lists.

// OnlyAllowedChatTools returns a Chat Completions request narrowed to the tools that its
// allowed_tools names, or the request itself where it has no such list.
func OnlyAllowedChatTools(request *BifrostChatRequest) *BifrostChatRequest {
	if request == nil || request.Params == nil || request.Params.ToolChoice.allowedTools() == nil {
		return request
	}
	narrowed, params := *request, *request.Params
	NarrowChatAllowedTools(&params)
	narrowed.Params = &params
	return &narrowed
}

// NarrowChatAllowedTools narrows Chat Completions parameters that no other request holds. A function
// and a custom tool never share a name.
func NarrowChatAllowedTools(params *ChatParameters) {
	allowed := params.ToolChoice.allowedTools()
	if allowed == nil {
		return
	}
	names := make(map[string]bool, len(allowed.Tools))
	for _, tool := range allowed.Tools {
		if tool.Custom != nil {
			names[tool.Custom.Name] = true
		} else {
			names[tool.Function.Name] = true
		}
	}
	var kept []ChatTool
	for _, tool := range params.Tools {
		if tool.Function != nil && names[tool.Function.Name] || tool.Custom != nil && names[tool.Custom.Name] {
			kept = append(kept, tool)
		}
	}
	params.Tools, params.ToolChoice = kept, &ChatToolChoice{ChatToolChoiceStr: listMode(&allowed.Mode, len(kept))}
}

// listMode is the tool choice that a narrowed list leaves. Providers refuse any other than none without tools,
// and OpenAI takes a list without a mode, which leaves the model the choice.
func listMode(mode *string, kept int) *string {
	switch {
	case kept == 0:
		return Ptr(string(ChatToolChoiceTypeNone))
	case mode == nil || *mode == "":
		return Ptr(string(ChatToolChoiceTypeAuto))
	}
	return mode
}

func (choice *ChatToolChoice) allowedTools() *ChatToolChoiceAllowedTools {
	if choice == nil || choice.ChatToolChoiceStruct == nil {
		return nil
	}
	return choice.ChatToolChoiceStruct.AllowedTools
}

// OnlyAllowedResponsesTools returns a Responses request narrowed to the tools that its allowed_tools
// names, or the request itself where it has no such list.
func OnlyAllowedResponsesTools(request *BifrostResponsesRequest) *BifrostResponsesRequest {
	if request == nil || request.Params == nil || request.Params.ToolChoice.allowedTools() == nil {
		return request
	}
	narrowed, params := *request, *request.Params
	NarrowResponsesAllowedTools(&params)
	narrowed.Params = &params
	return &narrowed
}

// NarrowResponsesAllowedTools narrows Responses parameters that no other request holds. An entry of
// the list names a function or a custom tool by its name, a remote MCP server by its label, and any
// other tool by its type.
func NarrowResponsesAllowedTools(params *ResponsesParameters) {
	choice := params.ToolChoice.allowedTools()
	if choice == nil {
		return
	}
	names, servers, types := map[string]bool{}, map[string]bool{}, map[ResponsesToolType]bool{}
	for _, tool := range choice.Tools {
		switch {
		case tool.ServerLabel != nil:
			servers[*tool.ServerLabel] = true
		case tool.Name != nil:
			names[*tool.Name] = true
		default:
			types[CanonicalResponsesToolType(tool.Type)] = true
		}
	}
	var kept []ResponsesTool
	for _, tool := range params.Tools {
		// A namespace can have the name of a function outside it.
		if types[ResponsesToolType(tool.WrittenType())] || tool.Name != nil && names[*tool.Name] && tool.Type != ResponsesToolTypeNamespace ||
			tool.ResponsesToolMCP != nil && servers[tool.ResponsesToolMCP.ServerLabel] {
			kept = append(kept, tool)
		}
	}
	params.Tools, params.ToolChoice = kept, &ResponsesToolChoice{ResponsesToolChoiceStr: listMode(choice.Mode, len(kept))}
}

func (choice *ResponsesToolChoice) allowedTools() *ResponsesToolChoiceStruct {
	if choice == nil || choice.ResponsesToolChoiceStruct == nil || choice.ResponsesToolChoiceStruct.Type != ResponsesToolChoiceTypeAllowedTools {
		return nil
	}
	return choice.ResponsesToolChoiceStruct
}
