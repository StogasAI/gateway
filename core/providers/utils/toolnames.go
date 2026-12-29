package utils

import (
	"bytes"
	"encoding/json"
	"maps"
	"slices"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/tidwall/gjson"
)

// Stogas: a wire refuses a tool whose name is too long for it or has a character that it does not know, such as the
// dot that MCP allows, although another wire takes the same request. AliasChatToolNames and AliasResponsesToolNames
// send such a tool under a name that the wire takes, as FlattenResponsesNamespaceTools does with the functions that it
// takes out of a namespace, and its calls come back under the caller's name.

// wireToolNames gives the tools of one request the names that a wire takes.
type wireToolNames struct {
	limit    ToolNameLimit
	declared map[string]bool   // the caller's names of the request's tools
	wire     map[string]string // by the caller's name, for the names that change
	own      map[string]string // the caller's name by the wire's
}

func newWireToolNames(limit ToolNameLimit) *wireToolNames {
	return &wireToolNames{limit: limit, declared: map[string]bool{}, wire: map[string]string{}, own: map[string]string{}}
}

// name is the wire's form of a tool's name: the name itself where the wire takes it, or a readable alias of it, or one
// with a hash where the readable one is too long or names another tool.
func (n *wireToolNames) name(name string) string {
	if name == "" || len(name) <= n.limit.MaxLength && n.limit.Sanitize(name) == name {
		return name
	}
	if alias, known := n.wire[name]; known {
		return alias
	}
	alias := toolNameAlias(name, name, n.limit)
	if n.declared[alias] || n.own[alias] != "" {
		alias = hashedToolName(name, name, n.limit)
	}
	n.wire[name], n.own[alias] = alias, name
	return alias
}

func (n *wireToolNames) pointer(name *string) *string {
	if name == nil {
		return nil
	}
	return new(n.name(*name))
}

// aliases are the caller's names of the tools that got another, or nil.
func (n *wireToolNames) aliases() map[string]string {
	if len(n.own) == 0 {
		return nil
	}
	return n.own
}

// AliasChatToolNames returns a copy of r whose tools, calls and tool choice have names that the wire takes, or r where
// they all have. The copy records the caller's names for RestoreChatCustomToolCalls and the wrapper of a stream.
func AliasChatToolNames(r *schemas.BifrostChatRequest, limit ToolNameLimit) *schemas.BifrostChatRequest {
	if r == nil {
		return r
	}
	names := newWireToolNames(limit)
	cp := *r
	if r.Params != nil {
		params := *r.Params
		params.Tools = slices.Clone(r.Params.Tools)
		for _, tool := range params.Tools {
			names.declared[chatToolName(tool)] = true
		}
		for i := range params.Tools {
			names.chatTool(&params.Tools[i])
		}
		params.ToolChoice = names.chatToolChoice(params.ToolChoice)
		cp.Params = &params
	}
	cp.Input = slices.Clone(r.Input)
	for i := range cp.Input {
		message := &cp.Input[i]
		if message.Role == schemas.ChatMessageRoleTool {
			message.Name = names.pointer(message.Name)
		}
		if message.ChatAssistantMessage == nil || len(message.ChatAssistantMessage.ToolCalls) == 0 {
			continue
		}
		assistant := *message.ChatAssistantMessage
		assistant.ToolCalls = slices.Clone(assistant.ToolCalls)
		for j := range assistant.ToolCalls {
			call := &assistant.ToolCalls[j]
			call.Function.Name = names.pointer(call.Function.Name)
			if call.Custom != nil {
				custom := *call.Custom
				custom.Name = names.pointer(custom.Name)
				call.Custom = &custom
			}
		}
		message.ChatAssistantMessage = &assistant
	}
	if cp.ToolNameAliases = names.aliases(); cp.ToolNameAliases == nil {
		return r
	}
	return &cp
}

func chatToolName(tool schemas.ChatTool) string {
	switch {
	case tool.Function != nil:
		return tool.Function.Name
	case tool.Custom != nil:
		return tool.Custom.Name
	}
	return ""
}

func (n *wireToolNames) chatTool(tool *schemas.ChatTool) {
	own := chatToolName(*tool)
	alias := n.name(own)
	if alias == own {
		return
	}
	if tool.Function != nil {
		function := *tool.Function
		function.Name, tool.Function = alias, &function
	} else {
		custom := *tool.Custom
		custom.Name, tool.Custom = alias, &custom
	}
	tool.InvalidateSerialized()
}

func (n *wireToolNames) chatToolChoice(choice *schemas.ChatToolChoice) *schemas.ChatToolChoice {
	if choice == nil || choice.ChatToolChoiceStruct == nil {
		return choice
	}
	one := *choice.ChatToolChoiceStruct
	if one.Function != nil {
		one.Function = &schemas.ChatToolChoiceFunction{Name: n.name(one.Function.Name)}
	}
	if one.Custom != nil {
		one.Custom = &schemas.ChatToolChoiceCustom{Name: n.name(one.Custom.Name)}
	}
	if one.AllowedTools != nil {
		allowed := *one.AllowedTools
		allowed.Tools = slices.Clone(allowed.Tools)
		for i := range allowed.Tools {
			tool := &allowed.Tools[i]
			tool.Function.Name = n.name(tool.Function.Name)
			if tool.Custom != nil {
				tool.Custom = &schemas.ChatToolChoiceCustom{Name: n.name(tool.Custom.Name)}
			}
		}
		one.AllowedTools = &allowed
	}
	return &schemas.ChatToolChoice{ChatToolChoiceStr: choice.ChatToolChoiceStr, ChatToolChoiceStruct: &one}
}

// AliasResponsesToolNames is AliasChatToolNames for a Responses request, whose tools can also stand in a namespace or
// come from the output of a tool search.
func AliasResponsesToolNames(r *schemas.BifrostResponsesRequest, limit ToolNameLimit) *schemas.BifrostResponsesRequest {
	if r == nil {
		return r
	}
	names := newWireToolNames(limit)
	cp := *r
	if r.Params != nil {
		params := *r.Params
		names.declare(params.Tools)
		params.Tools = names.responsesTools(params.Tools)
		if choice := params.ToolChoice; choice != nil && choice.ResponsesToolChoiceStruct != nil {
			one := *choice.ResponsesToolChoiceStruct
			one.Name = names.pointer(one.Name)
			one.Tools = slices.Clone(one.Tools)
			for i := range one.Tools {
				one.Tools[i].Name = names.pointer(one.Tools[i].Name)
			}
			params.ToolChoice = &schemas.ResponsesToolChoice{ResponsesToolChoiceStr: choice.ResponsesToolChoiceStr, ResponsesToolChoiceStruct: &one}
		}
		cp.Params = &params
	}
	cp.Input = slices.Clone(r.Input)
	for i := range cp.Input {
		cp.Input[i] = names.responsesItem(cp.Input[i])
	}
	if cp.ToolNameAliases = names.aliases(); cp.ToolNameAliases == nil {
		return r
	}
	return &cp
}

func (n *wireToolNames) declare(tools []schemas.ResponsesTool) {
	for _, tool := range tools {
		if tool.ResponsesToolNamespace != nil {
			n.declare(tool.ResponsesToolNamespace.Tools)
		} else if tool.Name != nil {
			n.declared[*tool.Name] = true
		}
	}
}

func (n *wireToolNames) responsesTools(tools []schemas.ResponsesTool) []schemas.ResponsesTool {
	tools = slices.Clone(tools)
	for i := range tools {
		switch tool := &tools[i]; {
		case tool.ResponsesToolNamespace != nil:
			tool.ResponsesToolNamespace = &schemas.ResponsesToolNamespace{Tools: n.responsesTools(tool.ResponsesToolNamespace.Tools)}
		case tool.Type == schemas.ResponsesToolTypeFunction || tool.Type == schemas.ResponsesToolTypeCustom:
			tool.Name = n.pointer(tool.Name)
		}
	}
	return tools
}

func (n *wireToolNames) responsesItem(item schemas.ResponsesMessage) schemas.ResponsesMessage {
	if item.Type == nil {
		return item
	}
	switch *item.Type {
	case schemas.ResponsesMessageTypeFunctionCall, schemas.ResponsesMessageTypeFunctionCallOutput,
		schemas.ResponsesMessageTypeCustomToolCall, schemas.ResponsesMessageTypeCustomToolCallOutput:
		call := item.ResponsesToolMessage
		if call == nil || call.Name == nil {
			return item
		}
		if alias := n.name(*call.Name); alias != *call.Name {
			renamed := *call
			renamed.Name = &alias
			item = item.WithoutPreservedBytes()
			item.ResponsesToolMessage = &renamed
		}
	case schemas.ResponsesMessageTypeToolSearchOutput:
		if tools, renamed := n.loadedTools(item.ToolSearchOutputTools); renamed {
			return item.WithSearchedTools(tools)
		}
	}
	return item
}

// loadedTools are the tools that a search loaded, whose bytes stay but for the names.
func (n *wireToolNames) loadedTools(tools json.RawMessage) (json.RawMessage, bool) {
	renamed := false
	var out [][]byte
	for _, tool := range gjson.ParseBytes(tools).Array() {
		raw, field, value := []byte(tool.Raw), "", any(nil)
		if tool.Get("type").String() == string(schemas.ResponsesToolTypeNamespace) {
			if members, changed := n.loadedTools(json.RawMessage(tool.Get("tools").Raw)); changed {
				field, value = "tools", members
			}
		} else if name := tool.Get("name").String(); n.name(name) != name {
			field, value = "name", n.name(name)
		}
		if field != "" {
			if changed, err := SetJSONField(raw, field, value); err == nil {
				raw, renamed = changed, true
			}
		}
		out = append(out, raw)
	}
	return json.RawMessage("[" + string(bytes.Join(out, []byte(","))) + "]"), renamed
}

// restoreChatToolNames gives the calls of a reply, or of a chunk of one, the caller's names.
func restoreChatToolNames(aliases map[string]string, response *schemas.BifrostChatResponse) {
	if len(aliases) == 0 || response == nil {
		return
	}
	for i := range response.Choices {
		choice := &response.Choices[i]
		var calls []schemas.ChatAssistantMessageToolCall
		switch {
		case choice.ChatStreamResponseChoice != nil && choice.Delta != nil:
			calls = choice.Delta.ToolCalls
		case choice.ChatNonStreamResponseChoice != nil && choice.Message != nil && choice.Message.ChatAssistantMessage != nil:
			calls = choice.Message.ChatAssistantMessage.ToolCalls
		}
		for j := range calls {
			restoreToolName(aliases, &calls[j].Function.Name)
			if calls[j].Custom != nil {
				restoreToolName(aliases, &calls[j].Custom.Name)
			}
		}
	}
}

// restoreResponsesToolNames does the same with the items of a Responses reply.
func restoreResponsesToolNames(aliases map[string]string, items ...schemas.ResponsesMessage) {
	if len(aliases) == 0 {
		return
	}
	for i := range items {
		if call := items[i].ResponsesToolMessage; call != nil {
			restoreToolName(aliases, &call.Name)
		}
	}
}

func restoreToolName(aliases map[string]string, name **string) {
	if *name == nil {
		return
	}
	if own, renamed := aliases[**name]; renamed {
		*name = &own
	}
}

// wrapToolNameRestorePostHookRunner restores the names on every chunk of a stream before the other restorers read them.
func wrapToolNameRestorePostHookRunner(runner schemas.PostHookRunner, aliases map[string]string) schemas.PostHookRunner {
	if len(aliases) == 0 || runner == nil {
		return runner
	}
	aliases = maps.Clone(aliases)
	return func(ctx *schemas.BifrostContext, result *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) (*schemas.BifrostResponse, *schemas.BifrostError) {
		if result != nil {
			restoreChatToolNames(aliases, result.ChatResponse)
			if stream := result.ResponsesStreamResponse; stream != nil {
				if stream.Item != nil {
					restoreResponsesToolNames(aliases, *stream.Item)
				}
				if stream.Response != nil {
					restoreResponsesToolNames(aliases, stream.Response.Output...)
				}
			}
		}
		return runner(ctx, result, bifrostErr)
	}
}
