// Package bridge converts between Chat Completions and Responses for the deployments that take only
// one of them. A conversion carries every part of a request or a reply that the other interface can
// represent. ChatGap and ResponsesGap name the first part of a request that the other interface
// cannot represent, so that the gateway refuses the request, or serves it elsewhere, instead of
// losing that part, as Bifrost's own conversions do.
package bridge

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
)

// Gap names a part of a request that the other interface cannot carry.
type Gap struct {
	// Param is the part's path in the request body, such as "tools[2].type".
	Param string
	// Feature names what the part asks for, such as "web_search tools".
	Feature string
}

// ofType is the feature of a part whose type the client gave, or left out.
func ofType(kind, things string) string {
	if kind == "" {
		return things + " without a type"
	}
	return kind + " " + things
}

// ChatGap returns the first part of a Responses request that ChatRequest cannot carry, in the
// order of the request's fields and then of its input, or nil when it carries the whole request.
// Chat Completions has no namespaces, so the caller flattens namespace tools into function tools
// before the conversion (UnwrapDefaultNamespaceTools and FlattenResponsesNamespaceTools in
// providers/utils), which renames each input call to a declared namespace tool. A namespace tool
// therefore counts by its tools, and a call in input by the tool that it names.
func ChatGap(request *schemas.BifrostResponsesRequest) *Gap {
	if request == nil {
		return nil
	}
	if gap := responsesParamsChatGap(request.Params); gap != nil {
		return gap
	}
	var tools []schemas.ResponsesTool
	if request.Params != nil {
		tools = request.Params.Tools
	}
	for i := range request.Input {
		if gap := responsesItemChatGap(&request.Input[i], "input["+strconv.Itoa(i)+"]", tools); gap != nil {
			return gap
		}
	}
	return nil
}

func responsesParamsChatGap(p *schemas.ResponsesParameters) *Gap {
	if p == nil {
		return nil
	}
	switch {
	case p.Background != nil && *p.Background:
		return &Gap{"background", "background mode"}
	case p.Conversation != nil:
		return &Gap{"conversation", "stored conversations"}
	case p.PreviousResponseID != nil:
		return &Gap{"previous_response_id", "stored responses"}
	case p.MaxToolCalls != nil:
		return &Gap{"max_tool_calls", "a limit on tool calls"}
	case p.Truncation != nil && *p.Truncation != "disabled":
		return &Gap{"truncation", "automatic truncation"}
	}
	// Chat Completions returns the model's reasoning text, never a summary of it, so the reply
	// carries that text whatever summary the request asks for.
	if r := p.Reasoning; r != nil {
		if r.Context != nil && *r.Context != "auto" {
			return &Gap{"reasoning.context", "the reasoning context setting"}
		}
	}
	for i := range p.Tools {
		path := "tools[" + strconv.Itoa(i) + "]"
		tool := &p.Tools[i]
		if tool.Type == schemas.ResponsesToolTypeNamespace && tool.ResponsesToolNamespace != nil {
			for j := range tool.ResponsesToolNamespace.Tools {
				if gap := responsesToolChatGap(&tool.ResponsesToolNamespace.Tools[j], path+".tools["+strconv.Itoa(j)+"]"); gap != nil {
					return gap
				}
			}
			continue
		}
		if gap := responsesToolChatGap(tool, path); gap != nil {
			return gap
		}
	}
	if choice := p.ToolChoice; choice != nil && choice.ResponsesToolChoiceStruct != nil {
		switch c := choice.ResponsesToolChoiceStruct; c.Type {
		case schemas.ResponsesToolChoiceTypeNone, schemas.ResponsesToolChoiceTypeAuto, schemas.ResponsesToolChoiceTypeAny,
			schemas.ResponsesToolChoiceTypeRequired, schemas.ResponsesToolChoiceTypeFunction:
		case schemas.ResponsesToolChoiceTypeAllowedTools:
			for i, tool := range c.Tools {
				if tool.Type != string(schemas.ResponsesToolTypeFunction) {
					return &Gap{"tool_choice.tools[" + strconv.Itoa(i) + "].type", ofType(tool.Type, "tools")}
				}
			}
		default:
			return &Gap{"tool_choice.type", ofType(string(c.Type), "tools")}
		}
	}
	if format := p.Text.GetFormat(); format != nil {
		switch format.Type {
		case "text", "json_object", "json_schema":
		default:
			return &Gap{"text.format.type", "the " + format.Type + " text format"}
		}
	}
	return nil
}

// responsesToolChatGap returns the part of a tool that a Chat Completions function cannot carry.
func responsesToolChatGap(tool *schemas.ResponsesTool, path string) *Gap {
	switch {
	case tool.Type != schemas.ResponsesToolTypeFunction:
		return &Gap{path + ".type", ofType(string(tool.Type), "tools")}
	case tool.Async != nil && *tool.Async:
		return &Gap{path + ".async", "async tools"}
	case tool.ResponsesToolFunction != nil && tool.ResponsesToolFunction.OutputSchema != nil:
		return &Gap{path + ".output_schema", "function output schemas"}
	}
	return nil
}

// NamespacedCallDeclared reports whether a call's namespace holds top-level tools or is a namespace
// in tools with a function of the call's name, which the flattening renames the call to.
func NamespacedCallDeclared(tools []schemas.ResponsesTool, namespace string, name *string) bool {
	if namespace == "" || namespace == providerutils.DefaultToolNamespace {
		return true
	}
	for _, tool := range tools {
		if tool.Type != schemas.ResponsesToolTypeNamespace || tool.Name == nil || *tool.Name != namespace || tool.ResponsesToolNamespace == nil {
			continue
		}
		for _, member := range tool.ResponsesToolNamespace.Tools {
			if member.Type == schemas.ResponsesToolTypeFunction && member.Name != nil && name != nil && *member.Name == *name {
				return true
			}
		}
	}
	return false
}

func responsesItemChatGap(item *schemas.ResponsesMessage, path string, tools []schemas.ResponsesTool) *Gap {
	switch kind := responsesItemType(item); kind {
	case schemas.ResponsesMessageTypeMessage, schemas.ResponsesMessageTypeRefusal:
		place, role := userParts, schemas.ResponsesInputMessageRoleUser
		if item.Role != nil {
			role = *item.Role
		}
		switch {
		case kind == schemas.ResponsesMessageTypeRefusal || role == schemas.ResponsesInputMessageRoleAssistant:
			place = assistantParts
		case role == schemas.ResponsesInputMessageRoleSystem || role == schemas.ResponsesInputMessageRoleDeveloper:
			place = systemParts
		}
		return responsesContentChatGap(item.Content, path+".content", place)
	case schemas.ResponsesMessageTypeReasoning:
		if item.Content == nil {
			return nil
		}
		for j, block := range item.Content.ContentBlocks {
			if block.Type != schemas.ResponsesOutputMessageContentTypeReasoning {
				return &Gap{path + ".content[" + strconv.Itoa(j) + "].type", ofType(string(block.Type), "parts") + " in reasoning"}
			}
		}
	case schemas.ResponsesMessageTypeFunctionCall:
		if call := item.ResponsesToolMessage; call != nil {
			if call.Namespace != nil && !NamespacedCallDeclared(tools, *call.Namespace, call.Name) {
				return &Gap{path + ".namespace", "calls to namespace tools that tools does not list"}
			}
			if call.Async != nil && *call.Async {
				return &Gap{path + ".async", "async tools"}
			}
		}
	case schemas.ResponsesMessageTypeFunctionCallOutput:
		if gap := responsesContentChatGap(item.Content, path+".content", toolParts); gap != nil {
			return gap
		}
		if call := item.ResponsesToolMessage; call != nil && call.Output != nil {
			for j := range call.Output.ResponsesFunctionToolCallOutputBlocks {
				if gap := responsesBlockChatGap(&call.Output.ResponsesFunctionToolCallOutputBlocks[j], path+".output["+strconv.Itoa(j)+"]", toolParts); gap != nil {
					return gap
				}
			}
		}
	default:
		return &Gap{path + ".type", ofType(string(kind), "items")}
	}
	return nil
}

// partPlace is where a content part sits, which decides the parts that the other interface takes.
type partPlace string

const (
	systemParts    partPlace = "system messages"
	userParts      partPlace = "user messages"
	assistantParts partPlace = "assistant messages"
	toolParts      partPlace = "tool outputs"
)

func responsesContentChatGap(content *schemas.ResponsesMessageContent, path string, place partPlace) *Gap {
	if content == nil {
		return nil
	}
	for j := range content.ContentBlocks {
		if gap := responsesBlockChatGap(&content.ContentBlocks[j], path+"["+strconv.Itoa(j)+"]", place); gap != nil {
			return gap
		}
	}
	return nil
}

func responsesBlockChatGap(block *schemas.ResponsesMessageContentBlock, path string, place partPlace) *Gap {
	if block.MediaResolution != nil {
		return &Gap{path + ".media_resolution", "media resolution settings"}
	}
	switch block.Type {
	case schemas.ResponsesInputMessageContentBlockTypeText:
		return nil
	case schemas.ResponsesOutputMessageContentTypeText, schemas.ResponsesOutputMessageContentTypeRefusal:
		if place == assistantParts {
			return nil
		}
	case schemas.ResponsesInputMessageContentBlockTypeImage, schemas.ResponsesInputMessageContentBlockTypeFile:
		if place != assistantParts {
			return nil
		}
	case schemas.ResponsesInputMessageContentBlockTypeAudio:
		if place != userParts && place != toolParts {
			break
		}
		// Chat Completions takes only the bytes of an audio file: no file ID, and no raw samples,
		// whose rate it cannot say.
		if _, _, inline := block.InlineAudio(); !inline {
			return &Gap{path, "audio that is not an audio file in a data URL"}
		}
		return nil
	}
	return &Gap{path + ".type", ofType(string(block.Type), "parts") + " in " + string(place)}
}

func responsesItemType(item *schemas.ResponsesMessage) schemas.ResponsesMessageType {
	if item.Type == nil {
		return schemas.ResponsesMessageTypeMessage
	}
	return *item.Type
}

// ChatRequest converts a Responses request to Chat Completions. It carries every part that ChatGap
// accepts once namespace tools are flattened, and leaves out the parts that it reports.
func ChatRequest(request *schemas.BifrostResponsesRequest) *schemas.BifrostChatRequest {
	if request == nil {
		return &schemas.BifrostChatRequest{}
	}
	chat := &schemas.BifrostChatRequest{
		Provider: request.Provider,
		Model:    request.Model,
		Input:    chatMessages(request.Input),
		Params:   chatParameters(request.Params),
	}
	// Only OpenAI's Chat Completions know developer messages, and they treat system messages alike.
	for i := range chat.Input {
		if chat.Input[i].Role == schemas.ChatMessageRoleDeveloper {
			chat.Input[i].Role = schemas.ChatMessageRoleSystem
		}
	}
	// OpenAI inserts instructions before the input, even when the input opens with a system turn.
	if request.Params != nil && request.Params.Instructions != nil && *request.Params.Instructions != "" {
		chat.Input = append([]schemas.ChatMessage{{
			Role:    schemas.ChatMessageRoleSystem,
			Content: &schemas.ChatMessageContent{ContentStr: request.Params.Instructions},
		}}, chat.Input...)
	}
	return chat
}

func chatParameters(p *schemas.ResponsesParameters) *schemas.ChatParameters {
	if p == nil {
		return nil
	}
	params := &schemas.ChatParameters{
		ContextManagement:                p.ContextManagement,
		ExtraParams:                      p.ExtraParams,
		FrequencyPenalty:                 p.FrequencyPenalty,
		IncludeServerSideToolInvocations: p.IncludeServerSideToolInvocations,
		MaxCompletionTokens:              p.MaxOutputTokens,
		Metadata:                         p.Metadata,
		ParallelToolCalls:                p.ParallelToolCalls,
		PresencePenalty:                  p.PresencePenalty,
		PromptCacheKey:                   p.PromptCacheKey,
		PromptCacheOptions:               p.PromptCacheOptions,
		PromptCacheRetention:             p.PromptCacheRetention,
		SafetyIdentifier:                 p.SafetyIdentifier,
		ServiceTier:                      p.ServiceTier,
		Store:                            p.Store,
		Temperature:                      p.Temperature,
		TopP:                             p.TopP,
		User:                             p.User,
	}
	// Responses returns log probabilities only when include asks for them, and top_logprobs then
	// says how many alternatives each token lists.
	if slices.Contains(p.Include, schemas.ResponsesIncludeOutputTextLogProbs) {
		params.LogProbs = schemas.Ptr(true)
		params.TopLogProbs = p.TopLogProbs
	}
	if p.StreamOptions != nil {
		// A Responses stream always ends with the usage, which a Chat Completions stream gives only
		// on request.
		params.StreamOptions = &schemas.ChatStreamOptions{IncludeObfuscation: p.StreamOptions.IncludeObfuscation, IncludeUsage: schemas.Ptr(true)}
	}
	if r := p.Reasoning; r != nil {
		summary := r.Summary
		if summary == nil {
			summary = r.GenerateSummary
		}
		if r.Effort != nil || r.MaxTokens != nil || r.Type != nil || r.Mode != nil || summary != nil || r.BlockBinding != nil {
			params.Reasoning = &schemas.ChatReasoning{Effort: r.Effort, MaxTokens: r.MaxTokens, Type: r.Type, Mode: r.Mode, Summary: summary, BlockBinding: r.BlockBinding}
		}
	}
	if p.Text != nil {
		// Plain text is the default of both interfaces.
		if format := p.Text.Format; format != nil && format.Type != "text" {
			params.ResponseFormat = schemas.ChatResponseFormatFromResponsesFormat(format)
		}
		params.Verbosity = p.Text.Verbosity
	}
	for i := range p.Tools {
		if tool := &p.Tools[i]; tool.Type == schemas.ResponsesToolTypeFunction && tool.Name != nil && strings.TrimSpace(*tool.Name) != "" {
			params.Tools = append(params.Tools, *chatTool(tool))
		}
	}
	params.ToolChoice = chatToolChoice(p.ToolChoice, params)
	return params
}

// chatTool converts a function tool. Bifrost's conversion leaves out what only some models read
// beside the function.
func chatTool(tool *schemas.ResponsesTool) *schemas.ChatTool {
	chat := tool.ToChatTool()
	chat.CacheControl, chat.DeferLoading, chat.AllowedCallers = tool.CacheControl, tool.DeferLoading, tool.AllowedCallers
	chat.InputExamples, chat.EagerInputStreaming = tool.InputExamples, tool.EagerInputStreaming
	return chat
}

// chatToolChoice converts a tool choice for the tools in params. A choice of a tool that params lack
// is left out.
func chatToolChoice(choice *schemas.ResponsesToolChoice, params *schemas.ChatParameters) *schemas.ChatToolChoice {
	if choice == nil || len(params.Tools) == 0 {
		return nil
	}
	if choice.ResponsesToolChoiceStr != nil {
		return &schemas.ChatToolChoice{ChatToolChoiceStr: choice.ResponsesToolChoiceStr}
	}
	c := choice.ResponsesToolChoiceStruct
	if c == nil {
		return nil
	}
	carried := func(name *string) bool {
		return name != nil && slices.ContainsFunc(params.Tools, func(tool schemas.ChatTool) bool { return tool.Function.Name == *name })
	}
	switch c.Type {
	case schemas.ResponsesToolChoiceTypeNone, schemas.ResponsesToolChoiceTypeAuto, schemas.ResponsesToolChoiceTypeRequired:
		return &schemas.ChatToolChoice{ChatToolChoiceStr: schemas.Ptr(string(c.Type))}
	case schemas.ResponsesToolChoiceTypeAny:
		return &schemas.ChatToolChoice{ChatToolChoiceStr: schemas.Ptr(string(schemas.ResponsesToolChoiceTypeRequired))}
	case schemas.ResponsesToolChoiceTypeFunction:
		if !carried(c.Name) {
			return nil
		}
		return &schemas.ChatToolChoice{ChatToolChoiceStruct: &schemas.ChatToolChoiceStruct{
			Type: schemas.ChatToolChoiceTypeFunction, Function: &schemas.ChatToolChoiceFunction{Name: *c.Name},
		}}
	case schemas.ResponsesToolChoiceTypeAllowedTools:
		allowed := &schemas.ChatToolChoiceAllowedTools{Tools: []schemas.ChatToolChoiceAllowedToolsTool{}}
		if c.Mode != nil {
			allowed.Mode = *c.Mode
		}
		for _, tool := range c.Tools {
			if tool.Name != nil {
				allowed.Tools = append(allowed.Tools, schemas.ChatToolChoiceAllowedToolsTool{Type: tool.Type, Function: schemas.ChatToolChoiceFunction{Name: *tool.Name}})
			}
		}
		// The list allowed only tools that the provider runs, so the model may call no function.
		if len(allowed.Tools) == 0 {
			params.Tools = nil
			return nil
		}
		return &schemas.ChatToolChoice{ChatToolChoiceStruct: &schemas.ChatToolChoiceStruct{Type: schemas.ChatToolChoiceTypeAllowedTools, AllowedTools: allowed}}
	}
	return nil
}

// chatMessages converts Responses input items to Chat Completions messages. The items of an
// assistant turn, which runs until the next item of another role, form one assistant message, as
// a Chat Completions reply holds its reasoning, text, refusal and tool calls in one message: the
// reasoning, the text and the refusal of the turn's items each join in order, and the calls keep
// their order. Item IDs, statuses, phases, annotations and log probabilities describe an earlier reply
// and stay out, as does each part that ChatGap reports.
func chatMessages(items []schemas.ResponsesMessage) []schemas.ChatMessage {
	messages := make([]schemas.ChatMessage, 0, len(items))
	var turn *chatTurn
	end := func() {
		if turn != nil {
			messages = append(messages, turn.message())
			turn = nil
		}
	}
	join := func() *chatTurn {
		if turn == nil {
			turn = &chatTurn{}
		}
		return turn
	}
	for i := range items {
		item := &items[i]
		switch responsesItemType(item) {
		case schemas.ResponsesMessageTypeMessage:
			if item.Role != nil && *item.Role == schemas.ResponsesInputMessageRoleAssistant {
				join().addContent(item.Content, false)
				continue
			}
			end()
			if message, ok := chatInputMessage(item); ok {
				messages = append(messages, message)
			}
		case schemas.ResponsesMessageTypeRefusal:
			join().addContent(item.Content, true)
		case schemas.ResponsesMessageTypeReasoning:
			join().addReasoning(item)
		case schemas.ResponsesMessageTypeFunctionCall:
			if item.ResponsesToolMessage != nil {
				join().addCall(item)
			}
		case schemas.ResponsesMessageTypeFunctionCallOutput:
			end()
			messages = append(messages, chatToolMessage(item))
		}
	}
	end()
	return messages
}

// chatTurn collects the items of an assistant turn.
type chatTurn struct {
	texts     []schemas.ChatContentBlock
	refusal   strings.Builder
	refused   bool
	reasoning strings.Builder
	details   []schemas.ChatReasoningDetails
	// detailed marks reasoning that only reasoning details carry: a summary or encrypted content.
	detailed bool
	calls    []schemas.ChatAssistantMessageToolCall
}

// addContent adds a message's content. The text of a refusal item is its refusal.
func (t *chatTurn) addContent(content *schemas.ResponsesMessageContent, refusal bool) {
	if content == nil {
		return
	}
	switch {
	case content.ContentStr != nil && refusal:
		t.refusal.WriteString(*content.ContentStr)
		t.refused = true
	case content.ContentStr != nil:
		t.texts = append(t.texts, schemas.ChatContentBlock{Type: schemas.ChatContentBlockTypeText, Text: content.ContentStr})
	}
	for _, block := range content.ContentBlocks {
		switch block.Type {
		case schemas.ResponsesOutputMessageContentTypeText, schemas.ResponsesInputMessageContentBlockTypeText:
			text := ""
			if block.Text != nil {
				text = *block.Text
			}
			t.texts = append(t.texts, schemas.ChatContentBlock{
				Type: schemas.ChatContentBlockTypeText, Text: &text,
				CacheControl: block.CacheControl, PromptCacheBreakpoint: block.PromptCacheBreakpoint,
			})
		case schemas.ResponsesOutputMessageContentTypeRefusal:
			if block.ResponsesOutputMessageContentRefusal != nil {
				t.refusal.WriteString(block.ResponsesOutputMessageContentRefusal.Refusal)
				t.refused = true
			}
		}
	}
}

func (t *chatTurn) addReasoning(item *schemas.ResponsesMessage) {
	var detailed bool
	t.details, detailed = appendChatReasoning(&t.reasoning, t.details, item)
	t.detailed = t.detailed || detailed
}

// appendChatReasoning converts a reasoning item: its text parts to reasoning text, which it writes
// to text, and to text details, its summaries to summary details, and its encrypted content to an
// encrypted detail, which it appends to details. detailed reports whether the item holds what only
// details carry: a summary or encrypted content.
func appendChatReasoning(text *strings.Builder, details []schemas.ChatReasoningDetails, item *schemas.ResponsesMessage) (_ []schemas.ChatReasoningDetails, detailed bool) {
	if item.Content != nil {
		for _, block := range item.Content.ContentBlocks {
			if block.Type != schemas.ResponsesOutputMessageContentTypeReasoning || block.Text == nil {
				continue
			}
			text.WriteString(*block.Text)
			details = append(details, schemas.ChatReasoningDetails{
				ID: item.ID, Index: len(details), Type: schemas.BifrostReasoningDetailsTypeText, Text: block.Text,
			})
		}
	}
	if item.ResponsesReasoning == nil {
		return details, false
	}
	for _, summary := range item.ResponsesReasoning.Summary {
		detailed = true
		details = append(details, schemas.ChatReasoningDetails{
			ID: item.ID, Index: len(details), Type: schemas.BifrostReasoningDetailsTypeSummary, Summary: schemas.Ptr(summary.Text),
		})
	}
	if item.ResponsesReasoning.EncryptedContent != nil {
		detailed = true
		details = append(details, schemas.ChatReasoningDetails{
			ID: item.ID, Index: len(details), Type: schemas.BifrostReasoningDetailsTypeEncrypted, Data: item.ResponsesReasoning.EncryptedContent,
		})
	}
	return details, detailed
}

func (t *chatTurn) addCall(item *schemas.ResponsesMessage) {
	call := item.ResponsesToolMessage
	arguments := ""
	if call.Arguments != nil {
		arguments = *call.Arguments
	}
	t.calls = append(t.calls, schemas.ChatAssistantMessageToolCall{
		Index:        uint16(len(t.calls)),
		Type:         schemas.Ptr(string(schemas.ChatToolTypeFunction)),
		ID:           call.CallID,
		Function:     schemas.ChatAssistantMessageToolCallFunction{Name: call.Name, Arguments: arguments},
		CacheControl: item.CacheControl,
	})
}

// message is the turn's assistant message. A text without a prompt cache mark, which only content
// parts hold, is a string, and several texts are parts, which each provider joins as it joins the
// parts of its own messages.
func (t *chatTurn) message() schemas.ChatMessage {
	assistant := &schemas.ChatAssistantMessage{ToolCalls: t.calls}
	message := schemas.ChatMessage{Role: schemas.ChatMessageRoleAssistant, ChatAssistantMessage: assistant}
	switch {
	case len(t.texts) == 1 && t.texts[0].CacheControl == nil && t.texts[0].PromptCacheBreakpoint == nil:
		message.Content = &schemas.ChatMessageContent{ContentStr: t.texts[0].Text}
	case len(t.texts) > 0:
		message.Content = &schemas.ChatMessageContent{ContentBlocks: t.texts}
	}
	if t.refused {
		assistant.Refusal = schemas.Ptr(t.refusal.String())
	}
	// Chat Completions takes an assistant message without content only when it calls tools.
	if message.Content == nil && len(t.calls) == 0 && !t.refused {
		message.Content = &schemas.ChatMessageContent{ContentStr: schemas.Ptr("")}
	}
	if t.reasoning.Len() > 0 {
		assistant.Reasoning = schemas.Ptr(t.reasoning.String())
	}
	if t.detailed {
		assistant.ReasoningDetails = t.details
	}
	return message
}

// chatInputMessage converts a user, system or developer message. A message whose parts Chat
// Completions all lack is left out.
func chatInputMessage(item *schemas.ResponsesMessage) (schemas.ChatMessage, bool) {
	message := schemas.ChatMessage{Role: schemas.ChatMessageRoleUser}
	if item.Role != nil {
		switch *item.Role {
		case schemas.ResponsesInputMessageRoleSystem:
			message.Role = schemas.ChatMessageRoleSystem
		case schemas.ResponsesInputMessageRoleDeveloper:
			message.Role = schemas.ChatMessageRoleDeveloper
		}
	}
	if item.Content == nil {
		return message, true
	}
	if item.Content.ContentStr != nil {
		message.Content = &schemas.ChatMessageContent{ContentStr: item.Content.ContentStr}
		return message, true
	}
	blocks := chatContentBlocks(item.Content.ContentBlocks)
	if len(blocks) == 0 && len(item.Content.ContentBlocks) > 0 {
		return message, false
	}
	message.Content = &schemas.ChatMessageContent{ContentBlocks: blocks}
	return message, true
}

// chatContentBlocks converts input parts.
func chatContentBlocks(blocks []schemas.ResponsesMessageContentBlock) []schemas.ChatContentBlock {
	converted := make([]schemas.ChatContentBlock, 0, len(blocks))
	for _, block := range blocks {
		part := schemas.ChatContentBlock{
			Text:                  block.Text,
			CacheControl:          block.CacheControl,
			Citations:             block.Citations,
			PromptCacheBreakpoint: block.PromptCacheBreakpoint,
			GuardContent:          block.GuardContent,
		}
		switch block.Type {
		case schemas.ResponsesInputMessageContentBlockTypeText:
			part.Type = schemas.ChatContentBlockTypeText
		case schemas.ResponsesInputMessageContentBlockTypeImage:
			part.Type = schemas.ChatContentBlockTypeImage
			part.ImageURLStruct = &schemas.ChatInputImage{FileID: block.FileID}
			if image := block.ResponsesInputMessageContentBlockImage; image != nil {
				part.ImageURLStruct.Detail = image.Detail
				if image.ImageURL != nil {
					part.ImageURLStruct.URL = *image.ImageURL
				}
			}
		case schemas.ResponsesInputMessageContentBlockTypeFile:
			part.Type = schemas.ChatContentBlockTypeFile
			part.File = &schemas.ChatInputFile{FileID: block.FileID}
			if file := block.ResponsesInputMessageContentBlockFile; file != nil {
				part.File.FileData, part.File.FileURL = file.FileData, file.FileURL
				part.File.Filename, part.File.FileType = file.Filename, file.FileType
			}
			// A file's detail has the name of an image's, whose struct core reads it into.
			if image := block.ResponsesInputMessageContentBlockImage; image != nil {
				part.File.Detail = image.Detail
			}
		case schemas.ResponsesInputMessageContentBlockTypeAudio:
			data, format, inline := block.InlineAudio()
			if !inline {
				continue
			}
			part.Type = schemas.ChatContentBlockTypeInputAudio
			part.InputAudio = &schemas.ChatInputAudio{Data: data, Format: &format}
		default:
			continue
		}
		converted = append(converted, part)
	}
	return converted
}

// chatToolMessage converts a function call's output, which Bifrost's provider converters may put
// in the item's content instead. Chat Completions requires the content of a tool message, so an
// output without a body becomes empty text. A cache mark on the item marks the output, which then
// takes the form of a part.
func chatToolMessage(item *schemas.ResponsesMessage) schemas.ChatMessage {
	tool := &schemas.ChatToolMessage{}
	message := schemas.ChatMessage{Role: schemas.ChatMessageRoleTool, ChatToolMessage: tool}
	call := item.ResponsesToolMessage
	switch content := item.Content; {
	case content != nil && content.ContentStr != nil:
		message.Content = &schemas.ChatMessageContent{ContentStr: content.ContentStr}
	case content != nil && len(content.ContentBlocks) > 0:
		message.Content = &schemas.ChatMessageContent{ContentBlocks: chatContentBlocks(content.ContentBlocks)}
	case call != nil && call.Output != nil && call.Output.ResponsesToolCallOutputStr != nil:
		message.Content = &schemas.ChatMessageContent{ContentStr: call.Output.ResponsesToolCallOutputStr}
	case call != nil && call.Output != nil:
		message.Content = &schemas.ChatMessageContent{ContentBlocks: chatContentBlocks(call.Output.ResponsesFunctionToolCallOutputBlocks)}
	}
	if call != nil {
		tool.ToolCallID = call.CallID
		// The Responses interface marks a failed call with an error or an incomplete status.
		if call.Error.IsError() || (item.Status != nil && *item.Status == schemas.ResponsesResponseStatusIncomplete) {
			tool.IsError = schemas.Ptr(true)
		}
	}
	if message.Content == nil || (message.Content.ContentStr == nil && len(message.Content.ContentBlocks) == 0) {
		message.Content = &schemas.ChatMessageContent{ContentStr: schemas.Ptr("")}
	}
	if item.CacheControl != nil {
		if message.Content.ContentStr != nil {
			message.Content = &schemas.ChatMessageContent{ContentBlocks: []schemas.ChatContentBlock{{Type: schemas.ChatContentBlockTypeText, Text: message.Content.ContentStr}}}
		}
		last := &message.Content.ContentBlocks[len(message.Content.ContentBlocks)-1]
		last.CacheControl = item.CacheControl
	}
	return message
}

// maxReplyIDBase bounds the part of a reply's ID that the IDs of its items repeat.
const maxReplyIDBase = 64

// chatReplyIDs names a converted reply after the provider's ID for it, and the reply's items
// after that ID, with OpenAI's prefix for each kind of item, so that a reply and its stream name
// the same item alike.
type chatReplyIDs struct{ reply, base string }

func newChatReplyIDs(id string) chatReplyIDs {
	if id == "" {
		id = "resp_" + schemas.GetRandomString(32)
	}
	base := id
	if len(base) > maxReplyIDBase {
		sum := sha256.Sum256([]byte(base))
		base = hex.EncodeToString(sum[:16])
	}
	return chatReplyIDs{reply: id, base: base}
}

func (ids chatReplyIDs) item(kind schemas.ResponsesMessageType, index int) string {
	prefix := "msg_"
	switch kind {
	case schemas.ResponsesMessageTypeReasoning:
		prefix = "rs_"
	case schemas.ResponsesMessageTypeFunctionCall:
		prefix = "fc_"
	case schemas.ResponsesMessageTypeWebSearchCall:
		prefix = "ws_"
	case schemas.ResponsesMessageTypeWebFetchCall:
		prefix = "wf_"
	case schemas.ResponsesMessageTypeCodeInterpreterCall:
		prefix = "ci_"
	}
	return prefix + ids.base + "_" + strconv.Itoa(index)
}

// chatReplyStatus is the status of a reply that ended for reason, and why it is incomplete. A reason
// that Responses has no word for leaves the reply incomplete under its own name, so that no client takes
// it for a normal end. ended is false without a reason.
func chatReplyStatus(reason *string) (status string, incomplete *schemas.ResponsesResponseIncompleteDetails, ended bool) {
	if reason == nil || *reason == "" {
		return "", nil, false
	}
	status, incomplete, mapped := schemas.ResponsesStatusFromFinishReason(*reason)
	if !mapped {
		status, incomplete = schemas.ResponsesResponseStatusIncomplete, &schemas.ResponsesResponseIncompleteDetails{Reason: *reason}
	}
	return status, incomplete, true
}

// completedAt is when a reply that its provider created at created completed: now, unless the
// provider's clock is ahead of ours.
func completedAt(created int) *int {
	return schemas.Ptr(max(int(time.Now().Unix()), created))
}

// replyText is a text or a refusal part of a converted message, with what describes it. from is the
// number of characters that a stream wrote before it.
type replyText struct {
	refusal     bool
	from        int
	text        string
	annotations []schemas.ResponsesOutputMessageContentTextAnnotation
	logProbs    []schemas.ResponsesOutputMessageContentTextLogProb
}

func (t replyText) block() schemas.ResponsesMessageContentBlock {
	if t.refusal {
		return schemas.ResponsesMessageContentBlock{
			Type:                                 schemas.ResponsesOutputMessageContentTypeRefusal,
			ResponsesOutputMessageContentRefusal: &schemas.ResponsesOutputMessageContentRefusal{Refusal: t.text},
		}
	}
	annotations, logProbs := t.annotations, t.logProbs
	if annotations == nil {
		annotations = []schemas.ResponsesOutputMessageContentTextAnnotation{}
	}
	if logProbs == nil {
		logProbs = []schemas.ResponsesOutputMessageContentTextLogProb{}
	}
	return schemas.ResponsesMessageContentBlock{
		Type:                              schemas.ResponsesOutputMessageContentTypeText,
		Text:                              schemas.Ptr(t.text),
		ResponsesOutputMessageContentText: &schemas.ResponsesOutputMessageContentText{Annotations: annotations, LogProbs: logProbs},
	}
}

// cut splits the text at a byte, where a hosted call stands. Each citation goes with the text that it starts in.
func (t replyText) cut(at int) (before, after replyText) {
	before, after = replyText{text: t.text[:at]}, replyText{text: t.text[at:]}
	length := utf8.RuneCountInString(before.text)
	for _, annotation := range t.annotations {
		start, end := *annotation.StartIndex, *annotation.EndIndex
		if start < length || after.text == "" {
			annotation.EndIndex = schemas.Ptr(min(end, length))
			before.annotations = append(before.annotations, annotation)
			continue
		}
		annotation.StartIndex, annotation.EndIndex = schemas.Ptr(start-length), schemas.Ptr(end-length)
		after.annotations = append(after.annotations, annotation)
	}
	return before, after
}

// replyReasoning is the reasoning of a converted reply: its text, its summaries and its encrypted
// content.
type replyReasoning struct {
	id        *string
	text      strings.Builder
	summaries []schemas.ResponsesReasoningSummary
	encrypted *string
}

// add takes reasoning details, or the reasoning text when there are none.
func (r *replyReasoning) add(text *string, details []schemas.ChatReasoningDetails) {
	if len(details) == 0 {
		if text != nil {
			r.text.WriteString(*text)
		}
		return
	}
	for _, detail := range details {
		if r.id == nil && detail.ID != nil && *detail.ID != "" {
			r.id = detail.ID
		}
		switch detail.Type {
		case schemas.BifrostReasoningDetailsTypeText:
			if detail.Text != nil {
				r.text.WriteString(*detail.Text)
			}
		case schemas.BifrostReasoningDetailsTypeSummary:
			if detail.Summary != nil {
				r.summaries = append(r.summaries, schemas.ResponsesReasoningSummary{Type: schemas.ResponsesReasoningContentBlockTypeSummaryText, Text: *detail.Summary})
			}
		case schemas.BifrostReasoningDetailsTypeEncrypted:
			if detail.Data != nil {
				r.encrypted = detail.Data
			}
		}
	}
}

// reasoningRuns splits reasoning details into the runs that make one reasoning item each, as OpenAI
// pairs encrypted reasoning with the ID of its item: a detail with an ID other than that of its
// run's first detail starts the next run. A stream opens its reasoning item with the ID of the
// first detail, so a run without an ID at its start also ends at the next ID. An item holds one
// encrypted content, and Gemini, which gives no IDs, signs several parts of a reply, so encrypted
// content without an ID ends its run.
func reasoningRuns(details []schemas.ChatReasoningDetails) [][]schemas.ChatReasoningDetails {
	var runs [][]schemas.ChatReasoningDetails
	start := 0
	for i := 1; i < len(details); i++ {
		id, last := details[i].ID, details[i-1]
		if id != nil && *id != "" && (details[start].ID == nil || *details[start].ID != *id) ||
			last.Type == schemas.BifrostReasoningDetailsTypeEncrypted && (last.ID == nil || *last.ID == "") {
			runs = append(runs, details[start:i])
			start = i
		}
	}
	if len(details) > 0 {
		runs = append(runs, details[start:])
	}
	return runs
}

func (r *replyReasoning) empty() bool {
	return r.text.Len() == 0 && len(r.summaries) == 0 && r.encrypted == nil
}

func (r *replyReasoning) item(ids chatReplyIDs, index int, status string) schemas.ResponsesMessage {
	id := ids.item(schemas.ResponsesMessageTypeReasoning, index)
	if r.id != nil {
		// OpenAI pairs encrypted reasoning with the ID of the item that it came with.
		id = *r.id
	}
	summaries := r.summaries
	if summaries == nil {
		summaries = []schemas.ResponsesReasoningSummary{}
	}
	item := schemas.ResponsesMessage{
		ID:                 schemas.Ptr(id),
		Type:               schemas.Ptr(schemas.ResponsesMessageTypeReasoning),
		Status:             schemas.Ptr(status),
		ResponsesReasoning: &schemas.ResponsesReasoning{Summary: summaries, EncryptedContent: r.encrypted},
	}
	if r.text.Len() > 0 {
		item.Content = &schemas.ResponsesMessageContent{ContentBlocks: []schemas.ResponsesMessageContentBlock{{
			Type: schemas.ResponsesOutputMessageContentTypeReasoning, Text: schemas.Ptr(r.text.String()),
		}}}
	}
	return item
}

func replyMessageItem(ids chatReplyIDs, index int, status string, texts []replyText) schemas.ResponsesMessage {
	blocks := make([]schemas.ResponsesMessageContentBlock, 0, len(texts))
	for _, text := range texts {
		blocks = append(blocks, text.block())
	}
	return schemas.ResponsesMessage{
		ID:      schemas.Ptr(ids.item(schemas.ResponsesMessageTypeMessage, index)),
		Type:    schemas.Ptr(schemas.ResponsesMessageTypeMessage),
		Role:    schemas.Ptr(schemas.ResponsesInputMessageRoleAssistant),
		Status:  schemas.Ptr(status),
		Content: &schemas.ResponsesMessageContent{ContentBlocks: blocks},
	}
}

func replyCallItem(ids chatReplyIDs, index int, status string, callID, name, arguments string) schemas.ResponsesMessage {
	return schemas.ResponsesMessage{
		ID:     schemas.Ptr(ids.item(schemas.ResponsesMessageTypeFunctionCall, index)),
		Type:   schemas.Ptr(schemas.ResponsesMessageTypeFunctionCall),
		Status: schemas.Ptr(status),
		ResponsesToolMessage: &schemas.ResponsesToolMessage{
			CallID: schemas.Ptr(callID), Name: schemas.Ptr(name), Arguments: schemas.Ptr(arguments),
		},
	}
}

// HostedCall is a call of a tool that the provider ran itself, for which a Chat Completions message has no
// place.
type HostedCall struct {
	// At is the number of bytes before the call in the text of the reply, or of the stream's chunk.
	At int
	// Item is the call's output item without its ID. The caller can start it in a stream with the status
	// in_progress. It then completes the item, status last, by the chunk with the finish reason.
	Item *schemas.ResponsesMessage
}

func replyHostedItem(ids chatReplyIDs, index int, call *schemas.ResponsesMessage) schemas.ResponsesMessage {
	item := *call
	item.ID = schemas.Ptr(ids.item(*call.Type, index))
	return item
}

// responsesAnnotations converts the URL citations of a Chat Completions message.
func responsesAnnotations(annotations []schemas.ChatAssistantMessageAnnotation) []schemas.ResponsesOutputMessageContentTextAnnotation {
	converted := make([]schemas.ResponsesOutputMessageContentTextAnnotation, 0, len(annotations))
	for _, annotation := range annotations {
		// URL citations are the only annotations of Chat Completions, and another type would carry
		// none of their fields.
		if annotation.Type != "url_citation" {
			continue
		}
		citation := annotation.URLCitation
		converted = append(converted, schemas.ResponsesOutputMessageContentTextAnnotation{
			Type:       annotation.Type,
			StartIndex: schemas.Ptr(citation.StartIndex),
			EndIndex:   schemas.Ptr(citation.EndIndex),
			Title:      schemas.Ptr(citation.Title),
			URL:        citation.URL,
			Text:       citation.Text,
		})
	}
	return converted
}

// responsesLogProbs converts the log probabilities of output text.
func responsesLogProbs(logProbs *schemas.BifrostLogProbs) []schemas.ResponsesOutputMessageContentTextLogProb {
	if logProbs == nil || len(logProbs.Content) == 0 {
		return nil
	}
	converted := make([]schemas.ResponsesOutputMessageContentTextLogProb, 0, len(logProbs.Content))
	for _, token := range logProbs.Content {
		top := token.TopLogProbs
		if top == nil {
			top = []schemas.LogProb{}
		}
		converted = append(converted, schemas.ResponsesOutputMessageContentTextLogProb{
			Bytes: token.Bytes, LogProb: token.LogProb, Token: token.Token, TopLogProbs: top,
		})
	}
	return converted
}

// ResponsesReply converts a Chat Completions reply, and the calls that its provider ran, to Responses.
// Its output is the reasoning, then a message with the text and refusal, which each hosted call splits
// where it stands, then a function call for each tool call, since a Chat Completions message keeps no
// order among them. A reply has one choice, as a converted request never asks for more. A reply cut
// short leaves its last item incomplete, unless the provider ran it.
func ResponsesReply(chat *schemas.BifrostChatResponse, hosted ...HostedCall) *schemas.BifrostResponsesResponse {
	if chat == nil {
		return nil
	}
	ids := newChatReplyIDs(chat.ID)
	response := &schemas.BifrostResponsesResponse{
		ID:            schemas.Ptr(ids.reply),
		Object:        "response",
		CreatedAt:     chat.Created,
		Model:         chat.Model,
		ServiceTier:   chat.ServiceTier,
		Speed:         chat.Speed,
		InferenceGeo:  chat.InferenceGeo,
		Citations:     chat.Citations,
		SearchResults: chat.SearchResults,
		Videos:        chat.Videos,
		ExtraFields:   chat.ExtraFields,
	}
	response.ExtraFields.RequestType = schemas.ResponsesRequest
	if chat.Usage != nil {
		response.Usage = chat.Usage.ToResponsesResponseUsage()
	}
	if len(chat.Choices) == 0 {
		return response
	}
	// A reply without a reason has no status, for the caller to judge.
	choice := chat.Choices[0]
	status, incomplete, ended := chatReplyStatus(choice.FinishReason)
	if ended {
		response.Status, response.IncompleteDetails = schemas.Ptr(status), incomplete
	}
	if status == schemas.ResponsesResponseStatusCompleted {
		response.CompletedAt = completedAt(chat.Created)
	}
	itemStatus := schemas.ResponsesResponseStatusCompleted
	if choice.ChatNonStreamResponseChoice == nil || choice.ChatNonStreamResponseChoice.Message == nil {
		return response
	}
	message := choice.ChatNonStreamResponseChoice.Message
	assistant := message.ChatAssistantMessage
	if assistant == nil {
		assistant = &schemas.ChatAssistantMessage{}
	}
	output := make([]schemas.ResponsesMessage, 0, 2+len(assistant.ToolCalls))
	runs := reasoningRuns(assistant.ReasoningDetails)
	if len(runs) == 0 {
		runs = [][]schemas.ChatReasoningDetails{nil}
	}
	for _, run := range runs {
		var reasoning replyReasoning
		reasoning.add(assistant.Reasoning, run)
		if !reasoning.empty() {
			output = append(output, reasoning.item(ids, len(output), itemStatus))
		}
	}
	texts, at := chatReplyTexts(message.Content, assistant, choice.LogProbs), 0
	for _, call := range hosted {
		if call.At > at {
			before, after := texts[0].cut(call.At - at)
			if texts, at = texts[1:], call.At; after.text != "" {
				texts = append([]replyText{after}, texts...)
			}
			output = append(output, replyMessageItem(ids, len(output), itemStatus, []replyText{before}))
		}
		output = append(output, replyHostedItem(ids, len(output), call.Item))
	}
	if len(texts) > 0 {
		output = append(output, replyMessageItem(ids, len(output), itemStatus, texts))
	}
	for _, call := range assistant.ToolCalls {
		callID, name := "call_"+schemas.GetRandomString(24), ""
		if call.ID != nil && *call.ID != "" {
			callID = *call.ID
		}
		if call.Function.Name != nil {
			name = *call.Function.Name
		}
		output = append(output, replyCallItem(ids, len(output), itemStatus, callID, name, call.Function.Arguments))
	}
	if status == schemas.ResponsesResponseStatusIncomplete && (len(hosted) == 0 || len(texts)+len(assistant.ToolCalls) > 0) {
		schemas.MarkTruncatedOutputItem(output)
	}
	response.Output = output
	return response
}

// chatReplyTexts are the parts of a reply's message: its text and refusal, with adjacent text of
// one kind joined and empty text left out. The text takes the message's citations and the log
// probabilities of its tokens.
func chatReplyTexts(content *schemas.ChatMessageContent, assistant *schemas.ChatAssistantMessage, logProbs *schemas.BifrostLogProbs) []replyText {
	var texts []replyText
	add := func(refusal bool, text string) {
		if text == "" {
			return
		}
		if last := len(texts) - 1; last >= 0 && texts[last].refusal == refusal {
			texts[last].text += text
			return
		}
		texts = append(texts, replyText{refusal: refusal, text: text})
	}
	if content != nil {
		if content.ContentStr != nil {
			add(false, *content.ContentStr)
		}
		for _, block := range content.ContentBlocks {
			switch {
			case block.Type == schemas.ChatContentBlockTypeText && block.Text != nil:
				add(false, *block.Text)
			case block.Type == schemas.ChatContentBlockTypeRefusal && block.Refusal != nil:
				add(true, *block.Refusal)
			}
		}
	}
	if assistant.Refusal != nil {
		add(true, *assistant.Refusal)
	}
	for i := range texts {
		if !texts[i].refusal {
			texts[i].annotations = responsesAnnotations(assistant.Annotations)
			texts[i].logProbs = textLogProbs(responsesLogProbs(logProbs), texts[i].text, assistant.Reasoning, assistant.ReasoningDetails, len(assistant.ToolCalls) > 0)
			break
		}
	}
	return texts
}

// textLogProbs returns the log probabilities of a text's tokens. Some providers, such as those
// that run vLLM, list them among the tokens of the reasoning before the text and of the tool
// calls after it. With reasoning or tool calls, the text thus takes a run of tokens that spells
// it, after the reasoning text when the tokens spell that too: the last run, as the text follows
// the reasoning, or the first when tool calls may follow the text. When tool calls follow
// reasoning that the tokens do not spell, a run may lie in the reasoning, so only a sole run
// counts. When no run spells the text, which happens when a provider splits a character across
// tokens, the text takes none, as its tokens cannot be told apart.
func textLogProbs(logProbs []schemas.ResponsesOutputMessageContentTextLogProb, text string, reasoning *string, details []schemas.ChatReasoningDetails, calls bool) []schemas.ResponsesOutputMessageContentTextLogProb {
	reasoned := (reasoning != nil && *reasoning != "") || len(details) > 0
	if (!reasoned && !calls) || len(logProbs) == 0 {
		return logProbs
	}
	// offsets[i] is where token i starts in the joined tokens, and offsets[len] is their length.
	offsets := make([]int, len(logProbs)+1)
	var joined strings.Builder
	for i, token := range logProbs {
		offsets[i] = joined.Len()
		joined.WriteString(token.Token)
	}
	offsets[len(logProbs)] = joined.Len()
	tokens := joined.String()
	from, placed := 0, !reasoned
	if reasoning != nil && *reasoning != "" {
		if at := strings.Index(tokens, *reasoning); at >= 0 {
			from, placed = at+len(*reasoning), true
		}
	}
	var runs [][2]int
	for from+len(text) <= len(tokens) {
		at := strings.Index(tokens[from:], text)
		if at < 0 {
			break
		}
		start, end := from+at, from+at+len(text)
		from = start + 1
		// The run leaves out the empty tokens at its edges.
		first, _ := slices.BinarySearch(offsets[:len(logProbs)], start+1)
		last, found := slices.BinarySearch(offsets, end)
		if first--; first >= 0 && offsets[first] == start && found && last > first {
			runs = append(runs, [2]int{first, last})
		}
	}
	var run [2]int
	switch {
	case len(runs) == 0:
		return nil
	case !calls:
		run = runs[len(runs)-1]
	case placed || len(runs) == 1:
		run = runs[0]
	default:
		return nil
	}
	return logProbs[run[0]:run[1]]
}

// ResponsesStream converts the stream of a Chat Completions reply into Responses
// events. Reasoning and text stream as they come, and a change between them completes the open
// item and opens the next, so that each item's events are contiguous for a consumer that maps
// items to blocks, as Anthropic's interface does. A stream whose reasoning and text alternate
// thus has more items than its reply, whose message holds all its reasoning in one field and all
// its text in another, and a stream whose text and refusal alternate has more parts. A Chat
// Completions message keeps no order between its text and its tool calls, which some providers
// interleave, so the calls follow, whole, as a reply's do, when the provider gives the finish
// reason, as text may still come before then. A call that the provider runs opens its item where it stands
// and ends it when the caller has completed it, also behind items that opened later. The chunk that gives
// the finish reason also yields response.completed or response.incomplete, to which the caller adds the
// usage that later chunks bring. A chunk that the conversion cannot represent yields an error event.
type ResponsesStream struct {
	ids          chatReplyIDs
	started      bool
	finished     bool
	sequence     int
	createdAt    int
	model        string
	serviceTier  *schemas.BifrostServiceTier
	speed        *string
	inferenceGeo *string
	// items are the output items in order, and open is the reasoning or message item that takes
	// the next delta of its kind.
	items []*streamItem
	open  *streamItem
	// calls are the tool calls in the order of their first deltas, and callAt holds the latest
	// call at each index.
	calls  []*streamItem
	callAt map[uint16]*streamItem
	// hosted are the calls that the provider still runs.
	hosted []*streamItem
	// written is the number of characters of all text so far.
	written int
}

// streamItem is an output item of a stream.
type streamItem struct {
	id     string
	index  int
	kind   schemas.ResponsesMessageType
	status string
	done   bool
	// texts are a message's parts; every part but the last is done.
	texts []replyText
	// reasoning is a reasoning item's content. textPart and summaryPart mark the parts that the
	// item opened for its text and its summary.
	reasoning   replyReasoning
	textPart    bool
	summaryPart bool
	callID      string
	name        string
	arguments   strings.Builder
	// hosted is the item of a call that the provider runs.
	hosted *schemas.ResponsesMessage
}

// Events returns the Responses events of a Chat Completions stream chunk and of the calls that the provider
// started in it.
func (s *ResponsesStream) Events(chunk *schemas.BifrostChatResponse, hosted ...HostedCall) []*schemas.BifrostResponsesStreamResponse {
	if chunk == nil {
		return nil
	}
	if s.callAt == nil {
		s.callAt = make(map[uint16]*streamItem)
	}
	// OpenAI gives the served tier on every chunk and other providers on some, the last chunk
	// among them, which may hold no choice.
	if chunk.ServiceTier != nil {
		s.serviceTier = chunk.ServiceTier
	}
	if chunk.Speed != nil {
		s.speed = chunk.Speed
	}
	if chunk.InferenceGeo != nil {
		s.inferenceGeo = chunk.InferenceGeo
	}
	if s.model == "" {
		s.model = chunk.Model
	}
	// Azure opens a stream with a chunk that holds only its content filter results and no ID.
	if len(chunk.Choices) == 0 {
		return nil
	}
	var events []*schemas.BifrostResponsesStreamResponse
	emit := func(event *schemas.BifrostResponsesStreamResponse) {
		event.SequenceNumber = s.sequence
		s.sequence++
		event.ExtraFields = chunk.ExtraFields
		event.ExtraFields.RequestType = schemas.ResponsesStreamRequest
		event.SearchResults, event.Videos, event.Citations = chunk.SearchResults, chunk.Videos, chunk.Citations
		events = append(events, event)
	}
	fail := func(message string) []*schemas.BifrostResponsesStreamResponse {
		emit(&schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeError, Message: schemas.Ptr(message)})
		return events
	}
	if !s.started {
		s.started = true
		s.ids = newChatReplyIDs(chunk.ID)
		s.createdAt = chunk.Created
		if s.createdAt == 0 {
			s.createdAt = int(time.Now().Unix())
		}
		emit(&schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeCreated, Response: s.response(schemas.ResponsesResponseStatusInProgress)})
		emit(&schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeInProgress, Response: s.response(schemas.ResponsesResponseStatusInProgress)})
	}
	for _, choice := range chunk.Choices {
		if choice.Index != 0 {
			return fail("the stream has more than one choice")
		}
		var delta *schemas.ChatStreamResponseChoiceDelta
		if choice.ChatStreamResponseChoice != nil {
			delta = choice.ChatStreamResponseChoice.Delta
		}
		if delta != nil {
			if s.finished && (streamDeltaWrites(delta) || len(hosted) > 0) {
				return fail("the stream continues after its finish reason")
			}
			s.endHosted(emit)
			// Citations that come without text belong to the message so far, which the delta's reasoning ends.
			writes := delta.Content != nil && *delta.Content != ""
			if len(delta.Annotations) > 0 && !writes {
				s.writeAnnotations(responsesAnnotations(delta.Annotations), emit)
			}
			refuses := delta.Refusal != nil && *delta.Refusal != ""
			if (delta.Reasoning != nil && *delta.Reasoning != "") || len(delta.ReasoningDetails) > 0 {
				status := schemas.ResponsesResponseStatusCompleted
				if end, _, ended := chatReplyStatus(choice.FinishReason); ended && !writes && !refuses && len(s.calls)+len(delta.ToolCalls)+len(hosted) == 0 {
					status = end
				}
				s.writeReasoning(delta.Reasoning, delta.ReasoningDetails, status, emit)
			}
			// A hosted call splits the chunk's text where it stands, and its citations as a reply's (replyText.cut).
			at, cited := 0, responsesAnnotations(delta.Annotations)
			writeTo := func(end int, logProbs []schemas.ResponsesOutputMessageContentTextLogProb) {
				if end == at {
					return
				}
				s.writeText(false, (*delta.Content)[at:end], logProbs, emit)
				here := cited
				if at = end; at < len(*delta.Content) {
					here = nil
					cited = slices.DeleteFunc(cited, func(citation schemas.ResponsesOutputMessageContentTextAnnotation) bool {
						starts := *citation.StartIndex < s.written
						if starts {
							*citation.EndIndex = min(*citation.EndIndex, s.written)
							here = append(here, citation)
						}
						return starts
					})
				}
				if len(here) > 0 {
					s.writeAnnotations(here, emit)
				}
			}
			for _, call := range hosted {
				writeTo(call.At, nil)
				s.addHosted(call.Item, emit)
			}
			if writes {
				writeTo(len(*delta.Content), textLogProbs(responsesLogProbs(choice.LogProbs), *delta.Content, delta.Reasoning, delta.ReasoningDetails, len(delta.ToolCalls) > 0))
			}
			if refuses {
				s.writeText(true, *delta.Refusal, nil, emit)
			}
			for _, call := range delta.ToolCalls {
				s.addCall(call)
			}
		}
		if choice.FinishReason != nil && *choice.FinishReason != "" && !s.finished {
			if message := s.finish(*choice.FinishReason, chunk.Usage, emit); message != "" {
				return fail(message)
			}
		}
	}
	return events
}

// streamDeltaWrites reports whether a delta adds to the reply.
func streamDeltaWrites(delta *schemas.ChatStreamResponseChoiceDelta) bool {
	return (delta.Content != nil && *delta.Content != "") || (delta.Refusal != nil && *delta.Refusal != "") ||
		(delta.Reasoning != nil && *delta.Reasoning != "") || len(delta.ReasoningDetails) > 0 ||
		len(delta.ToolCalls) > 0 || len(delta.Annotations) > 0
}

// response is the response that the stream describes, without output.
func (s *ResponsesStream) response(status string) *schemas.BifrostResponsesResponse {
	return &schemas.BifrostResponsesResponse{
		ID:           schemas.Ptr(s.ids.reply),
		Object:       "response",
		CreatedAt:    s.createdAt,
		Model:        s.model,
		Status:       schemas.Ptr(status),
		Output:       []schemas.ResponsesMessage{},
		ServiceTier:  s.serviceTier,
		Speed:        s.speed,
		InferenceGeo: s.inferenceGeo,
	}
}

// begin completes the open item and opens a reasoning or message item. An empty id names the
// item after the reply.
func (s *ResponsesStream) begin(kind schemas.ResponsesMessageType, id string, emit func(*schemas.BifrostResponsesStreamResponse)) *streamItem {
	s.end(s.open, schemas.ResponsesResponseStatusCompleted, emit)
	item := &streamItem{kind: kind}
	s.place(item, id)
	s.open = item
	added := s.final(item)
	added.Status = schemas.Ptr(schemas.ResponsesResponseStatusInProgress)
	emit(&schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputItemAdded, OutputIndex: schemas.Ptr(item.index), Item: &added})
	return item
}

// place puts an item at the end of the output. An empty id names the item after the reply.
func (s *ResponsesStream) place(item *streamItem, id string) {
	item.index, item.id = len(s.items), id
	if item.id == "" {
		item.id = s.ids.item(item.kind, item.index)
	}
	if item.kind == schemas.ResponsesMessageTypeReasoning {
		item.reasoning.id = schemas.Ptr(item.id)
	}
	s.items = append(s.items, item)
}

// event is an event about the item.
func (item *streamItem) event(kind schemas.ResponsesStreamResponseType) *schemas.BifrostResponsesStreamResponse {
	return &schemas.BifrostResponsesStreamResponse{Type: kind, OutputIndex: schemas.Ptr(item.index), ItemID: schemas.Ptr(item.id)}
}

// writeReasoning adds reasoning: its text to the item's reasoning text, its summaries to the item's
// summary, and its encrypted content to the item. Encrypted content without an ID ends what it signs:
// the reasoning that it completes, or the message before it. status is what the reply's end makes of
// that item, which it may have cut.
func (s *ResponsesStream) writeReasoning(text *string, details []schemas.ChatReasoningDetails, status string, emit func(*schemas.BifrostResponsesStreamResponse)) {
	if len(details) == 0 {
		s.writeReasoningRun(text, nil, status, emit)
		return
	}
	for _, run := range reasoningRuns(details) {
		s.writeReasoningRun(nil, run, status, emit)
	}
}

// writeReasoningRun adds reasoning that belongs to one item: the open reasoning item, unless the
// reasoning names another, as a run of details with another ID does.
func (s *ResponsesStream) writeReasoningRun(text *string, details []schemas.ChatReasoningDetails, status string, emit func(*schemas.BifrostResponsesStreamResponse)) {
	var added replyReasoning
	added.add(text, details)
	signature := added.encrypted != nil && added.id == nil
	item := s.open
	if item == nil || item.kind != schemas.ResponsesMessageTypeReasoning || (added.id != nil && *added.id != item.id) {
		if signature && len(details) == 1 {
			s.end(item, status, emit)
			status = schemas.ResponsesResponseStatusCompleted
		}
		id := ""
		if added.id != nil {
			id = *added.id
		}
		item = s.begin(schemas.ResponsesMessageTypeReasoning, id, emit)
	}
	delta := added.text.String()
	if delta != "" && !item.textPart {
		item.textPart = true
		event := item.event(schemas.ResponsesStreamResponseTypeContentPartAdded)
		event.ContentIndex = schemas.Ptr(0)
		event.Part = &schemas.ResponsesMessageContentBlock{Type: schemas.ResponsesOutputMessageContentTypeReasoning, Text: schemas.Ptr("")}
		emit(event)
	}
	if delta != "" {
		item.reasoning.text.WriteString(delta)
		event := item.event(schemas.ResponsesStreamResponseTypeReasoningTextDelta)
		event.ContentIndex, event.Delta = schemas.Ptr(0), schemas.Ptr(delta)
		emit(event)
	}
	for _, summary := range added.summaries {
		if !item.summaryPart {
			item.summaryPart = true
			item.reasoning.summaries = append(item.reasoning.summaries, schemas.ResponsesReasoningSummary{Type: schemas.ResponsesReasoningContentBlockTypeSummaryText})
			event := item.event(schemas.ResponsesStreamResponseTypeReasoningSummaryPartAdded)
			event.SummaryIndex = schemas.Ptr(0)
			event.Part = &schemas.ResponsesMessageContentBlock{Type: schemas.ResponsesOutputMessageContentTypeSummaryText, Text: schemas.Ptr("")}
			emit(event)
		}
		item.reasoning.summaries[0].Text += summary.Text
		event := item.event(schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta)
		event.SummaryIndex, event.Delta = schemas.Ptr(0), schemas.Ptr(summary.Text)
		emit(event)
	}
	if added.encrypted != nil {
		item.reasoning.encrypted = added.encrypted
	}
	if signature {
		s.end(item, status, emit)
	}
}

// textPart returns the message part that takes text, or a refusal, and its index. It opens the
// message when the open item is another, and the part when the open part is of the other kind.
func (s *ResponsesStream) textPart(refusal bool, emit func(*schemas.BifrostResponsesStreamResponse)) (*streamItem, int) {
	item := s.open
	if item == nil || item.kind != schemas.ResponsesMessageTypeMessage {
		item = s.begin(schemas.ResponsesMessageTypeMessage, "", emit)
	}
	last := len(item.texts) - 1
	if last >= 0 && item.texts[last].refusal == refusal {
		return item, last
	}
	if last >= 0 {
		s.closePart(item, last, emit)
	}
	item.texts = append(item.texts, replyText{refusal: refusal, from: s.written})
	event := item.event(schemas.ResponsesStreamResponseTypeContentPartAdded)
	event.ContentIndex, event.Part = schemas.Ptr(last+1), schemas.Ptr(replyText{refusal: refusal}.block())
	emit(event)
	return item, last + 1
}

// writeText adds text or a refusal to the message.
func (s *ResponsesStream) writeText(refusal bool, text string, logProbs []schemas.ResponsesOutputMessageContentTextLogProb, emit func(*schemas.BifrostResponsesStreamResponse)) {
	item, index := s.textPart(refusal, emit)
	item.texts[index].text += text
	event := item.event(schemas.ResponsesStreamResponseTypeOutputTextDelta)
	event.ContentIndex, event.Delta = schemas.Ptr(index), schemas.Ptr(text)
	if refusal {
		event.Type = schemas.ResponsesStreamResponseTypeRefusalDelta
	} else {
		s.written += utf8.RuneCountInString(text)
		item.texts[index].logProbs = append(item.texts[index].logProbs, logProbs...)
		event.LogProbs = logProbs
		if event.LogProbs == nil {
			event.LogProbs = []schemas.ResponsesOutputMessageContentTextLogProb{}
		}
	}
	emit(event)
}

// writeAnnotations adds citations to the message's text. Chat Completions places them in the text of the
// whole reply, and Responses in the message's own. One of an earlier message, which has ended, stands at
// the start of this one, so that the client still learns the source.
func (s *ResponsesStream) writeAnnotations(annotations []schemas.ResponsesOutputMessageContentTextAnnotation, emit func(*schemas.BifrostResponsesStreamResponse)) {
	item, index := s.textPart(false, emit)
	for i := range annotations {
		start, end := annotations[i].StartIndex, annotations[i].EndIndex
		*start, *end = max(*start-item.texts[index].from, 0), max(*end-item.texts[index].from, 0)
		item.texts[index].annotations = append(item.texts[index].annotations, annotations[i])
		event := item.event(schemas.ResponsesStreamResponseTypeOutputTextAnnotationAdded)
		event.ContentIndex, event.AnnotationIndex = schemas.Ptr(index), schemas.Ptr(len(item.texts[index].annotations)-1)
		event.Annotation = &annotations[i]
		emit(event)
	}
}

// addCall adds a tool call's delta. A delta with another ID than the call at its index starts a
// call, as some providers give every call index 0.
func (s *ResponsesStream) addCall(call schemas.ChatAssistantMessageToolCall) {
	item, exists := s.callAt[call.Index]
	if !exists || (call.ID != nil && *call.ID != "" && item.callID != "" && *call.ID != item.callID) {
		item = &streamItem{kind: schemas.ResponsesMessageTypeFunctionCall}
		s.calls = append(s.calls, item)
		s.callAt[call.Index] = item
	}
	if item.callID == "" && call.ID != nil {
		item.callID = *call.ID
	}
	if item.name == "" && call.Function.Name != nil {
		item.name = *call.Function.Name
	}
	item.arguments.WriteString(call.Function.Arguments)
}

// hostedCallEvents are the events in which a hosted call starts, runs and ends.
var hostedCallEvents = map[schemas.ResponsesMessageType][3]schemas.ResponsesStreamResponseType{
	schemas.ResponsesMessageTypeWebSearchCall: {schemas.ResponsesStreamResponseTypeWebSearchCallInProgress,
		schemas.ResponsesStreamResponseTypeWebSearchCallSearching, schemas.ResponsesStreamResponseTypeWebSearchCallCompleted},
	schemas.ResponsesMessageTypeWebFetchCall: {schemas.ResponsesStreamResponseTypeWebFetchCallInProgress,
		schemas.ResponsesStreamResponseTypeWebFetchCallFetching, schemas.ResponsesStreamResponseTypeWebFetchCallCompleted},
	schemas.ResponsesMessageTypeCodeInterpreterCall: {schemas.ResponsesStreamResponseTypeCodeInterpreterCallInProgress,
		schemas.ResponsesStreamResponseTypeCodeInterpreterCallInterpreting, schemas.ResponsesStreamResponseTypeCodeInterpreterCallCompleted},
}

// addHosted opens the item of a call that the provider runs, behind the item that it interrupts. As OpenAI
// streams a run of code, the code comes behind the item's start, and its outputs with the item's end.
func (s *ResponsesStream) addHosted(call *schemas.ResponsesMessage, emit func(*schemas.BifrostResponsesStreamResponse)) {
	s.end(s.open, schemas.ResponsesResponseStatusCompleted, emit)
	item := &streamItem{kind: *call.Type, hosted: call}
	s.place(item, "")
	s.hosted = append(s.hosted, item)
	added := s.final(item)
	added.Status = schemas.Ptr(schemas.ResponsesResponseStatusInProgress)
	run := added.ResponsesCodeInterpreterToolCall
	if run != nil {
		added.ResponsesToolMessage = &schemas.ResponsesToolMessage{ResponsesCodeInterpreterToolCall: &schemas.ResponsesCodeInterpreterToolCall{
			Code: schemas.Ptr(""), ContainerID: run.ContainerID, Outputs: []schemas.ResponsesCodeInterpreterOutput{},
		}}
	}
	emit(&schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputItemAdded, OutputIndex: schemas.Ptr(item.index), Item: &added})
	emit(item.event(hostedCallEvents[item.kind][0]))
	if run != nil && run.Code != nil {
		delta := item.event(schemas.ResponsesStreamResponseTypeCodeInterpreterCallCodeDelta)
		delta.Delta = run.Code
		emit(delta)
		done := item.event(schemas.ResponsesStreamResponseTypeCodeInterpreterCallCodeDone)
		done.Code = run.Code
		emit(done)
	}
	emit(item.event(hostedCallEvents[item.kind][1]))
	s.endHosted(emit)
}

// endHosted ends the items of the hosted calls that the caller has completed.
func (s *ResponsesStream) endHosted(emit func(*schemas.BifrostResponsesStreamResponse)) {
	s.hosted = slices.DeleteFunc(s.hosted, func(item *streamItem) bool {
		status := *item.hosted.Status
		if status == schemas.ResponsesResponseStatusInProgress {
			return false
		}
		s.end(item, status, emit)
		return true
	})
}

// closePart sends a message part's text, then the part.
func (s *ResponsesStream) closePart(item *streamItem, index int, emit func(*schemas.BifrostResponsesStreamResponse)) {
	text := item.texts[index]
	part := text.block()
	var done *schemas.BifrostResponsesStreamResponse
	if text.refusal {
		done = item.event(schemas.ResponsesStreamResponseTypeRefusalDone)
		done.ContentIndex, done.Refusal = schemas.Ptr(index), schemas.Ptr(text.text)
	} else {
		done = item.event(schemas.ResponsesStreamResponseTypeOutputTextDone)
		done.ContentIndex, done.Text, done.LogProbs = schemas.Ptr(index), schemas.Ptr(text.text), part.LogProbs
	}
	emit(done)
	partDone := item.event(schemas.ResponsesStreamResponseTypeContentPartDone)
	partDone.ContentIndex, partDone.Part = schemas.Ptr(index), &part
	emit(partDone)
}

// end completes an open item with status: the text and the part that it has open, the call's
// arguments or the end of the hosted call's run, then the item.
func (s *ResponsesStream) end(item *streamItem, status string, emit func(*schemas.BifrostResponsesStreamResponse)) {
	if item == nil || item.done {
		return
	}
	switch item.kind {
	case schemas.ResponsesMessageTypeReasoning:
		if item.textPart {
			text := item.reasoning.text.String()
			done := item.event(schemas.ResponsesStreamResponseTypeReasoningTextDone)
			done.ContentIndex, done.Text = schemas.Ptr(0), schemas.Ptr(text)
			emit(done)
			partDone := item.event(schemas.ResponsesStreamResponseTypeContentPartDone)
			partDone.ContentIndex = schemas.Ptr(0)
			partDone.Part = &schemas.ResponsesMessageContentBlock{Type: schemas.ResponsesOutputMessageContentTypeReasoning, Text: schemas.Ptr(text)}
			emit(partDone)
		}
		if item.summaryPart {
			text := item.reasoning.summaries[0].Text
			done := item.event(schemas.ResponsesStreamResponseTypeReasoningSummaryTextDone)
			done.SummaryIndex, done.Text = schemas.Ptr(0), schemas.Ptr(text)
			emit(done)
			partDone := item.event(schemas.ResponsesStreamResponseTypeReasoningSummaryPartDone)
			partDone.SummaryIndex = schemas.Ptr(0)
			partDone.Part = &schemas.ResponsesMessageContentBlock{Type: schemas.ResponsesOutputMessageContentTypeSummaryText, Text: schemas.Ptr(text)}
			emit(partDone)
		}
	case schemas.ResponsesMessageTypeMessage:
		s.closePart(item, len(item.texts)-1, emit)
	case schemas.ResponsesMessageTypeFunctionCall:
		done := item.event(schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDone)
		done.Arguments = schemas.Ptr(item.arguments.String())
		emit(done)
	default:
		// A run that the reply's end cut has no end of its own.
		if status != schemas.ResponsesResponseStatusIncomplete {
			emit(item.event(hostedCallEvents[item.kind][2]))
		}
	}
	if s.open == item {
		s.open = nil
	}
	item.done, item.status = true, status
	final := s.final(item)
	emit(&schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputItemDone, OutputIndex: schemas.Ptr(item.index), Item: &final})
}

// final is the item as the reply returns it.
func (s *ResponsesStream) final(item *streamItem) schemas.ResponsesMessage {
	switch item.kind {
	case schemas.ResponsesMessageTypeReasoning:
		return item.reasoning.item(s.ids, item.index, item.status)
	case schemas.ResponsesMessageTypeFunctionCall:
		return replyCallItem(s.ids, item.index, item.status, item.callID, item.name, item.arguments.String())
	case schemas.ResponsesMessageTypeMessage:
		return replyMessageItem(s.ids, item.index, item.status, item.texts)
	default:
		return replyHostedItem(s.ids, item.index, item.hosted)
	}
}

// finish completes the reply when the provider gives the reason why it ended: the open item,
// then the tool calls, then the response. A reply cut short leaves its last item incomplete. It
// returns why the calls are malformed, if they are.
func (s *ResponsesStream) finish(reason string, usage *schemas.BifrostLLMUsage, emit func(*schemas.BifrostResponsesStreamResponse)) string {
	s.finished = true
	for _, call := range s.calls {
		if call.name == "" {
			return "a tool call has no function name"
		}
	}
	status, incomplete, _ := chatReplyStatus(&reason)
	openStatus := status
	if len(s.calls) > 0 {
		openStatus = schemas.ResponsesResponseStatusCompleted
	}
	s.end(s.open, openStatus, emit)
	for i, call := range s.calls {
		s.place(call, "")
		if call.callID == "" {
			call.callID = "call_" + schemas.GetRandomString(24)
		}
		added := replyCallItem(s.ids, call.index, schemas.ResponsesResponseStatusInProgress, call.callID, call.name, "")
		emit(&schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputItemAdded, OutputIndex: schemas.Ptr(call.index), Item: &added})
		if arguments := call.arguments.String(); arguments != "" {
			event := call.event(schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta)
			event.Delta = schemas.Ptr(arguments)
			emit(event)
		}
		callStatus := schemas.ResponsesResponseStatusCompleted
		if i == len(s.calls)-1 {
			callStatus = status
		}
		s.end(call, callStatus, emit)
	}
	response := s.response(status)
	response.IncompleteDetails = incomplete
	if status == schemas.ResponsesResponseStatusCompleted {
		response.CompletedAt = completedAt(s.createdAt)
	}
	for _, item := range s.items {
		response.Output = append(response.Output, s.final(item))
	}
	if usage != nil {
		response.Usage = usage.ToResponsesResponseUsage()
	}
	eventType := schemas.ResponsesStreamResponseTypeCompleted
	if status == schemas.ResponsesResponseStatusIncomplete {
		eventType = schemas.ResponsesStreamResponseTypeIncomplete
	}
	emit(&schemas.BifrostResponsesStreamResponse{Type: eventType, Response: response})
	return ""
}
