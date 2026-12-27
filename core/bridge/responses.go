package bridge

import (
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/maximhq/bifrost/core/schemas"
)

// ResponsesGap returns the path of the first part of a Chat Completions request that ResponsesRequest cannot
// carry, checking the request's parameters and then its messages, or "" when it carries the whole request.
func ResponsesGap(request *schemas.BifrostChatRequest) string {
	if request == nil {
		return ""
	}
	if gap := chatParamsResponsesGap(request.Params); gap != "" {
		return gap
	}
	for i := range request.Input {
		if gap := chatMessageResponsesGap(&request.Input[i], "messages["+strconv.Itoa(i)+"]"); gap != "" {
			return gap
		}
	}
	return ""
}

func chatParamsResponsesGap(p *schemas.ChatParameters) string {
	if p == nil {
		return ""
	}
	switch {
	case p.Audio != nil:
		return "audio"
	case p.LogitBias != nil && len(*p.LogitBias) > 0:
		return "logit_bias"
	case p.N != nil && *p.N > 1:
		return "n"
	case p.Prediction != nil:
		return "prediction"
	case p.Seed != nil:
		return "seed"
	case len(p.Stop) > 0:
		return "stop"
	case p.WebSearchOptions != nil:
		return "web_search_options"
	case p.TopK != nil:
		return "top_k"
	case p.Speed != nil:
		return "speed"
	case p.InferenceGeo != nil:
		return "inference_geo"
	case len(p.MCPServers) > 0:
		return "mcp_servers"
	case p.Container != nil:
		return "container"
	case p.CacheControl != nil:
		return "cache_control"
	case p.TaskBudget != nil:
		return "task_budget"
	}
	for i, modality := range p.Modalities {
		if modality != "text" {
			return "modalities[" + strconv.Itoa(i) + "]"
		}
	}
	if p.ResponseFormat != nil && *p.ResponseFormat != nil {
		format, ok := schemas.ParseChatResponseFormat(p.ResponseFormat)
		switch {
		case !ok:
			return "response_format"
		case format.Type != "text" && format.Type != "json_object" && format.Type != "json_schema":
			return "response_format.type"
		case schemas.ResponsesTextConfigFormatFromChatResponseFormat(p.ResponseFormat) == nil:
			return "response_format.json_schema"
		}
	}
	// Only function and custom tools and their calls are converted.
	for i := range p.Tools {
		if tool := &p.Tools[i]; tool.Type != schemas.ChatToolTypeFunction && tool.Type != schemas.ChatToolTypeCustom {
			return "tools[" + strconv.Itoa(i) + "].type"
		}
	}
	if choice := p.ToolChoice; choice != nil && choice.ChatToolChoiceStruct != nil {
		switch c := choice.ChatToolChoiceStruct; c.Type {
		case schemas.ChatToolChoiceTypeNone, schemas.ChatToolChoiceTypeAuto, schemas.ChatToolChoiceTypeAny, schemas.ChatToolChoiceTypeRequired,
			schemas.ChatToolChoiceTypeFunction, schemas.ChatToolChoiceTypeCustom:
		case schemas.ChatToolChoiceTypeAllowedTools:
			if c.AllowedTools != nil {
				for i, tool := range c.AllowedTools.Tools {
					if tool.Type != string(schemas.ChatToolTypeFunction) && tool.Type != string(schemas.ChatToolTypeCustom) {
						return "tool_choice.allowed_tools.tools[" + strconv.Itoa(i) + "].type"
					}
				}
			}
		default:
			return "tool_choice.type"
		}
	}
	return ""
}

func chatMessageResponsesGap(message *schemas.ChatMessage, path string) string {
	switch message.Role {
	case schemas.ChatMessageRoleSystem, schemas.ChatMessageRoleDeveloper:
		return chatContentResponsesGap(message.Content, path+".content", systemParts)
	case schemas.ChatMessageRoleUser:
		return chatContentResponsesGap(message.Content, path+".content", userParts)
	case schemas.ChatMessageRoleTool:
		return chatContentResponsesGap(message.Content, path+".content", toolParts)
	case schemas.ChatMessageRoleAssistant:
		if gap := chatContentResponsesGap(message.Content, path+".content", assistantParts); gap != "" {
			return gap
		}
		return chatAssistantResponsesGap(message, path)
	}
	return path + ".role"
}

func chatAssistantResponsesGap(message *schemas.ChatMessage, path string) string {
	assistant := message.ChatAssistantMessage
	if assistant == nil {
		return ""
	}
	switch {
	case assistant.Audio != nil:
		return path + ".audio"
	case len(assistant.Images) > 0:
		return path + ".images"
	}
	for k, detail := range assistant.ReasoningDetails {
		switch detail.Type {
		case schemas.BifrostReasoningDetailsTypeText, schemas.BifrostReasoningDetailsTypeSummary, schemas.BifrostReasoningDetailsTypeEncrypted:
		default:
			return path + ".reasoning_details[" + strconv.Itoa(k) + "].type"
		}
	}
	if len(assistant.Annotations) > 0 {
		if _, misplaced := placeCitations(assistantTexts(message.Content), assistant.Annotations); misplaced >= 0 {
			return path + ".annotations[" + strconv.Itoa(misplaced) + "]"
		}
	}
	for k, call := range assistant.ToolCalls {
		callPath := path + ".tool_calls[" + strconv.Itoa(k) + "]"
		// A call is a custom tool's when it holds the custom tool's input, whatever its type says.
		kind := string(schemas.ChatToolTypeFunction)
		if call.Custom != nil {
			kind = string(schemas.ChatToolTypeCustom)
		}
		switch {
		case call.Type != nil && *call.Type != kind:
			return callPath + ".type"
		case len(call.ExtraContent) > 0:
			return callPath + ".extra_content"
		}
	}
	return ""
}

func chatContentResponsesGap(content *schemas.ChatMessageContent, path string, place partPlace) string {
	if content == nil {
		return ""
	}
	for j := range content.ContentBlocks {
		block := &content.ContentBlocks[j]
		blockPath := path + "[" + strconv.Itoa(j) + "]"
		if block.CachePoint != nil {
			return blockPath + ".cachePoint"
		}
		switch block.Type {
		case schemas.ChatContentBlockTypeText:
			continue
		case schemas.ChatContentBlockTypeRefusal:
			if place == assistantParts {
				continue
			}
		case schemas.ChatContentBlockTypeImage, schemas.ChatContentBlockTypeFile:
			if place != assistantParts {
				continue
			}
		case schemas.ChatContentBlockTypeInputAudio:
			if place == userParts || place == toolParts {
				continue
			}
		}
		return blockPath + ".type"
	}
	return ""
}

// ResponsesRequest converts a Chat Completions request to Responses. It carries every part that
// ResponsesGap accepts, and leaves out the parts that it reports.
func ResponsesRequest(request *schemas.BifrostChatRequest) *schemas.BifrostResponsesRequest {
	if request == nil {
		return &schemas.BifrostResponsesRequest{}
	}
	responses := &schemas.BifrostResponsesRequest{
		Provider: request.Provider,
		Model:    request.Model,
		Params:   responsesParameters(request.Params),
	}
	// OpenAI pairs a custom tool's call only with a custom tool's output, which a tool message
	// gives when it answers a custom call.
	custom := map[string]bool{}
	for i := range request.Input {
		items := responsesItems(&request.Input[i])
		for j := range items {
			switch item := &items[j]; {
			case item.ResponsesToolMessage == nil || item.ResponsesToolMessage.CallID == nil:
			case *item.Type == schemas.ResponsesMessageTypeCustomToolCall, *item.Type == schemas.ResponsesMessageTypeFunctionCall:
				custom[*item.ResponsesToolMessage.CallID] = *item.Type == schemas.ResponsesMessageTypeCustomToolCall
			case *item.Type == schemas.ResponsesMessageTypeFunctionCallOutput && custom[*item.ResponsesToolMessage.CallID]:
				item.Type = schemas.Ptr(schemas.ResponsesMessageTypeCustomToolCallOutput)
			}
		}
		responses.Input = append(responses.Input, items...)
	}
	return responses
}

// CommentaryBeforeCalls gives the text of each assistant message that calls tools the commentary phase, for a
// model that writes the phase and reads it back, as Meta's Muse models do (capture
// google-cloud/responses-history). Chat Completions has no phase, and one of its assistant messages holds a
// turn's text and its calls, so text beside calls is commentary, and text without them is the final answer,
// which has no phase.
func CommentaryBeforeCalls(input []schemas.ResponsesMessage) {
	for index := 1; index < len(input); index++ {
		message, next := &input[index-1], input[index].Type
		calls := next != nil && (*next == schemas.ResponsesMessageTypeFunctionCall || *next == schemas.ResponsesMessageTypeCustomToolCall)
		if calls && message.Role != nil && *message.Role == schemas.ResponsesInputMessageRoleAssistant && message.Phase == nil {
			message.Phase = schemas.Ptr("commentary")
		}
	}
}

func responsesParameters(p *schemas.ChatParameters) *schemas.ResponsesParameters {
	// Responses stores a response unless the request says otherwise, and Chat Completions stores a
	// completion only on request.
	params := &schemas.ResponsesParameters{Store: schemas.Ptr(false)}
	if p == nil {
		return params
	}
	params.ContextManagement = p.ContextManagement
	params.ExtraParams = p.ExtraParams
	params.FrequencyPenalty = p.FrequencyPenalty
	params.IncludeServerSideToolInvocations = p.IncludeServerSideToolInvocations
	params.MaxOutputTokens = p.MaxCompletionTokens
	params.Metadata = p.Metadata
	params.ParallelToolCalls = p.ParallelToolCalls
	params.PresencePenalty = p.PresencePenalty
	params.PromptCacheKey = p.PromptCacheKey
	params.PromptCacheOptions = p.PromptCacheOptions
	params.PromptCacheRetention = p.PromptCacheRetention
	params.SafetyIdentifier = p.SafetyIdentifier
	params.ServiceTier = p.ServiceTier
	params.Temperature = p.Temperature
	params.TopLogProbs = p.TopLogProbs
	params.TopP = p.TopP
	params.User = p.User
	if p.Store != nil {
		params.Store = p.Store
	}
	// Responses returns log probabilities only when include asks for them.
	if p.LogProbs != nil && *p.LogProbs {
		params.Include = []string{schemas.ResponsesIncludeOutputTextLogProbs}
	}
	if r := p.Reasoning; r != nil {
		summary := r.Summary
		if summary == nil && r.Display != nil && *r.Display == "summarized" {
			summary = schemas.Ptr("auto")
		}
		// Responses has no switch: none turns reasoning off, and a request without an effort leaves
		// the model's default.
		effort := r.Effort
		if effort == nil && r.Enabled != nil && !*r.Enabled {
			effort = schemas.Ptr("none")
		}
		if effort != nil || r.MaxTokens != nil || summary != nil || r.Mode != nil || r.Type != nil || r.BlockBinding != nil {
			params.Reasoning = &schemas.ResponsesParametersReasoning{Effort: effort, MaxTokens: r.MaxTokens, Summary: summary, Mode: r.Mode, Type: r.Type, BlockBinding: r.BlockBinding}
		}
	}
	if format := schemas.ResponsesTextConfigFormatFromChatResponseFormat(p.ResponseFormat); format != nil || p.Verbosity != nil {
		if format != nil && format.Type == "json_schema" && format.Strict == nil {
			// A schema without strict is strict on Responses and not on Chat Completions (capture
			// openai/json-schema-formats).
			format.Strict = schemas.Ptr(false)
		}
		params.Text = &schemas.ResponsesTextConfig{Format: format, Verbosity: p.Verbosity}
	}
	for i := range p.Tools {
		params.Tools = append(params.Tools, *responsesTool(&p.Tools[i]))
	}
	params.ToolChoice = responsesToolChoice(p.ToolChoice)
	return params
}

// responsesTool converts a function or custom tool, and adds what chatTool does.
func responsesTool(tool *schemas.ChatTool) *schemas.ResponsesTool {
	responses := tool.ToResponsesTool()
	responses.CacheControl, responses.DeferLoading, responses.AllowedCallers = tool.CacheControl, tool.DeferLoading, tool.AllowedCallers
	responses.InputExamples, responses.EagerInputStreaming = tool.InputExamples, tool.EagerInputStreaming
	// Like a schema, a function without strict is strict on Responses and not on Chat Completions (capture
	// openai/bare-functions).
	if function := responses.ResponsesToolFunction; function != nil && function.Strict == nil {
		function.Strict = schemas.Ptr(false)
	}
	return responses
}

// responsesToolChoice converts a tool choice. A mode in the form of a struct is the mode itself, and
// Responses calls Anthropic's any mode required.
func responsesToolChoice(choice *schemas.ChatToolChoice) *schemas.ResponsesToolChoice {
	if choice == nil {
		return nil
	}
	if choice.ChatToolChoiceStr != nil {
		return &schemas.ResponsesToolChoice{ResponsesToolChoiceStr: choice.ChatToolChoiceStr}
	}
	c := choice.ChatToolChoiceStruct
	if c == nil {
		return nil
	}
	switch c.Type {
	case schemas.ChatToolChoiceTypeNone, schemas.ChatToolChoiceTypeAuto, schemas.ChatToolChoiceTypeRequired:
		return &schemas.ResponsesToolChoice{ResponsesToolChoiceStr: schemas.Ptr(string(c.Type))}
	case schemas.ChatToolChoiceTypeAny:
		return &schemas.ResponsesToolChoice{ResponsesToolChoiceStr: schemas.Ptr(string(schemas.ChatToolChoiceTypeRequired))}
	case schemas.ChatToolChoiceTypeFunction:
		if c.Function == nil {
			return nil
		}
		return &schemas.ResponsesToolChoice{ResponsesToolChoiceStruct: &schemas.ResponsesToolChoiceStruct{
			Type: schemas.ResponsesToolChoiceTypeFunction, Name: schemas.Ptr(c.Function.Name),
		}}
	case schemas.ChatToolChoiceTypeCustom:
		if c.Custom == nil {
			return nil
		}
		return &schemas.ResponsesToolChoice{ResponsesToolChoiceStruct: &schemas.ResponsesToolChoiceStruct{
			Type: schemas.ResponsesToolChoiceTypeCustom, Name: schemas.Ptr(c.Custom.Name),
		}}
	case schemas.ChatToolChoiceTypeAllowedTools:
		allowed := &schemas.ResponsesToolChoiceStruct{Type: schemas.ResponsesToolChoiceTypeAllowedTools, Tools: []schemas.ResponsesToolChoiceAllowedToolDef{}}
		if c.AllowedTools != nil {
			if c.AllowedTools.Mode != "" {
				allowed.Mode = schemas.Ptr(c.AllowedTools.Mode)
			}
			for _, tool := range c.AllowedTools.Tools {
				name := tool.Function.Name
				if tool.Custom != nil {
					name = tool.Custom.Name
				}
				allowed.Tools = append(allowed.Tools, schemas.ResponsesToolChoiceAllowedToolDef{Type: tool.Type, Name: schemas.Ptr(name)})
			}
		}
		return &schemas.ResponsesToolChoice{ResponsesToolChoiceStruct: allowed}
	}
	return nil
}

// responsesItems converts a Chat Completions message to the Responses items that carry it: a user,
// system or developer message to a message, a tool message to a function call's output, which
// ResponsesRequest makes a custom tool's output when it answers a custom call, and an assistant
// message to its reasoning, then a message with its text and refusal, then a function or custom
// tool call for each tool call, the order in which a Responses reply gives them. The items take no
// IDs or statuses, which describe a reply, except the IDs of reasoning, which OpenAI pairs with its
// encrypted content, and the incomplete status that marks the output of a tool that failed, as
// Bifrost's Responses conversions read it. Each part that ResponsesGap reports stays out.
func responsesItems(cm *schemas.ChatMessage) []schemas.ResponsesMessage {
	switch cm.Role {
	case schemas.ChatMessageRoleAssistant:
		return responsesAssistantItems(cm)
	case schemas.ChatMessageRoleTool:
		return []schemas.ResponsesMessage{responsesToolOutput(cm)}
	}
	return []schemas.ResponsesMessage{responsesInputMessage(cm)}
}

func responsesInputMessage(cm *schemas.ChatMessage) schemas.ResponsesMessage {
	role := schemas.ResponsesInputMessageRoleUser
	switch cm.Role {
	case schemas.ChatMessageRoleSystem:
		role = schemas.ResponsesInputMessageRoleSystem
	case schemas.ChatMessageRoleDeveloper:
		role = schemas.ResponsesInputMessageRoleDeveloper
	}
	item := schemas.ResponsesMessage{Type: schemas.Ptr(schemas.ResponsesMessageTypeMessage), Role: schemas.Ptr(role)}
	switch content := cm.Content; {
	case content == nil:
	case content.ContentStr != nil:
		item.Content = &schemas.ResponsesMessageContent{ContentStr: content.ContentStr}
	default:
		item.Content = &schemas.ResponsesMessageContent{ContentBlocks: responsesInputBlocks(content.ContentBlocks)}
	}
	return item
}

// responsesInputBlocks converts the parts of an input message or of a tool's output.
func responsesInputBlocks(blocks []schemas.ChatContentBlock) []schemas.ResponsesMessageContentBlock {
	converted := make([]schemas.ResponsesMessageContentBlock, 0, len(blocks))
	for _, block := range blocks {
		part := schemas.ResponsesMessageContentBlock{
			Text:                  block.Text,
			CacheControl:          block.CacheControl,
			Citations:             block.Citations,
			PromptCacheBreakpoint: block.PromptCacheBreakpoint,
			GuardContent:          block.GuardContent,
		}
		switch block.Type {
		case schemas.ChatContentBlockTypeText:
			part.Type = schemas.ResponsesInputMessageContentBlockTypeText
		case schemas.ChatContentBlockTypeImage:
			part.Type = schemas.ResponsesInputMessageContentBlockTypeImage
			if image := block.ImageURLStruct; image != nil {
				part.FileID = image.FileID
				part.ResponsesInputMessageContentBlockImage = &schemas.ResponsesInputMessageContentBlockImage{Detail: image.Detail}
				if image.URL != "" {
					part.ResponsesInputMessageContentBlockImage.ImageURL = schemas.Ptr(image.URL)
				}
			}
		case schemas.ChatContentBlockTypeFile:
			part.Type = schemas.ResponsesInputMessageContentBlockTypeFile
			if file := block.File; file != nil {
				part.FileID = file.FileID
				part.ResponsesInputMessageContentBlockFile = &schemas.ResponsesInputMessageContentBlockFile{
					FileData: file.FileData, FileURL: file.FileURL, Filename: file.Filename, FileType: file.FileType,
				}
			}
		case schemas.ChatContentBlockTypeInputAudio:
			part.Type = schemas.ResponsesInputMessageContentBlockTypeAudio
			if audio := block.InputAudio; audio != nil {
				part.AudioURL = schemas.Ptr("data:" + audioMediaType(audio.Format) + ";base64," + audio.Data)
			}
		default:
			continue
		}
		converted = append(converted, part)
	}
	return converted
}

// audioMediaType names the media type of a Chat audio part's format, such as wav.
func audioMediaType(format *string) string {
	if format == nil || *format == "" {
		return ""
	}
	name := strings.ToLower(*format)
	if name == "mp3" {
		name = "mpeg"
	}
	return "audio/" + name
}

// responsesToolOutput converts a tool's output. Responses requires the output, so a message without
// content outputs empty text.
func responsesToolOutput(cm *schemas.ChatMessage) schemas.ResponsesMessage {
	tool := &schemas.ResponsesToolMessage{Output: &schemas.ResponsesToolMessageOutputStruct{}}
	item := schemas.ResponsesMessage{Type: schemas.Ptr(schemas.ResponsesMessageTypeFunctionCallOutput), ResponsesToolMessage: tool}
	switch content := cm.Content; {
	case content != nil && content.ContentStr != nil:
		tool.Output.ResponsesToolCallOutputStr = content.ContentStr
	case content != nil && len(content.ContentBlocks) > 0:
		tool.Output.ResponsesFunctionToolCallOutputBlocks = responsesInputBlocks(content.ContentBlocks)
	default:
		tool.Output.ResponsesToolCallOutputStr = schemas.Ptr("")
	}
	if message := cm.ChatToolMessage; message != nil {
		tool.CallID = message.ToolCallID
		if message.IsError != nil && *message.IsError {
			item.Status = schemas.Ptr(schemas.ResponsesResponseStatusIncomplete)
		}
	}
	return item
}

// responsesAssistantItems converts an assistant message. An assistant message without content
// still takes its turn, as a message with empty text.
func responsesAssistantItems(cm *schemas.ChatMessage) []schemas.ResponsesMessage {
	assistant := cm.ChatAssistantMessage
	if assistant == nil {
		assistant = &schemas.ChatAssistantMessage{}
	}
	items := responsesReasoningItems(assistant)
	if parts := responsesAssistantParts(cm.Content, assistant); len(parts) > 0 {
		items = append(items, schemas.ResponsesMessage{
			Type:    schemas.Ptr(schemas.ResponsesMessageTypeMessage),
			Role:    schemas.Ptr(schemas.ResponsesInputMessageRoleAssistant),
			Content: &schemas.ResponsesMessageContent{ContentBlocks: parts},
		})
	}
	for _, call := range assistant.ToolCalls {
		item := schemas.ResponsesMessage{
			Type:         schemas.Ptr(schemas.ResponsesMessageTypeFunctionCall),
			CacheControl: call.CacheControl,
			ResponsesToolMessage: &schemas.ResponsesToolMessage{
				CallID: call.ID, Name: call.Function.Name, Arguments: schemas.Ptr(call.Function.Arguments),
			},
		}
		if custom := call.Custom; custom != nil {
			item.Type = schemas.Ptr(schemas.ResponsesMessageTypeCustomToolCall)
			item.ResponsesToolMessage = &schemas.ResponsesToolMessage{
				CallID: call.ID, Name: custom.Name, ResponsesCustomToolCall: &schemas.ResponsesCustomToolCall{Input: custom.Input},
			}
		}
		items = append(items, item)
	}
	if len(items) == 0 {
		items = append(items, schemas.ResponsesMessage{
			Type:    schemas.Ptr(schemas.ResponsesMessageTypeMessage),
			Role:    schemas.Ptr(schemas.ResponsesInputMessageRoleAssistant),
			Content: &schemas.ResponsesMessageContent{ContentStr: schemas.Ptr("")},
		})
	}
	return items
}

// responsesReasoningItems converts an assistant message's reasoning. Its details give one item for
// each run of details that one item holds, as OpenAI pairs encrypted reasoning with the ID of its
// item: a detail with another ID than its item's starts the next item, as does any detail after
// encrypted content, which ends its item, and an item without an ID takes the first that its details
// name. The reasoning field repeats the visible text of the details, and without details it is
// plain reasoning text.
func responsesReasoningItems(assistant *schemas.ChatAssistantMessage) []schemas.ResponsesMessage {
	newItem := func() schemas.ResponsesMessage {
		return schemas.ResponsesMessage{
			Type:               schemas.Ptr(schemas.ResponsesMessageTypeReasoning),
			ResponsesReasoning: &schemas.ResponsesReasoning{Summary: []schemas.ResponsesReasoningSummary{}},
		}
	}
	if len(assistant.ReasoningDetails) == 0 {
		if assistant.Reasoning == nil || *assistant.Reasoning == "" {
			return nil
		}
		item := newItem()
		item.Content = &schemas.ResponsesMessageContent{ContentBlocks: []schemas.ResponsesMessageContentBlock{{
			Type: schemas.ResponsesOutputMessageContentTypeReasoning, Text: assistant.Reasoning,
		}}}
		return []schemas.ResponsesMessage{item}
	}
	var items []schemas.ResponsesMessage
	for _, detail := range assistant.ReasoningDetails {
		named := detail.ID != nil && *detail.ID != ""
		last := len(items) - 1
		if last < 0 || items[last].ResponsesReasoning.EncryptedContent != nil ||
			(named && items[last].ID != nil && *items[last].ID != *detail.ID) {
			items = append(items, newItem())
			last++
		}
		item := &items[last]
		if named && item.ID == nil {
			item.ID = detail.ID
		}
		switch detail.Type {
		case schemas.BifrostReasoningDetailsTypeText:
			if item.Content == nil {
				item.Content = &schemas.ResponsesMessageContent{}
			}
			item.Content.ContentBlocks = append(item.Content.ContentBlocks, schemas.ResponsesMessageContentBlock{
				Type: schemas.ResponsesOutputMessageContentTypeReasoning, Text: detail.Text,
			})
		case schemas.BifrostReasoningDetailsTypeSummary:
			if detail.Summary != nil {
				item.ResponsesReasoning.Summary = append(item.ResponsesReasoning.Summary, schemas.ResponsesReasoningSummary{
					Type: schemas.ResponsesReasoningContentBlockTypeSummaryText, Text: *detail.Summary,
				})
			}
		case schemas.BifrostReasoningDetailsTypeEncrypted:
			item.ResponsesReasoning.EncryptedContent = detail.Data
		}
	}
	return items
}

// responsesAssistantParts converts an assistant message's text and refusal to the parts of a
// message, leaving out text that is an empty string, which clients send with tool calls.
func responsesAssistantParts(content *schemas.ChatMessageContent, assistant *schemas.ChatAssistantMessage) []schemas.ResponsesMessageContentBlock {
	var parts []schemas.ResponsesMessageContentBlock
	if content != nil {
		if content.ContentStr != nil && *content.ContentStr != "" {
			parts = append(parts, outputTextPart(schemas.ChatContentBlock{Text: content.ContentStr}))
		}
		for _, block := range content.ContentBlocks {
			switch block.Type {
			case schemas.ChatContentBlockTypeText:
				parts = append(parts, outputTextPart(block))
			case schemas.ChatContentBlockTypeRefusal:
				if block.Refusal != nil {
					parts = append(parts, refusalPart(*block.Refusal))
				}
			}
		}
	}
	if assistant.Refusal != nil {
		parts = append(parts, refusalPart(*assistant.Refusal))
	}
	if len(assistant.Annotations) == 0 {
		return parts
	}
	placed, _ := placeCitations(assistantTexts(content), assistant.Annotations)
	text := 0
	for i := range parts {
		if parts[i].Type == schemas.ResponsesOutputMessageContentTypeText {
			parts[i].ResponsesOutputMessageContentText.Annotations = placed[text]
			text++
		}
	}
	return parts
}

func outputTextPart(block schemas.ChatContentBlock) schemas.ResponsesMessageContentBlock {
	return schemas.ResponsesMessageContentBlock{
		Type:                  schemas.ResponsesOutputMessageContentTypeText,
		Text:                  block.Text,
		CacheControl:          block.CacheControl,
		Citations:             block.Citations,
		PromptCacheBreakpoint: block.PromptCacheBreakpoint,
		GuardContent:          block.GuardContent,
		ResponsesOutputMessageContentText: &schemas.ResponsesOutputMessageContentText{
			Annotations: []schemas.ResponsesOutputMessageContentTextAnnotation{},
			LogProbs:    []schemas.ResponsesOutputMessageContentTextLogProb{},
		},
	}
}

func refusalPart(refusal string) schemas.ResponsesMessageContentBlock {
	return schemas.ResponsesMessageContentBlock{
		Type:                                 schemas.ResponsesOutputMessageContentTypeRefusal,
		ResponsesOutputMessageContentRefusal: &schemas.ResponsesOutputMessageContentRefusal{Refusal: refusal},
	}
}

// assistantTexts are the texts of an assistant message's text parts, as responsesAssistantParts
// makes them.
func assistantTexts(content *schemas.ChatMessageContent) []string {
	var texts []string
	if content == nil {
		return nil
	}
	if content.ContentStr != nil && *content.ContentStr != "" {
		texts = append(texts, *content.ContentStr)
	}
	for _, block := range content.ContentBlocks {
		if block.Type == schemas.ChatContentBlockTypeText {
			text := ""
			if block.Text != nil {
				text = *block.Text
			}
			texts = append(texts, text)
		}
	}
	return texts
}

// placeCitations places a message's citations on its text parts, whose texts are texts. A citation
// indexes the message's whole text in runes. With one part, every citation goes to it. With several,
// each goes to the part that holds it, with its indexes counted from that part's start. misplaced is
// the first citation that no single part holds, or -1.
func placeCitations(texts []string, annotations []schemas.ChatAssistantMessageAnnotation) (placed [][]schemas.ResponsesOutputMessageContentTextAnnotation, misplaced int) {
	placed = make([][]schemas.ResponsesOutputMessageContentTextAnnotation, len(texts))
	if len(texts) == 1 {
		placed[0] = responsesAnnotations(annotations)
		return placed, -1
	}
	starts := make([]int, len(texts)+1)
	for i, text := range texts {
		starts[i+1] = starts[i] + utf8.RuneCountInString(text)
	}
	for k, annotation := range annotations {
		citation := annotation.URLCitation
		part := -1
		for i := range texts {
			if citation.StartIndex >= starts[i] && citation.EndIndex <= starts[i+1] {
				part = i
				break
			}
		}
		if part < 0 {
			return nil, k
		}
		annotation.URLCitation.StartIndex -= starts[part]
		annotation.URLCitation.EndIndex -= starts[part]
		placed[part] = append(placed[part], responsesAnnotations([]schemas.ChatAssistantMessageAnnotation{annotation})...)
	}
	for i := range placed {
		if placed[i] == nil {
			placed[i] = []schemas.ResponsesOutputMessageContentTextAnnotation{}
		}
	}
	return placed, -1
}

// ChatReply converts a Responses reply to Chat Completions. Its one choice holds the reply's
// reasoning, the text and the refusal of its messages, each joined in order, and a tool call for each
// function or custom tool call. The text takes the citations of its parts, with their indexes counted
// from the start of the whole text, and the log probabilities of its tokens. The IDs, statuses and
// phases of items stay out, as do items of other kinds, which a converted request never asks for.
func ChatReply(r *schemas.BifrostResponsesResponse) *schemas.BifrostChatResponse {
	if r == nil {
		return nil
	}
	chat := &schemas.BifrostChatResponse{
		Created:       r.CreatedAt,
		Object:        "chat.completion",
		Model:         r.Model,
		ServiceTier:   r.ServiceTier,
		Speed:         r.Speed,
		InferenceGeo:  r.InferenceGeo,
		Citations:     r.Citations,
		SearchResults: r.SearchResults,
		Videos:        r.Videos,
		ExtraFields:   r.ExtraFields,
	}
	if r.ID != nil {
		chat.ID = *r.ID
	}
	chat.ExtraFields.RequestType = schemas.ChatCompletionRequest
	if r.Usage != nil {
		chat.Usage = chatUsage(r.Usage)
	}
	var reply chatReplyParts
	for i := range r.Output {
		reply.add(&r.Output[i])
	}
	choice := schemas.BifrostResponseChoice{
		FinishReason:                chatFinishReason(r.Status, r.IncompleteDetails, len(reply.calls) > 0),
		ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{Message: reply.message()},
	}
	if len(reply.tokens) > 0 {
		choice.LogProbs = &schemas.BifrostLogProbs{Content: reply.tokens}
	}
	chat.Choices = []schemas.BifrostResponseChoice{choice}
	return chat
}

// chatReplyParts collects the items of a Responses reply into a Chat Completions message.
type chatReplyParts struct {
	text        strings.Builder
	textRunes   int
	texted      bool
	refusal     strings.Builder
	refused     bool
	annotations []schemas.ChatAssistantMessageAnnotation
	tokens      []schemas.ContentLogProb
	reasoning   strings.Builder
	details     []schemas.ChatReasoningDetails
	calls       []schemas.ChatAssistantMessageToolCall
}

func (c *chatReplyParts) add(item *schemas.ResponsesMessage) {
	switch responsesItemType(item) {
	case schemas.ResponsesMessageTypeMessage, schemas.ResponsesMessageTypeRefusal:
		if item.Content == nil {
			return
		}
		refusal := responsesItemType(item) == schemas.ResponsesMessageTypeRefusal
		if text := item.Content.ContentStr; text != nil {
			if refusal {
				c.refusal.WriteString(*text)
				c.refused = true
			} else {
				c.addText(*text, nil, nil)
			}
		}
		for _, block := range item.Content.ContentBlocks {
			switch block.Type {
			case schemas.ResponsesOutputMessageContentTypeText:
				text := ""
				if block.Text != nil {
					text = *block.Text
				}
				var annotations []schemas.ResponsesOutputMessageContentTextAnnotation
				var logProbs []schemas.ResponsesOutputMessageContentTextLogProb
				if output := block.ResponsesOutputMessageContentText; output != nil {
					annotations, logProbs = output.Annotations, output.LogProbs
				}
				c.addText(text, annotations, logProbs)
			case schemas.ResponsesOutputMessageContentTypeRefusal:
				if block.ResponsesOutputMessageContentRefusal != nil {
					c.refusal.WriteString(block.ResponsesOutputMessageContentRefusal.Refusal)
					c.refused = true
				}
			}
		}
	case schemas.ResponsesMessageTypeReasoning:
		c.details, _ = appendChatReasoning(&c.reasoning, c.details, item)
		if item.ResponsesReasoning != nil {
			for _, summary := range item.ResponsesReasoning.Summary {
				c.addSummary(summary.Text)
			}
		}
	case schemas.ResponsesMessageTypeFunctionCall:
		if call := item.ResponsesToolMessage; call != nil {
			arguments := ""
			if call.Arguments != nil {
				arguments = *call.Arguments
			}
			c.calls = append(c.calls, schemas.ChatAssistantMessageToolCall{
				Type:     schemas.Ptr(string(schemas.ChatToolTypeFunction)),
				ID:       call.CallID,
				Function: schemas.ChatAssistantMessageToolCallFunction{Name: call.Name, Arguments: arguments},
			})
		}
	case schemas.ResponsesMessageTypeCustomToolCall:
		if call := item.ResponsesToolMessage; call != nil {
			custom := &schemas.ChatAssistantMessageToolCallCustom{Name: call.Name}
			if call.ResponsesCustomToolCall != nil {
				custom.Input = call.ResponsesCustomToolCall.Input
			}
			c.calls = append(c.calls, schemas.ChatAssistantMessageToolCall{Type: schemas.Ptr(string(schemas.ChatToolTypeCustom)), ID: call.CallID, Custom: custom})
		}
	}
}

// summarySeparator comes before each summary part in a reply's reasoning text, after the reasoning
// before it. A summary is the reasoning that a reply shows, and Chat Completions clients show the
// reasoning text, so the text holds each part, which stays whole in its reasoning detail.
const summarySeparator = "\n\n"

// addSummary adds a summary part to the reasoning text.
func (c *chatReplyParts) addSummary(text string) {
	if text == "" {
		return
	}
	if c.reasoning.Len() > 0 {
		c.reasoning.WriteString(summarySeparator)
	}
	c.reasoning.WriteString(text)
}

// addText adds a text part with its citations, which only URL citations are in Chat Completions,
// and the log probabilities of its tokens.
func (c *chatReplyParts) addText(text string, annotations []schemas.ResponsesOutputMessageContentTextAnnotation, logProbs []schemas.ResponsesOutputMessageContentTextLogProb) {
	c.texted = true
	for _, annotation := range annotations {
		if annotation.Type == "url_citation" {
			c.annotations = append(c.annotations, chatAnnotation(annotation, c.textRunes))
		}
	}
	c.tokens = append(c.tokens, chatLogProbs(logProbs)...)
	c.text.WriteString(text)
	c.textRunes += utf8.RuneCountInString(text)
}

// message is the reply's assistant message. Chat Completions gives no content with only a refusal or
// tool calls, and empty text for a reply without output.
func (c *chatReplyParts) message() *schemas.ChatMessage {
	assistant := &schemas.ChatAssistantMessage{Annotations: c.annotations, ReasoningDetails: c.details, ToolCalls: c.calls}
	if c.reasoning.Len() > 0 {
		assistant.Reasoning = schemas.Ptr(c.reasoning.String())
	}
	if c.refused {
		assistant.Refusal = schemas.Ptr(c.refusal.String())
	}
	message := &schemas.ChatMessage{Role: schemas.ChatMessageRoleAssistant, ChatAssistantMessage: assistant}
	if c.texted || (!c.refused && len(c.calls) == 0) {
		message.Content = &schemas.ChatMessageContent{ContentStr: schemas.Ptr(c.text.String())}
	}
	return message
}

// chatAnnotation converts a URL citation of a text that starts offset runes into the message's text.
func chatAnnotation(annotation schemas.ResponsesOutputMessageContentTextAnnotation, offset int) schemas.ChatAssistantMessageAnnotation {
	citation := schemas.ChatAssistantMessageAnnotationCitation{URL: annotation.URL, Text: annotation.Text}
	if annotation.StartIndex != nil {
		citation.StartIndex = *annotation.StartIndex + offset
	}
	if annotation.EndIndex != nil {
		citation.EndIndex = *annotation.EndIndex + offset
	}
	if annotation.Title != nil {
		citation.Title = *annotation.Title
	}
	return schemas.ChatAssistantMessageAnnotation{Type: annotation.Type, URLCitation: citation}
}

func chatLogProbs(logProbs []schemas.ResponsesOutputMessageContentTextLogProb) []schemas.ContentLogProb {
	converted := make([]schemas.ContentLogProb, 0, len(logProbs))
	for _, token := range logProbs {
		converted = append(converted, schemas.ContentLogProb{Bytes: token.Bytes, LogProb: token.LogProb, Token: token.Token, TopLogProbs: token.TopLogProbs})
	}
	return converted
}

// chatFinishReason is the finish reason of a reply: tool_calls for a completed reply that calls
// tools, as Chat Completions name it, and stop for any other completed reply. A reply that a content
// filter cut short ends for that, and one cut short for any other reason ends for length. It is nil
// for a reply that did not end, or that failed.
func chatFinishReason(status *string, incomplete *schemas.ResponsesResponseIncompleteDetails, calls bool) *string {
	switch {
	case status == nil:
		return nil
	case *status == schemas.ResponsesResponseStatusCompleted && calls:
		return schemas.Ptr(string(schemas.BifrostFinishReasonToolCalls))
	case *status == schemas.ResponsesResponseStatusCompleted:
		return schemas.Ptr(string(schemas.BifrostFinishReasonStop))
	case *status != schemas.ResponsesResponseStatusIncomplete:
		return nil
	case incomplete != nil && incomplete.Reason == schemas.ResponsesResponseIncompleteReasonContentFilter:
		return schemas.Ptr("content_filter")
	}
	return schemas.Ptr(string(schemas.BifrostFinishReasonLength))
}

// chatUsage converts a reply's usage. OpenAI's Responses list the use of each hosted tool in every
// reply, and a converted request never asks for one.
func chatUsage(usage *schemas.ResponsesResponseUsage) *schemas.BifrostLLMUsage {
	chat := usage.ToBifrostLLMUsage()
	chat.ToolUsage = nil
	return chat
}

// ChatStream converts the events of a Responses stream into Chat Completions chunks, one for each
// event. An event that adds nothing that a chunk carries, such as one that opens a part, gives a
// chunk with an empty delta. The chunks carry the reply that ChatReply gives: the role in the first,
// then reasoning, text and refusals as they come, a tool call for each function or custom tool call,
// numbered in order, and the finish reason and the usage in the chunk of the event that ends the
// response. A done event sends what the deltas before it left out, for providers that send a value
// whole. The zero value is ready for a new stream.
type ChatStream struct {
	id           string
	model        string
	created      int
	serviceTier  *schemas.BifrostServiceTier
	speed        *string
	inferenceGeo *string
	started      bool
	// parts holds what each part of the output has sent.
	parts map[streamPartKey]*streamPart
	// calls are the tool call indexes of the function and custom tool calls, by output index.
	calls map[int]uint16
	// details counts the reasoning details that the stream has numbered, and encrypted marks the
	// reasoning items whose encrypted content it sent. reasoned reports reasoning text sent.
	details   int
	encrypted map[int]bool
	reasoned  bool
	// textRunes counts the runes of the text sent, from which citations count their indexes.
	textRunes int
	// outputs and items are the output indexes and the IDs that an event of the output named, and
	// unplaced reports one that named no index.
	outputs  map[int]bool
	items    map[string]bool
	unplaced bool
}

// streamPartKind is the kind of a part of a stream's output.
type streamPartKind uint8

const (
	streamText streamPartKind = iota
	streamRefusal
	streamReasoning
	streamSummary
	streamArguments
	streamCustomInput
)

// streamPartKey names a part by its item's output index, its kind and its index among the item's
// content or summary parts.
type streamPartKey struct {
	output int
	kind   streamPartKind
	index  int
}

// streamPart is what a part has sent: its value, the citations and log probabilities of a text and
// where the text starts in the message's text, and the reasoning detail of a reasoning text or a
// summary.
type streamPart struct {
	value       strings.Builder
	annotations int
	logProbs    int
	start       int
	detail      int
}

// Chunk returns the Chat Completions chunk of a Responses event.
func (s *ChatStream) Chunk(event *schemas.BifrostResponsesStreamResponse) *schemas.BifrostChatResponse {
	if event == nil {
		return nil
	}
	if s.parts == nil {
		s.parts = make(map[streamPartKey]*streamPart)
		s.calls = make(map[int]uint16)
		s.encrypted = make(map[int]bool)
		s.outputs = make(map[int]bool)
		s.items = make(map[string]bool)
	}
	if event.Response != nil {
		s.identify(event.Response)
	}
	delta := &schemas.ChatStreamResponseChoiceDelta{}
	choice := schemas.BifrostResponseChoice{ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: delta}}
	if !s.started {
		s.started = true
		delta.Role = schemas.Ptr(string(schemas.ChatMessageRoleAssistant))
	}
	output := 0
	if event.OutputIndex != nil {
		output = *event.OutputIndex
	}
	content := 0
	if event.ContentIndex != nil {
		content = *event.ContentIndex
	}
	summary := 0
	if event.SummaryIndex != nil {
		summary = *event.SummaryIndex
	}
	text := func(value *string) string {
		if value == nil {
			return ""
		}
		return *value
	}
	if event.Item != nil || event.Part != nil || event.Delta != nil {
		s.outputs[output] = true
		s.unplaced = s.unplaced || event.OutputIndex == nil
		s.items[text(event.ItemID)] = true
		if event.Item != nil {
			s.items[text(event.Item.ID)] = true
		}
	}
	switch event.Type {
	case schemas.ResponsesStreamResponseTypeOutputItemAdded, schemas.ResponsesStreamResponseTypeOutputItemDone:
		if event.Item != nil {
			s.item(output, event.Item, event.Type == schemas.ResponsesStreamResponseTypeOutputItemDone, delta, &choice)
		}
	case schemas.ResponsesStreamResponseTypeContentPartAdded, schemas.ResponsesStreamResponseTypeContentPartDone:
		if event.Part != nil {
			s.part(output, content, event.Part, event.ItemID, delta, &choice)
		}
	case schemas.ResponsesStreamResponseTypeOutputTextDelta:
		s.send(streamPartKey{output, streamText, content}, text(event.Delta), nil, delta)
		s.sendLogProbs(streamPartKey{output, streamText, content}, event.LogProbs, false, &choice)
	case schemas.ResponsesStreamResponseTypeOutputTextDone:
		s.sendRest(streamPartKey{output, streamText, content}, text(event.Text), nil, delta)
		s.sendLogProbs(streamPartKey{output, streamText, content}, event.LogProbs, true, &choice)
	case schemas.ResponsesStreamResponseTypeOutputTextAnnotationAdded:
		if event.Annotation != nil {
			index := -1
			if event.AnnotationIndex != nil {
				index = *event.AnnotationIndex
			}
			s.sendAnnotation(streamPartKey{output, streamText, content}, index, *event.Annotation, delta)
		}
	case schemas.ResponsesStreamResponseTypeRefusalDelta:
		s.send(streamPartKey{output, streamRefusal, content}, text(event.Delta), nil, delta)
	case schemas.ResponsesStreamResponseTypeRefusalDone:
		s.sendRest(streamPartKey{output, streamRefusal, content}, text(event.Refusal), nil, delta)
	case schemas.ResponsesStreamResponseTypeReasoningTextDelta:
		s.send(streamPartKey{output, streamReasoning, content}, text(event.Delta), event.ItemID, delta)
	case schemas.ResponsesStreamResponseTypeReasoningTextDone:
		s.sendRest(streamPartKey{output, streamReasoning, content}, text(event.Text), event.ItemID, delta)
	case schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta:
		s.send(streamPartKey{output, streamSummary, summary}, text(event.Delta), event.ItemID, delta)
	case schemas.ResponsesStreamResponseTypeReasoningSummaryTextDone:
		s.sendRest(streamPartKey{output, streamSummary, summary}, text(event.Text), event.ItemID, delta)
	case schemas.ResponsesStreamResponseTypeReasoningSummaryPartAdded, schemas.ResponsesStreamResponseTypeReasoningSummaryPartDone:
		if event.Part != nil {
			s.sendRest(streamPartKey{output, streamSummary, summary}, text(event.Part.Text), event.ItemID, delta)
		}
	case schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta:
		s.sendCallInput(output, streamArguments, text(event.Delta), false, delta)
	case schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDone:
		s.sendCallInput(output, streamArguments, text(event.Arguments), true, delta)
	case schemas.ResponsesStreamResponseTypeCustomToolCallInputDelta:
		s.sendCallInput(output, streamCustomInput, text(event.Delta), false, delta)
	case schemas.ResponsesStreamResponseTypeCustomToolCallInputDone:
		s.sendCallInput(output, streamCustomInput, text(event.Input), true, delta)
	case schemas.ResponsesStreamResponseTypeCompleted, schemas.ResponsesStreamResponseTypeIncomplete:
		status := schemas.ResponsesResponseStatusCompleted
		if event.Type == schemas.ResponsesStreamResponseTypeIncomplete {
			status = schemas.ResponsesResponseStatusIncomplete
		}
		var incomplete *schemas.ResponsesResponseIncompleteDetails
		if event.Response != nil {
			incomplete = event.Response.IncompleteDetails
			s.sendUnshown(event.Response.Output, delta, &choice)
		}
		choice.FinishReason = chatFinishReason(&status, incomplete, len(s.calls) > 0)
	}
	chunk := &schemas.BifrostChatResponse{
		ID:            s.id,
		Created:       s.created,
		Model:         s.model,
		Object:        "chat.completion.chunk",
		ServiceTier:   s.serviceTier,
		Speed:         s.speed,
		InferenceGeo:  s.inferenceGeo,
		Choices:       []schemas.BifrostResponseChoice{choice},
		ExtraFields:   event.ExtraFields,
		SearchResults: event.SearchResults,
		Videos:        event.Videos,
		Citations:     event.Citations,
	}
	chunk.ExtraFields.RequestType = schemas.ChatCompletionStreamRequest
	if choice.FinishReason != nil && event.Response != nil && event.Response.Usage != nil {
		chunk.Usage = chatUsage(event.Response.Usage)
	}
	return chunk
}

// sendUnshown sends the items of the whole reply that no earlier event showed: Meta's Muse models
// state a refusal in the last event alone. An item whose place or ID an event named stays out, and
// so does every item once an event named no place, so that nothing reaches the client twice.
func (s *ChatStream) sendUnshown(output []schemas.ResponsesMessage, delta *schemas.ChatStreamResponseChoiceDelta, choice *schemas.BifrostResponseChoice) {
	if s.unplaced {
		return
	}
	for index := range output {
		item := &output[index]
		if s.outputs[index] || item.ID != nil && *item.ID != "" && s.items[*item.ID] {
			continue
		}
		s.item(index, item, true, delta, choice)
	}
}

// identify takes the stream's identity from a response that an event describes, which the events
// of its output lack.
func (s *ChatStream) identify(response *schemas.BifrostResponsesResponse) {
	if response.ID != nil && *response.ID != "" {
		s.id = *response.ID
	}
	if response.Model != "" {
		s.model = response.Model
	}
	if response.CreatedAt != 0 {
		s.created = response.CreatedAt
	}
	if response.ServiceTier != nil {
		s.serviceTier = response.ServiceTier
	}
	if response.Speed != nil {
		s.speed = response.Speed
	}
	if response.InferenceGeo != nil {
		s.inferenceGeo = response.InferenceGeo
	}
}

// record returns what a part has sent, starting its record at its first event.
func (s *ChatStream) record(key streamPartKey) *streamPart {
	part, ok := s.parts[key]
	if !ok {
		part = &streamPart{start: s.textRunes}
		if key.kind == streamReasoning || key.kind == streamSummary {
			part.detail = s.details
			s.details++
		}
		s.parts[key] = part
	}
	return part
}

// send adds text to a part and to the delta: a text to the content, a refusal to the refusal, and
// a reasoning text and a summary to the reasoning, as ChatReply joins them, and to its
// reasoning detail. id names the reasoning item.
func (s *ChatStream) send(key streamPartKey, text string, id *string, delta *schemas.ChatStreamResponseChoiceDelta) {
	if text == "" {
		return
	}
	part := s.record(key)
	opens := part.value.Len() == 0
	part.value.WriteString(text)
	join := func(field **string, text string) {
		if *field == nil {
			*field = schemas.Ptr(text)
			return
		}
		*field = schemas.Ptr(**field + text)
	}
	switch key.kind {
	case streamText:
		join(&delta.Content, text)
		s.textRunes += utf8.RuneCountInString(text)
	case streamRefusal:
		join(&delta.Refusal, text)
	case streamReasoning:
		join(&delta.Reasoning, text)
		s.reasoned = true
		delta.ReasoningDetails = append(delta.ReasoningDetails, schemas.ChatReasoningDetails{
			ID: id, Index: part.detail, Type: schemas.BifrostReasoningDetailsTypeText, Text: schemas.Ptr(text),
		})
	case streamSummary:
		if opens && s.reasoned {
			join(&delta.Reasoning, summarySeparator)
		}
		join(&delta.Reasoning, text)
		s.reasoned = true
		delta.ReasoningDetails = append(delta.ReasoningDetails, schemas.ChatReasoningDetails{
			ID: id, Index: part.detail, Type: schemas.BifrostReasoningDetailsTypeSummary, Summary: schemas.Ptr(text),
		})
	}
}

// sendRest sends what a part's whole value adds to what the part has sent.
func (s *ChatStream) sendRest(key streamPartKey, value string, id *string, delta *schemas.ChatStreamResponseChoiceDelta) {
	if rest, ok := strings.CutPrefix(value, s.record(key).value.String()); ok {
		s.send(key, rest, id, delta)
	}
}

// sendLogProbs sends the log probabilities of a text's tokens: those of a delta, or those of the
// whole text that its deltas left out.
func (s *ChatStream) sendLogProbs(key streamPartKey, logProbs []schemas.ResponsesOutputMessageContentTextLogProb, whole bool, choice *schemas.BifrostResponseChoice) {
	part := s.record(key)
	if whole {
		if len(logProbs) <= part.logProbs {
			return
		}
		logProbs = logProbs[part.logProbs:]
	}
	if len(logProbs) == 0 {
		return
	}
	part.logProbs += len(logProbs)
	if choice.LogProbs == nil {
		choice.LogProbs = &schemas.BifrostLogProbs{}
	}
	choice.LogProbs.Content = append(choice.LogProbs.Content, chatLogProbs(logProbs)...)
}

// sendAnnotation sends a text's citation at index among the text's citations, or the next one for
// a negative index, unless the stream sent it. Only URL citations are in Chat Completions.
func (s *ChatStream) sendAnnotation(key streamPartKey, index int, annotation schemas.ResponsesOutputMessageContentTextAnnotation, delta *schemas.ChatStreamResponseChoiceDelta) {
	part := s.record(key)
	if index < 0 {
		index = part.annotations
	}
	if index < part.annotations {
		return
	}
	part.annotations = index + 1
	if annotation.Type == "url_citation" {
		delta.Annotations = append(delta.Annotations, chatAnnotation(annotation, part.start))
	}
}

// sendCallInput sends what a tool call takes, a function call's arguments or a custom tool call's
// input, which kind names: a delta, or what the whole value adds to what the call has sent.
func (s *ChatStream) sendCallInput(output int, kind streamPartKind, value string, whole bool, delta *schemas.ChatStreamResponseChoiceDelta) {
	part := s.record(streamPartKey{output, kind, 0})
	if whole {
		rest, ok := strings.CutPrefix(value, part.value.String())
		if !ok {
			return
		}
		value = rest
	}
	if value == "" {
		return
	}
	part.value.WriteString(value)
	index, started := s.calls[output]
	if !started {
		index = uint16(len(s.calls))
		s.calls[output] = index
	}
	for i := range delta.ToolCalls {
		if call := &delta.ToolCalls[i]; call.Index == index {
			appendCallInput(call, kind, value)
			return
		}
	}
	call := schemas.ChatAssistantMessageToolCall{Index: index}
	appendCallInput(&call, kind, value)
	delta.ToolCalls = append(delta.ToolCalls, call)
}

// appendCallInput adds to a function call's arguments, or to a custom tool call's input.
func appendCallInput(call *schemas.ChatAssistantMessageToolCall, kind streamPartKind, value string) {
	if kind != streamCustomInput {
		call.Function.Arguments += value
		return
	}
	if call.Custom == nil {
		call.Custom = &schemas.ChatAssistantMessageToolCallCustom{}
	}
	call.Custom.Input += value
}

// item handles an item's added or done event: a function or custom tool call's first event starts
// its tool call, and each event sends what the item holds that its deltas left out, with the
// encrypted content of reasoning when the item is done.
func (s *ChatStream) item(output int, item *schemas.ResponsesMessage, done bool, delta *schemas.ChatStreamResponseChoiceDelta, choice *schemas.BifrostResponseChoice) {
	switch responsesItemType(item) {
	case schemas.ResponsesMessageTypeFunctionCall:
		call := item.ResponsesToolMessage
		if call == nil {
			return
		}
		if _, started := s.calls[output]; !started {
			index := uint16(len(s.calls))
			s.calls[output] = index
			delta.ToolCalls = append(delta.ToolCalls, schemas.ChatAssistantMessageToolCall{
				Index: index, Type: schemas.Ptr(string(schemas.ChatToolTypeFunction)), ID: call.CallID,
				Function: schemas.ChatAssistantMessageToolCallFunction{Name: call.Name},
			})
		}
		if call.Arguments != nil {
			s.sendCallInput(output, streamArguments, *call.Arguments, true, delta)
		}
	case schemas.ResponsesMessageTypeCustomToolCall:
		call := item.ResponsesToolMessage
		if call == nil {
			return
		}
		if _, started := s.calls[output]; !started {
			index := uint16(len(s.calls))
			s.calls[output] = index
			delta.ToolCalls = append(delta.ToolCalls, schemas.ChatAssistantMessageToolCall{
				Index: index, Type: schemas.Ptr(string(schemas.ChatToolTypeCustom)), ID: call.CallID,
				Custom: &schemas.ChatAssistantMessageToolCallCustom{Name: call.Name},
			})
		}
		if call.ResponsesCustomToolCall != nil {
			s.sendCallInput(output, streamCustomInput, call.ResponsesCustomToolCall.Input, true, delta)
		}
	case schemas.ResponsesMessageTypeMessage:
		if item.Content == nil {
			return
		}
		for j := range item.Content.ContentBlocks {
			s.part(output, j, &item.Content.ContentBlocks[j], item.ID, delta, choice)
		}
	case schemas.ResponsesMessageTypeReasoning:
		if item.Content != nil {
			for j := range item.Content.ContentBlocks {
				s.part(output, j, &item.Content.ContentBlocks[j], item.ID, delta, choice)
			}
		}
		reasoning := item.ResponsesReasoning
		if reasoning == nil {
			return
		}
		for j, summary := range reasoning.Summary {
			s.sendRest(streamPartKey{output, streamSummary, j}, summary.Text, item.ID, delta)
		}
		if done && reasoning.EncryptedContent != nil && !s.encrypted[output] {
			s.encrypted[output] = true
			delta.ReasoningDetails = append(delta.ReasoningDetails, schemas.ChatReasoningDetails{
				ID: item.ID, Index: s.details, Type: schemas.BifrostReasoningDetailsTypeEncrypted, Data: reasoning.EncryptedContent,
			})
			s.details++
		}
	}
}

// part sends what a content part holds that its deltas left out: its text with its citations and
// the log probabilities of its tokens, its refusal, or its reasoning text.
func (s *ChatStream) part(output, index int, block *schemas.ResponsesMessageContentBlock, id *string, delta *schemas.ChatStreamResponseChoiceDelta, choice *schemas.BifrostResponseChoice) {
	value := ""
	if block.Text != nil {
		value = *block.Text
	}
	switch block.Type {
	case schemas.ResponsesOutputMessageContentTypeText:
		key := streamPartKey{output, streamText, index}
		s.sendRest(key, value, nil, delta)
		if text := block.ResponsesOutputMessageContentText; text != nil {
			for i, annotation := range text.Annotations {
				s.sendAnnotation(key, i, annotation, delta)
			}
			s.sendLogProbs(key, text.LogProbs, true, choice)
		}
	case schemas.ResponsesOutputMessageContentTypeRefusal:
		if block.ResponsesOutputMessageContentRefusal != nil {
			s.sendRest(streamPartKey{output, streamRefusal, index}, block.ResponsesOutputMessageContentRefusal.Refusal, nil, delta)
		}
	case schemas.ResponsesOutputMessageContentTypeReasoning:
		s.sendRest(streamPartKey{output, streamReasoning, index}, value, id, delta)
	}
}
