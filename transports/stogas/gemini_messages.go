package stogas

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/bytedance/sonic"
	geminiprovider "github.com/maximhq/bifrost/core/providers/gemini"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/inputfiles"
)

// geminiMessages is a request whose messages hold only what core carries to Gemini, with what it
// leaves out of them or changes beside it: the images and files of a tool result, for which core writes
// a line of text, and its text, how closely Gemini reads an image, and the parts of Gemini's own tools.
type geminiMessages struct {
	request    *schemas.BifrostChatRequest
	deployment catalog.Deployment
	// attached lists the attachments of the user messages in order, as the client sent them.
	attached []schemas.ChatContentBlock
	results  []geminiToolResult
	// ownTools holds the parts of Gemini's own tools of each assistant message that has any
	// (geminiOwnToolParts).
	ownTools [][]*geminiprovider.Part
}

// geminiToolResult is the text of a tool message and its attachments.
type geminiToolResult struct {
	text     string
	attached []schemas.ChatContentBlock
}

// ownToolsMark is the ID and the name of the function call that keeps the place of the parts of
// Gemini's own tools through core's conversion. The ID of a client's call has at most 64 bytes.
var ownToolsMark = strings.Repeat("own-tools", 8)

// readGeminiMessages takes apart the messages of a request. Other requests of the same body share
// them, so it changes only copies.
func readGeminiMessages(request *schemas.BifrostChatRequest, deployment catalog.Deployment) (geminiMessages, error) {
	readable := *request
	readable.Input = slices.Clone(request.Input)
	messages := geminiMessages{request: &readable, deployment: deployment}
	// OpenAI answers system messages alone, and Gemini only a user's turn, which the last one becomes
	// (capture google-cloud/generate-content-conversations).
	if last := len(readable.Input) - 1; last >= 0 && !slices.ContainsFunc(readable.Input, func(message schemas.ChatMessage) bool {
		return message.Role != schemas.ChatMessageRoleSystem && message.Role != schemas.ChatMessageRoleDeveloper
	}) {
		readable.Input[last].Role = schemas.ChatMessageRoleUser
	}
	for index := range readable.Input {
		message := &readable.Input[index]
		switch message.Role {
		case schemas.ChatMessageRoleUser:
			messages.attached = append(messages.attached, attachmentBlocks(message.Content)...)
			message.Content = messages.withFiles(withoutEmptyTexts(message.Content))
			// Google refuses a conversation without any text, and reads past an empty turn to the model's turn
			// before it, where other models answer the empty message. A space keeps the turn.
			if content := message.Content; content == nil || len(content.ContentBlocks) == 0 && (content.ContentStr == nil || *content.ContentStr == "") {
				message.Content = &schemas.ChatMessageContent{ContentStr: schemas.Ptr(" ")}
			}
		case schemas.ChatMessageRoleTool:
			attached := attachmentBlocks(message.Content)
			if len(attached) > 0 {
				message.Content = withoutAttachments(message.Content)
			}
			messages.results = append(messages.results, geminiToolResult{textOf(message.Content), attached})
		case schemas.ChatMessageRoleAssistant:
			assistant, ownTools, err := geminiAssistantMessage(message.ChatAssistantMessage)
			if err != nil {
				return messages, err
			}
			message.ChatAssistantMessage = assistant
			message.Content = withoutEmptyTexts(message.Content)
			if len(ownTools) > 0 {
				messages.ownTools = append(messages.ownTools, ownTools)
			}
		}
	}
	return messages, nil
}

// geminiRequest converts a request with core's converter and puts what core leaves out of its
// messages in place. Gemini takes the parts of its own tools back anywhere in their turn, each with
// its own signature (capture google-cloud/generate-content-tool-combination).
func geminiRequest(ctx *schemas.BifrostContext, request *schemas.BifrostChatRequest, deployment catalog.Deployment) (*geminiprovider.GeminiGenerationRequest, error) {
	messages, err := readGeminiMessages(request, deployment)
	if err != nil {
		return nil, err
	}
	converted, err := geminiprovider.ToGeminiChatCompletionRequest(ctx, messages.request)
	if err != nil {
		return nil, err
	}
	var attached []*geminiprovider.Part
	for index := range converted.Contents {
		content := &converted.Contents[index]
		for place := 0; place < len(content.Parts); place++ {
			switch part := content.Parts[place]; {
			case part.InlineData != nil || part.FileData != nil:
				attached = append(attached, part)
			case part.FunctionCall != nil && part.FunctionCall.ID == ownToolsMark && len(messages.ownTools) > 0:
				content.Parts = slices.Replace(content.Parts, place, place+1, messages.ownTools[0]...)
				place += len(messages.ownTools[0]) - 1
				messages.ownTools = messages.ownTools[1:]
			// Core writes one function response for each tool message, in order.
			case part.FunctionResponse != nil && len(messages.results) > 0:
				result := messages.results[0]
				messages.results = messages.results[1:]
				if part.FunctionResponse.Response, err = geminiToolOutput(result.text); err != nil {
					return nil, err
				}
				if part.FunctionResponse.Parts, err = messages.resultParts(ctx, result.attached); err != nil {
					return nil, err
				}
			}
		}
	}
	if len(messages.results) > 0 || len(messages.ownTools) > 0 {
		return nil, errors.New("core left out a message of the request")
	}
	if system := converted.SystemInstruction; system != nil && len(system.Parts) == 0 {
		converted.SystemInstruction = nil // Of system messages that say nothing.
	}
	nameGeminiFunctions(converted)
	return converted, resolveMedia(attached, messages.attached)
}

// geminiToolOutput is the object that holds the text of a tool result. Core sends a JSON object as it is, and
// Gemini then reads its names sorted and its numbers rounded to 15 digits, which changes a long ID, and
// counts more tokens. Google also refuses one whose names repeat, that nests deeper than 30 levels or that
// holds a number beyond a double. The text of the same JSON reaches Gemini whole (captures
// google-cloud/generate-content-function-json and google-ai-studio/count-tokens-function-json).
func geminiToolOutput(text string) (json.RawMessage, error) {
	if text == "" {
		return json.RawMessage(`{}`), nil
	}
	return sonic.Marshal(map[string]string{"content": text})
}

// textOf joins the texts of a message, as core does.
func textOf(content *schemas.ChatMessageContent) string {
	if content == nil {
		return ""
	}
	if content.ContentStr != nil {
		return *content.ContentStr
	}
	var texts []string
	for _, block := range content.ContentBlocks {
		if text := stringValue(block.Text); text != "" {
			texts = append(texts, text)
		}
	}
	return strings.Join(texts, "\n")
}

// withoutEmptyTexts leaves out the empty text parts of a message, which say nothing. Core writes a part
// without any field for one, which Google refuses (capture google-cloud/generate-content-empty-text).
func withoutEmptyTexts(content *schemas.ChatMessageContent) *schemas.ChatMessageContent {
	empty := func(block schemas.ChatContentBlock) bool { return block.Text != nil && *block.Text == "" }
	if content == nil || !slices.ContainsFunc(content.ContentBlocks, empty) {
		return content
	}
	return &schemas.ChatMessageContent{ContentBlocks: slices.DeleteFunc(slices.Clone(content.ContentBlocks), empty)}
}

// geminiFunctionName is the name that Gemini gets for a client's function. Google has a name start with a
// letter or an underscore, and OpenAI also with a digit or a hyphen, as the MCP tool
// 21st_magic_component_builder does (capture openai/tool-name-first-character). Such a name gets an
// underscore in front, and so does one that would then be the same, so that no two functions share a name
// and clientFunctionName can take it off.
func geminiFunctionName(name string) string {
	if start := strings.TrimLeft(name, "_"); start != "" && (start[0] == '-' || start[0] >= '0' && start[0] <= '9') {
		return "_" + name
	}
	return name
}

// clientFunctionName is the client's name for a function that Gemini calls.
func clientFunctionName(name string) string {
	if own, ok := strings.CutPrefix(name, "_"); ok && geminiFunctionName(own) == name {
		return own
	}
	return name
}

// nameGeminiFunctions gives the functions of a request the names that Gemini takes, wherever it names one.
func nameGeminiFunctions(request *geminiprovider.GeminiGenerationRequest) {
	for _, tool := range request.Tools {
		for _, function := range tool.FunctionDeclarations {
			function.Name = geminiFunctionName(function.Name)
		}
	}
	if config := request.ToolConfig; config != nil && config.FunctionCallingConfig != nil {
		for index, name := range config.FunctionCallingConfig.AllowedFunctionNames {
			config.FunctionCallingConfig.AllowedFunctionNames[index] = geminiFunctionName(name)
		}
	}
	for _, content := range request.Contents {
		for _, part := range content.Parts {
			if part.FunctionCall != nil {
				part.FunctionCall.Name = geminiFunctionName(part.FunctionCall.Name)
			}
			if part.FunctionResponse != nil {
				part.FunctionResponse.Name = geminiFunctionName(part.FunctionResponse.Name)
			}
		}
	}
}

// resultParts converts the attachments of a tool result as core converts those of a user message.
func (m *geminiMessages) resultParts(ctx *schemas.BifrostContext, attached []schemas.ChatContentBlock) ([]*geminiprovider.Part, error) {
	if len(attached) == 0 {
		return nil, nil
	}
	converted, err := geminiprovider.ToGeminiChatCompletionRequest(ctx, &schemas.BifrostChatRequest{
		Provider: m.request.Provider, Model: m.request.Model,
		Input: []schemas.ChatMessage{{
			Role: schemas.ChatMessageRoleUser, Content: m.withFiles(&schemas.ChatMessageContent{ContentBlocks: attached}),
		}},
	})
	if err != nil {
		return nil, err
	}
	var parts []*geminiprovider.Part
	for _, content := range converted.Contents {
		parts = append(parts, content.Parts...)
	}
	return parts, resolveMedia(parts, attached)
}

// geminiAssistantMessage returns an assistant message with each signature that it sends back where
// core reads one: in signature, which a reply's conversion fills, rather than in data, which the
// gateway returns. The request's checks left out every other encrypted reasoning and unbound these
// (catalog.ResolvedRequest.KeepReadableHistory). The parts of Gemini's own tools, which come back the
// same way, are returned apart, and a call of their own keeps their place.
func geminiAssistantMessage(message *schemas.ChatAssistantMessage) (*schemas.ChatAssistantMessage, []*geminiprovider.Part, error) {
	if message == nil || !slices.ContainsFunc(message.ReasoningDetails, func(detail schemas.ChatReasoningDetails) bool {
		return detail.Type == schemas.BifrostReasoningDetailsTypeEncrypted && detail.Data != nil
	}) {
		return message, nil, nil
	}
	signed := *message
	signed.ReasoningDetails = nil
	var ownTools []*geminiprovider.Part
	for _, detail := range message.ReasoningDetails {
		if detail.Type == schemas.BifrostReasoningDetailsTypeEncrypted && detail.Data != nil {
			parts, err := geminiOwnToolParts(*detail.Data)
			if err != nil {
				return nil, nil, err
			}
			if len(parts) > 0 {
				ownTools = append(ownTools, parts...)
				continue
			}
			detail.Signature, detail.Data = detail.Data, nil
		}
		signed.ReasoningDetails = append(signed.ReasoningDetails, detail)
	}
	if len(ownTools) > 0 {
		signed.ToolCalls = append([]schemas.ChatAssistantMessageToolCall{{
			ID: &ownToolsMark, Function: schemas.ChatAssistantMessageToolCallFunction{Name: &ownToolsMark},
		}}, message.ToolCalls...)
	}
	return &signed, ownTools, nil
}

func attachmentBlock(block schemas.ChatContentBlock) bool {
	return block.File != nil || block.ImageURLStruct != nil || block.InputAudio != nil
}

// attachmentBlocks returns the images, files and audio of a message.
func attachmentBlocks(content *schemas.ChatMessageContent) []schemas.ChatContentBlock {
	if content == nil {
		return nil
	}
	var attached []schemas.ChatContentBlock
	for _, block := range content.ContentBlocks {
		if attachmentBlock(block) {
			attached = append(attached, block)
		}
	}
	return attached
}

func withoutAttachments(content *schemas.ChatMessageContent) *schemas.ChatMessageContent {
	text := slices.DeleteFunc(slices.Clone(content.ContentBlocks), attachmentBlock)
	if len(text) == 0 {
		return &schemas.ChatMessageContent{ContentStr: schemas.Ptr("")}
	}
	return &schemas.ChatMessageContent{ContentBlocks: text}
}

// withFiles gives each file of a message the form in which Gemini reads it. A file that the message names by
// an ID at Google gets its URI, and an image there becomes a file, because core states JPEG for an image
// whose URL has no extension, and Google knows the type of a file in its own Files API. Every other file
// gets its type (catalog.GeminiFileType): core calls an inline one that states none a PDF, as which Google
// finds no pages in any other, and Google refuses one that is only binary.
func (m *geminiMessages) withFiles(content *schemas.ChatMessageContent) *schemas.ChatMessageContent {
	if content == nil {
		return nil
	}
	var blocks []schemas.ChatContentBlock
	for index, block := range content.ContentBlocks {
		file := schemas.ChatInputFile{}
		switch {
		case block.File != nil:
			file = *block.File
		case block.ImageURLStruct != nil && block.ImageURLStruct.FileID != nil:
			file.FileID = block.ImageURLStruct.FileID
		default:
			continue
		}
		if file.FileID != nil {
			file.FileURL, file.FileID = schemas.Ptr(catalog.GeminiFileURI(m.request.Provider, *file.FileID)), nil
		}
		mediaType := stringValue(file.FileType)
		if file.FileData != nil {
			// The checks of the request read the same.
			if declared, payload, err := inputfiles.ParseInline(*file.FileData, mediaType); err == nil {
				mediaType, file.FileData = declared, &payload
			}
		}
		if mediaType = catalog.GeminiFileType(m.deployment, mediaType, stringValue(file.FileURL), stringValue(file.Filename)); mediaType != "" {
			file.FileType = &mediaType
		}
		if blocks == nil {
			blocks = slices.Clone(content.ContentBlocks)
		}
		blocks[index].File, blocks[index].ImageURLStruct = &file, nil
	}
	if blocks == nil {
		return content
	}
	return &schemas.ChatMessageContent{ContentBlocks: blocks}
}

// resolveMedia gives the part of each image and file the resolution that its detail asks for (capture
// google-cloud/generate-content-media-resolution). Core writes one part for each attachment, and leaves out
// one whose data it cannot decode.
func resolveMedia(parts []*geminiprovider.Part, attached []schemas.ChatContentBlock) error {
	if len(parts) != len(attached) {
		return invalidRequest("An image, a file or audio in the request holds data that is not valid base64")
	}
	for index, block := range attached {
		var detail *string
		switch {
		case block.ImageURLStruct != nil:
			detail = block.ImageURLStruct.Detail
		case block.File != nil:
			detail = block.File.Detail
		}
		if detail == nil {
			continue
		}
		if level := geminiMediaResolution(*detail); level != "" {
			parts[index].MediaResolution = &geminiprovider.PartMediaResolution{Level: level}
		}
	}
	return nil
}

// geminiMediaResolution is Gemini's name for a detail, or empty for auto, which leaves the
// choice to the model. Original asks for all that a model can see of an image, which is Gemini's
// ultra high. Google judges any other value.
func geminiMediaResolution(detail string) string {
	switch detail {
	case "auto":
		return ""
	case "original":
		detail = "ultra_high"
	}
	return "MEDIA_RESOLUTION_" + strings.ToUpper(detail)
}
