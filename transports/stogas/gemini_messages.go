package stogas

import (
	"errors"
	"slices"
	"strings"

	geminiprovider "github.com/maximhq/bifrost/core/providers/gemini"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// geminiMessages is a request whose messages hold only what core carries to Gemini, with what it
// leaves out of them beside it: the images and files of a tool result, for which core writes a line
// of text, how closely Gemini reads an image, and the parts of Gemini's own tools.
type geminiMessages struct {
	request *schemas.BifrostChatRequest
	// attached lists the attachments of the user messages in order, as the client sent them.
	attached []schemas.ChatContentBlock
	// results holds the attachments of each tool result.
	results [][]schemas.ChatContentBlock
	// ownTools holds the parts of Gemini's own tools of each assistant message that has any
	// (geminiOwnToolParts).
	ownTools [][]*geminiprovider.Part
}

// ownToolsMark is the ID and the name of the function call that keeps the place of the parts of
// Gemini's own tools through core's conversion. The ID of a client's call has at most 64 bytes.
var ownToolsMark = strings.Repeat("own-tools", 8)

// readGeminiMessages takes apart the messages of a request. Other requests of the same body share
// them, so it changes only copies.
func readGeminiMessages(request *schemas.BifrostChatRequest) (geminiMessages, error) {
	readable := *request
	readable.Input = slices.Clone(request.Input)
	messages := geminiMessages{request: &readable}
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
			message.Content = withFileURIs(request.Provider, message.Content)
		case schemas.ChatMessageRoleTool:
			attached := attachmentBlocks(message.Content)
			messages.results = append(messages.results, attached)
			if len(attached) > 0 {
				message.Content = withoutAttachments(message.Content)
			}
		case schemas.ChatMessageRoleAssistant:
			assistant, ownTools, err := geminiAssistantMessage(message.ChatAssistantMessage)
			if err != nil {
				return messages, err
			}
			message.ChatAssistantMessage = assistant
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
func geminiRequest(ctx *schemas.BifrostContext, request *schemas.BifrostChatRequest) (*geminiprovider.GeminiGenerationRequest, error) {
	messages, err := readGeminiMessages(request)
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
				if part.FunctionResponse.Parts, err = messages.resultParts(ctx); err != nil {
					return nil, err
				}
			}
		}
	}
	if len(messages.results) > 0 || len(messages.ownTools) > 0 {
		return nil, errors.New("core left out a message of the request")
	}
	return converted, resolveImages(attached, messages.attached)
}

// resultParts converts the attachments of the next tool result as core converts those of a user
// message.
func (m *geminiMessages) resultParts(ctx *schemas.BifrostContext) ([]*geminiprovider.Part, error) {
	attached := m.results[0]
	m.results = m.results[1:]
	if len(attached) == 0 {
		return nil, nil
	}
	converted, err := geminiprovider.ToGeminiChatCompletionRequest(ctx, &schemas.BifrostChatRequest{
		Provider: m.request.Provider, Model: m.request.Model,
		Input: []schemas.ChatMessage{{
			Role: schemas.ChatMessageRoleUser, Content: withFileURIs(m.request.Provider, &schemas.ChatMessageContent{ContentBlocks: attached}),
		}},
	})
	if err != nil {
		return nil, err
	}
	var parts []*geminiprovider.Part
	for _, content := range converted.Contents {
		parts = append(parts, content.Parts...)
	}
	return parts, resolveImages(parts, attached)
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

// withFileURIs gives each file that a message names by an ID at Google the file's URI, the form in which
// Gemini reads it. An image becomes a file, because core states JPEG for an image whose URL has no
// extension, and Google knows the type of a file in its own Files API.
func withFileURIs(provider schemas.ModelProvider, content *schemas.ChatMessageContent) *schemas.ChatMessageContent {
	if content == nil {
		return nil
	}
	var blocks []schemas.ChatContentBlock
	for index, block := range content.ContentBlocks {
		file := schemas.ChatInputFile{}
		switch {
		case block.File != nil && block.File.FileID != nil:
			file = *block.File
		case block.ImageURLStruct != nil && block.ImageURLStruct.FileID != nil:
			file.FileID = block.ImageURLStruct.FileID
		default:
			continue
		}
		if blocks == nil {
			blocks = slices.Clone(content.ContentBlocks)
		}
		file.FileURL, file.FileID = schemas.Ptr(catalog.GeminiFileURI(provider, *file.FileID)), nil
		blocks[index].File, blocks[index].ImageURLStruct = &file, nil
	}
	if blocks == nil {
		return content
	}
	return &schemas.ChatMessageContent{ContentBlocks: blocks}
}

// resolveImages gives the part of each image the resolution that the image's detail asks for. Core
// writes one part for each attachment, and leaves out one whose data it cannot decode.
func resolveImages(parts []*geminiprovider.Part, attached []schemas.ChatContentBlock) error {
	if len(parts) != len(attached) {
		return invalidRequest("An image, a file or audio in the request holds data that is not valid base64")
	}
	for index, block := range attached {
		if image := block.ImageURLStruct; image != nil && image.Detail != nil {
			if level := geminiMediaResolution(*image.Detail); level != "" {
				parts[index].MediaResolution = &geminiprovider.PartMediaResolution{Level: level}
			}
		}
	}
	return nil
}

// geminiMediaResolution is Gemini's name for an image's detail, or empty for auto, which leaves the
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
