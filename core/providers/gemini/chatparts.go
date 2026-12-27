package gemini

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/bytedance/sonic"
	providerUtils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
)

// This file holds what convertBifrostMessagesToGemini needs to give Gemini all of a Chat request.

// functionOutput returns what Gemini reads of a tool's result: its text in an object, under error for a call
// that failed, as Google documents, and its images, files and audio as parts of the function response. A JSON
// object goes as text too, because Gemini reads one that is sent as an object with its names sorted and its
// numbers rounded to 15 digits, which changes a long ID, and counts more tokens, and Google refuses one whose
// names repeat, that nests deeper than 30 levels or that holds a number beyond a double.
func functionOutput(content *schemas.ChatMessageContent, failed bool, allowedImageURLSchemes []string) (json.RawMessage, []*Part, error) {
	var texts []string
	var media []schemas.ChatContentBlock
	if content != nil {
		if content.ContentStr != nil && *content.ContentStr != "" {
			texts = append(texts, *content.ContentStr)
		}
		for _, block := range content.ContentBlocks {
			switch {
			case block.Text != nil && *block.Text != "":
				texts = append(texts, *block.Text)
			case isMedia(block):
				media = append(media, block)
			}
		}
	}
	output, name := json.RawMessage(`{}`), "content"
	if failed {
		name = "error"
	}
	if len(texts) > 0 || failed {
		var err error
		if output, err = providerUtils.MarshalSorted(map[string]any{name: strings.Join(texts, "\n")}); err != nil {
			return nil, nil, err
		}
	}
	if len(media) == 0 {
		return output, nil, nil
	}
	converted, _, err := convertBifrostMessagesToGemini([]schemas.ChatMessage{{
		Role: schemas.ChatMessageRoleUser, Content: &schemas.ChatMessageContent{ContentBlocks: media},
	}}, allowedImageURLSchemes...)
	if err != nil {
		return nil, nil, err
	}
	return output, converted[0].Parts, nil
}

func isMedia(block schemas.ChatContentBlock) bool {
	return block.File != nil || block.ImageURLStruct != nil || block.InputAudio != nil
}

// checkMedia gives the part of an image or a file the resolution that its detail asks for, and refuses
// media without a part, whose data could not be decoded. parts are those of the block.
func checkMedia(parts []*Part, block schemas.ChatContentBlock) error {
	if !isMedia(block) {
		return nil
	}
	if len(parts) == 0 {
		return providerUtils.InvalidRequestErrorf("An image, a file or audio in the request has no URL and no valid base64 data")
	}
	var detail *string
	switch {
	case block.ImageURLStruct != nil:
		detail = block.ImageURLStruct.Detail
	case block.File != nil:
		detail = block.File.Detail
	}
	if detail == nil || *detail == "auto" { // auto leaves the choice to the model
		return nil
	}
	level := strings.ToUpper(*detail)
	if level == "ORIGINAL" { // all that a model can see of an image
		level = "ULTRA_HIGH"
	}
	parts[0].MediaResolution = &PartMediaResolution{Level: "MEDIA_RESOLUTION_" + level}
	return nil
}

// signedHistory returns an earlier assistant message with each signature in the field where the conversion
// reads one, also when the message brings it as the data of encrypted reasoning, which is where other
// formats have it. It returns the parts of Gemini's own tools apart, which come back the same way.
func signedHistory(message *schemas.ChatAssistantMessage) (*schemas.ChatAssistantMessage, []*Part, error) {
	if message == nil || !slices.ContainsFunc(message.ReasoningDetails, func(detail schemas.ChatReasoningDetails) bool {
		return detail.Type == schemas.BifrostReasoningDetailsTypeEncrypted && detail.Data != nil
	}) {
		return message, nil, nil
	}
	signed := *message
	signed.ReasoningDetails = nil
	var ownTools []*Part
	for _, detail := range message.ReasoningDetails {
		if detail.Type == schemas.BifrostReasoningDetailsTypeEncrypted && detail.Data != nil {
			parts, err := ownToolParts(*detail.Data)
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
	return &signed, ownTools, nil
}

// ownToolParts reads the parts of Gemini's own tools that a reply gave as one encrypted detail of its
// reasoning, or nil for a signature, which is base64 and never a list. Gemini takes the parts back anywhere
// in their turn and reads each only from its signature: another address or result in it changes nothing.
func ownToolParts(data string) ([]*Part, error) {
	if !strings.HasPrefix(data, "[") {
		return nil, nil
	}
	var parts []*Part
	err := sonic.UnmarshalString(data, &parts)
	for index, part := range parts {
		if part == nil || (part.ToolCall == nil) == (part.ToolResponse == nil) || len(part.ThoughtSignature) == 0 {
			parts = nil
			break
		}
		parts[index] = &Part{ToolCall: part.ToolCall, ToolResponse: part.ToolResponse, ThoughtSignature: part.ThoughtSignature}
	}
	if err != nil || len(parts) == 0 {
		return nil, providerUtils.InvalidRequestErrorf("Encrypted reasoning must be sent back unchanged")
	}
	return parts, nil
}

// holdStrictCalls has Gemini hold every call to the schema of its function when a function asks for that. It
// does so at VALIDATED and where a call is forced, and not at AUTO, its default beside functions alone.
func holdStrictCalls(request *GeminiGenerationRequest, tools []schemas.ChatTool) {
	if !slices.ContainsFunc(tools, func(tool schemas.ChatTool) bool {
		return tool.Function != nil && tool.Function.Strict != nil && *tool.Function.Strict
	}) {
		return
	}
	if request.ToolConfig == nil {
		request.ToolConfig = &ToolConfig{}
	}
	if request.ToolConfig.FunctionCallingConfig == nil {
		request.ToolConfig.FunctionCallingConfig = &FunctionCallingConfig{}
	}
	if config := request.ToolConfig.FunctionCallingConfig; config.Mode == "" || config.Mode == FunctionCallingConfigModeAuto {
		config.Mode = FunctionCallingConfigModeValidated
	}
}

// cacheControl turns cache writes off for a request whose options ask for none: explicit mode writes a
// cache only where a block has a breakpoint, for which Gemini has no field. The request still reads the cache.
func cacheControl(options *schemas.PromptCacheOptions) *CacheControl {
	if options == nil || options.Mode == nil || *options.Mode != "explicit" {
		return nil
	}
	return &CacheControl{Mode: "OFF"}
}
