package catalog

import (
	"net/http"
	"strings"

	geminiprovider "github.com/maximhq/bifrost/core/providers/gemini"
	"github.com/maximhq/bifrost/core/schemas"
)

// geminiOwnTools are the tools of generateContent that run the hosted tools on Gemini's wire.
var geminiOwnTools = map[HostedTool]string{
	HostedToolWebSearch:           geminiprovider.OwnToolSearch,
	HostedToolEnterpriseWebSearch: geminiprovider.OwnToolEnterpriseSearch,
	HostedToolGoogleMaps:          geminiprovider.OwnToolMaps,
	HostedToolWebFetch:            geminiprovider.OwnToolURLContext,
	HostedToolCodeInterpreter:     geminiprovider.OwnToolCodeExecution,
	HostedToolVertexAISearch:      geminiprovider.OwnToolRetrieval,
	HostedToolFileSearch:          geminiprovider.OwnToolFileSearch,
}

// GeminiOwnTool names the tool of generateContent that runs a hosted tool.
func GeminiOwnTool(tool HostedTool) (string, bool) {
	name, ok := geminiOwnTools[tool]
	return name, ok
}

// HostedToolOfGemini is the hosted tool that a tool of generateContent runs.
func HostedToolOfGemini(name string) HostedTool {
	for tool, own := range geminiOwnTools {
		if own == name {
			return tool
		}
	}
	return ""
}

// withoutGeminiBuiltInTools takes the hosted tools that Gemini runs itself out of a request's tools and
// out of the tools that its tool_choice allows. Chat Completions cannot carry them, so the Gemini
// adapter writes those that the model may call into the generateContent body instead. Gemini's
// function calling mode names functions only, so nothing makes the model call one of its own tools. A
// choice that only they can meet gets an error, since the reply could come without the call.
func withoutGeminiBuiltInTools(params *schemas.ResponsesParameters) error {
	if params == nil {
		return nil
	}
	var own []string
	functions := make([]schemas.ResponsesTool, 0, len(params.Tools))
	for _, tool := range params.Tools {
		if geminiRunsTool(string(tool.Type)) {
			own = append(own, string(tool.Type))
		} else {
			functions = append(functions, tool)
		}
	}
	params.Tools = functions
	functionMeets := len(functions) > 0
	if choice := params.ToolChoice; choice != nil && choice.ResponsesToolChoiceStruct != nil {
		chosen := *choice.ResponsesToolChoiceStruct
		own, functionMeets = nil, false
		if chosen.Type == schemas.ResponsesToolChoiceTypeAllowedTools {
			allowed := make([]schemas.ResponsesToolChoiceAllowedToolDef, 0, len(chosen.Tools))
			for _, tool := range chosen.Tools {
				if geminiRunsTool(tool.Type) {
					own = append(own, tool.Type)
				} else {
					allowed = append(allowed, tool)
				}
			}
			chosen.Tools, functionMeets = allowed, len(allowed) > 0
			params.ToolChoice = &schemas.ResponsesToolChoice{ResponsesToolChoiceStruct: &chosen}
		} else if geminiRunsTool(string(chosen.Type)) {
			own = append(own, string(chosen.Type))
		}
	}
	if len(own) == 0 || functionMeets || !params.ToolChoice.IsForced() {
		return nil
	}
	return APIError{StatusCode: http.StatusBadRequest, Code: "invalid_request", Type: ErrorTypeInvalidRequest, Param: "tool_choice",
		Message: "Gemini does not support a forced call of " + strings.Join(own, " or ") +
			". Set 'tool_choice' to 'auto' and ask for the tool in the prompt, or choose another model."}
}

// geminiRunsTool reports whether Gemini itself runs the tools of a type.
func geminiRunsTool(toolType string) bool {
	switch CanonicalResponsesToolType(toolType) {
	case schemas.ResponsesToolTypeWebSearch, schemas.ResponsesToolTypeWebSearchPreview,
		schemas.ResponsesToolTypeWebFetch, schemas.ResponsesToolTypeCodeInterpreter, schemas.ResponsesToolTypeFileSearch,
		ResponsesToolTypeEnterpriseWebSearch, ResponsesToolTypeGoogleMaps, ResponsesToolTypeVertexAISearch:
		return true
	}
	return false
}
