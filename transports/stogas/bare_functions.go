package stogas

import (
	"slices"

	"github.com/maximhq/bifrost/core/schemas"
)

// OpenAI's models and Gemini take a function without a description, and read missing parameters as none. Other
// models refuse one or the other: gpt-oss on Google Cloud needs the description, and Claude, Meta's models,
// Grok on Google Cloud and Mistral on Azure need the parameters. Every one of them takes an empty description
// and an object without properties, which say the same (capture openai/bare-functions). So all but the first
// two get functions that leave nothing out. Other attempts share the request's tools, so these change copies.

func wholeChatFunctions(params *schemas.ChatParameters) {
	params.Tools = slices.Clone(params.Tools)
	for index := range params.Tools {
		if tool := &params.Tools[index]; tool.Function != nil {
			function := *tool.Function
			leaveNothingOut(&function.Description, &function.Parameters)
			tool.Function = &function
		}
	}
}

func wholeResponsesFunctions(params *schemas.ResponsesParameters) {
	params.Tools = slices.Clone(params.Tools)
	for index := range params.Tools {
		if tool := &params.Tools[index]; tool.Type == schemas.ResponsesToolTypeFunction {
			function := schemas.ResponsesToolFunction{}
			if tool.ResponsesToolFunction != nil {
				function = *tool.ResponsesToolFunction
			}
			leaveNothingOut(&tool.Description, &function.Parameters)
			tool.ResponsesToolFunction = &function
		}
	}
}

func leaveNothingOut(description **string, parameters **schemas.ToolFunctionParameters) {
	if *description == nil {
		*description = new("")
	}
	if *parameters == nil {
		*parameters = &schemas.ToolFunctionParameters{Type: "object", Properties: schemas.NewOrderedMap()}
	}
}
