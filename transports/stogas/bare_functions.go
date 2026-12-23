package stogas

import "github.com/maximhq/bifrost/core/schemas"

// OpenAI's models and Gemini take a function without a description, and read missing parameters as none. Other
// models refuse one or the other: gpt-oss on Google Cloud needs the description, and Claude, Meta's models,
// Grok on Google Cloud and Mistral on Azure need the parameters. Every one of them takes an empty description
// and an object without properties, which say the same (capture openai/bare-functions). So all but the first
// two get functions that leave nothing out.

func wholeChatFunctions(params *schemas.ChatParameters) {
	for _, tool := range params.Tools {
		if function := tool.Function; function != nil {
			leaveNothingOut(&function.Description, &function.Parameters)
		}
	}
}

func wholeResponsesFunctions(params *schemas.ResponsesParameters) {
	for index := range params.Tools {
		if tool := &params.Tools[index]; tool.Type == schemas.ResponsesToolTypeFunction {
			if tool.ResponsesToolFunction == nil {
				tool.ResponsesToolFunction = &schemas.ResponsesToolFunction{}
			}
			leaveNothingOut(&tool.Description, &tool.ResponsesToolFunction.Parameters)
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
