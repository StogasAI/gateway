package stogas

import "github.com/maximhq/bifrost/core/schemas"

// OpenAI reads the missing parameters of a function as an empty list. No other format states that default, and
// Claude, Meta's models, Grok on Google Cloud and Mistral on Azure refuse such a function (capture
// openai/bare-functions), so every model but OpenAI's and Gemini, whose format makes them optional too, gets it
// written out.

func fillChatParameters(params *schemas.ChatParameters) {
	for _, tool := range params.Tools {
		if function := tool.Function; function != nil && function.Parameters == nil {
			function.Parameters = emptyParameters()
		}
	}
}

func fillResponsesParameters(params *schemas.ResponsesParameters) {
	for index := range params.Tools {
		tool := &params.Tools[index]
		if tool.Type != schemas.ResponsesToolTypeFunction {
			continue
		}
		if tool.ResponsesToolFunction == nil {
			tool.ResponsesToolFunction = &schemas.ResponsesToolFunction{}
		}
		if tool.ResponsesToolFunction.Parameters == nil {
			tool.ResponsesToolFunction.Parameters = emptyParameters()
		}
	}
}

func emptyParameters() *schemas.ToolFunctionParameters {
	return &schemas.ToolFunctionParameters{Type: "object", Properties: schemas.NewOrderedMap()}
}
