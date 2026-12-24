package stogas

import (
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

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

// looseFunctions takes the mark strict from the functions of a Chat Completions body where a server refuses it. A
// request to DeepSeek marks every function or none (https://api-docs.deepseek.com/guides/tool_calls), which Azure and
// some of Google Cloud's servers enforce. About half of Google Cloud's servers of gpt-oss end a request that marks any
// with 500, and a request does not choose its server (captures azure/strict-functions and
// google-cloud/chat-completions-strict-functions).
func looseFunctions(resolution *catalog.ResolvedRequest, body []byte) []byte {
	none := resolution.RunsGptOSSOnGoogleCloud()
	if !none && !resolution.RunsDeepSeekModel() {
		return body
	}
	tools := gjson.GetBytes(body, "tools").Array()
	marked := 0
	for _, tool := range tools {
		if mark := tool.Get("function.strict"); mark.Bool() || none && mark.Exists() {
			marked++
		}
	}
	if marked == 0 || marked == len(tools) && !none {
		return body
	}
	loose := []byte("[")
	for _, tool := range tools {
		text, err := sjson.Delete(tool.Raw, "function.strict")
		if err != nil {
			return body // The body is no JSON.
		}
		loose = append(append(loose, text...), ',')
	}
	loose[len(loose)-1] = ']'
	if next, err := sjson.SetRawBytes(body, "tools", loose); err == nil {
		return next
	}
	return body
}

// takesRequiredCall reports whether the server of an open model takes tool_choice required. The catalog states forced
// tools only where a model always holds to them. Azure and Google Cloud take the choice for their other models too,
// which then call a function far more often, and refuse it only for gpt-oss (captures
// openai/json-answers-beside-functions and google-cloud/chat-completions-fields).
func takesRequiredCall(resolution *catalog.ResolvedRequest) bool {
	switch resolution.Provider {
	case schemas.Azure:
		return true
	case catalog.ProviderGoogleCloud:
		return !resolution.RunsGptOSSOnGoogleCloud()
	}
	return resolution.Deployment.Capabilities.ToolChoice
}

func leaveNothingOut(description **string, parameters **schemas.ToolFunctionParameters) {
	if *description == nil {
		*description = new("")
	}
	if *parameters == nil {
		*parameters = &schemas.ToolFunctionParameters{Type: "object", Properties: schemas.NewOrderedMap()}
	}
}
