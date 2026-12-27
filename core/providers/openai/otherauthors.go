package openai

import (
	"crypto/sha512"
	"encoding/binary"
	"maps"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
)

// OpenAI's format carries models of other authors too, on Azure, AWS, Google Cloud and the servers
// of open models. They refuse, or answer without, some forms that only OpenAI's own models take. The
// functions here write the same request in the form that all of them take, on copies of what the
// caller's request holds.

// fitChatToOtherAuthors puts a Chat Completions request in the form that a model by another author takes.
func (req *OpenAIChatRequest) fitChatToOtherAuthors(model string) {
	schemas.NarrowChatAllowedTools(&req.ChatParameters)
	for index, tool := range req.ChatParameters.Tools {
		if tool.Function == nil || tool.Function.Parameters != nil {
			continue
		}
		function := *tool.Function
		function.Parameters = noParameters()
		req.ChatParameters.Tools[index].Function = &function
		req.ChatParameters.Tools[index].InvalidateSerialized()
	}
	for index := range req.Messages {
		// The citations of an earlier reply, which no model reads and Mistral's servers refuse.
		if assistant := req.Messages[index].OpenAIChatAssistantMessage; assistant != nil {
			assistant.Annotations = nil
		}
	}
	if isMistralAuthor(model) {
		req.fitChatToMistral()
	}
}

// fitResponsesToOtherAuthors puts a Responses request in the form that a model by another author takes.
func (req *OpenAIResponsesRequest) fitResponsesToOtherAuthors() {
	schemas.NarrowResponsesAllowedTools(&req.ResponsesParameters)
	for index, tool := range req.Tools {
		if tool.Type != schemas.ResponsesToolTypeFunction {
			continue
		}
		function := schemas.ResponsesToolFunction{}
		if tool.ResponsesToolFunction != nil {
			function = *tool.ResponsesToolFunction
		}
		if function.Parameters == nil {
			function.Parameters = noParameters()
			req.Tools[index].ResponsesToolFunction = &function
		}
	}
}

// switchTemplateReasoning turns reasoning on or off through the chat template of an open model, because
// OpenAI's format carries an effort alone. Qwen's and Gemma's templates read the switch as enable_thinking,
// DeepSeek's and GLM's as thinking, and each ignores a name that it does not know. An effort of its own leaves
// with a switch that is off, and a template setting that the caller already made stays.
func (req *OpenAIChatRequest) switchTemplateReasoning() {
	const field = "chat_template_kwargs"
	if req.Reasoning == nil || req.Reasoning.Enabled == nil {
		return
	}
	on := *req.Reasoning.Enabled
	if !on {
		req.Reasoning = nil
	}
	if _, set := req.ExtraParams[field]; set {
		return
	}
	extraParams := make(map[string]interface{}, len(req.ExtraParams)+1)
	maps.Copy(extraParams, req.ExtraParams)
	extraParams[field] = map[string]interface{}{"enable_thinking": on, "thinking": on}
	req.ExtraParams = extraParams
}

// takesDeveloperRole reports whether a model reads the role developer, as OpenAI's own and Meta's Muse
// do. The others get such a message as a system message: Mistral's servers refuse the role, and the chat
// templates of open models have none.
func takesDeveloperRole(provider schemas.ModelProvider, model string) bool {
	return provider == schemas.OpenAI || schemas.IsOpenAIModel(model) || strings.Contains(model, "muse-")
}

// noParameters writes out what OpenAI's models read in a function without parameters. No other
// format states that default, and Meta's models, Grok on Google Cloud and Mistral on Azure refuse
// such a function.
func noParameters() *schemas.ToolFunctionParameters {
	return &schemas.ToolFunctionParameters{Type: "object", Properties: schemas.NewOrderedMap()}
}

// isMistralAuthor matches every family of Mistral AI, of which schemas.IsMistralModel knows two.
func isMistralAuthor(model string) bool {
	return schemas.IsMistralModel(model) || slices.ContainsFunc([]string{"ministral", "devstral", "magistral", "pixtral", "voxtral"},
		func(family string) bool { return strings.Contains(model, family) })
}

// fitChatToMistral renames the output limit, whose newer name Mistral Large 3 on Azure refuses, leaves out
// the name of a message's author, which Mistral's servers refuse outside a tool message, and maps the ID of
// each tool call to the only form that Mistral's chat format takes.
func (req *OpenAIChatRequest) fitChatToMistral() {
	if req.MaxCompletionTokens != nil {
		req.MaxTokens, req.MaxCompletionTokens = req.MaxCompletionTokens, nil
	}
	for index := range req.Messages {
		message := &req.Messages[index]
		if message.Role != schemas.ChatMessageRoleTool {
			message.Name = nil
		}
		if message.ChatToolMessage != nil && message.ChatToolMessage.ToolCallID != nil {
			tool := *message.ChatToolMessage
			tool.ToolCallID = schemas.Ptr(mistralToolCallID(*tool.ToolCallID))
			message.ChatToolMessage = &tool
		}
		if assistant := message.OpenAIChatAssistantMessage; assistant != nil {
			assistant.ToolCalls = slices.Clone(assistant.ToolCalls)
			for at := range assistant.ToolCalls {
				if id := assistant.ToolCalls[at].ID; id != nil {
					assistant.ToolCalls[at].ID = schemas.Ptr(mistralToolCallID(*id))
				}
			}
		}
	}
}

// mistralToolCallID returns the ID under which a model by Mistral AI takes a tool call: nine letters
// and digits. Azure refuses any other ID, and Bedrock refuses one whose last nine characters, which
// it keeps, are not letters and digits. Another ID maps to nine characters of its hash, so that the
// same ID always gets the same one. Keeping its first or last nine letters and digits would give
// Kimi's "functions.get_weather:0" and "functions.get_weather:1" one ID.
func mistralToolCallID(id string) string {
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	const length = 9
	if len(id) == length && strings.Trim(id, alphabet) == "" {
		return id
	}
	sum := sha512.Sum512([]byte(id))
	value := binary.BigEndian.Uint64(sum[:8])
	mapped := make([]byte, length)
	for index := range mapped {
		mapped[index] = alphabet[value%uint64(len(alphabet))]
		value /= uint64(len(alphabet))
	}
	return string(mapped)
}
