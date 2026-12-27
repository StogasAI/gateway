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
// of open models. The functions here write what only OpenAI's own models read, or what another model
// left in the conversation, in the form that all of them take, on copies of what the caller's request
// holds. What a client can write differently itself stays, for the provider to refuse.

// fitChatToOtherAuthors puts a Chat Completions request in the form that a model by another author takes.
func (req *OpenAIChatRequest) fitChatToOtherAuthors(model string) {
	schemas.NarrowChatAllowedTools(&req.ChatParameters)
	for index := range req.Messages {
		// The citations of an earlier reply, which no model reads and Mistral's servers refuse.
		if assistant := req.Messages[index].OpenAIChatAssistantMessage; assistant != nil {
			assistant.Annotations = nil
		}
	}
	if schemas.IsMistralModel(model) {
		req.fitChatToMistral()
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

// fitChatToMistral renames the output limit, whose newer name Mistral Large 3 on Azure refuses, and maps the
// ID of each tool call, which another model can have made, to the only form that Mistral's chat format takes.
func (req *OpenAIChatRequest) fitChatToMistral() {
	if req.MaxCompletionTokens != nil {
		req.MaxTokens, req.MaxCompletionTokens = req.MaxCompletionTokens, nil
	}
	for index := range req.Messages {
		message := &req.Messages[index]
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
