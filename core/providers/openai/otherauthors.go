package openai

import (
	"crypto/sha512"
	"encoding/binary"
	"maps"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/tidwall/sjson"
)

// OpenAI's format carries models of other authors too, on Azure, AWS, Google Cloud and the servers
// of open models. The functions here write what only OpenAI's own models read, or what another model
// left in the conversation, in the form that all of them take, on copies of what the caller's request
// holds. What a client can write differently itself stays, for the provider to refuse.

// fitChatToOtherAuthors puts a Chat Completions request in the form that a model by another author takes.
func (req *OpenAIChatRequest) fitChatToOtherAuthors(ctx *schemas.BifrostContext, model string) {
	schemas.NarrowChatAllowedTools(&req.ChatParameters)
	for index := range req.Messages {
		// The citations of an earlier reply, which no model reads and Mistral's servers refuse.
		if assistant := req.Messages[index].OpenAIChatAssistantMessage; assistant != nil {
			assistant.Annotations = nil
		}
	}
	if schemas.IsMistralModelFamily(ctx, model) {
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

// fitChatToMistral renames the output limit, whose newer name Mistral Large 3 on Azure refuses, maps the ID of
// each tool call, which another model can have made, to the only form that Mistral's chat format takes, writes
// the reasoning of an earlier reply as the part in which Mistral's models read it, because they refuse the field
// reasoning_content, and lets the model speak between a tool and the user.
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
			if assistant.Reasoning != nil && *assistant.Reasoning != "" {
				message.Content = withThinkingPart(message.Content, *assistant.Reasoning)
			}
			assistant.Reasoning = nil
			assistant.ToolCalls = slices.Clone(assistant.ToolCalls)
			for at := range assistant.ToolCalls {
				if id := assistant.ToolCalls[at].ID; id != nil {
					assistant.ToolCalls[at].ID = schemas.Ptr(mistralToolCallID(*id))
				}
			}
		}
	}
	req.Messages = answeredResults(req.Messages)
}

// answeredResults puts an assistant message with a space wherever the user follows the result of a tool, also
// behind a system message there. Mistral Large 3 and the chat templates of Mistral's open models refuse that
// order, which coding agents often send. A space leaves the model no words to repeat, and an empty message is
// refused.
func answeredResults(messages []OpenAIMessage) []OpenAIMessage {
	answered := make([]OpenAIMessage, 0, len(messages))
	result := false
	for _, message := range messages {
		switch message.Role {
		case schemas.ChatMessageRoleTool:
			result = true
		case schemas.ChatMessageRoleAssistant:
			result = false
		case schemas.ChatMessageRoleUser:
			if result {
				answered = append(answered, OpenAIMessage{Role: schemas.ChatMessageRoleAssistant, Content: &schemas.ChatMessageContent{ContentStr: schemas.Ptr(" ")}})
			}
			result = false
		}
		answered = append(answered, message)
	}
	return answered
}

// withThinkingPart returns the content of an assistant message behind its reasoning, in Mistral's form.
func withThinkingPart(content *schemas.ChatMessageContent, reasoning string) *schemas.ChatMessageContent {
	thinking, _ := sjson.SetBytes([]byte(`[{"type":"text"}]`), "0.text", reasoning)
	parts := []schemas.ChatContentBlock{{Type: schemas.ChatContentBlockTypeThinking, Thinking: thinking}}
	switch {
	case content == nil:
	case content.ContentStr != nil && *content.ContentStr != "":
		parts = append(parts, schemas.ChatContentBlock{Type: schemas.ChatContentBlockTypeText, Text: content.ContentStr})
	default:
		parts = append(parts, content.ContentBlocks...)
	}
	return &schemas.ChatMessageContent{ContentBlocks: parts}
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
