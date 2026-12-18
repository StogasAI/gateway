package stogas

import (
	"bytes"
	"strings"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

func validateProviderChatMessage(state *State, message *schemas.ChatMessage) error {
	if message == nil || message.Role != schemas.ChatMessageRoleAssistant || message.ChatToolMessage != nil || message.Name != nil {
		return ErrProviderResponseMalformed
	}
	if validateProviderChatContent(message.Content) != nil {
		return ErrProviderResponseMalformed
	}
	if assistant := message.ChatAssistantMessage; assistant != nil {
		if assistant.Audio != nil || validateProviderReasoningDetails(assistant.ReasoningDetails) != nil ||
			!validOptionalProviderText(assistant.Refusal, maxProviderResponseBodySize, false) ||
			!validOptionalProviderText(assistant.Reasoning, maxProviderResponseBodySize, true) ||
			assistant.Refusal != nil && providerChatContentPresent(message.Content) ||
			!providerReasoningMatchesDetails(assistant.Reasoning, assistant.ReasoningDetails) ||
			validateProviderChatAnnotations(state, assistant.Annotations) != nil {
			return ErrProviderResponseMalformed
		}
		if err := validateProviderChatToolCalls(state, assistant.ToolCalls, false); err != nil {
			return err
		}
	}
	return nil
}

func validateProviderChatDelta(state *State, delta *schemas.ChatStreamResponseChoiceDelta) error {
	if delta == nil || delta.Audio != nil || rawProviderExtensionSet(delta.ExtraContent) ||
		validateProviderReasoningDetails(delta.ReasoningDetails) != nil ||
		!validOptionalProviderText(delta.Content, maxProviderResponseBodySize, true) ||
		!validOptionalProviderText(delta.Refusal, maxProviderResponseBodySize, true) ||
		!validOptionalProviderText(delta.Reasoning, maxProviderResponseBodySize, true) ||
		delta.Content != nil && delta.Refusal != nil ||
		!providerReasoningMatchesDetails(delta.Reasoning, delta.ReasoningDetails) ||
		validateProviderChatAnnotations(state, delta.Annotations) != nil {
		return ErrProviderResponseMalformed
	}
	if delta.Role != nil && *delta.Role != string(schemas.ChatMessageRoleAssistant) {
		return ErrProviderResponseMalformed
	}
	if err := validateProviderChatToolCalls(state, delta.ToolCalls, true); err != nil {
		return err
	}
	if state != nil {
		if delta.Content != nil {
			state.recordChatOutput(*delta.Content)
		}
		if delta.Refusal != nil && *delta.Refusal != "" {
			state.chatRefusal = true
		}
	}
	return nil
}

func validateProviderReasoningDetails(details []schemas.ChatReasoningDetails) error {
	if len(details) > maxProviderResponseItems {
		return ErrProviderResponseMalformed
	}
	seen := make(map[int]struct{}, len(details))
	for _, detail := range details {
		if detail.Index < 0 || detail.Index >= maxProviderResponseItems {
			return ErrProviderResponseMalformed
		}
		if _, duplicate := seen[detail.Index]; duplicate {
			return ErrProviderResponseMalformed
		}
		seen[detail.Index] = struct{}{}
		if detail.ID != nil && !validProviderResponseID(*detail.ID) {
			return ErrProviderResponseMalformed
		}
		switch detail.Type {
		case schemas.BifrostReasoningDetailsTypeSummary:
			if detail.Summary == nil || !validProviderText(*detail.Summary, maxProviderResponseBodySize, true) ||
				detail.Text != nil || detail.Signature != nil || detail.Data != nil {
				return ErrProviderResponseMalformed
			}
		case schemas.BifrostReasoningDetailsTypeEncrypted:
			if detail.Data == nil || !validProviderText(*detail.Data, maxProviderResponseBodySize, false) ||
				detail.Summary != nil || detail.Text != nil || detail.Signature != nil {
				return ErrProviderResponseMalformed
			}
		case schemas.BifrostReasoningDetailsTypeText:
			if detail.Text == nil && detail.Signature == nil ||
				!validOptionalProviderText(detail.Text, maxProviderResponseBodySize, true) ||
				!validOptionalProviderText(detail.Signature, maxProviderResponseBodySize, false) ||
				detail.Summary != nil || detail.Data != nil {
				return ErrProviderResponseMalformed
			}
		default:
			return ErrProviderResponseMalformed
		}
	}
	return nil
}

// providerReasoningMatchesDetails reports whether the reasoning text holds the text of its
// details, in their order (reasoningHoldsDetails).
func providerReasoningMatchesDetails(reasoning *string, details []schemas.ChatReasoningDetails) bool {
	if reasoning == nil {
		return true
	}
	texts := make([]string, 0, len(details))
	for _, detail := range details {
		if detail.Type == schemas.BifrostReasoningDetailsTypeText && detail.Text != nil {
			texts = append(texts, *detail.Text)
		}
	}
	return reasoningHoldsDetails(*reasoning, texts)
}

// reasoningHoldsDetails reports whether reasoning text holds the texts of its details in their
// order, with nothing but line breaks before each. Core separates Claude's thinking blocks with
// a blank line, also at the start of a streamed block; other clients join details with one line
// break or with nothing. Anything can follow the last detail: Claude's thinking that follows
// another block of its reply, such as a progress update before a tool call, has no detail,
// because a client cannot send it back in its place (core's laterthinking.go).
func reasoningHoldsDetails(reasoning string, texts []string) bool {
	for _, text := range texts {
		for {
			if rest, found := strings.CutPrefix(reasoning, text); found {
				reasoning = rest
				break
			}
			if !strings.HasPrefix(reasoning, "\n") {
				return false
			}
			reasoning = reasoning[1:]
		}
	}
	return true
}

func validateProviderChatToolCalls(state *State, calls []schemas.ChatAssistantMessageToolCall, streaming bool) error {
	if len(calls) > maxProviderResponseItems {
		return ErrProviderResponseMalformed
	}
	seen := make(map[uint16]struct{}, len(calls))
	seenIDs := make(map[string]struct{}, len(calls))
	for position, call := range calls {
		// A reply's calls have no index on OpenAI's wire; core numbers Claude's by position.
		if !streaming && call.Index != 0 && int(call.Index) != position {
			return ErrProviderResponseMalformed
		}
		index := call.Index
		if !streaming {
			index = uint16(position)
		}
		if int(index) >= maxProviderResponseItems {
			return ErrProviderResponseMalformed
		}
		if _, duplicate := seen[index]; duplicate {
			return ErrProviderResponseMalformed
		}
		seen[index] = struct{}{}
		// A custom tool's call holds its name and input under custom, also in a stream's later
		// deltas, which name no type (capture openai/custom-tools).
		kind, input := schemas.ResponsesToolTypeFunction, call.Function.Arguments
		if call.Custom != nil {
			if call.Function.Name != nil || call.Function.Arguments != "" {
				return ErrProviderResponseMalformed
			}
			kind, input = schemas.ResponsesToolTypeCustom, call.Custom.Input
		}
		if call.Type != nil && *call.Type != string(kind) {
			return ErrProviderResponseMalformed
		}
		if rawProviderExtensionSet(call.ExtraContent) {
			return ErrProviderResponseMalformed
		}
		id := ""
		if call.ID != nil {
			id = *call.ID
			if !validProviderResponseID(id) {
				return ErrProviderResponseMalformed
			}
			if _, duplicate := seenIDs[id]; duplicate {
				return ErrProviderResponseMalformed
			}
			seenIDs[id] = struct{}{}
		}
		name := call.Function.Name
		if call.Custom != nil {
			name = call.Custom.Name
		}
		if name != nil && !providerChatToolNameAllowed(state, kind, *name) {
			return ErrProviderResponseMalformed
		}
		named := name != nil && *name != ""
		if !streaming && (call.Type == nil || id == "" || !named) {
			return ErrProviderResponseMalformed
		}
		if state == nil {
			if streaming && (call.Type == nil || id == "" || !named) ||
				!streaming && kind == schemas.ResponsesToolTypeFunction && !catalog.ValidateJSONObjectText(input) {
				return ErrProviderResponseMalformed
			}
			continue
		}
		if state.chatToolCalls == nil {
			state.chatToolCalls = make(map[uint16]providerChatToolCall)
		}
		if state.chatToolCallIDs == nil {
			state.chatToolCallIDs = make(map[string]uint16)
		}
		if id != "" {
			if prior, duplicate := state.chatToolCallIDs[id]; duplicate && prior != index {
				return ErrProviderResponseMalformed
			}
			state.chatToolCallIDs[id] = index
		}
		observed, exists := state.chatToolCalls[index]
		if streaming && !exists && (call.Type == nil || id == "" || !named) {
			return ErrProviderResponseMalformed
		}
		if exists && observed.custom != (kind == schemas.ResponsesToolTypeCustom) ||
			observed.id != "" && id != "" && observed.id != id || observed.name != "" && named && observed.name != *name {
			return ErrProviderResponseMalformed
		}
		observed.custom = kind == schemas.ResponsesToolTypeCustom
		if observed.id == "" {
			observed.id = id
		}
		if observed.name == "" && named {
			observed.name = *name
		}
		if observed.arguments == nil {
			observed.arguments = &bytes.Buffer{}
		}
		if !appendProviderBuffer(observed.arguments, input) {
			return ErrProviderResponseMalformed
		}
		if streaming {
			observed.doneAt = time.Now()
			if !exists {
				observed.startedAt = observed.doneAt
			}
		}
		state.chatToolCalls[index] = observed
	}
	return nil
}

func validateProviderChatContent(content *schemas.ChatMessageContent) error {
	if content == nil {
		return nil
	}
	if content.ContentStr != nil && content.ContentBlocks != nil {
		return ErrProviderResponseMalformed
	}
	if content.ContentStr != nil {
		if !validProviderText(*content.ContentStr, maxProviderResponseBodySize, true) {
			return ErrProviderResponseMalformed
		}
		return nil
	}
	if content.ContentBlocks == nil {
		return nil
	}
	if len(content.ContentBlocks) > maxProviderResponseItems {
		return ErrProviderResponseMalformed
	}
	for _, block := range content.ContentBlocks {
		if block.CacheControl != nil || block.Citations != nil ||
			block.PromptCacheBreakpoint != nil || block.CachePoint != nil {
			return ErrProviderResponseMalformed
		}
		switch block.Type {
		case schemas.ChatContentBlockTypeText:
			if block.Text == nil || !validProviderText(*block.Text, maxProviderResponseBodySize, true) ||
				block.Refusal != nil || block.ImageURLStruct != nil || block.InputAudio != nil || block.File != nil {
				return ErrProviderResponseMalformed
			}
		case schemas.ChatContentBlockTypeRefusal:
			if block.Refusal == nil || !validProviderText(*block.Refusal, maxProviderResponseBodySize, true) ||
				block.Text != nil || block.ImageURLStruct != nil || block.InputAudio != nil || block.File != nil {
				return ErrProviderResponseMalformed
			}
		default:
			return ErrProviderResponseMalformed
		}
	}
	return nil
}

func providerChatContentPresent(content *schemas.ChatMessageContent) bool {
	if content == nil {
		return false
	}
	return content.ContentStr != nil && *content.ContentStr != "" || len(content.ContentBlocks) != 0
}

func validateProviderChatAnnotations(state *State, annotations []schemas.ChatAssistantMessageAnnotation) error {
	if len(annotations) == 0 {
		return nil
	}
	if len(annotations) > maxProviderResponseItems || state == nil || state.Resolution == nil ||
		!state.Resolution.WireView().HasWebSearchOptions() {
		return ErrProviderResponseMalformed
	}
	for _, annotation := range annotations {
		citation := annotation.URLCitation
		if annotation.Type != "url_citation" || citation.StartIndex < 0 || citation.EndIndex < citation.StartIndex ||
			citation.URL == nil || !validProviderHTTPURL(*citation.URL) || citation.Sources != nil ||
			citation.Type != nil && *citation.Type != "url_citation" ||
			!validProviderText(citation.Title, 64*1024, true) ||
			!validOptionalProviderText(citation.Text, 1024*1024, true) {
			return ErrProviderResponseMalformed
		}
	}
	return nil
}

func validateProviderChatLogProbs(logProbs *schemas.BifrostLogProbs) error {
	if logProbs == nil {
		return nil
	}
	if logProbs.TextCompletionLogProb != nil {
		return ErrProviderResponseMalformed
	}
	for _, value := range logProbs.Content {
		if !validProviderLogProb(value.Token, value.LogProb, value.Bytes) {
			return ErrProviderResponseMalformed
		}
		for _, top := range value.TopLogProbs {
			if !validProviderLogProb(top.Token, top.LogProb, top.Bytes) {
				return ErrProviderResponseMalformed
			}
		}
	}
	for _, value := range logProbs.Refusal {
		if !validProviderLogProb(value.Token, value.LogProb, value.Bytes) {
			return ErrProviderResponseMalformed
		}
	}
	return nil
}

// validateProviderChatToolCompletion checks the calls of a reply against the reason that ended it.
// A function call that the provider finished holds a JSON object, and a custom call holds any text.
// A reply that the provider cut, at the output limit or for its content filter, keeps the call that
// it was writing with its unfinished arguments, as OpenAI sends it (capture
// openai/tool-call-cut-at-output-limit), and may hold no call although the request required one.
func validateProviderChatToolCompletion(state *State, finishReason string) error {
	if !validProviderFinishReason(state, finishReason) {
		return ErrProviderResponseMalformed
	}
	cut := finishReason == string(schemas.BifrostFinishReasonLength) || finishReason == "content_filter"
	toolCalls := 0
	if state != nil {
		toolCalls = len(state.chatToolCalls)
		for index := 0; index < toolCalls; index++ {
			call, ok := state.chatToolCalls[uint16(index)]
			if !ok || call.id == "" || call.name == "" || call.arguments == nil {
				return ErrProviderResponseMalformed
			}
			if !call.custom && !(cut && index == toolCalls-1) && !catalog.ValidateJSONObjectText(call.arguments.String()) {
				return ErrProviderResponseMalformed
			}
		}
		if !cut && providerChatToolCallRequired(state) && toolCalls == 0 {
			return ErrProviderResponseMalformed
		}
	}
	if !cut && (finishReason == string(schemas.BifrostFinishReasonToolCalls)) != (toolCalls > 0) {
		return ErrProviderResponseMalformed
	}
	return nil
}

func providerChatToolCallRequired(state *State) bool {
	if state == nil || state.Resolution == nil {
		return false
	}
	choice := state.Resolution.WireView().RawBody()["tool_choice"]
	if value, ok := rawStringValue(choice); ok {
		return value == "required"
	}
	_, selected := rawObject(choice)
	return selected
}

func validProviderFinishReason(state *State, value string) bool {
	switch value {
	case string(schemas.BifrostFinishReasonStop),
		string(schemas.BifrostFinishReasonLength),
		string(schemas.BifrostFinishReasonToolCalls),
		"content_filter":
		return true
	case "compaction":
		return state != nil && state.Resolution != nil &&
			stateUsesClaudeWire(state) &&
			anthropicContextManagementUsesCompaction(state.Resolution.WireView().RawBody()["context_management"])
	default:
		return false
	}
}

func providerChatToolNameAllowed(state *State, kind schemas.ResponsesToolType, name string) bool {
	return state != nil && state.Resolution != nil && state.Resolution.WireView().Route == catalog.RouteChat &&
		state.providerTools().names[providerToolName{kind: kind, name: name}]
}
