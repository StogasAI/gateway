package stogas

import (
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// A request asks for at most one tool call per turn with parallel_tool_calls false, and with a
// tool_choice that names a client tool: OpenAI's models then call that tool once and nothing else,
// whatever the prompt asks for (capture openai/named-tool-choice). With parallel_tool_calls false,
// OpenAI's models, Claude and Meta's Muse models keep to one call (capture
// google-cloud/responses-fields), so a Claude or Muse deployment gets the field with a named tool
// too (callsNamedToolAlone). Other models ignore it or have no such control: Gemma 4 and DeepSeek
// V4.1 Flash on Google Cloud call several tools at once (capture google-cloud/chat-completions-fields),
// as Kimi K3 does on Bedrock (capture aws/chat-completions-tools), Gemini has no such setting, and
// Gemma 4 on Chutes repeats a named call (capture chutes/tool-choice). So the gateway delivers only
// the first tool call of each Chat Completions reply, as vLLM does for the models that it serves,
// and of each reply of Bedrock's Responses API (bedrockReply), and every deployment can serve the
// request. A reply in another interface comes from a model that keeps to the field itself.

// namesClientTool reports whether tool_choice names one function or custom tool, which only the
// client runs.
func namesClientTool(resolution *catalog.ResolvedRequest) bool {
	choice, ok := rawObject(resolution.RawBody()["tool_choice"])
	if !ok {
		return false
	}
	switch rawString(choice["type"]) {
	case string(schemas.ResponsesToolTypeFunction), string(schemas.ResponsesToolTypeCustom):
		return true
	}
	return false
}

// callsNamedToolAlone reports whether the provider gets parallel_tool_calls false with a named tool.
// Claude calls other tools beside the one that a request names, and Muse Ember can repeat it
// (captures anthropic/tool-choice and openai/named-tool-choice). A Messages request says itself
// whether Claude may.
func callsNamedToolAlone(ctx *schemas.BifrostContext, resolution *catalog.ResolvedRequest) bool {
	return !resolution.Messages && namesClientTool(resolution) &&
		(resolution.RunsMetaModel() || usesAnthropicWireFormat(ctx, resolution.CoreProvider(), resolution.Model))
}

// keepFirstToolCall leaves a reply with its first tool call when the client asked for one.
func keepFirstToolCall(state *State, response *schemas.BifrostChatResponse) {
	if response == nil || !oneToolCall(state) {
		return
	}
	for _, choice := range response.Choices {
		reply := choice.ChatNonStreamResponseChoice
		if reply == nil || reply.Message == nil || reply.Message.ChatAssistantMessage == nil {
			continue
		}
		if calls := reply.Message.ChatAssistantMessage.ToolCalls; len(calls) > 1 {
			reply.Message.ChatAssistantMessage.ToolCalls = calls[:1]
			state.droppedToolCalls = true
		}
	}
}

// keepFirstStreamedToolCall leaves a stream with the deltas of its first tool call when the client
// asked for one. A stream has one choice, because the gateway refuses n other than 1, and names
// each call by its index.
func (s *State) keepFirstStreamedToolCall(response *schemas.BifrostChatResponse) {
	if response == nil || !oneToolCall(s) {
		return
	}
	for _, choice := range response.Choices {
		stream := choice.ChatStreamResponseChoice
		if stream == nil || stream.Delta == nil || len(stream.Delta.ToolCalls) == 0 {
			continue
		}
		var kept []schemas.ChatAssistantMessageToolCall
		for _, call := range stream.Delta.ToolCalls {
			if s.streamToolCall == nil {
				first := call.Index
				s.streamToolCall = &first
			}
			if call.Index == *s.streamToolCall {
				kept = append(kept, call)
			} else {
				s.droppedToolCalls = true
			}
		}
		stream.Delta.ToolCalls = kept
	}
}

// oneToolCall reports whether the client asked for at most one tool call per turn. The field
// remains only as false, and only with tools (catalog's dropNoOpCompatibilityFields).
func oneToolCall(state *State) bool {
	return state != nil && state.Resolution != nil &&
		(rawJSONValueSet(state.Resolution.RawBody()["parallel_tool_calls"]) || namesClientTool(state.Resolution))
}

// toolCallFinishReason returns the reason that ended a reply as a client reads it, which runs a call
// only after tool_calls. vLLM ends a reply to a named tool_choice with stop (capture
// chutes/tool-choice), as OpenAI once did. A reply that the output limit cut after its first call
// ends with that finished call, when the client gets no other.
func toolCallFinishReason(state *State, reason string) string {
	if state == nil || len(state.chatToolCalls) == 0 {
		return reason
	}
	switch schemas.BifrostFinishReason(reason) {
	case schemas.BifrostFinishReasonStop:
		return string(schemas.BifrostFinishReasonToolCalls)
	case schemas.BifrostFinishReasonLength:
		if state.droppedToolCalls {
			return string(schemas.BifrostFinishReasonToolCalls)
		}
	}
	return reason
}
