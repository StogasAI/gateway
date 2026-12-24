package stogas

import (
	"cmp"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"

	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

const maxProviderResponseIDBytes = 512

func validateProviderChatResponse(state *State, response *schemas.BifrostChatResponse, streaming bool) error {
	if state == nil || state.Resolution == nil || state.Resolution.Route == "" || response == nil {
		return nil
	}
	discardUnexposedChatFields(response)
	if response.SystemFingerprint != "" && !validProviderResponseID(response.SystemFingerprint) {
		return ErrProviderResponseMalformed
	}
	if state.Resolution.WireView().Route != catalog.RouteChat || !validProviderResponseID(response.ID) {
		return ErrProviderResponseMalformed
	}
	if streaming && !observeProviderStreamPayload(state, response) {
		return ErrProviderResponseMalformed
	}
	if !observeProviderTemporalMetadata(state, response.Created, nil, response.SystemFingerprint) {
		return ErrProviderResponseMalformed
	}
	wantObject := "chat.completion"
	if streaming {
		wantObject = "chat.completion.chunk"
	}
	if response.Object != wantObject {
		return ErrProviderResponseMalformed
	}
	if streaming {
		state.chatStreamObserved = true
		// Every chunk has the ID and the time of its reply, and OpenAI's Go SDK drops one with another ID.
		// Claude and Google's Developer API state no time.
		state.chatStreamID = cmp.Or(state.chatStreamID, response.ID)
		state.chatStreamCreated = cmp.Or(state.chatStreamCreated, response.Created, int(time.Now().Unix()))
		response.ID, response.Created = state.chatStreamID, state.chatStreamCreated
		// Bifrost can forward a provider chunk that contains both content and a
		// finish reason, then emit its accumulated usage in one synthetic empty
		// choice. Normalize only that exact carrier to OpenAI's zero-choice usage
		// shape. Any post-finish content or control data remains malformed.
		if state.chatStreamFinished && !state.chatStreamUsageEnded && response.Usage != nil &&
			len(response.Choices) == 1 && emptyProviderChatUsageChoice(response.Choices[0]) {
			response.Choices = []schemas.BifrostResponseChoice{}
		}
		if len(response.Choices) == 0 {
			if response.Usage == nil || !state.chatStreamFinished || state.chatStreamUsageEnded {
				return ErrProviderResponseMalformed
			}
			state.chatStreamUsageEnded = true
			return nil
		}
		if len(response.Choices) != 1 || state.chatStreamFinished || state.chatStreamUsageEnded {
			return ErrProviderResponseMalformed
		}
		choice := response.Choices[0]
		if choice.Index != 0 || choice.TextCompletionResponseChoice != nil ||
			choice.ChatNonStreamResponseChoice != nil || choice.ChatStreamResponseChoice == nil ||
			choice.ChatStreamResponseChoice.Delta == nil ||
			response.Usage != nil && choice.FinishReason == nil ||
			validateProviderChatLogProbs(choice.LogProbs) != nil ||
			!readChatStop(state, &response.Choices[0]) {
			return ErrProviderResponseMalformed
		}
		delta := choice.ChatStreamResponseChoice.Delta
		if err := validateProviderChatDelta(state, delta); err != nil {
			return err
		}
		// Of OpenAI's SDKs, Node's fails a stream that states no role, such as that of a reply which Gemini
		// withheld, and Python's joins a repeated one to "assistantassistant".
		delta.Role = nil
		if !state.chatStreamRoleSent {
			delta.Role = schemas.Ptr(string(schemas.ChatMessageRoleAssistant))
			state.chatStreamRoleSent = true
		}
		if choice.FinishReason != nil {
			if strings.TrimSpace(*choice.FinishReason) == "" {
				return ErrProviderResponseMalformed
			}
			reason := chatFinishReason(state, *choice.FinishReason)
			response.Choices[0].FinishReason = &reason
			if err := validateProviderChatToolCompletion(state, reason); err != nil {
				return err
			}
			state.chatFinishReason = reason
			state.chatStreamFinished = true
			state.chatStreamUsageEnded = response.Usage != nil
		}
		return nil
	}
	if len(response.Choices) != 1 {
		return ErrProviderResponseMalformed
	}
	choice := response.Choices[0]
	if choice.Index != 0 || choice.TextCompletionResponseChoice != nil ||
		choice.ChatStreamResponseChoice != nil || choice.ChatNonStreamResponseChoice == nil ||
		choice.ChatNonStreamResponseChoice.Message == nil ||
		choice.ChatNonStreamResponseChoice.Message.Role != schemas.ChatMessageRoleAssistant ||
		choice.FinishReason == nil || strings.TrimSpace(*choice.FinishReason) == "" ||
		validateProviderChatLogProbs(choice.LogProbs) != nil ||
		!readChatStop(state, &response.Choices[0]) {
		return ErrProviderResponseMalformed
	}
	if err := validateProviderChatMessage(state, choice.ChatNonStreamResponseChoice.Message); err != nil {
		return err
	}
	reason := chatFinishReason(state, *choice.FinishReason)
	response.Choices[0].FinishReason = &reason
	if err := validateProviderChatToolCompletion(state, reason); err != nil {
		return err
	}
	state.chatFinishReason = reason
	return nil
}

// chatFinishReason returns the reason that ended a Chat Completions reply in OpenAI's words, because
// clients that know only those, such as openai-dotnet, fail on any other. Core passes on three reasons
// of Claude's that OpenAI has a word for: a refusal ends as a filtered reply does, and a full context
// window and output that never fit its schema as a full output limit does, as on Anthropic's own
// OpenAI-compatible API.
func chatFinishReason(state *State, reason string) string {
	if stateUsesClaudeWire(state) {
		switch anthropicprovider.AnthropicStopReason(reason) {
		case anthropicprovider.AnthropicStopReasonRefusal:
			reason = "content_filter"
		case anthropicprovider.AnthropicStopReasonModelContextWindowExceeded, anthropicprovider.AnthropicStopReasonSchemaEnforcementFailed:
			reason = string(schemas.BifrostFinishReasonLength)
		}
	}
	return toolCallFinishReason(state, reason)
}

// readChatStop checks what a choice says about its end beside the finish reason: the stop sequence
// that Claude reached and the details of its refusal. No other provider documents these fields, and
// Gemini's reply says the second in its own.
func readChatStop(state *State, choice *schemas.BifrostResponseChoice) bool {
	if reply := choice.ChatNonStreamResponseChoice; reply != nil {
		reply.StopString = nil // core's old name for the stop sequence
	}
	if !stateUsesClaudeWire(state) {
		choice.StopSequence, choice.StopDetails = nil, state.gemini.refusal(stringValue(choice.FinishReason))
		return true
	}
	if choice.StopDetails != nil && (choice.FinishReason == nil || *choice.FinishReason != "refusal") {
		return false
	}
	return validProviderStopSequence(choice.StopSequence) && validProviderResponsesStopDetails(choice.StopDetails)
}

// EmptyChatChunk reports a chunk of a Chat stream that says nothing, such as one for an event of Gemini that
// only its adapter reads.
func EmptyChatChunk(chunk *schemas.BifrostChatResponse) bool {
	return chunk.Usage == nil && len(chunk.Choices) == 1 && emptyProviderChatUsageChoice(chunk.Choices[0])
}

func emptyProviderChatUsageChoice(choice schemas.BifrostResponseChoice) bool {
	if choice.Index != 0 || choice.FinishReason != nil || choice.LogProbs != nil ||
		choice.TextCompletionResponseChoice != nil || choice.ChatNonStreamResponseChoice != nil ||
		choice.ChatStreamResponseChoice == nil || choice.ChatStreamResponseChoice.Delta == nil {
		return false
	}
	delta := choice.ChatStreamResponseChoice.Delta
	return delta.Role == nil && delta.Content == nil && delta.Refusal == nil && delta.Audio == nil &&
		delta.Reasoning == nil && len(delta.ReasoningDetails) == 0 && len(delta.Annotations) == 0 &&
		len(delta.ToolCalls) == 0 && len(delta.ExtraContent) == 0
}

func validateProviderResponsesResponse(state *State, response *schemas.BifrostResponsesResponse) error {
	if state == nil || state.Resolution == nil || state.Resolution.Route == "" || response == nil {
		return nil
	}
	discardUnexposedResponsesFields(response)
	completeClaudeReply(state, response)
	status := schemas.ResponsesResponseStatusCompleted
	if response.Status != nil {
		status = *response.Status
	}
	if state.Resolution.WireView().Route != catalog.RouteResponses || response.ID == nil ||
		!validProviderResponseID(*response.ID) ||
		response.Object != "response" || response.Status == nil ||
		(status != schemas.ResponsesResponseStatusCompleted && status != schemas.ResponsesResponseStatusIncomplete) {
		return ErrProviderResponseMalformed
	}
	if !observeProviderTemporalMetadata(state, response.CreatedAt, response.CompletedAt, "") {
		return ErrProviderResponseMalformed
	}
	return validateProviderResponsesOutput(state, response, true)
}

func validateProviderResponsesStream(state *State, response *schemas.BifrostResponsesStreamResponse) error {
	if state == nil || state.Resolution == nil || state.Resolution.Route == "" || response == nil {
		return nil
	}
	if state.Resolution.WireView().Route != catalog.RouteResponses {
		return ErrProviderResponseMalformed
	}
	discardUnexposedResponsesStreamFields(response)
	completeClaudeReply(state, response.Response)
	unlisted := eventWithoutResponsesForm(state, response.Type)
	if !unlisted && !validResponsesStreamType(response.Type) || response.SequenceNumber != state.responsesNextSequence || state.responsesStreamEnded {
		return ErrProviderResponseMalformed
	}
	// Claude's event repeats what the chunk holds, so the limit counts it once.
	counted := *response
	counted.ExtraFields.RawResponse = nil
	if !observeProviderStreamPayload(state, &counted) {
		return ErrProviderResponseMalformed
	}
	// The client's numbers run on without the events that it does not get.
	response.SequenceNumber -= state.responsesUnlisted
	state.responsesNextSequence++
	if unlisted {
		state.responsesUnlisted++
		return validateResponsesStreamEventShape(response)
	}
	if !state.responsesStreamSeen {
		if response.Type != schemas.ResponsesStreamResponseTypeCreated {
			return ErrProviderResponseMalformed
		}
		state.responsesStreamSeen = true
	} else if response.Type == schemas.ResponsesStreamResponseTypeCreated {
		return ErrProviderResponseMalformed
	}
	if response.Type == schemas.ResponsesStreamResponseTypeInProgress &&
		(state.responsesInProgressSeen || state.responsesOutputStarted) {
		return ErrProviderResponseMalformed
	}
	if response.Response != nil && response.Response.Status == nil && responsesUsesAnthropicWire(state) {
		switch response.Type {
		case schemas.ResponsesStreamResponseTypeCreated, schemas.ResponsesStreamResponseTypeInProgress:
			response.Response.Status = schemas.Ptr(schemas.ResponsesResponseStatusInProgress)
		}
	}
	if err := validateResponsesStreamEventShape(response); err != nil {
		return err
	}
	if response.Response != nil {
		if response.Response.ID == nil || !validProviderResponseID(*response.Response.ID) ||
			response.Response.Object != "response" {
			return ErrProviderResponseMalformed
		}
		if !observeProviderTemporalMetadata(state, response.Response.CreatedAt, response.Response.CompletedAt, "") {
			return ErrProviderResponseMalformed
		}
		if expected := expectedResponsesEventStatus(response.Type); expected != "" {
			if response.Response.Status == nil || *response.Response.Status != expected {
				return ErrProviderResponseMalformed
			}
		}
	}
	if response.Type == schemas.ResponsesStreamResponseTypeCreated {
		if response.Response == nil || response.Response.ID == nil {
			return ErrProviderResponseMalformed
		}
	}
	if err := validateProviderResponsesStreamPayload(state, response); err != nil {
		return err
	}
	if response.Type == schemas.ResponsesStreamResponseTypeInProgress {
		state.responsesInProgressSeen = true
	} else if response.Type != schemas.ResponsesStreamResponseTypeCreated {
		state.responsesOutputStarted = true
	}
	if response.Type == schemas.ResponsesStreamResponseTypeCompleted ||
		response.Type == schemas.ResponsesStreamResponseTypeIncomplete {
		if response.Response == nil || response.Response.ID == nil {
			return ErrProviderResponseMalformed
		}
		status := schemas.ResponsesResponseStatusCompleted
		if response.Type == schemas.ResponsesStreamResponseTypeIncomplete {
			status = schemas.ResponsesResponseStatusIncomplete
		}
		if response.Response.Status != nil && *response.Response.Status != status {
			return ErrProviderResponseMalformed
		}
		state.responsesStreamEnded = true
	}
	return nil
}

// eventWithoutResponsesForm reports a chunk that a Responses client gets no event for: a ping of
// Claude's or in place of a dropped tool call's event (bedrockReply), the results of one of Claude's
// safeguards, or, in a Messages stream, whose client gets Claude's own events, any event that core
// makes no other chunk of.
func eventWithoutResponsesForm(state *State, kind schemas.ResponsesStreamResponseType) bool {
	switch kind {
	case schemas.ResponsesStreamResponseTypePing:
		return responsesUsesAnthropicWire(state) || state.droppedToolCalls
	case schemas.ResponsesStreamResponseTypeSafeguardsUpdate:
		return responsesUsesAnthropicWire(state)
	case schemas.ResponsesStreamResponseTypeProviderRawEvent:
		return messagesRequest(state)
	}
	return false
}

func discardUnexposedChatFields(response *schemas.BifrostChatResponse) {
	if response == nil {
		return
	}
	response.Diagnostics = nil
	response.ExtraParams = nil
	response.SearchResults = nil
	response.Videos = nil
	response.Citations = nil
}

func discardUnexposedResponsesFields(response *schemas.BifrostResponsesResponse) {
	if response == nil {
		return
	}
	response.Diagnostics = nil
	response.ProviderExtraFields = nil
	response.SearchResults = nil
	response.Videos = nil
	response.Citations = nil
}

func discardUnexposedResponsesStreamFields(response *schemas.BifrostResponsesStreamResponse) {
	if response == nil {
		return
	}
	response.SearchResults = nil
	response.Videos = nil
	response.Citations = nil
	discardUnexposedResponsesFields(response.Response)
}

// completeClaudeReply fills in what core leaves out of a reply of Claude's: its object, and the status
// of one that Claude ended for a reason that a Responses status has no word for, such as a paused turn
// (pause_turn) or a pause after compaction. The reply's stop_reason tells the client why it ended.
func completeClaudeReply(state *State, response *schemas.BifrostResponsesResponse) {
	if response == nil || !responsesUsesAnthropicWire(state) {
		return
	}
	if response.Object == "" {
		response.Object = "response"
	}
	if response.Status == nil && response.StopReason != nil {
		response.Status = schemas.Ptr(schemas.ResponsesResponseStatusCompleted)
	}
}

func expectedResponsesEventStatus(eventType schemas.ResponsesStreamResponseType) string {
	switch eventType {
	case schemas.ResponsesStreamResponseTypeCreated, schemas.ResponsesStreamResponseTypeInProgress:
		return schemas.ResponsesResponseStatusInProgress
	case schemas.ResponsesStreamResponseTypeQueued:
		return schemas.ResponsesResponseStatusQueued
	case schemas.ResponsesStreamResponseTypeCompleted:
		return schemas.ResponsesResponseStatusCompleted
	case schemas.ResponsesStreamResponseTypeIncomplete:
		return schemas.ResponsesResponseStatusIncomplete
	case schemas.ResponsesStreamResponseTypeFailed:
		return schemas.ResponsesResponseStatusFailed
	default:
		return ""
	}
}

func validateResponsesStreamEventShape(response *schemas.BifrostResponsesStreamResponse) error {
	if response == nil || negativeOptionalInt(response.OutputIndex) || negativeOptionalInt(response.ContentIndex) ||
		negativeOptionalInt(response.SummaryIndex) || negativeOptionalInt(response.PartialImageIndex) ||
		negativeOptionalInt(response.AnnotationIndex) ||
		(response.ItemID != nil && !validProviderResponseID(*response.ItemID)) ||
		(response.Item != nil && response.Item.ID != nil && !validProviderResponseID(*response.Item.ID)) {
		return ErrProviderResponseMalformed
	}

	responseEvent := response.Type == schemas.ResponsesStreamResponseTypeCreated ||
		response.Type == schemas.ResponsesStreamResponseTypeInProgress ||
		response.Type == schemas.ResponsesStreamResponseTypeQueued ||
		response.Type == schemas.ResponsesStreamResponseTypeCompleted ||
		response.Type == schemas.ResponsesStreamResponseTypeIncomplete ||
		response.Type == schemas.ResponsesStreamResponseTypeFailed
	if responseEvent != (response.Response != nil) {
		return ErrProviderResponseMalformed
	}
	return nil
}

func negativeOptionalInt(value *int) bool {
	return value != nil && *value < 0
}

func validResponsesStreamType(value schemas.ResponsesStreamResponseType) bool {
	switch value {
	case schemas.ResponsesStreamResponseTypeCreated,
		schemas.ResponsesStreamResponseTypeInProgress,
		schemas.ResponsesStreamResponseTypeCompleted,
		schemas.ResponsesStreamResponseTypeIncomplete,
		schemas.ResponsesStreamResponseTypeOutputItemAdded,
		schemas.ResponsesStreamResponseTypeOutputItemDone,
		schemas.ResponsesStreamResponseTypeContentPartAdded,
		schemas.ResponsesStreamResponseTypeContentPartDone,
		schemas.ResponsesStreamResponseTypeOutputTextDelta,
		schemas.ResponsesStreamResponseTypeOutputTextDone,
		schemas.ResponsesStreamResponseTypeRefusalDelta,
		schemas.ResponsesStreamResponseTypeRefusalDone,
		schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta,
		schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDone,
		schemas.ResponsesStreamResponseTypeWebSearchCallInProgress,
		schemas.ResponsesStreamResponseTypeWebSearchCallSearching,
		schemas.ResponsesStreamResponseTypeWebSearchCallCompleted,
		schemas.ResponsesStreamResponseTypeWebSearchCallResultsAdded,
		schemas.ResponsesStreamResponseTypeWebSearchCallResultsCompleted,
		schemas.ResponsesStreamResponseTypeWebFetchCallInProgress,
		schemas.ResponsesStreamResponseTypeWebFetchCallFetching,
		schemas.ResponsesStreamResponseTypeWebFetchCallCompleted,
		schemas.ResponsesStreamResponseTypeFileSearchCallInProgress,
		schemas.ResponsesStreamResponseTypeFileSearchCallSearching,
		streamFileSearchCompleted,
		schemas.ResponsesStreamResponseTypeCodeInterpreterCallInProgress,
		schemas.ResponsesStreamResponseTypeCodeInterpreterCallInterpreting,
		schemas.ResponsesStreamResponseTypeCodeInterpreterCallCompleted,
		schemas.ResponsesStreamResponseTypeCodeInterpreterCallCodeDelta,
		schemas.ResponsesStreamResponseTypeCodeInterpreterCallCodeDone,
		schemas.ResponsesStreamResponseTypeImageGenerationCallInProgress,
		schemas.ResponsesStreamResponseTypeImageGenerationCallGenerating,
		schemas.ResponsesStreamResponseTypeImageGenerationCallPartialImage,
		schemas.ResponsesStreamResponseTypeImageGenerationCallCompleted,
		schemas.ResponsesStreamResponseTypeReasoningSummaryPartAdded,
		schemas.ResponsesStreamResponseTypeReasoningSummaryPartDone,
		schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta,
		schemas.ResponsesStreamResponseTypeReasoningSummaryTextDone,
		schemas.ResponsesStreamResponseTypeReasoningTextDelta,
		schemas.ResponsesStreamResponseTypeReasoningTextDone,
		schemas.ResponsesStreamResponseTypeOutputTextAnnotationAdded,
		schemas.ResponsesStreamResponseTypeOutputTextAnnotationDone,
		schemas.ResponsesStreamResponseTypeCustomToolCallInputDelta,
		schemas.ResponsesStreamResponseTypeCustomToolCallInputDone,
		schemas.ResponsesStreamResponseTypeShellCallCommandAdded,
		schemas.ResponsesStreamResponseTypeShellCallCommandDelta,
		schemas.ResponsesStreamResponseTypeShellCallCommandDone,
		schemas.ResponsesStreamResponseTypeShellCallOutputContentDelta,
		schemas.ResponsesStreamResponseTypeShellCallOutputContentDone,
		schemas.ResponsesStreamResponseTypeApplyPatchCallOperationDiffDelta,
		schemas.ResponsesStreamResponseTypeApplyPatchCallOperationDiffDone,
		streamCompactionCompacting,
		schemas.ResponsesStreamResponseTypeMCPListToolsInProgress,
		schemas.ResponsesStreamResponseTypeMCPListToolsCompleted,
		schemas.ResponsesStreamResponseTypeMCPListToolsFailed,
		schemas.ResponsesStreamResponseTypeMCPCallInProgress,
		schemas.ResponsesStreamResponseTypeMCPCallArgumentsDelta,
		schemas.ResponsesStreamResponseTypeMCPCallArgumentsDone,
		schemas.ResponsesStreamResponseTypeMCPCallCompleted,
		schemas.ResponsesStreamResponseTypeMCPCallFailed:
		return true
	default:
		return false
	}
}

func observeProviderStreamPayload(state *State, response any) bool {
	if state == nil || response == nil {
		return false
	}
	encoded, err := json.Marshal(response)
	if err != nil || len(encoded) > maxProviderResponseBodySize-state.providerStreamBytes {
		return false
	}
	state.providerStreamBytes += len(encoded)
	return true
}

func validateProviderStreamCompleted(state *State) error {
	if state == nil {
		return nil
	}
	if state.chatStreamObserved && !state.chatStreamFinished {
		return ErrProviderResponseMalformed
	}
	if state.responsesStreamSeen && !state.responsesStreamEnded {
		return ErrProviderResponseMalformed
	}
	return nil
}

// ProviderStreamTerminal reports the first validated, billable terminal
// boundary. The HTTP transport can stop reading at this point; later provider
// noise cannot retroactively invalidate output or settlement.
func ProviderStreamTerminal(state *State) bool {
	if state == nil || !HasMeasuredUsage(state) {
		return false
	}
	return (state.chatStreamFinished && state.chatStreamUsageEnded) || state.responsesStreamEnded
}

func validProviderResponseID(value string) bool {
	if value == "" || len(value) > maxProviderResponseIDBytes || !utf8.ValidString(value) {
		return false
	}
	for index := 0; index < len(value); index++ {
		if value[index] < 0x21 || value[index] > 0x7e {
			return false
		}
	}
	return true
}

func observeProviderTemporalMetadata(state *State, created int, completed *int, fingerprint string) bool {
	if state == nil || created < 0 || completed != nil && *completed <= 0 ||
		completed != nil && created > 0 && *completed < created ||
		fingerprint != "" && !validProviderResponseID(fingerprint) {
		return false
	}
	return true
}
