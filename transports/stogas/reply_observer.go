package stogas

import (
	"bytes"
	"cmp"
	"encoding/json"
	"slices"
	"strconv"
	"time"

	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// A reply reaches the client as the provider wrote it, also with an item that the gateway does not know, a call
// that the request did not ask for or without one that it required. The provider bills such a reply, and an
// agent answers a model's mistake better than a lost reply. The gateway reads a reply for what it bills and
// records, binds what the provider encrypted to its account, and gives a stream the framing that clients need.

// maxObservedItems bounds what the gateway keeps in memory about the calls of one reply.
const maxObservedItems = 4_096

// observeChatReply reads a Chat Completions reply, or one chunk of its stream.
func observeChatReply(state *State, response *schemas.BifrostChatResponse, streaming bool) error {
	if state == nil || state.Resolution == nil || response == nil {
		return nil
	}
	if streaming {
		// Every chunk has the ID and the time of its reply, and OpenAI's Go SDK drops one with another ID.
		// Claude and Google's Developer API state no time.
		state.chatStreamObserved = true
		state.chatStreamID = cmp.Or(state.chatStreamID, response.ID)
		state.chatStreamCreated = cmp.Or(state.chatStreamCreated, response.Created, int(time.Now().Unix()))
		response.ID, response.Created = state.chatStreamID, state.chatStreamCreated
		// Core gives the usage that follows the finish reason in a choice that says nothing, and OpenAI in a
		// chunk without a choice.
		if state.chatStreamFinished && response.Usage != nil && EmptyChatChoices(response) {
			response.Choices = []schemas.BifrostResponseChoice{}
		}
		if len(response.Choices) == 0 {
			state.chatStreamUsageEnded = state.chatStreamUsageEnded || state.chatStreamFinished && response.Usage != nil
			return nil
		}
	}
	for index := range response.Choices {
		choice := &response.Choices[index]
		if stream := choice.ChatStreamResponseChoice; stream != nil && stream.Delta != nil {
			state.observeChatDelta(stream.Delta)
		}
		if whole := choice.ChatNonStreamResponseChoice; whole != nil {
			whole.StopString = nil // core's old name for the stop sequence
			if whole.Message != nil && whole.Message.ChatAssistantMessage != nil {
				state.observeChatCalls(whole.Message.ToolCalls, false)
			}
		}
		if refusal := state.geminiReplies.Refusal(stringValue(choice.FinishReason)); refusal != nil {
			choice.StopDetails = refusal
		}
		if choice.FinishReason == nil {
			continue
		}
		// vLLM and SGLang end a request that they dropped with abort, so the reply is cut, as a stream that
		// breaks off is.
		if *choice.FinishReason == "abort" {
			return ErrProviderResponseMalformed
		}
		reason := chatFinishReason(state, *choice.FinishReason)
		choice.FinishReason, state.chatFinishReason = &reason, reason
		state.chatStreamFinished = streaming
		state.chatStreamUsageEnded = streaming && response.Usage != nil
	}
	return nil
}

func (s *State) observeChatDelta(delta *schemas.ChatStreamResponseChoiceDelta) {
	// Of OpenAI's SDKs, Node's fails a stream that states no role, such as that of a reply which Gemini
	// withheld, and Python's joins a repeated one to "assistantassistant".
	delta.Role = nil
	if !s.chatStreamRoleSent {
		delta.Role = schemas.Ptr(string(schemas.ChatMessageRoleAssistant))
		s.chatStreamRoleSent = true
	}
	s.observeChatCalls(delta.ToolCalls, true)
	if delta.Content != nil {
		s.recordChatOutput(*delta.Content)
	}
	s.chatRefusal = s.chatRefusal || delta.Refusal != nil && *delta.Refusal != ""
}

// observeChatCalls keeps each tool call of a Chat Completions reply, in the order in which they start. OpenAI
// gives the calls of a whole reply no index, so they get their place.
func (s *State) observeChatCalls(calls []schemas.ChatAssistantMessageToolCall, streaming bool) {
	now := time.Now()
	for position := range calls {
		call := &calls[position]
		if !streaming {
			call.Index = uint16(position)
		}
		at := slices.IndexFunc(s.chatToolCalls, func(seen providerChatToolCall) bool { return seen.index == call.Index })
		if at < 0 {
			if at = len(s.chatToolCalls); at >= maxObservedItems {
				return
			}
			started := providerChatToolCall{index: call.Index}
			if streaming {
				started.startedAt = now
			}
			s.chatToolCalls = append(s.chatToolCalls, started)
		}
		seen := &s.chatToolCalls[at]
		if streaming {
			seen.doneAt = now
		}
		name, input := call.Function.Name, call.Function.Arguments
		// A custom tool's call holds its name and input under custom, also in a stream's later deltas, which
		// name no type (capture openai/custom-tools).
		if call.Custom != nil {
			seen.custom, name, input = true, call.Custom.Name, call.Custom.Input
		}
		seen.id = cmp.Or(seen.id, stringValue(call.ID))
		seen.name = cmp.Or(seen.name, stringValue(name))
		_, _ = seen.arguments.WriteString(input)
	}
}

// chatFinishReason returns the reason that ended a Chat Completions reply in OpenAI's words, because
// clients that know only those, such as openai-dotnet, fail on any other. Core passes on three reasons
// of Claude's that OpenAI has a word for: a refusal ends as a filtered reply does, and a full context
// window and output that never fit its schema as a full output limit does, as on Anthropic's own
// OpenAI-compatible API. A client runs a call only after tool_calls, and vLLM ends a reply to a named
// tool_choice with stop (capture chutes/tool-choice), as OpenAI once did.
func chatFinishReason(state *State, reason string) string {
	if stateUsesClaudeWire(state) {
		switch anthropicprovider.AnthropicStopReason(reason) {
		case anthropicprovider.AnthropicStopReasonRefusal:
			return "content_filter"
		case anthropicprovider.AnthropicStopReasonModelContextWindowExceeded, anthropicprovider.AnthropicStopReasonSchemaEnforcementFailed:
			return string(schemas.BifrostFinishReasonLength)
		}
	}
	if reason == string(schemas.BifrostFinishReasonStop) && len(state.chatToolCalls) > 0 {
		return string(schemas.BifrostFinishReasonToolCalls)
	}
	return reason
}

// EmptyChatChoices reports a chunk of a Chat stream whose choices say nothing, such as one for an event of
// Gemini that only its adapter reads.
func EmptyChatChoices(chunk *schemas.BifrostChatResponse) bool {
	return !slices.ContainsFunc(chunk.Choices, func(choice schemas.BifrostResponseChoice) bool { return !emptyChatChoice(choice) })
}

func emptyChatChoice(choice schemas.BifrostResponseChoice) bool {
	if choice.FinishReason != nil || choice.LogProbs != nil || choice.TextCompletionResponseChoice != nil ||
		choice.ChatNonStreamResponseChoice != nil || choice.ChatStreamResponseChoice == nil || choice.ChatStreamResponseChoice.Delta == nil {
		return false
	}
	delta := choice.ChatStreamResponseChoice.Delta
	return delta.Role == nil && delta.Content == nil && delta.Refusal == nil && delta.Audio == nil &&
		delta.Reasoning == nil && len(delta.ReasoningDetails) == 0 && len(delta.Annotations) == 0 &&
		len(delta.ToolCalls) == 0 && len(delta.ExtraContent) == 0
}

// observeResponsesReply reads a whole Responses reply, or the response that an event of a stream holds.
func observeResponsesReply(state *State, response *schemas.BifrostResponsesResponse) error {
	if state == nil || state.Resolution == nil || response == nil {
		return nil
	}
	completeClaudeReply(state, response)
	for index := range response.Output {
		state.observeResponsesItem(index, &response.Output[index], time.Time{})
	}
	return echoRequest(state, response)
}

// observeResponsesEvent reads an event of a Responses stream, and numbers those that the client gets, because it
// does not get every event that the provider sent.
func observeResponsesEvent(state *State, event *schemas.BifrostResponsesStreamResponse) error {
	if state == nil || state.Resolution == nil || event == nil {
		return nil
	}
	if eventWithoutResponsesForm(state, event) {
		return nil
	}
	event.SequenceNumber = state.responsesEvents
	state.responsesEvents++
	state.responsesStreamSeen = true
	if stateUsesClaudeWire(state) {
		// Core sends Claude's block index as content_index. Each block becomes its own output item, so its
		// content part is the item's first.
		if event.ContentIndex != nil {
			event.ContentIndex = new(0)
		}
		if event.Response != nil && event.Response.Status == nil && (event.Type == schemas.ResponsesStreamResponseTypeCreated || event.Type == schemas.ResponsesStreamResponseTypeInProgress) {
			event.Response.Status = schemas.Ptr(schemas.ResponsesResponseStatusInProgress)
		}
	}
	if event.OutputIndex != nil {
		switch event.Type {
		case schemas.ResponsesStreamResponseTypeOutputItemAdded:
			state.observeResponsesItem(*event.OutputIndex, event.Item, time.Now())
		case schemas.ResponsesStreamResponseTypeOutputItemDone:
			state.observeResponsesItem(*event.OutputIndex, event.Item, time.Now())
			state.finishToolCall(itemKey(*event.OutputIndex, event.Item), time.Now())
		}
	}
	switch event.Type {
	case schemas.ResponsesStreamResponseTypeCompleted, schemas.ResponsesStreamResponseTypeIncomplete:
		state.responsesStreamEnded = true
	}
	return observeResponsesReply(state, event.Response)
}

// itemKey names an output item in every event of its stream and in the whole reply: by its ID, or by its place
// where the provider gives it none.
func itemKey(index int, item *schemas.ResponsesMessage) string {
	if item != nil && item.ID != nil && *item.ID != "" {
		return *item.ID
	}
	return strconv.Itoa(index)
}

// observeResponsesItem counts and logs the call that an output item makes, the first time that the reply
// shows it.
func (s *State) observeResponsesItem(index int, item *schemas.ResponsesMessage, at time.Time) {
	if item == nil || item.Type == nil {
		return
	}
	key := itemKey(index, item)
	if _, seen := s.responsesItems[key]; seen || len(s.responsesItems) >= maxObservedItems {
		return
	}
	if s.responsesItems == nil {
		s.responsesItems, s.responsesCalls = map[string]struct{}{}, map[int]toolName{}
	}
	s.responsesItems[key] = struct{}{}
	// The reply that made a call of Claude's own tools counted it, and this one opens with its result alone.
	if call, _ := claudeCallBlocks(s, item); !call {
		return
	}
	call := observedToolCall{itemType: string(*item.Type), startedAt: at}
	if tool := item.ResponsesToolMessage; tool != nil {
		name := toolName{callNamespace(tool), stringValue(tool.Name)}
		s.responsesCalls[index], call.callID = name, stringValue(tool.CallID)
		// Any other item that has a name, as Claude's tool search does, names itself.
		switch *item.Type {
		case schemas.ResponsesMessageTypeFunctionCall, schemas.ResponsesMessageTypeCustomToolCall:
			call.name, call.namespace = name.name, name.namespace
		case schemas.ResponsesMessageTypeMCPCall, schemas.ResponsesMessageTypeMCPApprovalRequest:
			call.name, call.server = name.name, stringValue(tool.ServerLabel)
		case schemas.ResponsesMessageTypeMCPListTools:
			call.server = stringValue(tool.ServerLabel)
		}
	}
	switch *item.Type {
	case schemas.ResponsesMessageTypeFunctionCall, schemas.ResponsesMessageTypeCustomToolCall,
		schemas.ResponsesMessageTypeApplyPatchCall, schemas.ResponsesMessageTypeComputerCall,
		schemas.ResponsesMessageTypeShellCall, schemas.ResponsesMessageTypeToolSearchCall:
	case schemas.ResponsesMessageTypeMCPApprovalRequest:
		// The client's approval names the request. No call has run.
		call.callID = key
		s.logToolCall(key, call)
		return
	case schemas.ResponsesMessageTypeMCPListTools:
		call.callID = ""
		s.logToolCall(key, call)
		return
	case schemas.ResponsesMessageTypeWebSearchCall, schemas.ResponsesMessageTypeWebFetchCall, schemas.ResponsesMessageTypeFileSearchCall,
		schemas.ResponsesMessageTypeCodeInterpreterCall, schemas.ResponsesMessageTypeImageGenerationCall, schemas.ResponsesMessageTypeMCPCall,
		schemas.ResponsesMessageTypeProgram:
	default:
		return
	}
	s.responsesToolCalls++
	if clientCall(item) {
		s.responsesClientCalls++
	} else {
		call.callID = ""
	}
	if tool, hosted := calledHostedTool(item); hosted {
		s.recordHostedCall(tool)
		// Claude's code calls the web tools without a block in the reply where the tool leaves the results out
		// (response_inclusion), so a run counts each web tool that the request offers as called.
		if tool == catalog.HostedToolCodeInterpreter && stateUsesClaudeWire(s) {
			for _, reached := range s.Resolution.ReachedHostedTools() {
				if reached == catalog.HostedToolWebSearch || reached == catalog.HostedToolWebFetch {
					s.recordHostedCall(reached)
				}
			}
		}
	}
	s.logToolCall(key, call)
}

// claudeCallBlocks reports whether an output item holds a hosted tool's call and whether it holds
// the call's result. An item from another provider counts as both. Claude can end a reply before a
// call has its result: the next request runs a call that stands beside a call of a client's tool or
// in a paused turn (in_progress), and the end of a cut reply can cut a call (incomplete). The result
// of a call that the request sent back opens the next reply, as an item without the call.
func claudeCallBlocks(state *State, item *schemas.ResponsesMessage) (call, result bool) {
	if !stateUsesClaudeWire(state) || item == nil || item.Type == nil {
		return true, true
	}
	switch *item.Type {
	case schemas.ResponsesMessageTypeWebSearchCall, schemas.ResponsesMessageTypeWebFetchCall,
		schemas.ResponsesMessageTypeCodeInterpreterCall, schemas.ResponsesMessageTypeMCPCall, schemas.ResponsesMessageTypeToolSearchCall:
		if item.Status != nil && *item.Status == "incomplete" {
			return true, false
		}
		return anthropicprovider.ServerCallBlocks(item)
	}
	return true, true
}

// clientCall reports whether the client runs the call that an output item makes. A call that the gateway
// does not know waits for the client when it has the ID that the client's result would name.
func clientCall(item *schemas.ResponsesMessage) bool {
	call := item.ResponsesToolMessage
	switch *item.Type {
	case schemas.ResponsesMessageTypeFunctionCall, schemas.ResponsesMessageTypeCustomToolCall,
		schemas.ResponsesMessageTypeApplyPatchCall, schemas.ResponsesMessageTypeComputerCall,
		schemas.ResponsesMessageTypeLocalShellCall:
		return true
	case schemas.ResponsesMessageTypeShellCall:
		return !hostedShellCall(item)
	case schemas.ResponsesMessageTypeToolSearchCall:
		return call != nil && stringValue(call.Execution) == schemas.ToolSearchExecutionClient
	case schemas.ResponsesMessageTypeProgram, schemas.ResponsesMessageTypeAdvisorCall:
		return false
	}
	_, hosted := calledHostedTool(item)
	return !hosted && call != nil && stringValue(call.CallID) != ""
}

// calledHostedTool is the hosted tool that a reply's call item runs.
func calledHostedTool(item *schemas.ResponsesMessage) (catalog.HostedTool, bool) {
	switch *item.Type {
	case schemas.ResponsesMessageTypeWebSearchCall:
		return catalog.HostedToolWebSearch, true
	case schemas.ResponsesMessageTypeWebFetchCall:
		return catalog.HostedToolWebFetch, true
	case schemas.ResponsesMessageTypeMCPCall:
		return catalog.HostedToolMCP, true
	case schemas.ResponsesMessageTypeFileSearchCall:
		return catalog.HostedToolFileSearch, true
	case schemas.ResponsesMessageTypeCodeInterpreterCall:
		return catalog.HostedToolCodeInterpreter, true
	case schemas.ResponsesMessageTypeImageGenerationCall:
		return catalog.HostedToolImageGeneration, true
	case schemas.ResponsesMessageTypeShellCall:
		return catalog.HostedToolShell, hostedShellCall(item)
	}
	return "", false
}

// hostedShellCall reports a shell call that OpenAI runs in a container rather than the client.
func hostedShellCall(item *schemas.ResponsesMessage) bool {
	call := item.ResponsesToolMessage
	return call != nil && call.ResponsesShellCall != nil && call.Environment != nil && call.Environment.Type != "" && call.Environment.Type != "local"
}

// callNamespace returns the namespace of a call to a client tool. The namespace functions holds top-level
// tools, so it reads as none, as an empty one does.
func callNamespace(tool *schemas.ResponsesToolMessage) string {
	if tool == nil || tool.Namespace == nil || *tool.Namespace == providerutils.DefaultToolNamespace {
		return ""
	}
	return *tool.Namespace
}

// toolName names a function by its namespace, which is empty for a top-level one, and its name.
type toolName struct{ namespace, name string }

// encryptedParameters names the parameters that a declared function asks to have encrypted.
func (s *State) encryptedParameters(name toolName) []string {
	if s.encryptedTools == nil {
		s.encryptedTools = map[toolName][]string{}
		for _, entry := range s.Resolution.WireView().CallableTools() {
			if parameters := catalog.EncryptedParameters(entry.Tool); parameters != nil {
				s.encryptedTools[toolName{entry.Namespace, rawString(entry.Tool["name"])}] = parameters
			}
		}
	}
	return s.encryptedTools[name]
}

// eventWithoutResponsesForm reports a chunk that a Responses client gets no event for: a ping, the results of
// one of Claude's safeguards, the signature of its thinking, or, in a Messages stream, whose client gets
// Claude's own events, any event that core makes no other chunk of.
func eventWithoutResponsesForm(state *State, event *schemas.BifrostResponsesStreamResponse) bool {
	switch event.Type {
	case schemas.ResponsesStreamResponseTypePing, schemas.ResponsesStreamResponseTypeSafeguardsUpdate:
		return true
	case schemas.ResponsesStreamResponseTypeProviderRawEvent:
		return state.Resolution.Messages
	}
	return SignatureEvent(event)
}

// SignatureEvent reports the event in which core sends the signature of Claude's thinking on its own. The
// reasoning item holds the signature when it ends, and OpenAI's event, whose fields it has, always has a delta,
// which OpenAI's SDKs append without looking.
func SignatureEvent(event *schemas.BifrostResponsesStreamResponse) bool {
	return event.Type == schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta && event.Delta == nil
}

// completeClaudeReply fills in what core leaves out of a reply of Claude's: its object, and the status
// of one that Claude ended for a reason that a Responses status has no word for, such as a paused turn
// (pause_turn) or a pause after compaction. The reply's stop_reason tells the client why it ended.
func completeClaudeReply(state *State, response *schemas.BifrostResponsesResponse) {
	if !stateUsesClaudeWire(state) {
		return
	}
	response.Object = cmp.Or(response.Object, "response")
	if response.Status == nil && response.StopReason != nil {
		response.Status = schemas.Ptr(schemas.ResponsesResponseStatusCompleted)
	}
}

// requestEcho are the parameters of a request that a Responses reply repeats.
type requestEcho struct {
	Conversation         *schemas.ResponsesResponseConversation `json:"conversation"`
	PreviousResponseID   *string                                `json:"previous_response_id"`
	Include              []string                               `json:"include"`
	Instructions         *string                                `json:"instructions"`
	MaxOutputTokens      *int                                   `json:"max_output_tokens"`
	MaxToolCalls         *int                                   `json:"max_tool_calls"`
	Metadata             *map[string]any                        `json:"metadata"`
	ParallelToolCalls    *bool                                  `json:"parallel_tool_calls"`
	PromptCacheKey       *string                                `json:"prompt_cache_key"`
	PromptCacheRetention *string                                `json:"prompt_cache_retention"`
	PromptCacheOptions   *schemas.PromptCacheOptions            `json:"prompt_cache_options"`
	PresencePenalty      *float64                               `json:"presence_penalty"`
	FrequencyPenalty     *float64                               `json:"frequency_penalty"`
	Reasoning            *schemas.ResponsesParametersReasoning  `json:"reasoning"`
	SafetyIdentifier     *string                                `json:"safety_identifier"`
	StreamOptions        *schemas.ResponsesStreamOptions        `json:"stream_options"`
	Temperature          *float64                               `json:"temperature"`
	Text                 *schemas.ResponsesTextConfig           `json:"text"`
	TopLogProbs          *int                                   `json:"top_logprobs"`
	TopP                 *float64                               `json:"top_p"`
	ToolChoice           *schemas.ResponsesToolChoice           `json:"tool_choice"`
	Tools                []schemas.ResponsesTool                `json:"tools"`
	Truncation           *string                                `json:"truncation"`
}

// echoRequest writes the parameters that a reply repeats as the client sent them, because the provider got some
// of them in another form: a redacted text, the hash of an identifier, or a tool's credentials. A setting that
// the client left out, or that the deployment serves the request without, keeps what the provider says it ran
// with, except where the gateway sent one of its own, and so does one that lets the model choose: OpenAI
// answers the context auto and the summary auto with what it chose.
func echoRequest(state *State, response *schemas.BifrostResponsesResponse) error {
	sent, body := requestEcho{}, state.Resolution.WireView().RawBody()
	encoded, err := json.Marshal(body)
	if err != nil || json.Unmarshal(encoded, &sent) != nil {
		return ErrProviderResponseMalformed
	}
	if effort := rawString(body["reasoning.effort"]); sent.Reasoning == nil && effort != "" {
		sent.Reasoning = &schemas.ResponsesParametersReasoning{Effort: &effort}
	}
	if sent.Reasoning, sent.Text, err = state.Resolution.OwnSettings(sent.Reasoning, sent.Text); err != nil {
		return ErrProviderResponseMalformed
	}
	if own, ran := sent.Reasoning, response.Reasoning; own != nil && ran != nil {
		own.Effort, own.Mode = cmp.Or(own.Effort, ran.Effort), cmp.Or(own.Mode, ran.Mode)
		own.Context, own.Summary = cmp.Or(ran.Context, own.Context), cmp.Or(ran.Summary, own.Summary)
	}
	if own, ran := sent.Text, response.Text; own != nil && ran != nil {
		own.Format, own.Verbosity = cmp.Or(own.Format, ran.Format), cmp.Or(own.Verbosity, ran.Verbosity)
	}
	if own, ran := sent.PromptCacheOptions, response.PromptCacheOptions; own != nil && ran != nil {
		own.Mode, own.TTL = cmp.Or(own.Mode, ran.Mode), cmp.Or(own.TTL, ran.TTL)
	}
	response.Conversation = nil
	if sent.Conversation != nil {
		// OpenAI gives the conversation as an object, whichever form the request named it in.
		id := sent.Conversation.ResponsesResponseConversationStr
		if object := sent.Conversation.ResponsesResponseConversationStruct; object != nil {
			id = &object.ID
		}
		response.Conversation = &schemas.ResponsesResponseConversation{
			ResponsesResponseConversationStruct: &schemas.ResponsesResponseConversationStruct{ID: stringValue(id)},
		}
	}
	response.Instructions = nil
	if own := state.Resolution.ClientInstructions(sent.Instructions); own != nil {
		response.Instructions = &schemas.ResponsesResponseInstructions{ResponsesResponseInstructionsStr: own}
	}
	response.PreviousResponseID = sent.PreviousResponseID
	response.Include = sent.Include
	response.Metadata = cmp.Or(sent.Metadata, response.Metadata)
	response.PromptCacheKey = sent.PromptCacheKey
	response.SafetyIdentifier = sent.SafetyIdentifier
	response.StreamOptions = sent.StreamOptions
	response.Tools = redactResponsesToolCredentials(sent.Tools)

	response.Background = cmp.Or(response.Background, new(false))
	response.Store = cmp.Or(response.Store, new(state.Resolution.ProviderState().Store))
	response.MaxOutputTokens = cmp.Or(sent.MaxOutputTokens, response.MaxOutputTokens)
	response.MaxToolCalls = cmp.Or(sent.MaxToolCalls, response.MaxToolCalls)
	response.ParallelToolCalls = cmp.Or(sent.ParallelToolCalls, response.ParallelToolCalls)
	response.PromptCacheOptions = cmp.Or(sent.PromptCacheOptions, response.PromptCacheOptions)
	response.PromptCacheRetention = cmp.Or(sent.PromptCacheRetention, response.PromptCacheRetention)
	response.PresencePenalty = cmp.Or(sent.PresencePenalty, response.PresencePenalty)
	response.FrequencyPenalty = cmp.Or(sent.FrequencyPenalty, response.FrequencyPenalty)
	response.Reasoning = cmp.Or(sent.Reasoning, response.Reasoning)
	response.Temperature = cmp.Or(sent.Temperature, response.Temperature)
	response.Text = cmp.Or(sent.Text, response.Text)
	response.TopLogProbs = cmp.Or(sent.TopLogProbs, response.TopLogProbs)
	response.TopP = cmp.Or(sent.TopP, response.TopP)
	response.ToolChoice = cmp.Or(sent.ToolChoice, response.ToolChoice)
	response.Truncation = cmp.Or(sent.Truncation, response.Truncation)
	return nil
}

// FailedResponse is the response of a Responses stream that fails: its error, and what every reply repeats of
// the request. It holds no output, because the client has what had arrived.
func FailedResponse(state *State, failure schemas.ResponsesResponseError) (*schemas.BifrostResponsesResponse, error) {
	if state.Resolution.Bridged() {
		state = convertedState(state)
	}
	response := &schemas.BifrostResponsesResponse{Status: new(schemas.ResponsesResponseStatusFailed), Error: &failure}
	return response, echoRequest(state, response)
}

// ProviderStreamTerminal reports the end of a reply that states its usage. The HTTP transport can stop reading
// there: what a provider sends after it changes neither the reply nor its price.
func ProviderStreamTerminal(state *State) bool {
	return state != nil && HasMeasuredUsage(state) && (state.chatStreamFinished && state.chatStreamUsageEnded || state.responsesStreamEnded)
}

type providerChatToolCall struct {
	index uint16
	id    string
	name  string
	// custom marks a call of a custom tool, whose arguments are the free text of its input.
	custom    bool
	arguments bytes.Buffer
	// A streamed call starts with its first delta and ends with its last.
	startedAt time.Time
	doneAt    time.Time
}
