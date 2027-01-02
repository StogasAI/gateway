package stogas

import (
	"bytes"
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"

	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	bedrockprovider "github.com/maximhq/bifrost/core/providers/bedrock"
	geminiprovider "github.com/maximhq/bifrost/core/providers/gemini"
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

// replyReader reads the reply to a request, whole or as its stream arrives. It gives the reply the form that
// clients need, and keeps what the gateway checks, bills and records of it.
type replyReader struct {
	resolution *catalog.ResolvedRequest
	// bedrock completes a reply of one of Bedrock's OpenAI APIs, and gemini one of Gemini's. Core has both. Each
	// is nil, and then has nothing to say of a reply, for any other pair.
	bedrock *bedrockprovider.OpenAIReplies
	gemini  *geminiprovider.ChatReplies

	chat      chatReply
	responses responsesReply
	// hostedCalls counts the calls of hosted tools, each once, also where a stream shows it again at its end,
	// and hostedTools holds the tools that they call.
	hostedCalls int
	hostedTools map[catalog.HostedTool]bool
	log         toolCallLog

	// encryptedTools holds the parameters that each function of the request asks to have encrypted, and
	// outputFormat the JSON text that the request asks for. Each is read once something needs it.
	encryptedTools map[toolName][]string
	outputFormat   *structuredOutput
}

// chatReply is what a reader keeps of a Chat Completions reply.
type chatReply struct {
	// streamed says that a stream has begun, finished that it gave its finish reason, and usageEnded that the
	// usage came with it or after it.
	streamed, finished, usageEnded bool
	// id and created are those of every chunk of a stream, and roleSent says that a chunk had the role.
	id       string
	created  int
	roleSent bool

	calls        []providerChatToolCall // in the order in which they start
	finishReason string
	refused      bool
	// text keeps streamed content for the check of structured output up to its size bound, and long records
	// content past that bound.
	text *bytes.Buffer
	long bool
}

// responsesReply is what a reader keeps of a Responses reply.
type responsesReply struct {
	// streamed says that a stream has begun, and ended that it gave the event that ends its reply.
	streamed, ended bool
	events          int // that the client got
	// items names the output items that were read (itemKey), and functions the function that the call at a
	// place in the output calls.
	items     map[string]struct{}
	functions map[int]toolName
	// clientCalls counts the calls that the client runs, each once.
	clientCalls int
}

func newReplyReader(resolution *catalog.ResolvedRequest) *replyReader {
	return &replyReader{resolution: resolution, bedrock: newBedrockReplies(resolution), gemini: newGeminiReplies(resolution)}
}

// converted is the reader of a bridged request's reply once package bridge has converted it to the interface
// that the client called: it reads the request as the client sent it.
func (r *replyReader) converted() *replyReader {
	return &replyReader{resolution: r.resolution.ClientView()}
}

// ended reports a stream that ended as its interface ends one, and cut one that broke off before that.
func (r *replyReader) ended() bool { return r.chat.finished || r.responses.ended }

func (r *replyReader) cut() bool {
	return r.chat.streamed && !r.chat.finished || r.responses.streamed && !r.responses.ended
}

// clientCalls counts the calls that the reply asks the client to run, each once.
func (r *replyReader) clientCalls() int { return r.responses.clientCalls + len(r.chat.calls) }

// called reports whether the reply calls a hosted tool.
func (r *replyReader) called(tool catalog.HostedTool) bool { return r.hostedTools[tool] }

// callHosted notes that the reply calls a hosted tool.
func (r *replyReader) callHosted(tool catalog.HostedTool) {
	if r.hostedTools == nil {
		r.hostedTools = make(map[catalog.HostedTool]bool)
	}
	r.hostedTools[tool] = true
}

// read reads a whole reply, which holds one of the forms that the gateway serves.
func (r *replyReader) read(reply *schemas.BifrostResponse) error {
	if reply == nil || !oneOf(reply.ChatResponse != nil, reply.ResponsesResponse != nil, reply.ResponsesStreamResponse != nil) {
		return ErrProviderResponseMalformed
	}
	switch {
	case reply.ChatResponse != nil:
		return r.readChat(reply.ChatResponse, false)
	case reply.ResponsesResponse != nil:
		return r.readResponses(reply.ResponsesResponse)
	default:
		return r.readEvent(reply.ResponsesStreamResponse)
	}
}

// readChat reads a Chat Completions reply, or one chunk of its stream.
func (r *replyReader) readChat(response *schemas.BifrostChatResponse, streaming bool) error {
	keepChatFields(response, streaming)
	reply := &r.chat
	if streaming {
		// Every chunk has the ID and the time of its reply, and OpenAI's Go SDK drops one with another ID.
		// Claude and Google's Developer API state no time.
		reply.streamed = true
		reply.id = cmp.Or(reply.id, response.ID)
		reply.created = cmp.Or(reply.created, response.Created, int(time.Now().Unix()))
		response.ID, response.Created = reply.id, reply.created
		// Core gives the usage that follows the finish reason in a choice that says nothing, and OpenAI in a
		// chunk without a choice.
		if reply.finished && response.Usage != nil && EmptyChatChoices(response) {
			response.Choices = []schemas.BifrostResponseChoice{}
		}
		if len(response.Choices) == 0 {
			reply.usageEnded = reply.usageEnded || reply.finished && response.Usage != nil
			return nil
		}
	}
	for index := range response.Choices {
		choice := &response.Choices[index]
		if stream := choice.ChatStreamResponseChoice; stream != nil && stream.Delta != nil {
			r.readChatDelta(stream.Delta)
		}
		if whole := choice.ChatNonStreamResponseChoice; whole != nil && whole.Message != nil && whole.Message.ChatAssistantMessage != nil {
			r.readChatCalls(whole.Message.ToolCalls, false)
		}
		if refusal := r.gemini.Refusal(stringValue(choice.FinishReason)); refusal != nil {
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
		reason := r.chatFinishReason(*choice.FinishReason)
		choice.FinishReason, reply.finishReason = &reason, reason
		reply.finished = streaming
		reply.usageEnded = streaming && response.Usage != nil
	}
	return nil
}

// keepChatFields leaves in a reply the fields that the gateway documents, which its receipt signs (the SDK's
// receipt/chat.rs). Core also reads those of features that no request can ask for: Perplexity's sources, audio, Azure's
// answers from a customer's own data, Together's copy of the text, the signatures that Google and Databricks write beside
// a call, and the format of MiniMax's reasoning. Nothing redacts or screens them. Some providers also leave out the
// constant object, and some repeat the ID and the name of a call as empty texts in its later pieces.
func keepChatFields(response *schemas.BifrostChatResponse, streaming bool) {
	response.Object = "chat.completion"
	if streaming {
		response.Object = "chat.completion.chunk"
	}
	response.SearchResults, response.Videos, response.Citations = nil, nil, nil
	keep := func(calls []schemas.ChatAssistantMessageToolCall, reasoning []schemas.ChatReasoningDetails) {
		stated := func(text *string) *string {
			if stringValue(text) == "" {
				return nil
			}
			return text
		}
		for index := range calls {
			call := &calls[index]
			call.ID, call.Type, call.Function.Name = stated(call.ID), stated(call.Type), stated(call.Function.Name)
			if call.Custom != nil {
				call.Custom.Name = stated(call.Custom.Name)
			}
			call.ExtraContent, call.ThoughtSignature = nil, nil
		}
		for index := range reasoning {
			reasoning[index].ID, reasoning[index].Format = stated(reasoning[index].ID), nil
		}
	}
	for index := range response.Choices {
		choice := &response.Choices[index]
		choice.TextCompletionResponseChoice = nil
		if choice.LogProbs != nil {
			choice.LogProbs.TextCompletionLogProb = nil
		}
		if stream := choice.ChatStreamResponseChoice; stream != nil && stream.Delta != nil {
			stream.Delta.Audio, stream.Delta.Context, stream.Delta.ExtraContent = nil, nil, nil
			keep(stream.Delta.ToolCalls, stream.Delta.ReasoningDetails)
		}
		if whole := choice.ChatNonStreamResponseChoice; whole != nil {
			whole.StopString = nil // core's old name for the stop sequence
			if whole.Message != nil && whole.Message.ChatAssistantMessage != nil {
				whole.Message.Name, whole.Message.Audio, whole.Message.Context = nil, nil, nil
				keep(whole.Message.ToolCalls, whole.Message.ReasoningDetails)
			}
		}
	}
}

func (r *replyReader) readChatDelta(delta *schemas.ChatStreamResponseChoiceDelta) {
	// Of OpenAI's SDKs, Node's fails a stream that states no role, such as that of a reply which Gemini
	// withheld, and Python's joins a repeated one to "assistantassistant".
	delta.Role = nil
	if !r.chat.roleSent {
		delta.Role = schemas.Ptr(string(schemas.ChatMessageRoleAssistant))
		r.chat.roleSent = true
	}
	r.readChatCalls(delta.ToolCalls, true)
	if delta.Content != nil {
		r.keepChatText(*delta.Content)
	}
	r.chat.refused = r.chat.refused || delta.Refusal != nil && *delta.Refusal != ""
}

// readChatCalls keeps each tool call of a Chat Completions reply, in the order in which they start. OpenAI
// gives the calls of a whole reply no index, so they get their place.
func (r *replyReader) readChatCalls(calls []schemas.ChatAssistantMessageToolCall, streaming bool) {
	now := time.Now()
	for position := range calls {
		call := &calls[position]
		if !streaming {
			call.Index = uint16(position)
		}
		at := slices.IndexFunc(r.chat.calls, func(seen providerChatToolCall) bool { return seen.index == call.Index })
		if at < 0 {
			if at = len(r.chat.calls); at >= maxObservedItems {
				return
			}
			started := providerChatToolCall{index: call.Index}
			if streaming {
				started.startedAt = now
			}
			r.chat.calls = append(r.chat.calls, started)
		}
		seen := &r.chat.calls[at]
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
func (r *replyReader) chatFinishReason(reason string) string {
	if r.resolution.UsesClaudeWire() {
		switch anthropicprovider.AnthropicStopReason(reason) {
		case anthropicprovider.AnthropicStopReasonRefusal:
			return "content_filter"
		case anthropicprovider.AnthropicStopReasonModelContextWindowExceeded, anthropicprovider.AnthropicStopReasonSchemaEnforcementFailed:
			return string(schemas.BifrostFinishReasonLength)
		}
	}
	if reason == string(schemas.BifrostFinishReasonStop) && len(r.chat.calls) > 0 {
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
	if choice.FinishReason != nil || choice.LogProbs != nil || choice.ChatNonStreamResponseChoice != nil ||
		choice.ChatStreamResponseChoice == nil || choice.ChatStreamResponseChoice.Delta == nil {
		return false
	}
	delta := choice.ChatStreamResponseChoice.Delta
	return delta.Role == nil && delta.Content == nil && delta.Refusal == nil && delta.Reasoning == nil &&
		len(delta.ReasoningDetails) == 0 && len(delta.Annotations) == 0 && len(delta.ToolCalls) == 0
}

// readResponses reads a whole Responses reply, or the response that an event of a stream holds.
func (r *replyReader) readResponses(response *schemas.BifrostResponsesResponse) error {
	if response == nil {
		return nil
	}
	r.completeClaudeReply(response)
	for index := range response.Output {
		r.readItem(index, &response.Output[index], time.Time{})
	}
	return echoRequest(r.resolution, response)
}

// readEvent reads an event of a Responses stream, and numbers those that the client gets, because it
// does not get every event that the provider sent.
func (r *replyReader) readEvent(event *schemas.BifrostResponsesStreamResponse) error {
	if r.withoutResponsesForm(event) {
		return nil
	}
	event.SequenceNumber = r.responses.events
	r.responses.events++
	r.responses.streamed = true
	if r.resolution.UsesClaudeWire() {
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
			r.readItem(*event.OutputIndex, event.Item, time.Now())
		case schemas.ResponsesStreamResponseTypeOutputItemDone:
			r.readItem(*event.OutputIndex, event.Item, time.Now())
			r.log.end(itemKey(*event.OutputIndex, event.Item), time.Now())
		}
	}
	switch event.Type {
	case schemas.ResponsesStreamResponseTypeCompleted, schemas.ResponsesStreamResponseTypeIncomplete:
		r.responses.ended = true
	}
	return r.readResponses(event.Response)
}

// itemKey names an output item in every event of its stream and in the whole reply: by its ID, or by its place
// where the provider gives it none.
func itemKey(index int, item *schemas.ResponsesMessage) string {
	if item != nil && item.ID != nil && *item.ID != "" {
		return *item.ID
	}
	return strconv.Itoa(index)
}

// readItem counts and logs the call that an output item makes, the first time that the reply
// shows it.
func (r *replyReader) readItem(index int, item *schemas.ResponsesMessage, at time.Time) {
	if item == nil || item.Type == nil {
		return
	}
	switch *item.Type {
	case schemas.ResponsesMessageTypeVideoReadCall, schemas.ResponsesMessageTypeVideoMetadataCall:
		// OpenAI's first event of the call does not say yet whether the client runs it (capture openai/video-read).
		if item.ResponsesToolMessage == nil || item.Execution == nil {
			return
		}
	}
	key := itemKey(index, item)
	reply := &r.responses
	if _, seen := reply.items[key]; seen || len(reply.items) >= maxObservedItems {
		return
	}
	if reply.items == nil {
		reply.items, reply.functions = map[string]struct{}{}, map[int]toolName{}
	}
	reply.items[key] = struct{}{}
	// The reply that made a call of Claude's own tools counted it, and this one opens with its result alone.
	if call, _ := r.claudeCallBlocks(item); !call {
		return
	}
	call := observedToolCall{itemType: string(*item.Type), startedAt: at}
	if tool := item.ResponsesToolMessage; tool != nil {
		name := toolName{callNamespace(tool), stringValue(tool.Name)}
		reply.functions[index], call.callID = name, stringValue(tool.CallID)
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
		schemas.ResponsesMessageTypeShellCall, schemas.ResponsesMessageTypeToolSearchCall,
		schemas.ResponsesMessageTypeVideoReadCall, schemas.ResponsesMessageTypeVideoMetadataCall:
	case schemas.ResponsesMessageTypeMCPApprovalRequest:
		// The client's approval names the request. No call has run.
		call.callID = key
		r.log.add(key, call)
		return
	case schemas.ResponsesMessageTypeMCPListTools:
		call.callID = ""
		r.log.add(key, call)
		return
	case schemas.ResponsesMessageTypeWebSearchCall, schemas.ResponsesMessageTypeWebFetchCall, schemas.ResponsesMessageTypeFileSearchCall,
		schemas.ResponsesMessageTypeCodeInterpreterCall, schemas.ResponsesMessageTypeImageGenerationCall, schemas.ResponsesMessageTypeMCPCall,
		schemas.ResponsesMessageTypeProgram:
	default:
		return
	}
	if clientCall(item) {
		reply.clientCalls++
	} else {
		r.hostedCalls++
		call.callID = ""
	}
	if tool, hosted := calledHostedTool(item); hosted {
		r.callHosted(tool)
		// Claude's code calls the web tools without a block in the reply where the tool leaves the results out
		// (response_inclusion), so a run counts each web tool that the request offers as called.
		if tool == catalog.HostedToolCodeInterpreter && r.resolution.UsesClaudeWire() {
			for _, reached := range r.resolution.ReachedHostedTools() {
				if reached == catalog.HostedToolWebSearch || reached == catalog.HostedToolWebFetch {
					r.callHosted(reached)
				}
			}
		}
	}
	r.log.add(key, call)
}

// claudeCallBlocks reports whether an output item holds a hosted tool's call and whether it holds
// the call's result. An item from another provider counts as both. Claude can end a reply before a
// call has its result: the next request runs a call that stands beside a call of a client's tool or
// in a paused turn (in_progress), and the end of a cut reply can cut a call (incomplete). The result
// of a call that the request sent back opens the next reply, as an item without the call.
func (r *replyReader) claudeCallBlocks(item *schemas.ResponsesMessage) (call, result bool) {
	if !r.resolution.UsesClaudeWire() {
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

// clientCall reports whether an output item waits for the client: for the result of a call that the client
// runs, or for its approval. A call that the gateway does not know waits when it has the ID that the client's
// result would name.
func clientCall(item *schemas.ResponsesMessage) bool {
	call := item.ResponsesToolMessage
	switch *item.Type {
	case schemas.ResponsesMessageTypeFunctionCall, schemas.ResponsesMessageTypeCustomToolCall,
		schemas.ResponsesMessageTypeApplyPatchCall, schemas.ResponsesMessageTypeComputerCall,
		schemas.ResponsesMessageTypeLocalShellCall, schemas.ResponsesMessageTypeMCPApprovalRequest:
		return true
	case schemas.ResponsesMessageTypeShellCall:
		return !hostedShellCall(item)
	case schemas.ResponsesMessageTypeToolSearchCall, schemas.ResponsesMessageTypeVideoReadCall, schemas.ResponsesMessageTypeVideoMetadataCall:
		return call != nil && stringValue(call.Execution) == catalog.ExecutionClient
	case schemas.ResponsesMessageTypeProgram, schemas.ResponsesMessageTypeAdvisorCall:
		return false
	}
	_, hosted := calledHostedTool(item)
	return !hosted && call != nil && stringValue(call.CallID) != "" && strings.HasSuffix(string(*item.Type), "_call")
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

// withoutResponsesForm reports a chunk that a Responses client gets no event for: a ping, the results of
// one of Claude's safeguards, the signature of its thinking, or, in a Messages stream, whose client gets
// Claude's own events, any event that core makes no other chunk of.
func (r *replyReader) withoutResponsesForm(event *schemas.BifrostResponsesStreamResponse) bool {
	switch event.Type {
	case schemas.ResponsesStreamResponseTypePing, schemas.ResponsesStreamResponseTypeSafeguardsUpdate:
		return true
	case schemas.ResponsesStreamResponseTypeProviderRawEvent:
		return r.resolution.Messages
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
func (r *replyReader) completeClaudeReply(response *schemas.BifrostResponsesResponse) {
	if !r.resolution.UsesClaudeWire() {
		return
	}
	response.Object = cmp.Or(response.Object, "response")
	if response.Status == nil && response.StopReason != nil {
		response.Status = schemas.Ptr(schemas.ResponsesResponseStatusCompleted)
	}
}

// ProviderStreamTerminal reports the end of a reply that states its usage. The HTTP transport can stop reading
// there: what a provider sends after it changes neither the reply nor its price.
func ProviderStreamTerminal(state *State) bool {
	return HasMeasuredUsage(state) && (state.reply.chat.finished && state.reply.chat.usageEnded || state.reply.responses.ended)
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
