package anthropic

import (
	"cmp"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	providerUtils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
)

// Claude's own tools: a server_tool_use and its result are one Responses item, which stays
// in_progress until the result arrives, also when Claude starts several calls before the first
// result or defers a call to the next reply.

// serverCallState is what a stream's state keeps of calls and citations beside upstream's fields.
type serverCallState struct {
	// WebFetchCaller is the code that made the fetch whose result the state follows, and
	// ToolSearchCaller who started the tool search.
	WebFetchCaller, ToolSearchCaller *AnthropicToolCaller

	// AdvisorCall is the advisor's call whose result the state follows, which has only its ID where the
	// previous message holds the call.
	AdvisorCall AnthropicContentBlock

	// ServerCalls holds each web_search, web_fetch, advisor, tool search or code-execution server_tool_use
	// whose result has not arrived, by output index. Claude can start several before the first result, so
	// upstream's fields follow one call at a time, and resumeServerCall loads the call that a result
	// answers.
	ServerCalls map[int]AnthropicContentBlock

	// TextAnnotations holds the citations of each open text block, by output index.
	TextAnnotations map[int][]schemas.ResponsesOutputMessageContentTextAnnotation
}

// addCitation keeps a citation until its text block ends.
func (state *serverCallState) addCitation(outputIndex int, annotation schemas.ResponsesOutputMessageContentTextAnnotation) {
	if state.TextAnnotations == nil {
		state.TextAnnotations = make(map[int][]schemas.ResponsesOutputMessageContentTextAnnotation)
	}
	state.TextAnnotations[outputIndex] = append(state.TextAnnotations[outputIndex], annotation)
}

// openServerCall keeps a server_tool_use until its result arrives or the message ends.
func (state *AnthropicResponsesStreamState) openServerCall(call *AnthropicContentBlock, outputIndex int) {
	if state.ServerCalls == nil {
		state.ServerCalls = make(map[int]AnthropicContentBlock)
	}
	state.ServerCalls[outputIndex] = *call
}

// setServerCallInput keeps the input of an open call, which streams after the call's start.
func (state *AnthropicResponsesStreamState) setServerCallInput(outputIndex int, inputJSON string) {
	if call, open := state.ServerCalls[outputIndex]; open && inputJSON != "" {
		call.Input = json.RawMessage(inputJSON)
		state.ServerCalls[outputIndex] = call
	}
}

// resumeServerCall makes the open call at outputIndex, which a result answers, the one that the
// state follows, and reports whether this message holds that call.
func (state *AnthropicResponsesStreamState) resumeServerCall(outputIndex int) bool {
	call, open := state.ServerCalls[outputIndex]
	if !open {
		return false
	}
	delete(state.ServerCalls, outputIndex)
	switch AnthropicToolName(*call.Name) {
	case AnthropicToolNameWebSearch:
		state.WebSearchToolID, state.WebSearchOutputIndex, state.WebSearchCaller = call.ID, &outputIndex, call.Caller
		state.WebSearchQuery = schemas.Ptr(providerUtils.GetJSONField(call.Input, "query").Str)
	case AnthropicToolNameWebFetch:
		state.WebFetchToolID, state.WebFetchOutputIndex, state.WebFetchCaller = call.ID, &outputIndex, call.Caller
		state.WebFetchURL = schemas.Ptr(providerUtils.GetJSONField(call.Input, "url").Str)
	case AnthropicToolNameAdvisor:
		state.AdvisorToolID, state.AdvisorOutputIndex, state.AdvisorCall = call.ID, &outputIndex, call
	case AnthropicToolNameToolSearchRegex, AnthropicToolNameToolSearchBM25:
		state.ToolSearchToolID, state.ToolSearchOutputIndex, state.ToolSearchCaller = call.ID, &outputIndex, call.Caller
		state.ToolSearchToolName, state.ToolSearchInput = call.Name, anthropicToolSearchArguments(call.Input)
	default:
		state.CodeExecToolID, state.CodeExecOutputIndex = call.ID, &outputIndex
		state.CodeExecToolName, state.CodeExecInput = call.Name, string(call.Input)
	}
	return true
}

// startLateServerResult opens the item of a result whose server_tool_use was in the previous
// assistant message, which holds the result alone (ServerCallBlocks). The result arrives complete,
// so the item is finished from output_item.added on; the stop path of the result's block emits its
// output_item.done.
func (state *AnthropicResponsesStreamState) startLateServerResult(chunk *AnthropicStreamEvent, outputIndex int, sequenceNumber int) []*schemas.BifrostResponsesStreamResponse {
	block := chunk.ContentBlock
	switch block.Type {
	case AnthropicContentBlockTypeWebSearchToolResult:
		state.WebSearchToolID, state.WebSearchOutputIndex, state.WebSearchCaller = block.ToolUseID, &outputIndex, block.Caller
		state.WebSearchQuery, state.WebSearchResult = nil, block
	case AnthropicContentBlockTypeWebFetchToolResult:
		state.WebFetchToolID, state.WebFetchOutputIndex, state.WebFetchCaller = block.ToolUseID, &outputIndex, block.Caller
		state.WebFetchURL, state.WebFetchResult = nil, block
	case AnthropicContentBlockTypeAdvisorToolResult:
		state.AdvisorToolID, state.AdvisorOutputIndex = block.ToolUseID, &outputIndex
		state.AdvisorCall, state.AdvisorResult = AnthropicContentBlock{ID: block.ToolUseID}, block
	case AnthropicContentBlockTypeToolSearchToolResult:
		state.ToolSearchToolID, state.ToolSearchOutputIndex, state.ToolSearchCaller = block.ToolUseID, &outputIndex, nil
		state.ToolSearchToolName, state.ToolSearchInput, state.ToolSearchResult = nil, nil, block
	default:
		state.CodeExecToolID, state.CodeExecOutputIndex = block.ToolUseID, &outputIndex
		state.CodeExecToolName, state.CodeExecInput = anthropicCodeExecResultToolName(block.Type), ""
		state.CodeExecResult = block
	}
	state.ItemIDs[outputIndex] = *block.ToolUseID
	if chunk.Index != nil {
		delete(state.ContentIndexToBlockType, *chunk.Index)
	}
	items := convertAnthropicContentBlocksToResponsesMessages(nil, []AnthropicContentBlock{*block}, nil, true, "")
	return []*schemas.BifrostResponsesStreamResponse{{
		Type:           schemas.ResponsesStreamResponseTypeOutputItemAdded,
		SequenceNumber: sequenceNumber,
		OutputIndex:    schemas.Ptr(outputIndex),
		ContentIndex:   chunk.Index,
		Item:           &items[0],
	}}
}

// closeOpenCalls emits output_item.done for each server tool or MCP call that is still open when
// the message ends: Claude called it beside a client tool or the turn paused, so it runs when the
// next request sends it back and its result opens the next message, or the output limit cut the
// message inside it. The item stays in_progress, with the input that the client sends back.
func (state *AnthropicResponsesStreamState) closeOpenCalls(sequenceNumber int) []*schemas.BifrostResponsesStreamResponse {
	open := slices.Collect(maps.Keys(state.MCPCallOutputIndices))
	for index, call := range state.ServerCalls {
		items := convertAnthropicContentBlocksToResponsesMessages(nil, []AnthropicContentBlock{call}, nil, true, "")
		state.OutputItems[index] = &items[0]
		open = append(open, index)
	}
	clear(state.MCPCallOutputIndices)
	clear(state.ServerCalls)
	slices.Sort(open)
	var done []*schemas.BifrostResponsesStreamResponse
	for _, index := range open {
		if item := state.OutputItems[index]; item != nil {
			done = append(done, &schemas.BifrostResponsesStreamResponse{
				Type:           schemas.ResponsesStreamResponseTypeOutputItemDone,
				SequenceNumber: sequenceNumber + len(done),
				OutputIndex:    schemas.Ptr(index),
				Item:           cloneResponsesToolItem(item),
			})
		}
	}
	return done
}

// cloneResponsesToolItem copies an item and its tool message, which the stream hands to its
// consumer while the state keeps the original for response.completed.
func cloneResponsesToolItem(item *schemas.ResponsesMessage) *schemas.ResponsesMessage {
	cloned := *item
	if item.ResponsesToolMessage != nil {
		tool := *item.ResponsesToolMessage
		cloned.ResponsesToolMessage = &tool
	}
	return &cloned
}

// markCall puts the cache mark of a hosted tool's item on the last of its blocks: the result, or the
// call that has none.
func markCall(blocks []AnthropicContentBlock, mark *schemas.CacheControl) []AnthropicContentBlock {
	if mark != nil && len(blocks) > 0 {
		blocks[len(blocks)-1].CacheControl = mark
	}
	return blocks
}

// markHostedCalls gives each hosted tool's item of a converted request the cache mark of its blocks, as
// markCall puts it back. The call and its result are one item with one mark: the result's where both have
// one, because it covers the call too. A call and a result in messages of their own are two items with the
// same ID.
func markHostedCalls(items []schemas.ResponsesMessage, messages []AnthropicMessage) {
	calls, results := map[string]*schemas.CacheControl{}, map[string]*schemas.CacheControl{}
	for _, message := range messages {
		for _, block := range message.Content.ContentBlocks {
			switch {
			case block.CacheControl == nil:
			case block.Type == AnthropicContentBlockTypeServerToolUse, block.Type == AnthropicContentBlockTypeMCPToolUse:
				if block.ID != nil {
					calls[*block.ID] = block.CacheControl
				}
			case block.ToolUseID != nil && block.Type != AnthropicContentBlockTypeToolResult:
				results[*block.ToolUseID] = block.CacheControl
			}
		}
	}
	mark := func(item *schemas.ResponsesMessage, marks map[string]*schemas.CacheControl) {
		if item.ID != nil && item.CacheControl == nil {
			item.CacheControl = marks[*item.ID]
			delete(marks, *item.ID)
		}
	}
	for index := len(items) - 1; index >= 0 && len(results) > 0; index-- {
		mark(&items[index], results)
	}
	for index := 0; index < len(items) && len(calls) > 0; index++ {
		mark(&items[index], calls)
	}
}

// isCalledBy reports whether an item is a web tool's call that the code of the call with toolUseID made.
func isCalledBy(item *schemas.ResponsesMessage, toolUseID string) bool {
	return item.ResponsesToolMessage != nil && item.ResponsesToolMessage.Caller != nil &&
		item.ResponsesToolMessage.Caller.ToolID != nil && *item.ResponsesToolMessage.Caller.ToolID == toolUseID
}

// webFetchStatus is the status of a fetch whose result arrived.
func webFetchStatus(result *schemas.ResponsesWebFetchCall) *string {
	if result != nil && result.ErrorCode != nil {
		return schemas.Ptr("failed")
	}
	return schemas.Ptr("completed")
}

// newAnthropicWebFetchResultOnlyCall builds the web_fetch_call for a web_fetch_tool_result whose
// server_tool_use is not in the same message, as newWebSearchResultOnlyCall does for a search.
func newAnthropicWebFetchResultOnlyCall(block AnthropicContentBlock) schemas.ResponsesMessage {
	toolMsg := &schemas.ResponsesToolMessage{
		CallID:                schemas.Ptr(*block.ToolUseID),
		ResponsesWebFetchCall: convertAnthropicWebFetchResultToBifrost(&block),
	}
	if block.Caller != nil {
		toolMsg.Caller = &schemas.ResponsesToolCaller{Type: string(block.Caller.Type), ToolID: block.Caller.ToolID}
	}
	return schemas.ResponsesMessage{
		ID:                   schemas.Ptr(*block.ToolUseID),
		Type:                 schemas.Ptr(schemas.ResponsesMessageTypeWebFetchCall),
		Status:               webFetchStatus(toolMsg.ResponsesWebFetchCall),
		ResponsesToolMessage: toolMsg,
	}
}

// newAnthropicCodeExecutionResultOnlyCall builds the code_interpreter_call for a code-execution
// result whose server_tool_use is not in the same message, as newWebSearchResultOnlyCall does for a
// search. The result's type names the sub-tool, and the call has no input.
func newAnthropicCodeExecutionResultOnlyCall(block AnthropicContentBlock) schemas.ResponsesMessage {
	msgs := []schemas.ResponsesMessage{buildBifrostCodeExecutionCall(AnthropicContentBlock{
		ID: block.ToolUseID, Name: anthropicCodeExecResultToolName(block.Type), Caller: block.Caller,
	})}
	attachAnthropicCodeExecutionResult(msgs, *block.ToolUseID, block)
	return msgs[0]
}

// buildAdvisorCall converts an advisor's server_tool_use, which stays in_progress until its advisor_tool_result
// arrives (setAdvisorResult).
func buildAdvisorCall(block AnthropicContentBlock) schemas.ResponsesMessage {
	call := &schemas.ResponsesToolMessage{CallID: block.ID, Name: block.Name}
	if block.Caller != nil {
		call.Caller = &schemas.ResponsesToolCaller{Type: string(block.Caller.Type), ToolID: block.Caller.ToolID}
	}
	return schemas.ResponsesMessage{
		ID:                   block.ID,
		Type:                 schemas.Ptr(schemas.ResponsesMessageTypeAdvisorCall),
		Status:               schemas.Ptr("in_progress"),
		ResponsesToolMessage: call,
	}
}

// newAdvisorResultOnlyCall builds the advisor_call for an advisor_tool_result whose server_tool_use is not in
// the same message, as newWebSearchResultOnlyCall does for a search. It has no name.
func newAdvisorResultOnlyCall(block AnthropicContentBlock) schemas.ResponsesMessage {
	item := buildAdvisorCall(AnthropicContentBlock{ID: block.ToolUseID})
	setAdvisorResult(&item, block)
	return item
}

// attachAdvisorResult finishes the advisor_call that a result answers, and reports whether items hold it.
func attachAdvisorResult(items []schemas.ResponsesMessage, result AnthropicContentBlock) bool {
	for index := len(items) - 1; index >= 0; index-- {
		if item := &items[index]; item.Type != nil && *item.Type == schemas.ResponsesMessageTypeAdvisorCall &&
			item.ID != nil && *item.ID == *result.ToolUseID && item.ResponsesToolMessage != nil {
			setAdvisorResult(item, result)
			return true
		}
	}
	return false
}

// setAdvisorResult finishes an advisor_call with its advisor_tool_result: the advice, as text or encrypted, or
// the error of a call that failed.
func setAdvisorResult(item *schemas.ResponsesMessage, result AnthropicContentBlock) {
	advice := &schemas.ResponsesAdvisorCall{}
	if inner := getAnthropicContentObject(result.Content); inner != nil {
		advice.ResultType, advice.Text, advice.EncryptedContent = string(inner.Type), inner.Text, inner.EncryptedContent
		advice.ErrorCode, advice.StopReason = inner.ErrorCode, inner.StopReason
	}
	item.Status = schemas.Ptr("completed")
	if advice.ErrorCode != nil {
		item.Status = schemas.Ptr("failed")
	}
	item.ResponsesToolMessage.ResponsesAdvisorCall = advice
}

// buildBifrostToolSearchCall converts a tool search's server_tool_use, which stays in_progress until its
// tool_search_tool_result arrives (setToolSearchResult). OpenAI's Agents SDK waits for the client to answer a
// search that does not name the server.
func buildBifrostToolSearchCall(block AnthropicContentBlock) schemas.ResponsesMessage {
	call := &schemas.ResponsesToolMessage{
		CallID:    block.ID,
		Execution: schemas.Ptr("server"),
		Name:      block.Name,
		Arguments: anthropicToolSearchArguments(block.Input),
	}
	if block.Caller != nil {
		call.Caller = &schemas.ResponsesToolCaller{Type: string(block.Caller.Type), ToolID: block.Caller.ToolID}
	}
	return schemas.ResponsesMessage{
		ID:                   block.ID,
		Type:                 schemas.Ptr(schemas.ResponsesMessageTypeToolSearchCall),
		Status:               schemas.Ptr("in_progress"),
		ResponsesToolMessage: call,
	}
}

// newToolSearchResultOnlyCall builds the tool_search_call for a tool_search_tool_result whose
// server_tool_use is not in the same message, as newWebSearchResultOnlyCall does for a web search. It
// has neither the variant's name nor the query.
func newToolSearchResultOnlyCall(block AnthropicContentBlock) schemas.ResponsesMessage {
	item := schemas.ResponsesMessage{
		ID:                   schemas.Ptr(*block.ToolUseID),
		Type:                 schemas.Ptr(schemas.ResponsesMessageTypeToolSearchCall),
		ResponsesToolMessage: &schemas.ResponsesToolMessage{CallID: schemas.Ptr(*block.ToolUseID), Execution: schemas.Ptr("server")},
	}
	setToolSearchResult(&item, block)
	return item
}

// setToolSearchResult finishes a tool_search_call with its tool_search_tool_result: the names of the
// tools that the search loaded, an empty list when it found none, or the error of a search that failed.
func setToolSearchResult(item *schemas.ResponsesMessage, result AnthropicContentBlock) {
	if inner := getAnthropicContentObject(result.Content); inner != nil && inner.Type == AnthropicContentBlockTypeToolSearchToolResultError {
		item.Status = schemas.Ptr("failed")
		failure := &schemas.ResponsesToolMessageErrorStruct{Type: string(inner.Type), Message: inner.ErrorMessage}
		if inner.ErrorCode != nil {
			failure.Code, _ = providerUtils.MarshalSorted(*inner.ErrorCode)
		}
		item.ResponsesToolMessage.Error = &schemas.ResponsesToolMessageError{ResponsesToolMessageErrorStruct: failure}
		return
	}
	item.Status = schemas.Ptr("completed")
	names := []string{}
	for _, reference := range result.DiscoveredToolReferences() {
		if name := cmp.Or(reference.ToolName, reference.Name); name != nil {
			names = append(names, *name)
		}
	}
	item.ResponsesToolMessage.ResponsesToolSearchCall = &schemas.ResponsesToolSearchCall{ToolReferences: names}
}

// anthropicCodeExecResultToolName maps a code-execution result's outer block type to the sub-tool
// that wrote it.
func anthropicCodeExecResultToolName(result AnthropicContentBlockType) *string {
	for _, name := range []AnthropicToolName{AnthropicToolNameBashCodeExecution, AnthropicToolNameTextEditorCodeExecution} {
		if anthropicCodeExecResultBlockType(string(name)) == result {
			return schemas.Ptr(string(name))
		}
	}
	return schemas.Ptr(string(AnthropicToolNameCodeExecution))
}

// setURLCitationIndices places a url_citation annotation in the text of the block that Claude
// cites: on the cited URL where the text holds it, else across the whole text. Every url_citation
// that a client sends back needs both indices.
func setURLCitationIndices(annotation *schemas.ResponsesOutputMessageContentTextAnnotation, text string) {
	start, end := 0, len(text)
	if annotation.URL != nil && *annotation.URL != "" {
		if at := strings.Index(text, *annotation.URL); at != -1 {
			start, end = at, at+len(*annotation.URL)
		}
	}
	annotation.StartIndex, annotation.EndIndex = &start, &end
}

// ServerCallBlocks reports which blocks of a web tool's, an advisor's, a tool search's, a code execution's or an
// MCP server's call an item holds: the call (server_tool_use or mcp_tool_use), its result, or both. Anthropic defers a
// call that it writes beside a client tool's call or when a turn pauses: the call comes alone, runs
// once the next request sends it back, and its result opens the next assistant message.
func ServerCallBlocks(msg *schemas.ResponsesMessage) (call, result bool) {
	if msg == nil || msg.Type == nil || msg.ResponsesToolMessage == nil {
		return false, false
	}
	tool := msg.ResponsesToolMessage
	// A result alone has the call's ID and nothing that the call's input would set: a call that
	// Claude wrote has an action or an input, empty when the output limit cut it.
	claude := msg.ID != nil && strings.HasPrefix(*msg.ID, anthropicServerToolUseIDPrefix)
	switch *msg.Type {
	case schemas.ResponsesMessageTypeWebSearchCall:
		return !isWebSearchResultOnlyCall(msg), !isWebSearchPendingCall(msg)
	case schemas.ResponsesMessageTypeWebFetchCall:
		result = tool.ResponsesWebFetchCall != nil
		return !claude || !result || tool.Action != nil, result
	case schemas.ResponsesMessageTypeCodeInterpreterCall:
		run := tool.ResponsesCodeExecutionCall
		ran := run != nil && run.ResultType != ""
		return !claude || !ran || run.Input != nil, ran || msg.Status == nil || *msg.Status != "in_progress"
	case schemas.ResponsesMessageTypeToolSearchCall:
		result = msg.Status == nil || *msg.Status != "in_progress"
		return !claude || !result || tool.Name != nil, result
	case schemas.ResponsesMessageTypeAdvisorCall:
		result = tool.ResponsesAdvisorCall != nil
		return !claude || !result || tool.Name != nil, result
	case schemas.ResponsesMessageTypeMCPCall:
		return tool.Name != nil, tool.Output != nil || tool.Error.IsError()
	}
	return false, false
}

// markCutOutputItem marks the item that the end of a reply cut as incomplete. A call whose result
// arrived is whole, also when the reply ends right after it.
func markCutOutputItem(output []schemas.ResponsesMessage) {
	if last := len(output) - 1; last >= 0 {
		if _, result := ServerCallBlocks(&output[last]); !result {
			schemas.MarkTruncatedOutputItem(output)
		}
	}
}

// setWebSearchResult finishes a web_search_call with its web_search_tool_result: the pages that the
// search found, an empty list when it found none, or the error of a search that failed.
func setWebSearchResult(msg *schemas.ResponsesMessage, action *schemas.ResponsesWebSearchToolCallAction, resultBlock AnthropicContentBlock, includeExtendedFields bool) {
	msg.Status = schemas.Ptr("completed")
	inner := getAnthropicContentObject(resultBlock.Content)
	if inner == nil || inner.Type != AnthropicContentBlockTypeWebSearchToolResultError {
		if resultBlock.Content != nil {
			action.Sources = extractWebSearchSources(resultBlock.Content.ContentBlocks, includeExtendedFields)
		}
		return
	}
	msg.Status = schemas.Ptr("failed")
	failure := &schemas.ResponsesToolMessageErrorStruct{Type: string(inner.Type)}
	if inner.ErrorCode != nil {
		failure.Code, _ = providerUtils.MarshalSorted(*inner.ErrorCode)
	}
	msg.ResponsesToolMessage.Error = &schemas.ResponsesToolMessageError{ResponsesToolMessageErrorStruct: failure}
}

// requestHoldsAdvisorCall reports whether the body holds an earlier call of the advisor or its result.
func requestHoldsAdvisorCall(req *AnthropicMessageRequest) bool {
	for _, message := range req.Messages {
		for _, block := range message.Content.ContentBlocks {
			if block.Type == AnthropicContentBlockTypeAdvisorToolResult ||
				block.Type == AnthropicContentBlockTypeServerToolUse && block.Name != nil && *block.Name == string(AnthropicToolNameAdvisor) {
				return true
			}
		}
	}
	return false
}
