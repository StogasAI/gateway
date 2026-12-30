package anthropic

import (
	"encoding/json"

	"github.com/bytedance/sonic"
	providerUtils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
)

// Anthropic's MCP connector as OpenAI's Responses API shapes it: an mcp_call holds the call and its
// result, and an mcp_list_tools item the tools that a server lists.

// AnthropicContentBlockTypeMCPToolListing is every tool that an MCP server lists, which the
// connector writes at the start of a reply under mcp-client-2026-09-15 and takes back.
const AnthropicContentBlockTypeMCPToolListing AnthropicContentBlockType = "mcp_tool_listing"

// finishMCPCall ends the mcp_call that an mcp_tool_result answers, with the result that the
// block's start carries whole, as OpenAI ends a call: mcp_call.completed or mcp_call.failed, then
// output_item.done with the result. A call that Anthropic deferred from the previous message has
// no item in this one, so its result opens one (newAnthropicMCPResultOnlyCall). The result
// block's stop emits nothing.
func (state *AnthropicResponsesStreamState) finishMCPCall(chunk *AnthropicStreamEvent, outputIndex int, sequenceNumber int) []*schemas.BifrostResponsesStreamResponse {
	block := *chunk.ContentBlock
	state.ContentIndexToBlockType[*chunk.Index] = AnthropicContentBlockTypeMCPToolResult
	var responses []*schemas.BifrostResponsesStreamResponse
	item := state.OutputItems[outputIndex]
	if state.MCPCallOutputIndices[outputIndex] && item != nil && item.ID != nil && *item.ID == *block.ToolUseID && item.ResponsesToolMessage != nil {
		setAnthropicMCPResult(item, block, true)
	} else {
		late := newAnthropicMCPResultOnlyCall(block, true)
		item = &late
		state.ItemIDs[outputIndex] = *block.ToolUseID
		responses = append(responses, &schemas.BifrostResponsesStreamResponse{
			Type:           schemas.ResponsesStreamResponseTypeOutputItemAdded,
			SequenceNumber: sequenceNumber,
			OutputIndex:    schemas.Ptr(outputIndex),
			ContentIndex:   chunk.Index,
			Item:           cloneResponsesToolItem(item),
		})
	}
	delete(state.MCPCallOutputIndices, outputIndex)
	state.OutputItems[outputIndex] = item
	ended := schemas.ResponsesStreamResponseTypeMCPCallCompleted
	if item.Status != nil && *item.Status == "failed" {
		ended = schemas.ResponsesStreamResponseTypeMCPCallFailed
	}
	responses = append(responses, &schemas.BifrostResponsesStreamResponse{
		Type:           ended,
		SequenceNumber: sequenceNumber + len(responses),
		OutputIndex:    schemas.Ptr(outputIndex),
		ItemID:         item.ID,
	})
	return append(responses, &schemas.BifrostResponsesStreamResponse{
		Type:           schemas.ResponsesStreamResponseTypeOutputItemDone,
		SequenceNumber: sequenceNumber + len(responses),
		OutputIndex:    schemas.Ptr(outputIndex),
		ContentIndex:   chunk.Index,
		Item:           cloneResponsesToolItem(item),
	})
}

// attachAnthropicMCPResult finishes the mcp_call that an mcp_tool_result answers in the same
// message, and reports whether messages hold that call.
func attachAnthropicMCPResult(messages []schemas.ResponsesMessage, block AnthropicContentBlock, isOutputMessage bool) bool {
	for i := len(messages) - 1; i >= 0; i-- {
		msg := &messages[i]
		if msg.Type != nil && *msg.Type == schemas.ResponsesMessageTypeMCPCall && msg.ID != nil && *msg.ID == *block.ToolUseID &&
			msg.ResponsesToolMessage != nil && msg.ResponsesToolMessage.Name != nil {
			setAnthropicMCPResult(msg, block, isOutputMessage)
			return true
		}
	}
	return false
}

// newAnthropicMCPResultOnlyCall is the mcp_call of a result whose call was in an earlier
// assistant message: Anthropic runs a call that it deferred beside a client tool's call in the
// next request, and the result opens that reply. It has the call's ID and names no tool.
func newAnthropicMCPResultOnlyCall(block AnthropicContentBlock, isOutputMessage bool) schemas.ResponsesMessage {
	msg := schemas.ResponsesMessage{
		ID:                   schemas.Ptr(*block.ToolUseID),
		Type:                 schemas.Ptr(schemas.ResponsesMessageTypeMCPCall),
		ResponsesToolMessage: &schemas.ResponsesToolMessage{},
	}
	setAnthropicMCPResult(&msg, block, isOutputMessage)
	return msg
}

// setAnthropicMCPResult records an mcp_tool_result on its mcp_call as OpenAI shapes a finished
// call. A failed call's error is an mcp_tool_execution_error that keeps the content as Anthropic
// wrote it. A successful call's output is the text of a result of one text block, "" for no
// content, and the blocks themselves otherwise. anthropicMCPResultBlock then writes the result
// back as Anthropic wrote it, as Claude's check of a conversation's earlier content requires.
func setAnthropicMCPResult(msg *schemas.ResponsesMessage, block AnthropicContentBlock, isOutputMessage bool) {
	if block.IsError != nil && *block.IsError {
		content := json.RawMessage("[]")
		if block.Content != nil {
			if encoded, err := providerUtils.MarshalSorted(block.Content); err == nil {
				content = encoded
			}
		}
		msg.Status = schemas.Ptr("failed")
		msg.ResponsesToolMessage.Error = &schemas.ResponsesToolMessageError{
			ResponsesToolMessageErrorStruct: &schemas.ResponsesToolMessageErrorStruct{Type: "mcp_tool_execution_error", Content: content},
		}
		return
	}
	msg.Status = schemas.Ptr("completed")
	output := &schemas.ResponsesToolMessageOutputStruct{}
	switch content := block.Content; {
	case content == nil || content.ContentStr == nil && len(content.ContentBlocks) == 0:
		output.ResponsesToolCallOutputStr = schemas.Ptr("")
	case content.ContentStr != nil:
		output.ResponsesToolCallOutputStr = schemas.Ptr(*content.ContentStr)
	case len(content.ContentBlocks) == 1 && content.ContentBlocks[0].Type == AnthropicContentBlockTypeText &&
		content.ContentBlocks[0].Text != nil && *content.ContentBlocks[0].Text != "" &&
		content.ContentBlocks[0].CacheControl == nil && content.ContentBlocks[0].Citations == nil:
		output.ResponsesToolCallOutputStr = schemas.Ptr(*content.ContentBlocks[0].Text)
	default:
		textType := schemas.ResponsesInputMessageContentBlockTypeText
		if isOutputMessage {
			textType = schemas.ResponsesOutputMessageContentTypeText
		}
		output.ResponsesFunctionToolCallOutputBlocks = make([]schemas.ResponsesMessageContentBlock, 0, len(content.ContentBlocks))
		for _, part := range content.ContentBlocks {
			// Anthropic documents text and, from mcp-client-2026-11-21 on, images. A block of another
			// kind keeps its type.
			block := schemas.ResponsesMessageContentBlock{Type: textType, Text: part.Text, CacheControl: part.CacheControl}
			switch part.Type {
			case AnthropicContentBlockTypeText:
			case AnthropicContentBlockTypeImage:
				block = part.toBifrostResponsesImageBlock()
			default:
				block.Type = schemas.ResponsesMessageContentBlockType(part.Type)
			}
			output.ResponsesFunctionToolCallOutputBlocks = append(output.ResponsesFunctionToolCallOutputBlocks, block)
		}
	}
	msg.ResponsesToolMessage.Output = output
}

// anthropicMCPToolListingToResponsesMessage reads the connector's list of a server's tools as the
// mcp_list_tools item that OpenAI writes for the same step. The block has no ID, so the item
// takes one from the server's name, which keeps a replayed conversation's items the same.
func anthropicMCPToolListingToResponsesMessage(block *AnthropicContentBlock) schemas.ResponsesMessage {
	tools := block.Tools
	if tools == nil {
		tools = []schemas.ResponsesMCPTool{}
	}
	server := ""
	if block.MCPServerName != nil {
		server = *block.MCPServerName
	}
	return schemas.ResponsesMessage{
		ID:   schemas.Ptr("mcpl_" + server),
		Type: schemas.Ptr(schemas.ResponsesMessageTypeMCPListTools),
		ResponsesToolMessage: &schemas.ResponsesToolMessage{
			ServerLabel:           schemas.Ptr(server),
			ResponsesMCPListTools: &schemas.ResponsesMCPListTools{Tools: tools},
		},
	}
}

// convertBifrostMCPListToolsToAnthropicBlock writes an mcp_list_tools item as the mcp_tool_listing
// block that the connector wrote. A listing that failed has no block, because the connector
// writes none for a server that it could not ask.
func convertBifrostMCPListToolsToAnthropicBlock(msg *schemas.ResponsesMessage) *AnthropicContentBlock {
	tool := msg.ResponsesToolMessage
	if tool == nil || tool.ServerLabel == nil || tool.ResponsesMCPListTools == nil || tool.Error.IsError() {
		return nil
	}
	tools := tool.ResponsesMCPListTools.Tools
	if tools == nil {
		tools = []schemas.ResponsesMCPTool{}
	}
	return &AnthropicContentBlock{Type: AnthropicContentBlockTypeMCPToolListing, MCPServerName: tool.ServerLabel, Tools: tools}
}

// convertBifrostMCPCallToAnthropicBlocks writes an mcp_call as the blocks that Anthropic wrote
// for it: the mcp_tool_use, and the mcp_tool_result once the call has run. A call that names no
// tool is the result of a call in an earlier message (newAnthropicMCPResultOnlyCall).
func convertBifrostMCPCallToAnthropicBlocks(msg *schemas.ResponsesMessage) []AnthropicContentBlock {
	if msg.ResponsesToolMessage == nil {
		return nil
	}
	var blocks []AnthropicContentBlock
	if use := convertBifrostMCPCallToAnthropicToolUse(msg); use != nil {
		blocks = append(blocks, *use)
	}
	if result := anthropicMCPResultBlock(msg); result != nil {
		blocks = append(blocks, *result)
	}
	return blocks
}

// anthropicMCPResultBlock is the mcp_tool_result of a finished mcp_call as Anthropic wrote it
// (setAnthropicMCPResult), or nil for a call that has not run.
func anthropicMCPResultBlock(msg *schemas.ResponsesMessage) *AnthropicContentBlock {
	tool := msg.ResponsesToolMessage
	if msg.ID == nil || tool.Output == nil && !tool.Error.IsError() {
		return nil
	}
	block := &AnthropicContentBlock{
		Type:      AnthropicContentBlockTypeMCPToolResult,
		ToolUseID: providerUtils.SanitizeAnthropicToolUseIDPtr(msg.ID),
		IsError:   schemas.Ptr(tool.Error.IsError()),
		Content:   &AnthropicContent{ContentBlocks: []AnthropicContentBlock{}},
	}
	text := func(value string) []AnthropicContentBlock {
		if value == "" {
			return []AnthropicContentBlock{}
		}
		return []AnthropicContentBlock{{Type: AnthropicContentBlockTypeText, Text: schemas.Ptr(value)}}
	}
	switch {
	case tool.Error.IsError():
		if failure := tool.Error.ResponsesToolMessageErrorStruct; failure != nil && len(failure.Content) > 0 {
			var content AnthropicContent
			if sonic.Unmarshal(failure.Content, &content) == nil {
				block.Content = &content
				break
			}
		}
		block.Content.ContentBlocks = text(tool.Error.Text())
	case tool.Output.ResponsesToolCallOutputStr != nil:
		block.Content.ContentBlocks = text(*tool.Output.ResponsesToolCallOutputStr)
	default:
		for _, part := range tool.Output.ResponsesFunctionToolCallOutputBlocks {
			result := AnthropicContentBlock{Type: AnthropicContentBlockTypeText, Text: part.Text, CacheControl: part.CacheControl}
			if image := convertContentBlockToAnthropic(part); image != nil && image.Type == AnthropicContentBlockTypeImage {
				result = *image
			}
			block.Content.ContentBlocks = append(block.Content.ContentBlocks, result)
		}
	}
	return block
}

// requestHoldsMCPToolListing reports whether the body holds what only mcp-client-2026-09-15
// takes: a tool listing that the connector wrote in an earlier reply, or a toolset that pins its
// tools. Anthropic refuses both under the older value.
func requestHoldsMCPToolListing(req *AnthropicMessageRequest) bool {
	for _, tool := range req.Tools {
		if tool.MCPToolset != nil && tool.MCPToolset.Tools != nil {
			return true
		}
	}
	for _, message := range req.Messages {
		for _, block := range message.Content.ContentBlocks {
			if block.Type == AnthropicContentBlockTypeMCPToolListing {
				return true
			}
		}
	}
	return false
}

// requestHoldsMCPCall reports whether the body holds an earlier call of an MCP server, which Claude
// takes only under a version of the connector, also in a request that names no server.
func requestHoldsMCPCall(req *AnthropicMessageRequest) bool {
	for _, message := range req.Messages {
		for _, block := range message.Content.ContentBlocks {
			if block.Type == AnthropicContentBlockTypeMCPToolUse || block.Type == AnthropicContentBlockTypeMCPToolResult {
				return true
			}
		}
	}
	return false
}
