package anthropic

import (
	providerUtils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
)

// marshalAsWritten writes a tool with the members that core has no field for. A tool of an unknown type is those alone.
func (t AnthropicTool) marshalAsWritten() ([]byte, error) {
	written := t.AsWritten
	if t.Type == nil && t.MCPToolset == nil && t.Name == "" {
		return written, nil
	}
	t.AsWritten = nil
	data, err := t.MarshalJSON()
	if err != nil {
		return nil, err
	}
	return schemas.WithAsWritten(data, written), nil
}

// marshalContentBlocks writes the blocks of a message, those that core has no fields for as the client wrote them.
func marshalContentBlocks(blocks []AnthropicContentBlock) ([]byte, error) {
	written := false
	for i := range blocks {
		written = written || blocks[i].Type == AnthropicContentBlockTypeAsWritten
	}
	if !written {
		return providerUtils.MarshalSorted(blocks)
	}
	list := []byte{'['}
	for i := range blocks {
		data := []byte(blocks[i].AsWritten)
		if blocks[i].Type != AnthropicContentBlockTypeAsWritten {
			var err error
			if data, err = providerUtils.MarshalSorted(blocks[i]); err != nil {
				return nil, err
			}
		}
		if i > 0 {
			list = append(list, ',')
		}
		list = append(list, data...)
	}
	return append(list, ']'), nil
}

// asWrittenBlockToResponsesMessage gives a block that core has no fields for a message of its own, in its place among
// the items of its turn.
func asWrittenBlockToResponsesMessage(block *AnthropicContentBlock, role *schemas.ResponsesMessageRoleType) schemas.ResponsesMessage {
	return schemas.ResponsesMessage{
		Type: schemas.Ptr(schemas.ResponsesMessageTypeMessage), Role: role,
		Content: &schemas.ResponsesMessageContent{ContentBlocks: []schemas.ResponsesMessageContentBlock{
			{Type: schemas.ResponsesMessageContentBlockTypeAsWritten, AsWritten: block.AsWritten, CacheControl: block.CacheControl},
		}},
	}
}

// codeCallerToBifrost names the run of Claude's code that called a client's tool, or nothing for a call of Claude's
// own, which needs no caller and which an older hosting may refuse one on.
func codeCallerToBifrost(caller *AnthropicToolCaller) *schemas.ResponsesToolCaller {
	if caller == nil || caller.Type == AnthropicToolCallerTypeDirect {
		return nil
	}
	return &schemas.ResponsesToolCaller{Type: string(caller.Type), ToolID: caller.ToolID}
}

func codeCallerToAnthropic(caller *schemas.ResponsesToolCaller) *AnthropicToolCaller {
	if caller == nil {
		return nil
	}
	return &AnthropicToolCaller{Type: AnthropicToolCallerType(caller.Type), ToolID: caller.ToolID}
}
