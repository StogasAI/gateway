package schemas

import (
	"encoding/json"

	"github.com/tidwall/gjson"
)

// A provider can have a tool, a field of a tool, a block of a message or an item of a conversation that this version of
// Bifrost has no field for, such as one that it released yesterday. AsWritten carries it to a provider of the same
// interface as the client wrote it. No conversion to another interface reads it.
//
// A tool or a block of an unknown type has the type "as_written" and is AsWritten alone. A known tool holds in AsWritten
// only its members that hold something unknown, which replace its typed members of those names.
const (
	ResponsesToolTypeAsWritten                ResponsesToolType                = "as_written"
	ResponsesMessageContentBlockTypeAsWritten ResponsesMessageContentBlockType = "as_written"
)

// WrittenType returns the type of a tool, which one of an unknown type holds in what the client wrote.
func (t ResponsesTool) WrittenType() string {
	if t.Type == ResponsesToolTypeAsWritten {
		return gjson.GetBytes(t.AsWritten, "type").String()
	}
	return string(t.Type)
}

// WithAsWritten returns an encoded object with the members of asWritten, which replace those of the same name.
func WithAsWritten(object []byte, asWritten json.RawMessage) []byte {
	if len(asWritten) == 0 {
		return object
	}
	written := gjson.ParseBytes(asWritten)
	replaced := map[string]bool{}
	written.ForEach(func(name, _ gjson.Result) bool {
		replaced[name.String()] = true
		return true
	})
	joined := append(make([]byte, 0, len(object)+len(asWritten)), '{')
	add := func(name, value gjson.Result) bool {
		if len(joined) > 1 {
			joined = append(joined, ',')
		}
		joined = append(append(append(joined, name.Raw...), ':'), value.Raw...)
		return true
	}
	gjson.ParseBytes(object).ForEach(func(name, value gjson.Result) bool {
		return replaced[name.String()] || add(name, value)
	})
	written.ForEach(add)
	return append(joined, '}')
}

// isUnknownItem reports whether t is an item type that ResponsesMessage has no fields for. Its bytes are kept
// (rawPreserved), so that a client gets a provider's new item whole and can send it back.
func isUnknownItem(t string) bool {
	switch ResponsesMessageType(t) {
	case "", ResponsesMessageTypeMessage, ResponsesMessageTypeFileSearchCall, ResponsesMessageTypeComputerCall,
		ResponsesMessageTypeComputerCallOutput, ResponsesMessageTypeWebSearchCall, ResponsesMessageTypeWebFetchCall,
		ResponsesMessageTypeFunctionCall, ResponsesMessageTypeFunctionCallOutput, ResponsesMessageTypeCodeInterpreterCall,
		ResponsesMessageTypeLocalShellCall, ResponsesMessageTypeLocalShellCallOutput, ResponsesMessageTypeShellCall,
		ResponsesMessageTypeShellCallOutput, ResponsesMessageTypeApplyPatchCall, ResponsesMessageTypeApplyPatchCallOutput,
		ResponsesMessageTypeMCPCall, ResponsesMessageTypeCustomToolCall, ResponsesMessageTypeCustomToolCallOutput,
		ResponsesMessageTypeImageGenerationCall, ResponsesMessageTypeMCPListTools, ResponsesMessageTypeMCPApprovalRequest,
		ResponsesMessageTypeMCPApprovalResponses, ResponsesMessageTypeReasoning, ResponsesMessageTypeItemReference,
		ResponsesMessageTypeRefusal, ResponsesMessageTypeCompaction, ResponsesMessageTypeAdvisorCall,
		ResponsesMessageTypeAgentMessage:
		return false
	}
	return true
}
