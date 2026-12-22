package gemini

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

// TestTextSignatureGoesBackOnTheLastTextPart converts an assistant message whose text Gemini signed
// back to Gemini: the signature that names no tool call returns on the message's last text part,
// and the signature of a function call stays on the call.
func TestTextSignatureGoesBackOnTheLastTextPart(t *testing.T) {
	text, call := []byte{1, 2, 3}, []byte{4, 5, 6}
	request, err := ToGeminiChatCompletionRequest(nil, &schemas.BifrostChatRequest{
		Model: "gemini-3.8-flash",
		Input: []schemas.ChatMessage{
			{Role: schemas.ChatMessageRoleUser, Content: &schemas.ChatMessageContent{ContentStr: schemas.Ptr("Hi.")}},
			{
				Role: schemas.ChatMessageRoleAssistant,
				Content: &schemas.ChatMessageContent{ContentBlocks: []schemas.ChatContentBlock{
					{Type: schemas.ChatContentBlockTypeText, Text: schemas.Ptr("Hello.")},
					{Type: schemas.ChatContentBlockTypeText, Text: schemas.Ptr("Ask me anything.")},
				}},
				ChatAssistantMessage: &schemas.ChatAssistantMessage{
					ReasoningDetails: []schemas.ChatReasoningDetails{
						{Index: 0, Type: schemas.BifrostReasoningDetailsTypeSummary, Summary: schemas.Ptr("Greet.")},
						{Index: 1, Type: schemas.BifrostReasoningDetailsTypeEncrypted, Signature: schemas.Ptr(base64.StdEncoding.EncodeToString(text))},
						{Index: 2, Type: schemas.BifrostReasoningDetailsTypeEncrypted, ID: schemas.Ptr("tool_call_call_1"), Signature: schemas.Ptr(base64.StdEncoding.EncodeToString(call))},
					},
					ToolCalls: []schemas.ChatAssistantMessageToolCall{{
						ID:       schemas.Ptr("call_1"),
						Type:     schemas.Ptr("function"),
						Function: schemas.ChatAssistantMessageToolCallFunction{Name: schemas.Ptr("get_weather"), Arguments: `{"city":"Paris"}`},
					}},
				},
			},
			{Role: schemas.ChatMessageRoleTool, ChatToolMessage: &schemas.ChatToolMessage{ToolCallID: schemas.Ptr("call_1")}, Content: &schemas.ChatMessageContent{ContentStr: schemas.Ptr("Sunny.")}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	parts := request.Contents[1].Parts
	if len(parts) != 3 || parts[0].ThoughtSignature != nil || string(parts[1].ThoughtSignature) != string(text) ||
		parts[2].FunctionCall == nil || string(parts[2].ThoughtSignature) != string(call) {
		encoded, _ := json.Marshal(parts)
		t.Fatalf("model parts = %s", encoded)
	}
}
