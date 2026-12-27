package anthropic

import (
	"context"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"

	"github.com/maximhq/bifrost/core/schemas"
)

// A system message after tool results follows the user message that carries them, and
// consecutive system messages form one section, so all of them keep role:"system".
func TestToAnthropicChatRequest_MidConversationSystem_AfterToolResultsAndInGroups(t *testing.T) {
	text := func(value string) *schemas.ChatMessageContent {
		return &schemas.ChatMessageContent{ContentStr: schemas.Ptr(value)}
	}
	ctx, cancel := schemas.NewBifrostContextWithCancel(context.Background())
	defer cancel()
	result, err := ToAnthropicChatRequest(ctx, &schemas.BifrostChatRequest{
		Provider: schemas.Anthropic,
		Model:    "claude-opus-5-5",
		Input: []schemas.ChatMessage{
			{Role: schemas.ChatMessageRoleUser, Content: text("Weather in Paris?")},
			{Role: schemas.ChatMessageRoleAssistant, ChatAssistantMessage: &schemas.ChatAssistantMessage{ToolCalls: []schemas.ChatAssistantMessageToolCall{{
				ID:       schemas.Ptr("toolu_01"),
				Type:     schemas.Ptr(string(schemas.ChatToolTypeFunction)),
				Function: schemas.ChatAssistantMessageToolCallFunction{Name: schemas.Ptr("get_weather"), Arguments: `{"city":"Paris"}`},
			}}}},
			{Role: schemas.ChatMessageRoleTool, Content: text("18C"), ChatToolMessage: &schemas.ChatToolMessage{ToolCallID: schemas.Ptr("toolu_01")}},
			{Role: schemas.ChatMessageRoleSystem, Content: text("Answer in French.")},
			{Role: schemas.ChatMessageRoleDeveloper, Content: text("Keep it short.")},
			{Role: schemas.ChatMessageRoleAssistant, Content: text("Il fait 18 degrés.")},
			{Role: schemas.ChatMessageRoleUser, Content: text("Merci")},
			{Role: schemas.ChatMessageRoleSystem, Content: text("Stay in French.")},
		},
		Params: &schemas.ChatParameters{MaxCompletionTokens: schemas.Ptr(1024)},
	})
	if err != nil {
		t.Fatal(err)
	}
	var roles []AnthropicMessageRole
	for _, message := range result.Messages {
		roles = append(roles, message.Role)
	}
	user, assistant, system := AnthropicMessageRoleUser, AnthropicMessageRoleAssistant, AnthropicMessageRoleSystem
	assert.Equal(t, []AnthropicMessageRole{user, assistant, user, system, system, assistant, user, system}, roles)
}

// The assistant turn that follows a system message in Responses input can open with reasoning
// or a tool call, which become blocks of the assistant message, so the system message keeps
// role:"system" before them too, as it did when it was the last item.
func TestToAnthropicResponsesRequest_MidConversationSystem_BeforeReasoningAndToolCalls(t *testing.T) {
	message := func(role schemas.ResponsesMessageRoleType, text string) schemas.ResponsesMessage {
		return schemas.ResponsesMessage{
			Type:    schemas.Ptr(schemas.ResponsesMessageTypeMessage),
			Role:    schemas.Ptr(role),
			Content: &schemas.ResponsesMessageContent{ContentStr: schemas.Ptr(text)},
		}
	}
	reasoning := schemas.ResponsesMessage{
		Type:               schemas.Ptr(schemas.ResponsesMessageTypeReasoning),
		ResponsesReasoning: &schemas.ResponsesReasoning{Summary: []schemas.ResponsesReasoningSummary{}, EncryptedContent: schemas.Ptr("sig-plan")},
	}
	call := schemas.ResponsesMessage{
		Type:                 schemas.Ptr(schemas.ResponsesMessageTypeFunctionCall),
		ResponsesToolMessage: &schemas.ResponsesToolMessage{CallID: schemas.Ptr("toolu_01"), Name: schemas.Ptr("get_weather"), Arguments: schemas.Ptr(`{"city":"Paris"}`)},
	}
	output := schemas.ResponsesMessage{
		Type:                 schemas.Ptr(schemas.ResponsesMessageTypeFunctionCallOutput),
		ResponsesToolMessage: &schemas.ResponsesToolMessage{CallID: schemas.Ptr("toolu_01"), Output: &schemas.ResponsesToolMessageOutputStruct{ResponsesToolCallOutputStr: schemas.Ptr("18C")}},
	}
	for name, turn := range map[string][]schemas.ResponsesMessage{
		"reasoning": {reasoning, call},
		"tool call": {call},
	} {
		t.Run(name, func(t *testing.T) {
			input := append([]schemas.ResponsesMessage{
				message(schemas.ResponsesInputMessageRoleUser, "Weather in Paris?"),
				message(schemas.ResponsesInputMessageRoleDeveloper, "Answer in French."),
			}, turn...)
			input = append(input, output)
			result, err := ToAnthropicResponsesRequest(&schemas.BifrostContext{}, &schemas.BifrostResponsesRequest{
				Provider: schemas.Anthropic,
				Model:    "claude-opus-5-5",
				Input:    input,
				Params:   &schemas.ResponsesParameters{MaxOutputTokens: schemas.Ptr(1024)},
			})
			require.NoError(t, err)
			var roles []AnthropicMessageRole
			for _, message := range result.Messages {
				roles = append(roles, message.Role)
			}
			assert.Equal(t, []AnthropicMessageRole{AnthropicMessageRoleUser, AnthropicMessageRoleSystem, AnthropicMessageRoleAssistant, AnthropicMessageRoleUser}, roles)
		})
	}
}

// A system message for one turn goes back as Claude's client wrote it, with the beta that it needs. A model
// that takes no system message inside a conversation reads it in the user's turn, and like any other Claude
// no longer once a user message follows it. So does a model that takes one, where the client put it in a
// place that Anthropic refuses.
func TestRoundTrip_SystemMessagesForOneTurn(t *testing.T) {
	const (
		call    = `{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"read","input":{}}]}`
		result  = `{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"r"}]}`
		turns   = `{"role":"user","content":"go"},{"role":"system","clear_at":"next_user_message","content":[{"type":"text","text":"Be brief."},{"type":"text","text":"Read."}]},` + call + `,` + result
		oldTurn = `{"role":"user","content":[{"type":"text","text":"go"}]},` + call
	)
	for name, test := range map[string]struct{ model, messages, want string }{
		"kept": {"claude-opus-5-5", turns + `,{"role":"system","clear_at":"next_user_message","content":"Be kind."}`,
			`[{"role":"user","content":[{"type":"text","text":"go"}]},
				{"role":"system","clear_at":"next_user_message","content":[{"type":"text","text":"Be brief."}]},
				{"role":"system","clear_at":"next_user_message","content":[{"type":"text","text":"Read."}]},` + call + `,` + result + `,
				{"role":"system","clear_at":"next_user_message","content":"Be kind."}]`},
		"cleared for an older model": {"claude-haiku-4-5", turns, `[` + oldTurn + `,` + result + `]`},
		"read by an older model": {"claude-haiku-4-5", turns + `,{"role":"system","clear_at":"next_user_message","content":"Be kind."}`,
			`[` + oldTurn + `,{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"r"},
				{"type":"text","text":"<system-reminder>\nBe kind.\n</system-reminder>"}]}]`},
		"read by an older model in every turn": {"claude-haiku-4-5", `{"role":"user","content":"go"},{"role":"system","clear_at":"never","content":"Be brief."},{"role":"user","content":"on"}`,
			`[{"role":"user","content":[{"type":"text","text":"go"},{"type":"text","text":"<system-reminder>\nBe brief.\n</system-reminder>"}]},
				{"role":"user","content":[{"type":"text","text":"on"}]}]`},
		"cleared where Claude refuses its place": {"claude-opus-5-5", `{"role":"user","content":"go"},{"role":"system","clear_at":"next_user_message","content":"Be brief."},{"role":"user","content":"on"}`,
			`[{"role":"user","content":[{"type":"text","text":"go"}]},{"role":"user","content":[{"type":"text","text":"on"}]}]`},
	} {
		t.Run(name, func(t *testing.T) {
			body := requestRoundTrip(t, `{"model":"anthropic/`+test.model+`","max_tokens":16,"tools":[{"name":"read","input_schema":{"type":"object"}}],"messages":[`+test.messages+`]}`)
			assert.JSONEq(t, test.want, gjson.GetBytes(body, "messages").Raw)
			for _, provider := range []schemas.ModelProvider{schemas.Anthropic, schemas.Azure, schemas.Bedrock, schemas.Vertex} {
				ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
				require.NoError(t, AddMissingBetaHeadersToContextFromRawBody(ctx, body, provider))
				assert.Equal(t, gjson.GetBytes(body, "messages.#.clear_at").Get("#").Int() > 0,
					slices.Contains(FilterBetaHeadersForProvider(MergeBetaHeaders(ctx, nil), provider), AnthropicTurnScopedSystemBetaHeader), provider)
			}
		})
	}
}

// A change of tools goes out where the client wrote it, also in a place that Anthropic refuses: no user turn
// can carry it, and without it the model would answer with other tools.
func TestRoundTrip_MisplacedToolChangeStays(t *testing.T) {
	const messages = `[{"role":"user","content":[{"type":"text","text":"go"}]},
		{"role":"system","content":[{"type":"text","text":"No reading."},{"type":"tool_removal","tool":{"type":"tool_reference","name":"read"}}]},
		{"role":"user","content":[{"type":"text","text":"on"}]}]`
	body := requestRoundTrip(t, `{"model":"anthropic/claude-opus-5-5","max_tokens":16,"tools":[{"name":"read","input_schema":{"type":"object"}}],"messages":`+messages+`}`)
	assert.JSONEq(t, messages, gjson.GetBytes(body, "messages").Raw)
}
