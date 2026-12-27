package bridge

import (
	"encoding/json"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

func TestChatGapNamesWhatChatCompletionsCannotCarry(t *testing.T) {
	text := func(kind schemas.ResponsesMessageContentBlockType) schemas.ResponsesMessageContentBlock {
		return schemas.ResponsesMessageContentBlock{Type: kind, Text: schemas.Ptr("x")}
	}
	message := func(role schemas.ResponsesMessageRoleType, blocks ...schemas.ResponsesMessageContentBlock) schemas.ResponsesMessage {
		return schemas.ResponsesMessage{Type: schemas.Ptr(schemas.ResponsesMessageTypeMessage), Role: schemas.Ptr(role), Content: &schemas.ResponsesMessageContent{ContentBlocks: blocks}}
	}
	function := schemas.ResponsesTool{Type: schemas.ResponsesToolTypeFunction, Name: schemas.Ptr("lookup")}
	tests := []struct {
		name    string
		request schemas.BifrostResponsesRequest
		want    string
	}{
		{"background", schemas.BifrostResponsesRequest{Params: &schemas.ResponsesParameters{Background: schemas.Ptr(true)}}, "background"},
		{"stored conversation", schemas.BifrostResponsesRequest{Params: &schemas.ResponsesParameters{Conversation: &schemas.ResponsesResponseConversation{}}}, "conversation"},
		{"stored response", schemas.BifrostResponsesRequest{Params: &schemas.ResponsesParameters{PreviousResponseID: schemas.Ptr("resp_1")}}, "previous_response_id"},
		{"tool call limit", schemas.BifrostResponsesRequest{Params: &schemas.ResponsesParameters{MaxToolCalls: schemas.Ptr(2)}}, "max_tool_calls"},
		{"automatic truncation", schemas.BifrostResponsesRequest{Params: &schemas.ResponsesParameters{Truncation: schemas.Ptr("auto")}}, "truncation"},
		{"reasoning context", schemas.BifrostResponsesRequest{Params: &schemas.ResponsesParameters{Reasoning: &schemas.ResponsesParametersReasoning{Context: schemas.Ptr("all")}}},
			"reasoning.context"},
		{"hosted tool", schemas.BifrostResponsesRequest{Params: &schemas.ResponsesParameters{Tools: []schemas.ResponsesTool{function, {Type: schemas.ResponsesToolTypeWebSearch}}}},
			"tools[1].type"},
		{"async tool", schemas.BifrostResponsesRequest{Params: &schemas.ResponsesParameters{Tools: []schemas.ResponsesTool{{Type: schemas.ResponsesToolTypeFunction, Name: schemas.Ptr("f"), Async: schemas.Ptr(true)}}}},
			"tools[0].async"},
		{"output schema", schemas.BifrostResponsesRequest{Params: &schemas.ResponsesParameters{Tools: []schemas.ResponsesTool{{
			Type: schemas.ResponsesToolTypeFunction, Name: schemas.Ptr("f"), ResponsesToolFunction: &schemas.ResponsesToolFunction{OutputSchema: &schemas.OrderedMap{}},
		}}}}, "tools[0].output_schema"},
		{"hosted tool choice", schemas.BifrostResponsesRequest{Params: &schemas.ResponsesParameters{Tools: []schemas.ResponsesTool{function},
			ToolChoice: &schemas.ResponsesToolChoice{ResponsesToolChoiceStruct: &schemas.ResponsesToolChoiceStruct{Type: schemas.ResponsesToolChoiceTypeFileSearch}}}},
			"tool_choice.type"},
		{"allowed hosted tool", schemas.BifrostResponsesRequest{Params: &schemas.ResponsesParameters{Tools: []schemas.ResponsesTool{function},
			ToolChoice: &schemas.ResponsesToolChoice{ResponsesToolChoiceStruct: &schemas.ResponsesToolChoiceStruct{
				Type: schemas.ResponsesToolChoiceTypeAllowedTools, Tools: []schemas.ResponsesToolChoiceAllowedToolDef{{Type: "function", Name: schemas.Ptr("lookup")}, {Type: "mcp"}},
			}}}}, "tool_choice.tools[1].type"},
		{"text format", schemas.BifrostResponsesRequest{Params: &schemas.ResponsesParameters{Text: &schemas.ResponsesTextConfig{Format: &schemas.ResponsesTextConfigFormat{Type: "grammar"}}}},
			"text.format.type"},
		{"hosted item", schemas.BifrostResponsesRequest{Input: []schemas.ResponsesMessage{message(schemas.ResponsesInputMessageRoleUser, text(schemas.ResponsesInputMessageContentBlockTypeText)),
			{Type: schemas.Ptr(schemas.ResponsesMessageTypeItemReference)}}}, "input[1].type"},
		{"custom tool in a namespace", schemas.BifrostResponsesRequest{Params: &schemas.ResponsesParameters{Tools: []schemas.ResponsesTool{function, {
			Type: schemas.ResponsesToolTypeNamespace, Name: schemas.Ptr("crm"), ResponsesToolNamespace: &schemas.ResponsesToolNamespace{Tools: []schemas.ResponsesTool{
				{Type: schemas.ResponsesToolTypeFunction, Name: schemas.Ptr("find")}, {Type: schemas.ResponsesToolTypeCustom, Name: schemas.Ptr("query")},
			}},
		}}}}, "tools[1].tools[1].type"},
		{"output text in a user message", schemas.BifrostResponsesRequest{Input: []schemas.ResponsesMessage{message(schemas.ResponsesInputMessageRoleUser, text(schemas.ResponsesOutputMessageContentTypeText))}},
			"input[0].content[0].type"},
		{"audio in a system message", schemas.BifrostResponsesRequest{Input: []schemas.ResponsesMessage{message(schemas.ResponsesInputMessageRoleSystem,
			schemas.ResponsesMessageContentBlock{Type: schemas.ResponsesInputMessageContentBlockTypeAudio, AudioURL: schemas.Ptr("data:audio/wav;base64,UklG")})}},
			"input[0].content[0].type"},
		{"output text in a developer message", schemas.BifrostResponsesRequest{Input: []schemas.ResponsesMessage{message(schemas.ResponsesInputMessageRoleDeveloper, text(schemas.ResponsesOutputMessageContentTypeText))}},
			"input[0].content[0].type"},
		{"output text in a message without a role", schemas.BifrostResponsesRequest{Input: []schemas.ResponsesMessage{{Content: &schemas.ResponsesMessageContent{
			ContentBlocks: []schemas.ResponsesMessageContentBlock{text(schemas.ResponsesOutputMessageContentTypeText)}}}}},
			"input[0].content[0].type"},
		{"image in an assistant message", schemas.BifrostResponsesRequest{Input: []schemas.ResponsesMessage{message(schemas.ResponsesInputMessageRoleAssistant,
			schemas.ResponsesMessageContentBlock{Type: schemas.ResponsesInputMessageContentBlockTypeImage})}}, "input[0].content[0].type"},
		{"media resolution", schemas.BifrostResponsesRequest{Input: []schemas.ResponsesMessage{message(schemas.ResponsesInputMessageRoleUser,
			schemas.ResponsesMessageContentBlock{Type: schemas.ResponsesInputMessageContentBlockTypeImage, MediaResolution: &schemas.MediaResolution{Level: "high"}})}},
			"input[0].content[0].media_resolution"},
		{"tool output part", schemas.BifrostResponsesRequest{Input: []schemas.ResponsesMessage{{Type: schemas.Ptr(schemas.ResponsesMessageTypeFunctionCallOutput),
			ResponsesToolMessage: &schemas.ResponsesToolMessage{CallID: schemas.Ptr("c"), Output: &schemas.ResponsesToolMessageOutputStruct{
				ResponsesFunctionToolCallOutputBlocks: []schemas.ResponsesMessageContentBlock{text(schemas.ResponsesOutputMessageContentTypeRefusal)},
			}}}}}, "input[0].output[0].type"},
		{"tool output part without a type", schemas.BifrostResponsesRequest{Input: []schemas.ResponsesMessage{{Type: schemas.Ptr(schemas.ResponsesMessageTypeFunctionCallOutput),
			ResponsesToolMessage: &schemas.ResponsesToolMessage{CallID: schemas.Ptr("c"), Output: &schemas.ResponsesToolMessageOutputStruct{
				ResponsesFunctionToolCallOutputBlocks: []schemas.ResponsesMessageContentBlock{{}},
			}}}}}, "input[0].output[0].type"},
		{"uploaded audio", schemas.BifrostResponsesRequest{Input: []schemas.ResponsesMessage{message(schemas.ResponsesInputMessageRoleUser,
			schemas.ResponsesMessageContentBlock{Type: schemas.ResponsesInputMessageContentBlockTypeAudio, FileID: schemas.Ptr("file-1")})}},
			"input[0].content[0]"},
		{"raw audio samples", schemas.BifrostResponsesRequest{Input: []schemas.ResponsesMessage{message(schemas.ResponsesInputMessageRoleUser,
			schemas.ResponsesMessageContentBlock{Type: schemas.ResponsesInputMessageContentBlockTypeAudio, AudioURL: schemas.Ptr("data:audio/pcm;base64,AAAA"),
				AudioFormat: &schemas.ResponsesInputAudioFormat{Type: "audio/pcm", SampleRate: schemas.Ptr(16000)}})}},
			"input[0].content[0]"},
		{"raw audio samples in a tool output", schemas.BifrostResponsesRequest{Input: []schemas.ResponsesMessage{{Type: schemas.Ptr(schemas.ResponsesMessageTypeFunctionCallOutput),
			ResponsesToolMessage: &schemas.ResponsesToolMessage{CallID: schemas.Ptr("c"), Output: &schemas.ResponsesToolMessageOutputStruct{
				ResponsesFunctionToolCallOutputBlocks: []schemas.ResponsesMessageContentBlock{{Type: schemas.ResponsesInputMessageContentBlockTypeAudio, AudioURL: schemas.Ptr("data:audio/pcm;base64,AAAA"),
					AudioFormat: &schemas.ResponsesInputAudioFormat{Type: "audio/pcm", SampleRate: schemas.Ptr(16000)}}},
			}}}}}, "input[0].output[0]"},
		{"video", schemas.BifrostResponsesRequest{Input: []schemas.ResponsesMessage{message(schemas.ResponsesInputMessageRoleUser,
			schemas.ResponsesMessageContentBlock{Type: schemas.ResponsesInputMessageContentBlockTypeVideoReference, FileID: schemas.Ptr("file-1")})}},
			"input[0].content[0].type"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if gap := ChatGap(&test.request); gap != test.want {
				t.Fatalf("gap = %q, want %q", gap, test.want)
			}
		})
	}
}

func TestChatGapAcceptsWhatChatCompletionsCarry(t *testing.T) {
	request := schemas.BifrostResponsesRequest{
		Params: &schemas.ResponsesParameters{
			Truncation: schemas.Ptr("disabled"),
			Reasoning:  &schemas.ResponsesParametersReasoning{Effort: schemas.Ptr("high"), Summary: schemas.Ptr("auto"), Context: schemas.Ptr("auto")},
			Tools: []schemas.ResponsesTool{{Type: schemas.ResponsesToolTypeFunction, Name: schemas.Ptr("lookup")}, {Type: schemas.ResponsesToolTypeNamespace, Name: schemas.Ptr("crm"),
				ResponsesToolNamespace: &schemas.ResponsesToolNamespace{Tools: []schemas.ResponsesTool{{Type: schemas.ResponsesToolTypeFunction, Name: schemas.Ptr("find")}}}}},
			ToolChoice: &schemas.ResponsesToolChoice{ResponsesToolChoiceStruct: &schemas.ResponsesToolChoiceStruct{
				Type: schemas.ResponsesToolChoiceTypeAllowedTools, Tools: []schemas.ResponsesToolChoiceAllowedToolDef{{Type: "function", Name: schemas.Ptr("lookup")}},
			}},
			Text: &schemas.ResponsesTextConfig{Format: &schemas.ResponsesTextConfigFormat{Type: "json_object"}},
		},
		Input: []schemas.ResponsesMessage{
			{Role: schemas.Ptr(schemas.ResponsesInputMessageRoleDeveloper), Content: &schemas.ResponsesMessageContent{ContentStr: schemas.Ptr("Be brief.")}},
			{Role: schemas.Ptr(schemas.ResponsesInputMessageRoleUser), Content: &schemas.ResponsesMessageContent{ContentBlocks: []schemas.ResponsesMessageContentBlock{
				{Type: schemas.ResponsesInputMessageContentBlockTypeText, Text: schemas.Ptr("Look")},
				{Type: schemas.ResponsesInputMessageContentBlockTypeImage, ResponsesInputMessageContentBlockImage: &schemas.ResponsesInputMessageContentBlockImage{ImageURL: schemas.Ptr("https://example.com/a.png")}},
				{Type: schemas.ResponsesInputMessageContentBlockTypeFile, ResponsesInputMessageContentBlockFile: &schemas.ResponsesInputMessageContentBlockFile{FileData: schemas.Ptr("data:application/pdf;base64,AA==")}},
				{Type: schemas.ResponsesInputMessageContentBlockTypeAudio, AudioURL: schemas.Ptr("data:audio/mpeg;base64,SUQz")},
			}}},
			{Type: schemas.Ptr(schemas.ResponsesMessageTypeReasoning), Content: &schemas.ResponsesMessageContent{ContentBlocks: []schemas.ResponsesMessageContentBlock{
				{Type: schemas.ResponsesOutputMessageContentTypeReasoning, Text: schemas.Ptr("think")},
			}}},
			{Role: schemas.Ptr(schemas.ResponsesInputMessageRoleAssistant), Content: &schemas.ResponsesMessageContent{ContentBlocks: []schemas.ResponsesMessageContentBlock{
				{Type: schemas.ResponsesOutputMessageContentTypeText, Text: schemas.Ptr("Calling.")},
				{Type: schemas.ResponsesOutputMessageContentTypeRefusal, ResponsesOutputMessageContentRefusal: &schemas.ResponsesOutputMessageContentRefusal{Refusal: "no"}},
			}}},
			{Type: schemas.Ptr(schemas.ResponsesMessageTypeFunctionCall), ResponsesToolMessage: &schemas.ResponsesToolMessage{CallID: schemas.Ptr("c1"), Name: schemas.Ptr("lookup"), Arguments: schemas.Ptr("{}")}},
			{Type: schemas.Ptr(schemas.ResponsesMessageTypeFunctionCallOutput), ResponsesToolMessage: &schemas.ResponsesToolMessage{CallID: schemas.Ptr("c1"),
				Output: &schemas.ResponsesToolMessageOutputStruct{ResponsesToolCallOutputStr: schemas.Ptr("42")}}},
			// The flattening renames a call to a declared namespace tool, and functions holds top-level tools.
			{Type: schemas.Ptr(schemas.ResponsesMessageTypeFunctionCall), ResponsesToolMessage: &schemas.ResponsesToolMessage{CallID: schemas.Ptr("c2"), Name: schemas.Ptr("find"), Namespace: schemas.Ptr("crm"), Arguments: schemas.Ptr("{}")}},
			{Type: schemas.Ptr(schemas.ResponsesMessageTypeFunctionCall), ResponsesToolMessage: &schemas.ResponsesToolMessage{CallID: schemas.Ptr("c3"), Name: schemas.Ptr("lookup"), Namespace: schemas.Ptr("functions"), Arguments: schemas.Ptr("{}")}},
		},
	}
	if gap := ChatGap(&request); gap != "" {
		t.Fatalf("gap = %+v, want none", gap)
	}
	var none *schemas.BifrostResponsesRequest
	if gap := ChatGap(none); gap != "" {
		t.Fatalf("nil request gap = %+v", gap)
	}
}

func TestChatRequestCarriesParameters(t *testing.T) {
	tools := []schemas.ResponsesTool{
		{Type: schemas.ResponsesToolTypeFunction, Name: schemas.Ptr("a"), CacheControl: &schemas.CacheControl{Type: schemas.CacheControlTypeEphemeral}, DeferLoading: schemas.Ptr(true)},
		{Type: schemas.ResponsesToolTypeFunction, Name: schemas.Ptr("b"), Description: schemas.Ptr("B"), ResponsesToolFunction: &schemas.ResponsesToolFunction{Strict: schemas.Ptr(true)}},
		{Type: schemas.ResponsesToolTypeFunction, Name: schemas.Ptr(" ")},
		{Type: schemas.ResponsesToolTypeWebSearch},
	}
	request := &schemas.BifrostResponsesRequest{
		Model: "m",
		Params: &schemas.ResponsesParameters{
			FrequencyPenalty: schemas.Ptr(0.1), PresencePenalty: schemas.Ptr(0.2), Temperature: schemas.Ptr(0.3), TopP: schemas.Ptr(0.4),
			MaxOutputTokens: schemas.Ptr(100), User: schemas.Ptr("u"), SafetyIdentifier: schemas.Ptr("s"), Store: schemas.Ptr(false),
			ParallelToolCalls: schemas.Ptr(false), PromptCacheKey: schemas.Ptr("k"), Metadata: &map[string]any{"a": "b"},
			Include: []string{schemas.ResponsesIncludeOutputTextLogProbs}, TopLogProbs: schemas.Ptr(3),
			Reasoning:    &schemas.ResponsesParametersReasoning{Effort: schemas.Ptr("low"), GenerateSummary: schemas.Ptr("auto")},
			Text:         &schemas.ResponsesTextConfig{Format: &schemas.ResponsesTextConfigFormat{Type: "json_object"}, Verbosity: schemas.Ptr("low")},
			Instructions: schemas.Ptr("Answer in French."),
			Tools:        tools,
			ToolChoice: &schemas.ResponsesToolChoice{ResponsesToolChoiceStruct: &schemas.ResponsesToolChoiceStruct{
				Type: schemas.ResponsesToolChoiceTypeAllowedTools, Mode: schemas.Ptr("required"),
				Tools: []schemas.ResponsesToolChoiceAllowedToolDef{{Type: "function", Name: schemas.Ptr("b")}},
			}},
			ExtraParams: map[string]any{"top_k": 5},
		},
		Input: []schemas.ResponsesMessage{{Role: schemas.Ptr(schemas.ResponsesInputMessageRoleDeveloper), Content: &schemas.ResponsesMessageContent{ContentStr: schemas.Ptr("Be brief.")}}},
	}
	chat := ChatRequest(request)
	p := chat.Params
	if *p.FrequencyPenalty != 0.1 || *p.PresencePenalty != 0.2 || *p.Temperature != 0.3 || *p.TopP != 0.4 ||
		*p.MaxCompletionTokens != 100 || *p.User != "u" || *p.SafetyIdentifier != "s" || *p.Store ||
		*p.ParallelToolCalls || *p.PromptCacheKey != "k" || (*p.Metadata)["a"] != "b" || p.ExtraParams["top_k"] != 5 {
		t.Fatalf("parameters were not carried: %+v", p)
	}
	if p.LogProbs == nil || !*p.LogProbs || p.TopLogProbs == nil || *p.TopLogProbs != 3 {
		t.Fatalf("logprobs = %v, top_logprobs = %v", p.LogProbs, p.TopLogProbs)
	}
	if p.Reasoning == nil || *p.Reasoning.Effort != "low" || *p.Reasoning.Summary != "auto" {
		t.Fatalf("reasoning = %+v", p.Reasoning)
	}
	if p.Verbosity == nil || *p.Verbosity != "low" || responseFormatAsMap(t, p.ResponseFormat)["type"] != "json_object" {
		t.Fatalf("text = %v, %v", p.Verbosity, p.ResponseFormat)
	}
	// Every function tool keeps its cache mark and Anthropic flags.
	if len(p.Tools) != 2 || p.Tools[0].CacheControl == nil || p.Tools[0].DeferLoading == nil || !*p.Tools[0].DeferLoading ||
		p.Tools[1].Function.Name != "b" || *p.Tools[1].Function.Description != "B" || !*p.Tools[1].Function.Strict {
		t.Fatalf("tools = %+v", p.Tools)
	}
	if choice, err := json.Marshal(p.ToolChoice); err != nil || string(choice) != `{"type":"allowed_tools","allowed_tools":{"mode":"required","tools":[{"type":"function","function":{"name":"b"}}]}}` {
		t.Fatalf("tool_choice = %s, %v", choice, err)
	}
	if len(chat.Input) != 2 || chat.Input[0].Role != schemas.ChatMessageRoleSystem || *chat.Input[0].Content.ContentStr != "Answer in French." ||
		chat.Input[1].Role != schemas.ChatMessageRoleSystem {
		t.Fatalf("input = %+v", chat.Input)
	}

	request.Params.ToolChoice = &schemas.ResponsesToolChoice{ResponsesToolChoiceStruct: &schemas.ResponsesToolChoiceStruct{Type: schemas.ResponsesToolChoiceTypeAny}}
	request.Params.Include = nil
	p = ChatRequest(request).Params
	if p.ToolChoice == nil || *p.ToolChoice.ChatToolChoiceStr != "required" {
		t.Fatalf("any tool choice = %+v, want required", p.ToolChoice)
	}
	if p.LogProbs != nil || p.TopLogProbs != nil {
		t.Fatalf("top_logprobs without include must stay out: %v, %v", p.LogProbs, p.TopLogProbs)
	}
}

func TestChatMessagesJoinAnAssistantTurn(t *testing.T) {
	cache := &schemas.CacheControl{Type: schemas.CacheControlTypeEphemeral}
	items := []schemas.ResponsesMessage{
		{Role: schemas.Ptr(schemas.ResponsesInputMessageRoleUser), Content: &schemas.ResponsesMessageContent{ContentStr: schemas.Ptr("Weather?")}},
		{Type: schemas.Ptr(schemas.ResponsesMessageTypeReasoning), ID: schemas.Ptr("rs_1"), Content: &schemas.ResponsesMessageContent{ContentBlocks: []schemas.ResponsesMessageContentBlock{
			{Type: schemas.ResponsesOutputMessageContentTypeReasoning, Text: schemas.Ptr("Need ")},
			{Type: schemas.ResponsesOutputMessageContentTypeReasoning, Text: schemas.Ptr("a tool.")},
		}}},
		{Role: schemas.Ptr(schemas.ResponsesInputMessageRoleAssistant), Content: &schemas.ResponsesMessageContent{ContentBlocks: []schemas.ResponsesMessageContentBlock{
			{Type: schemas.ResponsesOutputMessageContentTypeText, Text: schemas.Ptr("Checking.")},
		}}},
		{Type: schemas.Ptr(schemas.ResponsesMessageTypeFunctionCall), CacheControl: cache, ResponsesToolMessage: &schemas.ResponsesToolMessage{CallID: schemas.Ptr("c1"), Name: schemas.Ptr("weather"), Arguments: schemas.Ptr(`{"city":"Paris"}`)}},
		{Type: schemas.Ptr(schemas.ResponsesMessageTypeFunctionCall), ResponsesToolMessage: &schemas.ResponsesToolMessage{CallID: schemas.Ptr("c2"), Name: schemas.Ptr("time")}},
		{Type: schemas.Ptr(schemas.ResponsesMessageTypeFunctionCallOutput), Status: schemas.Ptr(schemas.ResponsesResponseStatusIncomplete),
			ResponsesToolMessage: &schemas.ResponsesToolMessage{CallID: schemas.Ptr("c1"), Output: &schemas.ResponsesToolMessageOutputStruct{ResponsesToolCallOutputStr: schemas.Ptr("rain")}}},
		{Type: schemas.Ptr(schemas.ResponsesMessageTypeFunctionCallOutput), CacheControl: cache, ResponsesToolMessage: &schemas.ResponsesToolMessage{CallID: schemas.Ptr("c2")}},
		{Type: schemas.Ptr(schemas.ResponsesMessageTypeRefusal), Content: &schemas.ResponsesMessageContent{ContentStr: schemas.Ptr("I can't share that.")}},
		{Role: schemas.Ptr(schemas.ResponsesInputMessageRoleUser), Content: &schemas.ResponsesMessageContent{ContentStr: schemas.Ptr("Thanks")}},
	}
	messages := chatMessages(items)
	if len(messages) != 6 {
		t.Fatalf("messages = %d, want user, assistant, tool, tool, assistant, user: %+v", len(messages), messages)
	}
	turn := messages[1]
	if turn.Role != schemas.ChatMessageRoleAssistant || *turn.Content.ContentStr != "Checking." || *turn.Reasoning != "Need a tool." ||
		turn.ReasoningDetails != nil {
		t.Fatalf("assistant turn = %+v", turn)
	}
	calls := turn.ToolCalls
	if len(calls) != 2 || *calls[0].ID != "c1" || *calls[0].Function.Name != "weather" || calls[0].Function.Arguments != `{"city":"Paris"}` ||
		calls[0].CacheControl != cache || calls[1].Index != 1 || calls[1].Function.Arguments != "" || *calls[1].Type != "function" {
		t.Fatalf("calls = %+v", calls)
	}
	if out := messages[2]; out.Role != schemas.ChatMessageRoleTool || *out.ToolCallID != "c1" || *out.Content.ContentStr != "rain" || out.IsError == nil || !*out.IsError {
		t.Fatalf("first tool message = %+v", out)
	}
	if out := messages[3]; *out.ToolCallID != "c2" || len(out.Content.ContentBlocks) != 1 || *out.Content.ContentBlocks[0].Text != "" ||
		out.Content.ContentBlocks[0].CacheControl != cache || out.IsError != nil {
		t.Fatalf("second tool message = %+v", out)
	}
	if refusal := messages[4]; refusal.Role != schemas.ChatMessageRoleAssistant || *refusal.Refusal != "I can't share that." || refusal.Content != nil {
		t.Fatalf("refusal = %+v", refusal)
	}
}

func TestChatMessagesKeepReasoningAndMarkedText(t *testing.T) {
	cache := &schemas.CacheControl{Type: schemas.CacheControlTypeEphemeral}
	messages := chatMessages([]schemas.ResponsesMessage{
		{Type: schemas.Ptr(schemas.ResponsesMessageTypeReasoning), ID: schemas.Ptr("rs_1"),
			Content:            &schemas.ResponsesMessageContent{ContentBlocks: []schemas.ResponsesMessageContentBlock{{Type: schemas.ResponsesOutputMessageContentTypeReasoning, Text: schemas.Ptr("think")}}},
			ResponsesReasoning: &schemas.ResponsesReasoning{Summary: []schemas.ResponsesReasoningSummary{{Type: schemas.ResponsesReasoningContentBlockTypeSummaryText, Text: "sum"}}, EncryptedContent: schemas.Ptr("enc")}},
		{Role: schemas.Ptr(schemas.ResponsesInputMessageRoleAssistant), Content: &schemas.ResponsesMessageContent{ContentBlocks: []schemas.ResponsesMessageContentBlock{
			{Type: schemas.ResponsesOutputMessageContentTypeText, Text: schemas.Ptr("a")},
			{Type: schemas.ResponsesOutputMessageContentTypeText, Text: schemas.Ptr("b"), CacheControl: cache},
		}}},
	})
	if len(messages) != 1 {
		t.Fatalf("messages = %+v", messages)
	}
	turn := messages[0]
	want := []schemas.ChatReasoningDetails{
		{ID: schemas.Ptr("rs_1"), Index: 0, Type: schemas.BifrostReasoningDetailsTypeText, Text: schemas.Ptr("think")},
		{ID: schemas.Ptr("rs_1"), Index: 1, Type: schemas.BifrostReasoningDetailsTypeSummary, Summary: schemas.Ptr("sum")},
		{ID: schemas.Ptr("rs_1"), Index: 2, Type: schemas.BifrostReasoningDetailsTypeEncrypted, Data: schemas.Ptr("enc")},
	}
	if !reflect.DeepEqual(turn.ReasoningDetails, want) || *turn.Reasoning != "think" {
		t.Fatalf("reasoning = %v, details = %+v", turn.Reasoning, turn.ReasoningDetails)
	}
	blocks := turn.Content.ContentBlocks
	if len(blocks) != 2 || *blocks[0].Text != "a" || blocks[1].CacheControl != cache || blocks[0].Type != schemas.ChatContentBlockTypeText {
		t.Fatalf("content = %+v", turn.Content)
	}
	// A turn with only reasoning still has content, which Chat Completions requires without calls.
	reasoningOnly := chatMessages([]schemas.ResponsesMessage{{Type: schemas.Ptr(schemas.ResponsesMessageTypeReasoning), Content: &schemas.ResponsesMessageContent{
		ContentBlocks: []schemas.ResponsesMessageContentBlock{{Type: schemas.ResponsesOutputMessageContentTypeReasoning, Text: schemas.Ptr("t")}},
	}}})
	if len(reasoningOnly) != 1 || reasoningOnly[0].Content == nil || *reasoningOnly[0].Content.ContentStr != "" {
		t.Fatalf("reasoning-only turn = %+v", reasoningOnly)
	}
}

// chatReply is a Chat Completions reply with reasoning, text, a refusal and two tool calls.
func chatReply(finish string) *schemas.BifrostChatResponse {
	return &schemas.BifrostChatResponse{
		ID: "chatcmpl-1", Created: 100, Model: "m",
		Usage: &schemas.BifrostLLMUsage{PromptTokens: 3, CompletionTokens: 5, TotalTokens: 8},
		Choices: []schemas.BifrostResponseChoice{{
			FinishReason: schemas.Ptr(finish),
			ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{Message: &schemas.ChatMessage{
				Role:    schemas.ChatMessageRoleAssistant,
				Content: &schemas.ChatMessageContent{ContentStr: schemas.Ptr("Checking.")},
				ChatAssistantMessage: &schemas.ChatAssistantMessage{
					Reasoning: schemas.Ptr("Need tools."),
					ToolCalls: []schemas.ChatAssistantMessageToolCall{
						{ID: schemas.Ptr("c1"), Type: schemas.Ptr("function"), Function: schemas.ChatAssistantMessageToolCallFunction{Name: schemas.Ptr("weather"), Arguments: `{"city":"Paris"}`}},
						{Index: 1, ID: schemas.Ptr("c2"), Type: schemas.Ptr("function"), Function: schemas.ChatAssistantMessageToolCallFunction{Name: schemas.Ptr("time"), Arguments: "{}"}},
					},
				},
			}},
		}},
	}
}

func TestResponsesReplyOrdersOutput(t *testing.T) {
	response := ResponsesReply(chatReply("tool_calls"))
	if *response.ID != "chatcmpl-1" || *response.Status != schemas.ResponsesResponseStatusCompleted ||
		response.CompletedAt == nil || response.Usage.TotalTokens != 8 || response.ExtraFields.RequestType != schemas.ResponsesRequest {
		t.Fatalf("response = %+v", response)
	}
	var kinds, ids []string
	for _, item := range response.Output {
		kinds = append(kinds, string(*item.Type))
		ids = append(ids, *item.ID)
	}
	if !reflect.DeepEqual(kinds, []string{"reasoning", "message", "function_call", "function_call"}) ||
		!reflect.DeepEqual(ids, []string{"rs_chatcmpl-1_0", "msg_chatcmpl-1_1", "fc_chatcmpl-1_2", "fc_chatcmpl-1_3"}) {
		t.Fatalf("output = %v %v", kinds, ids)
	}
	if text := *response.Output[0].Content.ContentBlocks[0].Text; text != "Need tools." {
		t.Fatalf("reasoning = %q", text)
	}

	cut := ResponsesReply(chatReply("length"))
	if *cut.Status != schemas.ResponsesResponseStatusIncomplete || cut.IncompleteDetails.Reason != schemas.ResponsesResponseIncompleteReasonMaxOutputTokens ||
		cut.CompletedAt != nil || *cut.Output[3].Status != schemas.ResponsesResponseStatusIncomplete || *cut.Output[2].Status != schemas.ResponsesResponseStatusCompleted {
		t.Fatalf("cut reply = %+v", cut)
	}

	long := chatReply("stop")
	long.ID = strings.Repeat("x", 100)
	if converted := ResponsesReply(long); *converted.ID != long.ID || len(*converted.Output[0].ID) > 40 {
		t.Fatalf("long ID = %q, item ID = %q", *converted.ID, *converted.Output[0].ID)
	}
}

func TestResponsesReplyCarriesLogProbsAndCitations(t *testing.T) {
	reply := &schemas.BifrostChatResponse{ID: "c", Choices: []schemas.BifrostResponseChoice{{
		FinishReason: schemas.Ptr("stop"),
		LogProbs:     &schemas.BifrostLogProbs{Content: []schemas.ContentLogProb{{Token: "Hi", LogProb: -0.1, TopLogProbs: []schemas.LogProb{{Token: "Hi", LogProb: -0.1}}}}},
		ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{Message: &schemas.ChatMessage{
			Role:    schemas.ChatMessageRoleAssistant,
			Content: &schemas.ChatMessageContent{ContentBlocks: []schemas.ChatContentBlock{{Type: schemas.ChatContentBlockTypeText, Text: schemas.Ptr("Hi")}, {Type: schemas.ChatContentBlockTypeRefusal, Refusal: schemas.Ptr("no")}}},
			// An annotation of a type that Chat Completions does not define is left out.
			ChatAssistantMessage: &schemas.ChatAssistantMessage{Annotations: []schemas.ChatAssistantMessageAnnotation{{
				Type: "url_citation", URLCitation: schemas.ChatAssistantMessageAnnotationCitation{StartIndex: 0, EndIndex: 2, Title: "T", URL: schemas.Ptr("https://example.com")},
			}, {Type: "file_citation"}}},
		}},
	}}}
	blocks := ResponsesReply(reply).Output[0].Content.ContentBlocks
	if len(blocks) != 2 || blocks[1].Type != schemas.ResponsesOutputMessageContentTypeRefusal || blocks[1].ResponsesOutputMessageContentRefusal.Refusal != "no" {
		t.Fatalf("blocks = %+v", blocks)
	}
	text := blocks[0].ResponsesOutputMessageContentText
	if len(text.LogProbs) != 1 || text.LogProbs[0].Token != "Hi" || len(text.LogProbs[0].TopLogProbs) != 1 ||
		len(text.Annotations) != 1 || *text.Annotations[0].URL != "https://example.com" || *text.Annotations[0].EndIndex != 2 {
		t.Fatalf("text part = %+v", text)
	}
}

// A provider that lists the tokens of the reasoning and the tool calls with the text's, as vLLM
// does, gives the text only the run of tokens that spells it.
func TestReplyTextTakesOnlyItsOwnLogProbs(t *testing.T) {
	tokens := func(texts ...string) []schemas.ContentLogProb {
		out := make([]schemas.ContentLogProb, len(texts))
		for i, text := range texts {
			out[i] = schemas.ContentLogProb{Token: text, LogProb: -float64(i)}
		}
		return out
	}
	calls := []schemas.ChatAssistantMessageToolCall{{ID: schemas.Ptr("c1"), Function: schemas.ChatAssistantMessageToolCallFunction{Name: schemas.Ptr("f"), Arguments: "{}"}}}
	tests := []struct {
		name      string
		text      string
		reasoning *string
		calls     []schemas.ChatAssistantMessageToolCall
		tokens    []schemas.ContentLogProb
		want      []string
	}{
		{"only text", "Hi \u00e9", nil, nil, tokens("Hi", " \ufffd", "\ufffd"), []string{"Hi", " \ufffd", "\ufffd"}},
		{"reasoning first", "4", schemas.Ptr("So: 4"), nil, tokens("So", ":", " ", "4", "</think>", "\n\n", "", "4", "", "<|im_end|>"), []string{"4"}},
		{"calls after", "Checking.", nil, calls, tokens("Checking", ".", "<tool_call>", `{"q":"x"}`, "</tool_call>"), []string{"Checking", "."}},
		{"calls that repeat the text", "x", nil, calls, tokens("x", "<tool_call>", `{"q":"`, "x", `"}`), []string{"x"}},
		{"reasoning that repeats the text before calls", "I'll check.", schemas.Ptr("I'll check."), calls,
			tokens("I'll", " check", ".", "</think>", "I'll", " check", ".", "<tool_call>", `{"q":1}`, "</tool_call>"), []string{"I'll", " check", "."}},
		{"calls after reasoning that the tokens do not spell", "x", schemas.Ptr("r"), calls, tokens("x", "<tool_call>", `{"q":"`, "x", `"}`), nil},
		{"split character", "\u00e9", schemas.Ptr("r"), nil, tokens("r", "</think>", "\ufffd", "\ufffd"), nil},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reply := &schemas.BifrostChatResponse{ID: "c", Choices: []schemas.BifrostResponseChoice{{
				FinishReason: schemas.Ptr("stop"),
				LogProbs:     &schemas.BifrostLogProbs{Content: test.tokens},
				ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{Message: &schemas.ChatMessage{
					Role:                 schemas.ChatMessageRoleAssistant,
					Content:              &schemas.ChatMessageContent{ContentStr: schemas.Ptr(test.text)},
					ChatAssistantMessage: &schemas.ChatAssistantMessage{Reasoning: test.reasoning, ToolCalls: test.calls},
				}},
			}}}
			var got []string
			for _, item := range ResponsesReply(reply).Output {
				if *item.Type == schemas.ResponsesMessageTypeMessage {
					for _, token := range item.Content.ContentBlocks[0].LogProbs {
						got = append(got, token.Token)
					}
				}
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Fatalf("text tokens = %q, want %q", got, test.want)
			}
		})
	}

	// A stream chunk that holds the end of the reasoning and the start of the text gives the text
	// the text's tokens.
	var state ResponsesStream
	chunk := &schemas.BifrostChatResponse{ID: "c", Choices: []schemas.BifrostResponseChoice{{
		LogProbs:                 &schemas.BifrostLogProbs{Content: tokens("done", "</think>", "Hi")},
		ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{Reasoning: schemas.Ptr("done"), Content: schemas.Ptr("Hi")}},
	}}}
	var deltas int
	for _, event := range state.Events(chunk) {
		if event.Type == schemas.ResponsesStreamResponseTypeOutputTextDelta {
			deltas++
			if len(event.LogProbs) != 1 || event.LogProbs[0].Token != "Hi" {
				t.Fatalf("text delta tokens = %+v", event.LogProbs)
			}
		}
	}
	if deltas != 1 {
		t.Fatalf("%d text deltas", deltas)
	}
}

// streamOf streams a reply as a provider would: reasoning, text and the tool calls, each in
// pieces, with the second tool call's arguments split around more text, then the finish reason
// and a chunk with only the usage.
func streamOf(reply *schemas.BifrostChatResponse) []*schemas.BifrostChatResponse {
	message := reply.Choices[0].ChatNonStreamResponseChoice.Message
	chunk := func(delta schemas.ChatStreamResponseChoiceDelta, finish *string) *schemas.BifrostChatResponse {
		return &schemas.BifrostChatResponse{ID: reply.ID, Created: reply.Created, Model: reply.Model, Choices: []schemas.BifrostResponseChoice{{
			FinishReason: finish, ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &delta},
		}}}
	}
	reasoning := *message.Reasoning
	text := *message.Content.ContentStr
	calls := message.ToolCalls
	return []*schemas.BifrostChatResponse{
		{Choices: []schemas.BifrostResponseChoice{}},
		chunk(schemas.ChatStreamResponseChoiceDelta{Role: schemas.Ptr("assistant"), Reasoning: schemas.Ptr(reasoning[:4])}, nil),
		chunk(schemas.ChatStreamResponseChoiceDelta{Reasoning: schemas.Ptr(reasoning[4:])}, nil),
		chunk(schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr(text[:3])}, nil),
		chunk(schemas.ChatStreamResponseChoiceDelta{ToolCalls: []schemas.ChatAssistantMessageToolCall{{ID: calls[0].ID, Function: schemas.ChatAssistantMessageToolCallFunction{Name: calls[0].Function.Name, Arguments: calls[0].Function.Arguments}}}}, nil),
		chunk(schemas.ChatStreamResponseChoiceDelta{ToolCalls: []schemas.ChatAssistantMessageToolCall{{Index: 1, ID: calls[1].ID, Function: schemas.ChatAssistantMessageToolCallFunction{Name: calls[1].Function.Name, Arguments: "{"}}}}, nil),
		chunk(schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr(text[3:]), ToolCalls: []schemas.ChatAssistantMessageToolCall{{Index: 1, Function: schemas.ChatAssistantMessageToolCallFunction{Arguments: "}"}}}}, nil),
		chunk(schemas.ChatStreamResponseChoiceDelta{}, reply.Choices[0].FinishReason),
		{ID: reply.ID, Choices: []schemas.BifrostResponseChoice{}, Usage: reply.Usage},
	}
}

// contiguous checks that each item's events come between its output_item.added and
// output_item.done, and that no two items are open at once.
func contiguous(t *testing.T, events []*schemas.BifrostResponsesStreamResponse) {
	t.Helper()
	open := -1
	for i, event := range events {
		switch {
		case event.Type == schemas.ResponsesStreamResponseTypeOutputItemAdded:
			if open != -1 {
				t.Fatalf("event %d opens item %d while item %d is open", i, *event.OutputIndex, open)
			}
			open = *event.OutputIndex
		case event.Type == schemas.ResponsesStreamResponseTypeOutputItemDone:
			if *event.OutputIndex != open {
				t.Fatalf("event %d completes item %d while item %d is open", i, *event.OutputIndex, open)
			}
			open = -1
		case event.OutputIndex != nil && *event.OutputIndex != open:
			t.Fatalf("event %d (%s) is about item %d while item %d is open", i, event.Type, *event.OutputIndex, open)
		}
		if event.SequenceNumber != i {
			t.Fatalf("event %d has sequence number %d", i, event.SequenceNumber)
		}
	}
}

func TestStreamEndsAsTheUnaryReply(t *testing.T) {
	for _, finish := range []string{"tool_calls", "length"} {
		t.Run(finish, func(t *testing.T) {
			reply := chatReply(finish)
			var state ResponsesStream
			var events []*schemas.BifrostResponsesStreamResponse
			for _, chunk := range streamOf(reply) {
				events = append(events, state.Events(chunk)...)
			}
			contiguous(t, events)
			terminal := events[len(events)-1]
			unary := ResponsesReply(reply)
			wantType := schemas.ResponsesStreamResponseTypeCompleted
			if finish == "length" {
				wantType = schemas.ResponsesStreamResponseTypeIncomplete
			}
			if terminal.Type != wantType || *terminal.Response.Status != *unary.Status || *terminal.Response.ID != *unary.ID {
				t.Fatalf("terminal = %s %+v", terminal.Type, terminal.Response)
			}
			got, _ := json.Marshal(terminal.Response.Output)
			want, _ := json.Marshal(unary.Output)
			if string(got) != string(want) {
				t.Fatalf("stream output\n%s\nunary output\n%s", got, want)
			}
			var reasoning, text strings.Builder
			for _, event := range events {
				switch event.Type {
				case schemas.ResponsesStreamResponseTypeReasoningTextDelta:
					reasoning.WriteString(*event.Delta)
				case schemas.ResponsesStreamResponseTypeOutputTextDelta:
					text.WriteString(*event.Delta)
				case schemas.ResponsesStreamResponseTypeOutputItemDone:
					if *event.Item.ID != *terminal.Response.Output[*event.OutputIndex].ID {
						t.Fatalf("item %d done with ID %s", *event.OutputIndex, *event.Item.ID)
					}
				}
			}
			if reasoning.String() != "Need tools." || text.String() != "Checking." {
				t.Fatalf("deltas: reasoning %q, text %q", reasoning.String(), text.String())
			}
		})
	}
}

// A reply comes in pieces of a few characters, and what each piece costs does not grow with the text before it.
func TestLongStreamsAreLinear(t *testing.T) {
	const piece = "calm "
	for name, delta := range map[string]schemas.ChatStreamResponseChoiceDelta{
		"text":      {Content: schemas.Ptr(piece)},
		"refusal":   {Refusal: schemas.Ptr(piece)},
		"reasoning": {Reasoning: schemas.Ptr(piece)},
		"summary":   {ReasoningDetails: []schemas.ChatReasoningDetails{{Type: schemas.BifrostReasoningDetailsTypeSummary, Summary: schemas.Ptr(piece)}}},
		"arguments": {ToolCalls: []schemas.ChatAssistantMessageToolCall{{ID: schemas.Ptr("call_1"), Function: schemas.ChatAssistantMessageToolCallFunction{Name: schemas.Ptr("look"), Arguments: piece}}}},
	} {
		allocated := func(pieces int) uint64 {
			var stream ResponsesStream
			chunk := func(delta schemas.ChatStreamResponseChoiceDelta, finish *string) []*schemas.BifrostResponsesStreamResponse {
				return stream.Events(&schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
					FinishReason: finish, ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &delta},
				}}})
			}
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			for range pieces {
				chunk(delta, nil)
			}
			events := chunk(schemas.ChatStreamResponseChoiceDelta{}, schemas.Ptr("stop"))
			runtime.ReadMemStats(&after)
			if reply, err := json.Marshal(events[len(events)-1].Response); err != nil || !strings.Contains(string(reply), strings.Repeat(piece, pieces)) {
				t.Fatalf("%s: the reply lacks what came in %d pieces: %v", name, pieces, err)
			}
			return after.TotalAlloc - before.TotalAlloc
		}
		if short, long := allocated(2_000), allocated(16_000); long > 16*short {
			t.Errorf("%s: a stream of 2,000 pieces allocates %d bytes, and one of 16,000 %d", name, short, long)
		}
	}
}

// A refusal that follows text closes the text part and opens a refusal part, as the unary reply
// holds both.
func TestStreamTextThenRefusal(t *testing.T) {
	chunk := func(delta schemas.ChatStreamResponseChoiceDelta, finish *string) *schemas.BifrostChatResponse {
		return &schemas.BifrostChatResponse{ID: "c", Choices: []schemas.BifrostResponseChoice{{FinishReason: finish, ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &delta}}}}
	}
	var state ResponsesStream
	var events []*schemas.BifrostResponsesStreamResponse
	for _, c := range []*schemas.BifrostChatResponse{
		chunk(schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr("Well. ")}, nil),
		chunk(schemas.ChatStreamResponseChoiceDelta{Refusal: schemas.Ptr("No.")}, nil),
		chunk(schemas.ChatStreamResponseChoiceDelta{}, schemas.Ptr("stop")),
	} {
		events = append(events, state.Events(c)...)
	}
	contiguous(t, events)
	unary := ResponsesReply(&schemas.BifrostChatResponse{ID: "c", Choices: []schemas.BifrostResponseChoice{{
		FinishReason: schemas.Ptr("stop"),
		ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{Message: &schemas.ChatMessage{
			Role: schemas.ChatMessageRoleAssistant, Content: &schemas.ChatMessageContent{ContentStr: schemas.Ptr("Well. ")},
			ChatAssistantMessage: &schemas.ChatAssistantMessage{Refusal: schemas.Ptr("No.")},
		}},
	}}})
	got, _ := json.Marshal(events[len(events)-1].Response.Output)
	want, _ := json.Marshal(unary.Output)
	if string(got) != string(want) {
		t.Fatalf("stream output\n%s\nunary output\n%s", got, want)
	}
}

// A citation belongs to the text that the stream has written so far, at its place there, also when it
// comes with reasoning that ends the message or behind a message that reasoning ended.
func TestStreamCitesTheTextBefore(t *testing.T) {
	delta := func(content, reasoning string, citations ...int) *schemas.BifrostChatResponse {
		delta := &schemas.ChatStreamResponseChoiceDelta{}
		if content != "" {
			delta.Content = &content
		}
		if reasoning != "" {
			delta.Reasoning = &reasoning
		}
		for index := 0; index < len(citations); index += 2 {
			delta.Annotations = append(delta.Annotations, schemas.ChatAssistantMessageAnnotation{Type: "url_citation", URLCitation: schemas.ChatAssistantMessageAnnotationCitation{
				StartIndex: citations[index], EndIndex: citations[index+1], URL: schemas.Ptr("https://example.com"),
			}})
		}
		return &schemas.BifrostChatResponse{ID: "c", Choices: []schemas.BifrostResponseChoice{{ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: delta}}}}
	}
	for name, test := range map[string]struct {
		chunks []*schemas.BifrostChatResponse
		want   string
	}{
		"with its text":                {[]*schemas.BifrostChatResponse{delta("Zürich", "", 0, 6)}, "Zürich[Zürich]"},
		"after its text":               {[]*schemas.BifrostChatResponse{delta("Zürich", ""), delta(" is big", ""), delta("", "", 0, 6, 10, 13)}, "Zürich is big[Zürich][big]"},
		"with the reasoning behind it": {[]*schemas.BifrostChatResponse{delta("Zürich", ""), delta("", "so", 0, 6)}, "Zürich[Zürich] | "},
		"with text behind reasoning":   {[]*schemas.BifrostChatResponse{delta("", "so"), delta("Zürich", "", 0, 6)}, " | Zürich[Zürich]"},
		"in a later message": {[]*schemas.BifrostChatResponse{delta("Zürich.", ""), delta("", "so"), delta("Bern.", ""), delta("", "", 7, 11)},
			"Zürich. |  | Bern.[Bern]"},
		"of a message that has ended": {[]*schemas.BifrostChatResponse{delta("Zürich.", ""), delta("", "so"), delta("Bern.", ""), delta("", "", 0, 6)},
			"Zürich. |  | Bern.[]"},
	} {
		t.Run(name, func(t *testing.T) {
			var state ResponsesStream
			var events []*schemas.BifrostResponsesStreamResponse
			for _, chunk := range append(test.chunks, &schemas.BifrostChatResponse{ID: "c", Choices: []schemas.BifrostResponseChoice{{
				FinishReason: schemas.Ptr("stop"), ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{}},
			}}}) {
				events = append(events, state.Events(chunk)...)
			}
			contiguous(t, events)
			var items []string
			for _, item := range events[len(events)-1].Response.Output {
				shown := ""
				for _, block := range item.Content.ContentBlocks {
					if block.Type != schemas.ResponsesOutputMessageContentTypeText {
						continue
					}
					shown += *block.Text
					for _, citation := range block.ResponsesOutputMessageContentText.Annotations {
						shown += "[" + string([]rune(*block.Text)[*citation.StartIndex:*citation.EndIndex]) + "]"
					}
				}
				items = append(items, shown)
			}
			if got := strings.Join(items, " | "); got != test.want {
				t.Fatalf("the reply cites %q, want %q", got, test.want)
			}
		})
	}
}

func TestStreamToolCallQuirks(t *testing.T) {
	chunk := func(delta schemas.ChatStreamResponseChoiceDelta, finish *string) *schemas.BifrostChatResponse {
		return &schemas.BifrostChatResponse{ID: "c", Choices: []schemas.BifrostResponseChoice{{FinishReason: finish, ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &delta}}}}
	}
	call := func(id, name *string, arguments string) schemas.ChatStreamResponseChoiceDelta {
		return schemas.ChatStreamResponseChoiceDelta{ToolCalls: []schemas.ChatAssistantMessageToolCall{{ID: id, Function: schemas.ChatAssistantMessageToolCallFunction{Name: name, Arguments: arguments}}}}
	}
	run := func(chunks ...*schemas.BifrostChatResponse) []*schemas.BifrostResponsesStreamResponse {
		var state ResponsesStream
		var events []*schemas.BifrostResponsesStreamResponse
		for _, c := range chunks {
			events = append(events, state.Events(c)...)
		}
		return events
	}

	// Every call at index 0, each with its own ID, and a call without an ID.
	events := run(
		chunk(call(schemas.Ptr("a"), schemas.Ptr("one"), `{"x":1}`), nil),
		chunk(call(schemas.Ptr("b"), schemas.Ptr("two"), "{}"), nil),
		chunk(schemas.ChatStreamResponseChoiceDelta{}, schemas.Ptr("tool_calls")),
	)
	output := events[len(events)-1].Response.Output
	if len(output) != 2 || *output[0].CallID != "a" || *output[0].Arguments != `{"x":1}` || *output[1].CallID != "b" || *output[1].Name != "two" {
		t.Fatalf("calls = %+v", output)
	}
	events = run(chunk(call(nil, schemas.Ptr("one"), "{}"), nil), chunk(schemas.ChatStreamResponseChoiceDelta{}, schemas.Ptr("tool_calls")))
	if output := events[len(events)-1].Response.Output; len(output) != 1 || !strings.HasPrefix(*output[0].CallID, "call_") {
		t.Fatalf("call without an ID = %+v", output)
	}

	// What the conversion cannot represent ends the stream with an error event.
	for name, chunks := range map[string][]*schemas.BifrostChatResponse{
		"call without a name": {chunk(call(schemas.Ptr("a"), nil, "{}"), nil), chunk(schemas.ChatStreamResponseChoiceDelta{}, schemas.Ptr("tool_calls"))},
		"second choice":       {{ID: "c", Choices: []schemas.BifrostResponseChoice{{Index: 1, ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr("x")}}}}}},
		"text after finish":   {chunk(schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr("x")}, schemas.Ptr("stop")), chunk(schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr("y")}, nil)},
	} {
		events := run(chunks...)
		if last := events[len(events)-1]; last.Type != schemas.ResponsesStreamResponseTypeError || last.Message == nil {
			t.Fatalf("%s: last event = %+v", name, last)
		}
	}
}

// A reply and its stream give each reasoning ID one item of its own, as OpenAI pairs encrypted reasoning
// with the ID of its item, and leave a reply incomplete that ended for a reason that Responses has no
// word for.
func TestReplyAndStreamAgree(t *testing.T) {
	details := []schemas.ChatReasoningDetails{
		{ID: schemas.Ptr("rs_a"), Type: schemas.BifrostReasoningDetailsTypeText, Text: schemas.Ptr("one")},
		{ID: schemas.Ptr("rs_b"), Type: schemas.BifrostReasoningDetailsTypeEncrypted, Data: schemas.Ptr("ENC_B")},
		{ID: schemas.Ptr("rs_b"), Type: schemas.BifrostReasoningDetailsTypeText, Text: schemas.Ptr("two")},
	}
	want := []string{"rs_a one ", "rs_b two ENC_B"}
	reasoning := func(output []schemas.ResponsesMessage) []string {
		var items []string
		for _, item := range output {
			text, encrypted := "", ""
			if item.Content != nil {
				text = *item.Content.ContentBlocks[0].Text
			}
			if item.EncryptedContent != nil {
				encrypted = *item.EncryptedContent
			}
			items = append(items, *item.ID+" "+text+" "+encrypted)
		}
		return items
	}
	reply := &schemas.BifrostChatResponse{ID: "c", Choices: []schemas.BifrostResponseChoice{{
		FinishReason: schemas.Ptr("stop"),
		ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{Message: &schemas.ChatMessage{
			Role: schemas.ChatMessageRoleAssistant, ChatAssistantMessage: &schemas.ChatAssistantMessage{ReasoningDetails: details},
		}},
	}}}
	if got := reasoning(ResponsesReply(reply).Output); !reflect.DeepEqual(got, want) {
		t.Fatalf("reply reasoning items = %q", got)
	}
	for _, chunks := range [][][]schemas.ChatReasoningDetails{{details[:1], details[1:2], details[2:]}, {details[:1], details[1:]}, {details}} {
		var state ResponsesStream
		var events []*schemas.BifrostResponsesStreamResponse
		for _, chunk := range chunks {
			events = append(events, state.Events(&schemas.BifrostChatResponse{ID: "c", Choices: []schemas.BifrostResponseChoice{{ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
				Delta: &schemas.ChatStreamResponseChoiceDelta{ReasoningDetails: chunk},
			}}}})...)
		}
		events = append(events, state.Events(&schemas.BifrostChatResponse{ID: "c", Choices: []schemas.BifrostResponseChoice{{FinishReason: schemas.Ptr("stop"),
			ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{}}}}})...)
		contiguous(t, events)
		if got := reasoning(events[len(events)-1].Response.Output); !reflect.DeepEqual(got, want) {
			t.Fatalf("stream of %d chunks: reasoning items = %q", len(chunks), got)
		}
	}

	reply.Choices[0].FinishReason = schemas.Ptr("another_limit")
	var state ResponsesStream
	events := state.Events(&schemas.BifrostChatResponse{ID: "c", Choices: []schemas.BifrostResponseChoice{{FinishReason: reply.Choices[0].FinishReason,
		ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{Content: schemas.Ptr("x")}}}}})
	for _, ended := range []*schemas.BifrostResponsesResponse{ResponsesReply(reply), events[len(events)-1].Response} {
		if ended.Status == nil || *ended.Status != schemas.ResponsesResponseStatusIncomplete || ended.IncompleteDetails == nil || ended.IncompleteDetails.Reason != "another_limit" {
			t.Fatalf("a reply that ended for another reason = %+v", ended)
		}
	}
	reply.Choices[0].FinishReason = nil
	if status := ResponsesReply(reply).Status; status != nil {
		t.Fatalf("a reply without a finish reason has the status %s", *status)
	}
}

// Gemini signs several parts of a reply and names no reasoning ID, so each encrypted content gets an item
// of its own with the reasoning before it. It comes after the text that it signs in a stream, and a reply
// that was cut leaves that text incomplete.
func TestReasoningWithoutIDs(t *testing.T) {
	thought := func(text string) schemas.ChatReasoningDetails {
		return schemas.ChatReasoningDetails{Type: schemas.BifrostReasoningDetailsTypeText, Text: &text}
	}
	signed := func(data string) schemas.ChatReasoningDetails {
		return schemas.ChatReasoningDetails{Type: schemas.BifrostReasoningDetailsTypeEncrypted, Data: &data}
	}
	type piece struct {
		details []schemas.ChatReasoningDetails
		text    string
		refusal string
		call    string
	}
	calls := func(p piece) []schemas.ChatAssistantMessageToolCall {
		if p.call == "" {
			return nil
		}
		return []schemas.ChatAssistantMessageToolCall{{ID: &p.call, Function: schemas.ChatAssistantMessageToolCallFunction{Name: &p.call}}}
	}
	details := func(details ...schemas.ChatReasoningDetails) []schemas.ChatReasoningDetails { return details }
	for _, test := range []struct {
		name, finish string
		reply        piece
		chunks       []piece
		want, stream []string
	}{
		{"two signatures", "stop", piece{details: details(thought("one"), signed("A"), thought("two"), signed("B")), text: "Hi you"},
			[]piece{{details: details(thought("one"))}, {details: details(signed("A")), text: "Hi "}, {details: details(thought("two"))}, {details: details(signed("B")), text: "you"}},
			[]string{"reasoning one A completed", "reasoning two B completed", "message Hi you completed"},
			[]string{"reasoning one A completed", "message Hi  completed", "reasoning two B completed", "message you completed"}},
		{"two signatures without thoughts", "stop", piece{details: details(signed("A"), signed("B")), text: "Hi"},
			[]piece{{details: details(signed("A"), signed("B")), text: "Hi"}},
			[]string{"reasoning  A completed", "reasoning  B completed", "message Hi completed"},
			[]string{"reasoning  A completed", "reasoning  B completed", "message Hi completed"}},
		{"thoughts after a signature", "stop", piece{details: details(thought("one"), signed("A"), thought("two")), text: "Hi"},
			[]piece{{details: details(thought("one"), signed("A"))}, {details: details(thought("two"))}, {text: "Hi"}},
			[]string{"reasoning one A completed", "reasoning two  completed", "message Hi completed"},
			[]string{"reasoning one A completed", "reasoning two  completed", "message Hi completed"}},
		{"a cut text", "length", piece{details: details(thought("one"), signed("A")), text: "Hi"},
			[]piece{{details: details(thought("one"))}, {text: "Hi"}, {details: details(signed("A"))}},
			[]string{"reasoning one A completed", "message Hi incomplete"},
			[]string{"reasoning one  completed", "message Hi incomplete", "reasoning  A completed"}},
		{"a cut text beside its signature", "length", piece{details: details(thought("one"), signed("A")), text: "Hi"},
			[]piece{{details: details(thought("one"))}, {details: details(signed("A")), text: "Hi"}},
			[]string{"reasoning one A completed", "message Hi incomplete"},
			[]string{"reasoning one A completed", "message Hi incomplete"}},
		{"a cut refusal beside a signature", "length", piece{details: details(signed("A")), refusal: "No"},
			[]piece{{text: ""}, {details: details(signed("A")), refusal: "No"}},
			[]string{"reasoning  A completed", "message No incomplete"},
			[]string{"reasoning  A completed", "message No incomplete"}},
		{"a cut refusal behind signed thoughts", "length", piece{details: details(thought("one"), signed("A")), refusal: "No"},
			[]piece{{details: details(thought("one"), signed("A")), refusal: "No"}},
			[]string{"reasoning one A completed", "message No incomplete"},
			[]string{"reasoning one A completed", "message No incomplete"}},
		{"cut thoughts", "length", piece{details: details(thought("one"), signed("A"))},
			[]piece{{details: details(thought("one"))}, {details: details(signed("A"))}},
			[]string{"reasoning one A incomplete"}, []string{"reasoning one A incomplete"}},
		{"cut thoughts in one chunk", "length", piece{details: details(thought("one"), signed("A"))},
			[]piece{{details: details(thought("one"), signed("A"))}},
			[]string{"reasoning one A incomplete"}, []string{"reasoning one A incomplete"}},
		{"cut thoughts after a text", "length", piece{details: details(thought("one")), text: "Hi"},
			[]piece{{text: "Hi"}, {details: details(thought("one"))}},
			[]string{"reasoning one  completed", "message Hi incomplete"},
			[]string{"message Hi completed", "reasoning one  incomplete"}},
		{"a cut call after a text", "length", piece{details: details(signed("A")), text: "Hi", call: "look"},
			[]piece{{text: "Hi"}, {details: details(signed("A")), call: "look"}},
			[]string{"reasoning  A completed", "message Hi completed", "function_call look incomplete"},
			[]string{"message Hi completed", "reasoning  A completed", "function_call look incomplete"}},
		{"a cut call before a signature", "length", piece{details: details(signed("A")), text: "Hi", call: "look"},
			[]piece{{text: "Hi"}, {call: "look"}, {details: details(signed("A"))}},
			[]string{"reasoning  A completed", "message Hi completed", "function_call look incomplete"},
			[]string{"message Hi completed", "reasoning  A completed", "function_call look incomplete"}},
	} {
		items := func(output []schemas.ResponsesMessage) []string {
			var items []string
			for _, item := range output {
				text := ""
				if item.Content != nil {
					for _, block := range item.Content.ContentBlocks {
						if block.Text != nil {
							text += *block.Text
						} else {
							text += block.Refusal
						}
					}
				}
				switch *item.Type {
				case schemas.ResponsesMessageTypeReasoning:
					text += " "
					if item.EncryptedContent != nil {
						text += *item.EncryptedContent
					}
				case schemas.ResponsesMessageTypeFunctionCall:
					text = *item.ResponsesToolMessage.Name
				}
				items = append(items, string(*item.Type)+" "+text+" "+*item.Status)
			}
			return items
		}
		t.Run(test.name, func(t *testing.T) {
			assistant := &schemas.ChatAssistantMessage{ReasoningDetails: test.reply.details, ToolCalls: calls(test.reply)}
			if test.reply.refusal != "" {
				assistant.Refusal = &test.reply.refusal
			}
			reply := ResponsesReply(&schemas.BifrostChatResponse{ID: "c", Choices: []schemas.BifrostResponseChoice{{FinishReason: &test.finish,
				ChatNonStreamResponseChoice: &schemas.ChatNonStreamResponseChoice{Message: &schemas.ChatMessage{
					Role: schemas.ChatMessageRoleAssistant, Content: &schemas.ChatMessageContent{ContentStr: &test.reply.text}, ChatAssistantMessage: assistant,
				}}}}})
			if got := items(reply.Output); !reflect.DeepEqual(got, test.want) {
				t.Errorf("the reply has %q, want %q", got, test.want)
			}
			var state ResponsesStream
			var events []*schemas.BifrostResponsesStreamResponse
			for i, chunk := range test.chunks {
				choice := schemas.BifrostResponseChoice{ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{
					Content: &chunk.text, Refusal: &chunk.refusal, ReasoningDetails: chunk.details, ToolCalls: calls(chunk),
				}}}
				if i == len(test.chunks)-1 {
					choice.FinishReason = &test.finish
				}
				events = append(events, state.Events(&schemas.BifrostChatResponse{ID: "c", Choices: []schemas.BifrostResponseChoice{choice}})...)
			}
			contiguous(t, events)
			var done []schemas.ResponsesMessage
			for _, event := range events {
				if event.Type == schemas.ResponsesStreamResponseTypeOutputItemDone {
					done = append(done, *event.Item)
				}
			}
			if got := items(events[len(events)-1].Response.Output); !reflect.DeepEqual(got, test.stream) || !reflect.DeepEqual(items(done), test.stream) {
				t.Errorf("the stream has %q and ends %q, want %q", items(done), got, test.stream)
			}
		})
	}
}

func TestStreamReasoningDetails(t *testing.T) {
	var state ResponsesStream
	delta := func(details ...schemas.ChatReasoningDetails) *schemas.BifrostChatResponse {
		return &schemas.BifrostChatResponse{ID: "c", Choices: []schemas.BifrostResponseChoice{{ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{
			Delta: &schemas.ChatStreamResponseChoiceDelta{ReasoningDetails: details},
		}}}}
	}
	var events []*schemas.BifrostResponsesStreamResponse
	for _, chunk := range []*schemas.BifrostChatResponse{
		delta(schemas.ChatReasoningDetails{ID: schemas.Ptr("rs_x"), Type: schemas.BifrostReasoningDetailsTypeText, Text: schemas.Ptr("think")}),
		delta(schemas.ChatReasoningDetails{Type: schemas.BifrostReasoningDetailsTypeSummary, Summary: schemas.Ptr("sum")}),
		delta(schemas.ChatReasoningDetails{Type: schemas.BifrostReasoningDetailsTypeEncrypted, Data: schemas.Ptr("enc")}),
		{ID: "c", Choices: []schemas.BifrostResponseChoice{{FinishReason: schemas.Ptr("stop"), ChatStreamResponseChoice: &schemas.ChatStreamResponseChoice{Delta: &schemas.ChatStreamResponseChoiceDelta{}}}}},
	} {
		events = append(events, state.Events(chunk)...)
	}
	contiguous(t, events)
	var summarized bool
	for _, event := range events {
		if event.ItemID != nil && *event.ItemID != "rs_x" {
			t.Fatalf("event %s names item %s", event.Type, *event.ItemID)
		}
		summarized = summarized || event.Type == schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta && *event.Delta == "sum"
	}
	item := events[len(events)-1].Response.Output[0]
	if !summarized || *item.ID != "rs_x" || *item.Content.ContentBlocks[0].Text != "think" ||
		item.Summary[0].Text != "sum" || *item.EncryptedContent != "enc" {
		t.Fatalf("summarized %v, item %+v", summarized, item)
	}
}

// A Chat Completions reply, converted to Responses and sent back as input, is the assistant
// message that the provider gave.
func TestReplyRoundTrip(t *testing.T) {
	reply := chatReply("tool_calls")
	messages := chatMessages(ResponsesReply(reply).Output)
	original := reply.Choices[0].ChatNonStreamResponseChoice.Message
	if len(messages) != 1 {
		t.Fatalf("messages = %+v", messages)
	}
	got := messages[0]
	if *got.Content.ContentStr != *original.Content.ContentStr || *got.Reasoning != *original.Reasoning || got.ReasoningDetails != nil {
		t.Fatalf("message = %+v", got)
	}
	for i, call := range got.ToolCalls {
		want := original.ToolCalls[i]
		if *call.ID != *want.ID || *call.Function.Name != *want.Function.Name || call.Function.Arguments != want.Function.Arguments {
			t.Fatalf("call %d = %+v, want %+v", i, call, want)
		}
	}
}

func responseFormatAsMap(t *testing.T, responseFormat *interface{}) map[string]interface{} {
	t.Helper()
	om, ok := schemas.SafeExtractOrderedMap(*responseFormat)
	if !ok || om == nil {
		t.Fatalf("expected response_format to be readable as an object, got %T", *responseFormat)
	}
	return om.ToMap()
}

// A choice that forces a call goes on also where the request does not declare the tool, so that the provider
// refuses it. One that forces nothing stays out without tools, where Chat Completions refuses any choice.
func TestForcedChoiceOfAnUndeclaredTool(t *testing.T) {
	const declared = `[{"type":"function","name":"look"}]`
	for _, test := range []struct{ tools, choice, want string }{
		{declared, `{"type":"function","name":"save"}`, `{"type":"function","function":{"name":"save"}}`},
		{`[]`, `{"type":"function","name":"save"}`, `{"type":"function","function":{"name":"save"}}`},
		{`[]`, `"required"`, `"required"`},
		{`[]`, `"auto"`, `null`},
		{`[]`, `"none"`, `null`},
		{declared, `"none"`, `"none"`},
	} {
		var request schemas.BifrostResponsesRequest
		if err := json.Unmarshal([]byte(`{"input":[],"params":{"tools":`+test.tools+`,"tool_choice":`+test.choice+`}}`), &request); err != nil {
			t.Fatal(err)
		}
		if got, err := json.Marshal(ChatRequest(&request).Params.ToolChoice); err != nil || string(got) != test.want {
			t.Errorf("%s with %s = %s, %v, want %s", test.choice, test.tools, got, err, test.want)
		}
	}
}
