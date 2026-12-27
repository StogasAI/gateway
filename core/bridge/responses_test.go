package bridge

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

func TestResponsesGapNamesWhatResponsesCannotCarry(t *testing.T) {
	user := schemas.ChatMessage{Role: schemas.ChatMessageRoleUser, Content: &schemas.ChatMessageContent{ContentStr: schemas.Ptr("hi")}}
	params := func(p schemas.ChatParameters) schemas.BifrostChatRequest {
		return schemas.BifrostChatRequest{Params: &p, Input: []schemas.ChatMessage{user}}
	}
	messages := func(m ...schemas.ChatMessage) schemas.BifrostChatRequest { return schemas.BifrostChatRequest{Input: m} }
	assistant := func(content *schemas.ChatMessageContent, a schemas.ChatAssistantMessage) schemas.ChatMessage {
		return schemas.ChatMessage{Role: schemas.ChatMessageRoleAssistant, Content: content, ChatAssistantMessage: &a}
	}
	blocks := func(b ...schemas.ChatContentBlock) *schemas.ChatMessageContent {
		return &schemas.ChatMessageContent{ContentBlocks: b}
	}
	text := func(s string) schemas.ChatContentBlock {
		return schemas.ChatContentBlock{Type: schemas.ChatContentBlockTypeText, Text: schemas.Ptr(s)}
	}
	refusal := schemas.ChatContentBlock{Type: schemas.ChatContentBlockTypeRefusal, Refusal: schemas.Ptr("no")}
	format := func(v any) *any { return &v }
	function := schemas.ChatTool{Type: schemas.ChatToolTypeFunction, Function: &schemas.ChatToolFunction{Name: "lookup"}}
	call := func(c schemas.ChatAssistantMessageToolCall) schemas.ChatMessage {
		c.ID, c.Function.Name, c.Function.Arguments = schemas.Ptr("c1"), schemas.Ptr("lookup"), "{}"
		return assistant(nil, schemas.ChatAssistantMessage{ToolCalls: []schemas.ChatAssistantMessageToolCall{c}})
	}
	tests := []struct {
		name    string
		request schemas.BifrostChatRequest
		want    string
	}{
		{"audio output", params(schemas.ChatParameters{Audio: &schemas.ChatAudioParameters{}}), "audio"},
		{"logit bias", params(schemas.ChatParameters{LogitBias: &map[string]float64{"50256": -100}}), "logit_bias"},
		{"several choices", params(schemas.ChatParameters{N: schemas.Ptr(2)}), "n"},
		{"predicted output", params(schemas.ChatParameters{Prediction: &schemas.ChatPrediction{Type: "content", Content: "x"}}), "prediction"},
		{"seed", params(schemas.ChatParameters{Seed: schemas.Ptr(7)}), "seed"},
		{"stop sequence", params(schemas.ChatParameters{Stop: []string{"END"}}), "stop"},
		{"web search options", params(schemas.ChatParameters{WebSearchOptions: &schemas.ChatWebSearchOptions{}}), "web_search_options"},
		{"top_k", params(schemas.ChatParameters{TopK: schemas.Ptr(5)}), "top_k"},
		{"request cache control", params(schemas.ChatParameters{CacheControl: &schemas.CacheControl{Type: schemas.CacheControlTypeEphemeral}}), "cache_control"},
		{"audio modality", params(schemas.ChatParameters{Modalities: []string{"text", "audio"}}), "modalities[1]"},
		{"untyped response format", params(schemas.ChatParameters{ResponseFormat: format(map[string]any{"json_schema": map[string]any{}})}),
			"response_format"},
		{"unknown response format", params(schemas.ChatParameters{ResponseFormat: format(map[string]any{"type": "grammar"})}),
			"response_format.type"},
		{"schema format without its schema", params(schemas.ChatParameters{ResponseFormat: format(map[string]any{"type": "json_schema"})}),
			"response_format.json_schema"},
		{"Anthropic server tool", params(schemas.ChatParameters{Tools: []schemas.ChatTool{{Type: "web_search_20250305", Name: "web_search"}}}),
			"tools[0].type"},
		{"allowed hosted tool", params(schemas.ChatParameters{Tools: []schemas.ChatTool{function}, ToolChoice: &schemas.ChatToolChoice{ChatToolChoiceStruct: &schemas.ChatToolChoiceStruct{
			Type: schemas.ChatToolChoiceTypeAllowedTools, AllowedTools: &schemas.ChatToolChoiceAllowedTools{Mode: "auto", Tools: []schemas.ChatToolChoiceAllowedToolsTool{
				{Type: "function", Function: schemas.ChatToolChoiceFunction{Name: "lookup"}}, {Type: "web_search"},
			}},
		}}}), "tool_choice.allowed_tools.tools[1].type"},
		{"unknown role", messages(user, schemas.ChatMessage{Role: "critic", Content: user.Content}), "messages[1].role"},
		{"refusal in a user message", messages(schemas.ChatMessage{Role: schemas.ChatMessageRoleUser, Content: blocks(text("x"), refusal)}),
			"messages[0].content[1].type"},
		{"refusal in a system message", messages(schemas.ChatMessage{Role: schemas.ChatMessageRoleSystem, Content: blocks(refusal)}, user),
			"messages[0].content[0].type"},
		{"audio in a developer message", messages(schemas.ChatMessage{Role: schemas.ChatMessageRoleDeveloper, Content: blocks(schemas.ChatContentBlock{Type: schemas.ChatContentBlockTypeInputAudio})}, user),
			"messages[0].content[0].type"},
		{"image in an assistant message", messages(user, assistant(blocks(schemas.ChatContentBlock{Type: schemas.ChatContentBlockTypeImage,
			ImageURLStruct: &schemas.ChatInputImage{URL: "https://example.com/a.png"}}), schemas.ChatAssistantMessage{})),
			"messages[1].content[0].type"},
		{"refusal in a tool output", messages(schemas.ChatMessage{Role: schemas.ChatMessageRoleTool, Content: blocks(refusal), ChatToolMessage: &schemas.ChatToolMessage{ToolCallID: schemas.Ptr("c1")}}),
			"messages[0].content[0].type"},
		{"cache point", messages(schemas.ChatMessage{Role: schemas.ChatMessageRoleUser, Content: blocks(text("x"), schemas.ChatContentBlock{CachePoint: &schemas.CachePoint{Type: "default"}})}),
			"messages[0].content[1].cachePoint"},
		{"audio reply", messages(assistant(nil, schemas.ChatAssistantMessage{Audio: &schemas.ChatAudioMessageAudio{}})), "messages[0].audio"},
		{"image reply", messages(assistant(nil, schemas.ChatAssistantMessage{Images: []schemas.ChatAssistantMessageImage{{}}})), "messages[0].images"},
		{"unknown reasoning detail", messages(assistant(nil, schemas.ChatAssistantMessage{ReasoningDetails: []schemas.ChatReasoningDetails{
			{Type: schemas.BifrostReasoningDetailsTypeText, Text: schemas.Ptr("t")}, {Index: 1, Type: "reasoning.redacted"},
		}})), "messages[0].reasoning_details[1].type"},
		{"citation across text parts", messages(assistant(blocks(text("Hello "), text("world")), schemas.ChatAssistantMessage{Annotations: []schemas.ChatAssistantMessageAnnotation{
			{Type: "url_citation", URLCitation: schemas.ChatAssistantMessageAnnotationCitation{StartIndex: 0, EndIndex: 5, URL: schemas.Ptr("https://example.com/1")}},
			{Type: "url_citation", URLCitation: schemas.ChatAssistantMessageAnnotationCitation{StartIndex: 4, EndIndex: 8, URL: schemas.Ptr("https://example.com/2")}},
		}})), "messages[0].annotations[1]"},
		{"custom tool call without its input", messages(call(schemas.ChatAssistantMessageToolCall{Type: schemas.Ptr("custom")})),
			"messages[0].tool_calls[0].type"},
		{"function call with a custom input", messages(call(schemas.ChatAssistantMessageToolCall{Type: schemas.Ptr("function"), Custom: &schemas.ChatAssistantMessageToolCallCustom{Input: "x"}})),
			"messages[0].tool_calls[0].type"},
		{"tool call extra content", messages(call(schemas.ChatAssistantMessageToolCall{ExtraContent: json.RawMessage(`{"google":{"thought_signature":"x"}}`)})),
			"messages[0].tool_calls[0].extra_content"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if gap := ResponsesGap(&test.request); gap != test.want {
				t.Fatalf("gap = %q, want %q", gap, test.want)
			}
		})
	}
}

func TestResponsesGapAcceptsWhatResponsesCarries(t *testing.T) {
	schema := any(map[string]any{"type": "json_schema", "json_schema": map[string]any{"name": "answer", "schema": map[string]any{"type": "object"}}})
	request := schemas.BifrostChatRequest{
		Params: &schemas.ChatParameters{
			N: schemas.Ptr(1), LogitBias: &map[string]float64{}, Modalities: []string{"text"}, Stop: []string{},
			LogProbs: schemas.Ptr(true), TopLogProbs: schemas.Ptr(2), PresencePenalty: schemas.Ptr(0.1), FrequencyPenalty: schemas.Ptr(0.2),
			Reasoning:      &schemas.ChatReasoning{Effort: schemas.Ptr("high"), Display: schemas.Ptr("summarized"), Mode: schemas.Ptr("pro")},
			ResponseFormat: &schema,
			Tools: []schemas.ChatTool{
				{Type: schemas.ChatToolTypeFunction, Function: &schemas.ChatToolFunction{Name: "lookup"}},
				{Type: schemas.ChatToolTypeCustom, Custom: &schemas.ChatToolCustom{Name: "patch", Format: &schemas.ChatToolCustomFormat{
					Type: "grammar", Grammar: &schemas.ChatToolCustomGrammarFormat{Definition: "^[a-z]+$", Syntax: "regex"},
				}}},
			},
			ToolChoice: &schemas.ChatToolChoice{ChatToolChoiceStruct: &schemas.ChatToolChoiceStruct{Type: schemas.ChatToolChoiceTypeAllowedTools,
				AllowedTools: &schemas.ChatToolChoiceAllowedTools{Mode: "required", Tools: []schemas.ChatToolChoiceAllowedToolsTool{
					{Type: "function", Function: schemas.ChatToolChoiceFunction{Name: "lookup"}}, {Type: "custom", Custom: &schemas.ChatToolChoiceCustom{Name: "patch"}},
				}}}},
		},
		Input: responsesBridgeConversation(),
	}
	if gap := ResponsesGap(&request); gap != "" {
		t.Fatalf("gap = %+v, want none", gap)
	}
	var none *schemas.BifrostChatRequest
	if gap := ResponsesGap(none); gap != "" {
		t.Fatalf("nil request gap = %+v", gap)
	}
}

// responsesBridgeConversation is a conversation with every message and part that Responses
// carries.
func responsesBridgeConversation() []schemas.ChatMessage {
	cache := &schemas.CacheControl{Type: schemas.CacheControlTypeEphemeral}
	return []schemas.ChatMessage{
		{Role: schemas.ChatMessageRoleSystem, Content: &schemas.ChatMessageContent{ContentStr: schemas.Ptr("Be brief.")}},
		{Role: schemas.ChatMessageRoleDeveloper, Content: &schemas.ChatMessageContent{ContentBlocks: []schemas.ChatContentBlock{{Type: schemas.ChatContentBlockTypeText, Text: schemas.Ptr("Cite sources."), CacheControl: cache}}}},
		{Role: schemas.ChatMessageRoleUser, Content: &schemas.ChatMessageContent{ContentBlocks: []schemas.ChatContentBlock{
			{Type: schemas.ChatContentBlockTypeText, Text: schemas.Ptr("Look")},
			{Type: schemas.ChatContentBlockTypeImage, ImageURLStruct: &schemas.ChatInputImage{URL: "https://example.com/a.png", Detail: schemas.Ptr("low")}},
			{Type: schemas.ChatContentBlockTypeImage, ImageURLStruct: &schemas.ChatInputImage{FileID: schemas.Ptr("file-img")}},
			{Type: schemas.ChatContentBlockTypeFile, File: &schemas.ChatInputFile{FileData: schemas.Ptr("data:application/pdf;base64,AA=="), Filename: schemas.Ptr("a.pdf")}},
			{Type: schemas.ChatContentBlockTypeFile, File: &schemas.ChatInputFile{FileID: schemas.Ptr("file-1")}},
			{Type: schemas.ChatContentBlockTypeInputAudio, InputAudio: &schemas.ChatInputAudio{Data: "UklG", Format: schemas.Ptr("wav")}},
		}}},
		{Role: schemas.ChatMessageRoleAssistant, Content: &schemas.ChatMessageContent{ContentStr: schemas.Ptr("Héllo world")}, ChatAssistantMessage: &schemas.ChatAssistantMessage{
			ReasoningDetails: []schemas.ChatReasoningDetails{
				{ID: schemas.Ptr("rs_1"), Index: 0, Type: schemas.BifrostReasoningDetailsTypeSummary, Summary: schemas.Ptr("Plan.")},
				{ID: schemas.Ptr("rs_1"), Index: 1, Type: schemas.BifrostReasoningDetailsTypeEncrypted, Data: schemas.Ptr("ENC")},
			},
			Annotations: []schemas.ChatAssistantMessageAnnotation{{Type: "url_citation", URLCitation: schemas.ChatAssistantMessageAnnotationCitation{
				StartIndex: 6, EndIndex: 11, Title: "W", URL: schemas.Ptr("https://example.com/w"),
			}}},
			ToolCalls: []schemas.ChatAssistantMessageToolCall{
				{ID: schemas.Ptr("call_1"), Type: schemas.Ptr("function"), Function: schemas.ChatAssistantMessageToolCallFunction{Name: schemas.Ptr("weather"), Arguments: `{"city":"Paris"}`}},
				{Index: 1, ID: schemas.Ptr("call_2"), Type: schemas.Ptr("function"), Function: schemas.ChatAssistantMessageToolCallFunction{Name: schemas.Ptr("time"), Arguments: "{}"}, CacheControl: cache},
			},
		}},
		{Role: schemas.ChatMessageRoleTool, Content: &schemas.ChatMessageContent{ContentStr: schemas.Ptr("rain")}, ChatToolMessage: &schemas.ChatToolMessage{ToolCallID: schemas.Ptr("call_1")}},
		{Role: schemas.ChatMessageRoleTool, Content: &schemas.ChatMessageContent{ContentBlocks: []schemas.ChatContentBlock{
			{Type: schemas.ChatContentBlockTypeText, Text: schemas.Ptr("timeout")},
			{Type: schemas.ChatContentBlockTypeImage, ImageURLStruct: &schemas.ChatInputImage{URL: "https://example.com/c.png"}},
		}}, ChatToolMessage: &schemas.ChatToolMessage{ToolCallID: schemas.Ptr("call_2"), IsError: schemas.Ptr(true)}},
		{Role: schemas.ChatMessageRoleTool, ChatToolMessage: &schemas.ChatToolMessage{ToolCallID: schemas.Ptr("call_3")}},
		{Role: schemas.ChatMessageRoleAssistant, Content: &schemas.ChatMessageContent{ContentBlocks: []schemas.ChatContentBlock{{Type: schemas.ChatContentBlockTypeRefusal, Refusal: schemas.Ptr("I can't.")}}}},
		{Role: schemas.ChatMessageRoleAssistant, Content: &schemas.ChatMessageContent{ContentStr: schemas.Ptr("")}, ChatAssistantMessage: &schemas.ChatAssistantMessage{Reasoning: schemas.Ptr("plain")}},
		{Role: schemas.ChatMessageRoleAssistant},
	}
}

func jsonEqual(t *testing.T, got any, want string) {
	t.Helper()
	gotJSON, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var gotValue, wantValue any
	if err := json.Unmarshal(gotJSON, &gotValue); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(want), &wantValue); err != nil {
		t.Fatalf("want: %v", err)
	}
	if !reflect.DeepEqual(gotValue, wantValue) {
		t.Fatalf("got\n%s\nwant\n%s", gotJSON, want)
	}
}

// Each message becomes the items that a Responses reply gives for it, without the IDs and statuses
// that describe a reply.
func TestResponsesItemsConvertsTheConversation(t *testing.T) {
	jsonEqual(t, ResponsesRequest(&schemas.BifrostChatRequest{Input: responsesBridgeConversation()}).Input, `[
		{"type": "message", "role": "system", "content": "Be brief."},
		{"type": "message", "role": "developer", "content": [{"type": "input_text", "text": "Cite sources.", "cache_control": {"type": "ephemeral"}}]},
		{"type": "message", "role": "user", "content": [
			{"type": "input_text", "text": "Look"},
			{"type": "input_image", "image_url": "https://example.com/a.png", "detail": "low"},
			{"type": "input_image", "file_id": "file-img"},
			{"type": "input_file", "file_data": "data:application/pdf;base64,AA==", "filename": "a.pdf"},
			{"type": "input_file", "file_id": "file-1"},
			{"type": "input_audio", "audio_url": "data:audio/wav;base64,UklG"}
		]},
		{"type": "reasoning", "id": "rs_1", "summary": [{"type": "summary_text", "text": "Plan."}], "encrypted_content": "ENC"},
		{"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Héllo world", "logprobs": [],
			"annotations": [{"type": "url_citation", "start_index": 6, "end_index": 11, "title": "W", "url": "https://example.com/w"}]}]},
		{"type": "function_call", "call_id": "call_1", "name": "weather", "arguments": "{\"city\":\"Paris\"}"},
		{"type": "function_call", "call_id": "call_2", "name": "time", "arguments": "{}", "cache_control": {"type": "ephemeral"}},
		{"type": "function_call_output", "call_id": "call_1", "output": "rain"},
		{"type": "function_call_output", "call_id": "call_2", "status": "incomplete", "output": [
			{"type": "input_text", "text": "timeout"},
			{"type": "input_image", "image_url": "https://example.com/c.png"}
		]},
		{"type": "function_call_output", "call_id": "call_3", "output": ""},
		{"type": "message", "role": "assistant", "content": [{"type": "refusal", "refusal": "I can't."}]},
		{"type": "reasoning", "summary": [], "content": [{"type": "reasoning_text", "text": "plain"}]},
		{"type": "message", "role": "assistant", "content": ""}
	]`)
}

// A tool message answers the last call with its ID. OpenAI takes an output only of the call's kind, and agents
// use an ID again in a later turn.
func TestResponsesItemsAnswerTheLastCallOfAnID(t *testing.T) {
	var messages []schemas.ChatMessage
	if err := json.Unmarshal([]byte(`[
		{"role": "assistant", "content": null, "tool_calls": [{"id": "call_1", "type": "custom", "custom": {"name": "note", "input": "a"}}]},
		{"role": "tool", "tool_call_id": "call_1", "content": "one"},
		{"role": "assistant", "content": null, "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "look", "arguments": "{}"}}]},
		{"role": "tool", "tool_call_id": "call_1", "content": "two"},
		{"role": "assistant", "content": null, "tool_calls": [{"id": "call_1", "type": "custom", "custom": {"name": "note", "input": "b"}}]},
		{"role": "tool", "tool_call_id": "call_1", "content": "three"}
	]`), &messages); err != nil {
		t.Fatal(err)
	}
	jsonEqual(t, ResponsesRequest(&schemas.BifrostChatRequest{Input: messages}).Input, `[
		{"type": "custom_tool_call", "call_id": "call_1", "name": "note", "input": "a"},
		{"type": "custom_tool_call_output", "call_id": "call_1", "output": "one"},
		{"type": "function_call", "call_id": "call_1", "name": "look", "arguments": "{}"},
		{"type": "function_call_output", "call_id": "call_1", "output": "two"},
		{"type": "custom_tool_call", "call_id": "call_1", "name": "note", "input": "b"},
		{"type": "custom_tool_call_output", "call_id": "call_1", "output": "three"}
	]`)
}

// Text beside calls gets the commentary phase, and no other text gets one.
func TestCommentaryBeforeCalls(t *testing.T) {
	var messages []schemas.ChatMessage
	if err := json.Unmarshal([]byte(`[
		{"role": "user", "content": "Look."},
		{"role": "assistant", "content": "I look it up.", "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "look", "arguments": "{}"}}]},
		{"role": "tool", "tool_call_id": "call_1", "content": "rain"},
		{"role": "assistant", "content": "I note it.", "tool_calls": [{"id": "call_2", "type": "custom", "custom": {"name": "note", "input": "a"}}]},
		{"role": "tool", "tool_call_id": "call_2", "content": "ok"},
		{"role": "assistant", "content": "It rains."}
	]`), &messages); err != nil {
		t.Fatal(err)
	}
	input := ResponsesRequest(&schemas.BifrostChatRequest{Input: messages}).Input
	CommentaryBeforeCalls(input)
	var phases []string
	for _, item := range input {
		if item.Role != nil {
			phase := "none"
			if item.Phase != nil {
				phase = *item.Phase
			}
			phases = append(phases, string(*item.Role)+" "+phase)
		}
	}
	if want := []string{"user none", "assistant commentary", "assistant commentary", "assistant none"}; !slices.Equal(phases, want) {
		t.Errorf("the phases are %v, want %v", phases, want)
	}
}

// Reasoning details give one item for each run that one item holds, as OpenAI pairs encrypted
// reasoning with the ID of its item.
func TestResponsesItemsGroupsReasoningDetails(t *testing.T) {
	text := func(id *string, s string) schemas.ChatReasoningDetails {
		return schemas.ChatReasoningDetails{ID: id, Type: schemas.BifrostReasoningDetailsTypeText, Text: schemas.Ptr(s)}
	}
	summary := func(id *string, s string) schemas.ChatReasoningDetails {
		return schemas.ChatReasoningDetails{ID: id, Type: schemas.BifrostReasoningDetailsTypeSummary, Summary: schemas.Ptr(s)}
	}
	encrypted := func(id *string, s string) schemas.ChatReasoningDetails {
		return schemas.ChatReasoningDetails{ID: id, Type: schemas.BifrostReasoningDetailsTypeEncrypted, Data: schemas.Ptr(s)}
	}
	tests := []struct {
		name    string
		details []schemas.ChatReasoningDetails
		want    string
	}{
		{"an ID for each item", []schemas.ChatReasoningDetails{summary(schemas.Ptr("rs_a"), "a1"), summary(schemas.Ptr("rs_a"), "a2"), encrypted(schemas.Ptr("rs_a"), "A"), summary(schemas.Ptr("rs_b"), "b"), encrypted(schemas.Ptr("rs_b"), "B")}, `[
			{"type": "reasoning", "id": "rs_a", "summary": [{"type": "summary_text", "text": "a1"}, {"type": "summary_text", "text": "a2"}], "encrypted_content": "A"},
			{"type": "reasoning", "id": "rs_b", "summary": [{"type": "summary_text", "text": "b"}], "encrypted_content": "B"}
		]`},
		{"encrypted content ends its item", []schemas.ChatReasoningDetails{text(nil, "one"), encrypted(nil, "E1"), text(nil, "two"), encrypted(nil, "E2")}, `[
			{"type": "reasoning", "summary": [], "content": [{"type": "reasoning_text", "text": "one"}], "encrypted_content": "E1"},
			{"type": "reasoning", "summary": [], "content": [{"type": "reasoning_text", "text": "two"}], "encrypted_content": "E2"}
		]`},
		{"an item takes the first ID that its details name", []schemas.ChatReasoningDetails{text(nil, "t"), text(schemas.Ptr("rs_x"), "u"), encrypted(nil, "X")}, `[
			{"type": "reasoning", "id": "rs_x", "summary": [], "content": [{"type": "reasoning_text", "text": "t"}, {"type": "reasoning_text", "text": "u"}], "encrypted_content": "X"}
		]`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			message := schemas.ChatMessage{Role: schemas.ChatMessageRoleAssistant, ChatAssistantMessage: &schemas.ChatAssistantMessage{ReasoningDetails: test.details, Reasoning: schemas.Ptr("not used")}}
			jsonEqual(t, responsesItems(&message), test.want)
		})
	}
}

// A citation indexes the message's whole text, in runes, and goes to the part that holds it.
func TestResponsesItemsPlacesCitations(t *testing.T) {
	citation := func(start, end int, url string) schemas.ChatAssistantMessageAnnotation {
		return schemas.ChatAssistantMessageAnnotation{Type: "url_citation", URLCitation: schemas.ChatAssistantMessageAnnotationCitation{StartIndex: start, EndIndex: end, URL: schemas.Ptr(url)}}
	}
	message := schemas.ChatMessage{
		Role: schemas.ChatMessageRoleAssistant,
		Content: &schemas.ChatMessageContent{ContentBlocks: []schemas.ChatContentBlock{
			{Type: schemas.ChatContentBlockTypeText, Text: schemas.Ptr("Ünïcode ")},
			{Type: schemas.ChatContentBlockTypeRefusal, Refusal: schemas.Ptr("no")},
			{Type: schemas.ChatContentBlockTypeText, Text: schemas.Ptr("text")},
		}},
		ChatAssistantMessage: &schemas.ChatAssistantMessage{Annotations: []schemas.ChatAssistantMessageAnnotation{citation(10, 12, "https://b.example"), citation(0, 7, "https://a.example")}},
	}
	jsonEqual(t, responsesItems(&message), `[{"type": "message", "role": "assistant", "content": [
		{"type": "output_text", "text": "Ünïcode ", "logprobs": [], "annotations": [{"type": "url_citation", "start_index": 0, "end_index": 7, "title": "", "url": "https://a.example"}]},
		{"type": "refusal", "refusal": "no"},
		{"type": "output_text", "text": "text", "logprobs": [], "annotations": [{"type": "url_citation", "start_index": 2, "end_index": 4, "title": "", "url": "https://b.example"}]}
	]}]`)
}

func TestResponsesRequestCarriesParameters(t *testing.T) {
	schema := any(map[string]any{"type": "json_schema", "json_schema": map[string]any{"name": "answer", "strict": true, "schema": map[string]any{"type": "object"}}})
	request := &schemas.BifrostChatRequest{
		Provider: schemas.OpenAI,
		Model:    "gpt-5-pro",
		Params: &schemas.ChatParameters{
			FrequencyPenalty: schemas.Ptr(0.1), PresencePenalty: schemas.Ptr(0.2), Temperature: schemas.Ptr(0.3), TopP: schemas.Ptr(0.4),
			MaxCompletionTokens: schemas.Ptr(100), User: schemas.Ptr("u"), SafetyIdentifier: schemas.Ptr("s"), ParallelToolCalls: schemas.Ptr(false),
			PromptCacheKey: schemas.Ptr("k"), PromptCacheRetention: schemas.Ptr("24h"), Metadata: &map[string]any{"a": "b"},
			ServiceTier: schemas.Ptr(schemas.BifrostServiceTier("flex")), LogProbs: schemas.Ptr(true), TopLogProbs: schemas.Ptr(3),
			StreamOptions:  &schemas.ChatStreamOptions{IncludeUsage: schemas.Ptr(true)},
			Reasoning:      &schemas.ChatReasoning{Effort: schemas.Ptr("high"), Summary: schemas.Ptr("detailed"), Mode: schemas.Ptr("pro")},
			ResponseFormat: &schema,
			Verbosity:      schemas.Ptr("low"),
			Tools: []schemas.ChatTool{{Type: schemas.ChatToolTypeFunction, CacheControl: &schemas.CacheControl{Type: schemas.CacheControlTypeEphemeral},
				Function: &schemas.ChatToolFunction{Name: "lookup", Description: schemas.Ptr("Look up."), Strict: schemas.Ptr(true), Parameters: &schemas.ToolFunctionParameters{Type: "object"}}}},
			ToolChoice:  &schemas.ChatToolChoice{ChatToolChoiceStruct: &schemas.ChatToolChoiceStruct{Type: schemas.ChatToolChoiceTypeFunction, Function: &schemas.ChatToolChoiceFunction{Name: "lookup"}}},
			ExtraParams: map[string]any{"x": 1},
		},
	}
	converted := ResponsesRequest(request)
	if converted.Provider != schemas.OpenAI || converted.Model != "gpt-5-pro" {
		t.Fatalf("request = %+v", converted)
	}
	if converted.Params.ExtraParams["x"] != 1 {
		t.Fatalf("extra params = %v", converted.Params.ExtraParams)
	}
	converted.Params.ExtraParams = nil
	jsonEqual(t, converted.Params, `{
		"frequency_penalty": 0.1, "presence_penalty": 0.2, "temperature": 0.3, "top_p": 0.4,
		"max_output_tokens": 100, "user": "u", "safety_identifier": "s", "parallel_tool_calls": false,
		"prompt_cache_key": "k", "prompt_cache_retention": "24h", "metadata": {"a": "b"}, "service_tier": "flex",
		"store": false,
		"include": ["message.output_text.logprobs"], "top_logprobs": 3,
		"reasoning": {"effort": "high", "summary": "detailed", "mode": "pro"},
		"text": {"format": {"type": "json_schema", "name": "answer", "strict": true, "schema": {"type": "object"}}, "verbosity": "low"},
		"tools": [{"type": "function", "name": "lookup", "description": "Look up.", "strict": true, "parameters": {"type": "object", "properties": {}}, "cache_control": {"type": "ephemeral"}}],
		"tool_choice": {"type": "function", "name": "lookup"}
	}`)

	// Responses show reasoning only as summaries: summarized asks for them, and omitted leaves them
	// out as Responses do by default. Responses have no reasoning switch, so the effort none turns
	// reasoning off, and a request without an effort leaves it on.
	type reasoning = schemas.ResponsesParametersReasoning
	for name, test := range map[string]struct {
		chat schemas.ChatReasoning
		want *reasoning
	}{
		"summarized with an effort": {schemas.ChatReasoning{Effort: schemas.Ptr("low"), Display: schemas.Ptr("summarized")}, &reasoning{Effort: schemas.Ptr("low"), Summary: schemas.Ptr("auto")}},
		"summarized":                {schemas.ChatReasoning{Display: schemas.Ptr("summarized")}, &reasoning{Summary: schemas.Ptr("auto")}},
		"omitted":                   {schemas.ChatReasoning{Effort: schemas.Ptr("low"), Display: schemas.Ptr("omitted")}, &reasoning{Effort: schemas.Ptr("low")}},
		"switched off":              {schemas.ChatReasoning{Enabled: schemas.Ptr(false)}, &reasoning{Effort: schemas.Ptr("none")}},
		"switched on":               {schemas.ChatReasoning{Enabled: schemas.Ptr(true)}, nil},
	} {
		request.Params = &schemas.ChatParameters{Reasoning: &test.chat}
		if got := ResponsesRequest(request).Params.Reasoning; !reflect.DeepEqual(got, test.want) {
			t.Fatalf("%s: reasoning = %+v, want %+v", name, got, test.want)
		}
	}

	// The client's store wins, and a request without parameters asks only not to store.
	request.Params = &schemas.ChatParameters{Store: schemas.Ptr(true)}
	if store := ResponsesRequest(request).Params.Store; store == nil || !*store {
		t.Fatalf("store = %v, want true", store)
	}
	request.Params = nil
	jsonEqual(t, ResponsesRequest(request).Params, `{"store": false}`)
}

func TestResponsesRequestConvertsToolChoices(t *testing.T) {
	choice := func(c schemas.ChatToolChoice) string {
		out, _ := json.Marshal(ResponsesRequest(&schemas.BifrostChatRequest{Params: &schemas.ChatParameters{ToolChoice: &c}}).Params.ToolChoice)
		return string(out)
	}
	mode := func(m schemas.ChatToolChoiceType) schemas.ChatToolChoice {
		return schemas.ChatToolChoice{ChatToolChoiceStruct: &schemas.ChatToolChoiceStruct{Type: m}}
	}
	tests := []struct {
		name   string
		choice schemas.ChatToolChoice
		want   string
	}{
		{"string", schemas.ChatToolChoice{ChatToolChoiceStr: schemas.Ptr("none")}, `"none"`},
		{"auto mode", mode(schemas.ChatToolChoiceTypeAuto), `"auto"`},
		{"required mode", mode(schemas.ChatToolChoiceTypeRequired), `"required"`},
		{"Anthropic's any mode", mode(schemas.ChatToolChoiceTypeAny), `"required"`},
		{"allowed tools", schemas.ChatToolChoice{ChatToolChoiceStruct: &schemas.ChatToolChoiceStruct{Type: schemas.ChatToolChoiceTypeAllowedTools, AllowedTools: &schemas.ChatToolChoiceAllowedTools{
			Mode: "required", Tools: []schemas.ChatToolChoiceAllowedToolsTool{{Type: "function", Function: schemas.ChatToolChoiceFunction{Name: "a"}}, {Type: "function", Function: schemas.ChatToolChoiceFunction{Name: "b"}}},
		}}}, `{"type":"allowed_tools","mode":"required","tools":[{"type":"function","name":"a"},{"type":"function","name":"b"}]}`},
	}
	for _, test := range tests {
		if got := choice(test.choice); got != test.want {
			t.Errorf("%s: tool_choice = %s, want %s", test.name, got, test.want)
		}
	}
}

// openAIReply is a Responses reply as OpenAI gives it: reasoning with a summary of two parts and
// encrypted content, a message whose two text parts each cite a source, and two function calls.
func openAIReply() *schemas.BifrostResponsesResponse {
	citation := func(url string) schemas.ResponsesOutputMessageContentTextAnnotation {
		return schemas.ResponsesOutputMessageContentTextAnnotation{Type: "url_citation", StartIndex: schemas.Ptr(0), EndIndex: schemas.Ptr(5), Title: schemas.Ptr("T"), URL: schemas.Ptr(url)}
	}
	token := func(s string) schemas.ResponsesOutputMessageContentTextLogProb {
		return schemas.ResponsesOutputMessageContentTextLogProb{Token: s, LogProb: -0.5, TopLogProbs: []schemas.LogProb{{Token: s, LogProb: -0.5}}}
	}
	textPart := func(text string, url string, tokens ...schemas.ResponsesOutputMessageContentTextLogProb) schemas.ResponsesMessageContentBlock {
		return schemas.ResponsesMessageContentBlock{Type: schemas.ResponsesOutputMessageContentTypeText, Text: schemas.Ptr(text), ResponsesOutputMessageContentText: &schemas.ResponsesOutputMessageContentText{
			Annotations: []schemas.ResponsesOutputMessageContentTextAnnotation{citation(url)}, LogProbs: tokens,
		}}
	}
	return &schemas.BifrostResponsesResponse{
		ID: schemas.Ptr("resp_1"), CreatedAt: 100, Model: "gpt-5-pro", Status: schemas.Ptr(schemas.ResponsesResponseStatusCompleted),
		ServiceTier: schemas.Ptr(schemas.BifrostServiceTier("default")),
		Usage: &schemas.ResponsesResponseUsage{InputTokens: 10, OutputTokens: 20, TotalTokens: 30,
			OutputTokensDetails: &schemas.ResponsesResponseOutputTokens{ReasoningTokens: 5}},
		Output: []schemas.ResponsesMessage{
			{Type: schemas.Ptr(schemas.ResponsesMessageTypeReasoning), ID: schemas.Ptr("rs_1"), ResponsesReasoning: &schemas.ResponsesReasoning{
				Summary: []schemas.ResponsesReasoningSummary{
					{Type: schemas.ResponsesReasoningContentBlockTypeSummaryText, Text: "Plan the call."},
					{Type: schemas.ResponsesReasoningContentBlockTypeSummaryText, Text: "Check the city."},
				}, EncryptedContent: schemas.Ptr("ENC"),
			}},
			{Type: schemas.Ptr(schemas.ResponsesMessageTypeMessage), ID: schemas.Ptr("msg_1"), Role: schemas.Ptr(schemas.ResponsesInputMessageRoleAssistant), Status: schemas.Ptr(schemas.ResponsesResponseStatusCompleted),
				Content: &schemas.ResponsesMessageContent{ContentBlocks: []schemas.ResponsesMessageContentBlock{
					textPart("Héllo ", "https://a.example", token("Hé"), token("llo"), token(" ")),
					textPart("world", "https://b.example", token("world")),
				}}},
			{Type: schemas.Ptr(schemas.ResponsesMessageTypeFunctionCall), ID: schemas.Ptr("fc_1"), Status: schemas.Ptr(schemas.ResponsesResponseStatusCompleted),
				ResponsesToolMessage: &schemas.ResponsesToolMessage{CallID: schemas.Ptr("call_1"), Name: schemas.Ptr("weather"), Arguments: schemas.Ptr(`{"city":"Paris"}`)}},
			{Type: schemas.Ptr(schemas.ResponsesMessageTypeFunctionCall), ID: schemas.Ptr("fc_2"), Status: schemas.Ptr(schemas.ResponsesResponseStatusCompleted),
				ResponsesToolMessage: &schemas.ResponsesToolMessage{CallID: schemas.Ptr("call_2"), Name: schemas.Ptr("time"), Arguments: schemas.Ptr("{}")}},
		},
	}
}

func TestChatReplyJoinsTheReply(t *testing.T) {
	chat := ChatReply(openAIReply())
	if chat.ID != "resp_1" || chat.Created != 100 || chat.Model != "gpt-5-pro" || chat.Object != "chat.completion" ||
		*chat.ServiceTier != "default" || chat.ExtraFields.RequestType != schemas.ChatCompletionRequest {
		t.Fatalf("reply = %+v", chat)
	}
	if chat.Usage == nil || chat.Usage.PromptTokens != 10 || chat.Usage.CompletionTokens != 20 || chat.Usage.TotalTokens != 30 ||
		chat.Usage.CompletionTokensDetails == nil || chat.Usage.CompletionTokensDetails.ReasoningTokens != 5 {
		t.Fatalf("usage = %+v", chat.Usage)
	}
	if len(chat.Choices) != 1 {
		t.Fatalf("choices = %+v", chat.Choices)
	}
	choice := chat.Choices[0]
	if *choice.FinishReason != "tool_calls" || len(choice.LogProbs.Content) != 4 || choice.LogProbs.Content[3].Token != "world" ||
		len(choice.LogProbs.Content[0].TopLogProbs) != 1 {
		t.Fatalf("finish reason %s, log probabilities %+v", *choice.FinishReason, choice.LogProbs)
	}
	// The second part's citation counts from the start of the whole text: "Héllo " is six runes.
	// The reasoning text shows each summary part, a blank line between two.
	jsonEqual(t, choice.Message, `{
		"role": "assistant",
		"content": "Héllo world",
		"refusal": null,
		"reasoning": "Plan the call.\n\nCheck the city.",
		"reasoning_content": "Plan the call.\n\nCheck the city.",
		"reasoning_details": [
			{"id": "rs_1", "index": 0, "type": "reasoning.summary", "summary": "Plan the call."},
			{"id": "rs_1", "index": 1, "type": "reasoning.summary", "summary": "Check the city."},
			{"id": "rs_1", "index": 2, "type": "reasoning.encrypted", "data": "ENC"}
		],
		"annotations": [
			{"type": "url_citation", "url_citation": {"start_index": 0, "end_index": 5, "title": "T", "url": "https://a.example"}},
			{"type": "url_citation", "url_citation": {"start_index": 6, "end_index": 11, "title": "T", "url": "https://b.example"}}
		],
		"tool_calls": [
			{"index": 0, "type": "function", "id": "call_1", "function": {"name": "weather", "arguments": "{\"city\":\"Paris\"}"}},
			{"index": 0, "type": "function", "id": "call_2", "function": {"name": "time", "arguments": "{}"}}
		]
	}`)
}

func TestChatReplyGivesContentAsChatCompletionsDoes(t *testing.T) {
	message := func(output ...schemas.ResponsesMessage) *schemas.ChatMessage {
		reply := &schemas.BifrostResponsesResponse{ID: schemas.Ptr("r"), Status: schemas.Ptr(schemas.ResponsesResponseStatusCompleted), Output: output}
		return ChatReply(reply).Choices[0].ChatNonStreamResponseChoice.Message
	}
	refusal := schemas.ResponsesMessage{Type: schemas.Ptr(schemas.ResponsesMessageTypeMessage), Role: schemas.Ptr(schemas.ResponsesInputMessageRoleAssistant), Content: &schemas.ResponsesMessageContent{
		ContentBlocks: []schemas.ResponsesMessageContentBlock{{Type: schemas.ResponsesOutputMessageContentTypeRefusal, ResponsesOutputMessageContentRefusal: &schemas.ResponsesOutputMessageContentRefusal{Refusal: "I can't."}}},
	}}
	call := schemas.ResponsesMessage{Type: schemas.Ptr(schemas.ResponsesMessageTypeFunctionCall), ResponsesToolMessage: &schemas.ResponsesToolMessage{CallID: schemas.Ptr("c"), Name: schemas.Ptr("f"), Arguments: schemas.Ptr("{}")}}
	reasoning := schemas.ResponsesMessage{Type: schemas.Ptr(schemas.ResponsesMessageTypeReasoning), Content: &schemas.ResponsesMessageContent{ContentBlocks: []schemas.ResponsesMessageContentBlock{
		{Type: schemas.ResponsesOutputMessageContentTypeReasoning, Text: schemas.Ptr("Think ")},
		{Type: schemas.ResponsesOutputMessageContentTypeReasoning, Text: schemas.Ptr("more.")},
	}}, ResponsesReasoning: &schemas.ResponsesReasoning{}}

	if got := message(refusal); got.Content != nil || *got.Refusal != "I can't." {
		t.Errorf("refusal = %+v", got)
	}
	if got := message(call); got.Content != nil || len(got.ToolCalls) != 1 {
		t.Errorf("calls = %+v", got)
	}
	if got := message(); got.Content == nil || *got.Content.ContentStr != "" {
		t.Errorf("empty reply = %+v", got)
	}
	got := message(reasoning)
	want := []schemas.ChatReasoningDetails{
		{Index: 0, Type: schemas.BifrostReasoningDetailsTypeText, Text: schemas.Ptr("Think ")},
		{Index: 1, Type: schemas.BifrostReasoningDetailsTypeText, Text: schemas.Ptr("more.")},
	}
	if *got.Reasoning != "Think more." || !reflect.DeepEqual(got.ReasoningDetails, want) || *got.Content.ContentStr != "" {
		t.Errorf("reasoning = %v, details = %+v, content = %+v", got.Reasoning, got.ReasoningDetails, got.Content)
	}
}

func TestChatFinishReasonOfAResponsesReply(t *testing.T) {
	incomplete := func(reason string) *schemas.ResponsesResponseIncompleteDetails {
		return &schemas.ResponsesResponseIncompleteDetails{Reason: reason}
	}
	tests := []struct {
		name       string
		status     string
		incomplete *schemas.ResponsesResponseIncompleteDetails
		calls      bool
		want       *string
	}{
		{"completed", schemas.ResponsesResponseStatusCompleted, nil, false, schemas.Ptr("stop")},
		{"completed with calls", schemas.ResponsesResponseStatusCompleted, nil, true, schemas.Ptr("tool_calls")},
		{"output limit", schemas.ResponsesResponseStatusIncomplete, incomplete(schemas.ResponsesResponseIncompleteReasonMaxOutputTokens), false, schemas.Ptr("length")},
		{"content filter", schemas.ResponsesResponseStatusIncomplete, incomplete(schemas.ResponsesResponseIncompleteReasonContentFilter), false, schemas.Ptr("content_filter")},
		{"cut short for another reason", schemas.ResponsesResponseStatusIncomplete, incomplete("max_tool_calls"), false, schemas.Ptr("length")},
		{"failed", schemas.ResponsesResponseStatusFailed, nil, false, nil},
		{"in progress", schemas.ResponsesResponseStatusInProgress, nil, false, nil},
	}
	for _, test := range tests {
		got := chatFinishReason(schemas.Ptr(test.status), test.incomplete, test.calls)
		if !reflect.DeepEqual(got, test.want) {
			t.Errorf("%s: finish reason = %v, want %v", test.name, got, test.want)
		}
	}
}

// openAIStream streams openAIReply as OpenAI does.
func openAIStream() []*schemas.BifrostResponsesStreamResponse {
	reply := openAIReply()
	var events []*schemas.BifrostResponsesStreamResponse
	add := func(event schemas.BifrostResponsesStreamResponse) {
		event.SequenceNumber = len(events)
		events = append(events, &event)
	}
	at := func(output int) *int { return schemas.Ptr(output) }
	created := *reply
	created.Status, created.Output, created.Usage = schemas.Ptr(schemas.ResponsesResponseStatusInProgress), nil, nil
	add(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeCreated, Response: &created})
	add(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeInProgress, Response: &created})

	reasoning := reply.Output[0]
	add(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputItemAdded, OutputIndex: at(0), Item: &schemas.ResponsesMessage{
		Type: reasoning.Type, ID: reasoning.ID, ResponsesReasoning: &schemas.ResponsesReasoning{Summary: []schemas.ResponsesReasoningSummary{}},
	}})
	for index, summary := range reasoning.ResponsesReasoning.Summary {
		add(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeReasoningSummaryPartAdded, OutputIndex: at(0), ItemID: reasoning.ID, SummaryIndex: at(index),
			Part: &schemas.ResponsesMessageContentBlock{Type: schemas.ResponsesOutputMessageContentTypeSummaryText, Text: schemas.Ptr("")}})
		cut := len(summary.Text) / 2
		add(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta, OutputIndex: at(0), ItemID: reasoning.ID, SummaryIndex: at(index), Delta: schemas.Ptr(summary.Text[:cut])})
		add(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta, OutputIndex: at(0), ItemID: reasoning.ID, SummaryIndex: at(index), Delta: schemas.Ptr(summary.Text[cut:])})
		add(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeReasoningSummaryTextDone, OutputIndex: at(0), ItemID: reasoning.ID, SummaryIndex: at(index), Text: schemas.Ptr(summary.Text)})
		add(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeReasoningSummaryPartDone, OutputIndex: at(0), ItemID: reasoning.ID, SummaryIndex: at(index),
			Part: &schemas.ResponsesMessageContentBlock{Type: schemas.ResponsesOutputMessageContentTypeSummaryText, Text: schemas.Ptr(summary.Text)}})
	}
	add(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputItemDone, OutputIndex: at(0), Item: &reasoning})

	message := reply.Output[1]
	add(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputItemAdded, OutputIndex: at(1), Item: &schemas.ResponsesMessage{
		Type: message.Type, ID: message.ID, Role: message.Role, Status: schemas.Ptr(schemas.ResponsesResponseStatusInProgress), Content: &schemas.ResponsesMessageContent{ContentBlocks: []schemas.ResponsesMessageContentBlock{}},
	}})
	for content, part := range message.Content.ContentBlocks {
		empty := schemas.ResponsesMessageContentBlock{Type: part.Type, Text: schemas.Ptr(""), ResponsesOutputMessageContentText: &schemas.ResponsesOutputMessageContentText{
			Annotations: []schemas.ResponsesOutputMessageContentTextAnnotation{}, LogProbs: []schemas.ResponsesOutputMessageContentTextLogProb{},
		}}
		add(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeContentPartAdded, OutputIndex: at(1), ItemID: message.ID, ContentIndex: at(content), Part: &empty})
		for _, token := range part.LogProbs {
			add(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputTextDelta, OutputIndex: at(1), ItemID: message.ID, ContentIndex: at(content),
				Delta: schemas.Ptr(token.Token), LogProbs: []schemas.ResponsesOutputMessageContentTextLogProb{token}})
		}
		add(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputTextAnnotationAdded, OutputIndex: at(1), ItemID: message.ID, ContentIndex: at(content),
			AnnotationIndex: at(0), Annotation: &part.Annotations[0]})
		add(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputTextDone, OutputIndex: at(1), ItemID: message.ID, ContentIndex: at(content),
			Text: part.Text, LogProbs: part.LogProbs})
		add(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeContentPartDone, OutputIndex: at(1), ItemID: message.ID, ContentIndex: at(content), Part: &part})
	}
	add(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputItemDone, OutputIndex: at(1), Item: &message})

	for output := 2; output < 4; output++ {
		call := reply.Output[output]
		started := call
		started.Status = schemas.Ptr(schemas.ResponsesResponseStatusInProgress)
		started.ResponsesToolMessage = &schemas.ResponsesToolMessage{CallID: call.CallID, Name: call.Name, Arguments: schemas.Ptr("")}
		add(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputItemAdded, OutputIndex: at(output), Item: &started})
		arguments := *call.Arguments
		add(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta, OutputIndex: at(output), ItemID: call.ID, Delta: schemas.Ptr(arguments[:1])})
		add(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta, OutputIndex: at(output), ItemID: call.ID, Delta: schemas.Ptr(arguments[1:])})
		add(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDone, OutputIndex: at(output), ItemID: call.ID, Arguments: call.Arguments})
		add(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputItemDone, OutputIndex: at(output), Item: &call})
	}
	add(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeCompleted, Response: reply})
	return events
}

// streamed is a Chat Completions stream accumulated as OpenAI's SDKs accumulate one.
type streamed struct {
	message *schemas.ChatMessage
	finish  *string
	tokens  []schemas.ContentLogProb
	usage   *schemas.BifrostLLMUsage
}

func accumulate(t *testing.T, events []*schemas.BifrostResponsesStreamResponse) streamed {
	t.Helper()
	var state ChatStream
	assistant := &schemas.ChatAssistantMessage{}
	out := streamed{message: &schemas.ChatMessage{ChatAssistantMessage: assistant}}
	var content, refusal, reasoning *string
	join := func(field **string, value *string) {
		if value == nil {
			return
		}
		if *field == nil {
			*field = schemas.Ptr("")
		}
		*field = schemas.Ptr(**field + *value)
	}
	for i, event := range events {
		chunk := state.Chunk(event)
		if chunk.ID != "resp_1" || chunk.Model != "gpt-5-pro" || chunk.Created != 100 || chunk.Object != "chat.completion.chunk" ||
			chunk.ExtraFields.RequestType != schemas.ChatCompletionStreamRequest || len(chunk.Choices) != 1 {
			t.Fatalf("chunk %d = %+v", i, chunk)
		}
		choice := chunk.Choices[0]
		delta := choice.Delta
		if (delta.Role != nil) != (i == 0) {
			t.Fatalf("chunk %d role = %v", i, delta.Role)
		}
		if delta.Role != nil {
			out.message.Role = schemas.ChatMessageRole(*delta.Role)
		}
		if delta.Content != nil && delta.Refusal != nil {
			t.Fatalf("chunk %d holds content and a refusal", i)
		}
		join(&content, delta.Content)
		join(&refusal, delta.Refusal)
		join(&reasoning, delta.Reasoning)
		for _, detail := range delta.ReasoningDetails {
			if detail.Index == len(assistant.ReasoningDetails) {
				assistant.ReasoningDetails = append(assistant.ReasoningDetails, detail)
				continue
			}
			merged := &assistant.ReasoningDetails[detail.Index]
			join(&merged.Text, detail.Text)
			join(&merged.Summary, detail.Summary)
		}
		assistant.Annotations = append(assistant.Annotations, delta.Annotations...)
		for _, call := range delta.ToolCalls {
			if int(call.Index) == len(assistant.ToolCalls) {
				call.Index = 0
				assistant.ToolCalls = append(assistant.ToolCalls, call)
				continue
			}
			assistant.ToolCalls[call.Index].Function.Arguments += call.Function.Arguments
		}
		if choice.LogProbs != nil {
			out.tokens = append(out.tokens, choice.LogProbs.Content...)
		}
		if choice.FinishReason != nil {
			out.finish = choice.FinishReason
		}
		if chunk.Usage != nil && choice.FinishReason == nil {
			t.Fatalf("chunk %d has usage before the finish reason", i)
		}
		if chunk.Usage != nil {
			out.usage = chunk.Usage
		}
	}
	assistant.Reasoning, assistant.Refusal = reasoning, refusal
	if content != nil || (refusal == nil && len(assistant.ToolCalls) == 0) {
		out.message.Content = &schemas.ChatMessageContent{ContentStr: content}
		if content == nil {
			out.message.Content.ContentStr = schemas.Ptr("")
		}
	}
	return out
}

// agrees checks that a stream accumulates to the reply that ChatReply gives.
func agrees(t *testing.T, got streamed, reply *schemas.BifrostResponsesResponse) {
	t.Helper()
	want := ChatReply(reply)
	choice := want.Choices[0]
	gotJSON, _ := json.Marshal(got.message)
	wantJSON, _ := json.Marshal(choice.Message)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("stream message\n%s\nreply message\n%s", gotJSON, wantJSON)
	}
	var wantTokens []schemas.ContentLogProb
	if choice.LogProbs != nil {
		wantTokens = choice.LogProbs.Content
	}
	if !reflect.DeepEqual(got.finish, choice.FinishReason) || !reflect.DeepEqual(got.tokens, wantTokens) || !reflect.DeepEqual(got.usage, want.Usage) {
		t.Fatalf("stream finish %v, tokens %+v, usage %+v; reply finish %v, tokens %+v, usage %+v",
			got.finish, got.tokens, got.usage, choice.FinishReason, wantTokens, want.Usage)
	}
}

func TestResponsesStreamAccumulatesToTheReply(t *testing.T) {
	agrees(t, accumulate(t, openAIStream()), openAIReply())
}

// A provider that sends values whole, in done events or in items, gives each value once.
func TestResponsesStreamSendsWhatDeltasLeftOut(t *testing.T) {
	var whole []*schemas.BifrostResponsesStreamResponse
	for _, event := range openAIStream() {
		switch event.Type {
		case schemas.ResponsesStreamResponseTypeOutputTextDelta, schemas.ResponsesStreamResponseTypeReasoningSummaryTextDelta,
			schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta, schemas.ResponsesStreamResponseTypeOutputTextAnnotationAdded:
			continue
		}
		whole = append(whole, event)
	}
	agrees(t, accumulate(t, whole), openAIReply())

	var itemsOnly []*schemas.BifrostResponsesStreamResponse
	for _, event := range openAIStream() {
		switch event.Type {
		case schemas.ResponsesStreamResponseTypeCreated, schemas.ResponsesStreamResponseTypeOutputItemDone, schemas.ResponsesStreamResponseTypeCompleted:
			itemsOnly = append(itemsOnly, event)
		}
	}
	agrees(t, accumulate(t, itemsOnly), openAIReply())
}

// The last event repeats the whole reply. What no earlier event showed reaches the client from there, all of the
// reply or one item of it, and what an event showed does not come a second time, whatever its place in the reply.
func TestResponsesStreamSendsWhatOnlyTheLastEventHolds(t *testing.T) {
	kept := func(keep func(event *schemas.BifrostResponsesStreamResponse) bool) (events []*schemas.BifrostResponsesStreamResponse) {
		for _, event := range openAIStream() {
			if event.Response != nil || keep(event) {
				events = append(events, event)
			}
		}
		return events
	}
	agrees(t, accumulate(t, kept(func(*schemas.BifrostResponsesStreamResponse) bool { return false })), openAIReply())
	last := len(openAIReply().Output) - 1
	agrees(t, accumulate(t, kept(func(event *schemas.BifrostResponsesStreamResponse) bool { return *event.OutputIndex != last })), openAIReply())

	// An item without events of its own stands before the message, whose events have another place then.
	shown := func(place *int, id string) string {
		reply := openAIReply()
		reply.Output = []schemas.ResponsesMessage{
			{ID: schemas.Ptr("ws_1"), Type: schemas.Ptr(schemas.ResponsesMessageTypeWebSearchCall)},
			{ID: schemas.Ptr("msg_1"), Type: schemas.Ptr(schemas.ResponsesMessageTypeMessage), Content: &schemas.ResponsesMessageContent{ContentBlocks: []schemas.ResponsesMessageContentBlock{
				{Type: schemas.ResponsesOutputMessageContentTypeText, Text: schemas.Ptr("Hello")},
			}}},
		}
		return *accumulate(t, []*schemas.BifrostResponsesStreamResponse{
			openAIStream()[0],
			{Type: schemas.ResponsesStreamResponseTypeOutputTextDelta, OutputIndex: place, ContentIndex: schemas.Ptr(0), ItemID: schemas.Ptr(id), Delta: schemas.Ptr("Hello")},
			{Type: schemas.ResponsesStreamResponseTypeCompleted, Response: reply},
		}).message.Content.ContentStr
	}
	for named, text := range map[string]string{
		"its place in the reply": shown(schemas.Ptr(1), ""), "its ID and another place": shown(schemas.Ptr(0), "msg_1"), "no place": shown(nil, ""),
	} {
		if text != "Hello" {
			t.Errorf("a message whose event named %s reaches the client as %q", named, text)
		}
	}
}

func TestResponsesStreamCatchesUpOnlyAnExtension(t *testing.T) {
	var state ChatStream
	text := func(kind schemas.ResponsesStreamResponseType, delta, whole *string) *schemas.ChatStreamResponseChoiceDelta {
		event := &schemas.BifrostResponsesStreamResponse{Type: kind, OutputIndex: schemas.Ptr(0), ContentIndex: schemas.Ptr(0), Delta: delta, Text: whole}
		return state.Chunk(event).Choices[0].Delta
	}
	text(schemas.ResponsesStreamResponseTypeOutputTextDelta, schemas.Ptr("Hel"), nil)
	if rest := text(schemas.ResponsesStreamResponseTypeOutputTextDone, nil, schemas.Ptr("Hello")); rest.Content == nil || *rest.Content != "lo" {
		t.Fatalf("rest = %+v, want lo", rest.Content)
	}
	// A whole value that does not extend what the stream sent cannot be reconciled, and adds
	// nothing.
	if rest := text(schemas.ResponsesStreamResponseTypeOutputTextDone, nil, schemas.Ptr("Help")); rest.Content != nil {
		t.Fatalf("rest = %q, want none", *rest.Content)
	}
}

func TestResponsesStreamNumbersCallsAndEndsIncomplete(t *testing.T) {
	var state ChatStream
	convert := func(event schemas.BifrostResponsesStreamResponse) schemas.BifrostResponseChoice {
		return state.Chunk(&event).Choices[0]
	}
	added := func(output int, id string) schemas.BifrostResponsesStreamResponse {
		return schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeOutputItemAdded, OutputIndex: schemas.Ptr(output), Item: &schemas.ResponsesMessage{
			Type: schemas.Ptr(schemas.ResponsesMessageTypeFunctionCall), ResponsesToolMessage: &schemas.ResponsesToolMessage{CallID: schemas.Ptr(id), Name: schemas.Ptr("f"), Arguments: schemas.Ptr("")},
		}}
	}
	arguments := func(output int, delta string) schemas.BifrostResponsesStreamResponse {
		return schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeFunctionCallArgumentsDelta, OutputIndex: schemas.Ptr(output), Delta: schemas.Ptr(delta)}
	}
	first := convert(added(3, "call_a")).Delta.ToolCalls
	second := convert(added(5, "call_b")).Delta.ToolCalls
	more := convert(arguments(3, "{}")).Delta.ToolCalls
	if len(first) != 1 || first[0].Index != 0 || *first[0].ID != "call_a" || *first[0].Type != "function" ||
		len(second) != 1 || second[0].Index != 1 || len(more) != 1 || more[0].Index != 0 || more[0].Function.Arguments != "{}" || more[0].ID != nil {
		t.Fatalf("calls: %+v, %+v, %+v", first, second, more)
	}
	end := convert(schemas.BifrostResponsesStreamResponse{Type: schemas.ResponsesStreamResponseTypeIncomplete, Response: &schemas.BifrostResponsesResponse{
		Status: schemas.Ptr(schemas.ResponsesResponseStatusIncomplete), IncompleteDetails: &schemas.ResponsesResponseIncompleteDetails{Reason: schemas.ResponsesResponseIncompleteReasonMaxOutputTokens},
	}})
	if end.FinishReason == nil || *end.FinishReason != "length" {
		t.Fatalf("finish reason = %v, want length", end.FinishReason)
	}
}

func TestResponsesStreamCarriesRefusalsAndReasoning(t *testing.T) {
	reply := &schemas.BifrostResponsesResponse{ID: schemas.Ptr("resp_1"), CreatedAt: 100, Model: "gpt-5-pro", Status: schemas.Ptr(schemas.ResponsesResponseStatusCompleted),
		Usage: &schemas.ResponsesResponseUsage{InputTokens: 3, OutputTokens: 4, TotalTokens: 7}, Output: []schemas.ResponsesMessage{
			{Type: schemas.Ptr(schemas.ResponsesMessageTypeReasoning), ID: schemas.Ptr("rs_1"), Content: &schemas.ResponsesMessageContent{ContentBlocks: []schemas.ResponsesMessageContentBlock{
				{Type: schemas.ResponsesOutputMessageContentTypeReasoning, Text: schemas.Ptr("Think.")},
			}}, ResponsesReasoning: &schemas.ResponsesReasoning{Summary: []schemas.ResponsesReasoningSummary{}}},
			{Type: schemas.Ptr(schemas.ResponsesMessageTypeMessage), Role: schemas.Ptr(schemas.ResponsesInputMessageRoleAssistant), Content: &schemas.ResponsesMessageContent{ContentBlocks: []schemas.ResponsesMessageContentBlock{
				{Type: schemas.ResponsesOutputMessageContentTypeRefusal, ResponsesOutputMessageContentRefusal: &schemas.ResponsesOutputMessageContentRefusal{Refusal: "I can't."}},
			}}},
		}}
	events := []*schemas.BifrostResponsesStreamResponse{
		{Type: schemas.ResponsesStreamResponseTypeCreated, Response: &schemas.BifrostResponsesResponse{ID: reply.ID, CreatedAt: 100, Model: reply.Model}},
		{Type: schemas.ResponsesStreamResponseTypeReasoningTextDelta, OutputIndex: schemas.Ptr(0), ContentIndex: schemas.Ptr(0), ItemID: schemas.Ptr("rs_1"), Delta: schemas.Ptr("Think.")},
		{Type: schemas.ResponsesStreamResponseTypeOutputItemDone, OutputIndex: schemas.Ptr(0), Item: &reply.Output[0]},
		{Type: schemas.ResponsesStreamResponseTypeRefusalDelta, OutputIndex: schemas.Ptr(1), ContentIndex: schemas.Ptr(0), Delta: schemas.Ptr("I can")},
		{Type: schemas.ResponsesStreamResponseTypeRefusalDone, OutputIndex: schemas.Ptr(1), ContentIndex: schemas.Ptr(0), Refusal: schemas.Ptr("I can't.")},
		{Type: schemas.ResponsesStreamResponseTypeCompleted, Response: reply},
	}
	agrees(t, accumulate(t, events), reply)
}

// A Responses reply that a Chat Completions client sends back as history reaches Responses as
// the items the reply gave, so OpenAI finds its encrypted reasoning under the ID it gave it.
func TestResponsesReplyRoundTripsThroughChatHistory(t *testing.T) {
	reply := openAIReply()
	reply.Output[1].Content.ContentBlocks = reply.Output[1].Content.ContentBlocks[1:]
	message := ChatReply(reply).Choices[0].ChatNonStreamResponseChoice.Message
	want := make([]schemas.ResponsesMessage, len(reply.Output))
	for i, item := range reply.Output {
		item.Status = nil
		if *item.Type != schemas.ResponsesMessageTypeReasoning {
			item.ID = nil
		}
		if item.Content != nil {
			blocks := append([]schemas.ResponsesMessageContentBlock(nil), item.Content.ContentBlocks...)
			for j := range blocks {
				text := *blocks[j].ResponsesOutputMessageContentText
				text.LogProbs = []schemas.ResponsesOutputMessageContentTextLogProb{}
				blocks[j].ResponsesOutputMessageContentText = &text
			}
			item.Content = &schemas.ResponsesMessageContent{ContentBlocks: blocks}
		}
		want[i] = item
	}
	wantJSON, _ := json.Marshal(want)
	jsonEqual(t, responsesItems(message), string(wantJSON))

	// The Responses to Chat Completions conversion, which serves Chat Completions providers that
	// take no citations in history, reads back the rest of the message.
	back := chatMessages(responsesItems(message))
	if len(back) != 1 || *back[0].Content.ContentStr != *message.Content.ContentStr ||
		!reflect.DeepEqual(back[0].ReasoningDetails, message.ReasoningDetails) || len(back[0].ToolCalls) != len(message.ToolCalls) {
		t.Fatalf("history = %+v", back)
	}
	for i, call := range back[0].ToolCalls {
		if want := message.ToolCalls[i]; *call.ID != *want.ID || *call.Function.Name != *want.Function.Name || call.Function.Arguments != want.Function.Arguments {
			t.Fatalf("call %d = %+v, want %+v", i, call, want)
		}
	}
}
