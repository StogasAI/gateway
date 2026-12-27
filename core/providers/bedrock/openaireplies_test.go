package bedrock

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/maximhq/bifrost/core/schemas"
)

// TestOpenAIRepliesReadsChat reads whole replies of Bedrock's Chat Completions API. Tagged reasoning
// moves into its own field, and the markup of DeepSeek V3.2 before a call goes, while the same text of
// another model, or without a call, is the answer.
func TestOpenAIRepliesReadsChat(t *testing.T) {
	const deepSeek, qwen = "deepseek.v3.2", "qwen.qwen3-235b-a22b-2507-v1:0"
	const calls = `,"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"get_weather","arguments":"{}"}}]`
	for name, test := range map[string]struct{ model, content, calls, answer, reasoning string }{
		"an answer":                      {qwen, "Sunny.", "", `"Sunny."`, ""},
		"an empty answer":                {qwen, "", "", `""`, ""},
		"reasoning and an answer":        {qwen, "<reasoning>Paris is warm.</reasoning>Sunny.", "", `"Sunny."`, "Paris is warm."},
		"reasoning in two pieces":        {qwen, "<reasoning>Paris </reasoning><reasoning>is warm.</reasoning>Sunny.", "", `"Sunny."`, "Paris is warm."},
		"reasoning that was cut off":     {qwen, "<reasoning>Paris is", "", `null`, "Paris is"},
		"reasoning before a call":        {qwen, "<reasoning>I need the tool.</reasoning>", calls, `null`, "I need the tool."},
		"a tag inside the answer":        {qwen, "Write <reasoning>x</reasoning>.", "", `"Write <reasoning>x</reasoning>."`, ""},
		"markup before a call":           {deepSeek, "Let me see.\n\n<｜DSML｜function_calls", calls, `"Let me see.\n\n"`, ""},
		"nothing but markup":             {deepSeek, "\n\n<｜DSML｜function_calls", calls, `null`, ""},
		"reasoning, markup and a call":   {deepSeek, "<reasoning>I need it.</reasoning>\n\n<｜DSML｜function_calls", calls, `null`, "I need it."},
		"markup without a call":          {deepSeek, "The tag is <｜DSML｜function_calls", "", `"The tag is <｜DSML｜function_calls"`, ""},
		"another model with this markup": {qwen, "The tag is <｜DSML｜function_calls", calls, `"The tag is <｜DSML｜function_calls"`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			content, err := json.Marshal(strings.NewReplacer(`\n`, "\n").Replace(test.content))
			require.NoError(t, err)
			reply := &schemas.BifrostChatResponse{}
			require.NoError(t, json.Unmarshal([]byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":`+string(content)+test.calls+`}}]}`), reply))
			NewOpenAIReplies(nil, test.model).ReadChat(reply)
			message := reply.Choices[0].Message
			answer, err := json.Marshal(message.Content)
			require.NoError(t, err)
			require.JSONEq(t, test.answer, string(answer))
			reasoning := ""
			if message.ChatAssistantMessage != nil && message.Reasoning != nil {
				reasoning = *message.Reasoning
				require.Equal(t, reasoning, *message.ReasoningDetails[0].Text)
			}
			require.Equal(t, test.reasoning, reasoning)
		})
	}
}

// TestOpenAIRepliesReadsAChatStream splits the texts above at every place, as a stream can. Bedrock tags
// each piece of reasoning on its own, and holds no tag open across chunks.
func TestOpenAIRepliesReadsAChatStream(t *testing.T) {
	const markup = "Let me see.<｜DSML｜function_calls"
	for at := range markup {
		reader := NewOpenAIReplies(nil, "deepseek.v3.2")
		var answer, reasoning string
		for _, delta := range []string{
			`{"content":"<reasoning>I need </reasoning>"}`, `{"content":"<reasoning>it.</reasoning>"}`,
			jsonDelta(t, markup[:at]), jsonDelta(t, markup[at:]),
			`{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"get_weather","arguments":"{}"}}]}`,
		} {
			chunk := &schemas.BifrostChatResponse{}
			require.NoError(t, json.Unmarshal([]byte(`{"choices":[{"index":0,"delta":`+delta+`}]}`), chunk))
			reader.ReadChatChunk(chunk)
			got := chunk.Choices[0].Delta
			if got.Content != nil {
				answer += *got.Content
			}
			if got.Reasoning != nil {
				reasoning += *got.Reasoning
			}
		}
		require.Equal(t, "Let me see.", answer, "cut at %d", at)
		require.Equal(t, "I need it.", reasoning)
	}
}

func jsonDelta(t *testing.T, text string) string {
	content, err := json.Marshal(map[string]string{"content": text})
	require.NoError(t, err)
	return string(content)
}

// TestOpenAIRepliesNamesCalls reads two replies whose calls Bedrock numbers alike. Each call gets an ID of
// its own, the same in every event of its reply and in the whole one, and an item's ID where it has none. A
// computer call keeps its own.
func TestOpenAIRepliesNamesCalls(t *testing.T) {
	const output = `[{"type":"message","id":"msg_1","role":"assistant","content":[]},` +
		`{"type":"function_call","id":"fc_9","call_id":"call_0","name":"get_weather","arguments":"{}"},` +
		`{"type":"custom_tool_call","id":null,"call_id":"call_1","name":"apply_patch","input":"x"},` +
		`{"type":"computer_call","id":"cu_1","call_id":"call_2","status":"completed"}]`
	seen := map[string]bool{}
	for _, id := range []string{"resp_1", "resp_2"} {
		whole := &schemas.BifrostResponsesResponse{}
		require.NoError(t, json.Unmarshal([]byte(`{"id":"`+id+`","output":`+output+`}`), whole))
		NewOpenAIReplies(nil, "openai.gpt-6-luna").ReadResponses(whole)
		require.Equal(t, "msg_1", *whole.Output[0].ID)
		require.Equal(t, "fc_9", *whole.Output[1].ID)
		require.Regexp(t, `^ctc_[0-9a-f]{24}$`, *whole.Output[2].ID)
		require.Equal(t, "call_2", *whole.Output[3].CallID)

		stream := NewOpenAIReplies(nil, "openai.gpt-6-luna")
		for _, sent := range []string{
			`{"type":"response.created","response":{"id":"` + id + `","output":[]}}`,
			`{"type":"response.output_item.added","output_index":2,"item":{"type":"custom_tool_call","id":null,"call_id":"call_1","name":"apply_patch","input":""}}`,
			`{"type":"response.custom_tool_call_input.delta","output_index":2,"item_id":"","delta":"x"}`,
			`{"type":"response.output_item.done","output_index":2,"item":{"type":"custom_tool_call","id":null,"call_id":"call_1","name":"apply_patch","input":"x"}}`,
			`{"type":"response.completed","response":{"id":"` + id + `","output":` + output + `}}`,
		} {
			event := &schemas.BifrostResponsesStreamResponse{}
			require.NoError(t, json.Unmarshal([]byte(sent), event))
			stream.ReadResponsesEvent(event)
			item := event.Item
			if event.Response != nil && len(event.Response.Output) > 0 {
				item = &event.Response.Output[2]
			}
			if item != nil {
				require.Equal(t, *whole.Output[2].ID, *item.ID, sent)
				require.Equal(t, *whole.Output[2].CallID, *item.CallID, sent)
			}
			if event.ItemID != nil {
				require.Equal(t, *whole.Output[2].ID, *event.ItemID, sent)
			}
		}
		for _, item := range whole.Output[1:3] {
			require.False(t, seen[*item.CallID], "two calls have the ID %s", *item.CallID)
			seen[*item.CallID] = true
		}
	}
}

// A pair without this reader, such as one of another provider, reads its replies as they are.
func TestNoOpenAIRepliesReadsNothing(t *testing.T) {
	var reader *OpenAIReplies
	reader.ReadChat(&schemas.BifrostChatResponse{})
	reader.ReadChatChunk(&schemas.BifrostChatResponse{})
	reader.ReadResponses(&schemas.BifrostResponsesResponse{})
	reader.ReadResponsesEvent(&schemas.BifrostResponsesStreamResponse{})
}
