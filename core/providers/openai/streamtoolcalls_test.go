package openai

import (
	"fmt"
	"strings"
	"testing"
)

// TestChatStreamGivesEachToolCallItsOwnIndexAndDelta streams five tool calls as Gemma 4 on Google
// Cloud does, each at index 0 under its own ID with the arguments after it (capture
// google-cloud/chat-completions-fields), as Qwen3 on Amazon Bedrock does, with the start of the
// arguments as a second delta beside the call (capture aws/chat-completions-in-region-fields), and
// as servers that number calls apart do, with the arguments of two calls interleaved. Joined by
// index, each stream gives the client every call with its own arguments, and no chunk holds two
// deltas of one call.
func TestChatStreamGivesEachToolCallItsOwnIndexAndDelta(t *testing.T) {
	cities := []string{"Paris", "Rome", "Berlin", "Madrid", "Vienna"}
	call := func(index int, id, name, arguments string) string {
		return fmt.Sprintf(`{"index":%d,"type":"function","id":%s,"function":{"name":%s,"arguments":%q}}`, index, id, name, arguments)
	}
	delta := func(calls ...string) string {
		return `data: {"id":"chatcmpl-1","object":"chat.completion.chunk","created":1,"model":"m",` +
			`"choices":[{"index":0,"delta":{"tool_calls":[` + strings.Join(calls, ",") + `]},"finish_reason":null}]}` + "\n\n"
	}
	end := `data: {"id":"chatcmpl-1","object":"chat.completion.chunk","created":1,"model":"m",` +
		`"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}` + "\n\ndata: [DONE]\n\n"
	var gemma, qwen, apart, together strings.Builder
	for i, city := range cities {
		id := fmt.Sprintf(`"call_%d"`, i)
		gemma.WriteString(delta(call(0, id, `"get_weather"`, "")))
		gemma.WriteString(delta(call(0, "null", "null", `{"city": "`+city+`"}`)))
		qwen.WriteString(delta(call(i, id, `"get_weather"`, ""), call(i, "null", "null", `{"`)))
		qwen.WriteString(delta(call(i, "null", "null", `city": "`+city+`"}`)))
		apart.WriteString(delta(call(i, id, `"get_weather"`, "")))
	}
	for i, city := range cities {
		// The ID again on each delta, which some servers send.
		apart.WriteString(delta(call(i, fmt.Sprintf(`"call_%d"`, i), "null", `{"city": "`+city+`"}`)))
	}
	// Every call in one chunk, some with their arguments beside them.
	var calls []string
	for i, city := range cities {
		id := fmt.Sprintf(`"call_%d"`, i)
		if i%2 == 0 {
			calls = append(calls, call(0, id, `"get_weather"`, `{"city": "`), call(0, id, "null", city), call(0, "null", "null", `"}`))
		} else {
			calls = append(calls, call(0, id, `"get_weather"`, `{"city": "`+city+`"}`))
		}
	}
	together.WriteString(delta(calls...))
	for name, body := range map[string]string{
		"one index": gemma.String(), "two deltas of a call": qwen.String(), "apart": apart.String(), "one chunk": together.String(),
	} {
		t.Run(name, func(t *testing.T) {
			server := completeSSEServer(t, body+end)
			defer server.Close()
			stream, err := newStreamTestProvider(server.URL).ChatCompletionStream(newStreamTestContext(), passthroughPostHook, nil, testKey(), basicChatRequest())
			if err != nil {
				t.Fatal(err)
			}
			ids := map[uint16]string{}
			arguments := map[uint16]string{}
			for _, chunk := range collectChunks(t, stream) {
				if chunk.BifrostError != nil {
					t.Fatal(chunk.BifrostError.Error)
				}
				if chunk.BifrostChatResponse == nil {
					continue
				}
				for _, choice := range chunk.BifrostChatResponse.Choices {
					if choice.ChatStreamResponseChoice == nil || choice.ChatStreamResponseChoice.Delta == nil {
						continue
					}
					seen := map[uint16]bool{}
					for _, call := range choice.ChatStreamResponseChoice.Delta.ToolCalls {
						if seen[call.Index] {
							t.Fatalf("a chunk holds two deltas at index %d", call.Index)
						}
						seen[call.Index] = true
						if call.ID != nil && ids[call.Index] == "" {
							ids[call.Index] = *call.ID
						}
						arguments[call.Index] += call.Function.Arguments
					}
				}
			}
			for i, city := range cities {
				index := uint16(i)
				if ids[index] != fmt.Sprintf("call_%d", i) || arguments[index] != `{"city": "`+city+`"}` {
					t.Fatalf("index %d: call %q with arguments %q", i, ids[index], arguments[index])
				}
			}
			if len(arguments) != len(cities) {
				t.Fatalf("the client got %d calls", len(arguments))
			}
		})
	}
}
