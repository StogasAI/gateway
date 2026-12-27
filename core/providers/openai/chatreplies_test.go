package openai

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

// TestWholeReplyGetsOneText reads a reply whose content is a list of parts, as Mistral's models write it. The
// text is that of the text parts, and a reply without any of them has an empty one, not a list. The reasoning
// among the parts goes to its own field, unless the reply already fills that.
func TestWholeReplyGetsOneText(t *testing.T) {
	const thought = `{"type":"thinking","closed":true,"thinking":[{"type":"text","text":"Clear "},{"type":"reference","reference_ids":[0]},{"type":"text","text":"skies."}]}`
	for content, want := range map[string]string{
		`[{"type":"text","text":"It is "},{"type":"reference","reference_ids":["call_1"]},{"type":"text","text":"sunny."}]`: `"It is sunny."`,
		`[{"type":"reference","reference_ids":["call_1"]}]`:                                                                 `""`,
		`[]`:       `""`,
		`"Sunny."`: `"Sunny."`,
		`null`:     `null`,
		`[` + thought + `,{"type":"text","text":"Sunny."}]`: `"Sunny." after Clear skies.`,
		`[` + thought + `]`: `"" after Clear skies.`,
		`[` + thought + `,{"type":"text","text":"Sunny."}],"reasoning_content":"A cloud."`:      `"Sunny." after A cloud.`,
		`[{"type":"thinking","thinking":"In a form unknown."},{"type":"text","text":"Sunny."}]`: `"Sunny."`,
	} {
		reply := &schemas.BifrostChatResponse{}
		if err := json.Unmarshal([]byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":`+content+`}},{"index":1}]}`), reply); err != nil {
			t.Fatal(err)
		}
		joinTextParts(reply)
		written, err := json.Marshal(reply.Choices[0].Message.Content)
		if err != nil {
			t.Fatal(err)
		}
		if assistant := reply.Choices[0].Message.ChatAssistantMessage; assistant != nil {
			written = append(written, " after "+*assistant.ReasoningDetails[0].Text...)
			if *assistant.Reasoning != *assistant.ReasoningDetails[0].Text {
				t.Errorf("the reasoning is %q and its details %q", *assistant.Reasoning, *assistant.ReasoningDetails[0].Text)
			}
		}
		if string(written) != want {
			t.Errorf("content %s reaches the caller as %s, want %s", content, written, want)
		}
	}
}

// Five tool calls arrive as Gemma 4 on Google Cloud streams them, each at index 0 under its own ID
// with the arguments after it; as Qwen3 on Amazon Bedrock does, with the start of the arguments as a
// second delta beside the call; as servers that number calls apart do, with the arguments of
// several calls interleaved; and all in one chunk. Joined by index, each stream gives the client
// every call with its own arguments. A second choice of the stream has calls of its own.
func TestStreamedToolCallsGetTheirOwnIndexes(t *testing.T) {
	cities := []string{"Paris", "Rome", "Berlin", "Madrid", "Vienna"}
	call := func(index int, id, name, arguments string) string {
		return fmt.Sprintf(`{"index":%d,"type":"function","id":%s,"function":{"name":%s,"arguments":%q}}`, index, id, name, arguments)
	}
	var gemma, qwen, apart [][]string
	var together []string
	for i, city := range cities {
		id := fmt.Sprintf(`"call_%d"`, i)
		gemma = append(gemma, []string{call(0, id, `"get_weather"`, "")}, []string{call(0, "null", "null", `{"city": "`+city+`"}`)})
		qwen = append(qwen, []string{call(i, id, `"get_weather"`, ""), call(i, "null", "null", `{"`)}, []string{call(i, "null", "null", `city": "`+city+`"}`)})
		apart = append(apart, []string{call(i, id, `"get_weather"`, "")})
		if i%2 == 0 {
			together = append(together, call(0, id, `"get_weather"`, `{"city": "`), call(0, id, "null", city), call(0, "null", "null", `"}`))
		} else {
			together = append(together, call(0, id, `"get_weather"`, `{"city": "`+city+`"}`))
		}
	}
	for i, city := range cities {
		// The ID again on each delta, which some servers send.
		apart = append(apart, []string{call(i, fmt.Sprintf(`"call_%d"`, i), "null", `{"city": "`+city+`"}`)})
	}
	for name, deltas := range map[string][][]string{
		"one index": gemma, "two deltas of a call": qwen, "apart": apart, "one chunk": {together},
	} {
		t.Run(name, func(t *testing.T) {
			indexes := streamedCallIndexes{}
			ids, arguments := map[uint16]string{}, map[uint16]string{}
			for _, delta := range deltas {
				chunk := &schemas.BifrostChatResponse{}
				calls := `"delta":{"tool_calls":[` + strings.Join(delta, ",") + `]}`
				if err := json.Unmarshal([]byte(`{"choices":[{"index":0,`+calls+`},{"index":1,`+calls+`}]}`), chunk); err != nil {
					t.Fatal(err)
				}
				indexes.number(chunk)
				if first, second := chunk.Choices[0].Delta.ToolCalls, chunk.Choices[1].Delta.ToolCalls; !reflect.DeepEqual(first, second) {
					t.Fatalf("the choices got the calls %+v and %+v", first, second)
				}
				for _, call := range chunk.Choices[0].Delta.ToolCalls {
					if call.ID != nil && ids[call.Index] == "" {
						ids[call.Index] = *call.ID
					}
					arguments[call.Index] += call.Function.Arguments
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
