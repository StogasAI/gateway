package stogas

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/tidwall/gjson"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
)

// TestCallsAreNumberedInTheirOrder replays what Google's open models answer to a request with two functions: one call of
// the second function, one of each, and two of the second. Gemma 4 and GLM-5.2 give each call the place of its function
// as its index. The client gets the calls numbered from 0 with their own arguments, whole and streamed, on both
// interfaces.
func TestCallsAreNumberedInTheirOrder(t *testing.T) {
	catalogtest.UseFallback(t)
	const weather, paris, rome = `get_weather{"city":"Paris"}`, `get_time{"city":"Paris"}`, `get_time{"city":"Rome"}`
	want := map[string][]string{"the second function": {rome}, "both functions": {weather, rome}, "one function twice": {paris, rome}}
	for name, recorded := range providerCapture(t, "google-cloud/chat-completions-call-indexes") {
		model, form, _ := strings.Cut(strings.TrimSuffix(name, ", streamed"), " ")
		calls := want[form]
		if strings.Contains(model, "gpt-oss") { // It makes one call in a turn.
			calls = calls[:1]
		}
		chat := googleChatRequest(t, recorded)
		var tools []string
		for _, tool := range gjson.Get(chat, "tools").Array() {
			tools = append(tools, `{"type":"function",`+tool.Get("function").Raw[1:])
		}
		responses := `{"model":` + gjson.Get(chat, "model").Raw + `,"input":` + gjson.Get(chat, "messages").Raw + `,"tools":[` + strings.Join(tools, ",") + `]`
		if recorded.Response.Events != nil {
			responses += `,"stream":true`
		}
		for path, request := range map[string]string{geminiChatPath: chat, geminiResponsesPath: responses + `}`} {
			t.Run(name+" "+path, func(t *testing.T) {
				call, err := runGemini(t, path, request, answerAsGoogle(recorded))
				if err != nil {
					t.Fatal(err)
				}
				if got := call.calls(t); !slices.Equal(got, calls) {
					t.Errorf("the client gets %q, want %q", got, calls)
				}
			})
		}
	}
}

// Five tool calls arrive as Gemma 4 on Google Cloud streams them, each at index 0 under its own ID
// with the arguments after it; as Qwen3 on Amazon Bedrock does, with the start of the arguments as a
// second delta beside the call; as servers that number calls apart do, with the arguments of
// several calls interleaved; and all in one chunk. Joined by index, each stream gives the client
// every call with its own arguments, and no chunk holds two deltas of one call. The recorded streams
// run through the whole gateway in TestStreamedToolCallsReachTheClientWhole.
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
			var indexes streamedCallIndexes
			ids, arguments := map[uint16]string{}, map[uint16]string{}
			for _, delta := range deltas {
				chunk := &schemas.BifrostChatResponse{}
				if err := json.Unmarshal([]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[`+strings.Join(delta, ",")+`]}}]}`), chunk); err != nil {
					t.Fatal(err)
				}
				indexes.number(chunk)
				seen := map[uint16]bool{}
				for _, call := range chunk.Choices[0].Delta.ToolCalls {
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
