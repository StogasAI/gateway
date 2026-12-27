package gemini

import (
	"encoding/json"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// readReply converts a whole reply of Gemini's and completes it with the reader.
func readReply(t *testing.T, reader *ChatReplies, own string) string {
	t.Helper()
	var reply GenerateContentResponse
	var raw any
	require.NoError(t, json.Unmarshal([]byte(own), &reply))
	require.NoError(t, json.Unmarshal([]byte(own), &raw))
	converted := reply.ToBifrostChatResponse()
	converted.ExtraFields.RawResponse = raw
	require.NoError(t, reader.ReadReply(converted))
	assert.Nil(t, converted.ExtraFields.RawResponse, "Gemini's own reply is read once")
	encoded, err := json.Marshal(converted)
	require.NoError(t, err)
	return string(encoded)
}

// readStream does the same for the events of a stream.
func readStream(t *testing.T, reader *ChatReplies, events ...string) []string {
	t.Helper()
	end, state, usage := chatStreamEnd{}, NewGeminiStreamState(), schemas.BifrostLLMUsage{}
	var chunks []*schemas.BifrostChatResponse
	for _, own := range events {
		var event GenerateContentResponse
		require.NoError(t, json.Unmarshal([]byte(own), &event))
		converted, failure := end.convert(&event, state, &usage)
		require.Nil(t, failure)
		if len(converted) > 0 {
			converted[len(converted)-1].ExtraFields.RawResponse = own
		}
		chunks = append(chunks, converted...)
	}
	if last := end.end(usage); last != nil {
		chunks = append(chunks, last)
	}
	var read []string
	for _, chunk := range chunks {
		require.NoError(t, reader.ReadChunk(chunk))
		encoded, err := json.Marshal(chunk)
		require.NoError(t, err)
		read = append(read, string(encoded))
	}
	return read
}

const searchCall = `{"toolCall":{"toolType":"GOOGLE_SEARCH_WEB","args":{"queries":["paris","paris "," "]},"id":"s1"},"thoughtSignature":"AQID"},
	{"toolResponse":{"toolType":"GOOGLE_SEARCH_WEB","response":{"search_suggestions":"<div>paris</div>"},"id":"s1"},"thoughtSignature":"BAUG"}`

// A reply grounded in a search cites its pages at characters, names the search and its pages as a call, counts
// it once for each query, and takes the search's results out of the input where the service bills none of them.
func TestGroundedReplyCitesAndCounts(t *testing.T) {
	const own = `{"candidates":[{"content":{"role":"model","parts":[` + searchCall + `,{"text":"Né à Paris."}]},"finishReason":"STOP",
		"groundingMetadata":{"groundingChunks":[{"web":{"uri":"https://a.example","title":"A"}}],
			"groundingSupports":[{"segment":{"startIndex":7,"endIndex":12},"groundingChunkIndices":[0]}]}}],
		"usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":5,"toolUsePromptTokenCount":300,"totalTokenCount":315}}`
	reader := NewChatReplies(ChatRepliesConfig{Tools: []string{OwnToolSearch}, CountsSearchResults: true})
	reply := readReply(t, reader, own)
	message := gjson.Get(reply, "choices.0.message")
	assert.Equal(t, "Né à Paris.", message.Get("content").String())
	assert.JSONEq(t, `[{"type":"url_citation","url_citation":{"start_index":5,"end_index":10,"title":"A","url":"https://a.example"}}]`, message.Get("annotations").Raw)
	assert.Equal(t, `[10,1]`, "["+gjson.Get(reply, "usage.prompt_tokens").Raw+","+gjson.Get(reply, "usage.completion_tokens_details.num_search_queries").Raw+"]")
	assert.Equal(t, []OwnToolCall{{Key: "1", Tool: OwnToolSearch}, {Key: "1", Tool: OwnToolSearch, Ended: true}}, reader.OwnToolCalls())
	items := reader.StartedItems()
	require.Len(t, items, 1)
	item, err := json.Marshal(items[0].Item)
	require.NoError(t, err)
	assert.Equal(t, "completed", gjson.GetBytes(item, "status").String())
	assert.Equal(t, "https://a.example", gjson.GetBytes(item, "action.sources.0.url").String(), string(item))
	assert.Equal(t, map[string]any{"search_suggestions": []string{"<div>paris</div>"}}, reader.ExtraFields())
	assert.True(t, reader.Finished())
}

// The code that Gemini runs is a call with its output, not text of the answer.
func TestCodeIsACallAndNotText(t *testing.T) {
	const own = `{"candidates":[{"content":{"role":"model","parts":[{"text":"Let me see. "},
		{"executableCode":{"language":"PYTHON","code":"print(1)","id":"x"}},{"codeExecutionResult":{"outcome":"OUTCOME_OK","output":"1\n","id":"x"}},
		{"inlineData":{"mimeType":"image/png","data":"iVBORw0KGgo="}},{"text":"It is 1."}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":1}}`
	reader := NewChatReplies(ChatRepliesConfig{Tools: []string{OwnToolCodeExecution}})
	reply := readReply(t, reader, own)
	assert.Equal(t, "Let me see. It is 1.", gjson.Get(reply, "choices.0.message.content").String())
	items := reader.StartedItems()
	require.Len(t, items, 1)
	assert.Equal(t, len("Let me see. "), items[0].At)
	item, err := json.Marshal(items[0].Item)
	require.NoError(t, err)
	assert.Equal(t, `["print(1)","completed"]`, `[`+gjson.GetBytes(item, "code").Raw+`,`+gjson.GetBytes(item, "status").Raw+`]`)
	assert.Equal(t, `["logs","image"]`, gjson.GetBytes(item, "outputs.#.type").Raw)
}

// A stream numbers its reasoning so that a client joins the thoughts and no signature, gives each signature as
// its caller binds it, and ends a step that calls a function with the parts of Gemini's own tools, which the
// next request needs (ownToolParts).
func TestStreamKeepsWhatTheNextStepNeeds(t *testing.T) {
	reader := NewChatReplies(ChatRepliesConfig{Tools: []string{OwnToolSearch}, Signature: func(signature string) (string, bool) {
		return "bound:" + signature, signature != "ZHJvcA=="
	}})
	chunks := readStream(t, reader,
		`{"candidates":[{"content":{"role":"model","parts":[{"text":"First ","thought":true}]}}],"usageMetadata":{"promptTokenCount":1}}`,
		`{"candidates":[{"content":{"role":"model","parts":[{"text":"then.","thought":true},`+searchCall+`]}}],"usageMetadata":{"promptTokenCount":1}}`,
		`{"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"name":"look","id":"c1"},"thoughtSignature":"BwgJ"},
			{"functionCall":{"name":"look","id":"c2","args":{"a":1}},"thoughtSignature":"ZHJvcA=="}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":1}}`)
	var thoughts string
	indexes, encrypted, calls := map[int64]string{}, map[string]string{}, map[string]string{}
	for _, chunk := range chunks {
		delta := gjson.Get(chunk, "choices.0.delta")
		for _, detail := range delta.Get("reasoning_details").Array() {
			if kind := indexes[detail.Get("index").Int()]; kind != "" && kind != detail.Get("type").String() {
				t.Errorf("index %d holds %s and %s", detail.Get("index").Int(), kind, detail.Get("type"))
			}
			indexes[detail.Get("index").Int()] = detail.Get("type").String()
			thoughts += detail.Get("summary").String()
			if detail.Get("data").Exists() {
				encrypted[detail.Get("id").String()] = detail.Get("data").String()
			}
		}
		for _, call := range delta.Get("tool_calls").Array() {
			calls[call.Get("id").String()] = call.Get("function.arguments").String()
		}
	}
	assert.Equal(t, "First then.", thoughts)
	assert.Equal(t, map[string]string{"c1": "{}", "c2": `{"a":1}`}, calls)
	assert.Equal(t, "bound:BwgJ", encrypted["tool_call_c1"])
	assert.NotContains(t, encrypted, "tool_call_c2", "a signature that no request could bring back")
	parts, err := ownToolParts(encrypted["s1"][len("bound:"):])
	require.NoError(t, err)
	assert.Len(t, parts, 2)
}

// The end of a reply has one of OpenAI's words, and Google's own beside it where Google stopped it.
func TestFinishReasonsTakeOpenAIsWords(t *testing.T) {
	for reason, want := range map[string]string{
		"STOP": "stop", "MAX_TOKENS": "length", "CONTINUATION": "length", "MODEL_ARMOR": "content_filter", "ESCALATION": "content_filter",
		"PUP_LIMITED_DISABLED": "content_filter", "FINISH_REASON_UNSPECIFIED": "stop", "SAFETY": "content_filter",
	} {
		reader := NewChatReplies(ChatRepliesConfig{})
		reply := readReply(t, reader, `{"candidates":[{"content":{"role":"model","parts":[{"text":"Hi."}]},"finishReason":"`+reason+`","finishMessage":"Why."}]}`)
		ended := gjson.Get(reply, "choices.0.finish_reason").String()
		assert.Equal(t, want, ended, reason)
		refusal := reader.Refusal(ended)
		if want != "content_filter" {
			assert.Nil(t, refusal, reason)
			continue
		}
		require.NotNil(t, refusal, reason)
		assert.Equal(t, []string{reason, "Why."}, []string{*refusal.Category, *refusal.Explanation})
	}
	reader := NewChatReplies(ChatRepliesConfig{})
	reply := readReply(t, reader, `{"promptFeedback":{"blockReason":"PROHIBITED_CONTENT"}}`)
	assert.Equal(t, "content_filter", gjson.Get(reply, "choices.0.finish_reason").String(), reply)
	assert.Equal(t, "PROHIBITED_CONTENT", *reader.Refusal("content_filter").Category)
	assert.False(t, reader.Finished())
}

// A reply that Gemini could not finish gives the client what it holds, whole and streamed: a call of a function that
// the request does not declare stands complete in it (recorded with gemini-3-flash-preview, February 2026). One that
// holds nothing, or thoughts alone, is an error.
func TestUnfinishedReplyKeepsWhatItHolds(t *testing.T) {
	const (
		thought = `{"text":"Let me see.","thought":true}`
		word    = `{"text":"Hi."}`
		call    = `{"functionCall":{"id":"call_1","name":"list_files","args":{}}}`
	)
	event := func(reason, parts string) string {
		if reason != "" {
			reason = `,"finishReason":"` + reason + `","finishMessage":"Why."`
		}
		return `{"candidates":[{"content":{"role":"model","parts":[` + parts + `]}` + reason + `}],"usageMetadata":{"promptTokenCount":9,"candidatesTokenCount":3,"totalTokenCount":12}}`
	}
	for _, reason := range []string{"MALFORMED_FUNCTION_CALL", "MALFORMED_RESPONSE", "UNEXPECTED_TOOL_CALL", "TOO_MANY_TOOL_CALLS", "MISSING_THOUGHT_SIGNATURE"} {
		for parts, want := range map[string][2]string{
			word:              {"Hi.", reason},
			call:              {"list_files", "tool_calls"},
			word + "," + call: {"Hi.list_files", "tool_calls"},
		} {
			reply := readReply(t, NewChatReplies(ChatRepliesConfig{}), event(reason, thought+","+parts))
			choice := gjson.Get(reply, "choices.0")
			said := choice.Get("message.content").String() + choice.Get("message.tool_calls.0.function.name").String()
			assert.Equal(t, want, [2]string{said, choice.Get("finish_reason").String()}, reply)

			for _, events := range [][]string{{event(reason, thought+","+parts)}, {event("", thought), event("", parts), event(reason, "")}} {
				streamed, ended := "", ""
				for _, chunk := range readStream(t, NewChatReplies(ChatRepliesConfig{}), events...) {
					choice := gjson.Get(chunk, "choices.0")
					streamed += choice.Get("delta.content").String() + choice.Get("delta.tool_calls.0.function.name").String()
					ended += choice.Get("finish_reason").String()
				}
				assert.Equal(t, want, [2]string{streamed, ended}, events)
			}
		}
		for _, parts := range []string{"", thought, `{"functionCall":{}}`} {
			var reply GenerateContentResponse
			require.NoError(t, json.Unmarshal([]byte(event(reason, parts)), &reply))
			assert.False(t, reply.hasOutput(), parts)
			_, failure := (&chatStreamEnd{}).convert(&reply, NewGeminiStreamState(), &schemas.BifrostLLMUsage{})
			require.NotNil(t, failure, parts)
			assert.Equal(t, 12, failure.ExtraFields.BilledUsage.TotalTokens)
		}
	}
}
