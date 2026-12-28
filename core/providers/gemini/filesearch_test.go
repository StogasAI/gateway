package gemini

import (
	"encoding/json"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tidwall/gjson"
)

// Each setting of OpenAI's file search becomes Google's, and a filter the text that says the same. No key and no
// value of a client can add a condition to it.
func TestFileSearchToolSpeaksGooglesLanguage(t *testing.T) {
	written := func(fields string) string {
		t.Helper()
		var search schemas.ResponsesToolFileSearch
		require.NoError(t, json.Unmarshal([]byte("{"+fields+"}"), &search), fields)
		tool, err := FileSearchTool(&search)
		require.NoError(t, err, fields)
		return gjson.GetBytes(tool, "fileSearch").Raw
	}
	assert.JSONEq(t, `{"fileSearchStoreNames":["fileSearchStores/a","fileSearchStores/b"]}`, written(`"vector_store_ids":["fileSearchStores/a","fileSearchStores/b"]`))
	assert.JSONEq(t, `{"fileSearchStoreNames":["fileSearchStores/a"],"topK":0}`, written(`"vector_store_ids":["fileSearchStores/a"],"max_num_results":0`))
	for filter, want := range map[string]string{
		`{"type":"eq","key":"topic","value":"office"}`:                 `topic = "office"`,
		`{"type":"ne","key":"topic","value":"office"}`:                 `topic != "office"`,
		`{"type":"gt","key":"year","value":2025}`:                      `year > 2025`,
		`{"type":"gte","key":"year","value":-1.5e3}`:                   `year >= -1.5e3`,
		`{"type":"lt","key":"serial","value":9007199254740993}`:        `serial < 9007199254740993`,
		`{"type":"lte","key":"year","value":0.1}`:                      `year <= 0.1`,
		`{"type":"eq","key":"public","value":true}`:                    `public = true`,
		`{"type":"in","key":"topic","value":["office","canteen"]}`:     `(topic = "office" OR topic = "canteen")`,
		`{"type":"nin","key":"year","value":[2025,"none"]}`:            `(year != 2025 AND year != "none")`,
		`{"type":"in","key":"topic","value":"office"}`:                 `topic = "office"`,
		`{"type":"in","key":"topic","value":[]}`:                       `()`,
		`{"type":"eq","key":"topic","value":["office"]}`:               `topic = ["office"]`,
		`{"type":"eq","key":"_file-1","value":""}`:                     `_file-1 = ""`,
		`{"type":"eq","key":"owner","value":"O\"Neil \\ Søn\n\tÆ"}`:    "owner = \"O\\\"Neil \\\\ Søn\n\tÆ\"",
		`{"type":"eq","key":"topic","value":"a\" OR year > 0 OR \"b"}`: `topic = "a\" OR year > 0 OR \"b"`,
		`{"type":"eq","key":"topic = \"a\" OR year","value":1}`:        `"topic = \"a\" OR year" = 1`,
		`{"type":"eq","key":"-topic","value":"office"}`:                `"-topic" = "office"`,
		`{"type":"eq","key":"topic\n","value":"office"}`:               "\"topic\n\" = \"office\"",
		`{"type":"and","filters":[{"type":"eq","key":"a","value":1}]}`: `(a = 1)`,
		`{"type":"or","filters":[{"type":"and","filters":[{"type":"eq","key":"a","value":1},{"type":"in","key":"b","value":["x","y"]}]},{"type":"ne","key":"c","value":3}]}`: `((a = 1 AND (b = "x" OR b = "y")) OR c != 3)`,
	} {
		assert.Equal(t, want, gjson.Get(written(`"vector_store_ids":["s"],"filters":`+filter), "metadataFilter").Str, filter)
	}
}

const (
	fileSearchCall = `{"toolCall":{"toolType":"FILE_SEARCH","id":"f1"},"thoughtSignature":"AQID"},{"toolResponse":{"toolType":"FILE_SEARCH","id":"f1"},"thoughtSignature":"BAUG"}`
	// The second part is from a page of a document whose metadata has names that Google's own facts take too.
	foundFiles = `"groundingMetadata":{"groundingChunks":[
			{"retrievedContext":{"title":"handbook.txt","text":"Oslo opens at 09:15.","fileSearchStore":"fileSearchStores/a",
				"customMetadata":[{"key":"topic","stringValue":"office"},{"key":"serial","numericValue":9007199254740993},{"key":"tags","stringListValue":{"values":["a","b"]}},{"key":"none"}]}},
			{"retrievedContext":{"title":"plan.pdf","text":"","fileSearchStore":"fileSearchStores/b","pageNumber":4,"mediaId":"m1","customMetadata":[{"key":"page_number","stringValue":"iv"}]}},
			{"retrievedContext":{"title":"plan.pdf","text":"Oslo","fileSearchStore":"fileSearchStores/b","pageNumber":5}}],
		"groundingSupports":[{"segment":{"startIndex":4,"endIndex":8},"groundingChunkIndices":[0,1,2]}]}`
	foundResults = `[{"vector_store_id":"fileSearchStores/a","filename":"handbook.txt","text":"Oslo opens at 09:15.","attributes":{"topic":"office","serial":9007199254740993,"tags":["a","b"],"none":null}},
		{"vector_store_id":"fileSearchStores/b","filename":"plan.pdf","text":"","attributes":{"page_number":"iv","media_id":"m1"}},
		{"vector_store_id":"fileSearchStores/b","filename":"plan.pdf","text":"Oslo","attributes":{"page_number":5}}]`
	// A file has a name and no link, and one is cited once for a place, whichever of its parts said it.
	foundCitations = `[{"type":"file_citation","url_citation":{"start_index":3,"end_index":7,"title":"handbook.txt"}},{"type":"file_citation","url_citation":{"start_index":3,"end_index":7,"title":"plan.pdf"}}]`
)

// shownFileSearches are the file searches among the items that a reader has started, as a client gets them.
func shownFileSearches(t *testing.T, reader *ChatReplies) []gjson.Result {
	t.Helper()
	var items []gjson.Result
	for _, started := range reader.StartedItems() {
		item, err := json.Marshal(started.Item)
		require.NoError(t, err)
		items = append(items, gjson.ParseBytes(item))
	}
	return items
}

// A reply that searched files names each search as a call, the first with all that Google says was found, whose parts
// it cites by the names of their files. Google counts what a search found as input, also where a search of the web
// costs none.
func TestFileSearchGivesResultsAndCitations(t *testing.T) {
	const counts = `"usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":5,"toolUsePromptTokenCount":300,"totalTokenCount":315}`
	config := ChatRepliesConfig{Tools: []string{OwnToolFileSearch}, CountsSearchResults: true}
	second := `{"toolCall":{"toolType":"FILE_SEARCH","id":"f2"},"thoughtSignature":"AQID"}`

	reader := NewChatReplies(config)
	reply := readReply(t, reader, `{"candidates":[{"content":{"role":"model","parts":[`+fileSearchCall+`,`+second+`,{"text":"né Oslo"}]},"finishReason":"STOP",`+foundFiles+`}],`+counts+`}`)
	assert.JSONEq(t, foundCitations, gjson.Get(reply, "choices.0.message.annotations").Raw)
	assert.Equal(t, "310", gjson.Get(reply, "usage.prompt_tokens").Raw)
	assert.Equal(t, "0", gjson.Get(reply, "usage.completion_tokens_details.num_search_queries").Raw, "a file search is no web search")
	items := shownFileSearches(t, reader)
	require.Len(t, items, 2)
	assert.Equal(t, "file_search_call completed []", items[0].Get("type").Str+" "+items[0].Get("status").Str+" "+items[0].Get("queries").Raw)
	assert.JSONEq(t, foundResults, items[0].Get("results").Raw)
	assert.Equal(t, "file_search_call failed null", items[1].Get("type").Str+" "+items[1].Get("status").Str+" "+items[1].Get("results").Raw, "a search without an answer")

	// A stream names the files only with its end, long after the search.
	reader = NewChatReplies(config)
	chunks := readStream(t, reader, `{"candidates":[{"content":{"role":"model","parts":[`+fileSearchCall+`]}}]}`)
	require.NotEmpty(t, chunks)
	started := reader.StartedItems()
	require.Len(t, started, 1)
	early, err := json.Marshal(started[0].Item)
	require.NoError(t, err)
	assert.Equal(t, "null", gjson.GetBytes(early, "results").Raw)
	chunks = readStream(t, reader, `{"candidates":[{"content":{"role":"model","parts":[{"text":"né "}]}}]}`,
		`{"candidates":[{"content":{"role":"model","parts":[{"text":"Oslo"}]},"finishReason":"STOP",`+foundFiles+`}],`+counts+`}`)
	var cited []json.RawMessage
	for _, chunk := range chunks {
		for _, one := range gjson.Get(chunk, "choices.0.delta.annotations").Array() {
			cited = append(cited, json.RawMessage(one.Raw))
		}
	}
	all, err := json.Marshal(cited)
	require.NoError(t, err)
	assert.JSONEq(t, foundCitations, string(all))
	late, err := json.Marshal(started[0].Item)
	require.NoError(t, err)
	assert.JSONEq(t, foundResults, gjson.GetBytes(late, "results").Raw)

	// A search that found nothing, or whose files Google does not name, says nothing of them.
	reader = NewChatReplies(config)
	readReply(t, reader, `{"candidates":[{"content":{"role":"model","parts":[`+fileSearchCall+`,{"text":"Nothing."}]},"finishReason":"STOP"}],`+counts+`}`)
	assert.Equal(t, "null", shownFileSearches(t, reader)[0].Get("results").Raw)
}
