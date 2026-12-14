package schemas

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A web_search_call keeps the results that OpenAI returned with web_search_call.results, text and
// image results alike, and gains no file search fields. A file_search_call keeps its own results.
func TestWebSearchCallResultsRoundTrip(t *testing.T) {
	for name, item := range map[string]string{
		"text and image results": `{"id":"ws_1","type":"web_search_call","status":"completed","action":{"type":"search","query":"bridge at sunset"},"results":[{"type":"image_result","image_url":"https://cdn.example/a.jpg","thumbnail_url":"https://cdn.example/a-thumb.jpg","source_website_url":"https://example.com/page","caption":"A bridge","image_width":2400,"image_height":1600},{"type":"text_result","url":"https://example.com","title":"Bridge","snippet":"A bridge at sunset."}]}`,
		"no results found":       `{"id":"ws_1","type":"web_search_call","status":"completed","action":{"type":"search","query":"q"},"results":[]}`,
		"without results":        `{"id":"ws_1","type":"web_search_call","status":"completed","action":{"type":"search","query":"q"}}`,
		"file search results":    `{"id":"fs_1","type":"file_search_call","status":"completed","queries":["q"],"results":[{"file_id":"file_1","filename":"a.txt","score":0.5,"text":"found"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			var parsed ResponsesMessage
			require.NoError(t, Unmarshal([]byte(item), &parsed))
			marshaled, err := Marshal(parsed)
			require.NoError(t, err)
			assert.JSONEq(t, item, string(marshaled))
		})
	}
}

// A web search tool keeps OpenAI's image settings.
func TestWebSearchToolImageSettingsRoundTrip(t *testing.T) {
	const tool = `{"type":"web_search","search_content_types":["image","text"],"image_settings":{"max_results":3,"caption":true}}`
	var parsed ResponsesTool
	require.NoError(t, Unmarshal([]byte(tool), &parsed))
	require.NotNil(t, parsed.ResponsesToolWebSearch)
	require.NotNil(t, parsed.ResponsesToolWebSearch.ImageSettings)
	assert.Equal(t, 3, *parsed.ResponsesToolWebSearch.ImageSettings.MaxResults)
	marshaled, err := Marshal(parsed)
	require.NoError(t, err)
	assert.JSONEq(t, tool, string(marshaled))
}
