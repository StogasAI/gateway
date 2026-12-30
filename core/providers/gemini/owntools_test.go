package gemini

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writtenOwnTool is a tool of Gemini's own as a request to Google holds it.
func writtenOwnTool(t *testing.T, name, declared string) string {
	t.Helper()
	var fields map[string]json.RawMessage
	if declared != "" {
		require.NoError(t, json.Unmarshal([]byte(declared), &fields), declared)
	}
	tool, err := OwnTool(name, fields)
	require.NoError(t, err, name)
	written, err := json.Marshal(tool)
	require.NoError(t, err, name)
	return string(written)
}

// Each tool that Gemini runs goes to Google alone under its own name. A search of data stores keeps every value for
// Google to judge, also one of a wrong type, and always reads the same, so that Google's cache finds it again.
func TestOwnToolsAreWrittenAsGoogleReadsThem(t *testing.T) {
	for _, name := range []string{OwnToolSearch, OwnToolEnterpriseSearch, OwnToolMaps, OwnToolURLContext, OwnToolCodeExecution} {
		assert.Equal(t, `{"`+name+`":{}}`, writtenOwnTool(t, name, ""))
	}
	const store = "projects/p/locations/global/collections/default_collection/dataStores/handbook"
	for declared, want := range map[string]string{
		`{"type":"vertex_ai_search","datastore":"` + store + `"}`:                                   `{"datastore":"` + store + `"}`,
		`{"type":"vertex_ai_search","max_results":3,"filter":"a: ANY(\"b\")","engine":"engines/e"}`: `{"engine":"engines/e","filter":"a: ANY(\"b\")","maxResults":3}`,
		`{"type":"vertex_ai_search","datastore":"d","max_results":"three","dataStoreSpecs":[{}]}`:   `{"dataStoreSpecs":[{}],"datastore":"d","maxResults":"three"}`,
	} {
		for range 20 {
			require.Equal(t, `{"retrieval":{"vertexAiSearch":`+want+`}}`, writtenOwnTool(t, OwnToolRetrieval, declared))
		}
	}
	_, err := OwnTool("computerUse", nil)
	assert.ErrorContains(t, err, "computerUse")
}
