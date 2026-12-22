package openai

import (
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/stretchr/testify/require"
)

// OpenAI's request keeps a web search's blocked domains, alone or beside allowed ones, and its
// image settings. A backend that searches no images gets no image settings.
func TestToOpenAIResponsesRequestKeepsWebSearchOptions(t *testing.T) {
	settings := &schemas.ResponsesToolWebSearchImageSettings{MaxResults: schemas.Ptr(3), Caption: schemas.Ptr(true)}
	search := func(provider schemas.ModelProvider, filters *schemas.ResponsesToolWebSearchFilters) *schemas.ResponsesToolWebSearch {
		sent := ToOpenAIResponsesRequest(nil, &schemas.BifrostResponsesRequest{
			Provider: provider,
			Model:    "gpt-5.4",
			Input: []schemas.ResponsesMessage{{
				Role:    schemas.Ptr(schemas.ResponsesInputMessageRoleUser),
				Content: &schemas.ResponsesMessageContent{ContentStr: schemas.Ptr("hello")},
			}},
			Params: &schemas.ResponsesParameters{Tools: []schemas.ResponsesTool{{
				Type: schemas.ResponsesToolTypeWebSearch,
				ResponsesToolWebSearch: &schemas.ResponsesToolWebSearch{
					Filters: filters, SearchContentTypes: []string{"image", "text"}, ImageSettings: settings,
				},
			}}},
		})
		require.Len(t, sent.Tools, 1)
		return sent.Tools[0].ResponsesToolWebSearch
	}
	blocked := &schemas.ResponsesToolWebSearchFilters{BlockedDomains: []string{"example.com"}}
	both := &schemas.ResponsesToolWebSearchFilters{AllowedDomains: []string{"example.org"}, BlockedDomains: []string{"example.com"}}
	for _, filters := range []*schemas.ResponsesToolWebSearchFilters{blocked, both} {
		sent := search(schemas.OpenAI, filters)
		require.Equal(t, filters, sent.Filters)
		require.Equal(t, settings, sent.ImageSettings)
	}
	require.Nil(t, search(schemas.OpenAI, nil).Filters)
	require.Nil(t, search(schemas.Bedrock, nil).ImageSettings)
}
