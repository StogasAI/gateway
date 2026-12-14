package openai

import (
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/stretchr/testify/require"
)

// OpenAI's request keeps a web search's image settings, and a backend that searches no images
// gets none.
func TestToOpenAIResponsesRequestKeepsWebSearchImageSettings(t *testing.T) {
	settings := &schemas.ResponsesToolWebSearchImageSettings{MaxResults: schemas.Ptr(3), Caption: schemas.Ptr(true)}
	request := func(provider schemas.ModelProvider) *schemas.BifrostResponsesRequest {
		return &schemas.BifrostResponsesRequest{
			Provider: provider,
			Model:    "gpt-5.4",
			Input: []schemas.ResponsesMessage{{
				Role:    schemas.Ptr(schemas.ResponsesInputMessageRoleUser),
				Content: &schemas.ResponsesMessageContent{ContentStr: schemas.Ptr("hello")},
			}},
			Params: &schemas.ResponsesParameters{Tools: []schemas.ResponsesTool{{
				Type:                   schemas.ResponsesToolTypeWebSearch,
				ResponsesToolWebSearch: &schemas.ResponsesToolWebSearch{SearchContentTypes: []string{"image", "text"}, ImageSettings: settings},
			}}},
		}
	}
	sent := ToOpenAIResponsesRequest(nil, request(schemas.OpenAI))
	require.Len(t, sent.Tools, 1)
	got := sent.Tools[0].ResponsesToolWebSearch.ImageSettings
	require.NotNil(t, got)
	require.NotSame(t, settings, got)
	require.Equal(t, *settings, *got)

	sent = ToOpenAIResponsesRequest(nil, request(schemas.Bedrock))
	require.Len(t, sent.Tools, 1)
	require.Nil(t, sent.Tools[0].ResponsesToolWebSearch.ImageSettings)
}
