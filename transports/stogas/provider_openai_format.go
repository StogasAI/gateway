package stogas

import (
	bedrockprovider "github.com/maximhq/bifrost/core/providers/bedrock"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// OpenAIFormatAdapter serves a model that takes OpenAI's format on a provider other than OpenAI,
// such as Kimi on Azure or AWS, or an open model or Meta's Muse on Google Cloud. OpenAI's checks,
// holds and billing apply, and the provider runs no hosted tool but remote MCP on Azure.
type OpenAIFormatAdapter struct {
	OpenAIAdapter
}

// SanitizeRequest sends a reasoning switch as an effort, the one reasoning control of the format, as
// Fireworks documents for the models that it serves. Google Cloud refuses the effort none and turns
// reasoning on and off through each open model's chat template.
func (a OpenAIFormatAdapter) SanitizeRequest(state *State) error {
	if err := a.DefaultAdapter.SanitizeRequest(state); err != nil {
		return err
	}
	if state.Resolution.CoreProvider() == catalog.CoreProviderGoogleCloudChatCompletions {
		state.Resolution.SendReasoningSwitchToTemplate()
	} else {
		state.Resolution.SendReasoningSwitchAsEffort()
	}
	return nil
}

// IngestResponse and IngestChunk give a reply of Bedrock the form of every other provider's.
func (a OpenAIFormatAdapter) IngestResponse(state *State, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) error {
	if state != nil && resp != nil {
		state.bedrockReplies.ReadChat(resp.ChatResponse)
		state.bedrockReplies.ReadResponses(resp.ResponsesResponse)
	}
	return a.OpenAIAdapter.IngestResponse(state, resp, bifrostErr)
}

func (a OpenAIFormatAdapter) IngestChunk(state *State, chunk *schemas.BifrostStreamChunk) error {
	if state != nil && chunk != nil {
		state.bedrockReplies.ReadChatChunk(chunk.BifrostChatResponse)
		state.bedrockReplies.ReadResponsesEvent(chunk.BifrostResponsesStreamResponse)
	}
	return a.OpenAIAdapter.IngestChunk(state, chunk)
}

// newBedrockReplies returns core's reader of the replies of Bedrock's Chat Completions and Responses APIs
// for a deployment that one of them serves, and nil, which reads nothing, for any other.
func newBedrockReplies(resolution *catalog.ResolvedRequest) *bedrockprovider.OpenAIReplies {
	switch resolution.CoreProvider() {
	case catalog.CoreProviderAWSChatCompletions, catalog.CoreProviderAWSResponses, catalog.CoreProviderAWSOpenAIResponses:
		return bedrockprovider.NewOpenAIReplies(nil, resolution.Deployment.Upstream.Model)
	}
	return nil
}
