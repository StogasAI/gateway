package stogas

import (
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// CloudAdapter serves AWS and Google Cloud: Claude takes Anthropic's Messages API there, which
// CloudClaudeAdapter serves, Gemini takes its own API on Google Cloud, and other models take
// OpenAI's format.
type CloudAdapter struct {
	DefaultAdapter
}

func (a CloudAdapter) format(state *State) Adapter {
	switch {
	case stateUsesClaudeWire(state):
		return CloudClaudeAdapter{AnthropicAdapter{a.DefaultAdapter}}
	case stateRunsGemini(state):
		return GeminiAdapter{OpenAIAdapter{a.DefaultAdapter}}
	}
	return OpenAIFormatAdapter{OpenAIAdapter{a.DefaultAdapter}}
}

func (a CloudAdapter) SanitizeRequest(state *State) error {
	return a.format(state).SanitizeRequest(state)
}

func (a CloudAdapter) EstimateHold(state *State) error {
	return a.format(state).EstimateHold(state)
}

func (a CloudAdapter) IngestChunk(state *State, chunk *schemas.BifrostStreamChunk) error {
	return a.format(state).IngestChunk(state, chunk)
}

func (a CloudAdapter) IngestResponse(state *State, resp *schemas.BifrostResponse, bifrostErr *schemas.BifrostError) error {
	return a.format(state).IngestResponse(state, resp, bifrostErr)
}

func (a CloudAdapter) CalculateUpstreamCost(state *State) error {
	return a.format(state).CalculateUpstreamCost(state)
}

// CloudClaudeAdapter serves Claude on AWS and Google Cloud. Every hosting takes
// the Messages API, so Anthropic's holds and refusal billing apply.
type CloudClaudeAdapter struct {
	AnthropicAdapter
}

// stateUsesClaudeWire reports whether the selected deployment takes Anthropic's
// Messages API.
func stateUsesClaudeWire(state *State) bool {
	return state != nil && state.Resolution.UsesClaudeWire()
}

// cloudRunsClaude reports whether AWS or Google runs the model itself rather
// than Anthropic.
func cloudRunsClaude(state *State) bool {
	return state != nil && state.Resolution != nil &&
		catalog.CloudRunsModel(state.Resolution.Provider, state.Resolution.Deployment)
}

// SanitizeRequest sends speed only for Fast, which Google Cloud offers and AWS
// does not, so other requests keep the default the clouds share.
// Where the cloud runs Claude, the profile or endpoint fixes the geography;
// Anthropic takes inference_geo as on its own API.
func (a CloudClaudeAdapter) SanitizeRequest(state *State) error {
	if err := a.DefaultAdapter.SanitizeRequest(state); err != nil {
		return err
	}
	state.Resolution.ApplyProviderSamplingParameters()
	if state.Resolution.Deployment.Upstream.ServiceTier == catalog.TierFast {
		state.Resolution.SetSpeed("fast")
	}
	if !cloudRunsClaude(state) {
		switch geo := state.Resolution.Deployment.Upstream.InferenceGeo; geo {
		case "us", "global":
			state.Resolution.SetExtraParam("inference_geo", geo)
		}
	}
	applyAnthropicResponsesToolCap(state)
	return nil
}
