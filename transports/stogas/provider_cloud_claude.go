package stogas

import (
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// CloudClaudeAdapter serves Claude on Azure, AWS and Google Cloud. Each takes the Messages API, so Anthropic's holds and
// refusal billing apply, and a priced feature, such as Claude's web search, is billed there too.
type CloudClaudeAdapter struct {
	AnthropicAdapter
}

// SanitizeRequest sends speed only for Fast and only to Google Cloud: AWS does not offer it, and Azure sells Fast as a
// model of its own, which refuses the field. Where a cloud runs Claude, the profile or endpoint fixes the geography;
// Anthropic takes inference_geo as on its own API.
func (a CloudClaudeAdapter) SanitizeRequest(state *State) error {
	if err := a.DefaultAdapter.SanitizeRequest(state); err != nil {
		return err
	}
	state.Resolution.ApplyProviderSamplingParameters()
	deployment := state.Resolution.Deployment
	if deployment.Upstream.ServiceTier == catalog.TierFast && state.Resolution.Provider != schemas.Azure {
		state.Resolution.SetSpeed("fast")
	}
	if deployment.Hosting == hostingAnthropic {
		switch geo := deployment.Upstream.InferenceGeo; geo {
		case "us", "global":
			state.Resolution.SetExtraParam("inference_geo", geo)
		}
	}
	applyAnthropicResponsesToolCap(state)
	return nil
}
