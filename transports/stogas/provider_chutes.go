package stogas

import (
	"github.com/maximhq/bifrost/core/schemas"
)

func (a ChutesAdapter) SanitizeRequest(state *State) error {
	if err := a.DefaultAdapter.SanitizeRequest(state); err != nil {
		return err
	}
	state.Resolution.SendReasoningOffAsSwitch(true)
	return nil
}

func prepareChutesChatBody(ctx *schemas.BifrostContext, request *schemas.BifrostChatRequest, streaming bool) ([]byte, *schemas.BifrostError) {
	ctx.SetValue(schemas.BifrostContextKeyPassthroughExtraParams, true)
	return prepareOpenAIChatBody(ctx, request, streaming)
}
