package anthropic

import "github.com/maximhq/bifrost/core/schemas"

// KeepNativeThinking has the Messages request that ctx carries reach Claude with the thinking that its
// client wrote, for a caller that leaves a model's rules to its provider. The neutral form has no word for
// adaptive thinking alone or for every display, and upstream writes what it knows a model to take instead of
// thinking that is off. effort returns the effort that the model runs for the one that the client sent.
func KeepNativeThinking(ctx *schemas.BifrostContext, effort func(string) string) {
	surface, native := anthropicNativeRequestSurfaceFrom(ctx)
	if !native {
		return
	}
	surface.KeepsThinking = true
	ctx.SetValue(anthropicNativeRequestSurfaceKey, surface)
	if sent, ok := anthropicNativeEffortFrom(ctx); ok {
		sent.Effort = effort(sent.Effort)
		ctx.SetValue(anthropicNativeEffortKey, sent)
	}
}

// keepNativeThinking writes the client's own thinking into a request that KeepNativeThinking marked. A depth
// that a layer in between chose stays, such as the least effort of a model that cannot turn thinking off.
func keepNativeThinking(req *AnthropicMessageRequest, surface anthropicNativeRequestSurface, neutral *schemas.ResponsesParametersReasoning) {
	asked := copyThinking(surface.Asked)
	if !surface.KeepsThinking || asked == nil {
		return
	}
	off := neutral != nil && neutral.Effort != nil && *neutral.Effort == schemas.ReasoningEffortNone
	switch {
	case req.Thinking == nil && asked.Type == "adaptive",
		req.Thinking != nil && req.Thinking.Type == "adaptive" && asked.Type == "disabled" && off:
		req.Thinking = asked
	case req.Thinking != nil && (req.Thinking.Type == "adaptive" || req.Thinking.Type == "enabled"):
		req.Thinking.Display = asked.Display
	}
}

// copyThinking copies a caller's thinking without its binding, which restoreThinkingBlockBinding writes back.
func copyThinking(in *AnthropicThinking) *AnthropicThinking {
	if in == nil {
		return nil
	}
	out := &AnthropicThinking{Type: in.Type}
	if in.BudgetTokens != nil {
		out.BudgetTokens = schemas.Ptr(*in.BudgetTokens)
	}
	if in.Display != nil {
		out.Display = schemas.Ptr(*in.Display)
	}
	return out
}
