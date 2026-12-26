package anthropic

import "github.com/maximhq/bifrost/core/schemas"

// recordDroppedTools says in the context which types of tools a body for Claude goes without, as the
// other converters do, so that the caller can tell its client.
func recordDroppedTools(ctx *schemas.BifrostContext, types ...string) {
	for _, toolType := range types {
		schemas.AppendToContextList(ctx, schemas.BifrostContextKeyDroppedUnsupportedTools, toolType)
	}
}

// recordUnconvertedTools records the tools that have no form for Claude, such as a web_search_preview.
// Code execution beside a web tool that brings its own runs without a declaration.
func recordUnconvertedTools(ctx *schemas.BifrostContext, caps schemas.ModelCaps, tools []schemas.ResponsesTool, provider schemas.ModelProvider) {
	for index := range tools {
		switch tool := &tools[index]; tool.Type {
		case schemas.ResponsesToolTypeMCP, schemas.ResponsesToolTypeCodeInterpreter:
		default:
			if convertBifrostToolToAnthropic(caps, tool, provider, false) == nil {
				recordDroppedTools(ctx, string(tool.Type))
			}
		}
	}
}
