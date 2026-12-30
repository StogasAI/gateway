package openai

import "github.com/maximhq/bifrost/core/schemas"

// ServesToolType reports whether a body for the provider and the model keeps a tool of this type
// (filterUnsupportedTools), so that a caller knows before it sends one.
func ServesToolType(toolType schemas.ResponsesToolType, provider schemas.ModelProvider, model string) bool {
	return isOpenAISupportedToolType(toolType, provider, schemas.ResolveModelCaps(provider, model))
}

// ServesAsyncTools reports whether the model takes a tool marked async, by the list that core has of its own.
func ServesAsyncTools(model string) bool { return defaultSupportsAsyncTools(model) }
