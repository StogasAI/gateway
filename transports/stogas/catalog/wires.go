package catalog

import (
	"github.com/maximhq/bifrost/core/schemas"
)

// CoreProvider is the core provider that runs the request: Provider, or for a cloud route that
// serves models other than Claude in another format, the core provider of that format on the cloud,
// which has the name of its route on Google Cloud.
func (r *ResolvedRequest) CoreProvider() schemas.ModelProvider {
	return coreProvider(r.Provider, r.Deployment.RouteID)
}

func coreProvider(provider schemas.ModelProvider, routeID string) schemas.ModelProvider {
	if route, ok := bedrockRoutes[routeID]; ok {
		return route.core
	}
	switch core := schemas.ModelProvider(routeID); core {
	case CoreProviderGoogleCloudGenerateContent, CoreProviderGoogleCloudChatCompletions,
		CoreProviderGoogleCloudMetaResponses, CoreProviderGoogleCloudOpenAIResponses:
		return core
	}
	return provider
}

// ResponsesBase returns the provider of core whose adapter writes the Responses requests of a core provider: the cloud
// itself for the routes of a cloud that take OpenAI's format, or the provider.
func ResponsesBase(provider schemas.ModelProvider) schemas.ModelProvider {
	switch provider {
	case CoreProviderGoogleCloudOpenAIResponses:
		return schemas.Vertex
	case CoreProviderAWSResponses, CoreProviderAWSOpenAIResponses:
		return schemas.BedrockMantle
	}
	return provider
}

// UsesClaudeWire reports whether the deployment takes Anthropic's Messages API, whatever the request's own
// interface is.
func (r *ResolvedRequest) UsesClaudeWire() bool {
	return r != nil && r.Deployment.UsesClaudeWire(r.Provider)
}

// RunsOpenAIModel reports whether the deployment runs one of OpenAI's own models: on OpenAI, on
// Azure in the OpenAI model format, or on the route of Bedrock or Agent Platform to OpenAI's Responses
// API.
func (r *ResolvedRequest) RunsOpenAIModel() bool {
	return r.Provider == schemas.OpenAI || r.Provider == schemas.Azure && r.Deployment.Upstream.ModelFormat == "OpenAI" ||
		r.RunsOpenAIOnCloud()
}

// RunsOpenAIOnCloud reports whether the deployment runs one of OpenAI's GPT models on Bedrock or on
// Agent Platform, which serve them OpenAI's Responses API without OpenAI's hosted tools and stored
// state.
func (r *ResolvedRequest) RunsOpenAIOnCloud() bool {
	return r.runsOpenAIOnBedrock() || r != nil && r.CoreProvider() == CoreProviderGoogleCloudOpenAIResponses
}

// runsOpenAIOnBedrock reports whether the deployment runs one of OpenAI's GPT models on Bedrock.
func (r *ResolvedRequest) runsOpenAIOnBedrock() bool {
	return r != nil && r.CoreProvider() == CoreProviderAWSOpenAIResponses
}

// RunsGeminiModel reports whether the deployment runs Gemini, which takes Gemini's own API.
func (r *ResolvedRequest) RunsGeminiModel() bool {
	return r.Deployment.runsGemini()
}

// RunsMetaModel reports whether the deployment runs one of Meta's Muse models, which take Meta's
// Responses API.
func (r *ResolvedRequest) RunsMetaModel() bool {
	return r != nil && r.CoreProvider() == CoreProviderGoogleCloudMetaResponses
}

// takesPromptCacheKey reports whether the deployment takes a prompt cache key, which selects the
// cache that the provider looks a request's prefix up in: a deployment that caches implicitly on
// OpenAI, on Azure in a model format that was measured to keep one cache for each key, one of
// OpenAI's models on another cloud, or one of Meta's Muse models, whose requests with one key Meta
// sends to the servers that hold their prefix (capture google-cloud/responses-caching). Claude
// caches only what a request marks, and no other provider documents a key.
func (r *ResolvedRequest) takesPromptCacheKey() bool {
	if !r.Deployment.Capabilities.ImplicitPromptCaching {
		return false
	}
	if r.Provider == schemas.Azure {
		format := r.Deployment.Upstream.ModelFormat
		return format == "OpenAI" || format == "DeepSeek"
	}
	return r.Provider == schemas.OpenAI || r.RunsMetaModel() || r.RunsOpenAIOnCloud()
}

// runsGemini reports whether the deployment runs Gemini, on Google Cloud or on Google AI Studio,
// whose generateContent runs Google Search, URL context and code execution.
func (d Deployment) runsGemini() bool {
	return d.RouteID == string(CoreProviderGoogleCloudGenerateContent) || d.RouteID == routeGoogleAIStudioGenerateContent
}
