package catalog

import (
	"cmp"

	"github.com/maximhq/bifrost/core/schemas"
)

// CoreProvider is core's provider that runs the request.
func (r *ResolvedRequest) CoreProvider() schemas.ModelProvider {
	return cmp.Or(providerRoutes[r.Deployment.RouteID].core, r.Provider)
}

// CoreCloud is the name by which core knows the cloud whose rules for the deployment's API its requests follow, or "" for
// the rules of the API's own company.
func (r *ResolvedRequest) CoreCloud() schemas.ModelProvider {
	return providerRoutes[r.Deployment.RouteID].cloud
}

// UsesClaudeWire reports whether the deployment takes Anthropic's Messages API, whatever the request's own
// interface is.
func (r *ResolvedRequest) UsesClaudeWire() bool {
	return r != nil && r.Deployment.UsesClaudeWire()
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

// RunsOpenModelServer reports whether the deployment's Chat Completions API is that of an open model's own server, which
// takes fields beside OpenAI's: the reasoning switch of the model's chat template, and repetition_penalty, the one extra
// field that the catalog takes from a client there.
func (r *ResolvedRequest) RunsOpenModelServer() bool {
	return r.Provider == ProviderChutes || r.CoreProvider() == CoreProviderGoogleCloudChatCompletions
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
func (d Deployment) runsGemini() bool { return providerRoutes[d.RouteID].api == apiGenerateContent }
