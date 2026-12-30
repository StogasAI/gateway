package catalog

import (
	"cmp"
	"iter"
	"regexp"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
)

// The APIs of providers, as the catalog names them.
const (
	apiChatCompletions = "chat_completions"
	apiResponses       = "responses"
	apiMessages        = "messages"
	apiGenerateContent = "generate_content"
)

// providerRoute is an API of a provider that the gateway calls.
type providerRoute struct {
	provider schemas.ModelProvider
	// api is the format of the route's requests, which decides the client interfaces that it can serve and how its
	// deployments name hosted tools.
	api string
	// core names core's provider for the route where it is not the provider itself. Core runs one format for each
	// provider, so a cloud has one for each format besides Claude's, while billing, routing and the adapter keep the
	// cloud's own name.
	core schemas.ModelProvider
	// cloud is the name by which core knows the cloud whose rules for the API the route follows, where they differ from
	// those of the API's own company.
	cloud schemas.ModelProvider
	// byAnthropic says that Anthropic runs the route's models, behind the cloud's sign-in and billing, in place of the
	// cloud's own company.
	byAnthropic bool
	// path stands behind the address where a cloud answers, which on Google Cloud holds the project and the location.
	// {model} is the place of the deployment's model, and stream is the path of a stream where it differs.
	path, stream string
	// mantle says that Bedrock answers at its endpoint bedrock-mantle.
	mantle bool
}

// providerRoutes are the routes that the gateway serves, by their IDs in the catalog.
var providerRoutes = map[string]providerRoute{
	"anthropic-messages":                {provider: schemas.Anthropic, api: apiMessages},
	"azure-anthropic-messages":          {provider: schemas.Azure, api: apiMessages, cloud: schemas.Azure},
	"azure-chat-completions":            {provider: schemas.Azure, api: apiChatCompletions},
	"azure-responses":                   {provider: schemas.Azure, api: apiResponses},
	"chutes-chat-completions":           {provider: ProviderChutes, api: apiChatCompletions},
	"chutes-chat-completions-tee":       {provider: ProviderChutes, api: apiChatCompletions},
	"google-ai-studio-generate-content": {provider: ProviderGoogleAIStudio, api: apiGenerateContent},
	// OpenAI's Responses API refuses the search models, so this route serves those on both interfaces.
	"openai-chat-completions": {provider: schemas.OpenAI, api: apiChatCompletions},
	"openai-responses":        {provider: schemas.OpenAI, api: apiResponses},

	// Amazon Bedrock serves the same APIs at two endpoints from one engine and at one price. bedrock-mantle runs some
	// models in Regions where bedrock-runtime runs them only through an inference profile, and a few that
	// bedrock-runtime does not run. It signs for a service of its own, and it answers each model of the open formats
	// under one of two paths, which the model card names. OpenAI's own models have a route of their own, because their
	// Responses API takes more than that of other authors' models, Grok and Gemma, which return their reasoning there
	// alone.
	"aws-bedrock-runtime-messages":         {provider: ProviderAWS, api: apiMessages, cloud: schemas.BedrockMantle, path: "/anthropic/v1/messages"},
	"aws-bedrock-runtime-chat-completions": {provider: ProviderAWS, api: apiChatCompletions, core: CoreProviderAWSChatCompletions, path: "/openai/v1/chat/completions"},
	"aws-bedrock-runtime-responses":        {provider: ProviderAWS, api: apiResponses, core: CoreProviderAWSResponses, cloud: schemas.BedrockMantle, path: "/openai/v1/responses"},
	"aws-bedrock-runtime-openai-responses": {provider: ProviderAWS, api: apiResponses, core: CoreProviderAWSOpenAIResponses, cloud: schemas.BedrockMantle, path: "/openai/v1/responses"},
	"aws-bedrock-mantle-messages":          {provider: ProviderAWS, api: apiMessages, cloud: schemas.BedrockMantle, path: "/anthropic/v1/messages", mantle: true},
	"aws-bedrock-mantle-chat-completions":  {provider: ProviderAWS, api: apiChatCompletions, core: CoreProviderAWSChatCompletions, path: "/v1/chat/completions", mantle: true},
	"aws-bedrock-mantle-responses":         {provider: ProviderAWS, api: apiResponses, core: CoreProviderAWSResponses, cloud: schemas.BedrockMantle, path: "/openai/v1/responses", mantle: true},
	"aws-bedrock-mantle-openai-responses":  {provider: ProviderAWS, api: apiResponses, core: CoreProviderAWSOpenAIResponses, cloud: schemas.BedrockMantle, path: "/openai/v1/responses", mantle: true},
	"aws-claude-platform-messages":         {provider: ProviderAWS, api: apiMessages, byAnthropic: true, path: "/v1/messages"},

	// Agent Platform takes Claude's Messages body and Gemini's under the model's own path. It serves open models on one
	// Chat Completions endpoint, and Meta's Muse models and OpenAI's GPT models on the Responses API of each publisher,
	// with the model in the body.
	"google-cloud-agent-platform-messages": {provider: ProviderGoogleCloud, api: apiMessages, cloud: schemas.Vertex,
		path: "/publishers/anthropic/models/{model}:rawPredict", stream: "/publishers/anthropic/models/{model}:streamRawPredict"},
	"google-cloud-agent-platform-generate-content": {provider: ProviderGoogleCloud, api: apiGenerateContent, core: CoreProviderGoogleCloudGenerateContent,
		path: "/publishers/google/models/{model}:generateContent", stream: "/publishers/google/models/{model}:streamGenerateContent?alt=sse"},
	"google-cloud-agent-platform-chat-completions": {provider: ProviderGoogleCloud, api: apiChatCompletions, core: CoreProviderGoogleCloudChatCompletions,
		path: "/endpoints/openapi/chat/completions"},
	"google-cloud-agent-platform-meta-responses": {provider: ProviderGoogleCloud, api: apiResponses, core: CoreProviderGoogleCloudMetaResponses,
		path: "/publishers/meta/v1/responses"},
	"google-cloud-agent-platform-openai-responses": {provider: ProviderGoogleCloud, api: apiResponses, core: CoreProviderGoogleCloudOpenAIResponses, cloud: schemas.Vertex,
		path: "/publishers/openai/v1/responses"},
	"google-cloud-anthropic-managed-messages": {provider: ProviderGoogleCloud, api: apiMessages, byAnthropic: true, path: "/invoke/v1/messages"},
}

// coreProvider is core's provider that runs the route's requests.
func (r providerRoute) coreProvider() schemas.ModelProvider { return cmp.Or(r.core, r.provider) }

// accepts lists the client interfaces that the route can serve. Core writes each of them for Claude's Messages API.
// Every other API serves Chat Completions and Responses, one of them through the translation (bridge.go).
func (r providerRoute) accepts() []string {
	if r.api == apiMessages {
		return []string{"chat_completions", "responses", "messages"}
	}
	return []string{"chat_completions", "responses"}
}

// translates reports whether the route serves requests on a client interface only through the translation between Chat
// Completions and Responses. Gemini's own API gets a Responses request as core writes it from a Chat Completions one.
func (r providerRoute) translates(route Route) bool {
	switch r.api {
	case apiChatCompletions, apiGenerateContent:
		return route == RouteResponses
	case apiResponses:
		return route == RouteChat
	}
	return false
}

// tools is the format in which the route's deployments name their hosted tools.
func (r providerRoute) tools() toolWire {
	switch r.api {
	case apiMessages:
		return toolWireClaude
	case apiGenerateContent:
		return toolWireGemini
	}
	return toolWireOpenAI
}

// CoreProviders gives each of core's providers that a route names once, with the provider whose API core implements it by.
func CoreProviders() iter.Seq2[schemas.ModelProvider, schemas.ModelProvider] {
	return func(yield func(name, api schemas.ModelProvider) bool) {
		seen := map[schemas.ModelProvider]bool{}
		for _, route := range providerRoutes {
			name, api := route.coreProvider(), schemas.OpenAI
			switch {
			case route.provider == schemas.Azure:
				api = schemas.Azure // Core's own provider for Azure runs all of its formats.
			case route.api == apiMessages:
				api = schemas.Anthropic
			case route.api == apiGenerateContent:
				api = schemas.Gemini
			}
			if !seen[name] {
				if seen[name] = true; !yield(name, api) {
					return
				}
			}
		}
	}
}

// urlModelPattern keeps the name of a model to one segment of a URL's path.
var urlModelPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.@-]{0,127}$`)

// CloudPath is the path of a deployment's calls behind the address where its cloud answers. ok is false for a
// deployment that no cloud serves, or whose model's name fits in no path.
func (d Deployment) CloudPath(streaming bool) (path string, ok bool) {
	route := providerRoutes[d.RouteID]
	if path = route.path; streaming {
		path = cmp.Or(route.stream, path)
	}
	if strings.Contains(path, "{model}") {
		if !urlModelPattern.MatchString(d.Upstream.Model) {
			return "", false
		}
		path = strings.Replace(path, "{model}", d.Upstream.Model, 1)
	}
	return path, path != ""
}

// BedrockEndpoint is the address where Bedrock answers a deployment's calls in a Region, and the service that they are
// signed for.
func (d Deployment) BedrockEndpoint(region string) (address, service string) {
	if providerRoutes[d.RouteID].mantle {
		return "https://bedrock-mantle." + region + ".api.aws", "bedrock-mantle"
	}
	return "https://bedrock-runtime." + region + ".amazonaws.com", "bedrock"
}
