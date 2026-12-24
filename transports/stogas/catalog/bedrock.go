package catalog

import "github.com/maximhq/bifrost/core/schemas"

// bedrockRoutes are the routes of Amazon Bedrock, which serves the same APIs at two endpoints from
// one engine and at one price. bedrock-mantle runs some models in Regions where bedrock-runtime
// runs them only through an inference profile, and a few that bedrock-runtime does not run. It
// signs for a service of its own, and it answers each model of the open formats under one of two
// paths, which the model card names. Core has one provider for each format, and one more for
// OpenAI's own models, whose Responses API takes more than the other models' does.
var bedrockRoutes = map[string]struct {
	mantle bool
	path   string
	core   schemas.ModelProvider
}{
	"aws-bedrock-runtime-messages":         {path: "/anthropic/v1/messages", core: ProviderAWS},
	"aws-bedrock-runtime-chat-completions": {path: "/openai/v1/chat/completions", core: CoreProviderAWSChatCompletions},
	"aws-bedrock-runtime-responses":        {path: "/openai/v1/responses", core: CoreProviderAWSResponses},
	"aws-bedrock-runtime-openai-responses": {path: "/openai/v1/responses", core: CoreProviderAWSOpenAIResponses},
	"aws-bedrock-mantle-messages":          {mantle: true, path: "/anthropic/v1/messages", core: ProviderAWS},
	"aws-bedrock-mantle-chat-completions":  {mantle: true, path: "/v1/chat/completions", core: CoreProviderAWSChatCompletions},
	"aws-bedrock-mantle-responses":         {mantle: true, path: "/openai/v1/responses", core: CoreProviderAWSResponses},
	"aws-bedrock-mantle-openai-responses":  {mantle: true, path: "/openai/v1/responses", core: CoreProviderAWSOpenAIResponses},
}

// BedrockEndpoint returns the URL of a Bedrock deployment in a Region and the service that a request
// to it is signed for.
func (d Deployment) BedrockEndpoint(region string) (url, service string, ok bool) {
	route, ok := bedrockRoutes[d.RouteID]
	switch {
	case !ok:
		return "", "", false
	case route.mantle:
		return "https://bedrock-mantle." + region + ".api.aws" + route.path, "bedrock-mantle", true
	}
	return "https://bedrock-runtime." + region + ".amazonaws.com" + route.path, "bedrock", true
}
