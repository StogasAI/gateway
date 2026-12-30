package stogas

import (
	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// baseCapabilities is what core is told about every model. Core serves clients that may send a
// request to any model, so it judges by the model's name what the model takes, and leaves out,
// rewrites or lowers what the name does not promise. Here the catalog has decided that before core
// sees the request: routing sends it only to a deployment that takes it, the preferences that the
// deployment has no control for are gone (KeepCarriedPreferences), and the effort is one of the
// deployment's own (request_reasoning.go). A name that core does not know yet must not change it
// again, so the record allows every field that core would otherwise judge by name. A provider's
// other rules stay with the provider, whose answer reaches the client.
//
// Where core chooses between two forms of the same thing, such as where Claude takes a system message
// in the middle of a conversation, the record is silent, because core knows which form each model takes.
var baseCapabilities = schemas.ModelCapabilities{
	// A Fast deployment is one of its own, and the adapters send speed for no other. Core would run
	// a newer model's at Standard.
	SupportsFastMode: new(true),
	// Every Claude streams the arguments of a tool on every hosting. Claude checks that tools are
	// unchanged before it accepts earlier reasoning, so a conversation needs the same tools
	// everywhere, while core would opt in by hosting and by name.
	SupportsEagerInputStreaming: new(true),
	// Every Claude takes examples of a tool's input. Core would leave them out on Google Cloud.
	SupportsInputExamples: new(true),
	// Routing sends an image or a document in a tool result only to a deployment that reads it.
	// Core would name it in text on Chat Completions, for Kimi on Bedrock too, which reads it.
	SupportsMultimodalToolOutput: new(true),
	// Core would leave out the JSON format of a request with functions for a Gemini model whose name
	// states no version, such as Gemini Helium.
	SupportsResponseSchemaWithTools: new(true),
	// Core would write a JSON schema as an invented tool, and drop strict from the tools, for a Claude model
	// whose name it does not know. The catalog says which models take a schema.
	SupportsNativeStructuredOutput: new(true),
	// Core drops a final assistant message for every Gemini model, which changes what the reply
	// holds, while Gemini 3.5 Flash and 3.1 Flash-Lite continue its text and Gemini 3.8 Flash and
	// 3.5 Flash-Lite refuse it (capture google-cloud/generate-content-trailing-model-turn).
	SupportsAssistantPrefill: new(true),
	// Core would let a model that refuses a forced tool choice answer without the tool. Routing
	// refuses the request instead, as Anthropic does.
	SupportsForcedToolChoice: new(true),
	// Core keeps a task budget from Claude on Google Cloud and Azure, where Anthropic documents it.
	SupportsTaskBudgets: new(true),
	// Core asks only the newest Claude models to review their own tool calls, and Claude Haiku 4.5 does it
	// too (capture anthropic/safeguards).
	SupportsSafeguards: new(true),
	// Core would take the skills of a container away from Claude on Google Cloud, where Anthropic runs them too.
	SupportsSkills: new(true),
	// Audio in a Responses message goes only to a deployment that takes it.
	SupportsResponsesAudioInput: new(true),
	// A deployment whose model waits for each call's output gets no tool and no call marked async.
	SupportsAsyncTools: new(true),
	// A video, and the tool that reads it, go only to a deployment that reads videos so.
	SupportsVideoRead: new(true),
	// A deployment without OpenAI's prompt cache marks gets neither the marks nor the options.
	SupportsPromptCacheBreakpoint: new(true),
	// Only a deployment that reasons gets reasoning controls, an effort of its own scale, and
	// reasoning turned off only where it can be.
	SupportsReasoning:        new(true),
	SupportsReasoningDisable: new(true),
	ReasoningEffortLevels: []string{
		schemas.ReasoningEffortNone, schemas.ReasoningEffortMinimal, schemas.ReasoningEffortLow, schemas.ReasoningEffortMedium,
		schemas.ReasoningEffortHigh, schemas.ReasoningEffortXHigh, schemas.ReasoningEffortMax,
	},
	// Log probabilities are something that the reply holds, so a model that has none while it reasons says so.
	// A temperature and top_p that a model refuses while it reasons are gone, and the record names them.
	UnsupportedFields: map[string]bool{
		schemas.FieldLogprobs: false, schemas.FieldTopLogprobs: false, schemas.FieldTemperature: false, schemas.FieldTopP: false,
	},
	// The gateway sets the output limit of every request that needs one, from the deployment.
	MaxOutputTokens: new(1 << 30),
	// A request names the version of its text editor tool, which core would replace by the one that
	// it lists for the model.
	ServerTools: map[string]string{anthropicprovider.ServerToolTextEditor: catalog.AnthropicTextEditorToolType},
}

// modelCapabilities is the record of every model without one of its own below.
var modelCapabilities = bySearch(baseCapabilities)

// bedrockOpenAICapabilities is the record of the models on Bedrock's Responses API. Core sends Bedrock only a
// tier that the record names. It would also leave out a client's tools whose namespace Bedrock keeps for
// itself, and put Amazon's web search, which nobody asked for, in the place of web. A list without a name
// keeps the client's tools, and Bedrock refuses the request in its own words.
var bedrockOpenAICapabilities = func() map[bool]*schemas.ModelCapabilities {
	capabilities := baseCapabilities
	capabilities.ServiceTiers = []string{catalog.TierUltrafast}
	capabilities.ReservedToolNamespaces = []string{""}
	return bySearch(capabilities)
}()

// adaptiveClaudeCapabilities is the record of the Claude models that take an effort and no token budget.
// Core would give one whose family it does not know the budget of the oldest models, which the model refuses.
var adaptiveClaudeCapabilities = func() map[bool]*schemas.ModelCapabilities {
	capabilities := baseCapabilities
	capabilities.SupportsAdaptiveThinking = new(true)
	capabilities.SupportsNativeEffort = new(true)
	// Core reads from this that the model has no budget. The catalog says the same of its sampling.
	capabilities.SupportsSamplingParams = new(false)
	return bySearch(capabilities)
}()

// bySearch returns a record for the models whose provider searches a request's deferred tools itself, and one
// for the rest. Core sends the tools to those at once, and gives the others the search that they need.
func bySearch(capabilities schemas.ModelCapabilities) map[bool]*schemas.ModelCapabilities {
	without := capabilities
	capabilities.SupportsToolSearch, without.SupportsToolSearch = new(true), new(false)
	return map[bool]*schemas.ModelCapabilities{true: &capabilities, false: &without}
}

func resolveModelCapabilities(provider schemas.ModelProvider, modelID string) *schemas.ModelCapabilities {
	searches := catalog.SearchesTools(provider, modelID)
	switch {
	case catalog.IsAdaptiveClaude(modelID):
		return adaptiveClaudeCapabilities[searches]
	case provider == schemas.BedrockMantle:
		return bedrockOpenAICapabilities[searches]
	}
	return modelCapabilities[searches]
}

func init() {
	schemas.SetCapabilityResolver(resolveModelCapabilities)
}
