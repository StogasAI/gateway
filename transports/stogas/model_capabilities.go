package stogas

import (
	"sync"

	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// modelCapabilities is what core is told about every model. Core serves clients that may send a
// request to any model, so it judges by the model's name what the model takes, and leaves out,
// rewrites or lowers what the name does not promise. Here the catalog has decided that before core
// sees the request: routing sends it only to a deployment that takes it, the preferences that the
// deployment has no control for are gone (KeepCarriedPreferences), and the effort is one of the
// deployment's own (request_reasoning.go). A name that core does not know yet must not change it
// again, so the record allows every field that core would otherwise judge by name. A provider's
// other rules stay with the provider, whose answer reaches the client.
//
// Where core chooses between two forms of the same thing, such as Claude's adaptive thinking and its
// token budget, claudeCapabilities says which form a model has.
var modelCapabilities = schemas.ModelCapabilities{
	// A Fast deployment is one of its own, and the adapters send speed for no other. Core would run
	// a newer model's at Standard.
	SupportsFastMode: schemas.Ptr(true),
	// The gateway itself asks for streamed tool arguments, for every Claude tool on every hosting
	// (streamToolInput). Claude checks that tools are unchanged before it accepts earlier
	// reasoning, so a conversation needs the same tools everywhere, and core opts in by hosting and
	// by name.
	SupportsEagerInputStreaming: schemas.Ptr(false),
	// Routing sends an image or a document in a tool result only to a deployment that reads it.
	// Core would name it in text on Chat Completions, for Kimi on Bedrock too, which reads it.
	SupportsMultimodalToolOutput: schemas.Ptr(true),
	// Core would leave out the JSON format of a request with functions for a Gemini model whose name
	// states no version, such as Gemini Helium.
	SupportsResponseSchemaWithTools: schemas.Ptr(true),
	// Core drops a final assistant message for every Gemini model, which changes what the reply
	// holds, while Gemini 3.5 Flash and 3.1 Flash-Lite continue its text and Gemini 3.8 Flash and
	// 3.5 Flash-Lite refuse it (capture google-cloud/generate-content-trailing-model-turn).
	SupportsAssistantPrefill: schemas.Ptr(true),
	// Core would turn the custom tools of a model that it does not know into function tools, and so
	// drop their grammars.
	SupportsCustomTools: schemas.Ptr(true),
	// Core would let a model that refuses a forced tool choice answer without the tool. Routing
	// refuses the request instead, as Anthropic does.
	SupportsForcedToolChoice: schemas.Ptr(true),
	// Core keeps a task budget from Claude on Google Cloud and Azure, where Anthropic documents it.
	SupportsTaskBudgets: schemas.Ptr(true),
	// A system message carries an effort only where the deployment takes one (takesMessageEffort).
	SupportsMidConvOutputConfig: schemas.Ptr(true),
	// Audio in a Responses message goes only to a deployment that takes it.
	SupportsResponsesAudioInput: schemas.Ptr(true),
	// A deployment without OpenAI's prompt cache marks gets neither the marks nor the options.
	SupportsPromptCacheBreakpoint: schemas.Ptr(true),
	// Only a deployment that reasons gets reasoning controls, an effort of its own scale, and
	// reasoning turned off only where it can be.
	SupportsReasoning:        schemas.Ptr(true),
	SupportsReasoningDisable: schemas.Ptr(true),
	ReasoningEffortLevels: []string{
		schemas.ReasoningEffortNone, schemas.ReasoningEffortMinimal, schemas.ReasoningEffortLow, schemas.ReasoningEffortMedium,
		schemas.ReasoningEffortHigh, schemas.ReasoningEffortXHigh, schemas.ReasoningEffortMax,
	},
	// A GPT model gets these only while it takes them (openAIRefusesSampling).
	UnsupportedFields: map[string]bool{
		schemas.FieldTemperature: false, schemas.FieldTopP: false, schemas.FieldLogprobs: false, schemas.FieldTopLogprobs: false,
	},
	// The gateway sets the output limit of every request that needs one, from the deployment.
	MaxOutputTokens: schemas.Ptr(1 << 30),
	// A request names the version of its text editor tool, which core would replace by the one that
	// it lists for the model.
	ServerTools: map[string]string{anthropicprovider.ServerToolTextEditor: catalog.AnthropicTextEditorToolType},
}

// claudeCapabilities holds the record of each set of features that Claude's models have. Core knows
// them by name and by hosting, takes a model that it does not know for one of the oldest, and gives
// AWS, Google Cloud and Azure fewer models that keep a later system message than Anthropic documents.
var claudeCapabilities sync.Map // catalog.ClaudeFeatures to *schemas.ModelCapabilities

// bedrockResponsesCapabilities is the record of other authors' models on Bedrock's Responses API
// (prepareBedrockResponsesBody). They get developer messages as system messages, as they do on Chat
// Completions (systemForDeveloper): Gemma has no developer role.
var bedrockResponsesCapabilities = func() schemas.ModelCapabilities {
	capabilities := modelCapabilities
	capabilities.SupportsDeveloperRole = schemas.Ptr(false)
	return capabilities
}()

// bedrockOpenAICapabilities is the record of OpenAI's models there. Core sends Bedrock only a tier that
// the record names. It would also leave out a client's tools whose namespace Bedrock keeps for itself, and
// put Amazon's web search, which nobody asked for, in the place of web. A list without a name keeps the
// client's tools, and Bedrock refuses the request in its own words.
var bedrockOpenAICapabilities = func() schemas.ModelCapabilities {
	capabilities := modelCapabilities
	capabilities.ServiceTiers = []string{catalog.TierUltrafast}
	capabilities.ReservedToolNamespaces = []string{""}
	return capabilities
}()

// geminiCapabilities is the record of Gemini's models. Core would merge a choice in place of a function's
// properties, whose branches Gemini then mixes. Package schemaforms puts it in a property of its own.
var geminiCapabilities = func() schemas.ModelCapabilities {
	capabilities := modelCapabilities
	capabilities.SupportsRootSchemaComposition = schemas.Ptr(true)
	return capabilities
}()

func resolveModelCapabilities(provider schemas.ModelProvider, model string) *schemas.ModelCapabilities {
	if !schemas.IsAnthropicModel(model) {
		switch {
		case schemas.IsGeminiModel(model):
			return &geminiCapabilities
		case provider == schemas.BedrockMantle && schemas.IsOpenAIModel(model):
			return &bedrockOpenAICapabilities
		case provider == schemas.BedrockMantle:
			return &bedrockResponsesCapabilities
		}
		return &modelCapabilities
	}
	features := catalog.ClaudeFeaturesOf(model)
	if known, ok := claudeCapabilities.Load(features); ok {
		return known.(*schemas.ModelCapabilities)
	}
	capabilities := modelCapabilities
	capabilities.SupportsNativeEffort = &features.Effort
	capabilities.SupportsAdaptiveThinking = &features.AdaptiveThinking
	// Core reads from this that a model takes no thinking budget.
	capabilities.SupportsSamplingParams = schemas.Ptr(!features.AdaptiveOnly)
	capabilities.SupportsNativeMidConversationSystem = &features.LaterSystem
	capabilities.StripsUserTurnTrailingWhitespace = &features.TrimsUserTurns
	known, _ := claudeCapabilities.LoadOrStore(features, &capabilities)
	return known.(*schemas.ModelCapabilities)
}

func init() {
	schemas.SetCapabilityResolver(resolveModelCapabilities)
}
