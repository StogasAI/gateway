package catalog

import (
	"cmp"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"github.com/bytedance/sonic"
	openaiprovider "github.com/maximhq/bifrost/core/providers/openai"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
	"github.com/tidwall/gjson"
)

// A request field is a requirement or a preference. A requirement is something that its provider
// documents as a guarantee: what the reply holds and how it is structured, a limit on the output or on
// what a tool may reach, what the request may cost at most, or where its data is kept. A deployment
// that cannot meet one does not serve the request. A preference only tunes how the model samples, how
// much it writes, how fast it answers, how its provider caches the prompt, which tools the model may
// use, or how often, which providers document as a tendency, as best effort or as advice. A cap on the
// calls of a provider's tool is one of them, because every provider ends its own loop of calls and a
// model that lost its search would answer without one. A deployment that has no control for a
// preference serves the request without it, because the reply still means what the client asked for,
// costs no more than the deployment's own prices and keeps no more data. So one set of parameters works
// for every model, and one that a provider lacks never costs a request its fallbacks. OpenRouter
// ignores a parameter that a provider lacks unless the request sets require_parameters, Anthropic's and
// Google's OpenAI-compatible endpoints ignore these fields, and LiteLLM's proxy drops them with
// drop_params. The record and the reply name what a deployment went without, and a policy that needs a
// parameter applied says so (routing.dropParameters).
//
// preference is how deployments serve one of these parameters.
type preference struct {
	// carried reports whether the deployment has a control for the parameter, without which it stays out of the
	// request. It is nil for one that routing used or that the last step of the provider's body leaves out.
	carried func(*ResolvedRequest) bool
	// lost reports whether the deployment serves the request without some of what the parameter asks for. nil
	// stands for every parameter that is not carried.
	lost func(*ResolvedRequest) bool
	// chat and responses clear the field of the typed request. nil stands for an interface that has none.
	chat      func(*schemas.ChatParameters)
	responses func(*schemas.ResponsesParameters)
}

func (p preference) dropped(r *ResolvedRequest) bool {
	if p.lost != nil {
		return p.lost(r)
	}
	return !p.carried(r)
}

// preferences are the parameters that a deployment can lack (policy.RequestParams), by their names in policies and
// records. A provider decides the values of one that reaches it.
var preferences = map[string]preference{
	"temperature": {carried: (*ResolvedRequest).takesTemperature,
		chat: func(p *schemas.ChatParameters) { p.Temperature = nil }, responses: func(p *schemas.ResponsesParameters) { p.Temperature = nil }},
	"top_p": {carried: (*ResolvedRequest).takesTopP,
		chat: func(p *schemas.ChatParameters) { p.TopP = nil }, responses: func(p *schemas.ResponsesParameters) { p.TopP = nil }},
	// ApplyProviderSamplingParameters gives a Responses request top_k from the body, so it needs no typed field.
	"top_k": {carried: func(r *ResolvedRequest) bool { return r.Deployment.Sampling.TopK },
		chat: func(p *schemas.ChatParameters) { p.TopK = nil }},
	"frequency_penalty": {carried: func(r *ResolvedRequest) bool { return r.Deployment.Sampling.FrequencyPenalty },
		chat: func(p *schemas.ChatParameters) { p.FrequencyPenalty = nil }, responses: func(p *schemas.ResponsesParameters) { p.FrequencyPenalty = nil }},
	"presence_penalty": {carried: func(r *ResolvedRequest) bool { return r.Deployment.Sampling.PresencePenalty },
		chat: func(p *schemas.ChatParameters) { p.PresencePenalty = nil }, responses: func(p *schemas.ResponsesParameters) { p.PresencePenalty = nil }},
	"repetition_penalty": {carried: func(r *ResolvedRequest) bool { return r.Deployment.Sampling.RepetitionPenalty }},
	"seed": {carried: func(r *ResolvedRequest) bool { return r.Deployment.Sampling.Seed },
		chat: func(p *schemas.ChatParameters) { p.Seed = nil }},
	// A predicted output only makes the same reply arrive sooner, on OpenAI's Chat Completions.
	"prediction": {carried: func(r *ResolvedRequest) bool { return r.RunsOpenAIModel() && r.WireRoute() == RouteChat },
		chat: func(p *schemas.ChatParameters) { p.Prediction = nil }},
	"verbosity": {carried: (*ResolvedRequest).RunsOpenAIModel,
		chat: func(p *schemas.ChatParameters) { p.Verbosity = nil }, responses: clearTextVerbosity},
	// Gemini calls several tools at once whatever a request says.
	"parallel_tool_calls": {carried: func(r *ResolvedRequest) bool { return !r.RunsGeminiModel() },
		chat: func(p *schemas.ChatParameters) { p.ParallelToolCalls = nil }, responses: func(p *schemas.ResponsesParameters) { p.ParallelToolCalls = nil }},
	// Anthropic calls a task budget advisory, and documents it on every hosting but Bedrock.
	"task_budget": {carried: func(r *ResolvedRequest) bool { return r.UsesClaudeWire() && r.Deployment.Hosting != CompanyAmazon },
		chat: func(p *schemas.ChatParameters) { p.TaskBudget = nil }},
	// Claude caches only what a request marks. OpenAI's models and Chutes cache without marks.
	"cache_control": {carried: (*ResolvedRequest).UsesClaudeWire,
		chat: func(p *schemas.ChatParameters) { p.CacheControl = nil }},
	"prompt_cache_key": {carried: (*ResolvedRequest).takesPromptCacheKey,
		chat: func(p *schemas.ChatParameters) { p.PromptCacheKey = nil }, responses: func(p *schemas.ResponsesParameters) { p.PromptCacheKey = nil }},
	// Meta's Responses API takes OpenAI's retentions, and Google parses them for Meta's models
	// (capture google-cloud/responses-fields). AWS documents one lifetime for each of OpenAI's models
	// and no retention to choose, and Azure refuses one for another author's model (capture
	// azure/prompt-cache-key-other-models).
	"prompt_cache_retention": {carried: func(r *ResolvedRequest) bool {
		return (r.RunsOpenAIModel() && !r.runsOpenAIOnBedrock() || r.RunsMetaModel()) && r.Deployment.Capabilities.ImplicitPromptCaching
	}, chat: func(p *schemas.ChatParameters) { p.PromptCacheRetention = nil }, responses: func(p *schemas.ResponsesParameters) { p.PromptCacheRetention = nil }},
	"prompt_cache_options": {carried: (*ResolvedRequest).takesPromptCacheOptions, lost: func(r *ResolvedRequest) bool {
		return !r.takesPromptCacheOptions() || r.params.cacheOption("ttl") == PromptCacheTTL12h && !r.WritesLongPromptCache() ||
			r.params.cacheOption("comparison_response_id") != "" && !r.comparesPromptCache()
	}, chat: func(p *schemas.ChatParameters) { p.PromptCacheOptions = nil }, responses: func(p *schemas.ResponsesParameters) { p.PromptCacheOptions = nil }},
	// How OpenAI's models compress the images of a request, which changes no price. Only OpenAI's
	// own Responses API takes it: Azure and Chat Completions refuse the field by name (capture
	// openai/image-context-compression).
	"image": {carried: func(r *ResolvedRequest) bool { return r.Provider == schemas.OpenAI && r.WireRoute() == RouteResponses },
		responses: func(p *schemas.ResponsesParameters) { p.Image = nil }},
	// How many calls of its own tools the provider runs for the request.
	"max_tool_calls": {carried: func(r *ResolvedRequest) bool { return !r.RunsGeminiModel() }, lost: (*ResolvedRequest).losesCallCap,
		responses: func(p *schemas.ResponsesParameters) { p.MaxToolCalls = nil }},
	// What the provider cuts out of a long conversation before the model reads it (managesContext).
	"context_management": {carried: (*ResolvedRequest).managesContext, lost: func(r *ResolvedRequest) bool {
		return !r.managesContext() && !keepsWholeContext(r.params.value("context_management"))
	}, chat: func(p *schemas.ChatParameters) { p.ContextManagement = nil }, responses: func(p *schemas.ResponsesParameters) { p.ContextManagement = nil }},
	// Claude judges the calls of its reply for Claude Code, which judges them itself where a reply says nothing.
	"safeguards": {carried: (*ResolvedRequest).UsesClaudeWire},
	// Claude's provider bills a retry of a refused request at the prices of a cached prompt when it holds the credit of
	// the refusal. The provider judges the token, which only the account of the refusal can use.
	"fallback_credit_token": {carried: (*ResolvedRequest).UsesClaudeWire},
	// Only Anthropic's own API says why a request missed its prompt cache. Core leaves the field out elsewhere.
	"diagnostics": {carried: func(r *ResolvedRequest) bool { return r.Provider == schemas.Anthropic }},
	// Without automatic truncation, input that exceeds the context window fails as it does by
	// default, which the client sees.
	"truncation": {carried: (*ResolvedRequest).takesResponsesControls,
		responses: func(p *schemas.ResponsesParameters) { p.Truncation = nil }},
	// reasoning.context chooses the earlier reasoning that OpenAI's models read.
	"reasoning_context": {carried: (*ResolvedRequest).takesReasoningContext, responses: clearReasoningContext},
	// A deployment without reasoning serves every other reasoning control without it, and routing has
	// chosen the deployment of the request's reasoning mode.
	"reasoning_effort":     {carried: reasons, lost: (*ResolvedRequest).losesReasoningEffort, chat: clearChatReasoning, responses: clearResponsesReasoning},
	"reasoning_max_tokens": {carried: reasons, lost: (*ResolvedRequest).losesReasoningBudget, chat: clearChatReasoning, responses: clearResponsesReasoning},
	"reasoning_enabled":    {carried: reasons, lost: (*ResolvedRequest).losesReasoningSwitch, chat: clearChatReasoning, responses: clearResponsesReasoning},
	"reasoning_summary":    {carried: reasons, lost: (*ResolvedRequest).losesReasoningSummary, chat: clearChatReasoning, responses: clearResponsesReasoning},
	// Fast and Ultrafast fall back to a lower tier where a route lacks them (servingTiers).
	"service_tier": {lost: func(r *ResolvedRequest) bool {
		return FallsBackToStandard(r.requestedTier) && r.Deployment.Upstream.ServiceTier != r.requestedTier
	}},
	// Only a customer's own account gets these, from its prepared credential.
	"user":              {lost: func(r *ResolvedRequest) bool { return !r.sendsEndUser("user") }},
	"safety_identifier": {lost: func(r *ResolvedRequest) bool { return !r.sendsEndUser("safety_identifier") }},
	"labels":            {lost: func(r *ResolvedRequest) bool { return !r.TakesLabels(r.customerAccount()) }},
	// A tool that the deployment lacks is out of the request already (builtInTools), as core leaves out the settings that
	// it has no place for.
	"tools":             {lost: func(r *ResolvedRequest) bool { return len(r.params.missing) > 0 }},
	policy.ToolSettings: {lost: func(r *ResolvedRequest) bool { return len(r.lostToolSettings()) > 0 }},
	// A field that the gateway does not know reaches a provider only inside a tool (unvetted).
	policy.UnknownFields: {lost: func(r *ResolvedRequest) bool { return len(r.unknownFields()) > 0 }},
}

// managesContext reports whether the provider takes the request's context_management: Claude's edits, an object, or the
// compaction of OpenAI's models, a list, which AWS refuses. Without it the model reads the whole conversation.
func (r *ResolvedRequest) managesContext() bool {
	if rawjson.Kind(r.params.value("context_management")) == '{' {
		return r.UsesClaudeWire()
	}
	return r.takesResponsesControls() && !r.runsOpenAIOnBedrock()
}

// keepsWholeContext reports whether Claude's edits cut nothing, as the one that Claude Code sends with most requests: it
// keeps all of the conversation's thinking.
func keepsWholeContext(edits json.RawMessage) bool {
	return rawjson.Kind(edits) == '{' && !slices.ContainsFunc(gjson.GetBytes(edits, "edits").Array(), func(edit gjson.Result) bool {
		return edit.Get("type").Str != "clear_thinking_20251015" || edit.Get("keep").Str != "all"
	})
}

// takesTemperature reports whether the model samples at the temperature of a request. OpenAI's models refuse one
// while they reason (capture openai/reasoning-sampling).
func (r *ResolvedRequest) takesTemperature() bool {
	return r.Deployment.Sampling.Temperature && !r.reasonsWithoutSampling()
}

// takesTopP is takesTemperature for top_p. Claude refuses it beside a temperature (capture anthropic/sampling), and
// core sends Claude the temperature.
func (r *ResolvedRequest) takesTopP() bool {
	return r.Deployment.Sampling.TopP && !r.reasonsWithoutSampling() &&
		!(r.UsesClaudeWire() && r.params.sends("temperature") && r.takesTemperature())
}

func (r *ResolvedRequest) reasonsWithoutSampling() bool {
	return r.RunsOpenAIModel() && r.reasoningLevel() != "none"
}

// reasons reports whether the deployment's model reasons.
func reasons(r *ResolvedRequest) bool { return r.Deployment.ReasoningSupported }

// losesReasoningEffort reports whether the model reasons without regard to the request's effort, or not at all where
// the request asks for some. The nearest effort of the model, or the budget that stands for one, serves the request.
func (r *ResolvedRequest) losesReasoningEffort() bool {
	given, none := r.givenReasoning(), rawStringValue(r.params.value("reasoning_effort")) == "none"
	switch {
	case r.params.reasoningOff && r.UsesClaudeWire():
		// Claude writes with an effort also where it does not think.
		return len(r.Deployment.ReasoningEfforts) == 0
	case !reasons(r) || given.off():
		return !none
	case r.params.sends("reasoning_max_tokens"):
		return given.Effort == nil
	}
	return given == normalizedReasoning{}
}

// losesReasoningBudget is losesReasoningEffort for a token budget.
func (r *ResolvedRequest) losesReasoningBudget() bool {
	given := r.givenReasoning()
	if reasons(r) && !given.off() && r.params.sends("reasoning_effort") {
		return given.MaxTokens == nil
	}
	return given == normalizedReasoning{} || given.off()
}

// losesReasoningSwitch reports whether the model reasons although the request turns that off, or the other way round.
func (r *ResolvedRequest) losesReasoningSwitch() bool {
	given, off := r.givenReasoning(), r.params.reasoningOff
	if !reasons(r) || given.off() {
		return !off
	}
	return off && given == normalizedReasoning{}
}

// losesReasoningSummary reports whether the reply shows the reasoning in another way than the request's summary or
// display asks. Only Claude has updates and titles of its thinking. Of the deployments on Chat Completions, only
// Gemini has a display to choose. The others return their reasoning whole, and OpenAI's models return none, as does a
// model that does not reason.
func (r *ResolvedRequest) losesReasoningSummary() bool {
	asked := cmp.Or(r.params.thinking.display, rawStringValue(r.params.value("reasoning_summary")))
	none := asked == "none" || asked == "omitted"
	switch {
	case !reasons(r):
		return !none
	case r.UsesClaudeWire():
		return false
	case r.RunsGeminiModel() || r.WireRoute() == RouteResponses:
		return asked == "updates" || asked == "titles"
	}
	return !none || !r.RunsOpenAIModel()
}

func clearChatReasoning(p *schemas.ChatParameters)           { p.Reasoning = nil }
func clearResponsesReasoning(p *schemas.ResponsesParameters) { p.Reasoning = nil }

func clearReasoningContext(p *schemas.ResponsesParameters) {
	if p.Reasoning != nil {
		reasoning := *p.Reasoning
		reasoning.Context = nil
		p.Reasoning = &reasoning
	}
}

// clearTextVerbosity leaves out a text object that held only the verbosity with it, as dropRawMember does.
func clearTextVerbosity(p *schemas.ResponsesParameters) {
	if p.Text == nil {
		return
	}
	text := *p.Text
	text.Verbosity = nil
	if p.Text = &text; text.Format == nil {
		p.Text = nil
	}
}

// customerAccount reports a pair whose credential is a customer's own.
func (r *ResolvedRequest) customerAccount() bool { return r.credentialKind != CredentialManaged }

// EndUserIDs returns the client's user and safety_identifier that the provider receives. They let a provider act on
// one of the customer's users instead of the whole account, so only the customer's own account receives them: on
// Stogas's accounts, a client could name another customer's users. Anthropic has one field, metadata.user_id, and Google
// AI Studio one label (EndUserLabel), so user stays out where both are set. Meta documents both for its Muse models, and
// Google serves OpenAI's Responses API for OpenAI's models. Chutes documents no such field, Azure's other model formats
// refuse them, and Bedrock documents neither on Chat Completions or Responses.
//
// A Messages client writes its ID for Anthropic, which takes 512 characters, and Claude Code's has 176. OpenAI documents
// at most 64 and refuses more than 128 on Responses (capture openai/end-user-ids), so it gets a longer one as its hash. On
// the other interfaces, OpenAI's error tells the client.
func (r *ResolvedRequest) EndUserIDs(customerAccount bool, user, safetyIdentifier *string) (*string, *string) {
	switch provider := r.CoreProvider(); {
	case !customerAccount:
		return nil, nil
	case r.UsesClaudeWire() || provider == ProviderGoogleAIStudio:
		return cmp.Or(safetyIdentifier, user), nil
	case provider == schemas.OpenAI || provider == CoreProviderGoogleCloudMetaResponses ||
		provider == CoreProviderGoogleCloudOpenAIResponses || provider == schemas.Azure && !r.RunsOtherModelFormat():
		if r.Messages && safetyIdentifier != nil && len(*safetyIdentifier) > 64 {
			safetyIdentifier = new(EndUserHash(*safetyIdentifier))
		}
		return user, safetyIdentifier
	}
	return nil, nil
}

// EndUserLabel is the label by which Google AI Studio takes a gateway's identifier of an end user, so that Google can
// act on that user instead of the whole project.
const EndUserLabel = "safety_identifier"

// EndUserHash stands for the ID of an end user that a provider's field cannot hold: the start of its SHA-512 in lowercase
// hex, as long as a label may be. The customer can match it to its user.
func EndUserHash(id string) string {
	digest := sha512.Sum512([]byte(id))
	return hex.EncodeToString(digest[:])[:63]
}

// sendsEndUser reports whether the provider gets the user or the safety_identifier of the request.
func (r *ResolvedRequest) sendsEndUser(name string) bool {
	sent := func(name string) *string {
		if !r.params.sends(name) {
			return nil
		}
		return &name
	}
	user, safetyIdentifier := r.EndUserIDs(r.customerAccount(), sent("user"), sent("safety_identifier"))
	if r.Provider == ProviderGoogleAIStudio {
		// A request can write the label itself.
		if labels, _ := rawObjectValue(r.params.value("labels")); labels[EndUserLabel] != nil {
			return false
		}
	}
	return user != nil && *user == name || safetyIdentifier != nil && *safetyIdentifier == name
}

// TakesLabels reports whether the provider gets the request's labels: Google, for Gemini and for Claude, from a
// customer's own account, because a client must not store data on Stogas's. Google answers 400 to labels for a model
// that does not take them.
func (r *ResolvedRequest) TakesLabels(customerAccount bool) bool {
	return customerAccount && (r.Provider == ProviderGoogleCloud || r.Provider == ProviderGoogleAIStudio) &&
		r.Deployment.Hosting == CompanyGoogle && (r.RunsGeminiModel() || r.UsesClaudeWire())
}

// RunsOtherModelFormat reports a deployment that takes OpenAI's format for a model of another author,
// such as Grok, Kimi or Mistral, on Azure or AWS, or an open model on Google Cloud. Azure checks a
// request to such a model against the model's own fields (capture
// azure/other-model-formats-request-fields): Grok, Kimi and Mistral refused safety_identifier, and
// Mistral also refused store, user, a message's name, developer messages and, for Mistral Large 3,
// max_completion_tokens.
func (r *ResolvedRequest) RunsOtherModelFormat() bool {
	switch r.Provider {
	case schemas.Azure:
		switch r.Deployment.Upstream.ModelFormat {
		case "Anthropic", "OpenAI", "OpenAI-OSS":
			return false
		}
		return true
	case ProviderAWS:
		return r.CoreProvider() != ProviderAWS && !r.RunsOpenAIModel()
	case ProviderGoogleCloud:
		return r.CoreProvider() == CoreProviderGoogleCloudChatCompletions
	}
	return false
}

// takesResponsesControls reports whether the deployment takes what only OpenAI's models on Responses have, such as
// truncation, reasoning.context and the calls of tools by their type.
func (r *ResolvedRequest) takesResponsesControls() bool {
	return r.RunsOpenAIModel() && r.WireRoute() == RouteResponses
}

// takesReasoningContext reports whether the model takes the request's reasoning.context. OpenAI's models before
// GPT-5.4 refuse all_turns, and core knows which.
func (r *ResolvedRequest) takesReasoningContext() bool {
	return reasons(r) && r.takesResponsesControls() && openaiprovider.SupportsReasoningContext(
		schemas.ResolveModelCaps(r.CoreProvider(), r.Deployment.ModelID), rawStringValue(r.params.value("reasoning_context")))
}

// marksPromptCache reports whether the deployment takes OpenAI's explicit prompt cache marks:
// prompt_cache_options and the prompt_cache_breakpoint of a content block. Every deployment in
// OpenAI's format that caches explicitly takes them, Kimi on AWS included (capture
// aws/chat-completions-prompt-caching), and Claude takes its own cache_control instead.
func (r *ResolvedRequest) marksPromptCache() bool {
	return !r.Deployment.UsesClaudeWire() && r.Deployment.Capabilities.ExplicitPromptCaching
}

// takesPromptCacheOptions reports whether the deployment takes the request's prompt_cache_options:
// one that takes OpenAI's explicit marks, and Gemini where the options ask for no cache write. The
// explicit mode without a breakpoint writes nothing on OpenAI and on Kimi (capture
// aws/chat-completions-prompt-caching), and Gemini has a switch of its own that does the same
// (capture google-cloud/generate-content-cache-control). Gemini takes no breakpoint, so a request
// that marks one wants a cache, which Gemini writes by default.
func (r *ResolvedRequest) takesPromptCacheOptions() bool {
	return r.marksPromptCache() || r.RunsGeminiModel() && r.writesNoPromptCache()
}

// writesNoPromptCache reports whether the request's prompt_cache_options ask for no cache write:
// the explicit mode in a request that marks no content.
func (r *ResolvedRequest) writesNoPromptCache() bool {
	return r.params.cacheOption("mode") == "explicit" && !r.params.marksPrompt()
}

// contentMarked reports whether some part of the conversation, a message, a content block or a tool call,
// carries prompt cache marks that marked accepts.
func (r *ResolvedRequest) contentMarked(marked func(*schemas.CacheControl, *schemas.PromptCacheBreakpoint) bool) bool {
	inBlocks := func(blocks []schemas.ResponsesMessageContentBlock) bool {
		return slices.ContainsFunc(blocks, func(block schemas.ResponsesMessageContentBlock) bool {
			return marked(block.CacheControl, block.PromptCacheBreakpoint)
		})
	}
	switch {
	case r.chat != nil:
		return slices.ContainsFunc(r.chat.Messages, func(message openaiprovider.OpenAIMessage) bool {
			return marked(message.CacheControl, nil) || message.Content != nil && slices.ContainsFunc(message.Content.ContentBlocks, func(block schemas.ChatContentBlock) bool {
				return marked(block.CacheControl, block.PromptCacheBreakpoint)
			}) || message.OpenAIChatAssistantMessage != nil && slices.ContainsFunc(message.ToolCalls, func(call schemas.ChatAssistantMessageToolCall) bool {
				return marked(call.CacheControl, nil)
			})
		})
	case r.responses != nil:
		return slices.ContainsFunc(r.responses.Input.OpenAIResponsesRequestInputArray, func(item schemas.ResponsesMessage) bool {
			return marked(item.CacheControl, nil) || item.Content != nil && inBlocks(item.Content.ContentBlocks) ||
				item.ResponsesToolMessage != nil && item.Output != nil && inBlocks(item.Output.ResponsesFunctionToolCallOutputBlocks)
		})
	}
	return false
}

// takenCacheMarks says which prompt cache marks on content a deployment gets: Claude's cache_control
// and OpenAI's prompt_cache_breakpoint.
type takenCacheMarks struct{ cacheControl, breakpoint bool }

// takenCacheMarks returns the marks that the deployment gets. One that caches marked prefixes gets
// those of its own format, and in a request without any, the other format's, which core writes in
// the deployment's own, so a client's marks work on every such model. Claude caches nothing that a
// request does not mark, and OpenAI's models read a prefix that several requests share, such as a
// system prompt before other questions, only where a request marks its end
// (https://developers.openai.com/api/docs/guides/prompt-caching). No lifetime crosses over, because
// each has its own price. Marks of both formats never mix: Claude refuses one of an hour after one of
// its default five minutes. Every other deployment gets no marks.
func (r *ResolvedRequest) takenCacheMarks() takenCacheMarks {
	switch {
	case r.Deployment.UsesClaudeWire():
		return takenCacheMarks{cacheControl: true, breakpoint: !r.marksWithCacheControl()}
	case r.marksPromptCache():
		return takenCacheMarks{breakpoint: true, cacheControl: !r.contentMarked(func(_ *schemas.CacheControl, breakpoint *schemas.PromptCacheBreakpoint) bool {
			return breakpoint != nil
		})}
	}
	return takenCacheMarks{}
}

// marksWithCacheControl reports whether the request marks anything in Claude's format: itself, a
// tool or a content block.
func (r *ResolvedRequest) marksWithCacheControl() bool {
	return rawJSONValueSet(r.pricing.RawBody["cache_control"]) ||
		slices.ContainsFunc(r.pricing.RawTools, func(tool map[string]json.RawMessage) bool { return rawJSONValueSet(tool["cache_control"]) }) ||
		r.contentMarked(func(control *schemas.CacheControl, _ *schemas.PromptCacheBreakpoint) bool { return control != nil })
}

// PromptCacheTTL12h is the longer lifetime of OpenAI's explicit cache writes, which cost twice the
// default 30 minutes'.
const PromptCacheTTL12h = "12h"

// WritesLongPromptCache reports whether the deployment gets OpenAI's 12-hour prompt cache lifetime.
// Responses takes it and Chat Completions refuses it, on OpenAI and Azure alike (captures
// openai/prompt-cache-lifetimes and azure/prompt-cache-lifetimes), and only a deployment whose
// catalog record prices the writes may make them. Another deployment writes for the default 30
// minutes, which costs less.
func (r *ResolvedRequest) WritesLongPromptCache() bool {
	return r.marksPromptCache() && r.WireRoute() == RouteResponses &&
		len(r.Deployment.Pricing[billing.MeterCacheWrite12hInputTokens]) > 0
}

// comparesPromptCache reports whether the deployment says why the request missed the prompt cache of an earlier
// reply. Only OpenAI's own Responses API does (captures openai/prompt-cache-diagnostics and
// azure/prompt-cache-diagnostics), and it refuses a request that names a reply of another provider, which
// answered an earlier turn of the same conversation.
func (r *ResolvedRequest) comparesPromptCache() bool {
	return r.Provider == schemas.OpenAI && r.WireRoute() == RouteResponses &&
		strings.HasPrefix(r.params.cacheOption("comparison_response_id"), "resp_")
}

// keepCarriedPromptCacheOptions leaves out the members of the request's prompt_cache_options that the
// deployment has no control for: the 12-hour lifetime and the reply to compare with.
func (r *ResolvedRequest) keepCarriedPromptCacheOptions(raw map[string]json.RawMessage) {
	long, compares := r.params.cacheOption("ttl") == PromptCacheTTL12h && !r.WritesLongPromptCache(), r.comparesPromptCache()
	without := func(options *schemas.PromptCacheOptions) *schemas.PromptCacheOptions {
		if options == nil {
			return nil
		}
		kept := *options
		if long {
			kept.TTL = nil
		}
		if !compares {
			kept.ComparisonResponseID = nil
		}
		if kept == (schemas.PromptCacheOptions{}) {
			return nil
		}
		return &kept
	}
	if long {
		dropRawMember(raw, "prompt_cache_options", "ttl")
	}
	if !compares {
		dropRawMember(raw, "prompt_cache_options", "comparison_response_id")
	}
	r.clearParameters(func(p *schemas.ChatParameters) { p.PromptCacheOptions = without(p.PromptCacheOptions) },
		func(p *schemas.ResponsesParameters) { p.PromptCacheOptions = without(p.PromptCacheOptions) })
}

// clearParameters clears a field of the typed request, which belongs to this pair alone.
func (r *ResolvedRequest) clearParameters(chat func(*schemas.ChatParameters), responses func(*schemas.ResponsesParameters)) {
	if r.chat != nil && chat != nil {
		chat(&r.chat.ChatParameters)
	}
	if r.responses != nil && responses != nil {
		responses(&r.responses.ResponsesParameters)
	}
}

// KeepCarriedPreferences leaves out the preferences that the deployment has no control for, from
// the body that the provider's checks, the hold and the request log read and from the request
// that the provider gets, so each shows what was sent. The request's checks have checked every
// preference's form on every deployment, so a request's validity never depends on routing.
func (r *ResolvedRequest) KeepCarriedPreferences() {
	if r == nil {
		return
	}
	for name, preference := range preferences {
		if preference.carried != nil && !preference.carried(r) {
			r.leaveOut(name, preference.chat, preference.responses)
		}
	}
	// An output limit is the most that the client allows. A deployment that writes less serves the
	// request as one without a limit, which each wire sends in the form that its provider takes. Its
	// maximum would not do: where a deployment states its context window as its output limit, that
	// leaves the prompt no room, which Google and Bedrock refuse.
	if limit := r.params.outputLimit; limit != nil && *limit > r.Deployment.MaxOutputTokens {
		r.leaveOut("max_output_tokens", func(p *schemas.ChatParameters) { p.MaxCompletionTokens = nil }, func(p *schemas.ResponsesParameters) { p.MaxOutputTokens = nil })
		if r.chat != nil {
			r.chat.MaxTokens = nil
		}
	}
	r.keepCarriedPromptCacheOptions(r.pricing.RawBody)
	r.keepCarriedContent()
	r.capLoneTool()
	r.renameClaudeTools()
	r.matchClaudeDefaults()
	if r.responses != nil {
		r.responses.Tools = r.lackedToolFields().leaveOut(r.responses.Tools)
	}
	if r.responses != nil && r.Bridged() {
		// It caps the calls of tools that the provider runs, and a deployment on Chat Completions has none.
		r.responses.MaxToolCalls = nil
	}
}

// lackedToolFields are the fields of a client's tools that a model refuses.
type lackedToolFields struct {
	// programs are those that only a program reads (HostedToolPrograms): the schema of a function's output, which reaches
	// no prompt without one, and the callers of a tool. Models that run no program refuse a tool that one may call,
	// although they may call it as well (capture openai/programmatic-tool-calling), and a tool that only a program may
	// call reaches none of them.
	programs bool
	// async marks a tool whose call the model does not wait for (captures openai/async-tools and azure/async-tools).
	async bool
}

func (r *ResolvedRequest) lackedToolFields() lackedToolFields {
	return lackedToolFields{programs: !r.Deployment.runsPrograms(), async: !r.takesAsyncTools()}
}

// takesAsyncTools reports whether the deployment takes OpenAI's mark of an async tool, with which the model goes on
// before the tool has its output. Claude's mark stands on the result (AnthropicWaitToolType), and any other model waits
// for the output, as for any call.
func (r *ResolvedRequest) takesAsyncTools() bool {
	return r.takesResponsesControls() && r.Deployment.Capabilities.AsyncTools
}

// leaveOut returns a request's tools without the fields. The callers of Claude's web tools are Claude's own code.
func (l lackedToolFields) leaveOut(tools []schemas.ResponsesTool) []schemas.ResponsesTool {
	if len(tools) == 0 || l == (lackedToolFields{}) {
		return tools
	}
	kept := make([]schemas.ResponsesTool, len(tools))
	for index, tool := range tools {
		if tool.ResponsesToolNamespace != nil {
			tool.ResponsesToolNamespace = &schemas.ResponsesToolNamespace{Tools: l.leaveOut(tool.ResponsesToolNamespace.Tools)}
		}
		if l.async {
			tool.Async = nil
		}
		if l.programs {
			if tool.ResponsesToolFunction != nil && tool.ResponsesToolFunction.OutputSchema != nil {
				function := *tool.ResponsesToolFunction
				function.OutputSchema = nil
				tool.ResponsesToolFunction = &function
			}
			if tool.Type != schemas.ResponsesToolTypeWebSearch && tool.Type != schemas.ResponsesToolTypeWebFetch {
				tool.AllowedCallers = nil
			}
		}
		kept[index] = tool
	}
	return kept
}

// leaveOut removes a parameter from the request's body, under each of its names, from the typed request and from what
// an export keeps of it.
func (r *ResolvedRequest) leaveOut(name string, chat func(*schemas.ChatParameters), responses func(*schemas.ResponsesParameters)) {
	for _, field := range policy.ParamFields(name) {
		r.dropExtraParam(field)
		object, member, nested := strings.Cut(field, ".")
		for _, raw := range []map[string]json.RawMessage{r.pricing.RawBody, r.unredacted} {
			delete(raw, field)
			if nested {
				dropRawMember(raw, object, member)
			}
		}
	}
	r.clearParameters(chat, responses)
}

// dropRawMember removes a member of a top-level object, and the object when nothing else is in it.
func dropRawMember(raw map[string]json.RawMessage, field, member string) {
	var object map[string]json.RawMessage
	if sonic.Unmarshal(raw[field], &object) != nil {
		return
	}
	delete(object, member)
	if len(object) == 0 {
		delete(raw, field)
		return
	}
	if encoded, err := rawjson.Encode(object); err == nil {
		raw[field] = encoded
	}
}

// dropExtraParam removes a field from the parameters that reach the provider beside the typed ones.
func (r *ResolvedRequest) dropExtraParam(name string) {
	switch {
	case r.chat != nil:
		if _, ok := r.chat.ExtraParams[name]; ok {
			params := copyStringAnyMap(r.chat.ExtraParams)
			delete(params, name)
			r.chat.SetExtraParams(params)
		}
	case r.responses != nil:
		if _, ok := r.responses.ExtraParams[name]; ok {
			params := copyStringAnyMap(r.responses.ExtraParams)
			delete(params, name)
			r.responses.SetExtraParams(params)
		}
	}
}

// withoutChatPreferences clears the preferences that Responses has no field for, so that a Chat
// Completions request with one still reaches a deployment that serves it through Responses.
func withoutChatPreferences(request *openaiprovider.OpenAIChatRequest) {
	params := &request.ChatParameters
	params.Seed, params.Prediction, params.TopK, params.CacheControl, params.TaskBudget = nil, nil, nil, nil, nil
}

// withoutResponsesPreferences clears the preferences that Chat Completions has no field for, so
// that a Responses request with one still reaches a deployment that serves it through Chat
// Completions.
func withoutResponsesPreferences(request *openaiprovider.OpenAIResponsesRequest) {
	params := &request.ResponsesParameters
	params.Truncation, params.MaxToolCalls, params.Tools = nil, nil, lackedToolFields{programs: true, async: true}.leaveOut(params.Tools)
	if params.Reasoning != nil && params.Reasoning.Context != nil {
		reasoning := *params.Reasoning
		reasoning.Context = nil
		params.Reasoning = &reasoning
	}
}

// keepCarriedContent leaves out of the messages the marks and citations that the deployment has no place
// for and no need of.
func (r *ResolvedRequest) keepCarriedContent() {
	marks := r.takenCacheMarks()
	switch {
	case r.chat != nil:
		for index := range r.chat.Messages {
			r.carryChatMessage(&r.chat.Messages[index], marks)
		}
	case r.responses != nil:
		for index := range r.responses.Input.OpenAIResponsesRequestInputArray {
			r.carryResponsesItem(&r.responses.Input.OpenAIResponsesRequestInputArray[index], marks)
		}
	}
}

// carryChatMessage puts a message in the form that the deployment gets. Core moves the mark of a message to
// its last content block or call.
func (r *ResolvedRequest) carryChatMessage(message *openaiprovider.OpenAIMessage, marks takenCacheMarks) {
	if !marks.cacheControl {
		message.CacheControl = nil
	}
	if message.Content == nil {
		return
	}
	for index := range message.Content.ContentBlocks {
		block := &message.Content.ContentBlocks[index]
		block.CacheControl, block.PromptCacheBreakpoint = r.carriedCacheMarks(block.CacheControl, block.PromptCacheBreakpoint, marks)
	}
}

// carriedCacheMarks returns the prompt cache marks of a content block as the deployment gets them. A
// breakpoint keeps no ttl that the deployment does not take. Chat Completions takes none, which
// OpenAI, Azure and Bedrock refuse (captures openai/prompt-cache-lifetimes and
// aws/chat-completions-prompt-caching), and Responses takes 12 hours only where the deployment writes
// them. A breakpoint without its ttl lasts as long as the request's lifetime, which
// keepCarriedPromptCacheOptions leaves at 12 hours only where it is taken.
func (r *ResolvedRequest) carriedCacheMarks(control *schemas.CacheControl, breakpoint *schemas.PromptCacheBreakpoint, taken takenCacheMarks) (*schemas.CacheControl, *schemas.PromptCacheBreakpoint) {
	if !taken.cacheControl {
		control = nil
	}
	switch {
	case breakpoint == nil:
	case !taken.breakpoint:
		breakpoint = nil
	case breakpoint.TTL != nil && (r.WireRoute() == RouteChat || *breakpoint.TTL == PromptCacheTTL12h && !r.WritesLongPromptCache()):
		breakpoint = &schemas.PromptCacheBreakpoint{Mode: breakpoint.Mode}
	}
	return control, breakpoint
}

// carryResponsesItem puts an input item in the form that the deployment gets.
func (r *ResolvedRequest) carryResponsesItem(item *schemas.ResponsesMessage, marks takenCacheMarks) {
	if !marks.cacheControl {
		item.CacheControl = nil
	}
	if item.Content != nil {
		r.carryResponsesBlocks(item.Content.ContentBlocks, marks)
	}
	if tool := item.ResponsesToolMessage; tool != nil {
		if !r.takesAsyncTools() {
			tool.Async = nil
		}
		if tool.Output != nil {
			r.carryResponsesBlocks(tool.Output.ResponsesFunctionToolCallOutputBlocks, marks)
		}
	}
}

// carryResponsesBlocks puts content blocks in the form that the deployment gets: with the prompt
// cache marks that it takes (carriedCacheMarks), with the citations that it takes back (takesCitation),
// and with a file's detail except behind Chat Completions, where only Gemini's interface has one.
func (r *ResolvedRequest) carryResponsesBlocks(blocks []schemas.ResponsesMessageContentBlock, marks takenCacheMarks) {
	dropFileDetail := r.WireRoute() == RouteChat && !r.RunsGeminiModel()
	for index := range blocks {
		block := &blocks[index]
		block.CacheControl, block.PromptCacheBreakpoint = r.carriedCacheMarks(block.CacheControl, block.PromptCacheBreakpoint, marks)
		// Core reads a file's detail into the struct of an image's.
		if dropFileDetail && block.Type == schemas.ResponsesInputMessageContentBlockTypeFile {
			block.ResponsesInputMessageContentBlockImage = nil
		}
		if text := block.ResponsesOutputMessageContentText; text != nil {
			text.Annotations = slices.DeleteFunc(text.Annotations, func(citation schemas.ResponsesOutputMessageContentTextAnnotation) bool {
				return !r.takesCitation(citation)
			})
		}
	}
}

// takesCitation reports whether the deployment takes back a citation of an earlier answer. OpenAI's own Responses
// API is the only one that takes one of a file that its account searched or keeps in a container, by the ID of the
// file, which Gemini never gives (capture openai/file-search-replay). Claude takes one of a web page with the
// encrypted index that it wrote, which is empty in another model's citation (core's hostedresults.go), and one of a
// document only beside the document (capture anthropic/citations-without-their-source), so a Messages request alone
// keeps those.
func (r *ResolvedRequest) takesCitation(citation schemas.ResponsesOutputMessageContentTextAnnotation) bool {
	switch index := citation.EncryptedIndex; {
	case r.UsesClaudeWire() && index != nil:
		return *index != ""
	case r.UsesClaudeWire():
		return r.Messages
	case citation.Type == "file_citation":
		// OpenAI and Azure each refuse the ID of a file of the other's (capture azure/calls-of-openai).
		return citation.FileID != nil && r.takesResponsesControls() && strings.HasPrefix(*citation.FileID, "assistant-") == (r.Provider == schemas.Azure)
	case citation.Type == "container_file_citation":
		return citation.FileID != nil && r.takesResponsesControls()
	}
	return citation.Type == "url_citation"
}
