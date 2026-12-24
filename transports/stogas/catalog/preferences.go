package catalog

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/bytedance/sonic"
	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	openaiprovider "github.com/maximhq/bifrost/core/providers/openai"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
)

// A request field is a requirement or a preference. A requirement is something that its provider
// documents as a guarantee: what the reply holds and how it is structured, the tools that the
// model may call, a limit on the output, what the request may cost at most, or where its data is
// kept. A deployment that cannot meet one does not serve the request. A preference only tunes how
// the model samples, how much it writes, how fast it answers or how its provider caches the
// prompt, which providers document as a tendency, as best effort or as advice. A deployment that
// has no control for a preference serves the request without it, because the reply still means
// what the client asked for, costs no more than the deployment's own prices and keeps no more
// data. So one set of settings works for every model, and a setting that one provider lacks never
// costs a request its fallbacks. OpenRouter ignores a parameter that a provider lacks unless the
// request sets require_parameters, Anthropic's and Google's OpenAI-compatible endpoints ignore
// these fields, and LiteLLM's proxy drops them with drop_params. A policy that needs a setting
// applied filters on the deployment facts that say so, such as deployment.sampling.seed.
//
// preferences lists each top-level preference with the deployments that take it. A provider
// decides the values of a preference that reaches it.
var preferences = []struct {
	field   string
	carried func(*ResolvedRequest) bool
	clear   func(*ResolvedRequest)
}{
	{"temperature", func(r *ResolvedRequest) bool {
		return r.Deployment.Sampling.Temperature && !r.openAIRefusesSampling() && r.claudeTakesTemperature()
	}, func(r *ResolvedRequest) {
		r.clearParameters(func(p *schemas.ChatParameters) { p.Temperature = nil }, func(p *schemas.ResponsesParameters) { p.Temperature = nil })
	}},
	{"top_p", func(r *ResolvedRequest) bool {
		return r.Deployment.Sampling.TopP && !r.openAIRefusesSampling() && r.claudeTakesTopP()
	}, func(r *ResolvedRequest) {
		r.clearParameters(func(p *schemas.ChatParameters) { p.TopP = nil }, func(p *schemas.ResponsesParameters) { p.TopP = nil })
	}},
	// ApplyProviderSamplingParameters gives Claude top_k from the body, so it needs no typed field.
	{"top_k", func(r *ResolvedRequest) bool { return r.Deployment.Sampling.TopK && !r.claudeThinks() }, func(r *ResolvedRequest) {
		r.clearParameters(func(p *schemas.ChatParameters) { p.TopK = nil }, nil)
	}},
	{"frequency_penalty", func(r *ResolvedRequest) bool { return r.Deployment.Sampling.FrequencyPenalty }, func(r *ResolvedRequest) {
		r.clearParameters(func(p *schemas.ChatParameters) { p.FrequencyPenalty = nil }, func(p *schemas.ResponsesParameters) { p.FrequencyPenalty = nil })
	}},
	{"presence_penalty", func(r *ResolvedRequest) bool { return r.Deployment.Sampling.PresencePenalty }, func(r *ResolvedRequest) {
		r.clearParameters(func(p *schemas.ChatParameters) { p.PresencePenalty = nil }, func(p *schemas.ResponsesParameters) { p.PresencePenalty = nil })
	}},
	{"repetition_penalty", func(r *ResolvedRequest) bool { return r.Deployment.Sampling.RepetitionPenalty }, func(r *ResolvedRequest) {}},
	{"seed", func(r *ResolvedRequest) bool { return r.Deployment.Sampling.Seed }, func(r *ResolvedRequest) {
		r.clearParameters(func(p *schemas.ChatParameters) { p.Seed = nil }, nil)
	}},
	// A predicted output only makes the same reply arrive sooner, on OpenAI's Chat Completions.
	{"prediction", func(r *ResolvedRequest) bool { return r.usesOpenAIWire() && r.WireRoute() == RouteChat }, func(r *ResolvedRequest) {
		r.clearParameters(func(p *schemas.ChatParameters) { p.Prediction = nil }, nil)
	}},
	{"verbosity", (*ResolvedRequest).usesOpenAIWire, func(r *ResolvedRequest) {
		r.clearParameters(func(p *schemas.ChatParameters) { p.Verbosity = nil }, nil)
	}},
	// Anthropic calls a task budget advisory, and documents it on every hosting but Bedrock.
	{"task_budget", func(r *ResolvedRequest) bool {
		return UsesClaudeWire(r.Provider, r.Deployment.ModelID) && r.Deployment.Hosting != CompanyAmazon
	}, func(r *ResolvedRequest) {
		r.clearParameters(func(p *schemas.ChatParameters) { p.TaskBudget = nil }, nil)
	}},
	// Claude caches only what a request marks. OpenAI's models and Chutes cache without marks.
	{"cache_control", func(r *ResolvedRequest) bool { return UsesClaudeWire(r.Provider, r.Deployment.ModelID) }, func(r *ResolvedRequest) {
		r.clearParameters(func(p *schemas.ChatParameters) { p.CacheControl = nil }, nil)
	}},
	// Meta's Responses API takes OpenAI's retentions, and Google parses them for Meta's models
	// (capture google-cloud/responses-fields). AWS documents one lifetime for each of OpenAI's models
	// and no retention to choose.
	{"prompt_cache_retention", func(r *ResolvedRequest) bool {
		return (r.usesOpenAIWire() && !r.runsOpenAIOnBedrock() || r.RunsMetaModel()) && r.Deployment.Capabilities.ImplicitPromptCaching
	}, func(r *ResolvedRequest) {
		r.clearParameters(func(p *schemas.ChatParameters) { p.PromptCacheRetention = nil }, func(p *schemas.ResponsesParameters) { p.PromptCacheRetention = nil })
	}},
	{"prompt_cache_options", (*ResolvedRequest).takesPromptCacheOptions, func(r *ResolvedRequest) {
		r.clearParameters(func(p *schemas.ChatParameters) { p.PromptCacheOptions = nil }, func(p *schemas.ResponsesParameters) { p.PromptCacheOptions = nil })
	}},
	// How OpenAI's models compress the images of a request, which changes no price. Only OpenAI's
	// own Responses API takes it: Azure and Chat Completions refuse the field by name (capture
	// openai/image-context-compression).
	{"image", func(r *ResolvedRequest) bool { return r.Provider == schemas.OpenAI && r.WireRoute() == RouteResponses }, func(r *ResolvedRequest) {
		r.clearParameters(nil, func(p *schemas.ResponsesParameters) { p.Image = nil })
	}},
	// Without automatic truncation, input that exceeds the context window fails as it does by
	// default, which the client sees.
	{"truncation", (*ResolvedRequest).takesResponsesControls, func(r *ResolvedRequest) {
		r.clearParameters(nil, func(p *schemas.ResponsesParameters) { p.Truncation = nil })
	}},
	// An output limit is the most that the client allows. A deployment that writes less serves the
	// request as one without a limit, which each wire sends in the form that its provider takes. Its
	// maximum would not do: where a deployment states its context window as its output limit, that
	// leaves the prompt no room, which Google and Bedrock refuse.
	{"max_tokens", outputLimitCarried, clearOutputLimit},
	{"max_completion_tokens", outputLimitCarried, clearOutputLimit},
	{"max_output_tokens", outputLimitCarried, clearOutputLimit},
	// A deployment without reasoning serves every reasoning control without it, and routing has
	// chosen the deployment of the request's reasoning mode.
	{"reasoning", reasons, clearReasoning},
	{"reasoning_effort", reasons, clearReasoning},
	{"reasoning_max_tokens", reasons, clearReasoning},
	{"reasoning_display", reasons, clearReasoning},
	{"reasoning.effort", reasons, clearReasoning},
}

// reasons reports whether the deployment's model reasons.
func reasons(r *ResolvedRequest) bool { return r.Deployment.ReasoningSupported }

// outputLimitCarried reports whether the deployment writes as much as the request's output limit.
// The Chat Completions checks refuse two different limits, so any name decides.
func outputLimitCarried(r *ResolvedRequest) bool {
	for _, name := range []string{"max_tokens", "max_completion_tokens", "max_output_tokens"} {
		if limit, set := rawIntValue(r.pricing.RawBody[name]); set && limit > r.Deployment.MaxOutputTokens {
			return false
		}
	}
	return true
}

// clearOutputLimit clears the request's output limit under each of its names.
func clearOutputLimit(r *ResolvedRequest) {
	r.clearParameters(func(p *schemas.ChatParameters) { p.MaxCompletionTokens = nil }, func(p *schemas.ResponsesParameters) { p.MaxOutputTokens = nil })
	if r.chat != nil {
		r.chat.MaxTokens = nil
	}
}

// clearReasoning clears the request's reasoning controls.
func clearReasoning(r *ResolvedRequest) {
	r.clearParameters(func(p *schemas.ChatParameters) { p.Reasoning = nil }, func(p *schemas.ResponsesParameters) { p.Reasoning = nil })
}

// usesOpenAIWire reports whether the deployment takes requests in OpenAI's format from a provider
// that serves OpenAI's own interfaces: OpenAI, Azure for every model but Claude, and the other clouds
// for OpenAI's GPT models.
func (r *ResolvedRequest) usesOpenAIWire() bool {
	return r.Provider == schemas.OpenAI || r.Provider == schemas.Azure && !UsesClaudeWire(r.Provider, r.Deployment.ModelID) ||
		r.RunsOpenAIOnCloud()
}

// takesResponsesControls reports whether the deployment takes the controls that only OpenAI's
// Responses have: truncation and reasoning.context.
func (r *ResolvedRequest) takesResponsesControls() bool {
	return r.usesOpenAIWire() && r.WireRoute() == RouteResponses
}

// marksPromptCache reports whether the deployment takes OpenAI's explicit prompt cache marks:
// prompt_cache_options and the prompt_cache_breakpoint of a content block. Every deployment in
// OpenAI's format that caches explicitly takes them, Kimi on AWS included (capture
// aws/chat-completions-prompt-caching), and Claude takes its own cache_control instead.
func (r *ResolvedRequest) marksPromptCache() bool {
	return !UsesClaudeWire(r.Provider, r.Deployment.ModelID) && r.Deployment.Capabilities.ExplicitPromptCaching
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
	var options *schemas.PromptCacheOptions
	switch {
	case r.chat != nil:
		options = r.chat.PromptCacheOptions
	case r.responses != nil:
		options = r.responses.PromptCacheOptions
	}
	return options != nil && options.Mode != nil && *options.Mode == "explicit" &&
		!r.contentMarked(func(control *schemas.CacheControl, breakpoint *schemas.PromptCacheBreakpoint) bool {
			return control != nil || breakpoint != nil
		})
}

// contentMarked reports whether some content block of the conversation carries prompt cache marks
// that marked accepts.
func (r *ResolvedRequest) contentMarked(marked func(*schemas.CacheControl, *schemas.PromptCacheBreakpoint) bool) bool {
	inBlocks := func(blocks []schemas.ResponsesMessageContentBlock) bool {
		return slices.ContainsFunc(blocks, func(block schemas.ResponsesMessageContentBlock) bool {
			return marked(block.CacheControl, block.PromptCacheBreakpoint)
		})
	}
	switch {
	case r.chat != nil:
		return slices.ContainsFunc(r.chat.Messages, func(message openaiprovider.OpenAIMessage) bool {
			return message.Content != nil && slices.ContainsFunc(message.Content.ContentBlocks, func(block schemas.ChatContentBlock) bool {
				return marked(block.CacheControl, block.PromptCacheBreakpoint)
			})
		})
	case r.responses != nil:
		return slices.ContainsFunc(r.responses.Input.OpenAIResponsesRequestInputArray, func(item schemas.ResponsesMessage) bool {
			return item.Content != nil && inBlocks(item.Content.ContentBlocks) ||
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
	case UsesClaudeWire(r.Provider, r.Deployment.ModelID):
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

// keepCarriedPromptCacheTTL leaves out the request's 12-hour prompt cache lifetime where the
// deployment does not write it.
func (r *ResolvedRequest) keepCarriedPromptCacheTTL(raw map[string]json.RawMessage) {
	if r.WritesLongPromptCache() {
		return
	}
	without := func(options *schemas.PromptCacheOptions) *schemas.PromptCacheOptions {
		if options == nil || options.TTL == nil || *options.TTL != PromptCacheTTL12h {
			return options
		}
		if options.Mode == nil {
			return nil
		}
		return &schemas.PromptCacheOptions{Mode: options.Mode}
	}
	var options struct {
		TTL string `json:"ttl"`
	}
	if sonic.Unmarshal(raw["prompt_cache_options"], &options) == nil && options.TTL == PromptCacheTTL12h {
		dropRawMember(raw, "prompt_cache_options", "ttl")
	}
	r.clearParameters(func(p *schemas.ChatParameters) { p.PromptCacheOptions = without(p.PromptCacheOptions) },
		func(p *schemas.ResponsesParameters) { p.PromptCacheOptions = without(p.PromptCacheOptions) })
}

// dropPrewarmOff leaves out prompt_cache_options.prewarm: false, which is the default and which a
// provider without the field refuses by name (capture azure/prompt-cache-prewarm). A request that
// asks for a prewarm reaches only a deployment that takes one (filterRequestParameters).
func (r *ResolvedRequest) dropPrewarmOff(raw map[string]json.RawMessage) {
	if r.responses == nil || prewarms(raw["prompt_cache_options"]) {
		return
	}
	dropRawMember(raw, "prompt_cache_options", "prewarm")
	params := &r.responses.ResponsesParameters
	if options := params.PromptCacheOptions; options != nil && options.Prewarm != nil {
		without := *options
		without.Prewarm = nil
		params.PromptCacheOptions = &without
		if without == (schemas.PromptCacheOptions{}) {
			params.PromptCacheOptions = nil
		}
	}
}

// openAIRefusesSampling reports whether the request's GPT model refuses temperature and top_p.
// OpenAI and Azure take them from a GPT model only while reasoning is off
// (testdata/provider/openai/reasoning-sampling.json), and the catalog's sampling facts say only
// whether some reasoning setting takes them. A request that sets no reasoning gets the model's
// default, which the catalog states.
func (r *ResolvedRequest) openAIRefusesSampling() bool {
	if !r.RunsOpenAIModel() || !r.Deployment.ReasoningSupported {
		return false
	}
	if effort, enabled, set := r.requestedReasoning(); set {
		return effort != "none" && enabled
	}
	return r.Deployment.ReasonsByDefault()
}

// Claude takes one of temperature and top_p, and while it thinks only a temperature of 1, a top_p of
// at least 0.95 and no top_k (capture anthropic/sampling). A temperature of 1 is Claude's default and
// says nothing, so it gives way to a top_p that Claude takes, and top_p gives way to any other.

// claudeTakesTemperature reports whether Claude takes the request's temperature. It is true on every
// other model.
func (r *ResolvedRequest) claudeTakesTemperature() bool {
	temperature, topP := r.sampling()
	if !UsesClaudeWire(r.Provider, r.Deployment.ModelID) || temperature == nil {
		return true
	}
	if *temperature != 1 {
		return !r.claudeThinks()
	}
	return topP == nil || r.claudeThinks() && *topP < claudeThinkingTopP
}

// claudeTakesTopP reports whether Claude takes the request's top_p beside the temperature that
// claudeTakesTemperature left. It is true on every other model.
func (r *ResolvedRequest) claudeTakesTopP() bool {
	temperature, topP := r.sampling()
	if !UsesClaudeWire(r.Provider, r.Deployment.ModelID) || topP == nil {
		return true
	}
	return temperature == nil && (*topP >= claudeThinkingTopP || !r.claudeThinks())
}

// claudeThinkingTopP is the least top_p that Claude takes while it thinks.
const claudeThinkingTopP = 0.95

// claudeThinks reports whether the deployment is Claude and thinks for the request. A Messages
// request turns thinking on by its thinking parameter alone, and its effort does not.
func (r *ResolvedRequest) claudeThinks() bool {
	if !UsesClaudeWire(r.Provider, r.Deployment.ModelID) {
		return false
	}
	if thinking, sent := r.messagesContext[messagesThinkingKey{}].(*anthropicprovider.AnthropicThinking); sent {
		return thinking.Type != "disabled"
	}
	if effort, enabled, set := r.requestedReasoning(); set && !r.Messages {
		return effort != "none" && enabled
	}
	return r.Deployment.ReasonsByDefault()
}

// sampling returns the request's temperature and top_p.
func (r *ResolvedRequest) sampling() (temperature, topP *float64) {
	switch {
	case r.chat != nil:
		return r.chat.ChatParameters.Temperature, r.chat.ChatParameters.TopP
	case r.responses != nil:
		return r.responses.ResponsesParameters.Temperature, r.responses.ResponsesParameters.TopP
	}
	return nil, nil
}

// requestedReasoning returns the effort that the request asks for and whether it leaves reasoning
// on, and reports whether the request sets either.
func (r *ResolvedRequest) requestedReasoning() (effort string, enabled bool, set bool) {
	switch {
	case r.chat != nil && r.chat.ChatParameters.Reasoning != nil:
		reasoning := r.chat.ChatParameters.Reasoning
		if reasoning.Effort != nil {
			return *reasoning.Effort, true, true
		}
		if reasoning.Enabled != nil {
			return "", *reasoning.Enabled, true
		}
		return "", true, reasoning.MaxTokens != nil
	case r.responses != nil && r.responses.ResponsesParameters.Reasoning != nil:
		reasoning := r.responses.ResponsesParameters.Reasoning
		if reasoning.Effort != nil {
			return *reasoning.Effort, true, true
		}
		return "", true, reasoning.MaxTokens != nil
	}
	return "", true, false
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
	raw := r.pricing.RawBody
	for _, preference := range preferences {
		if _, sent := raw[preference.field]; !sent || preference.carried(r) {
			continue
		}
		delete(raw, preference.field)
		preference.clear(r)
		r.dropExtraParam(preference.field)
	}
	if r.responses != nil {
		r.keepCarriedResponsesMembers(raw)
	}
	r.keepCarriedPromptCacheTTL(raw)
	r.dropPrewarmOff(raw)
	r.keepCarriedContent()
}

// keepCarriedResponsesMembers leaves out the preferences that a Responses request holds inside an
// object: text.verbosity and reasoning.context, which chooses the earlier reasoning that OpenAI's
// models read.
func (r *ResolvedRequest) keepCarriedResponsesMembers(raw map[string]json.RawMessage) {
	params := &r.responses.ResponsesParameters
	if params.Text != nil && params.Text.Verbosity != nil && !r.usesOpenAIWire() {
		// A text object that held only the verbosity is left out with it, as dropRawMember does.
		if text := *params.Text; text.Format != nil {
			text.Verbosity = nil
			params.Text = &text
		} else {
			params.Text = nil
		}
		dropRawMember(raw, "text", "verbosity")
	}
	if params.Reasoning != nil && params.Reasoning.Context != nil && !r.takesResponsesControls() {
		reasoning := *params.Reasoning
		reasoning.Context = nil
		params.Reasoning = &reasoning
		dropRawMember(raw, "reasoning", "context")
	}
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
	if encoded, err := sonic.Marshal(object); err == nil {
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
	for index := range request.Messages {
		request.Messages[index].Name = nil
	}
}

// withoutResponsesPreferences clears the preferences that Chat Completions has no field for, so
// that a Responses request with one still reaches a deployment that serves it through Chat
// Completions.
func withoutResponsesPreferences(request *openaiprovider.OpenAIResponsesRequest) {
	params := &request.ResponsesParameters
	params.Truncation = nil
	if params.Reasoning != nil && params.Reasoning.Context != nil {
		reasoning := *params.Reasoning
		reasoning.Context = nil
		params.Reasoning = &reasoning
	}
}

// keepCarriedContent leaves out of the messages what the deployment has no place for and no need
// of, and writes the rest in the form that the deployment takes: message names, prompt cache marks,
// the annotations and log probabilities of an earlier reply, an earlier refusal, and the names, IDs
// and arguments of tool calls that the deployment does not take.
func (r *ResolvedRequest) keepCarriedContent() {
	claude := UsesClaudeWire(r.Provider, r.Deployment.ModelID)
	calls, marks := r.callForms(claude), r.takenCacheMarks()
	switch {
	case r.chat != nil:
		for index := range r.chat.Messages {
			r.carryChatMessage(&r.chat.Messages[index], claude, calls, marks)
		}
	case r.responses != nil:
		for index := range r.responses.Input.OpenAIResponsesRequestInputArray {
			r.carryResponsesItem(&r.responses.Input.OpenAIResponsesRequestInputArray[index], claude, calls, marks)
		}
	}
}

// callForms is how the deployment takes the tool calls of a conversation. Each function returns the
// form that it takes, and is nil where the deployment takes every form.
type callForms struct {
	// id is for the ID of a call, or of a call that a result answers.
	id func(id string, result bool) string
	// arguments is for the arguments of a function call or of an MCP server's.
	arguments func(arguments string) string
}

func (r *ResolvedRequest) callForms(claude bool) callForms {
	forms := callForms{}
	switch {
	case claude:
		forms.id = func(id string, _ bool) string { return claudeToolCallID(id) }
	case r.runsMistralModel():
		forms.id = func(id string, _ bool) string { return mistralToolCallID(id) }
	case r.RunsMetaModel():
		forms.id = distinctCallIDs()
	}
	switch {
	case r.RunsGeminiModel() || r.Provider == ProviderGoogleCloud && r.WireRoute() == RouteChat:
		forms.arguments = objectArguments(googleObjectDepth)
	case claude || r.Provider != schemas.OpenAI && r.Provider != schemas.Azure:
		forms.arguments = objectArguments(objectDepth)
	}
	return forms
}

// runsMistralModel reports a deployment of a model by Mistral AI.
func (r *ResolvedRequest) runsMistralModel() bool {
	return r.runsModelOf("mistral-ai")
}

// runsModelOf reports a deployment of a model by the author.
func (r *ResolvedRequest) runsModelOf(authorID string) bool {
	if r.Deployment.snapshot == nil {
		return false
	}
	model, ok := r.Deployment.snapshot.graph.Models[r.Deployment.ModelID]
	return ok && model.AuthorID == authorID
}

// carryChatMessage puts a message in the form that the deployment gets.
func (r *ResolvedRequest) carryChatMessage(message *openaiprovider.OpenAIMessage, claude bool, calls callForms, marks takenCacheMarks) {
	// A name tells OpenAI's models who speaks. Claude, Gemini and OpenAI's Responses have no place
	// for it, as Anthropic's own OpenAI-compatible endpoint ignores it, and Azure refuses it for
	// Mistral's models outside a tool message
	// (testdata/provider/azure/other-model-formats-request-fields.json).
	if claude || r.RunsGeminiModel() || r.WireRoute() != RouteChat || r.Provider == schemas.Azure &&
		r.Deployment.Upstream.ModelFormat == "Mistral AI" && message.Role != schemas.ChatMessageRoleTool {
		message.Name = nil
	}
	if message.Content != nil {
		for index := range message.Content.ContentBlocks {
			block := &message.Content.ContentBlocks[index]
			block.CacheControl, block.PromptCacheBreakpoint = r.carriedCacheMarks(block.CacheControl, block.PromptCacheBreakpoint, marks)
		}
	}
	if tool := message.ChatToolMessage; calls.id != nil && tool != nil && tool.ToolCallID != nil {
		tool.ToolCallID = new(calls.id(*tool.ToolCallID, true))
	}
	assistant := message.OpenAIChatAssistantMessage
	if assistant == nil {
		return
	}
	// Only OpenAI's models take back the citations of an earlier reply, which no model reads.
	if !r.usesOpenAIWire() {
		assistant.Annotations = nil
	}
	// Claude and Gemini have no refusal field, so an earlier refusal is the text that the assistant
	// wrote.
	if refusal := assistant.Refusal; refusal != nil && r.refusalAsText(claude) {
		if chatMessageWithoutText(message.Content) && strings.TrimSpace(*refusal) != "" {
			message.Content = &schemas.ChatMessageContent{ContentStr: refusal}
		}
		assistant.Refusal = nil
	}
	for index := range assistant.ToolCalls {
		call := &assistant.ToolCalls[index]
		if calls.id != nil && call.ID != nil {
			call.ID = new(calls.id(*call.ID, false))
		}
		if call.Custom != nil {
			call.Custom.Name = calledName(call.Custom.Name)
			continue
		}
		call.Function.Name = calledName(call.Function.Name)
		if calls.arguments != nil {
			call.Function.Arguments = calls.arguments(call.Function.Arguments)
		}
	}
}

// calledName returns the name of an earlier call in the letters, digits, underscores and hyphens that every
// provider takes. A model can call a tool that no request declares, such as container.exec, and OpenAI's Chat
// Completions refuses that dot, and OpenAI, Azure and Meta refuse a colon (capture openai/undeclared-calls).
func calledName(name *string) *string {
	if name == nil {
		return nil
	}
	return new(strings.Map(func(char rune) rune {
		if char < utf8.RuneSelf && isAlphanumeric(byte(char)) || char == '-' {
			return char
		}
		return '_'
	}, *name))
}

// refusalAsText reports whether the deployment gets an earlier refusal as the text that the
// assistant wrote, and an earlier reply without its log probabilities: Claude and Gemini, which take
// neither.
func (r *ResolvedRequest) refusalAsText(claude bool) bool {
	return claude || r.RunsGeminiModel()
}

// chatMessageWithoutText reports whether a message holds no text.
func chatMessageWithoutText(content *schemas.ChatMessageContent) bool {
	if content == nil {
		return true
	}
	if content.ContentStr != nil && strings.TrimSpace(*content.ContentStr) != "" {
		return false
	}
	return !slices.ContainsFunc(content.ContentBlocks, func(block schemas.ChatContentBlock) bool {
		return block.Text != nil && strings.TrimSpace(*block.Text) != ""
	})
}

// carriedCacheMarks returns the prompt cache marks of a content block as the deployment gets them. A
// breakpoint keeps no ttl that the deployment does not take. Chat Completions takes none, which
// OpenAI, Azure and Bedrock refuse (captures openai/prompt-cache-lifetimes and
// aws/chat-completions-prompt-caching), and Responses takes 12 hours only where the deployment writes
// them. A breakpoint without its ttl lasts as long as the request's lifetime, which
// keepCarriedPromptCacheTTL leaves at 12 hours only where it is taken.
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
func (r *ResolvedRequest) carryResponsesItem(item *schemas.ResponsesMessage, claude bool, calls callForms, marks takenCacheMarks) {
	if item.Content != nil {
		r.carryResponsesBlocks(item.Content.ContentBlocks, r.refusalAsText(claude), marks)
	}
	tool := item.ResponsesToolMessage
	if tool == nil {
		return
	}
	if calls.id != nil && tool.CallID != nil {
		tool.CallID = new(calls.id(*tool.CallID, clientTurnItem(item)))
	}
	if clientCallID(item) != "" || unaskedOutput(item) {
		tool.Name = calledName(tool.Name)
	}
	if calls.arguments != nil && tool.Arguments != nil && item.Type != nil &&
		(*item.Type == schemas.ResponsesMessageTypeFunctionCall || *item.Type == schemas.ResponsesMessageTypeMCPCall) {
		tool.Arguments = new(calls.arguments(*tool.Arguments))
	}
	if tool.Output != nil {
		r.carryResponsesBlocks(tool.Output.ResponsesFunctionToolCallOutputBlocks, r.refusalAsText(claude), marks)
	}
}

// carryResponsesBlocks puts content blocks in the form that the deployment gets: with the prompt
// cache marks that it takes (carriedCacheMarks), with file citations only for OpenAI's own Responses
// API, the only one that takes back a citation of a file that its account searched or keeps in a
// container, with a file's detail except behind Chat Completions, where only Gemini's interface has
// one, and where refusals become text (refusalAsText) without the log probabilities of an earlier
// reply and with an earlier refusal as the text that the assistant wrote.
func (r *ResolvedRequest) carryResponsesBlocks(blocks []schemas.ResponsesMessageContentBlock, asText bool, marks takenCacheMarks) {
	dropFileDetail := r.WireRoute() == RouteChat && !r.RunsGeminiModel()
	for index := range blocks {
		block := &blocks[index]
		block.CacheControl, block.PromptCacheBreakpoint = r.carriedCacheMarks(block.CacheControl, block.PromptCacheBreakpoint, marks)
		// Core reads a file's detail into the struct of an image's.
		if dropFileDetail && block.Type == schemas.ResponsesInputMessageContentBlockTypeFile {
			block.ResponsesInputMessageContentBlockImage = nil
		}
		text := block.ResponsesOutputMessageContentText
		if text != nil && !r.takesResponsesControls() {
			text.Annotations = slices.DeleteFunc(text.Annotations, isFileCitation)
		}
		if !asText {
			continue
		}
		if text != nil {
			text.LogProbs = nil
		}
		if refusal := block.ResponsesOutputMessageContentRefusal; refusal != nil && block.Type == schemas.ResponsesOutputMessageContentTypeRefusal {
			block.Type, block.Text = schemas.ResponsesOutputMessageContentTypeText, &refusal.Refusal
			block.ResponsesOutputMessageContentRefusal = nil
			block.ResponsesOutputMessageContentText = &schemas.ResponsesOutputMessageContentText{Annotations: []schemas.ResponsesOutputMessageContentTextAnnotation{}}
		}
	}
}

func isFileCitation(annotation schemas.ResponsesOutputMessageContentTextAnnotation) bool {
	return annotation.Type == "file_citation" || annotation.Type == "container_file_citation"
}

// claudeToolCallID returns the ID under which Claude takes a tool call, a hash of an ID that holds
// characters outside Claude's alphabet of letters, digits, "_" and "-". An ID only pairs a call with
// its result inside one request, and other providers write theirs with other characters, as Kimi's
// "functions.name:0", so a conversation that moves to Claude keeps its calls. The same ID always gets
// the same hash, which keeps Claude's cached prefix across turns, and two IDs never share one, as
// they can when each foreign character becomes "_", which is how LiteLLM writes them.
func claudeToolCallID(id string) string {
	for index := 0; index < len(id); index++ {
		if c := id[index]; !isAlphanumeric(c) && c != '_' && c != '-' {
			return hashedCallID(id)
		}
	}
	return id
}

func hashedCallID(text string) string {
	sum := sha256.Sum256([]byte(text))
	return "call_" + hex.EncodeToString(sum[:16])
}

// distinctCallIDs gives each call of a conversation an ID of its own, which Meta's models want and others do
// not (capture openai/repeated-call-ids). The request's checks have matched each call with one result, so
// the calls and the results with one ID pair up in their order.
func distinctCallIDs() func(string, bool) string {
	type side struct {
		id     string
		result bool
	}
	seen := map[side]int{}
	return func(id string, result bool) string {
		seen[side{id, result}]++
		if count := seen[side{id, result}]; count > 1 {
			return hashedCallID(id + " " + strconv.Itoa(count))
		}
		return id
	}
}

// googleObjectDepth is how deep a JSON object can nest that Google reads into its own format, as
// generateContent and Agent Platform's Chat Completions do with the arguments of a call, and objectDepth is
// that of every other provider (capture openai/call-arguments-limits).
const (
	googleObjectDepth = 30
	objectDepth       = 100
)

// objectArguments returns the arguments of a call as the JSON object that every provider but OpenAI and Azure
// wants (capture openai/call-arguments-forms). A model does not always write one, or the output limit cuts
// it, and the client keeps the call beside the error that it answered. No arguments are an empty object, and
// another text goes whole under the key that Anthropic's documentation gives invalid JSON
// (https://platform.claude.com/docs/en/agents-and-tools/tool-use/fine-grained-tool-streaming). So does an
// object that the provider refuses, because it nests deeper than depth or holds a number that a double
// cannot, under a key that does not call it invalid.
func objectArguments(depth int) func(text string) string {
	return func(text string) string {
		valid, readable := readObject(text, depth)
		if readable {
			return text
		}
		if trimmed := strings.TrimSpace(text); trimmed == "" || trimmed == "null" {
			return "{}"
		}
		key := "INVALID_JSON"
		if valid {
			key = "JSON"
		}
		object, _ := sonic.MarshalString(map[string]string{key: text}) // A text always encodes.
		return object
	}
}

// readObject reports whether a text is a JSON object by the rules of the request's own JSON, and whether a
// provider that reads depth levels and numbers as doubles can read it.
func readObject(text string, depth int) (valid, readable bool) {
	if !strings.HasPrefix(strings.TrimLeft(text, " \t\r\n"), "{") {
		return false, false
	}
	readable = true
	for decoder := jsontext.NewDecoder(strings.NewReader(text)); ; {
		token, err := decoder.ReadToken()
		if err != nil {
			_, values := decoder.StackIndex(0)
			valid = errors.Is(err, io.EOF) && values == 1
			return valid, valid && readable
		}
		readable = readable && decoder.StackDepth() <= depth
		if token.Kind() == '0' && readable {
			_, err := strconv.ParseFloat(token.String(), 64)
			readable = err == nil
		}
	}
}

// mistralToolCallID returns the ID under which a model by Mistral AI takes a tool call, nine
// letters and digits. Mistral's chat format takes no other ID, and
// providers refuse a conversation that holds one: Azure refuses any other ID, and Bedrock refuses
// one whose last nine characters, which it keeps, are not letters and digits (captures
// azure/mistral-tool-call-ids and aws/chat-completions-in-region-tool-call-ids). Other IDs map to
// nine characters of their hash, as claudeToolCallID maps them, where keeping their first or last
// nine letters and digits, as opencode and vLLM do, gives Kimi's "functions.get_weather:0" and
// "functions.get_weather:1" one ID.
func mistralToolCallID(id string) string {
	valid := len(id) == 9
	for index := 0; valid && index < len(id); index++ {
		valid = isAlphanumeric(id[index])
	}
	if valid {
		return id
	}
	sum := sha256.Sum256([]byte(id))
	value := binary.BigEndian.Uint64(sum[:8])
	mapped := make([]byte, 9)
	for index := range mapped {
		mapped[index] = alphanumeric[value%uint64(len(alphanumeric))]
		value /= uint64(len(alphanumeric))
	}
	return string(mapped)
}

const alphanumeric = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func isAlphanumeric(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
