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
	// (capture google-cloud/responses-fields).
	{"prompt_cache_retention", func(r *ResolvedRequest) bool {
		return (r.usesOpenAIWire() || r.RunsMetaModel()) && r.Deployment.Capabilities.ImplicitPromptCaching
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
// that serves OpenAI's own interfaces: OpenAI, Azure for every model but Claude, and Google Cloud
// for OpenAI's GPT models.
func (r *ResolvedRequest) usesOpenAIWire() bool {
	return r.Provider == schemas.OpenAI || r.Provider == schemas.Azure && !UsesClaudeWire(r.Provider, r.Deployment.ModelID) ||
		r.RunsOpenAIOnGoogleCloud()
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
// the annotations and log probabilities of an earlier reply, an earlier refusal, and the IDs and
// arguments of tool calls that the deployment does not take. Other requests of the same body share
// the messages, so it never changes them.
func (r *ResolvedRequest) keepCarriedContent() {
	claude := UsesClaudeWire(r.Provider, r.Deployment.ModelID)
	calls, marks := r.callForms(claude), r.takenCacheMarks()
	switch {
	case r.chat != nil:
		var kept []openaiprovider.OpenAIMessage
		for index, message := range r.chat.Messages {
			carried, changed := r.carriedChatMessage(message, claude, calls, marks)
			if changed && kept == nil {
				kept = append(make([]openaiprovider.OpenAIMessage, 0, len(r.chat.Messages)), r.chat.Messages[:index]...)
			}
			if kept != nil {
				kept = append(kept, carried)
			}
		}
		if kept != nil {
			r.chat.Messages = kept
		}
	case r.responses != nil && r.responses.Input.OpenAIResponsesRequestInputArray != nil:
		input := r.responses.Input.OpenAIResponsesRequestInputArray
		var kept []schemas.ResponsesMessage
		for index, item := range input {
			carried, changed := r.carriedResponsesItem(item, claude, calls, marks)
			if changed && kept == nil {
				kept = append(make([]schemas.ResponsesMessage, 0, len(input)), input[:index]...)
			}
			if kept != nil {
				kept = append(kept, carried)
			}
		}
		if kept != nil {
			r.responses.Input.OpenAIResponsesRequestInputArray = kept
		}
	}
}

// callForms is how the deployment takes the tool calls of a conversation. Each function returns the
// form that it takes and whether that differs, and is nil where the deployment takes every form.
type callForms struct {
	// id is for the ID of a call, or of a call that a result answers.
	id func(id string, result bool) (string, bool)
	// arguments is for the arguments of a function call or of an MCP server's.
	arguments func(arguments string) (string, bool)
}

func (r *ResolvedRequest) callForms(claude bool) callForms {
	forms := callForms{}
	switch {
	case claude:
		forms.id = func(id string, _ bool) (string, bool) { return claudeToolCallID(id) }
	case r.runsMistralModel():
		forms.id = func(id string, _ bool) (string, bool) { return mistralToolCallID(id) }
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

// carriedChatMessage returns a message as the deployment gets it and whether it differs.
func (r *ResolvedRequest) carriedChatMessage(message openaiprovider.OpenAIMessage, claude bool, calls callForms, marks takenCacheMarks) (openaiprovider.OpenAIMessage, bool) {
	changed := false
	// A name tells OpenAI's models who speaks. Claude, Gemini and OpenAI's Responses have no place
	// for it, as Anthropic's own OpenAI-compatible endpoint ignores it, and Azure refuses it for
	// Mistral's models outside a tool message
	// (testdata/provider/azure/other-model-formats-request-fields.json).
	if message.Name != nil && (claude || r.RunsGeminiModel() || r.WireRoute() != RouteChat || r.Provider == schemas.Azure &&
		r.Deployment.Upstream.ModelFormat == "Mistral AI" && message.Role != schemas.ChatMessageRoleTool) {
		message.Name, changed = nil, true
	}
	if content := message.Content; content != nil {
		if blocks, differs := r.carriedChatBlocks(content.ContentBlocks, marks); differs {
			message.Content, changed = &schemas.ChatMessageContent{ContentStr: content.ContentStr, ContentBlocks: blocks}, true
		}
	}
	if tool := message.ChatToolMessage; calls.id != nil && tool != nil && tool.ToolCallID != nil {
		if id, mapped := calls.id(*tool.ToolCallID, true); mapped {
			copied := *tool
			copied.ToolCallID = &id
			message.ChatToolMessage, changed = &copied, true
		}
	}
	assistant := message.OpenAIChatAssistantMessage
	if assistant == nil {
		return message, changed
	}
	copied := *assistant
	// Only OpenAI's models take back the citations of an earlier reply, which no model reads.
	if len(copied.Annotations) > 0 && !r.usesOpenAIWire() {
		copied.Annotations, changed = nil, true
	}
	// Claude and Gemini have no refusal field, so an earlier refusal is the text that the assistant
	// wrote.
	if copied.Refusal != nil && r.refusalAsText(claude) {
		if chatMessageWithoutText(message.Content) && strings.TrimSpace(*copied.Refusal) != "" {
			message.Content = &schemas.ChatMessageContent{ContentStr: copied.Refusal}
		}
		copied.Refusal, changed = nil, true
	}
	for index, call := range assistant.ToolCalls {
		differs := false
		if calls.id != nil && call.ID != nil {
			if id, mapped := calls.id(*call.ID, false); mapped {
				call.ID, differs = &id, true
			}
		}
		if calls.arguments != nil && call.Custom == nil {
			if arguments, written := calls.arguments(call.Function.Arguments); written {
				call.Function.Arguments, differs = arguments, true
			}
		}
		if !differs {
			continue
		}
		if &copied.ToolCalls[0] == &assistant.ToolCalls[0] {
			copied.ToolCalls = slices.Clone(assistant.ToolCalls)
		}
		copied.ToolCalls[index], changed = call, true
	}
	if changed {
		message.OpenAIChatAssistantMessage = &copied
	}
	return message, changed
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

// carriedChatBlocks returns content blocks with the prompt cache marks that the deployment gets, and
// whether they differ.
func (r *ResolvedRequest) carriedChatBlocks(blocks []schemas.ChatContentBlock, marks takenCacheMarks) ([]schemas.ChatContentBlock, bool) {
	changed := false
	for index, block := range blocks {
		control, breakpoint, differs := r.carriedCacheMarks(block.CacheControl, block.PromptCacheBreakpoint, marks)
		if !differs {
			continue
		}
		if !changed {
			blocks, changed = slices.Clone(blocks), true
		}
		blocks[index].CacheControl, blocks[index].PromptCacheBreakpoint = control, breakpoint
	}
	return blocks, changed
}

// carriedCacheMarks returns the prompt cache marks of a content block as the deployment gets them,
// and whether they differ. A breakpoint keeps no ttl that the deployment does not take. Chat
// Completions takes none, which OpenAI, Azure and Bedrock refuse (captures
// openai/prompt-cache-lifetimes and aws/chat-completions-prompt-caching), and Responses takes 12
// hours only where the deployment writes them. A breakpoint without its ttl lasts as long as the
// request's lifetime, which keepCarriedPromptCacheTTL leaves at 12 hours only where it is taken.
func (r *ResolvedRequest) carriedCacheMarks(control *schemas.CacheControl, breakpoint *schemas.PromptCacheBreakpoint, taken takenCacheMarks) (*schemas.CacheControl, *schemas.PromptCacheBreakpoint, bool) {
	differs := false
	if control != nil && !taken.cacheControl {
		control, differs = nil, true
	}
	switch {
	case breakpoint == nil:
	case !taken.breakpoint:
		breakpoint, differs = nil, true
	case breakpoint.TTL != nil && (r.WireRoute() == RouteChat || *breakpoint.TTL == PromptCacheTTL12h && !r.WritesLongPromptCache()):
		breakpoint, differs = &schemas.PromptCacheBreakpoint{Mode: breakpoint.Mode}, true
	}
	return control, breakpoint, differs
}

// carriedResponsesItem returns an input item as the deployment gets it and whether it differs.
func (r *ResolvedRequest) carriedResponsesItem(item schemas.ResponsesMessage, claude bool, calls callForms, marks takenCacheMarks) (schemas.ResponsesMessage, bool) {
	changed := false
	if content := item.Content; content != nil {
		if blocks, differs := r.carriedResponsesBlocks(content.ContentBlocks, r.refusalAsText(claude), marks); differs {
			item.Content, changed = &schemas.ResponsesMessageContent{ContentStr: content.ContentStr, ContentBlocks: blocks}, true
		}
	}
	tool := item.ResponsesToolMessage
	if tool == nil {
		return item, changed
	}
	copied := *tool
	toolChanged := false
	if calls.id != nil && copied.CallID != nil {
		if id, mapped := calls.id(*copied.CallID, clientTurnItem(&item)); mapped {
			copied.CallID, toolChanged = &id, true
		}
	}
	if calls.arguments != nil && copied.Arguments != nil && item.Type != nil &&
		(*item.Type == schemas.ResponsesMessageTypeFunctionCall || *item.Type == schemas.ResponsesMessageTypeMCPCall) {
		if arguments, written := calls.arguments(*copied.Arguments); written {
			copied.Arguments, toolChanged = &arguments, true
		}
	}
	if output := copied.Output; output != nil {
		if blocks, differs := r.carriedResponsesBlocks(output.ResponsesFunctionToolCallOutputBlocks, r.refusalAsText(claude), marks); differs {
			without := *output
			without.ResponsesFunctionToolCallOutputBlocks = blocks
			copied.Output, toolChanged = &without, true
		}
	}
	if toolChanged {
		item.ResponsesToolMessage = &copied
	}
	return item, changed || toolChanged
}

// carriedResponsesBlocks returns content blocks as the deployment gets them and whether they
// differ: with the prompt cache marks that the deployment takes (carriedCacheMarks), with file
// citations only for OpenAI's own Responses API, the only one that takes back a citation of a file
// that its account searched or keeps in a container, with a file's detail except behind Chat
// Completions, where only Gemini's interface has one, and where refusals become text (refusalAsText)
// without the log probabilities of an earlier reply and with an earlier refusal as the text that the
// assistant wrote.
func (r *ResolvedRequest) carriedResponsesBlocks(blocks []schemas.ResponsesMessageContentBlock, asText bool, marks takenCacheMarks) ([]schemas.ResponsesMessageContentBlock, bool) {
	dropFileCitations := !r.takesResponsesControls()
	dropFileDetail := r.WireRoute() == RouteChat && !r.RunsGeminiModel()
	differs := func(block schemas.ResponsesMessageContentBlock) bool {
		text := block.ResponsesOutputMessageContentText
		_, _, marked := r.carriedCacheMarks(block.CacheControl, block.PromptCacheBreakpoint, marks)
		return marked || dropFileDetail && hasFileDetail(block) ||
			dropFileCitations && text != nil && slices.ContainsFunc(text.Annotations, isFileCitation) ||
			asText && (block.Type == schemas.ResponsesOutputMessageContentTypeRefusal || text != nil && len(text.LogProbs) > 0)
	}
	if !slices.ContainsFunc(blocks, differs) {
		return blocks, false
	}
	blocks = slices.Clone(blocks)
	for index := range blocks {
		block := &blocks[index]
		block.CacheControl, block.PromptCacheBreakpoint, _ = r.carriedCacheMarks(block.CacheControl, block.PromptCacheBreakpoint, marks)
		if dropFileDetail && hasFileDetail(*block) {
			block.ResponsesInputMessageContentBlockImage = nil
		}
		if text := block.ResponsesOutputMessageContentText; dropFileCitations && text != nil && slices.ContainsFunc(text.Annotations, isFileCitation) {
			without := *text
			without.Annotations = slices.DeleteFunc(slices.Clone(text.Annotations), isFileCitation)
			block.ResponsesOutputMessageContentText = &without
		}
		if !asText {
			continue
		}
		if block.Type == schemas.ResponsesOutputMessageContentTypeRefusal && block.ResponsesOutputMessageContentRefusal != nil {
			block.Type, block.Text = schemas.ResponsesOutputMessageContentTypeText, &block.ResponsesOutputMessageContentRefusal.Refusal
			block.ResponsesOutputMessageContentRefusal = nil
			block.ResponsesOutputMessageContentText = &schemas.ResponsesOutputMessageContentText{Annotations: []schemas.ResponsesOutputMessageContentTextAnnotation{}}
		}
		if text := block.ResponsesOutputMessageContentText; text != nil && len(text.LogProbs) > 0 {
			block.ResponsesOutputMessageContentText = &schemas.ResponsesOutputMessageContentText{Annotations: text.Annotations}
		}
	}
	return blocks, true
}

// hasFileDetail reports whether a file states its detail, which core reads into the struct of an image's.
func hasFileDetail(block schemas.ResponsesMessageContentBlock) bool {
	return block.Type == schemas.ResponsesInputMessageContentBlockTypeFile && block.ResponsesInputMessageContentBlockImage != nil
}

func isFileCitation(annotation schemas.ResponsesOutputMessageContentTextAnnotation) bool {
	return annotation.Type == "file_citation" || annotation.Type == "container_file_citation"
}

// claudeToolCallID returns the ID under which Claude takes a tool call whose ID holds characters
// outside Claude's alphabet of letters, digits, "_" and "-", and reports whether it differs. An ID
// only pairs a call with its result inside one request, and other providers write theirs with
// other characters, as Kimi's "functions.name:0", so a conversation that moves to Claude keeps its
// calls under a hash of each ID. The same ID always gets the same hash, which keeps Claude's
// cached prefix across turns, and two IDs never share one, as they can when each foreign
// character becomes "_", which is how LiteLLM writes them.
func claudeToolCallID(id string) (string, bool) {
	for index := 0; index < len(id); index++ {
		if c := id[index]; isAlphanumeric(c) || c == '_' || c == '-' {
			continue
		}
		return hashedCallID(id), true
	}
	return id, false
}

func hashedCallID(text string) string {
	sum := sha256.Sum256([]byte(text))
	return "call_" + hex.EncodeToString(sum[:16])
}

// distinctCallIDs gives each call of a conversation an ID of its own, which Meta's models want and others do
// not (capture openai/repeated-call-ids). The request's checks have matched each call with one result, so
// the calls and the results with one ID pair up in their order.
func distinctCallIDs() func(string, bool) (string, bool) {
	type side struct {
		id     string
		result bool
	}
	seen := map[side]int{}
	return func(id string, result bool) (string, bool) {
		seen[side{id, result}]++
		if count := seen[side{id, result}]; count > 1 {
			return hashedCallID(id + " " + strconv.Itoa(count)), true
		}
		return id, false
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
func objectArguments(depth int) func(text string) (string, bool) {
	return func(text string) (string, bool) {
		valid, readable := readObject(text, depth)
		if readable {
			return text, false
		}
		if trimmed := strings.TrimSpace(text); trimmed == "" || trimmed == "null" {
			return "{}", true
		}
		key := "INVALID_JSON"
		if valid {
			key = "JSON"
		}
		object, err := sonic.MarshalString(map[string]string{key: text})
		return object, err == nil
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
// letters and digits, and reports whether it differs. Mistral's chat format takes no other ID, and
// providers refuse a conversation that holds one: Azure refuses any other ID, and Bedrock refuses
// one whose last nine characters, which it keeps, are not letters and digits (captures
// azure/mistral-tool-call-ids and aws/chat-completions-in-region-tool-call-ids). Other IDs map to
// nine characters of their hash, as claudeToolCallID maps them, where keeping their first or last
// nine letters and digits, as opencode and vLLM do, gives Kimi's "functions.get_weather:0" and
// "functions.get_weather:1" one ID.
func mistralToolCallID(id string) (string, bool) {
	valid := len(id) == 9
	for index := 0; valid && index < len(id); index++ {
		valid = isAlphanumeric(id[index])
	}
	if valid {
		return id, false
	}
	sum := sha256.Sum256([]byte(id))
	value := binary.BigEndian.Uint64(sum[:8])
	mapped := make([]byte, 9)
	for index := range mapped {
		mapped[index] = alphanumeric[value%uint64(len(alphanumeric))]
		value /= uint64(len(alphanumeric))
	}
	return string(mapped), true
}

const alphanumeric = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func isAlphanumeric(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
