package catalog

import (
	"encoding/json"
	"slices"

	"github.com/bytedance/sonic"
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
	{"temperature", func(r *ResolvedRequest) bool { return r.Deployment.Sampling.Temperature }, func(r *ResolvedRequest) {
		r.clearParameters(func(p *schemas.ChatParameters) { p.Temperature = nil }, func(p *schemas.ResponsesParameters) { p.Temperature = nil })
	}},
	{"top_p", func(r *ResolvedRequest) bool { return r.Deployment.Sampling.TopP }, func(r *ResolvedRequest) {
		r.clearParameters(func(p *schemas.ChatParameters) { p.TopP = nil }, func(p *schemas.ResponsesParameters) { p.TopP = nil })
	}},
	// ApplyProviderSamplingParameters gives Claude top_k from the body, so it needs no typed field.
	{"top_k", func(r *ResolvedRequest) bool { return r.Deployment.Sampling.TopK }, func(r *ResolvedRequest) {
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
		return r.Deployment.UsesClaudeWire(r.Provider) && r.Deployment.Hosting != CompanyAmazon
	}, func(r *ResolvedRequest) {
		r.clearParameters(func(p *schemas.ChatParameters) { p.TaskBudget = nil }, nil)
	}},
	// Claude caches only what a request marks. OpenAI's models and Chutes cache without marks.
	{"cache_control", func(r *ResolvedRequest) bool { return r.Deployment.UsesClaudeWire(r.Provider) }, func(r *ResolvedRequest) {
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
	return r.Provider == schemas.OpenAI || r.Provider == schemas.Azure && !r.Deployment.UsesClaudeWire(r.Provider) ||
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
	return !r.Deployment.UsesClaudeWire(r.Provider) && r.Deployment.Capabilities.ExplicitPromptCaching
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

// contentMarked reports whether some part of the conversation, a content block or a tool call, carries
// prompt cache marks that marked accepts.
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
	case r.Deployment.UsesClaudeWire(r.Provider):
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

// carryChatMessage puts a message in the form that the deployment gets.
func (r *ResolvedRequest) carryChatMessage(message *openaiprovider.OpenAIMessage, marks takenCacheMarks) {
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
func (r *ResolvedRequest) carryResponsesItem(item *schemas.ResponsesMessage, marks takenCacheMarks) {
	if item.Content != nil {
		r.carryResponsesBlocks(item.Content.ContentBlocks, marks)
	}
	if tool := item.ResponsesToolMessage; tool != nil && tool.Output != nil {
		r.carryResponsesBlocks(tool.Output.ResponsesFunctionToolCallOutputBlocks, marks)
	}
}

// carryResponsesBlocks puts content blocks in the form that the deployment gets: with the prompt
// cache marks that it takes (carriedCacheMarks), with file citations only for OpenAI's own Responses
// API, the only one that takes back a citation of a file that its account searched or keeps in a
// container, and with a file's detail except behind Chat Completions, where only Gemini's interface has
// one.
func (r *ResolvedRequest) carryResponsesBlocks(blocks []schemas.ResponsesMessageContentBlock, marks takenCacheMarks) {
	dropFileDetail := r.WireRoute() == RouteChat && !r.RunsGeminiModel()
	for index := range blocks {
		block := &blocks[index]
		block.CacheControl, block.PromptCacheBreakpoint = r.carriedCacheMarks(block.CacheControl, block.PromptCacheBreakpoint, marks)
		// Core reads a file's detail into the struct of an image's.
		if dropFileDetail && block.Type == schemas.ResponsesInputMessageContentBlockTypeFile {
			block.ResponsesInputMessageContentBlockImage = nil
		}
		if text := block.ResponsesOutputMessageContentText; text != nil && !r.takesResponsesControls() {
			text.Annotations = slices.DeleteFunc(text.Annotations, isFileCitation)
		}
	}
}

func isFileCitation(annotation schemas.ResponsesOutputMessageContentTextAnnotation) bool {
	return annotation.Type == "file_citation" || annotation.Type == "container_file_citation"
}
