package catalog

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"sync"

	providerUtils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
	"github.com/tidwall/gjson"
)

// requestParams are what a request sets beside its prompt. Every candidate shares them, and each deployment
// serves them in its own way, which policies read and the record of a provider call shows.
type requestParams struct {
	// names are the parameters that the request sends, in order (policy.RequestParams).
	names []string
	// unknown are the fields that the gateway does not know, which every deployment serves the request
	// without (unknownFields), and grammars those of its custom tools, which only some models take (takesCustomTools).
	unknown  []string
	grammars func() []string
	// fields are the request's top-level fields as routing read them, on route, and limits the names of its output
	// limit there. thinking is what a Messages request says beside its Responses form, which messages marks.
	fields   map[string]json.RawMessage
	route    Route
	limits   []string
	messages bool
	thinking messagesReasoning
	// outputLimit is the output limit that the client set, or nil.
	outputLimit *int
	// reasoning returns the request's reasoning control as a deployment gets it under an output limit. It is
	// nil for a request without a control.
	reasoning func(Deployment, int) (normalizedReasoning, error)
	// reasoningOff reports a request that turns reasoning off by a switch.
	reasoningOff bool
	// updates are the configuration updates of a Responses request.
	updates *configurationUpdates
	// marksPrompt reports whether some part of the prompt carries a prompt cache mark of either format.
	marksPrompt func() bool
}

// ownFields are the fields that the gateway takes out of a request before it reads the provider's.
var ownFields = []string{"client_metadata", "encryption_keys", "plugins", "policy", "request_country"}

// sentFields returns the fields among names that a request sends with a value.
func sentFields(raw map[string]json.RawMessage, names []string) []string {
	return slices.DeleteFunc(slices.Clone(names), func(name string) bool { return rawJSONEmpty(raw[name]) })
}

// saysNothing reports a value that is empty or asks for what a request without the field gets on every API, which
// frameworks often send with each request.
func saysNothing(field string, value json.RawMessage) bool {
	if rawJSONEmpty(value) {
		return true
	}
	switch parsed := gjson.ParseBytes(value); field {
	case "logprobs", "store", "stream":
		return parsed.Type == gjson.False
	case "service_tier", "tool_choice":
		return parsed.Str == "auto"
	case "frequency_penalty", "presence_penalty":
		return parsed.Type == gjson.Number && parsed.Num == 0
	case "repetition_penalty":
		return parsed.Num == 1
	}
	return false
}

// readRequestParams reads a request's parameters from its fields, whose reasoning controls have one name
// each. own names those of ownFields that the request sent.
func readRequestParams(raw map[string]json.RawMessage, route Route, input RequestInput, own []string, updates *configurationUpdates) (*requestParams, error) {
	params := &requestParams{unknown: input.UnknownFields, fields: raw, route: route, limits: []string{"max_output_tokens"}, messages: input.messages, updates: updates,
		grammars:    sync.OnceValue(func() []string { return toolGrammars(raw["tools"]) }),
		marksPrompt: sync.OnceValue(func() bool { return promptMarked(raw) })}
	if route == RouteChat {
		params.limits = []string{"max_completion_tokens", "max_tokens"}
	}
	for _, field := range params.limits {
		if value, ok := raw[field]; ok {
			limit, err := readOutputLimit(value, outputLimitName(field, input.messages))
			if err != nil {
				return nil, err
			}
			params.outputLimit = &limit
			break
		}
	}
	params.thinking, _ = input.messagesContext[messagesReasoningKey{}].(messagesReasoning)
	if err := params.readReasoning(); err != nil {
		return nil, err
	}
	params.reasoningOff = params.thinking.off || rawJSONFalse(params.value("reasoning_enabled"))
	sent := append(own, params.thinking.names...)
	if input.standardOnly {
		sent = append(sent, "service_tier")
	}
	params.names = paramNames(raw, sent, input.messages)
	return params, nil
}

// readReasoning reads the request's reasoning control from its fields.
func (p *requestParams) readReasoning() (err error) {
	p.reasoning, err = requestReasoning(p.fields, p.route, p.messages, p.thinking)
	return err
}

// paramNames adds the parameters that a request's fields write to sent, and names each once. messages marks the
// Responses form of a Messages request, whose own fields name its reasoning (messagesReasoning).
func paramNames(raw map[string]json.RawMessage, sent []string, messages bool) []string {
	add := func(field string, value json.RawMessage) {
		if _, known := policy.RequestParams[policy.ParamOf(field)]; known && !saysNothing(field, value) {
			sent = append(sent, policy.ParamOf(field))
		}
	}
	for field, value := range raw {
		switch field {
		case "reasoning", "text":
			if messages && field == "reasoning" {
				continue
			}
			object, _ := rawObjectValue(value)
			for member, value := range object {
				if member != "format" || !rawJSONTextFormat(value) {
					add(field+"."+member, value)
				}
			}
		case "include":
			add(field, value)
			if values, _ := rawStringListValue(value); slices.Contains(values, schemas.ResponsesIncludeOutputTextLogProbs) {
				sent = append(sent, "logprobs")
			}
		default:
			add(field, value)
		}
	}
	return sortedNames(sent)
}

// rawJSONEmpty reports a value that holds nothing: null, or an empty string, list or object.
func rawJSONEmpty(raw json.RawMessage) bool {
	value := bytes.TrimSpace(raw)
	if len(value) > 1 && (value[0] == '{' || value[0] == '[') {
		return len(bytes.TrimSpace(value[1:len(value)-1])) == 0
	}
	return len(value) == 0 || rawJSONNullOrEmptyString(value)
}

// promptMarked reports whether some part of a prompt carries a prompt cache mark of either format.
func promptMarked(raw map[string]json.RawMessage) bool {
	for _, prompt := range []string{"messages", "input"} {
		for _, mark := range []string{"cache_control", "prompt_cache_breakpoint"} {
			if slices.ContainsFunc(rawjson.Members(raw[prompt], mark), rawJSONValueSet) {
				return true
			}
		}
	}
	return false
}

func (p *requestParams) sends(name string) bool {
	return p != nil && slices.Contains(p.names, name)
}

// value returns a parameter as the request writes it, under whichever of its names.
func (p *requestParams) value(name string) json.RawMessage {
	if p == nil {
		return nil
	}
	for _, field := range policy.ParamFields(name) {
		value := p.fields[field]
		if object, member, nested := strings.Cut(field, "."); nested && value == nil {
			members, _ := rawObjectValue(p.fields[object])
			value = members[member]
		}
		if !rawJSONEmpty(value) {
			return value
		}
	}
	return nil
}

// cacheOption returns a member of the request's prompt_cache_options.
func (p *requestParams) cacheOption(name string) string {
	options, _ := rawObjectValue(p.value("prompt_cache_options"))
	return rawStringValue(options[name])
}

// maxOutputTokens is the most that the candidate's deployment writes for the request.
func (r *ResolvedRequest) maxOutputTokens() int {
	limit, _ := effectiveOutputTokenLimit(r.params.outputLimit, r.Deployment.MaxOutputTokens)
	return limit
}

// givenReasoning is the request's reasoning control as the candidate's deployment gets it, which is empty where
// nothing is sent.
func (r *ResolvedRequest) givenReasoning() normalizedReasoning {
	if r.params == nil || r.params.reasoning == nil {
		return normalizedReasoning{}
	}
	given, _ := r.params.reasoning(r.Deployment, r.maxOutputTokens())
	// An update inside a conversation cannot turn Claude's thinking off (configurationItem).
	if given.off() && r.UsesClaudeWire() && r.params.updates.stay(routingSelection{deployment: &r.Deployment, provider: r.Provider}, r.params.fields, false).effort {
		given = normalizedReasoning{Effort: new(r.Deployment.NearestReasoningEffort("none"))}
	}
	return given
}

// reasoningLevel is how much the model reasons for the request on the candidate's deployment, in the words of
// deployment.reasoningDefault: an effort, none, or enabled where no effort says how much. A token budget is
// the effort whose share of the output limit is nearest, in the ratios that core gives efforts. It is empty
// for a model that may reason or not by a default that nobody states.
func (r *ResolvedRequest) reasoningLevel() string {
	deployment, given := &r.Deployment, r.givenReasoning()
	switch {
	case !deployment.ReasoningSupported || given.off():
		return "none"
	case given.Effort != nil:
		return *given.Effort
	case given.MaxTokens != nil:
		return providerUtils.GetReasoningEffortFromBudgetTokens(*given.MaxTokens, 0, r.maxOutputTokens())
	}
	level := ""
	if deployment.ReasoningDefault != nil {
		level = *deployment.ReasoningDefault
	}
	// Reasoning that is on without an effort runs at the model's default.
	if on := given.Enabled != nil || deployment.Reasoning == "required"; on && (level == "" || level == "none") {
		return "enabled"
	}
	return level
}

// droppedParams lists, in order, what the candidate's deployment serves the request without, in whole or in part: the
// parameters that it has no control for, by their names in policies, and by their paths the fields that the gateway does
// not know and the grammars that the model is only told of.
func (r *ResolvedRequest) droppedParams() []string {
	dropped := append([]string{}, r.params.unknown...)
	for _, name := range r.params.names {
		if preference, ok := preferences[name]; ok && preference.dropped(r) {
			dropped = append(dropped, name)
		}
	}
	if !r.takesCustomTools() {
		dropped = append(dropped, r.params.grammars()...)
	}
	return sortedNames(dropped)
}

// DroppedParams lists, in order, what the deployment got the request without: what policies read as
// request.droppedParams, and the kinds of the conversation's items that it does not take back (dropHistory). Policies do
// not read those, because a conversation that goes on with another model loses its reasoning whatever the client sends.
func (r *ResolvedRequest) DroppedParams() []string {
	if r == nil {
		return nil
	}
	return sortedNames(slices.Concat(r.dropped, r.droppedHistory))
}

// CappedParams lists, in order, the parameters that a cap of the request's policies lowered (policy.Output):
// max_output_tokens, reasoning_effort and reasoning_max_tokens.
func (r *ResolvedRequest) CappedParams() []string {
	if r == nil {
		return nil
	}
	return r.capped
}
