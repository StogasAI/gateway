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
	// unvetted is what the request holds that the gateway does not know.
	unvetted unvetted
	// missing names the request's tools that the deployments lack, and tuning the settings of its hosted tools that
	// each wire has no place for (tuningLost). grammar reports a custom tool that holds its input to a form, and async a
	// tool whose call the model need not wait for.
	missing        unknownFields
	tuning         [toolWires]unknownFields
	grammar, async bool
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
var ownFields = []string{"client_metadata", "encryption_keys", "fallbacks", "models", "plugins", "policy", "request_country"}

// ownParams returns the parameters that a request sets with ownFields.
func ownParams(raw map[string]json.RawMessage) (params []string) {
	for _, field := range ownFields {
		if !rawJSONEmpty(raw[field]) {
			params = append(params, policy.ParamOf(field))
		}
	}
	return params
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
// each. own names those of ownFields that the request sent, and missing its tools that the fields lack.
func readRequestParams(raw map[string]json.RawMessage, route Route, input RequestInput, own []string, missing unknownFields, updates *configurationUpdates) (*requestParams, error) {
	params := &requestParams{unvetted: input.unvetted, missing: missing, fields: raw, route: route, limits: []string{"max_output_tokens"}, messages: input.messages, updates: updates,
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
	if len(params.unvetted.lost(true)) > 0 {
		sent = append(sent, policy.UnknownFields)
	}
	if len(missing) > 0 {
		sent = append(sent, "tools")
	}
	params.grammar = hasToolGrammar(raw["tools"])
	if route == RouteResponses {
		params.tuning = tuningLost(raw["tools"])
		params.async = anyTool(raw["tools"], "async", func(tool map[string]json.RawMessage) bool { return rawJSONTrue(tool["async"]) })
	}
	if params.grammar || params.async || slices.ContainsFunc(params.tuning[:], func(lost unknownFields) bool { return len(lost) > 0 }) {
		sent = append(sent, policy.ToolSettings)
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
	_, value := p.written(name)
	return value
}

// written returns a parameter as the request writes it, with the field that holds it.
func (p *requestParams) written(name string) (string, json.RawMessage) {
	if p == nil {
		return "", nil
	}
	for _, field := range policy.ParamFields(name) {
		value := p.fields[field]
		if object, member, nested := strings.Cut(field, "."); nested && value == nil {
			members, _ := rawObjectValue(p.fields[object])
			value = members[member]
		}
		if !rawJSONEmpty(value) {
			return field, value
		}
	}
	return "", nil
}

// clientField is the field that sets a parameter in the client's own API, for an error about its value.
func (p *requestParams) clientField(name string) string {
	if p.messages {
		return messagesNames[name]
	}
	field, _ := p.written(name)
	return field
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

// droppedParams lists, in order, the parameters that the candidate's deployment serves the request without, in whole or
// in part (preferences).
func (r *ResolvedRequest) droppedParams() []string {
	var dropped []string
	for _, name := range r.params.names {
		if preference, ok := preferences[name]; ok && preference.dropped(r) {
			dropped = append(dropped, name)
		}
	}
	return dropped
}

// DroppedParams lists, in order, the parameters that the deployment got the request without (policy.RequestParams).
func (r *ResolvedRequest) DroppedParams() []string {
	if r == nil {
		return nil
	}
	return r.dropped
}

// unknownFields names the first of the fields that the deployment gets the request without because the gateway does not
// know them.
func (r *ResolvedRequest) unknownFields() []string {
	return r.params.unvetted.lost(!r.keepsToolFields())
}

// lostToolSettings names the settings of the request's tools that the deployment has no place for. A model that calls
// only functions is told the grammar of a custom tool, without being held to it.
func (r *ResolvedRequest) lostToolSettings() []string {
	lost := slices.Clone(r.params.tuning[r.Deployment.toolWire()])
	if r.params.grammar && !r.takesCustomTools() {
		if r.Route == RouteChat {
			lost.add("tools.custom.format")
		} else {
			lost.add("tools.format")
		}
	}
	if r.params.async && !r.takesAsyncTools() {
		lost.add("tools.async")
	}
	return lost
}

// droppedFields names what the deployment gets the request without for a parameter that stands for several things: the
// tools, their settings or the fields that the gateway does not know. Any other parameter is one field.
func (r *ResolvedRequest) droppedFields(param string) (fields unknownFields) {
	switch param {
	case "tools":
		for _, tool := range r.params.missing {
			if tool != chatSearchOptions {
				tool = "tools." + tool
			}
			fields.add(tool)
		}
	case policy.ToolSettings:
		return r.lostToolSettings()
	case policy.UnknownFields:
		return r.unknownFields()
	}
	return fields
}

// DroppedFields names the first of the tools, settings and unknown fields that DroppedParams stands for. They can hold
// the client's own text, which goes back to the client alone and into no record.
func (r *ResolvedRequest) DroppedFields() []string {
	if r == nil || r.params == nil {
		return nil
	}
	var fields unknownFields
	for _, name := range r.dropped {
		fields.add(r.droppedFields(name)...)
	}
	return fields
}

// CappedParams lists, in order, the parameters that a cap of the request's policies lowered (policy.Output):
// max_output_tokens, reasoning_effort and reasoning_max_tokens.
func (r *ResolvedRequest) CappedParams() []string {
	if r == nil {
		return nil
	}
	return r.capped
}
