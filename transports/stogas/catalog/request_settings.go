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

// requestSettings are what a request sets beside its prompt. Every candidate shares them, and each deployment
// serves them in its own way, which policies read and the record of a provider call shows.
type requestSettings struct {
	// names are the settings that the request sends, in order (policy.RequestSettings).
	names []string
	// unknown are the fields that the gateway does not know, which every deployment serves the request
	// without (unknownFields).
	unknown []string
	// fields are the request's top-level fields as routing read them.
	fields map[string]json.RawMessage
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

// readRequestSettings reads a request's settings from its fields, whose reasoning controls have one name
// each. own names those of ownFields that the request sent.
func readRequestSettings(raw map[string]json.RawMessage, route Route, input RequestInput, own []string, updates *configurationUpdates) (*requestSettings, error) {
	settings := &requestSettings{unknown: input.UnknownFields, fields: raw, updates: updates, marksPrompt: sync.OnceValue(func() bool { return promptMarked(raw) })}
	limits := []string{"max_output_tokens"}
	if route == RouteChat {
		limits = []string{"max_completion_tokens", "max_tokens"}
	}
	for _, field := range limits {
		if value, ok := raw[field]; ok {
			limit, err := readOutputLimit(value, outputLimitName(field, input.messages))
			if err != nil {
				return nil, err
			}
			settings.outputLimit = &limit
			break
		}
	}
	thinking, _ := input.messagesContext[messagesReasoningKey{}].(messagesReasoning)
	var err error
	if settings.reasoning, err = requestReasoning(raw, route, input.messages, thinking); err != nil {
		return nil, err
	}
	settings.reasoningOff = thinking.off || rawJSONFalse(settings.value("reasoning_enabled"))
	sent := append(own, thinking.names...)
	if input.standardOnly {
		sent = append(sent, "service_tier")
	}
	settings.names = settingNames(raw, sent, input.messages)
	return settings, nil
}

// settingNames adds the settings that a request's fields write to sent, and names each once. messages marks the
// Responses form of a Messages request, whose own fields name its reasoning (messagesReasoning).
func settingNames(raw map[string]json.RawMessage, sent []string, messages bool) []string {
	add := func(field string, value json.RawMessage) {
		if _, setting := policy.RequestSettings[policy.SettingOf(field)]; setting && !saysNothing(field, value) {
			sent = append(sent, policy.SettingOf(field))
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

func (s *requestSettings) sends(setting string) bool {
	return s != nil && slices.Contains(s.names, setting)
}

// value returns a setting as the request writes it, under whichever of its names.
func (s *requestSettings) value(setting string) json.RawMessage {
	if s == nil {
		return nil
	}
	for _, field := range policy.SettingFields(setting) {
		value := s.fields[field]
		if object, member, nested := strings.Cut(field, "."); nested && value == nil {
			members, _ := rawObjectValue(s.fields[object])
			value = members[member]
		}
		if !rawJSONEmpty(value) {
			return value
		}
	}
	return nil
}

// cacheOption returns a member of the request's prompt_cache_options.
func (s *requestSettings) cacheOption(name string) string {
	options, _ := rawObjectValue(s.value("prompt_cache_options"))
	return rawStringValue(options[name])
}

// maxOutputTokens is the most that the candidate's deployment writes for the request.
func (r *ResolvedRequest) maxOutputTokens() int {
	limit, _ := effectiveOutputTokenLimit(r.settings.outputLimit, r.Deployment.MaxOutputTokens)
	return limit
}

// givenReasoning is the request's reasoning control as the candidate's deployment gets it, which is empty where
// nothing is sent.
func (r *ResolvedRequest) givenReasoning() normalizedReasoning {
	if r.settings == nil || r.settings.reasoning == nil {
		return normalizedReasoning{}
	}
	given, _ := r.settings.reasoning(r.Deployment, r.maxOutputTokens())
	// An update inside a conversation cannot turn Claude's thinking off (configurationItem).
	if given.off() && r.UsesClaudeWire() && r.settings.updates.stay(routingSelection{deployment: &r.Deployment, provider: r.Provider}, r.settings.fields, false).effort {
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

// droppedSettings lists, in order, the settings that the candidate's deployment serves the request without, in
// whole or in part.
func (r *ResolvedRequest) droppedSettings() []string {
	dropped := []string{}
	for _, name := range r.settings.names {
		if preference, ok := preferences[name]; ok && preference.dropped(r) {
			dropped = append(dropped, name)
		}
	}
	return dropped
}

// UnknownFields lists, in order, the fields of the request that the gateway does not know, which no deployment
// gets (unknownFields).
func (r *ResolvedRequest) UnknownFields() []string {
	if r == nil || r.settings == nil {
		return nil
	}
	return r.settings.unknown
}

// DroppedSettings lists the settings that the deployment serves the request without, by their names in policies
// (request.droppedSettings).
func (r *ResolvedRequest) DroppedSettings() []string {
	if r == nil {
		return nil
	}
	return r.dropped
}
