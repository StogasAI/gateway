package catalog

import (
	"cmp"
	"encoding/json"
	"maps"
	"net/http"
	"slices"

	"github.com/bytedance/sonic"
	anthropicprovider "github.com/maximhq/bifrost/core/providers/anthropic"
	providerUtils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// normalizedReasoning is a reasoning control as a deployment gets it. It is empty where the deployment has no
// setting for what the control asks.
type normalizedReasoning struct {
	Effort    *string
	Enabled   *bool
	MaxTokens *int
}

// off reports whether the control turns reasoning off.
func (n normalizedReasoning) off() bool {
	return n.Enabled != nil && !*n.Enabled || n.Effort != nil && *n.Effort == "none"
}

// IsAdaptiveClaude reports whether the active catalog holds a model by Anthropic under the ID that takes an effort
// and no token budget. Such a model decides itself how much it thinks.
func IsAdaptiveClaude(modelID string) bool {
	state := activeState()
	if state == nil {
		return false
	}
	model, ok := state.graph.Models[modelID]
	return ok && model.AuthorID == "anthropic" && len(model.ReasoningEfforts) > 0 && model.ReasoningMaxTokens == nil
}

// A reasoning control only tunes how much the model thinks, so every deployment serves every
// control with the nearest setting that it has, and a deployment without reasoning serves the
// request without one. OpenRouter maps efforts and budgets onto each other in the same way and
// ignores the control for a model that has none.
//
// normalizeReasoningEffort maps a portable effort onto the deployment's controls. A deployment that
// takes a budget but no levels gets each positive effort as a budget, so that every provider sends
// the same number and the request log shows it. A model that always reasons gets none as its
// lowest setting. An effort that the model lacks and its author runs as another one is that one.
func normalizeReasoningEffort(
	requested string,
	deployment Deployment,
	outputTokenLimit int,
) (normalizedReasoning, error) {
	optional := deployment.Reasoning == "optional"
	requested = cmp.Or(deployment.ReasoningEffortAliases[requested], requested)
	switch {
	case deployment.Reasoning == "unsupported":
		return normalizedReasoning{}, nil
	case requested == "none" && optional:
		if len(deployment.ReasoningEfforts) == 0 && deployment.ReasoningMaxTokens == nil {
			enabled := false
			return normalizedReasoning{Enabled: &enabled}, nil
		}
		return normalizedReasoning{Effort: &requested}, nil
	case len(deployment.ReasoningEfforts) > 0:
		effort := deployment.NearestReasoningEffort(requested)
		return normalizedReasoning{Effort: &effort}, nil
	case deployment.ReasoningMaxTokens != nil:
		capability := *deployment.ReasoningMaxTokens
		if outputTokenLimit <= capability.Minimum {
			return reasoningOutsideOutputLimit(deployment, outputTokenLimit)
		}
		budget := capability.Minimum
		if requested != "none" {
			budget = reasoningBudget(requested, capability, outputTokenLimit)
		}
		return normalizedReasoning{MaxTokens: &budget}, nil
	case optional:
		enabled := true
		return normalizedReasoning{Enabled: &enabled}, nil
	}
	// The model always reasons and has no setting for how much.
	return normalizedReasoning{}, nil
}

// reasoningBudget is the effort's share of the output token limit above the deployment minimum, in
// the ratios that core gives providers that take only a budget. It stays below the output token
// limit, as Anthropic requires, and inside the deployment's bounds.
func reasoningBudget(effort string, capability ReasoningMaxTokens, outputTokenLimit int) int {
	// The effort is one of the scale and the limit is above the minimum, so core returns no error.
	budget, _ := providerUtils.GetBudgetTokensFromReasoningEffort(effort, capability.Minimum, outputTokenLimit)
	return min(max(budget, capability.Minimum), capability.Maximum)
}

// normalizeReasoningMaxTokens maps a reasoning token budget onto the deployment's controls: inside
// the deployment's bounds where it takes a budget, and otherwise as the effort whose share of the
// output token limit is nearest, in the ratios that core gives efforts. A budget that the client
// itself set as high as its output limit goes to the provider, which refuses it or not.
func normalizeReasoningMaxTokens(maxTokens int, deployment Deployment, outputTokenLimit int) (normalizedReasoning, error) {
	if deployment.Reasoning == "unsupported" {
		return normalizedReasoning{}, nil
	}
	capability := deployment.ReasoningMaxTokens
	if capability == nil {
		effort := providerUtils.GetReasoningEffortFromBudgetTokens(maxTokens, 0, outputTokenLimit)
		return normalizeReasoningEffort(effort, deployment, outputTokenLimit)
	}
	budget := min(max(maxTokens, capability.Minimum), capability.Maximum)
	if budget >= outputTokenLimit && maxTokens < outputTokenLimit {
		return reasoningOutsideOutputLimit(deployment, outputTokenLimit)
	}
	return normalizedReasoning{MaxTokens: &budget}, nil
}

// reasoningOutsideOutputLimit answers a request whose output token limit leaves no room for the
// deployment's smallest reasoning budget. The limit is what the client must get, so reasoning is
// off where the model can answer without it.
func reasoningOutsideOutputLimit(deployment Deployment, outputTokenLimit int) (normalizedReasoning, error) {
	if deployment.Reasoning == "optional" {
		return normalizeReasoningEffort("none", deployment, outputTokenLimit)
	}
	return normalizedReasoning{}, APIError{
		StatusCode: http.StatusBadRequest,
		Type:       ErrorTypeInvalidRequest,
		Message:    "The output token limit is too low for this model to reason. Raise it, or choose another model.",
	}
}

func normalizeReasoningEnabled(enabled bool, deployment Deployment, outputTokenLimit int) (normalizedReasoning, error) {
	if !enabled {
		return normalizeReasoningEffort("none", deployment, outputTokenLimit)
	}
	if len(deployment.ReasoningEfforts) == 0 && deployment.ReasoningMaxTokens == nil {
		if deployment.Reasoning == "optional" {
			return normalizedReasoning{Enabled: &enabled}, nil
		}
		return normalizedReasoning{}, nil
	}
	return normalizeReasoningEffort("medium", deployment, outputTokenLimit)
}

// normalizeChatReasoning gives a Chat Completions reasoning control the values of a deployment.
func normalizeChatReasoning(reasoning *schemas.ChatReasoning, deployment Deployment, outputTokenLimit int) error {
	given, err := givenChatReasoning(reasoning, deployment, outputTokenLimit)
	if reasoning == nil || err != nil {
		return err
	}
	reasoning.Effort, reasoning.Enabled, reasoning.MaxTokens = given.Effort, given.Enabled, given.MaxTokens
	return nil
}

// givenChatReasoning is a Chat Completions reasoning control as a deployment gets it.
func givenChatReasoning(reasoning *schemas.ChatReasoning, deployment Deployment, outputTokenLimit int) (normalizedReasoning, error) {
	if reasoning == nil {
		return normalizedReasoning{}, nil
	}
	effort, enabled, maxTokens := reasoning.Effort, reasoning.Enabled, reasoning.MaxTokens
	if effort != nil && enabled != nil {
		if (*effort == "none") == *enabled {
			return normalizedReasoning{}, invalidRequest("reasoning.enabled", "'reasoning.enabled' contradicts 'reasoning.effort'. Send only one of them.")
		}
		enabled = nil
	}
	if err := validateReasoningMaxTokens(effort, enabled, maxTokens); err != nil {
		return normalizedReasoning{}, err
	}
	switch {
	case maxTokens != nil:
		return normalizeReasoningMaxTokens(*maxTokens, deployment, outputTokenLimit)
	case effort != nil:
		return normalizeReasoningEffort(*effort, deployment, outputTokenLimit)
	case enabled != nil:
		return normalizeReasoningEnabled(*enabled, deployment, outputTokenLimit)
	}
	return normalizedReasoning{}, nil
}

// withoutChatReasoningMode is a copy of a Chat Completions reasoning control without its mode, which
// only selects the deployment: Translate gives a bridged request its deployment's own mode, and
// Bifrost would call any other deployment's Responses for a mode. A control without any setting
// is none.
func withoutChatReasoningMode(reasoning *schemas.ChatReasoning) *schemas.ChatReasoning {
	if reasoning == nil {
		return nil
	}
	copied := *reasoning
	copied.Mode = nil
	if copied == (schemas.ChatReasoning{}) {
		return nil
	}
	return &copied
}

// deploymentReasoning is a copy of a Responses reasoning control with the deployment's reasoning
// mode: the client's reasoning.mode only selected the deployment. A control without any setting is
// none.
func deploymentReasoning(reasoning *schemas.ResponsesParametersReasoning, deployment Deployment) *schemas.ResponsesParametersReasoning {
	copied := schemas.ResponsesParametersReasoning{}
	if reasoning != nil {
		copied = *reasoning
	}
	copied.Mode = nil
	if mode := deployment.Upstream.ReasoningMode; mode != "" {
		copied.Mode = &mode
	}
	if copied == (schemas.ResponsesParametersReasoning{}) {
		return nil
	}
	return &copied
}

// normalizeResponsesReasoning gives a Responses reasoning control the values of a deployment. messages marks the
// Responses form of a Messages request.
func normalizeResponsesReasoning(reasoning *schemas.ResponsesParametersReasoning, messages bool, deployment Deployment, outputTokenLimit int) error {
	given, err := givenResponsesReasoning(reasoning, messages, deployment, outputTokenLimit)
	if reasoning == nil || err != nil {
		return err
	}
	if given.Enabled != nil {
		given.Effort = deployment.switchEffort(*given.Enabled)
	}
	reasoning.Effort, reasoning.MaxTokens = given.Effort, given.MaxTokens
	return nil
}

// givenResponsesReasoning is a Responses reasoning control as a deployment gets it. A Messages request can set
// an effort beside a thinking budget, as Claude Code does for Claude Opus 4.5, so a deployment with both
// controls gets both, and a deployment with one gets the one that it has.
func givenResponsesReasoning(reasoning *schemas.ResponsesParametersReasoning, messages bool, deployment Deployment, outputTokenLimit int) (normalizedReasoning, error) {
	if reasoning == nil {
		return normalizedReasoning{}, nil
	}
	effort, maxTokens := reasoning.Effort, reasoning.MaxTokens
	both := messages && effort != nil && maxTokens != nil
	switch {
	case both && deployment.ReasoningMaxTokens == nil:
		maxTokens = nil
	case both:
		effort = nil
	}
	if err := validateReasoningMaxTokens(effort, nil, maxTokens); err != nil {
		return normalizedReasoning{}, err
	}
	switch {
	case maxTokens != nil:
		given, err := normalizeReasoningMaxTokens(*maxTokens, deployment, outputTokenLimit)
		if err != nil || !both || given.MaxTokens == nil {
			return given, err
		}
		beside, err := normalizeReasoningEffort(*reasoning.Effort, deployment, outputTokenLimit)
		given.Effort = beside.Effort
		return given, err
	case effort != nil:
		return normalizeReasoningEffort(*effort, deployment, outputTokenLimit)
	}
	return normalizedReasoning{}, nil
}

// switchEffort is the effort that turns reasoning on or off on a wire that carries it only as an
// effort: none for off, and for on nothing where the model reasons by default. Another one starts at
// high, because Bedrock's models with only a switch reason at high and at no other effort (capture
// aws/chat-completions-in-region-reasoning).
func (d Deployment) switchEffort(on bool) *string {
	switch {
	case !on:
		return new("none")
	case d.ReasonsByDefault():
		return nil
	}
	return new("high")
}

// NearestReasoningEffort is the effort of the deployment that serves a request for effort: the one as
// which the model's author runs it, or the nearest, and of two equally near the higher one, so none
// is the lowest. An effort that is not on the scale stays as it is, and so does every effort where
// the deployment has none.
func (d Deployment) NearestReasoningEffort(effort string) string {
	effort = cmp.Or(d.ReasoningEffortAliases[effort], effort)
	requestedIndex := reasoningEffortIndex(effort)
	if len(d.ReasoningEfforts) == 0 || requestedIndex < 0 && effort != "none" {
		return effort
	}
	best := d.ReasoningEfforts[0]
	bestIndex := reasoningEffortIndex(best)
	bestDistance := absInt(requestedIndex - bestIndex)
	for _, candidate := range d.ReasoningEfforts[1:] {
		candidateIndex := reasoningEffortIndex(candidate)
		distance := absInt(requestedIndex - candidateIndex)
		if distance < bestDistance || (distance == bestDistance && candidateIndex > bestIndex) {
			best = candidate
			bestIndex = candidateIndex
			bestDistance = distance
		}
	}
	return best
}

func absInt(value int) int {
	if value < 0 {
		return -value
	}
	return value
}

func reasoningEffortIndex(value string) int {
	for index, effort := range policy.ReasoningEfforts {
		if value == effort {
			return index
		}
	}
	return -1
}

// validateReasoningMaxTokens refuses a reasoning token budget that is none, which a deployment's own bounds
// would turn into one, and a budget beside a setting that contradicts it, which no deployment could serve.
func validateReasoningMaxTokens(effort *string, enabled *bool, maxTokens *int) error {
	if maxTokens == nil {
		return nil
	}
	if *maxTokens < 1 {
		return invalidRequest("reasoning.max_tokens", "'reasoning.max_tokens' must be at least 1. To turn reasoning off, set 'reasoning.effort' to 'none'.")
	}
	if effort != nil {
		return invalidRequest("reasoning.max_tokens", "Send either 'reasoning.max_tokens' or 'reasoning.effort', not both.")
	}
	if enabled != nil && !*enabled {
		return invalidRequest("reasoning.max_tokens", "'reasoning.max_tokens' contradicts 'reasoning.enabled'. Send only one of them.")
	}
	return nil
}

// foldReasoningNames moves reasoning.generate_summary, OpenAI's former name of reasoning.summary, into
// reasoning.summary, so that every check and provider reads one field, and refuses a control to which a request gives
// two values under two of its names, of which one would be lost.
func foldReasoningNames(rawData map[string]json.RawMessage, route Route) error {
	reasoning, ok := rawObjectValue(rawData["reasoning"])
	if !ok {
		return nil
	}
	names := map[string]string{"reasoning_effort": "effort", "reasoning_max_tokens": "max_tokens", "reasoning_display": "display"}
	if route == RouteResponses {
		names = map[string]string{"reasoning.effort": "effort"}
	}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		member := names[name]
		if !contradict(rawData[name], reasoning[member]) {
			continue
		}
		other := "reasoning." + member
		if name == other { // Responses has a field of this name beside the object.
			other = member + "' in 'reasoning"
		}
		return invalidRequest(name, "'"+name+"' and '"+other+"' have different values. Send only one of them.")
	}
	former, found := reasoning["generate_summary"]
	if !found {
		return nil
	}
	delete(reasoning, "generate_summary")
	if rawJSONValueSet(former) {
		if contradict(former, reasoning["summary"]) {
			return invalidRequest("reasoning.generate_summary", "'reasoning.generate_summary' and 'reasoning.summary' have different values. Send only one of them.")
		}
		reasoning["summary"] = former
	}
	encoded, err := rawjson.Encode(reasoning)
	if err != nil {
		return err
	}
	rawData["reasoning"] = encoded
	return nil
}

// rawReasoningFields holds only the small reasoning controls of a request, so that they decode
// with the same codecs used for the final request without materializing messages or tools.
func rawReasoningFields(raw map[string]json.RawMessage) ([]byte, map[string]json.RawMessage, error) {
	fields := make(map[string]json.RawMessage)
	for _, name := range []string{"reasoning", "reasoning_effort", "reasoning_max_tokens", "reasoning_display", "reasoning.effort"} {
		if value, ok := raw[name]; ok {
			fields[name] = value
		}
	}
	if len(fields) == 0 {
		return nil, nil, nil
	}
	data, err := sonic.Marshal(fields)
	if err != nil {
		return nil, nil, ErrInvalidJSON
	}
	return data, fields, nil
}

// chatRawReasoning decodes the reasoning controls of a Chat Completions request, aliases included.
func chatRawReasoning(raw map[string]json.RawMessage) (*schemas.ChatReasoning, error) {
	data, fields, err := rawReasoningFields(raw)
	if data == nil || err != nil {
		return nil, err
	}
	var parameters schemas.ChatParameters
	if err := sonic.Unmarshal(data, &parameters); err != nil {
		return nil, invalidRequestField(RouteChat, fields)
	}
	return parameters.Reasoning, nil
}

// messagesReasoning is what a Messages request says about its reasoning that its Responses form does not hold.
type messagesReasoning struct {
	// names are the parameters that the request sends (policy.RequestParams).
	names []string
	// thinks reports thinking that the request turns on, and off thinking that it turns off.
	thinks, off bool
	// display is how the request wants its thinking shown, in Anthropic's word, or "".
	display string
	// effort is the effort that a system message sets for the reply, or "", and written the one that the request
	// itself sets, which Claude also writes with where its thinking is off.
	effort, written string
}

type messagesReasoningKey struct{}

// messagesReasoningOf reads what the Responses form of a Messages request does not hold of its reasoning. Neither
// thinking that is off nor the effort none on a message lets a message change the effort.
func messagesReasoningOf(request *anthropicprovider.AnthropicMessageRequest, input []schemas.ResponsesMessage) messagesReasoning {
	own, effort := messagesReasoning{}, schemas.PerMessageEffortInEffect(input)
	if output := request.OutputConfig; output != nil && output.Effort != nil {
		own.written = *output.Effort
	}
	if effort != "" || own.written != "" {
		own.names = append(own.names, "reasoning_effort")
	}
	if thinking := request.Thinking; thinking != nil {
		own.names = append(own.names, "reasoning_enabled")
		if thinking.BudgetTokens != nil {
			own.names = append(own.names, "reasoning_max_tokens")
		}
		if thinking.Display != nil {
			own.names = append(own.names, "reasoning_summary")
			own.display = *thinking.Display
		}
		own.off = thinking.Type == "disabled"
		own.thinks = !own.off
	}
	if !own.off && effort != "none" {
		own.effort = effort
	}
	return own
}

// control is the reasoning control of a Messages request, from the one in its Responses form, as a deployment on
// another wire than Claude's takes it. Claude takes an effort beside a thinking budget, and thinking that is on without
// either. The deployment gets the one of the two that it has, and a model that would not reason by itself gets the
// effort high for the second, at which most of Claude's models think by default.
func (m messagesReasoning) control(reasoning *schemas.ResponsesParametersReasoning, deployment Deployment) *schemas.ResponsesParametersReasoning {
	var control schemas.ResponsesParametersReasoning
	if reasoning != nil {
		control = *reasoning
	}
	switch effort, budget := control.Effort != nil, control.MaxTokens != nil; {
	case effort && budget && deployment.ReasoningMaxTokens != nil:
		control.Effort = nil
	case effort && budget:
		control.MaxTokens = nil
	case !effort && !budget && m.thinks && !deployment.ReasonsByDefault():
		control.Effort = new("high")
	}
	switch m.display {
	case "summarized":
		control.Summary = new("auto")
	case "titles", "updates":
		control.Summary = new("updates") // Neither shows a summary, and only Claude has them.
	}
	return &control
}

// requestReasoning returns the request's reasoning control as each deployment gets it under its output token
// limit, or nil for a request without one. messages marks the Responses form of a Messages request, and own is
// what that form does not hold.
func requestReasoning(raw map[string]json.RawMessage, route Route, messages bool, own messagesReasoning) (func(Deployment, int) (normalizedReasoning, error), error) {
	if route == RouteChat {
		parsed, err := chatRawReasoning(raw)
		if parsed == nil || err != nil {
			return nil, err
		}
		return func(deployment Deployment, outputLimit int) (normalizedReasoning, error) {
			return givenChatReasoning(parsed, deployment, outputLimit)
		}, nil
	}
	data, fields, err := rawReasoningFields(raw)
	if err != nil {
		return nil, err
	}
	var parameters schemas.ResponsesParameters
	if data != nil {
		if err := sonic.Unmarshal(data, &parameters); err != nil {
			return nil, invalidRequestField(RouteResponses, fields)
		}
	}
	reasoning := parameters.Reasoning
	if reasoning == nil {
		reasoning = &schemas.ResponsesParametersReasoning{}
	}
	if effort := rawStringValue(fields["reasoning.effort"]); effort != "" {
		reasoning.Effort = &effort
	}
	if own.effort != "" {
		reasoning.Effort = &own.effort
	}
	if reasoning.Effort == nil && reasoning.MaxTokens == nil && !own.thinks {
		return nil, nil
	}
	return func(deployment Deployment, outputLimit int) (normalizedReasoning, error) {
		reasoning := reasoning
		if messages && !deployment.UsesClaudeWire() {
			reasoning = own.control(reasoning, deployment)
		}
		switch {
		case deployment.bridges(RouteResponses):
			// Translate gives the deployment the controls as Chat Completions take them.
			return givenChatReasoning(chatReasoning(reasoning), deployment, outputLimit)
		case reasoning.Effort == nil && reasoning.MaxTokens == nil && deployment.Reasoning != "unsupported":
			return normalizedReasoning{Enabled: &own.thinks}, nil
		}
		return givenResponsesReasoning(reasoning, messages, deployment, outputLimit)
	}, nil
}

// ReasoningEffort returns the admitted canonical reasoning effort.
func (r *ResolvedRequest) ReasoningEffort() (string, bool) {
	if r == nil || r.chat == nil || r.chat.ChatParameters.Reasoning == nil ||
		r.chat.ChatParameters.Reasoning.Effort == nil {
		return "", false
	}
	return *r.chat.ChatParameters.Reasoning.Effort, true
}

// ReasoningEnabled returns an admitted binary reasoning control.
func (r *ResolvedRequest) ReasoningEnabled() (bool, bool) {
	if r == nil || r.chat == nil || r.chat.ChatParameters.Reasoning == nil ||
		r.chat.ChatParameters.Reasoning.Enabled == nil {
		return false, false
	}
	return *r.chat.ChatParameters.Reasoning.Enabled, true
}

// ReasoningOff reports whether the request turns reasoning off, with the effort none or enabled
// false.
func (r *ResolvedRequest) ReasoningOff() bool {
	effort, _ := r.ReasoningEffort()
	enabled, set := r.ReasoningEnabled()
	return effort == "none" || set && !enabled
}

// MayReason reports whether the request can spend output on reasoning: its deployment reasons,
// and the request leaves reasoning on or the deployment cannot turn it off.
func (r *ResolvedRequest) MayReason() bool {
	if r == nil || !r.Deployment.ReasoningSupported {
		return false
	}
	return r.Deployment.Reasoning == "required" || !r.ReasoningOff()
}

// SendReasoningSwitchAsEffort sends a binary reasoning control as an effort, for a wire format that
// carries reasoning only as an effort (Deployment.switchEffort).
func (r *ResolvedRequest) SendReasoningSwitchAsEffort() {
	if enabled, ok := r.ReasoningEnabled(); ok {
		reasoning := r.chat.ChatParameters.Reasoning
		reasoning.Effort, reasoning.Enabled = r.Deployment.switchEffort(enabled), nil
	}
}

// SendReasoningOffAsSwitch turns reasoning off with the switch instead of the effort none, for a provider that
// serves open models through their own chat templates, because some of them refuse that effort (captures
// google-cloud/chat-completions-reasoning and chutes/tee-reasoning-controls). An effort turns reasoning on by
// itself, unless besideEffort says that some models of the provider reason only with the switch on (capture
// chutes/reasoning-switch).
func (r *ResolvedRequest) SendReasoningOffAsSwitch(besideEffort bool) {
	_, levels := r.ReasoningEffort()
	switch {
	case r.ReasoningOff():
		reasoning := r.chat.ChatParameters.Reasoning
		reasoning.Effort, reasoning.Enabled = nil, new(false)
	case levels && besideEffort:
		r.chat.ChatParameters.Reasoning.Enabled = new(true)
	}
}
