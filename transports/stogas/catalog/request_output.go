package catalog

import (
	"encoding/json"
	"maps"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// under returns a pair as the caps of its policies leave it (policy.Output): with parameters of its own, with only
// the efforts under the cap in its deployment, and with the names of the parameters that a cap lowered. A request
// that states no limit or no effort gets the cap where the deployment would go above it, or where nobody says what
// the deployment does.
func (p *requestParams) under(caps *policy.Output, pair routingSelection) (routingSelection, []string, error) {
	pair.params = p
	if caps == nil {
		return pair, nil, nil
	}
	own, deployment := *p, *pair.deployment
	own.fields = maps.Clone(p.fields)
	pair.params, pair.deployment = &own, &deployment
	capped, limit, err := own.capTokens(caps.MaxTokens, pair)
	if err != nil {
		return pair, nil, err
	}
	before := ResolvedRequest{Provider: pair.provider, Deployment: deployment, params: &own}
	if !deployment.capReasoning(caps.MaxReasoningEffort, limit) {
		return pair, sortedNames(capped), nil
	}
	// The efforts that are left serve each control of the request, wherever it stands: at the top, on a message or in
	// a configuration update.
	after := ResolvedRequest{Provider: pair.provider, Deployment: deployment, params: &own}
	was, given := before.givenReasoning(), after.givenReasoning()
	effort, budget := "reasoning_effort", "reasoning_max_tokens"
	switch {
	case p.sends(budget) && !p.sends(effort):
		effort = budget
	case !p.sends(budget):
		budget = effort
	}
	if !equalValue(was.Effort, given.Effort) {
		capped = append(capped, effort)
	}
	if !equalValue(was.MaxTokens, given.MaxTokens) {
		capped = append(capped, budget)
	}
	// Claude writes with an effort also where it does not think.
	written := p.thinking.written
	if given.off() && written != "" && deployment.NearestReasoningEffort(written) != before.Deployment.NearestReasoningEffort(written) {
		capped = append(capped, effort)
	}
	most := deployment.NearestReasoningEffort(caps.MaxReasoningEffort)
	if level := before.reasoningLevel(); given.Effort == nil && given.MaxTokens == nil && level != "none" &&
		(reasoningEffortIndex(level) < 0 || reasoningEffortIndex(level) > reasoningEffortIndex(most)) {
		reasoning, _ := rawObjectValue(own.fields["reasoning"])
		if reasoning == nil {
			reasoning = make(map[string]json.RawMessage, 1)
		}
		reasoning["effort"] = json.RawMessage(strconv.Quote(most))
		if err := setRawObject(own.fields, "reasoning", reasoning); err != nil {
			return pair, nil, err
		}
		if err := own.readReasoning(); err != nil {
			return pair, nil, err
		}
		capped = append(capped, effort)
	}
	return pair, sortedNames(capped), nil
}

// capTokens gives the request the cap as its output limit where the pair's deployment would write more, and returns
// the names of what it lowered with the limit that holds then.
func (p *requestParams) capTokens(most *int, pair routingSelection) (capped []string, limit int, err error) {
	limit, err = effectiveOutputTokenLimit(p.outputLimit, pair.deployment.MaxOutputTokens)
	if limit == 0 && !pair.deployment.UsesClaudeWire(pair.provider) {
		// Another provider reads a limit of 0 as none, or refuses it (HeldOutputTokens).
		limit = pair.deployment.MaxOutputTokens
	}
	if err != nil || most == nil || *most >= limit {
		return nil, limit, err
	}
	p.outputLimit, capped = most, []string{"max_output_tokens"}
	if !p.replace("max_output_tokens", *most) {
		p.fields[p.limits[0]] = json.RawMessage(strconv.Itoa(*most))
	}
	// A reasoning budget keeps its share of the limit, because a provider refuses one that leaves the reply no room.
	if budget, _ := rawIntValue(p.value("reasoning_max_tokens")); budget > 0 {
		p.replace("reasoning_max_tokens", max(1, min(budget, limit)*(*most)/limit))
		if own := pair.deployment.ReasoningMaxTokens; own != nil && *most > own.Minimum {
			capped = append(capped, "reasoning_max_tokens")
		}
		err = p.readReasoning()
	}
	return capped, *most, err
}

// replace writes a number under each name by which the request sets a parameter, and reports whether it sets it.
func (p *requestParams) replace(name string, value int) (replaced bool) {
	number := json.RawMessage(strconv.Itoa(value))
	for _, field := range policy.ParamFields(name) {
		if rawJSONValueSet(p.fields[field]) {
			p.fields[field], replaced = number, true
			continue
		}
		object, member, nested := strings.Cut(field, ".")
		if members, _ := rawObjectValue(p.fields[object]); nested && rawJSONValueSet(members[member]) {
			members[member] = number
			replaced = setRawObject(p.fields, object, members) == nil
		}
	}
	return replaced
}

// capReasoning leaves the deployment only the efforts up to one, or its lowest where it has none so low, and token
// budgets up to the share of the output limit that stands for the effort. It reports whether that took any away.
func (d *Deployment) capReasoning(effort string, outputLimit int) (lowered bool) {
	most := reasoningEffortIndex(effort)
	if most < 0 {
		return false
	}
	above := func(own string) bool { return reasoningEffortIndex(own) > most }
	if slices.ContainsFunc(d.ReasoningEfforts, above) {
		lowest := slices.MinFunc(d.ReasoningEfforts, func(a, b string) int { return reasoningEffortIndex(a) - reasoningEffortIndex(b) })
		d.ReasoningEfforts, lowered = slices.DeleteFunc(slices.Clone(d.ReasoningEfforts), above), true
		if len(d.ReasoningEfforts) == 0 {
			d.ReasoningEfforts = []string{lowest}
		}
	}
	if budget := d.ReasoningMaxTokens; budget != nil && outputLimit > budget.Minimum && most < len(policy.ReasoningEfforts)-1 {
		if largest := reasoningBudget(effort, *budget, outputLimit); largest < budget.Maximum {
			d.ReasoningMaxTokens, lowered = &ReasoningMaxTokens{Minimum: budget.Minimum, Maximum: largest}, true
		}
	}
	return lowered
}

func equalValue[T comparable](a, b *T) bool { return a == b || a != nil && b != nil && *a == *b }

func (r *ResolvedRequest) OutputTokenLimit() int {
	if r == nil {
		return 0
	}
	return r.outputTokenLimit
}

// HeldOutputTokens is the most output that the request can produce: the deployment's maximum for a model that reasons
// past the limit of a request, whatever limit it sets.
func (r *ResolvedRequest) HeldOutputTokens() int {
	if r == nil {
		return 0
	}
	if r.Deployment.ReasonsPastOutputLimit {
		return r.Deployment.MaxOutputTokens
	}
	// OpenAI generates nothing for a prewarm (capture openai/prompt-cache-prewarm).
	if r.Prewarms() {
		return 0
	}
	// Only Claude answers a limit of 0 with nothing, to write its prompt cache. Others refuse it, or read it as
	// none, as Chutes does.
	if r.outputTokenLimit == 0 && !r.UsesClaudeWire() {
		return r.Deployment.MaxOutputTokens
	}
	return r.outputTokenLimit
}

// Prewarms reports whether the request only writes the prompt cache and generates nothing:
// prompt_cache_options.prewarm on Responses, which reaches only a deployment that takes it
// (filterRequestParameters).
func (r *ResolvedRequest) Prewarms() bool {
	if r == nil || r.responses == nil {
		return false
	}
	options := r.responses.PromptCacheOptions
	return options != nil && options.Prewarm != nil && *options.Prewarm
}

// effectiveOutputTokenLimit is the most that one deployment writes for the request: the client's
// limit, or the deployment's maximum when the client set none or set more.
func effectiveOutputTokenLimit(requested *int, max int) (int, error) {
	if max <= 0 {
		return 0, ErrCatalogUnavailable
	}
	if requested == nil {
		return max, nil
	}
	return min(*requested, max), nil
}

// readOutputLimit reads the output limit that the client set in field, its own name for the
// limit. Routing has dropped a null limit as unset.
func readOutputLimit(raw json.RawMessage, field string) (int, error) {
	limit, ok := rawInteger(raw)
	switch beyond := rawIntegerBeyondRange(raw); {
	case !ok && beyond > 0:
		return 0, outputLimitError(field, "must be at most "+strconv.Itoa(math.MaxInt))
	case !ok && beyond == 0:
		return 0, invalidField(field, raw, "an integer")
	case limit < 0 || beyond < 0:
		return 0, outputLimitError(field, "cannot be negative")
	}
	return limit, nil
}

// outputLimitName is the client's name for the output limit field of its request: a Messages
// request names max_tokens what its Responses form names max_output_tokens.
func outputLimitName(field string, messages bool) string {
	if messages && field == "max_output_tokens" {
		return "max_tokens"
	}
	return field
}

// outputLimitError refuses the output limit that field names.
func outputLimitError(field, message string) APIError {
	return APIError{StatusCode: http.StatusBadRequest, Code: "parameter_limit_exceeded", Type: ErrorTypeInvalidRequest, Message: field + " " + message, Param: field}
}
