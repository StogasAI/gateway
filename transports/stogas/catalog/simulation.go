package catalog

import (
	"cmp"
	"encoding/json"
	"slices"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// Removal reasons name the routing step that removed a candidate.
const (
	// The provider serves the model only through another interface.
	RemovedInterface = "interface"
	// The key has no credential for the provider.
	RemovedNoCredential = "no_credential"
	// The provider does not run the model in the requested reasoning mode.
	RemovedReasoningMode = "reasoning_mode"
	// The provider does not run the model at the requested service tier.
	RemovedServiceTier = "service_tier"
	// An allow or deny list of routing.nodes leaves the deployment out.
	RemovedLists = "lists"
	// Stogas does not serve the deployment with the credential's kind: a customer's own, or
	// Stogas's account.
	RemovedCredentialKind = "credential_kind"
	// The credential's provider account has no matching deployment.
	RemovedCredentialTarget = "credential_target"
	// The credential's owner says that its provider account cannot call the deployment.
	RemovedModelAccess = "model_access"
	// The credential does not hold an account option that the deployment requires. Options
	// names the missing ones.
	RemovedAccountOption = "account_option"
	// The credential cannot serve requests; Code says why.
	RemovedCredential = "credential"
	// A rule's condition reads a fact the deployment does not state.
	RemovedCondition = "condition"
	// A deny period of an access schedule covers the current time.
	RemovedSchedule = "schedule"
	// A routing filter is false, or reads a fact the deployment does not state.
	RemovedFilter = "filter"
	// The deployment would serve the request without a parameter that must take effect
	// (routing.dropParameters, provider.require_parameters). Parameters names what it lacks.
	RemovedParameters = "parameters"
	// A request calls at most 1 + policy.MaxFallbacks credentials of a deployment.
	RemovedPairLimit = "pair_limit"
	// The request did not send an encryption key that the pair needs. Labels
	// names the keys.
	RemovedEncryptionKey = "encryption_key"
	// The deployment does not take a tool of the request, and one that lacks fewer of them serves it, or
	// tool_choice asks for the tool. Tools names those that it lacks.
	RemovedHostedTool = "hosted_tool"
	// The deployment cannot do what another field of the request asks. Message says what.
	RemovedRequest = "request"
)

// RemovedCandidate is a provider, a deployment, or a deployment and credential
// pair that cannot serve a simulated request.
type RemovedCandidate struct {
	Reason     string
	Provider   schemas.ModelProvider
	Deployment string
	Model      string
	// Credential is set for a pair. Origin then locates a setting in that
	// credential's policy, and otherwise in the key's policy.
	Credential *int
	Origin     *policy.Origin
	// Expression is the undecided condition or the filter that removed a pair.
	Expression string
	Unknown    bool
	Code       string
	Message    string
	Labels     []string
	Tools      []string
	Parameters []string
	Options    []string
}

// SimulatedPair is one deployment and credential in routing order.
type SimulatedPair struct {
	Provider   schemas.ModelProvider
	Deployment Deployment
	Credential int
	// Reached reports a pair that a request calls after some run of failures, within its
	// fallbacks.
	Reached bool
	// Retries is routing.retries in the pair's policy, which a request
	// takes when it uses the pair.
	Retries int
	// ReplacedDefaults lists, for a pair that a request reaches, the
	// settings of its matched default rules that a requirement replaces.
	ReplacedDefaults []policy.ReplacedDefault
}

// SimulatedCriterion is one composed routing.sort criterion and the policy,
// and for a default criterion its rule, that sets it.
type SimulatedCriterion struct {
	Sort   policy.Sort
	Origin policy.Origin
}

// RoutingSimulation shows how routing treats a request. A request calls up to
// 1 + Fallbacks of the reached pairs. FallbackOrder says which: "" or failure
// for the next in routing order after a failure of the account and the next of
// another deployment after any other failure, credentials for always the
// former, and deployments, routes, providers, models or authors for the next of
// another such node after any failure.
// Sort locates each criterion in the key's policy, which every pair shares,
// even when routing fails; Order is the origin of the first criterion.
// FallbacksOrigin and FallbackOrderOrigin locate the two in the first pair's policy.
type RoutingSimulation struct {
	Pairs               []SimulatedPair
	Removed             []RemovedCandidate
	Truncated           int
	Sort                []SimulatedCriterion
	Order               *policy.Origin
	Fallbacks           int
	FallbacksOrigin     *policy.Origin
	FallbackOrder       string
	FallbackOrderOrigin *policy.Origin
	// Ambiguous lists the tied models of a model_ambiguous request, or the
	// tied deployments of a deployment_ambiguous one.
	Ambiguous []string
	Err       error
}

// SimulateRouting runs request routing up to its pair plan for a request whose
// Body holds no prompt (PromptFields). It prepares no credential, opens no
// encrypted content and calls no provider. Conditions read the input's
// arrival, and no access list checks it.
func SimulateRouting(input RequestInput, route Route) *RoutingSimulation {
	plan, trace, err := simulatedPlan(input, route, time.Now().UTC())
	result := &RoutingSimulation{Removed: trace.removed, Truncated: trace.truncated, Ambiguous: trace.ambiguous, Err: err, FallbackOrder: policy.FallbackOrderFailure}
	// Credential policies and conditional rules set no criteria, so the key's
	// policy holds the ones that every pair uses.
	if config := input.Policy; config != nil && config.Routing.Query != nil {
		for i, origin := range config.SortOrigins() {
			result.Sort = append(result.Sort, SimulatedCriterion{Sort: config.Routing.Query.OrderBy[i], Origin: origin})
		}
	}
	if len(result.Sort) > 0 {
		result.Order = &result.Sort[0].Origin
	}
	if err != nil {
		return result
	}
	result.Fallbacks, result.FallbackOrder = plan.slots-1, cmp.Or(plan.order, policy.FallbackOrderFailure)
	for _, choice := range plan.choices {
		pair := SimulatedPair{Provider: choice.candidate.Provider, Deployment: choice.candidate.Deployment, Credential: choice.index, Reached: trace.reached[choice]}
		if config := choice.candidate.policy.Config; config != nil {
			pair.Retries = config.Routing.Retries
			if pair.Reached {
				pair.ReplacedDefaults = config.ReplacedDefaults()
			}
		}
		result.Pairs = append(result.Pairs, pair)
	}
	if config := plan.choices[0].candidate.policy.Config; config != nil {
		if origin, ok := config.FallbacksOrigin(); ok {
			result.FallbacksOrigin = &origin
		}
		if origin, ok := config.FallbackOrderOrigin(); ok {
			result.FallbackOrderOrigin = &origin
		}
	}
	return result
}

// promptFields hold the prompt of a request on each interface. Every request has the first one.
var promptFields = map[Route][]string{
	RouteChat: {"messages"}, RouteResponses: {"input", "instructions"}, RouteMessages: {"messages", "system"},
}

// PromptFields lists the fields that hold the prompt of a request on the interface.
func (r Route) PromptFields() []string { return slices.Clone(promptFields[r]) }

// simulatedPlan plans, at now, a request whose body holds no prompt, and returns the trace of what routing
// removed.
func simulatedPlan(input RequestInput, route Route, now time.Time) (*requestPlan, *routingTrace, error) {
	trace := &routingTrace{}
	input.now, input.state, input.trace = now, stateAt(now), trace
	if input.policyBudget == nil {
		input.policyBudget = policy.NewCELBudget()
	}
	fields, err := DecodeRequestBody(input.Body, nil)
	if err != nil {
		return nil, trace, err
	}
	// Every interface takes this list, whose empty text stands in for the prompt.
	fields[promptFields[route][0]] = json.RawMessage(`[{"role":"user","content":""}]`)
	input.Fields = fields
	if route == RouteMessages {
		if input, err = input.inResponsesForm(); err != nil {
			return nil, trace, err
		}
		route = RouteResponses
	}
	plan, err := planInputRoutes(input, route)
	return plan, trace, err
}

// routingTrace records why routing removed candidates. Requests route with a
// nil trace, which records nothing.
type routingTrace struct {
	removed   []RemovedCandidate
	truncated int
	ambiguous []string
	// reached marks the pairs that a request can call.
	reached map[pairChoice]bool
	// Credentials with one policy share the removal of the group's first one.
	groups map[pairGroup]RemovedCandidate
}

type pairGroup struct {
	provider   schemas.ModelProvider
	deployment string
	policy     *policy.Config
}

// maxRemovedCandidates bounds a simulation; Truncated counts the rest.
const maxRemovedCandidates = 1000

func (t *routingTrace) remove(entry RemovedCandidate) {
	if t.recording() {
		t.removed = append(t.removed, entry)
	} else {
		t.skip(1)
	}
}

// recording reports whether the trace still lists what routing removes.
func (t *routingTrace) recording() bool {
	return t != nil && len(t.removed) < maxRemovedCandidates
}

// skip counts candidates that routing removed without a record.
func (t *routingTrace) skip(count int) {
	if t != nil {
		t.truncated += count
	}
}

func (t *routingTrace) removeProvider(provider schemas.ModelProvider, reason string) {
	t.remove(RemovedCandidate{Reason: reason, Provider: provider})
}

// ruleOut records the deployments that the request's own content rules out.
func (t *routingTrace) ruleOut(removed []ruledOut) {
	if t == nil {
		return
	}
	for _, out := range removed {
		t.remove(RemovedCandidate{Reason: RemovedRequest, Provider: out.selection.provider, Deployment: out.selection.deployment.ID,
			Model: out.selection.deployment.ModelID, Message: PublicError(out.err).Message})
	}
}

// removeGroup records deployments that lack some of the request's tools.
func (t *routingTrace) removeGroup(group toolGroup, missing []string) {
	if t == nil {
		return
	}
	for _, selection := range group.selections {
		t.remove(RemovedCandidate{Reason: RemovedHostedTool, Provider: selection.provider, Deployment: selection.deployment.ID,
			Model: selection.deployment.ModelID, Tools: missing})
	}
}

// removePath records a deployment that the query's policy leaves out whatever credential calls it.
func (t *routingTrace) removePath(q routingQuery, path *policy.Path, by refusal) {
	if t == nil {
		return
	}
	removed := RemovedCandidate{Reason: RemovedLists, Provider: schemas.ModelProvider(path.Selection[policy.ProviderKind]),
		Deployment: path.Selection[policy.DeploymentKind], Model: path.Selection[policy.ModelKind]}
	if by != refusedByLists {
		removed.Reason, removed.Expression = RemovedFilter, q.policy.Routing.Query.Filters[by].Source
	}
	if origin, ok := q.refusedBy(path, by); ok {
		removed.Origin = &origin
	}
	t.remove(removed)
}

// removePair records a credential's removal. The other credentials of its
// group share the removal.
func (t *routingTrace) removePair(selection routingSelection, index int, group *policy.Config, entry RemovedCandidate) {
	if t == nil {
		return
	}
	entry.Provider, entry.Deployment, entry.Model, entry.Credential = selection.provider, selection.deployment.ID, selection.deployment.ModelID, &index
	if group != nil {
		if t.groups == nil {
			t.groups = make(map[pairGroup]RemovedCandidate)
		}
		t.groups[pairGroup{selection.provider, selection.deployment.ID, group}] = entry
	}
	t.remove(entry)
}

func (t *routingTrace) removeGrouped(selection routingSelection, index int, group *policy.Config) {
	if t != nil {
		t.removePair(selection, index, nil, t.groups[pairGroup{selection.provider, selection.deployment.ID, group}])
	}
}

// providerSkips names providers whose routes serve the requested model or
// group only where a request cannot use them: without a credential, or on
// another interface. A provider that any route serves is not named.
type providerSkips struct {
	trace   *routingTrace
	reasons map[schemas.ModelProvider]string
	kept    map[schemas.ModelProvider]bool
}

// add records a route that serves the model. A missing credential outranks
// another interface, since a credential would let a supported route serve.
func (p *providerSkips) add(provider schemas.ModelProvider, supported bool) {
	if p.trace == nil {
		return
	}
	if p.reasons == nil {
		p.reasons = make(map[schemas.ModelProvider]string)
	}
	if supported {
		p.reasons[provider] = RemovedNoCredential
	} else if p.reasons[provider] == "" {
		p.reasons[provider] = RemovedInterface
	}
}

func (p *providerSkips) served(provider schemas.ModelProvider) {
	if p.trace == nil {
		return
	}
	if p.kept == nil {
		p.kept = make(map[schemas.ModelProvider]bool)
	}
	p.kept[provider] = true
}

func (p *providerSkips) record() {
	providers := make([]schemas.ModelProvider, 0, len(p.reasons))
	for provider := range p.reasons {
		if !p.kept[provider] {
			providers = append(providers, provider)
		}
	}
	slices.Sort(providers)
	for _, provider := range providers {
		p.trace.removeProvider(provider, p.reasons[provider])
	}
}
