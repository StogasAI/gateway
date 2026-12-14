package catalog

import (
	"cmp"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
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
	// An allow or deny list of routing excludes the deployment's author, model,
	// deployment, route or provider.
	RemovedLists = "lists"
	// Stogas does not serve the deployment with the credential's kind: a customer's own, or
	// Stogas's account.
	RemovedCredentialKind = "credential_kind"
	// The credential's provider account has no matching deployment.
	RemovedCredentialTarget = "credential_target"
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
	// A request calls at most 1 + policy.MaxFallbacks credentials of a deployment.
	RemovedPairLimit = "pair_limit"
	// The request did not send an encryption key that the pair needs. Labels
	// names the keys.
	RemovedEncryptionKey = "encryption_key"
	// The deployment's route does not run every hosted tool that the request lists. Tools names
	// the missing ones.
	RemovedHostedTool = "hosted_tool"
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
	Labels     []string
	Tools      []string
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

// RoutingSimulation shows how routing treats a request that names only a
// model, a service tier, a reasoning mode and its tools. A request calls up to
// 1 + Fallbacks of the reached pairs. FallbackOrder says which: "" or failure
// for the next in routing order after a failure of the account and the next of
// another deployment after any other failure, credentials for always the
// former, and deployments for always the latter.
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

// SimulateRouting runs request routing up to its pair plan. It prepares no
// credential, opens no encrypted content and calls no provider. Tools are the
// types of a Responses request's tools, and toolChoice its tool_choice, which
// routing reads for the hosted tools that the request lists and lets the model
// call.
func SimulateRouting(input RequestInput, route Route, model, tier, mode string, tools []string, toolChoice json.RawMessage) *RoutingSimulation {
	activationMu.RLock()
	defer activationMu.RUnlock()
	plan, trace, err := simulatedPlan(input, route, model, tier, mode, tools, toolChoice, time.Now().UTC())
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
		if config := choice.candidate.policy; config != nil {
			pair.Retries = config.Routing.Retries
			if pair.Reached {
				pair.ReplacedDefaults = config.ReplacedDefaults()
			}
		}
		result.Pairs = append(result.Pairs, pair)
	}
	if config := plan.choices[0].candidate.policy; config != nil {
		if origin, ok := config.FallbacksOrigin(); ok {
			result.FallbacksOrigin = &origin
		}
		if origin, ok := config.FallbackOrderOrigin(); ok {
			result.FallbackOrderOrigin = &origin
		}
	}
	return result
}

// simulatedPlan plans, at now, a request that names only a model, a service tier, a reasoning mode
// and its tools, and returns the trace of what routing removed. The caller holds activationMu for
// reading.
func simulatedPlan(input RequestInput, route Route, model, tier, mode string, tools []string, toolChoice json.RawMessage, now time.Time) (*requestPlan, *routingTrace, error) {
	// A Messages request plans in its Responses form.
	if route == RouteMessages {
		input.messages, route = true, RouteResponses
	}
	trace := &routingTrace{}
	input.now, input.trace = now, trace
	if input.policyBudget == nil {
		input.policyBudget = policy.NewCELBudget()
	}
	fields := map[string]json.RawMessage{}
	if model != "" {
		fields["model"], _ = json.Marshal(model)
	}
	if tier != "" {
		fields["service_tier"], _ = json.Marshal(tier)
	}
	if mode != "" {
		fields["reasoning"], _ = json.Marshal(map[string]string{"mode": mode})
	}
	if len(tools) > 0 || len(toolChoice) > 0 {
		declared := make([]map[string]string, len(tools))
		for i, tool := range tools {
			declared[i] = map[string]string{"type": tool}
		}
		body := map[string]json.RawMessage{"tool_choice": toolChoice}
		body["tools"], _ = json.Marshal(declared)
		if len(toolChoice) == 0 {
			delete(body, "tool_choice")
		}
		// The types name no tool or server, so the simulated request lists no client tool or MCP
		// server for policies, as it sends no system message and no text.
		// Routing reads the tools that only OpenAI's own API takes from the body's field.
		fields["tools"] = body["tools"]
		tools := readRequestTools(route, body)
		tools.facts = &requestFacts{clientTools: []string{}, mcpServers: []string{}, mcpTools: []string{}, mcpUnattended: []string{},
			systemMessages: func() bool { return false }, estimatedTextTokens: func() int { return 0 }}
		input.tools = &tools
	}
	plan, err := planRoutes(input, route, fields)
	return plan, trace, err
}

// ReachableDeployments lists, sorted, the deployments that a request through each route reaches
// when it names one of them and holds nothing else, as SimulateRouting sends it: those that keep a
// pair once the key's credentials, their kinds, targets and account options, and its policies'
// lists, rules, filters and deny periods have run. The requests are the caller's own, so the
// access lists of each credential's policies apply to the input's client, connection and
// authentication. A request that holds more, such as tools or files, can still leave a listed one
// out. One catalog state at one instant answers every route. The simulated requests share the
// expression work of one request, so a listing holds the activation lock no longer than a request
// can, whatever the key's policies cost; a key whose policies cost more has no listing.
// Labels lists, sorted, the registered customer keys that input.CheckRoots lacks and that a
// deployment left out needs, so that sending them would reach it.
func ReachableDeployments(input RequestInput, routes []Route) (reached map[Route][]string, labels []string, err error) {
	activationMu.RLock()
	defer activationMu.RUnlock()
	now := time.Now().UTC()
	snap := stateAt(now)
	if snap == nil {
		return nil, nil, ErrCatalogUnavailable
	}
	input.callerRequests = true
	var ids []string
	listed := map[string]bool{}
	for _, routeNode := range snap.graph.Routes {
		// A provider without a credential of the key has no pair to plan, which is most of
		// the catalog for most keys.
		if input.AvailableCredentials != nil && len(input.AvailableCredentials[routeNode.ProviderID]) == 0 {
			continue
		}
		for _, id := range routeNode.DeploymentIDs {
			if !listed[id] && deploymentAvailableAt(snap.graph.Deployments[id], now) {
				listed[id] = true
				ids = append(ids, id)
			}
		}
	}
	slices.Sort(ids)
	reached = make(map[Route][]string, len(routes))
	input.policyBudget = policy.NewCELBudget()
	for _, route := range routes {
		list := []string{}
		for _, id := range ids {
			input.policyBudget = input.policyBudget.Next()
			_, _, err := simulatedPlan(input, route, id, "", "", nil, nil, now)
			// Routing names the keys only when every pair that remains lacks one.
			var missing *customerkey.MissingError
			switch {
			case err == nil:
				list = append(list, id)
			case errors.As(err, &missing):
				labels = append(labels, missing.Labels...)
			case input.policyBudget.Spent():
				// Without work left, no later deployment could list either.
				return nil, nil, APIError{StatusCode: 400, Type: ErrorTypeInvalidRequest, Code: "policy_work_limit_exceeded",
					Message: "The policies of this key exceeded the expression work limit of one listing. Reduce the cost of their conditions, filters and sort expressions."}
			}
		}
		reached[route] = list
	}
	slices.Sort(labels)
	return reached, slices.Compact(labels), nil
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
	if t == nil {
		return
	}
	if len(t.removed) == maxRemovedCandidates {
		t.truncated++
		return
	}
	t.removed = append(t.removed, entry)
}

func (t *routingTrace) removeProvider(provider schemas.ModelProvider, reason string) {
	t.remove(RemovedCandidate{Reason: reason, Provider: provider})
}

func (t *routingTrace) removeSelection(selection routingSelection, reason string, origin *policy.Origin) {
	t.remove(RemovedCandidate{Reason: reason, Provider: selection.provider, Deployment: selection.deployment.ID, Model: selection.deployment.ModelID, Origin: origin})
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

func listsOrigin(config *policy.Config, deployment Deployment) *policy.Origin {
	ids := candidatePolicyIDs(&ResolvedRequest{Deployment: deployment})
	if origin, ok := config.ListsOrigin(policyNames(deployment), ids.author, ids.model, ids.deployment, ids.route, ids.provider); ok {
		return &origin
	}
	return nil
}
