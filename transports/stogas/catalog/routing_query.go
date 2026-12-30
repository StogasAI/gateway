package catalog

import (
	"cmp"
	"iter"
	"maps"
	"slices"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

type routingSelection struct {
	deployment *Deployment
	provider   schemas.ModelProvider
	credential int
	// ours says that the credential is Stogas's own.
	ours bool
	// params are the request's parameters as the pair's policies leave them (requestParams.under), and nil before
	// the plan takes the pair.
	params *requestParams
}

// routingQuery is what a request selects deployments by: its interface, what its model field names,
// the variant that it asks for, the credentials that it can use and the policy that applies to it.
type routingQuery struct {
	now time.Time
	// state is the catalog state that the request reads.
	state     *snapshot
	route     Route
	selection policy.Selection
	variant   variant
	// throughResponses, which may be nil, reports a Chat Completions request that a deployment with
	// both interfaces serves through Responses, from its route on each (chatThroughResponses).
	throughResponses func(deployment string, chat, responses compiledRoute) bool
	// credentials holds the credentials of each provider, or is nil for a request that any serves.
	credentials map[string][]int
	policy      *policy.Config
	// versions names the resources of policy (RequestPolicy.Versions).
	versions *billing.PolicyVersions
	budget   *policy.CELBudget
	trace    *routingTrace
}

// refusal is what of a query's policy leaves a deployment out whatever credential calls it: its
// deployment lists, or, from 0, the filter at that place.
type refusal int

const (
	admitted       refusal = -1
	refusedByLists refusal = -2
)

// screen returns the function that says whether the query's policy leaves a path out whatever
// credential calls it. Filters run for each candidate, so only where the selection has several
// models does one that is false for a model, whatever deployment serves it, leave the model out
// here. It reads a model once the lists admit a deployment of it, so that the policy's work
// allowance pays for no other.
func (q routingQuery) screen() func(path *policy.Path) refusal {
	if q.policy == nil {
		return func(*policy.Path) refusal { return admitted }
	}
	routing, several := &q.policy.Routing, broad(q.selection)
	models := make(map[string]refusal)
	return func(path *policy.Path) refusal {
		if !routing.Admits(q.state.policyNames(), path) {
			return refusedByLists
		}
		if !several {
			return admitted
		}
		modelID := path.Selection[policy.ModelKind]
		by, screened := models[modelID]
		if !screened {
			by = refusal(routing.Query.Refuses(func() policy.Values {
				records := policy.Records{Selection: policy.Selection{policy.ModelKind: modelID}}
				return &resolvedPolicyValues{context: q.state.policyContext(q.now, q.budget, records), state: q.state}
			}))
			models[modelID] = by
		}
		return by
	}
}

// refusedBy locates the setting that leaves a path out.
func (q routingQuery) refusedBy(path *policy.Path, by refusal) (policy.Origin, bool) {
	if by == refusedByLists {
		return q.policy.NodesOrigin(q.state.policyNames(), path)
	}
	return q.policy.FilterOrigin(int(by))
}

// tiers returns the service tiers of the deployments that the query would reach in a reasoning
// mode, whatever tier it asks for.
func (q routingQuery) tiers(mode string) []string {
	screened := q.screen()
	reached := make(map[string]bool, len(tierOrder))
	for _, tier := range tierOrder {
		q.variant, q.trace = variant{tier: tier, mode: mode}, nil
		for path := range q.candidates() {
			if screened(&path) == admitted {
				reached[q.state.graph.Deployments[path.Selection[policy.DeploymentKind]].Upstream.ServiceTier] = true
			}
		}
	}
	return slices.DeleteFunc(slices.Clone(tierOrder), func(tier string) bool { return !reached[tier] })
}

// interfaceRefusal is the error for a request that neither a variant nor a policy explains. Chat
// Completions and Responses reach the same deployments, and Messages only those of its own
// interface, so a Messages request can select what only the other two serve.
func (q routingQuery) interfaceRefusal() error {
	refusal := ErrModelUnavailable
	if q.route == RouteMessages {
		q.route = RouteResponses
		if len(q.tiers(q.variant.mode)) > 0 {
			refusal.Message = "Your key can use the model only through Chat Completions and Responses, and not through Messages."
		}
	}
	return refusal
}

// routedOut names the policies whose lists and filters leave out deployments that the query
// would reach without them.
func (q routingQuery) routedOut() []billing.RefusedBy {
	q.trace = nil
	screened, value := q.screen(), RequestPolicy{Config: q.policy, Versions: q.versions}
	var refusals []billing.RefusedBy
	for path := range q.candidates() {
		if by := screened(&path); by != admitted {
			refusals = appendRefusal(refusals, value.refusedBy(q.refusedBy(&path, by)))
		}
	}
	return refusals
}

// selections returns the deployments that the query reaches (candidates) and that its policy does
// not leave out whatever credential calls them (screen), in the order of their IDs and then of
// their routes, since stable ties must not depend on Go map iteration or catalog serialization. It
// returns none when the variant, a credential, the interface or the policy leaves none, and the
// caller names which.
func (q routingQuery) selections() ([]routingSelection, error) {
	screened := q.screen()
	selections := make([]routingSelection, 0)
	for path := range q.candidates() {
		if by := screened(&path); by != admitted {
			q.trace.removePath(q, &path, by)
			continue
		}
		routeNode := q.state.graph.Routes[path.Selection[policy.RouteKind]]
		deployment, ok := q.state.deploymentFromCompiledAt(path.Selection[policy.DeploymentKind], routeNode, q.now)
		if !ok {
			continue
		}
		if len(selections) == maxSelections {
			return nil, invalidModel("More than %d deployments can serve this request. Name a model, a group, an author or a provider in the model field, or limit the models in a policy.", maxSelections)
		}
		selections = append(selections, routingSelection{deployment: &deployment, provider: schemas.ModelProvider(routeNode.ProviderID)})
	}
	if len(selections) == 0 {
		return nil, q.state.unservedSelection(q.selection, q.now)
	}
	slices.SortFunc(selections, func(a, b routingSelection) int {
		return cmp.Or(cmp.Compare(a.deployment.ID, b.deployment.ID), cmp.Compare(a.deployment.RouteID, b.deployment.RouteID))
	})
	return selections, nil
}

// candidates yields each deployment that the query's selection reaches on its interface at its
// variant, through the route that serves it, whatever the policy says. A named deployment keeps its
// own tier and reasoning mode unless the request sets one; other selections use the Standard tier,
// or the request's, which each route serves at the first of its servingTiers that it offers for the
// model. A deployment joins on one route (servedElsewhere).
//
// A trace names providers without a credential or the interface and, for a selection that names a
// model, group or deployment, providers that serve it only at another tier or reasoning mode. A
// selection without a name leaves out providers without the interface, since every provider would
// show.
func (q routingQuery) candidates() iter.Seq[policy.Path] {
	return func(yield func(policy.Path) bool) {
		s, sel, want, trace := q.state, q.selection, q.variant, q.trace
		pinned := sel[policy.DeploymentKind]
		named := !broad(sel) || sel[policy.GroupKind] != ""
		// The records above a deployment decide for every deployment of a model on a route.
		above := sel
		above[policy.DeploymentKind] = ""
		tiers, mode := servingTiers(cmp.Or(want.tier, TierStandard)), want.upstreamMode()
		skipped := providerSkips{trace: trace}
		// otherVariant holds the providers that serve the selection only at another variant, and
		// whether they serve it in the requested mode.
		otherVariant := map[schemas.ModelProvider]bool{}
		served := map[schemas.ModelProvider]bool{}
		var eligible []string
		for _, modelID := range s.models(sel) {
			for routeID, ids := range s.index.deployments[modelID] {
				routeNode := s.graph.Routes[routeID]
				path := s.path(ids[0], routeNode)
				if !above.Selects(&path) {
					continue
				}
				provider := schemas.ModelProvider(routeNode.ProviderID)
				supported := routeBridges(routeNode, q.route) || routeSupportsInterface(routeNode, q.route)
				credentialed := q.credentials == nil || len(q.credentials[routeNode.ProviderID]) > 0
				if trace == nil && (!supported || !credentialed) || trace != nil && !supported && !named {
					continue
				}
				// best is the position in tiers of the tier that the route runs the model at.
				best := len(tiers)
				eligible = eligible[:0]
				for _, id := range ids {
					compiled := s.graph.Deployments[id]
					if pinned != "" && id != pinned || !servesAt(compiled, routeNode, q.now) || q.servedElsewhere(routeNode, id, compiled) {
						continue
					}
					eligible = append(eligible, id)
					if rank := slices.Index(tiers, compiled.Upstream.ServiceTier); rank >= 0 && compiled.Upstream.ReasoningMode == mode {
						best = min(best, rank)
					}
				}
				for _, id := range eligible {
					compiled := s.graph.Deployments[id]
					inMode := compiled.Upstream.ReasoningMode == mode
					atTier := best < len(tiers) && tiers[best] == compiled.Upstream.ServiceTier
					if pinned != "" {
						inMode, atTier = want.mode == "" || inMode, want.tier == "" || slices.Contains(tiers, compiled.Upstream.ServiceTier)
					}
					if !inMode || !atTier {
						if supported && credentialed {
							otherVariant[provider] = otherVariant[provider] || inMode
						}
						continue
					}
					if !supported || !credentialed {
						skipped.add(provider, supported)
						break
					}
					served[provider] = true
					skipped.served(provider)
					path.Selection[policy.DeploymentKind] = id
					if !yield(path) {
						return
					}
				}
			}
		}
		skipped.record()
		if trace == nil || !named {
			return
		}
		for _, provider := range slices.Sorted(maps.Keys(otherVariant)) {
			if served[provider] {
				continue
			}
			if otherVariant[provider] {
				trace.removeProvider(provider, RemovedServiceTier)
			} else if want.mode != "" {
				trace.removeProvider(provider, RemovedReasoningMode)
			}
		}
	}
}

// Strict provider choices are eligibility filters. Ordering is applied after
// every candidate's credential policy has been intersected.
func filterProviderSelections(snap *snapshot, selections []routingSelection, preference RoutingPreference, trace *routingTrace) ([]routingSelection, error) {
	only, err := snap.resolveProviderPreferences(preference.Only)
	if err != nil {
		return nil, err
	}
	if _, err := snap.resolveProviderPreferences(preference.Order); err != nil {
		return nil, err
	}
	if len(only) == 0 {
		return selections, nil
	}
	kept := selections[:0]
	for _, selection := range selections {
		if slices.Contains(only, selection.provider) {
			kept = append(kept, selection)
		} else {
			trace.ruleOut([]ruledOut{{selection, APIError{Message: "The request's provider field does not list this provider"}}})
		}
	}
	if len(kept) == 0 {
		return nil, ErrProviderSelection
	}
	return kept, nil
}
