package catalog

import (
	"fmt"
	"sort"
	"strings"

	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// candidateFacts are what policies read about a pair besides its deployment: its credential's kind
// and account options, and the place where the credential's target keeps data.
type candidateFacts struct{ kind, options, storage string }

// key returns the facts as one string, which is the kind alone for most credentials.
func (f candidateFacts) key() string {
	if f.options == "" && f.storage == "" {
		return f.kind
	}
	return f.kind + "\x00" + f.options + "\x00" + f.storage
}

// factsCandidate is a deployment under one set of these facts, with the values that policies read.
type factsCandidate struct {
	request ResolvedRequest
	values  *resolvedPolicyValues
	// retained counts its candidates. A sort ranks credentials only by these facts, so those that
	// share them are tried in assignment order, and later ones cannot fit within the request's
	// pairs once they are full.
	retained int
}

type routingCandidates struct {
	filtered []*ResolvedRequest
	values   map[*ResolvedRequest]*resolvedPolicyValues
	trace    *routingTrace
	// state is the catalog state that the request reads.
	state *snapshot
	// seed is RequestInput.OrderSeed, which random() follows.
	seed func() uint64
}

func (r *routingCandidates) add(candidate *ResolvedRequest, values *resolvedPolicyValues) {
	if r.values == nil {
		r.values = make(map[*ResolvedRequest]*resolvedPolicyValues)
	}
	r.filtered = append(r.filtered, candidate)
	r.values[candidate] = values
}

// policyFilterFailure returns the index of the first routing filter that
// removes a candidate, or -1, and whether that filter read only stated facts.
func policyFilterFailure(value RequestPolicy, values *resolvedPolicyValues, pair *PlannedPair) (int, bool, error) {
	if value.Config == nil || value.Config.Routing.Query == nil {
		return -1, true, nil
	}
	index, known, err := value.Config.Routing.Query.FirstFailure(values)
	if err != nil {
		return index, known, policyEvaluationError(err, value, pair)
	}
	return index, known, nil
}

// finish returns the candidates in routing order, grouped by deployment and
// provider, and whether each group ties the one before it. Only policies and
// the request order candidates: the required sort criteria, then the request's
// provider order, then the deployments at the request's preferred tier, then
// the default criteria. Only the organization, folder, key and
// request policies set criteria, never in a conditional rule, so every
// candidate carries the same ones. Tied candidates keep their input order,
// which keeps each deployment's credential order.
func (r *routingCandidates) finish(preference RoutingPreference) ([][]*ResolvedRequest, []bool, error) {
	filtered, values := r.filtered, r.values
	var query *policy.Query
	required := 0
	if config := filtered[0].policy.Config; config != nil {
		query, required = config.Routing.Query, config.RequiredSorts()
	}
	if len(preference.Order) > 0 {
		providers, err := r.state.resolveProviderPreferences(preference.Order)
		if err != nil {
			return nil, nil, err
		}
		ids := make([]string, len(providers))
		for i, provider := range providers {
			ids[i] = string(provider)
		}
		query = query.WithSort(required, policy.ProviderOrder(ids))
		required++
	}
	if preference.Tier != "" {
		preferred := make(map[string]bool)
		for _, candidate := range filtered {
			if candidate.Deployment.Upstream.ServiceTier == preference.Tier {
				preferred[candidate.Deployment.ID] = true
			}
		}
		if len(preferred) > 0 {
			query = query.WithSort(required, policy.DeploymentsFirst(preferred))
		}
	}
	candidates := make([]policy.Values, len(filtered))
	for i, candidate := range filtered {
		candidates[i] = values[candidate]
	}
	indexes, ties, err := query.Sort(candidates, r.seed)
	if err != nil {
		return nil, nil, policyEvaluationError(err, filtered[0].policy, nil)
	}
	groups := make([][]*ResolvedRequest, 0, len(filtered))
	groupTies := make([]bool, 0, len(filtered))
	for i, index := range indexes {
		candidate := filtered[index]
		// Candidates of one deployment differ in their credentials. The credential list orders
		// those that the sort leaves equal, and never those that it ranks.
		if last := len(groups) - 1; last >= 0 && ties[i] && groups[last][0].Deployment.ID == candidate.Deployment.ID && groups[last][0].Provider == candidate.Provider {
			groups[last] = append(groups[last], candidate)
			continue
		}
		groups = append(groups, []*ResolvedRequest{candidate})
		groupTies = append(groupTies, ties[i])
	}
	return groups, groupTies, nil
}

// ambiguousError names what tied groups differ in: their models when they
// span several, otherwise their deployments. It names the first few in ID
// order and counts the rest, and returns every ID for a simulation.
func ambiguousError(groups [][]*ResolvedRequest) (APIError, []string) {
	models, deployments := map[string]bool{}, map[string]bool{}
	for _, group := range groups {
		models[group[0].Deployment.ModelID] = true
		deployments[group[0].Deployment.ID] = true
	}
	base, set := ErrDeploymentAmbiguous, deployments
	if len(models) > 1 {
		base, set = ErrModelAmbiguous, models
	}
	ids := make([]string, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	base.Message = fmt.Sprintf(base.Message, namedIDs(ids))
	return base, ids
}

// maxNamedIDs bounds the IDs that an error names, so a request cannot list the catalog through
// it.
const maxNamedIDs = 3

// namedIDs names the first of the sorted ids and counts the rest.
func namedIDs(ids []string) string {
	named := strings.Join(ids[:min(len(ids), maxNamedIDs)], ", ")
	if more := len(ids) - maxNamedIDs; more > 0 {
		named += fmt.Sprintf(" and %d more", more)
	}
	return named
}
