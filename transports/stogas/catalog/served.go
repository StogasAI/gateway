package catalog

import (
	"slices"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
)

// ServedDeployments lists, by ID, the deployments that a key's credentials can serve at now: each
// one that a credential of its provider reaches by its kind, its target, its model access and its
// account options, which is the rule that every request's plan applies before a policy reads a pair
// (credentialReach). No policy takes part, because a policy decides for one request and its facts.
// It reads each credential's cached target and no secret, as a plan does, and it reports false
// without a catalog.
func ServedDeployments(input *RequestInput, now time.Time) ([]string, bool) {
	state := stateAt(now)
	if state == nil {
		return nil, false
	}
	input.now, input.state = now, state
	pools := make(map[string]*credentialPool)
	served := []string{}
	for _, routes := range state.index.deployments {
		for routeID, ids := range routes {
			route := state.graph.Routes[routeID]
			provider := schemas.ModelProvider(route.ProviderID)
			pool := pools[route.ProviderID]
			if pool == nil {
				pool = input.pool(provider, nil)
				pools[route.ProviderID] = pool
			}
			if len(pool.all) == 0 {
				continue
			}
			for _, id := range ids {
				if deployment, ok := state.deploymentFromCompiledAt(id, route, now); ok && input.serves(pool, provider, deployment) {
					served = append(served, id)
				}
			}
		}
	}
	// A deployment that two routes serve is listed once.
	slices.Sort(served)
	return slices.Compact(served), true
}

// serves reports whether a credential of the pool can serve the deployment. The first credentials
// of each class decide for the others of the class, and a provider whose accounts hold deployments
// of their own names the only credentials to ask, so a key with thousands of credentials costs no
// more for each deployment than a plan does.
func (input *RequestInput) serves(pool *credentialPool, provider schemas.ModelProvider, deployment Deployment) bool {
	places := pool.first
	if input.CredentialHolders != nil {
		if holders, only := input.CredentialHolders(provider, deployment); only {
			places, _ = pool.holding(holders, deployment)
		}
	}
	for _, place := range places {
		if input.credentialReach(provider, pool.indexes[place], pool.kinds[place], deployment).removed == "" {
			return true
		}
	}
	return false
}
