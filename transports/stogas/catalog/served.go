package catalog

import (
	"cmp"
	"iter"
	"slices"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
)

// deploymentsOf goes through what the routes of the providers that wanted names serve at now: each
// deployment, once for each of its routes, with the route's provider.
func (s *snapshot) deploymentsOf(wanted func(schemas.ModelProvider) bool, now time.Time) iter.Seq2[schemas.ModelProvider, Deployment] {
	return func(yield func(schemas.ModelProvider, Deployment) bool) {
		for _, routes := range s.index.deployments {
			for routeID, ids := range routes {
				route := s.graph.Routes[routeID]
				provider := schemas.ModelProvider(route.ProviderID)
				if !wanted(provider) {
					continue
				}
				for _, id := range ids {
					if deployment, ok := s.deploymentFromCompiledAt(id, route, now); ok && !yield(provider, deployment) {
						return
					}
				}
			}
		}
	}
}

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
	pools := make(map[schemas.ModelProvider]*credentialPool)
	assigned := func(provider schemas.ModelProvider) bool {
		if pools[provider] == nil {
			pools[provider] = input.pool(provider, nil)
		}
		return len(pools[provider].all) > 0
	}
	served := []string{}
	for provider, deployment := range state.deploymentsOf(assigned, now) {
		if input.serves(pools[provider], provider, deployment) {
			served = append(served, deployment.ID)
		}
	}
	// A deployment that two routes serve is listed once.
	slices.Sort(served)
	return slices.Compact(served), true
}

// CredentialDeployment is a deployment that Stogas serves with a customer's credential, with what
// keeps one credential from it.
type CredentialDeployment struct {
	Deployment
	// Removed names the step that keeps the credential from the deployment, or "", and MissingOptions
	// lists the account options, by ID, of which the deployment requires one that the credential lacks.
	Removed        string
	MissingOptions []string
}

// CredentialDeployments lists, by ID, each deployment of a provider that Stogas serves with a
// customer's credential at now, and whether the input's first credential reaches it, by the rule of
// ServedDeployments. It reports false without a catalog.
func CredentialDeployments(input *RequestInput, provider schemas.ModelProvider, now time.Time) ([]CredentialDeployment, bool) {
	state := stateAt(now)
	if state == nil {
		return nil, false
	}
	input.now, input.state = now, state
	listed := []CredentialDeployment{}
	own := func(owner schemas.ModelProvider) bool { return owner == provider }
	for _, deployment := range state.deploymentsOf(own, now) {
		if deployment.ServesWith(true) {
			reach := input.credentialReach(provider, 0, CredentialStored, deployment)
			listed = append(listed, CredentialDeployment{deployment, reach.removed, reach.missing})
		}
	}
	// Of two routes that serve a deployment, one that the credential reaches comes first and counts.
	slices.SortFunc(listed, func(a, b CredentialDeployment) int {
		return cmp.Or(cmp.Compare(a.ID, b.ID), cmp.Compare(a.Removed, b.Removed))
	})
	return slices.CompactFunc(listed, func(a, b CredentialDeployment) bool { return a.ID == b.ID }), true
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
