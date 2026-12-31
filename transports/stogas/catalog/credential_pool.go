package catalog

import (
	"slices"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// maxPairs is how many pairs a request can call.
const maxPairs = 1 + policy.MaxFallbacks

// credentialPool holds what a plan reads once about a provider's credentials, of which a key can
// assign thousands. A credential's place is its position in the order that the request tries them.
type credentialPool struct {
	// indexes gives the credential at each place, classes its class, and kinds its kind.
	indexes, classes []int
	kinds            []string
	// byok counts the customer's own credentials.
	byok int
	// all lists every place, and first only those that a deployment can use (firstOfClass).
	all, first []int
	// places gives the place of each credential by its index, or -1. Only holding reads it.
	places []int
}

// pool reads a provider's credentials. A balanced list draws its order once for each request.
func (input *RequestInput) pool(provider schemas.ModelProvider, seed func() uint64) *credentialPool {
	pool := &credentialPool{indexes: input.credentials(provider)}
	if input.OrderCredentials != nil {
		pool.indexes = input.OrderCredentials(provider, pool.indexes, seed)
	}
	pool.all, pool.classes, pool.kinds = make([]int, len(pool.indexes)), make([]int, len(pool.indexes)), make([]string, len(pool.indexes))
	for place, index := range pool.indexes {
		pool.all[place], pool.classes[place], pool.kinds[place] = place, place, CredentialStored
		if input.CredentialClass != nil {
			pool.classes[place] = input.CredentialClass(provider, index)
		}
		if input.CredentialKind != nil {
			pool.kinds[place] = input.CredentialKind(provider, index)
		}
		if pool.kinds[place] != CredentialManaged {
			pool.byok++
		}
	}
	pool.first = firstOfClass(pool.all, func(place int) int { return pool.classes[place] })
	return pool
}

// firstOfClass keeps the first credentials of each class. Routing treats those of a class alike, so
// once the first ones fill a deployment's pairs or cannot serve it, the rest add none.
func firstOfClass[Credential any, Class comparable](credentials []Credential, class func(Credential) Class) []Credential {
	if len(credentials) <= maxPairs {
		return credentials
	}
	var first []Credential
	kept := make(map[Class]int)
	for _, credential := range credentials {
		if class := class(credential); kept[class] < maxPairs {
			kept[class]++
			first = append(first, credential)
		}
	}
	return first
}

// holding lists the places that a deployment can use among the credentials that hold it, and
// reports whether another, of a kind that Stogas serves it with, does not hold it.
func (p *credentialPool) holding(holders []billing.CredentialHolder, deployment Deployment) (places []int, others bool) {
	if p.places == nil {
		p.places = slices.Repeat([]int{-1}, slices.Max(p.indexes)+1)
		for place, index := range p.indexes {
			p.places[index] = place
		}
	}
	served := 0
	if deployment.ServesWith(true) {
		served += p.byok
	}
	if deployment.ServesWith(false) {
		served += len(p.all) - p.byok
	}
	type placed struct{ place, class, target int }
	held := make([]placed, 0, len(holders))
	for _, holder := range holders {
		if holder.Index >= len(p.places) || p.places[holder.Index] < 0 {
			continue
		}
		if place := p.places[holder.Index]; deployment.ServesWith(p.kinds[place] != CredentialManaged) {
			held = append(held, placed{place, p.classes[place], holder.Target})
		}
	}
	slices.SortFunc(held, func(a, b placed) int { return a.place - b.place })
	for _, credential := range firstOfClass(held, func(credential placed) [2]int { return [2]int{credential.class, credential.target} }) {
		places = append(places, credential.place)
	}
	return places, len(held) < served
}

// What keeps a credential from a deployment before any policy reads the pair.
const (
	// Stogas does not serve the deployment with the credential's kind: a customer's own, or
	// Stogas's account.
	RemovedCredentialKind = "credential_kind"
	// The credential's provider account has no matching deployment.
	RemovedCredentialTarget = "credential_target"
	// The credential's owner says that its provider account cannot call the deployment.
	RemovedModelAccess = "model_access"
	// The credential does not hold an account option that the deployment requires.
	RemovedAccountOption = "account_option"
)

// credentialReach is what a credential can do for a deployment before any policy reads the pair.
type credentialReach struct {
	// removed names the step that keeps the credential from the deployment, or "".
	removed string
	// missing and missingNames list the account options of which the credential holds none.
	missing, missingNames []string
	// storage is the place where the credential's target keeps data at rest, when it states one,
	// and options are the account options that apply to the pair.
	storage string
	options []string
}

// credentialReach decides whether a credential can serve a deployment at all: Stogas serves the
// deployment with a credential of its kind, the credential's target and model access reach it, and
// the credential holds one of the account options that it requires. Every request's plan and the list of what a
// key serves (ServedDeployments) share this rule.
func (input *RequestInput) credentialReach(provider schemas.ModelProvider, index int, kind string, deployment Deployment) credentialReach {
	if !deployment.ServesWith(kind != CredentialManaged) {
		return credentialReach{removed: RemovedCredentialKind}
	}
	reach := credentialReach{}
	reach.storage, reach.removed = input.credentialTarget(provider, index, deployment)
	if reach.removed != "" || input.CredentialOptions == nil {
		return reach
	}
	reach.options = deployment.AppliedOptions(input.CredentialOptions(provider, index, deployment))
	if ids, names := deployment.missingOptions(reach.options); len(ids) > 0 {
		return credentialReach{removed: RemovedAccountOption, missing: ids, missingNames: names}
	}
	return reach
}

// credentialTarget reports what keeps a credential's account from a deployment, or "" when it
// offers it: its target does not reach it, or its model access leaves it out. It also gives the
// place where the target keeps data at rest, when the target states one.
func (input *RequestInput) credentialTarget(provider schemas.ModelProvider, index int, deployment Deployment) (storage, removed string) {
	if input.CredentialTarget != nil {
		var serves bool
		if storage, serves = input.CredentialTarget(provider, index, deployment); !serves {
			return "", RemovedCredentialTarget
		}
	}
	if input.CredentialAccess == nil {
		return storage, ""
	}
	access := input.CredentialAccess(provider, index)
	if access == nil {
		return storage, ""
	}
	path := deployment.path()
	// Only a plan or a list of served deployments asks, and both set the state.
	if state := input.state; state == nil || !access.Admits(state.policyNames(), &path) {
		return "", RemovedModelAccess
	}
	return storage, ""
}

// credentials lists the available credentials of a provider in preference order.
func (input *RequestInput) credentials(provider schemas.ModelProvider) []int {
	if input.AvailableCredentials == nil {
		return []int{0}
	}
	return input.AvailableCredentials[string(provider)]
}

// reaches reports whether the account of an available credential offers a deployment.
func (input *RequestInput) reaches(selection routingSelection) bool {
	return slices.ContainsFunc(input.credentials(selection.provider), func(index int) bool {
		_, removed := input.credentialTarget(selection.provider, index, *selection.deployment)
		return removed == ""
	})
}

// customerCalls reports whether one of the request's credentials of a provider is a customer's own.
func (input *RequestInput) customerCalls(provider schemas.ModelProvider) bool {
	return slices.ContainsFunc(input.credentials(provider), func(index int) bool {
		return input.CredentialKind == nil || input.CredentialKind(provider, index) != CredentialManaged
	})
}
