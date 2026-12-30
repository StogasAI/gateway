package policy

import (
	"cmp"
	"time"
	_ "time/tzdata"

	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
)

// Nodes limit what a request can use, by the lists of each policy,
// which must all admit a deployment. Retries repeat a call to the same
// deployment and credential. Fallbacks move to another pair, so a request
// calls at most three pairs; what failed decides which pair follows, and
// FallbackAfterSeconds counts a stream that starts too late as a failure.
// Query sorts candidates, and Affinity says which value its random() and
// balanced credential lists draw from. Sorting never adds a deployment that
// lists, filters or credentials exclude.
type Routing struct {
	Nodes     []*NodeLists `json:"nodes,omitempty"`
	Fallbacks int          `json:"fallbacks"`
	Query     *Query       `json:"query"`
	Retries   int          `json:"retries"`
	// FallbackAfterSeconds is nil where no policy sets it, which waits as long as the timeouts allow.
	FallbackAfterSeconds *int `json:"fallbackAfterSeconds,omitempty"`
	// Affinity is "" where no policy sets it, which draws as AffinityConversation does.
	Affinity string `json:"affinity,omitempty"`
	// FallbackOrder is "" where no policy sets it, which orders as FallbackOrderFailure does.
	FallbackOrder string `json:"fallbackOrder,omitempty"`
	// MissingEncryptionKeys is "" where no policy sets it, which leaves a pair out as
	// MissingEncryptionKeysSkip does.
	MissingEncryptionKeys string `json:"missingEncryptionKeys,omitempty"`
	// DropParameters is nil where no policy sets it, which lets a deployment leave out any parameter that it lacks.
	DropParameters *DropParameters `json:"dropParameters,omitempty"`
}

// Routing affinities. A conversation draws from its session ID, else its prompt cache key,
// so its requests keep to one deployment and account, where the provider keeps their prompt
// cache. None draws from each request's own ID, so every request spreads by weight.
const (
	AffinityConversation = "conversation"
	AffinityNone         = "none"
)

// Conversation reports whether the requests of one conversation share their draw.
func (r *Routing) Conversation() bool { return r.Affinity != AffinityNone }

// Fallback orders: which pair a fallback calls after a pair fails. The routing order ranks the
// pairs either way, and an order only decides which of them wait: the other pairs of the failed
// pair's deployment, route, provider, model or author wait until no pair of another one is left,
// and then follow in routing order.
const (
	// FallbackOrderFailure lets what failed decide: after a failure of the provider account the
	// next pair in routing order follows, and after any other failure the deployment's other
	// pairs wait.
	FallbackOrderFailure = "failure"
	// FallbackOrderCredentials always calls the next pair in routing order, which is the
	// deployment's next credential where the sort leaves a deployment's credentials together.
	FallbackOrderCredentials = "credentials"
	// The other orders always make the pairs of the failed pair's deployment, route, provider,
	// model or author wait. A model's groups are no such level: a model belongs to several, and
	// every candidate of a request for a group shares it.
	FallbackOrderDeployments = "deployments"
	FallbackOrderRoutes      = "routes"
	FallbackOrderProviders   = "providers"
	FallbackOrderModels      = "models"
	FallbackOrderAuthors     = "authors"
)

var fallbackOrders = []string{FallbackOrderFailure, FallbackOrderCredentials, FallbackOrderDeployments,
	FallbackOrderRoutes, FallbackOrderProviders, FallbackOrderModels, FallbackOrderAuthors}

// What a request does about a pair that needs an encryption key that the request did not send.
const (
	// MissingEncryptionKeysSkip leaves the pair out before it takes a fallback slot, as an
	// unmatched filter does, so the request's other pairs serve it.
	MissingEncryptionKeysSkip = "skip"
	// MissingEncryptionKeysRefuse refuses the request with encryption_key_required before any
	// provider call, so a client that forgot a key learns it instead of moving to another
	// credential.
	MissingEncryptionKeysRefuse = "refuse"
)

// FallbackAfter is how long a stream's model may take to start before the request's next pair is
// called, or zero where no policy limits it.
func (r *Routing) FallbackAfter() time.Duration {
	if r.FallbackAfterSeconds == nil {
		return 0
	}
	return time.Duration(*r.FallbackAfterSeconds) * time.Second
}

// RefusesMissingKeys reports whether a pair that lacks a key refuses the request.
func (r *Routing) RefusesMissingKeys() bool {
	return r.MissingEncryptionKeys == MissingEncryptionKeysRefuse
}

func (r *Routing) validate() error {
	for _, lists := range r.Nodes {
		if err := lists.validate(); err != nil {
			return setting.Within("nodes", err)
		}
	}
	return cmp.Or(
		setting.Range("retries", &r.Retries, 0, MaxRetries),
		setting.Range("fallbacks", &r.Fallbacks, 0, MaxFallbacks),
		setting.Range("fallbackAfterSeconds", r.FallbackAfterSeconds, 1, maxWaitSeconds),
		setting.Choice("affinity", r.Affinity, AffinityConversation, AffinityNone),
		setting.Choice("fallbackOrder", r.FallbackOrder, fallbackOrders...),
		setting.Choice("missingEncryptionKeys", r.MissingEncryptionKeys, MissingEncryptionKeysSkip, MissingEncryptionKeysRefuse),
	)
}

// Admits reports whether the lists of every policy leave a path, reading each name as names reads
// it. A name that the catalog in effect does not list selects nothing.
func (r *Routing) Admits(names *Names, path *Path) bool {
	for _, lists := range r.Nodes {
		if !lists.Admits(names, path) {
			return false
		}
	}
	return true
}
