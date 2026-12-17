package catalog

import (
	"fmt"
	"maps"
	"slices"
	"sync/atomic"

	"github.com/maximhq/bifrost/core/schemas"
)

// withheld holds the providers that this gateway cannot call.
var withheld atomic.Pointer[[]schemas.ModelProvider]

// WithholdProviders states the providers that this gateway cannot call, such as one whose
// credential it was not given, and fails when the active catalog serves one. From then on
// InstallApproved refuses a catalog that serves one, so the gateway keeps a catalog that it
// serves in full and reports the one that it refused.
func WithholdProviders(providers ...schemas.ModelProvider) error {
	withheld.Store(&providers)
	return active.Load().servesWithheld()
}

// servesWithheld names the first deployment of the catalog that a withheld provider serves.
func (s *snapshot) servesWithheld() error {
	providers := withheld.Load()
	if providers == nil || len(*providers) == 0 {
		return nil
	}
	for _, id := range slices.Sorted(maps.Keys(s.graph.Deployments)) {
		for routeID := range s.graph.Deployments[id].Routes {
			if provider := schemas.ModelProvider(s.graph.Routes[routeID].ProviderID); slices.Contains(*providers, provider) {
				return fmt.Errorf("the catalog serves deployment %s with %s, which this gateway cannot call", id, provider)
			}
		}
	}
	return nil
}
