package catalog

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/location"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// snapshotFromCompiled validates a release's base state and each dated state, and indexes them
// for requests.
func snapshotFromCompiled(catalog compiledCatalog) (*snapshot, error) {
	places, err := location.Read(catalog.Locations)
	if err != nil {
		return nil, err
	}
	for id, company := range catalog.Companies {
		if country := company.HeadquarteredCountry; id == HostingUnknown || !places.Country(country) {
			return nil, fmt.Errorf("company %s is invalid or headquartered in %q, which is not a country of the catalog", id, country)
		}
	}
	checks := newValueChecks()
	base, err := stateFromGraph(catalog.Graph, places, catalog.Companies, checks)
	if err != nil {
		return nil, err
	}
	base.chains = catalog.Chains
	for id, deployment := range base.graph.Deployments {
		if !base.chains.hashed(id, deployment) {
			return nil, fmt.Errorf("deployment %s has an invalid chain hash on a route", id)
		}
	}
	if err := validateRetired(catalog.Retired, base); err != nil {
		return nil, err
	}
	if err := validateUnsupported(catalog.Unsupported, base); err != nil {
		return nil, err
	}
	before := base
	for index, entry := range catalog.Schedule {
		if entry.Start.IsZero() || (index > 0 && !entry.Start.After(catalog.Schedule[index-1].Start)) {
			return nil, fmt.Errorf("catalog schedule entry %d does not start after the entry before it", index)
		}
		state, err := before.datedState(entry.Graph, checks)
		if err != nil {
			return nil, fmt.Errorf("catalog state from %s: %w", entry.Start.Format(time.RFC3339), err)
		}
		state.chains = overlay(before.chains, entry.Chains)
		for id := range entry.Chains {
			if !state.chains.hashed(id, base.graph.Deployments[id]) {
				return nil, fmt.Errorf("deployment %s has an invalid chain hash on a route from %s", id, entry.Start.Format(time.RFC3339))
			}
		}
		base.schedule = append(base.schedule, datedState{start: entry.Start, state: state})
		before = state
	}
	base.index.retired = byNameKey(catalog.Retired)
	base.index.unsupported = byNameKey(catalog.Unsupported)
	base.index.ids[policy.BaseModelKind] = catalog.Models
	base.index.paths = catalog.Paths
	return base, nil
}

// states lists a base state and each dated state that follows it.
func (base *snapshot) states() []*snapshot {
	states := []*snapshot{base}
	for _, entry := range base.schedule {
		states = append(states, entry.state)
	}
	return states
}

// stateFromGraph validates the base catalog state and indexes it for requests.
func stateFromGraph(graph compiledGraph, places *location.Places, companies map[string]company, checks *valueChecks) (*snapshot, error) {
	groupOptions(graph.Providers)
	priceRoutes(graph.Deployments)
	if err := validateCompiledGraph(graph, checks); err != nil {
		return nil, err
	}
	if err := validateLocations(graph, places); err != nil {
		return nil, err
	}
	if err := validateCompanies(graph, companies); err != nil {
		return nil, err
	}
	modelSelectors := make(map[string]string)
	for modelID, model := range graph.Models {
		modelSelectors[modelID] = modelID
		for _, alias := range model.Aliases {
			modelSelectors[alias] = modelID
		}
	}
	nameRoutes(graph.Routes)
	state := &snapshot{graph: graph, modelSelectors: modelSelectors, index: newSelectorIndex(graph), policyResults: sync.OnceValue(policy.NewCatalogResults), searchedModels: searchedModels(graph), places: places, companies: companies}
	if err := validatePolicyVocabulary(state, graph, checks); err != nil {
		return nil, err
	}
	return state, nil
}

// datedState returns the state that a schedule entry makes of the state before it. The entry keeps
// every ID, alias and link, so the state shares the selectors of the one before, and the checks
// across nodes that it passed still hold; only the nodes that the entry changes, and the
// deployments that read them, need checking again.
func (before *snapshot) datedState(entry compiledGraph, checks *valueChecks) (*snapshot, error) {
	groupOptions(entry.Providers)
	priceRoutes(entry.Deployments)
	nameRoutes(entry.Routes)
	graph, err := scheduledGraph(before.graph, entry)
	if err != nil {
		return nil, err
	}
	if err := validateScheduledNodes(graph, entry, checks); err != nil {
		return nil, err
	}
	if err := validateLocations(entry, before.places); err != nil {
		return nil, err
	}
	if err := validateCompanies(entry, before.companies); err != nil {
		return nil, err
	}
	state := &snapshot{graph: graph, modelSelectors: before.modelSelectors, index: before.index, policyResults: sync.OnceValue(policy.NewCatalogResults), searchedModels: searchedModels(graph), places: before.places, companies: before.companies}
	if err := validatePolicyVocabulary(state, entry, checks); err != nil {
		return nil, err
	}
	return state, nil
}

// priceRoutes gives each route of each deployment the prices of every meter that the deployment
// bills there: its own, which hold on all its routes, and the call meters of the hosted tools
// that the route runs for it.
func priceRoutes(deployments map[string]*compiledDeployment) {
	for _, deployment := range deployments {
		for routeID, route := range deployment.Routes {
			route.Pricing = deployment.Pricing
			tools := Pricing{}
			for _, offer := range route.HostedTools {
				maps.Copy(tools, offer.Pricing)
			}
			if len(tools) > 0 {
				maps.Copy(tools, deployment.Pricing)
				route.Pricing = tools
			}
			deployment.Routes[routeID] = route
		}
	}
}

// nameRoutes gives each route its ID.
func nameRoutes(routes map[string]compiledRoute) {
	for routeID, route := range routes {
		route.ID = routeID
		routes[routeID] = route
	}
}

// scheduledGraph returns a graph with an entry's nodes in place of its own. An entry changes facts
// about nodes; it never adds one or changes an ID, alias or link.
func scheduledGraph(before, entry compiledGraph) (compiledGraph, error) {
	for id, author := range entry.Authors {
		if current, ok := before.Authors[id]; !ok || !slices.Equal(author.Aliases, current.Aliases) {
			return compiledGraph{}, fmt.Errorf("a dated state adds author %s or changes its names", id)
		}
	}
	for id, provider := range entry.Providers {
		if current, ok := before.Providers[id]; !ok || !slices.Equal(provider.Aliases, current.Aliases) ||
			!sameOptionNames(provider, current) {
			return compiledGraph{}, fmt.Errorf("a dated state adds provider %s or changes its names", id)
		}
	}
	for id, model := range entry.Models {
		current, ok := before.Models[id]
		if !ok || !slices.Equal(model.Aliases, current.Aliases) ||
			model.AuthorID != current.AuthorID || !slices.Equal(model.GroupIDs, current.GroupIDs) {
			return compiledGraph{}, fmt.Errorf("a dated state adds model %s or changes its names or links", id)
		}
	}
	for id, route := range entry.Routes {
		if current, ok := before.Routes[id]; !ok || route.ProviderID != current.ProviderID {
			return compiledGraph{}, fmt.Errorf("a dated state adds route %s or changes its provider", id)
		}
	}
	for id, deployment := range entry.Deployments {
		current, ok := before.Deployments[id]
		if !ok || deployment.ModelID != current.ModelID || !sameKeys(deployment.Routes, current.Routes) {
			return compiledGraph{}, fmt.Errorf("a dated state adds deployment %s or changes its links", id)
		}
	}
	return compiledGraph{
		Authors:     overlay(before.Authors, entry.Authors),
		Deployments: overlay(before.Deployments, entry.Deployments),
		Models:      overlay(before.Models, entry.Models),
		Providers:   overlay(before.Providers, entry.Providers),
		Routes:      overlay(before.Routes, entry.Routes),
	}, nil
}

// validateScheduledNodes checks a dated state's changed nodes and each deployment that reads a
// changed model or route.
func validateScheduledNodes(graph, entry compiledGraph, checks *valueChecks) error {
	for providerID, provider := range entry.Providers {
		if err := validateAccountOptions(providerID, provider); err != nil {
			return err
		}
	}
	for modelID, model := range entry.Models {
		if err := validateCompiledModel(modelID, model); err != nil {
			return err
		}
	}
	for routeID, route := range entry.Routes {
		if err := validateCompiledRoute(graph, routeID, route); err != nil {
			return err
		}
	}
	changed := entry.Deployments
	if len(entry.Providers)+len(entry.Models)+len(entry.Routes) > 0 {
		changed = make(map[string]*compiledDeployment)
		for deploymentID, deployment := range graph.Deployments {
			_, listed := entry.Deployments[deploymentID]
			_, modelChanged := entry.Models[deployment.ModelID]
			providerChanged := false
			for routeID := range deployment.Routes {
				_, ok := entry.Providers[graph.Routes[routeID].ProviderID]
				providerChanged = providerChanged || ok
			}
			if listed || modelChanged || providerChanged || hasAnyKey(deployment.Routes, entry.Routes) {
				changed[deploymentID] = deployment
			}
		}
	}
	for deploymentID, deployment := range changed {
		if err := validateCompiledDeployment(graph, checks, deploymentID, deployment); err != nil {
			return err
		}
	}
	return nil
}

func overlay[T any](base, entry map[string]T) map[string]T {
	if len(entry) == 0 {
		return base
	}
	merged := maps.Clone(base)
	maps.Copy(merged, entry)
	return merged
}

func hasAnyKey[A, B any](left map[string]A, right map[string]B) bool {
	for key := range left {
		if _, ok := right[key]; ok {
			return true
		}
	}
	return false
}

func sameKeys[A, B any](left map[string]A, right map[string]B) bool {
	if len(left) != len(right) {
		return false
	}
	for key := range left {
		if _, ok := right[key]; !ok {
			return false
		}
	}
	return true
}

// validateRetired checks that each name that retired has the day it retired, and that no request
// can reach it in the graph, where the model field matches IDs.
func validateRetired(retired map[string]string, base *snapshot) error {
	for key, date := range retired {
		if base.live(key) || !validDate(date) {
			return fmt.Errorf("retired %s is invalid", key)
		}
	}
	return nil
}

// validateUnsupported checks that no request can reach a name that Stogas does not serve in the
// graph, as validateRetired does for those that retired.
func validateUnsupported(unsupported map[string]bool, base *snapshot) error {
	for key := range unsupported {
		if base.live(key) {
			return fmt.Errorf("%s is in the graph, but Stogas does not serve it", key)
		}
	}
	return nil
}

// live says whether a record of the graph has the name of a recordKey.
func (base *snapshot) live(key string) bool {
	kind, name, _ := strings.Cut(key, ":")
	_, live := base.index.recordID(kind, name)
	return live
}
