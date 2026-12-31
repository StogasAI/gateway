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
	schedule := catalog.Schedule
	if err := base.validateSchedule(schedule, checks); err != nil {
		return nil, err
	}
	for index, entry := range schedule {
		base.schedule = append(base.schedule, datedState{start: entry.Start, state: sync.OnceValue(func() *snapshot {
			return base.after(schedule[:index+1])
		})})
	}
	base.index.retired = byNameKey(catalog.Retired)
	base.index.unsupported = byNameKey(catalog.Unsupported)
	base.index.ids[policy.BaseModelKind] = catalog.Models
	base.index.paths = catalog.Paths
	return base, nil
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

// validateSchedule checks the dated states of a release, each against the state before it. An entry keeps every ID,
// alias and link, so the checks across nodes that the base state passed still hold; only the nodes that the entry
// changes, and the deployments that read them, need checking again.
func (base *snapshot) validateSchedule(schedule []scheduleEntry, checks *valueChecks) error {
	state := base.copied()
	for index, entry := range schedule {
		if entry.Start.IsZero() || (index > 0 && !entry.Start.After(schedule[index-1].Start)) {
			return fmt.Errorf("catalog schedule entry %d does not start after the entry before it", index)
		}
		if err := state.change(entry, checks); err != nil {
			return fmt.Errorf("catalog state from %s: %w", entry.Start.Format(time.RFC3339), err)
		}
	}
	return nil
}

// change makes a state the one that follows it, after checking what the entry changes.
func (s *snapshot) change(entry scheduleEntry, checks *valueChecks) error {
	groupOptions(entry.Graph.Providers)
	priceRoutes(entry.Graph.Deployments)
	nameRoutes(entry.Graph.Routes)
	if err := keepsLinks(s.graph, entry.Graph); err != nil {
		return err
	}
	s.apply(entry)
	if err := s.validateChanged(entry.Graph, checks); err != nil {
		return err
	}
	if err := validateLocations(entry.Graph, s.places); err != nil {
		return err
	}
	if err := validateCompanies(entry.Graph, s.companies); err != nil {
		return err
	}
	for id := range entry.Chains {
		if !s.chains.hashed(id, s.graph.Deployments[id]) {
			return fmt.Errorf("deployment %s has an invalid chain hash on a route", id)
		}
	}
	return validatePolicyVocabulary(s, entry.Graph, checks)
}

// after returns the state that checked entries make of the base state. A release can hold hundreds of dated states of
// a hundred thousand deployments, of which its gateway reaches few, so a state takes maps of its own only once a
// request needs it.
func (base *snapshot) after(entries []scheduleEntry) *snapshot {
	state := base.copied()
	for _, entry := range entries {
		state.apply(entry)
	}
	state.searchedModels = searchedModels(state.graph)
	return state
}

// copied returns a state of the same release and records, with maps of its own.
func (s *snapshot) copied() *snapshot {
	return &snapshot{
		graph: compiledGraph{
			Authors:     maps.Clone(s.graph.Authors),
			Deployments: maps.Clone(s.graph.Deployments),
			Models:      maps.Clone(s.graph.Models),
			Providers:   maps.Clone(s.graph.Providers),
			Routes:      maps.Clone(s.graph.Routes),
		},
		chains: maps.Clone(s.chains), policyResults: sync.OnceValue(policy.NewCatalogResults),
		identity: s.identity, modelSelectors: s.modelSelectors, index: s.index,
		served: s.served, files: s.files, places: s.places, companies: s.companies,
	}
}

// apply puts what an entry changes in place of the state's own.
func (s *snapshot) apply(entry scheduleEntry) {
	maps.Copy(s.graph.Authors, entry.Graph.Authors)
	maps.Copy(s.graph.Deployments, entry.Graph.Deployments)
	maps.Copy(s.graph.Models, entry.Graph.Models)
	maps.Copy(s.graph.Providers, entry.Graph.Providers)
	maps.Copy(s.graph.Routes, entry.Graph.Routes)
	maps.Copy(s.chains, entry.Chains)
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

// keepsLinks checks that an entry changes facts about nodes alone: it adds none and changes no ID, alias or link.
func keepsLinks(before, entry compiledGraph) error {
	for id, author := range entry.Authors {
		if current, ok := before.Authors[id]; !ok || !slices.Equal(author.Aliases, current.Aliases) {
			return fmt.Errorf("a dated state adds author %s or changes its names", id)
		}
	}
	for id, provider := range entry.Providers {
		if current, ok := before.Providers[id]; !ok || !slices.Equal(provider.Aliases, current.Aliases) ||
			!sameOptionNames(provider, current) {
			return fmt.Errorf("a dated state adds provider %s or changes its names", id)
		}
	}
	for id, model := range entry.Models {
		current, ok := before.Models[id]
		if !ok || !slices.Equal(model.Aliases, current.Aliases) ||
			model.AuthorID != current.AuthorID || !slices.Equal(model.GroupIDs, current.GroupIDs) {
			return fmt.Errorf("a dated state adds model %s or changes its names or links", id)
		}
	}
	for id, route := range entry.Routes {
		if current, ok := before.Routes[id]; !ok || route.ProviderID != current.ProviderID {
			return fmt.Errorf("a dated state adds route %s or changes its provider", id)
		}
	}
	for id, deployment := range entry.Deployments {
		current, ok := before.Deployments[id]
		if !ok || deployment.ModelID != current.ModelID || !sameKeys(deployment.Routes, current.Routes) {
			return fmt.Errorf("a dated state adds deployment %s or changes its links", id)
		}
	}
	return nil
}

// validateChanged checks the nodes that an entry changed in a state, and each deployment that reads a changed model,
// route or provider.
func (s *snapshot) validateChanged(entry compiledGraph, checks *valueChecks) error {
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
		if err := validateCompiledRoute(s.graph, routeID, route); err != nil {
			return err
		}
	}
	changed := make(map[string]*compiledDeployment, len(entry.Deployments))
	maps.Copy(changed, entry.Deployments)
	if len(entry.Providers)+len(entry.Models)+len(entry.Routes) > 0 {
		for modelID, routes := range s.index.deployments {
			_, modelChanged := entry.Models[modelID]
			for routeID, ids := range routes {
				_, routeChanged := entry.Routes[routeID]
				_, providerChanged := entry.Providers[s.graph.Routes[routeID].ProviderID]
				if modelChanged || routeChanged || providerChanged {
					for _, id := range ids {
						changed[id] = s.graph.Deployments[id]
					}
				}
			}
		}
	}
	for deploymentID, deployment := range changed {
		if err := validateCompiledDeployment(s.graph, checks, deploymentID, deployment); err != nil {
			return err
		}
	}
	return nil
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
