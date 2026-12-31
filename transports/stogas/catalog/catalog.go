package catalog

import (
	"sort"
	"sync/atomic"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
)

// active is the approved catalog. A catalog never changes once it is loaded, so a request reads the
// one that it started with, and a new one takes its place at any time.
var active atomic.Pointer[snapshot]

func init() {
	snap, err := loadSnapshot()
	if err != nil {
		panic("load embedded catalog: " + err.Error())
	}
	active.Store(snap)
}

// activeState returns the state of the active catalog in effect now.
func activeState() *snapshot {
	return stateAt(time.Now())
}

// stateAt returns the state of the active catalog in effect at an instant. A request reads the
// catalog at the instant that it started, so every step sees the same state and dates.
func stateAt(at time.Time) *snapshot {
	snap := active.Load()
	if snap == nil {
		return nil
	}
	return snap.at(at)
}

// at returns the catalog state in effect at an instant.
func (s *snapshot) at(instant time.Time) *snapshot {
	started := sort.Search(len(s.schedule), func(i int) bool { return s.schedule[i].start.After(instant) })
	if started == 0 {
		return s
	}
	return s.schedule[started-1].state()
}

// deploymentAvailableAt says whether a deployment serves at now: until its retirement date has
// ended everywhere on Earth.
func deploymentAvailableAt(deployment *compiledDeployment, now time.Time) bool {
	return !retiredAt(deployment.RetirementDate, now)
}

// servesAt says whether a deployment serves through a route at now: until the date of each has
// ended everywhere on Earth. A deployment that the route alone serves carries the route's date
// already; one that another route serves too goes on through that one.
func servesAt(deployment *compiledDeployment, route compiledRoute, now time.Time) bool {
	return deploymentAvailableAt(deployment, now) && !retiredAt(route.RetirementDate, now)
}

// RouteForPath returns the interface that an inference path speaks.
func RouteForPath(path string) (Route, bool) {
	switch path {
	case "/v1/chat/completions":
		return RouteChat, true
	case "/v1/messages":
		return RouteMessages, true
	case "/v1/responses":
		return RouteResponses, true
	}
	return "", false
}

func FilterExtraParams(provider schemas.ModelProvider, route Route, params map[string]any) map[string]any {
	if len(params) == 0 {
		return nil
	}
	allowed := allowedClientExtraParams(provider, route)
	if len(allowed) == 0 {
		return nil
	}
	filtered := make(map[string]any)
	for name, value := range params {
		if allowed[name] {
			filtered[name] = value
		}
	}
	if len(filtered) == 0 {
		return nil
	}
	return filtered
}

// allowedClientExtraParams names the client's fields that core's typed request lacks. On Chat
// Completions, that is repetition_penalty for the providers that serve open models through their
// own servers, which a deployment that does not apply it goes without. On Responses, those are
// Claude's own fields for every provider that serves Claude; the provider's validation refuses
// each one that a model's format or hosting lacks.
func allowedClientExtraParams(provider schemas.ModelProvider, route Route) map[string]bool {
	switch {
	case route == RouteChat && (provider == ProviderChutes || provider == ProviderGoogleCloud):
		return map[string]bool{"repetition_penalty": true}
	case route == RouteResponses && (provider == schemas.Anthropic || provider == schemas.Azure ||
		provider == ProviderAWS || provider == ProviderGoogleCloud):
		return map[string]bool{"cache_control": true, "context_management": true, "task_budget": true, "diagnostics": true, "fallback_credit_token": true, "safeguards": true}
	}
	return nil
}

// routes lists the routes on which a provider takes requests on an interface without the translation.
func (s *snapshot) routes(provider schemas.ModelProvider, route Route) []compiledRoute {
	routes := []compiledRoute{}
	for _, routeNode := range s.graph.Routes {
		if routeNode.ProviderID == string(provider) && !providerRoutes[routeNode.ID].translates(route) {
			routes = append(routes, routeNode)
		}
	}
	sort.Slice(routes, func(i, j int) bool {
		return routes[i].ID < routes[j].ID
	})
	return routes
}

// deploymentFromCompiledAt resolves the deployment for a request that started at an instant. Its
// lists and maps are the catalog state's own, which every request shares, so nothing may change
// them.
func (s *snapshot) deploymentFromCompiledAt(deploymentID string, route compiledRoute, at time.Time) (Deployment, bool) {
	deployment, ok := s.graph.Deployments[deploymentID]
	if !ok || !servesAt(deployment, route, at) {
		return Deployment{}, false
	}
	served, ok := deployment.Routes[route.ID]
	if !ok {
		return Deployment{}, false
	}
	provider, model := s.graph.Providers[route.ProviderID], s.graph.Models[deployment.ModelID]
	return Deployment{
		ID:        deploymentID,
		ModelID:   deployment.ModelID,
		AuthorID:  model.AuthorID,
		RouteID:   route.ID,
		ChainHash: s.chains[deploymentID][route.ID],
		Hosting:   deployment.Hosting,
		Upstream: Upstream{
			Model:          deployment.Upstream.Model,
			ModelFormat:    deployment.Upstream.ModelFormat,
			ModelVersion:   deployment.Upstream.ModelVersion,
			ChuteID:        deployment.Upstream.ChuteID,
			GPUCount:       deployment.Upstream.GPUCount,
			InferenceGeo:   deployment.Upstream.InferenceGeo,
			Regions:        deployment.Upstream.Regions,
			ReasoningMode:  deployment.Upstream.ReasoningMode,
			ServiceTier:    deployment.Upstream.ServiceTier,
			DeploymentType: deployment.Upstream.DeploymentType,
		},
		SupportsCancellation:   route.SupportsCancellation,
		PostQuantumTLS:         route.PostQuantumTLS,
		Capabilities:           served.Capabilities,
		DocumentFormats:        served.DocumentFormats,
		InputModalities:        served.InputModalities,
		OutputModalities:       deployment.OutputModalities,
		ContextWindowTokens:    deployment.ContextWindowTokens,
		MaxInputTokens:         deployment.MaxInputTokens,
		MaxOutputTokens:        deployment.MaxOutputTokens,
		Pricing:                served.Pricing,
		Reasoning:              deployment.Reasoning,
		ReasoningEfforts:       served.ReasoningEfforts,
		ReasoningEffortAliases: model.ReasoningEffortAliases,
		ReasoningMaxTokens:     deployment.ReasoningMaxTokens,
		ReasoningSupported:     deployment.Reasoning != "unsupported",
		ReasoningDefault:       deployment.ReasoningDefault,
		ReasonsPastOutputLimit: model.ReasonsPastOutputLimit,
		Sampling:               served.Sampling,
		DataHandling:           deployment.DataHandling,
		HIPAAExcludes:          deployment.HIPAAExcludes,
		HostedTools:            served.HostedTools,
		AccountOptions:         provider.optionsNamed(deployment.AccountOptions, route.ID),
		optionGroups:           provider.optionGroups,
		Locations:              s.places,
		RequiredAccountOptions: deployment.RequiredAccountOptions,
		WeightPrecision:        deployment.WeightPrecision,
		Serving:                deployment.Serving,
		snapshot:               s,
		startedAt:              at,
	}, true
}
