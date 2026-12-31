package catalog

import (
	"cmp"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
)

// Ran is what a reply says about its own execution. An empty field says nothing.
type Ran struct {
	// Tier is the service tier that ran the call, and Geo the geography, which only Claude's replies report.
	Tier, Geo string
	// Model is the provider's name of a model that is not the chosen deployment's.
	Model string
}

// RanDeployment returns the deployment that ran a call: the chosen one, or the one on the same route that differs from
// it only in what the reply says. The charge, the request record and the receipt follow it, because the provider bills
// what ran. The chosen one stays where the catalog has no such deployment.
func (r *ResolvedRequest) RanDeployment(ran Ran) Deployment {
	snap, at := r.Deployment.snapshot, r.Deployment.startedAt
	if snap == nil {
		return r.Deployment
	}
	chosen, ok := snap.graph.Deployments[r.Deployment.ID]
	if !ok {
		return r.Deployment
	}
	tier, geo := cmp.Or(ran.Tier, chosen.Upstream.ServiceTier), chosen.Upstream.InferenceGeo
	// Where a cloud hosts Claude, the endpoint fixes the geography, and the reply's word is not the cloud's. Anthropic's
	// older models run in any and have no deployment for one.
	reportsGeo := chosen.Hosting == CompanyAnthropic
	if reportsGeo {
		geo = cmp.Or(ran.Geo, geo)
	}
	if ran.Model == "" && tier == chosen.Upstream.ServiceTier && geo == chosen.Upstream.InferenceGeo {
		return r.Deployment
	}
	found := r.Deployment
	for _, route := range snap.routes(r.Provider, r.WireRoute()) {
		models := []string{chosen.ModelID}
		if ran.Model != "" {
			models = slices.Sorted(slices.Values(snap.index.models[recordKey("route", route.ID)]))
		}
		for _, model := range models {
			for _, id := range snap.index.deployments[model][route.ID] {
				other := snap.graph.Deployments[id]
				// Azure sells Claude Fast as a model of its own, so the provider's name of the model can differ.
				if other.Upstream.ServiceTier != tier || other.Upstream.ReasoningMode != chosen.Upstream.ReasoningMode ||
					other.Upstream.InferenceGeo != geo && !(reportsGeo && other.Upstream.InferenceGeo == "") ||
					other.Hosting != chosen.Hosting || other.Upstream.ModelFormat != chosen.Upstream.ModelFormat || other.Upstream.DeploymentType != chosen.Upstream.DeploymentType ||
					ran.Model == "" && (other.Upstream.ModelVersion != chosen.Upstream.ModelVersion || !slices.Equal(other.Upstream.Regions, chosen.Upstream.Regions)) {
					continue
				}
				deployment, serves := snap.deploymentFromCompiledAt(id, route, at)
				if !serves {
					continue
				}
				if ran.Model == "" {
					return deployment
				}
				// Azure's claude-fable-5-1 is Fable 5.1, and not Fable 5 at version 1, so the longest name wins.
				if r.on(deployment).RunsModel(ran.Model) && (found.ID == r.Deployment.ID || len(deployment.Upstream.Model) > len(found.Upstream.Model)) {
					found = deployment
				}
			}
		}
	}
	return found
}

// on is the request as another deployment on its route would have run it, which says how that one's replies name it.
func (r *ResolvedRequest) on(deployment Deployment) *ResolvedRequest {
	return &ResolvedRequest{Provider: r.Provider, Route: r.Route, Model: deployment.Upstream.Model, Deployment: deployment}
}

// RunsModel reports whether a name in a reply is that of the deployment's model.
func (r *ResolvedRequest) RunsModel(name string) bool {
	if r.Provider == schemas.Azure {
		return NamesAzureModel(name, r.Deployment.Upstream.Model, r.Deployment.Upstream.ModelVersion)
	}
	expected := r.BareModel(strings.TrimSpace(r.ReportedModel()))
	return expected == "" || namesModel(expected, r.BareModel(name))
}

// NamesAzureModel reports whether served, the model that an Azure reply names, is the model at the version. Azure's own
// form is the model's name, a hyphen and the version. A Claude reply leaves the version out, or has the date of
// Anthropic's snapshot where Azure lists a number: claude-haiku-4-5-20251001 for version 2.
func NamesAzureModel(served, model, version string) bool {
	if strings.EqualFold(served, model) || strings.EqualFold(served, model+"-"+version) {
		return true
	}
	date, found := strings.CutPrefix(strings.ToLower(served), strings.ToLower(model)+"-")
	return found && len(date) == 8 && asciiDigits(date) && !(len(version) == 8 && asciiDigits(version))
}

// namesModel accepts the expected model alone or with a revision date.
func namesModel(expected, actual string) bool {
	if actual == expected {
		return true
	}
	revision, dated := strings.CutPrefix(actual, expected+"-")
	return dated && revisionDate(revision)
}

// revisionDate reports whether value is a date as providers suffix it: YYYYMMDD or YYYY-MM-DD.
func revisionDate(value string) bool {
	if len(value) == 8 {
		return asciiDigits(value)
	}
	return len(value) == 10 && value[4] == '-' && value[7] == '-' &&
		asciiDigits(value[:4]) && asciiDigits(value[5:7]) && asciiDigits(value[8:])
}

func asciiDigits(value string) bool {
	return value != "" && !strings.ContainsFunc(value, func(char rune) bool { return char < '0' || char > '9' })
}
