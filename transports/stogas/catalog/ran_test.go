package catalog

import (
	"slices"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
)

// ranAtStandard is the deployment of a Responses request whose reply says that it ran at the Standard tier.
func ranAtStandard(provider schemas.ModelProvider, deployment Deployment) Deployment {
	request := ResolvedRequest{Provider: provider, Route: RouteResponses, Model: deployment.Upstream.Model, Deployment: deployment}
	return request.RanDeployment(Ran{Tier: TierStandard})
}

// Each case is a request and what its reply says about its execution.
func TestTheDeploymentThatRan(t *testing.T) {
	loadTestCatalog(t)
	for name, test := range map[string]struct {
		chosen string
		ran    Ran
		want   string
	}{
		"nothing":                              {"openai-gpt-5.6-sol-fast", Ran{}, "openai-gpt-5.6-sol-fast"},
		"its own tier":                         {"openai-gpt-5.6-sol-fast", Ran{Tier: TierFast}, "openai-gpt-5.6-sol-fast"},
		"a cheaper tier":                       {"openai-gpt-5.6-sol-fast", Ran{Tier: TierStandard}, "openai-gpt-5.6-sol"},
		"a dearer tier":                        {"openai-gpt-5.5-2026-04-23-flex", Ran{Tier: TierFast}, "openai-gpt-5.5-2026-04-23-fast"},
		"a tier that the model lacks":          {"anthropic-claude-haiku-5-5", Ran{Tier: TierFast}, "anthropic-claude-haiku-5-5"},
		"another geography":                    {"anthropic-claude-opus-5-us", Ran{Geo: "global"}, "anthropic-claude-opus-5"},
		"another tier and geography":           {"anthropic-claude-opus-5-fast-us", Ran{Tier: TierStandard, Geo: "global"}, "anthropic-claude-opus-5"},
		"a geography where nothing is offered": {"anthropic-claude-opus-5-us", Ran{Geo: "eu"}, "anthropic-claude-opus-5-us"},
		// Azure's Claude repeats Anthropic's own field, which says nothing about Azure's data zone.
		"the geography of Anthropic on Azure": {"azure-claude-opus-5-5-v2-us", Ran{Geo: "global"}, "azure-claude-opus-5-5-v2-us"},
		"another model":                       {"openai-gpt-5.6-sol", Ran{Model: "gpt-5.6-luna"}, "openai-gpt-5.6-luna"},
		"another model with its date":         {"anthropic-claude-opus-5", Ran{Model: "claude-opus-4-8-20260528"}, "anthropic-claude-opus-4-8"},
		"another model at another tier":       {"openai-gpt-5.6-sol-fast", Ran{Tier: TierStandard, Model: "gpt-5.6-luna"}, "openai-gpt-5.6-luna"},
		"another model that keeps the tier":   {"openai-gpt-5.6-sol-fast", Ran{Model: "gpt-5.6-luna"}, "openai-gpt-5.6-luna-fast"},
		"a model that the catalog lacks":      {"openai-gpt-5.6-sol", Ran{Model: "gpt-3.5-turbo"}, "openai-gpt-5.6-sol"},
		"another model on Azure":              {"azure-gpt-5.6-sol", Ran{Model: "gpt-5.6-luna-2026-07-09"}, "azure-gpt-5.6-luna"},
		"another version on Azure":            {"azure-gpt-5.6-sol", Ran{Model: "gpt-5.6-sol-2031-01-01"}, "azure-gpt-5.6-sol"},
	} {
		t.Run(name, func(t *testing.T) {
			resolved, err := ResolveRequest(RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(`{"model":"deployment:` + test.chosen + `","input":"hi"}`)})
			if err != nil {
				t.Fatal(err)
			}
			if got := resolved.RanDeployment(test.ran); got.ID != test.want || got.ChainHash == "" || got.RouteID != resolved.Deployment.RouteID {
				t.Errorf("%s says %+v: the deployment %s, want %s", test.chosen, test.ran, got.ID, test.want)
			}
		})
	}
}

// TestAReplyFindsEveryDeploymentOfItsRoute has the reply of each deployment name the model, the tier and the geography
// of every other that its provider could run in its place, and finds that one.
func TestAReplyFindsEveryDeploymentOfItsRoute(t *testing.T) {
	snap, now := loadTestCatalog(t), time.Now()
	kind := func(d Deployment) string {
		geo := d.Upstream.InferenceGeo
		if d.Hosting == CompanyAnthropic {
			geo = ""
		}
		return d.Hosting + " " + d.Upstream.ModelFormat + " " + d.Upstream.DeploymentType + " " + d.Upstream.ReasoningMode + " " + geo
	}
	for _, route := range snap.graph.Routes {
		if !slices.Contains(route.AcceptedInterfaces, string(RouteResponses)) && !slices.Contains(route.AcceptedInterfaces, string(RouteChat)) {
			continue
		}
		interfaceRoute := RouteResponses
		if !slices.Contains(route.AcceptedInterfaces, string(RouteResponses)) {
			interfaceRoute = RouteChat
		}
		groups := map[string][]Deployment{}
		for id := range snap.graph.Deployments {
			if deployment, ok := snap.deploymentFromCompiledAt(id, route, now); ok {
				groups[kind(deployment)] = append(groups[kind(deployment)], deployment)
			}
		}
		for _, group := range groups {
			for _, chosen := range group {
				request := ResolvedRequest{Provider: schemas.ModelProvider(route.ProviderID), Route: interfaceRoute, Model: chosen.Upstream.Model, Deployment: chosen}
				for _, other := range group {
					said := Ran{Tier: other.Upstream.ServiceTier, Geo: other.Upstream.InferenceGeo}
					if other.ModelID != chosen.ModelID || other.Upstream.ModelVersion != chosen.Upstream.ModelVersion {
						said.Model = other.Upstream.Model
						if other.Upstream.ModelVersion != "" && other.Upstream.ModelFormat != "Anthropic" {
							said.Model += "-" + other.Upstream.ModelVersion
						}
					}
					if got := request.RanDeployment(said); got.ID != other.ID {
						t.Errorf("%s: a reply of %s that says %+v reads as %s, want %s", route.ID, chosen.ID, said, got.ID, other.ID)
					}
				}
			}
		}
	}
}

func TestNamesOfOneModel(t *testing.T) {
	for _, test := range []struct {
		expected, actual string
		want             bool
	}{
		{"claude-sonnet-4-6", "claude-sonnet-4-6-20251112", true},
		{"gpt-5.5", "gpt-5.5-2026-04-23", true},
		{"gpt-5.5", "gpt-5.5", true},
		{"gpt-5.5", "gpt-5.5-mini", false},
		{"gpt-5.5", "gpt-5.5-2026-04-23-extra", false},
		{"gpt-5.5", "gpt-5-nano-2025-08-07", false},
	} {
		if got := namesModel(test.expected, test.actual); got != test.want {
			t.Errorf("namesModel(%q, %q) = %t, want %t", test.expected, test.actual, got, test.want)
		}
	}
}
