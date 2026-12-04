package catalog

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
)

var promotedChainHash = "sha256:" + strings.Repeat("b", 64)

func catalogWithSchedule(t *testing.T, schedule []map[string]any) []byte {
	t.Helper()
	var whole map[string]any
	if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
		t.Fatal(err)
	}
	whole["schedule"] = schedule
	data, err := json.Marshal(whole)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// promotedDeployment returns a base deployment whose output costs 10 USD per million tokens, with
// the chains that the build compiles for a changed state.
func promotedDeployment(t *testing.T, deploymentID string) map[string]any {
	t.Helper()
	var whole map[string]any
	if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
		t.Fatal(err)
	}
	deployment := whole["graph"].(map[string]any)["deployments"].(map[string]any)[deploymentID].(map[string]any)
	deployment["pricing"].(map[string]any)[billing.MeterOutputTokens] = map[string]any{billing.RatePerMillionTokens: "10"}
	for _, route := range deployment["routes"].(map[string]any) {
		route.(map[string]any)["chainHash"] = promotedChainHash
	}
	return deployment
}

func outputRate(deployment Deployment) string {
	return deployment.Pricing[billing.MeterOutputTokens][billing.RatePerMillionTokens]
}

func TestScheduledStatesApplyFromTheirStartUntilTheNextEntry(t *testing.T) {
	snap, err := snapshotFromCatalogBytes(catalogWithSchedule(t, []map[string]any{
		{"start": "2026-11-01T00:00:00Z", "graph": map[string]any{"deployments": map[string]any{
			"openai-gpt-5.6-sol": promotedDeployment(t, "openai-gpt-5.6-sol"),
		}}},
		{"start": "2026-12-01T00:00:00Z", "graph": map[string]any{}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		at     time.Time
		output string
		chain  bool
	}{
		{at: time.Date(2026, 10, 31, 23, 59, 59, 0, time.UTC), output: "20"},
		{at: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), output: "10", chain: true},
		{at: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), output: "20"},
	} {
		state := snap.at(test.at)
		deployment, ok := state.deploymentFromCompiledAt("openai-gpt-5.6-sol", state.graph.Routes["openai-responses"], test.at)
		if !ok || outputRate(deployment) != test.output ||
			deployment.Pricing[billing.MeterInputTokens][billing.RatePerMillionTokens] != "4" ||
			(deployment.ChainHash == promotedChainHash) != test.chain {
			t.Fatalf("%s: unexpected deployment %#v", test.at, deployment)
		}
	}

	// A Fast request that ran at Standard settles at the Standard price of the state it started
	// in, even after that state ends.
	started := time.Date(2026, 11, 30, 23, 59, 59, 0, time.UTC)
	state := snap.at(started)
	fast, ok := state.deploymentFromCompiledAt("openai-gpt-5.6-sol-fast", state.graph.Routes["openai-responses"], started)
	if !ok {
		t.Fatal("Fast deployment unavailable")
	}
	standard, ok := StandardTierDeployment(schemas.OpenAI, RouteResponses, fast)
	if !ok || standard.ID != "openai-gpt-5.6-sol" || outputRate(standard) != "10" || standard.ChainHash != promotedChainHash {
		t.Fatalf("Standard settlement ignored the state the request started in: %#v", standard)
	}
}

func TestRequestsUseTheCatalogStateInEffect(t *testing.T) {
	snap, err := snapshotFromCatalogBytes(catalogWithSchedule(t, []map[string]any{
		{"start": "2000-01-01T00:00:00Z", "graph": map[string]any{"deployments": map[string]any{
			"openai-gpt-5.6-sol": promotedDeployment(t, "openai-gpt-5.6-sol"),
		}}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	previous := active.Load()
	t.Cleanup(func() { active.Store(previous) })
	active.Store(snap)
	resolved, err := ResolveRequest(RequestInput{
		Body:   []byte(`{"model":"openai-gpt-5.6-sol","input":"hello"}`),
		Method: "POST",
		Path:   "/v1/responses",
		Policy: policyConfig(1),
	})
	if err != nil {
		t.Fatal(err)
	}
	if outputRate(resolved.Deployment) != "10" || resolved.Deployment.ChainHash != promotedChainHash {
		t.Fatalf("request used another catalog state: %#v", resolved.Deployment)
	}
}

// catalogNode returns a copy of a node of the test catalog.
func catalogNode(t *testing.T, kind, id string) map[string]any {
	t.Helper()
	var whole map[string]any
	if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
		t.Fatal(err)
	}
	return whole["graph"].(map[string]any)[kind].(map[string]any)[id].(map[string]any)
}

func TestSnapshotValidationRejectsInvalidSchedules(t *testing.T) {
	unpriced := promotedDeployment(t, "openai-gpt-5.6-sol")
	delete(unpriced["pricing"].(map[string]any), billing.MeterOutputTokens)
	relinked := promotedDeployment(t, "openai-gpt-5.6-sol")
	relinked["modelId"] = "gpt-5.6-terra"
	renamed := catalogNode(t, "models", "gpt-5.6-sol")
	renamed["aliases"] = append(renamed["aliases"].([]any), "gpt-5.6-sun")
	// The model's deployments all reason.
	unreasoning := catalogNode(t, "models", "gpt-5.6-sol")
	unreasoning["reasoning"] = "unsupported"
	unreasoning["reasoningEfforts"] = []any{}
	unreasoning["reasoningDefault"] = nil
	unnamed := promotedDeployment(t, "openai-gpt-5.6-sol")
	unnamed["weightPrecision"] = "fp99"
	empty := map[string]any{}
	for _, test := range []struct {
		name     string
		schedule []map[string]any
		message  string
	}{
		{
			name:     "out of order",
			schedule: []map[string]any{{"start": "2026-12-01T00:00:00Z", "graph": empty}, {"start": "2026-11-01T00:00:00Z", "graph": empty}},
			message:  "does not start after",
		},
		{
			name:     "same start",
			schedule: []map[string]any{{"start": "2026-11-01T00:00:00Z", "graph": empty}, {"start": "2026-11-01T00:00:00Z", "graph": empty}},
			message:  "does not start after",
		},
		{
			name: "added node",
			schedule: []map[string]any{{"start": "2026-11-01T00:00:00Z", "graph": map[string]any{"deployments": map[string]any{
				"openai-gpt-5.6-sol-promotion": promotedDeployment(t, "openai-gpt-5.6-sol"),
			}}}},
			message: "adds deployment openai-gpt-5.6-sol-promotion",
		},
		{
			name: "relinked node",
			schedule: []map[string]any{{"start": "2026-11-01T00:00:00Z", "graph": map[string]any{"deployments": map[string]any{
				"openai-gpt-5.6-sol": relinked,
			}}}},
			message: "adds deployment openai-gpt-5.6-sol or changes its links",
		},
		{
			name: "renamed node",
			schedule: []map[string]any{{"start": "2026-11-01T00:00:00Z", "graph": map[string]any{"models": map[string]any{
				"gpt-5.6-sol": renamed,
			}}}},
			message: "adds model gpt-5.6-sol or changes its names or links",
		},
		{
			name: "model that its unchanged deployments contradict",
			schedule: []map[string]any{{"start": "2026-11-01T00:00:00Z", "graph": map[string]any{"models": map[string]any{
				"gpt-5.6-sol": unreasoning,
			}}}},
			message: "enables model-unsupported reasoning",
		},
		{
			name: "value outside the policy vocabulary",
			schedule: []map[string]any{{"start": "2026-11-01T00:00:00Z", "graph": map[string]any{"deployments": map[string]any{
				"openai-gpt-5.6-sol": unnamed,
			}}}},
			message: "outside the policy vocabulary",
		},
		{
			name: "invalid state",
			schedule: []map[string]any{{"start": "2026-11-01T00:00:00Z", "graph": map[string]any{"deployments": map[string]any{
				"openai-gpt-5.6-sol": unpriced,
			}}}},
			message: "missing required pricing meter",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := snapshotFromCatalogBytes(catalogWithSchedule(t, test.schedule)); err == nil ||
				!strings.Contains(err.Error(), test.message) {
				t.Fatalf("invalid schedule was accepted or failed for another reason: %v", err)
			}
		})
	}
}
