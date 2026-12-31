package catalog

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
)

var promotedChainHash = "sha512:" + strings.Repeat("b", 128)

func catalogWithSchedule(t *testing.T, schedule []map[string]any) []byte {
	t.Helper()
	var whole map[string]any
	if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
		t.Fatal(err)
	}
	// The build hashes the chains of each deployment that a state changes, and a deployment that
	// returns to its record in the graph gets back its hashes.
	graph, hashes := whole["graph"].(map[string]any)["deployments"].(map[string]any), whole["chains"].(map[string]any)
	for _, entry := range schedule {
		chains := map[string]any{}
		deployments, _ := entry["graph"].(map[string]any)["deployments"].(map[string]any)
		for id, deployment := range deployments {
			if reflect.DeepEqual(deployment, graph[id]) {
				chains[id] = hashes[id]
				continue
			}
			changed := map[string]any{}
			for routeID := range deployment.(map[string]any)["routes"].(map[string]any) {
				changed[routeID] = promotedChainHash
			}
			chains[id] = changed
		}
		entry["chains"] = chains
	}
	whole["schedule"] = schedule
	data, err := json.Marshal(whole)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// promotedDeployment returns a base deployment whose output costs 10 USD per million tokens.
func promotedDeployment(t *testing.T, deploymentID string) map[string]any {
	t.Helper()
	var whole map[string]any
	if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
		t.Fatal(err)
	}
	deployment := whole["graph"].(map[string]any)["deployments"].(map[string]any)[deploymentID].(map[string]any)
	deployment["pricing"].(map[string]any)[billing.MeterOutputTokens] = map[string]any{billing.RatePerMillionTokens: "10"}
	return deployment
}

func outputRate(deployment Deployment) string {
	return deployment.Pricing[billing.MeterOutputTokens][billing.RatePerMillionTokens]
}

// Each state is made when a request first needs it, whatever states were made before it: a request that started before a
// date can read its own state after another has read the next one.
func TestChangesApplyFromTheirStartUntilALaterEntryChangesTheNodeAgain(t *testing.T) {
	const sol, fast = "openai-gpt-5.6-sol", "openai-gpt-5.6-sol-fast"
	snap, err := snapshotFromCatalogBytes(catalogWithSchedule(t, []map[string]any{
		{"start": "2026-11-01T00:00:00Z", "graph": map[string]any{"deployments": map[string]any{
			sol: promotedDeployment(t, sol),
		}}},
		{"start": "2026-11-15T00:00:00Z", "graph": map[string]any{"deployments": map[string]any{
			fast: promotedDeployment(t, fast),
		}}},
		{"start": "2026-12-01T00:00:00Z", "graph": map[string]any{"deployments": map[string]any{
			sol: catalogNode(t, "deployments", sol),
		}}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		at                   time.Time
		output, fastOutput   string
		promoted, fastChange bool
	}{
		{at: time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC), output: "20", fastOutput: "10", fastChange: true},
		{at: time.Date(2026, 10, 31, 23, 59, 59, 0, time.UTC), output: "20", fastOutput: "40"},
		{at: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), output: "10", promoted: true, fastOutput: "40"},
		// A date that changes another deployment leaves the promotion in effect.
		{at: time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC), output: "10", promoted: true, fastOutput: "10", fastChange: true},
		{at: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), output: "20", fastOutput: "10", fastChange: true},
	} {
		state := snap.at(test.at)
		for id, want := range map[string]struct {
			output   string
			promoted bool
		}{sol: {test.output, test.promoted}, fast: {test.fastOutput, test.fastChange}} {
			deployment, ok := state.deploymentFromCompiledAt(id, state.graph.Routes["openai-responses"], test.at)
			if !ok || outputRate(deployment) != want.output || (deployment.ChainHash == promotedChainHash) != want.promoted {
				t.Fatalf("%s: unexpected deployment %s %#v", test.at, id, deployment)
			}
			if base := snap.chains[id]["openai-responses"]; !want.promoted && deployment.ChainHash != base {
				t.Fatalf("%s: %s has hash %s, want the base graph's %s", test.at, id, deployment.ChainHash, base)
			}
		}
	}

	// A Fast request that ran at Standard settles at the Standard price of the state it started
	// in, even after that state ends.
	started := time.Date(2026, 11, 30, 23, 59, 59, 0, time.UTC)
	state := snap.at(started)
	fastDeployment, ok := state.deploymentFromCompiledAt(fast, state.graph.Routes["openai-responses"], started)
	if !ok {
		t.Fatal("Fast deployment unavailable")
	}
	standard := ranAtStandard(schemas.OpenAI, fastDeployment)
	if standard.ID != sol || outputRate(standard) != "10" || standard.ChainHash != promotedChainHash {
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
		Body:   []byte(`{"model":"deployment:openai-gpt-5.6-sol","input":"hello"}`),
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

func TestAModelTakesAToolSearchFromTheDateThatGivesItOne(t *testing.T) {
	const model, id = "glm-5.1", "chutes-glm-5.1"
	searching := catalogNode(t, "deployments", id)
	for _, route := range searching["routes"].(map[string]any) {
		route.(map[string]any)["capabilities"].(map[string]any)["toolSearch"] = true
	}
	previous := active.Load()
	t.Cleanup(func() { active.Store(previous) })
	for start, searches := range map[string]bool{"2000-01-01T00:00:00Z": true, "2130-01-01T00:00:00Z": false} {
		snap, err := snapshotFromCatalogBytes(catalogWithSchedule(t, []map[string]any{
			{"start": start, "graph": map[string]any{"deployments": map[string]any{id: searching}}},
		}))
		if err != nil {
			t.Fatal(err)
		}
		active.Store(snap)
		if SearchesTools(schemas.OpenAI, model) != searches {
			t.Fatalf("a model that takes a tool search from %s does not say so now: want %t", start, searches)
		}
	}
}

// A newly approved catalog takes its place while requests are being prepared. Each of them keeps the
// catalog that it started with, and the requests that start afterwards read the new one.
func TestARequestKeepsTheCatalogThatItStartedWith(t *testing.T) {
	previous := active.Load()
	t.Cleanup(func() { active.Store(previous) })
	loadTestCatalog(t)
	approved, err := snapshotFromCatalogBytes(catalogWithSchedule(t, []map[string]any{
		{"start": "2000-01-01T00:00:00Z", "graph": map[string]any{"deployments": map[string]any{
			"openai-gpt-5.6-sol": promotedDeployment(t, "openai-gpt-5.6-sol"),
		}}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	pauses := 0
	for _, test := range []struct{ name, output string }{{"during its preparation", "20"}, {"before it started", "10"}} {
		resolved, err := ResolveRequest(RequestInput{
			Body:   []byte(`{"model":"deployment:openai-gpt-5.6-sol","input":"hello"}`),
			Path:   "/v1/responses",
			Policy: policyConfig(1),
			Pause:  func() error { pauses++; active.Store(approved); return nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		if outputRate(resolved.Deployment) != test.output || (resolved.Deployment.ChainHash == promotedChainHash) != (test.output == "10") {
			t.Fatalf("a catalog that was installed %s: %#v", test.name, resolved.Deployment)
		}
	}
	if pauses == 0 {
		t.Fatal("no catalog was installed during a preparation")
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
	// Deployments of the route read PDFs, and those of the provider name its option on this route.
	formatless := catalogNode(t, "routes", "openai-responses")
	formatless["documentFormats"] = map[string]any{"mediaTypes": []any{}, "extensions": []any{}}
	uncovering := catalogNode(t, "providers", "openai")
	uncovering["accountOptions"].([]any)[0].(map[string]any)["routes"] = []any{"openai-chat-completions"}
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
			name: "route that its unchanged deployments contradict",
			schedule: []map[string]any{{"start": "2026-11-01T00:00:00Z", "graph": map[string]any{"routes": map[string]any{
				"openai-responses": formatless,
			}}}},
			message: "reads a document format that its route does not",
		},
		{
			name: "provider that its unchanged deployments contradict",
			schedule: []map[string]any{{"start": "2026-11-01T00:00:00Z", "graph": map[string]any{"providers": map[string]any{
				"openai": uncovering,
			}}}},
			message: "account options that do not cover route openai-responses",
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
