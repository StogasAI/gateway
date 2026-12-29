package catalog

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// conditionsOn returns conditions on a field, one for each of the first values that the candidates
// have.
func conditionsOn(path string, candidates []*resolvedPolicyValues, values int) []string {
	var conditions []string
	for _, candidate := range candidates {
		value, ok := candidate.PolicyValue(path)
		if !ok {
			continue
		}
		read := []string{fmt.Sprintf("%s == '%s'", path, value.String)}
		switch value.Type {
		case "boolean":
			read = []string{path}
		case "integer":
			read = []string{fmt.Sprintf("%s == %s", path, value.Integer)}
		case "decimal":
			read = []string{path + " <= decimal('0.5')", path + " <= decimal('3')", path + " <= decimal('15')"}
		case "string_list":
			read = nil
			for _, item := range value.Strings {
				read = append(read, fmt.Sprintf("'%s' in %s", item, path))
			}
		}
		for _, condition := range read {
			if !slices.Contains(conditions, condition) {
				if conditions = append(conditions, condition); len(conditions) == values {
					return conditions
				}
			}
		}
	}
	return conditions
}

// Requests share what an expression gave for the records of the catalog. So whatever a request or
// its credential changes about a deployment must be part of what names a held result: the kind and
// options of the credential, where its resource stores data, and the tools, advisor and state that
// the request uses. A result under a name that misses one of them would decide for another request.
func TestHeldResultsFollowEveryFactOfACandidate(t *testing.T) {
	snap := useFallback(t)
	var candidates []*resolvedPolicyValues
	add := func(request ResolvedRequest, storage string) {
		if storage != "" {
			request.Deployment.DataHandling.StorageLocation = storage
		}
		facts := candidateFacts{kind: request.credentialKind, options: optionsKey(request.accountOptions), storage: storage}
		candidates = append(candidates, newResolvedPolicyValues(&request, facts.key()))
		// The options can be those of an advisor's deployment, where the request's own has none.
		if facts.options != "" {
			facts.options, facts.advisorOptions = "", facts.options
			candidates = append(candidates, newResolvedPolicyValues(&request, facts.key()))
		}
	}
	onRoute := map[string]int{}
	for _, id := range slices.Sorted(maps.Keys(snap.graph.Deployments)) {
		for _, routeID := range sortedRouteIDs(snap.graph.Deployments[id]) {
			// Claude Haiku 5.5 can have an advisor whose data handling differs from its own.
			if onRoute[routeID]++; onRoute[routeID] > 4 && id != "anthropic-claude-haiku-5-5" {
				continue
			}
			deployment, _ := snap.deploymentFromCompiledAt(id, snap.graph.Routes[routeID], time.Time{})
			// The candidates of one deployment follow each other, so what one leaves is still there
			// for the next.
			with := func(change func(*ResolvedRequest)) ResolvedRequest {
				request := ResolvedRequest{Deployment: deployment, credentialKind: CredentialStored}
				change(&request)
				return request
			}
			add(with(func(*ResolvedRequest) {}), "")
			add(with(func(r *ResolvedRequest) { r.credentialKind = CredentialManaged }), "")
			for _, storage := range []string{"EU", "JP"} {
				add(with(func(*ResolvedRequest) {}), storage)
			}
			for _, option := range deployment.AccountOptions {
				add(with(func(r *ResolvedRequest) { r.accountOptions = []string{option.ID} }), "")
			}
			for _, tool := range slices.Sorted(maps.Keys(deployment.HostedTools)) {
				add(with(func(r *ResolvedRequest) { r.tools.reached = []HostedTool{tool} }), "")
				add(with(func(r *ResolvedRequest) {
					r.tools.reached, r.tools.codeRuns = []HostedTool{tool}, true
					r.providerState.Container, r.providerState.Network = "tools[0]", "tools[0]"
				}), "")
			}
			// With zero data retention Anthropic keeps nothing of Haiku, and still 30 days of Fable.
			for _, model := range []string{"claude-fable-5-1", "claude-haiku-5-5"} {
				if advisor := deployment.advisor(model); advisor != nil {
					add(with(func(r *ResolvedRequest) {
						r.accountOptions = []string{"zero-data-retention"}
						r.tools.reached, r.Deployment.Advisor = []HostedTool{HostedToolAdvisor}, advisor
					}), "")
				}
			}
			add(with(func(r *ResolvedRequest) { r.providerState.Keeps = true }), "")
			add(with(func(r *ResolvedRequest) { r.tools.newVersions = []string{"web_fetch_20990101"} }), "")
		}
	}
	compared, differed := 0, map[string]bool{}
	for _, path := range policy.FieldPaths() {
		if strings.HasPrefix(path, "request.") {
			continue
		}
		for _, condition := range conditionsOn(path, candidates, 3) {
			query := mustRouting(t, condition, nil)
			answers := map[policy.Selection]int{}
			for _, held := range candidates {
				// A candidate without the catalog's results runs every expression itself.
				fresh := *held
				fresh.context.Results = nil
				want, wantKnown, err := query.FirstFailure(&fresh)
				if err != nil {
					t.Fatal(err)
				}
				got, known, err := query.FirstFailure(held)
				if err != nil || got != want || known != wantKnown {
					t.Fatalf("%s for %+v: %d %t %v, want %d %t", condition, held.context.Records, got, known, err, want, wantKnown)
				}
				compared++
				deployment := held.context.Records.Selection
				if before, ok := answers[deployment]; ok && before != got {
					differed[path] = true
				}
				answers[deployment] = got
			}
		}
	}
	// The candidates of one deployment differ in these facts, or the comparison would show nothing.
	for _, path := range []string{"credential.kind", "credential.accountOptions", "deployment.dataHandling.storageLocation", "deployment.dataHandling.storageWithin",
		"deployment.dataHandling.retentionDays", "deployment.dataHandling.sharedWith", "deployment.dataHandling.zeroDataRetention", "deployment.inferenceDataHandling.retentionDays"} {
		if !differed[path] {
			t.Errorf("no candidates of one deployment differ in %s", path)
		}
	}
	if compared < 100_000 {
		t.Fatalf("compared only %d results", compared)
	}
}

// What a request reaches never depends on the requests before it, whose results it takes.
func TestARequestRoutesTheSameAfterOthers(t *testing.T) {
	snap := useFallback(t)
	policies := planPolicies(t)
	type request struct {
		model   string
		tools   []string
		options []string
		policy  string
	}
	var requests []request
	for _, name := range slices.Sorted(maps.Keys(policies)) {
		for _, model := range []string{"claude-opus-5.6", "group:claude", "provider:openai", ""} {
			for _, tools := range [][]string{nil, {"web_search"}} {
				for _, options := range [][]string{nil, {"zero-data-retention"}} {
					requests = append(requests, request{model, tools, options, name})
				}
			}
		}
	}
	route := func(request request, results func() *policy.CatalogResults) string {
		snap.policyResults = results
		simulation := simulate(RequestInput{Policy: policies[request.policy], OrderSeed: func(bool) uint64 { return 1 },
			AvailableCredentials: map[string][]int{"anthropic": {0, 1}, "aws": {0}, "azure": {0}, "chutes": {0}, "google-cloud": {0}, "openai": {0, 1}},
			CredentialOptions: func(_ schemas.ModelProvider, index int, _ Deployment) []string {
				if index == 1 {
					return nil
				}
				return request.options
			}}, RouteResponses, request.model, toolsOf(request.tools...))
		var removed, pairs []string
		for _, entry := range simulation.Removed {
			removed = append(removed, fmt.Sprint(entry.Reason, entry.Provider, entry.Deployment, entry.Expression, entry.Unknown))
		}
		for _, pair := range simulation.Pairs {
			pairs = append(pairs, fmt.Sprint(pair.Deployment.ID, pair.Credential, pair.Reached, pair.Retries))
		}
		text, err := json.Marshal([]any{pairs, removed, simulation.Truncated, fmt.Sprint(simulation.Err)})
		if err != nil {
			t.Fatal(err)
		}
		return string(text)
	}
	warm := snap.policyResults
	for range 2 {
		for _, request := range requests {
			if want, got := route(request, sync.OnceValue(policy.NewCatalogResults)), route(request, warm); got != want {
				t.Fatalf("%+v routed to\n%s\nafter other requests, and first to\n%s", request, got, want)
			}
		}
	}
}

// A dated state and a new release change facts, so neither takes a result of the state before.
func TestEachCatalogStateFindsItsOwnResults(t *testing.T) {
	restoreActiveCatalog(t)
	const sol = "openai-gpt-5.6-sol"
	start := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	release := func(schedule ...map[string]any) *snapshot {
		snap, err := snapshotFromCatalogBytes(catalogWithSchedule(t, schedule))
		if err != nil {
			t.Fatal(err)
		}
		return snap
	}
	promotion := map[string]any{"start": start.Format(time.RFC3339), "graph": map[string]any{"deployments": map[string]any{sol: promotedDeployment(t, sol)}}}
	dated, plain := release(promotion), release()
	config := composedPolicy(t, `{"routing":{"filter":"deployment.pricing.output_tokens.per_mill_tokens <= decimal('10')"}}`)
	for _, step := range []struct {
		name     string
		release  *snapshot
		at       time.Time
		promoted bool
	}{
		{"before the promotion", dated, start.Add(-time.Second), false},
		{"from its start", dated, start, true},
		{"for a request that started before it", dated, start.Add(-time.Second), false},
		{"again", dated, start, true},
		{"after a release without it", plain, start, false},
	} {
		active.Store(step.release)
		_, _, err := simulatedPlan(RequestInput{Policy: config, AvailableCredentials: map[string][]int{"openai": {0}}, Body: requestBody("deployment:"+sol, "")}, RouteResponses, step.at)
		if (err == nil) != step.promoted {
			t.Fatalf("%s the filter admits the deployment: %t, want %t (%v)", step.name, err == nil, step.promoted, err)
		}
	}
}
