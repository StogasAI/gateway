package catalog

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

func testDeploymentForRoute(provider schemas.ModelProvider, model string, route Route) (Deployment, bool) {
	return testDeploymentAt(provider, model, route, variant{})
}

// testDeploymentAt returns the provider's deployment that a model field selects at a variant: the
// one that it names, or else the one with the shortest ID, which carries no region or other
// suffix.
func testDeploymentAt(provider schemas.ModelProvider, model string, route Route, want variant) (Deployment, bool) {
	selections, err := selectModels(activeState(), time.Now(), route, model, want)
	if err != nil {
		return Deployment{}, false
	}
	var found Deployment
	for _, candidate := range selections {
		if candidate.provider == provider && (found.ID == "" || len(candidate.deployment.ID) < len(found.ID)) {
			found = *candidate.deployment
		}
	}
	return found, found.ID != ""
}

// selectModels returns the deployments that a model field reaches without policies.
func selectModels(snap *snapshot, now time.Time, route Route, field string, want variant) ([]routingSelection, error) {
	selection, err := snap.parseModelSelection(field)
	if err != nil {
		return nil, err
	}
	return routingQuery{now: now, state: snap, route: route, selection: selection, variant: want}.selections()
}

func TestClientHeaderCatalogOmitsRemovedProviderSecrets(t *testing.T) {
	for _, header := range []string{
		"stogas-metadata",
	} {
		if !strings.Contains(allClientHeadersValue, header) {
			t.Fatalf("client header catalog omitted %q", header)
		}
	}
	for _, legacy := range []string{
		"stogas-receipt",
		"x-stogas-upstream-anthropic-api-key",
		"x-stogas-upstream-chutes-api-key",
		"x-stogas-upstream-openai-api-key",
		"x-stogas-upstream-api-key",
		"x-stogas-upstream-provider",
	} {
		if strings.Contains(allClientHeadersValue, legacy) {
			t.Fatalf("client header catalog retained legacy header %q", legacy)
		}
	}
}

// A gateway serves the fallback until it approves a release, so the fallback loads with every
// record that its root lists, but for models without a deployment and the models, routes and
// deployments that Stogas does not serve.
func TestFallbackLoadsEveryRecordThatItsRootLists(t *testing.T) {
	root, _, err := Fallback()
	if err != nil {
		t.Fatal(err)
	}
	snap, err := loadSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if snap.identity.Sequence != 0 || !strings.HasPrefix(snap.identity.Digest, "sha512:") {
		t.Fatalf("unexpected fallback identity: %#v", snap.identity)
	}
	var listed struct {
		Parts     []Serving                             `json:"parts"`
		Summaries map[string]map[string]json.RawMessage `json:"summaries"`
	}
	if err := json.Unmarshal(root, &listed); err != nil {
		t.Fatal(err)
	}
	unserved := 0
	for _, summaries := range listed.Summaries {
		for id, summary := range summaries {
			var fields struct {
				Part *int `json:"part"`
				Serving
			}
			if err := json.Unmarshal(summary, &fields); err != nil {
				t.Fatal(err)
			}
			// The part of a model, route or deployment says how Stogas serves it, and the gateway
			// reads no part that it does not serve. Providers and authors sit in no part, so each
			// loads, served or not: a policy still names one whose records Stogas stopped serving.
			if fields.Part != nil && !listed.Parts[*fields.Part].Serves() {
				delete(summaries, id)
				unserved++
			}
		}
	}
	// The fallback lists batch APIs, which Stogas does not serve.
	if unserved == 0 {
		t.Fatal("the fallback lists nothing that Stogas does not serve")
	}
	deployed := map[string]json.RawMessage{}
	for _, deployment := range snap.graph.Deployments {
		deployed[deployment.ModelID] = listed.Summaries["models"][deployment.ModelID]
	}
	for kind, same := range map[string]bool{
		"authors":     sameIDs(snap.graph.Authors, listed.Summaries["authors"]),
		"models":      sameIDs(snap.graph.Models, deployed),
		"providers":   sameIDs(snap.graph.Providers, listed.Summaries["providers"]),
		"routes":      sameIDs(snap.graph.Routes, listed.Summaries["routes"]),
		"deployments": sameIDs(snap.graph.Deployments, listed.Summaries["deployments"]),
	} {
		if !same {
			t.Errorf("the fallback's graph holds other %s than its root lists", kind)
		}
	}
	// The catalog keeps what its provider retired, so that a request for it learns the day.
	retired, exists := snap.graph.Deployments["openai-gpt-4o-search-preview-2025-03-11"]
	if !exists || deploymentAvailableAt(retired, time.Date(2026, 7, 25, 12, 0, 0, 0, time.UTC)) {
		t.Fatal("the fallback must list the retired search preview, and it must not serve after its day")
	}
}

func sameIDs[Record any](records map[string]Record, listed map[string]json.RawMessage) bool {
	if len(records) != len(listed) {
		return false
	}
	for id := range listed {
		if _, ok := records[id]; !ok {
			return false
		}
	}
	return true
}

func TestAzureEUDataZoneKeepsDataInEurope(t *testing.T) {
	snap := loadTestCatalog(t)
	euDeployment := snap.graph.Deployments["azure-gpt-5.6-sol-eu"]
	if len(euDeployment.Routes) == 0 {
		t.Fatal("the test catalog has no Azure EU Data Zone deployment")
	}
	if handling := euDeployment.DataHandling; handling.ProcessingLocation != "europe" || handling.StorageLocation != "europe" {
		t.Fatalf("the Azure EU Data Zone has invalid boundaries: %#v", handling)
	}
}

func TestGraphLeavesOutModelsWithoutDeployments(t *testing.T) {
	root, _ := testFiles(t)
	var listed struct {
		Summaries struct {
			Models map[string]json.RawMessage `json:"models"`
		} `json:"summaries"`
	}
	if err := json.Unmarshal(root, &listed); err != nil {
		t.Fatal(err)
	}
	snap := loadTestCatalog(t)
	deployed := make(map[string]bool)
	for _, deployment := range snap.graph.Deployments {
		deployed[deployment.ModelID] = true
	}
	for id := range listed.Summaries.Models {
		if _, inGraph := snap.graph.Models[id]; inGraph != deployed[id] {
			t.Fatalf("model %s is in the graph: %t, has a deployment: %t", id, inGraph, deployed[id])
		}
	}
	if len(snap.graph.Models) == len(listed.Summaries.Models) {
		t.Fatal("the test catalog lists no model without a deployment, so this test checks nothing")
	}
}

func TestSnapshotValidationKeepsProviderTargetsStructural(t *testing.T) {
	for _, deploymentID := range []string{
		"azure-gpt-5.6-sol-fast",
		"azure-gpt-5.6-sol-instant",
		"azure-gpt-5.6-sol-pro",
		"openai-gpt-5.6-sol-pro",
	} {
		t.Run(deploymentID, func(t *testing.T) {
			var whole map[string]any
			if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
				t.Fatal(err)
			}
			deployment := whole["graph"].(map[string]any)["deployments"].(map[string]any)[deploymentID].(map[string]any)
			deployment["upstream"].(map[string]any)["model"] = "future-openai-model"
			data, err := json.Marshal(whole)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := snapshotFromCatalogBytes(data); err != nil {
				t.Fatalf("structurally valid Azure target was coupled to a model allowlist: %v", err)
			}
		})
	}
}

func TestSnapshotValidationRejectsContradictoryZeroDataRetention(t *testing.T) {
	for _, test := range []struct {
		name  string
		apply func(map[string]any)
	}{
		{name: "stored content", apply: func(handling map[string]any) { handling["storageLocation"] = "unknown" }},
		{name: "positive retention", apply: func(handling map[string]any) { handling["retentionDays"] = 1 }},
		{name: "unknown retention", apply: func(handling map[string]any) { handling["retentionDays"] = nil }},
		{name: "training use", apply: func(handling map[string]any) { handling["trainingUse"] = true }},
		{name: "unknown training use", apply: func(handling map[string]any) { handling["trainingUse"] = nil }},
	} {
		t.Run(test.name, func(t *testing.T) {
			var whole map[string]any
			if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
				t.Fatal(err)
			}
			deployment := whole["graph"].(map[string]any)["deployments"].(map[string]any)["chutes-qwen3.6-27b"].(map[string]any)
			test.apply(deployment["dataHandling"].(map[string]any))
			data, err := json.Marshal(whole)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := snapshotFromCatalogBytes(data); err == nil ||
				!strings.Contains(err.Error(), "contradictory zero data retention") {
				t.Fatalf("contradictory zero-retention artifact was accepted: %v", err)
			}
		})
	}
}

func TestSnapshotLoadsUnknownTrainingUseAsUnknown(t *testing.T) {
	var whole map[string]any
	if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
		t.Fatal(err)
	}
	handling := whole["graph"].(map[string]any)["deployments"].(map[string]any)["chutes-qwen3.6-27b"].(map[string]any)["dataHandling"].(map[string]any)
	handling["zeroDataRetention"] = false
	handling["trainingUse"] = nil
	data, err := json.Marshal(whole)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := snapshotFromCatalogBytes(data)
	if err != nil {
		t.Fatal(err)
	}
	deployment, ok := snap.deploymentFromCompiledAt("chutes-qwen3.6-27b", snap.graph.Routes["chutes-chat-completions-tee"], time.Now())
	if !ok || deployment.DataHandling.TrainingUse != nil {
		t.Fatalf("unknown training use loaded as %#v", deployment.DataHandling.TrainingUse)
	}
}

func TestSnapshotValidationRejectsEndToEndEncryptionWithoutTEE(t *testing.T) {
	var whole map[string]any
	if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
		t.Fatal(err)
	}
	whole["graph"].(map[string]any)["deployments"].(map[string]any)["chutes-qwen3.6-27b"].(map[string]any)["dataHandling"].(map[string]any)["tee"] = false
	data, err := json.Marshal(whole)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := snapshotFromCatalogBytes(data); err == nil || !strings.Contains(err.Error(), "end to end encrypted without a TEE") {
		t.Fatalf("encryption without a TEE was accepted: %v", err)
	}
}

func TestSnapshotReadsOnlyCurrentSchema(t *testing.T) {
	release := testCatalogRelease(t)
	for _, schema := range []struct{ root, part, chains string }{
		{"stogas.catalog.v2", "stogas.catalog.part.v2", "stogas.catalog.chains.v2"},
		{"stogas.catalog.v1", "stogas.catalog.part.v1", "stogas.catalog.chains.v1"},
	} {
		release.root["schema"], release.chains["schema"] = schema.root, schema.chains
		for _, part := range release.parts {
			part["schema"] = schema.part
		}
		root, files := release.files(t)
		_, err := snapshotFromFiles(root, files, Identity{}, time.Time{})
		if (schema.root == catalogSchema) != (err == nil) {
			t.Fatalf("%s release: accepted %v, error %v", schema.root, schema.root == catalogSchema, err)
		}
	}
}

// A Chutes deployment that is encrypted end to end selects an instance by chute and GPU count, and a
// standard one names no operator.
func TestChutesSelectorMatchesItsEncryption(t *testing.T) {
	eight, nine, one := 8, 9, 1
	encrypted := func(hosting string, gpus *int) *compiledDeployment {
		return &compiledDeployment{Hosting: hosting, Upstream: compiledUpstream{ChuteID: "chute", GPUCount: gpus},
			DataHandling: DataHandling{EndToEndEncrypted: true, TEE: true}}
	}
	standard := func(hosting string, gpus *int) *compiledDeployment {
		return &compiledDeployment{Hosting: hosting, Upstream: compiledUpstream{ChuteID: "chute", GPUCount: gpus}}
	}
	for _, test := range []struct {
		name       string
		deployment *compiledDeployment
		valid      bool
	}{
		{name: "encrypted with GPUs", deployment: encrypted("chutes", &eight), valid: true},
		{name: "encrypted with one GPU", deployment: encrypted("chutes", &one), valid: true},
		{name: "encrypted with too many GPUs", deployment: encrypted("chutes", &nine)},
		{name: "encrypted without GPUs", deployment: encrypted("chutes", nil)},
		{name: "encrypted naming an operator", deployment: encrypted(HostingUnknown, &eight)},
		{name: "standard naming an operator", deployment: standard(HostingUnknown, nil), valid: true},
		{name: "standard without hosting", deployment: standard("", nil)},
		{name: "standard with GPUs", deployment: standard(HostingUnknown, &eight)},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := validateChutesUpstreamSelector("deployment", "chutes", test.deployment)
			if (err == nil) != test.valid {
				t.Fatalf("validateChutesUpstreamSelector() = %v, want valid %v", err, test.valid)
			}
		})
	}
}

func TestSnapshotValidationAllowsUncachedPricingOnlyWhenCachingIsUnavailable(t *testing.T) {
	var whole map[string]any
	if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
		t.Fatal(err)
	}
	deployments := whole["graph"].(map[string]any)["deployments"].(map[string]any)
	uncached := deployments["azure-gpt-oss-120b-v1"].(map[string]any)
	if _, present := uncached["pricing"].(map[string]any)[billing.MeterCachedInputTokens]; present {
		t.Fatal("test fixture unexpectedly has a cached-input price")
	}
	if _, err := snapshotFromCatalogBytes(testCatalogJSON); err != nil {
		t.Fatalf("uncached deployment was rejected: %v", err)
	}

	cached := deployments["azure-gpt-5.6-sol"].(map[string]any)
	delete(cached["pricing"].(map[string]any), billing.MeterCachedInputTokens)
	broken, err := json.Marshal(whole)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := snapshotFromCatalogBytes(broken); err == nil ||
		!strings.Contains(err.Error(), "missing required pricing meter cached_input_tokens") {
		t.Fatalf("cache-capable deployment without a cache rate was accepted: %v", err)
	}
}

func TestResolveRequestRejectsAmbiguousOrPathologicalJSON(t *testing.T) {
	tests := []RequestInput{
		{
			Method: "POST",
			Path:   "/v1/chat/completions",
			Body:   []byte(`{"model":"gpt-5.6-sol","model":"gpt-5.6-terra","messages":[{"role":"user","content":"hi"}]}`),
		},
		{
			Method: "POST",
			Path:   "/v1/responses",
			Body:   []byte(`{"model":"gpt-5.6-sol","input":[{"role":"user","content":[{"type":"input_text","text":"a","text":"b"}]}]}`),
		},
		{
			Method: "POST",
			Path:   "/v1/responses",
			Body:   []byte(`{"model":"gpt-5.6-sol","input":"hi"}{"model":"gpt-5.6-sol","input":"again"}`),
		},
	}
	for _, input := range tests {
		if _, err := ResolveRequest(input); !errors.Is(err, ErrInvalidJSON) {
			t.Fatalf("ResolveRequest error = %v, want invalid JSON for %s", err, input.Body)
		}
	}

	deepInput := strings.Repeat("[", maxRequestJSONDepth+2) + `"hi"` + strings.Repeat("]", maxRequestJSONDepth+2)
	if _, err := ResolveRequest(RequestInput{
		Method: "POST",
		Path:   "/v1/responses",
		Body:   []byte(`{"model":"gpt-5.6-sol","input":` + deepInput + `}`),
	}); !errors.Is(err, errRequestJSONDepthLimit) {
		t.Fatalf("deeply nested request error = %v, want %v", err, errRequestJSONDepthLimit)
	}
}

func TestGPT56ProDeploymentsUseFixedResponsesModeWithoutChangingTheUpstreamModel(t *testing.T) {
	loadTestCatalog(t)
	for _, model := range []string{"gpt-5.6-sol", "gpt-5.6-terra", "gpt-5.6-luna"} {
		for _, tierCase := range []struct {
			suffix      string
			serviceTier string
		}{
			{serviceTier: TierStandard},
			{suffix: "-flex", serviceTier: TierFlex},
			{suffix: "-fast", serviceTier: TierFast},
		} {
			deploymentID := "openai-" + model + "-pro" + tierCase.suffix
			t.Run(deploymentID, func(t *testing.T) {
				resolution, err := ResolveRequest(RequestInput{
					Method: "POST",
					Path:   "/v1/responses",
					Body:   []byte(`{"model":"deployment:` + deploymentID + `","input":"hello"}`),
				})
				if err != nil {
					t.Fatalf("resolve Pro deployment: %v", err)
				}
				if resolution.Provider != schemas.OpenAI || resolution.Deployment.ID != deploymentID ||
					resolution.Deployment.Upstream.Model != model ||
					resolution.Deployment.Upstream.ReasoningMode != "pro" ||
					resolution.Deployment.Upstream.ServiceTier != tierCase.serviceTier {
					t.Fatalf("unexpected Pro resolution: %#v", resolution.Deployment)
				}
				request, err := resolution.ToBifrost(schemas.NewBifrostContext(t.Context(), schemas.NoDeadline))
				if err != nil {
					t.Fatalf("build Pro request: %v", err)
				}
				if request.ResponsesRequest == nil || request.ResponsesRequest.Model != model ||
					request.ResponsesRequest.Params.Reasoning == nil ||
					request.ResponsesRequest.Params.Reasoning.Mode == nil ||
					*request.ResponsesRequest.Params.Reasoning.Mode != "pro" {
					t.Fatalf("Pro mode did not reach the typed provider request: %#v", request.ResponsesRequest)
				}
				chat, err := ResolveRequest(RequestInput{
					Method: "POST",
					Path:   "/v1/chat/completions",
					Body:   []byte(`{"model":"deployment:` + deploymentID + `","messages":[{"role":"user","content":"hello"}]}`),
				})
				if err != nil {
					t.Fatalf("resolve Pro deployment for Chat Completions: %v", err)
				}
				if chat.Deployment.ID != deploymentID || chat.WireRoute() != RouteResponses {
					t.Fatalf("%s serves Chat Completions on %s", chat.Deployment.ID, chat.WireRoute())
				}
			})
		}
	}

	standard, err := ResolveRequest(RequestInput{
		Method: "POST",
		Path:   "/v1/responses",
		Body:   []byte(`{"model":"provider:openai gpt-5.6-sol","input":"hello"}`),
	})
	if err != nil {
		t.Fatalf("resolve standard GPT-5.6: %v", err)
	}
	if standard.Deployment.Upstream.ReasoningMode != "" {
		t.Fatalf("standard deployment unexpectedly enabled Pro mode: %#v", standard.Deployment)
	}
	flex, ok := testDeploymentForRoute(schemas.OpenAI, "deployment:openai-gpt-5.6-sol-pro-flex", RouteResponses)
	if !ok {
		t.Fatal("GPT-5.6 Sol Pro Flex is missing")
	}
	if actual := ranAtStandard(schemas.OpenAI, flex); actual.ID != "openai-gpt-5.6-sol-pro" {
		t.Fatalf("Standard tier lookup did not preserve Pro mode: %#v", actual)
	}
	if _, err := ResolveRequest(RequestInput{
		Method: "POST",
		Path:   "/v1/responses",
		Body:   []byte(`{"model":"deployment:openai-gpt-5.6-sol-pro","input":"hello","service_tier":"flex"}`),
	}); err == nil {
		t.Fatal("a conflicting service tier changed an exact Pro deployment selector")
	}
}

// One request reaches at most maxSelections deployments, counted after the policies' lists and the
// filters that a model's own facts fail, so its cost does not grow with the catalog. A list or a
// filter that admits one model serves a request that names none, and a refusal names the variant or
// the policy that left nothing, however many deployments the catalog holds.
func TestRequestReachesABoundedNumberOfDeployments(t *testing.T) {
	loadTestCatalog(t)
	snap := active.Load()
	original := snap.graph.Deployments["openai-gpt-5.6-sol"]
	const more = "openai-more"
	model := snap.graph.Models[original.ModelID]
	model.Aliases, model.GroupIDs = nil, []string{more}
	snap.graph.Models[more] = model
	for n := range maxSelections {
		deployment := *original
		deployment.ModelID = more
		snap.graph.Deployments[fmt.Sprintf("%s-%d", more, n)] = &deployment
	}
	snap.index = newSelectorIndex(snap.graph)
	resolve := func(fields, routing string) (*ResolvedRequest, error) {
		return ResolveRequest(RequestInput{
			Method: "POST", Path: "/v1/responses", Body: []byte(`{"input":"hello"` + fields + `}`),
			Policy: composedPolicy(t, `{"routing":{"sort":[{"by":"deployment.id"}]`+routing+`}}`),
		})
	}
	for _, fields := range []string{``, `,"model":"author:openai"`, `,"model":"provider:openai"`, `,"service_tier":"default"`} {
		_, err := resolve(fields, ``)
		if refusal, ok := err.(APIError); !ok || refusal.Code != "invalid_request" || refusal.Param != "model" || !strings.HasPrefix(refusal.Message, "More than 8192 deployments") {
			t.Fatalf("%q: %v, want the bound", fields, err)
		}
	}
	for fields, routing := range map[string]string{
		`,"model":"gpt-5.6-sol"`:     ``,
		``:                           `,"nodes":{"allow":["gpt-5.6-sol"]}`,
		`,"service_tier":"flex"`:     `,"nodes":{"allow":["provider:openai"],"deny":["group:openai-more"]}`,
		`,"model":"provider:openai"`: `,"nodes":{"allow":["deployment:openai-gpt-5.6-sol"]}`,
		`,"model":"group:gpt-5.6 provider:openai"`: ``,
		` `:                                   `,"filter":"model.id == 'gpt-5.6-sol' && deployment.contextWindowTokens > 1000"`,
		`,"model":"author:openai"`:            `,"filter":"author.id == 'openai' && !('openai-more' in model.groupIds)"`,
		`,"model":"deployment:openai-more-7"`: ``,
	} {
		if _, err := resolve(fields, routing); err != nil {
			t.Fatalf("%q with %q: %v", fields, routing, err)
		}
	}
	if _, err := resolve(`,"model":"author:openai provider:openai","service_tier":"flex"`, `,"nodes":{"allow":["openai-more"]}`); PublicError(err).Code != ErrServiceTierUnavailable.Code {
		t.Fatalf("a tier that the model lacks: %v", err)
	}
	for _, routing := range []string{`,"nodes":{"allow":["no-such-model"]}`, `,"filter":"model.id == 'no-such-model' && deployment.contextWindowTokens > 1000"`} {
		if _, err := resolve(``, routing); PublicError(err).Message != "The routing lists and filters of the organization policy leave no deployment for this request. Change the request or the policy." {
			t.Fatalf("%q admits nothing: %v", routing, err)
		}
	}
}

// A filter rules out a model by the model's own facts only when it fails for each deployment of the
// model, whatever the filter asks of the rest. has() reads a fact that is not known yet as absent,
// so a filter that asks it of a deployment waits for the deployment.
func TestFiltersRuleOutModelsOnlyWithTheirDeployments(t *testing.T) {
	loadTestCatalog(t)
	snap, now := activeState(), time.Now()
	candidates, err := selectModels(snap, now, RouteResponses, "", variant{})
	if err != nil {
		t.Fatal(err)
	}
	for filter, narrows := range map[string]bool{
		"'claude' in model.groupIds":                                                                 true,
		"author.id == 'openai'":                                                                      true,
		"model.groupIds.exists(group, group == 'gpt-5.6')":                                           true,
		"'claude' in model.groupIds && deployment.contextWindowTokens >= 1000000":                    true,
		"deployment.contextWindowTokens >= 1000000 && !('claude' in model.groupIds)":                 true,
		"request.standardTextTokens < 1000 && author.id == 'openai'":                                 true,
		"has(model.releaseDate) && model.releaseDate >= '2026-01-01'":                                true,
		"'claude' in model.groupIds || deployment.contextWindowTokens >= 1000000":                    false,
		"deployment.contextWindowTokens >= 1000000 ? 'claude' in model.groupIds : model.openWeights": false,
		"has(deployment.retirementDate) && model.releaseDate >= '2000-01-01'":                        false,
		"!has(deployment.retirementDate) && 'claude' in model.groupIds":                              false,
		"has(deployment.dataHandling.retentionDays) || 'claude' in model.groupIds":                   false,
		"deployment.contextWindowTokens >= model.maxOutputTokens":                                    false,
		"deployment.contextWindowTokens >= 1000000":                                                  false,
		"provider.id == 'openai'":                                                                    false,
	} {
		query := routingQuery{now: now, state: snap, policy: composedPolicy(t, `{"routing":{"filter":`+strconv.Quote(filter)+`}}`)}
		screened := query.screen()
		refused := 0
		for _, candidate := range candidates {
			if path := candidate.deployment.path(); screened(&path) == admitted {
				continue
			}
			refused++
			values := newResolvedPolicyValues(&ResolvedRequest{Deployment: *candidate.deployment, policyTime: now, policyFacts: &requestFacts{standardTextTokens: func() int { return 10 }}}, CredentialStored)
			if index, known, err := query.policy.Routing.Query.FirstFailure(values); index != 0 || !known || err != nil {
				t.Fatalf("%q rules out %s, but not %s: %d %t %v", filter, candidate.deployment.ModelID, candidate.deployment.ID, index, known, err)
			}
		}
		if (refused > 0) != narrows || refused == len(candidates) {
			t.Fatalf("%q ruled out %d of %d deployments", filter, refused, len(candidates))
		}
	}
}

// The model field names what serves a request by a model's ID, OpenRouter's author/model form or
// typed terms, and matches IDs whatever their case, dots or underscores.
func TestModelFieldTerms(t *testing.T) {
	loadTestCatalog(t)
	snap := active.Load()
	providers := func(field string) []string {
		t.Helper()
		selections, err := selectModels(snap, time.Now(), RouteResponses, field, variant{})
		if err != nil {
			t.Fatalf("%s: %v", field, err)
		}
		seen := map[string]bool{}
		for _, candidate := range selections {
			seen[string(candidate.provider)] = true
		}
		return slices.Sorted(maps.Keys(seen))
	}
	for field, want := range map[string][]string{
		"gpt-5.5-2026-04-23":                              {"aws", "azure", "openai"},
		"openai/gpt-5.5-2026-04-23":                       {"aws", "azure", "openai"},
		"Open_AI/GPT-5.5-2026-04-23":                      {"aws", "azure", "openai"},
		"provider:openai gpt-5.5-2026-04-23":              {"openai"},
		"gpt-5.5-2026-04-23 provider:open-ai":             {"openai"},
		"route:openai-responses model:gpt-5.5-2026-04-23": {"openai"},
		"deployment:openai-gpt-5.5-2026-04-23":            {"openai"},
		"provider:bedrock gpt-5.5-2026-04-23":             {"aws"},
		"route:aws-bedrock-mantle-openai-responses":       {"aws"},
		"provider:gcp claude-haiku-4.5":                   {"google-cloud"},
		"provider:gcp claude-opus-4.6":                    {},
		"author:anthropic provider:anthropic":             {"anthropic"},
		"gpt-5.6 provider:openai":                         {"openai"},
		"Group:GPT-5.6 Provider:OpenAI":                   {"openai"},
		// Several authors publish a model of this name, so its ID ends with the author's.
		"glm-5.3-flash-uncensored-dealignai":           {"chutes"},
		"dealignai/GLM-5.3-Flash-UNCENSORED":           {"chutes"},
		"dealignai/glm-5.3-flash-uncensored-dealignai": {"chutes"},
	} {
		if got := providers(field); !slices.Equal(got, want) {
			t.Errorf("%s: providers %v, want %v", field, got, want)
		}
	}
	// Separators and the order of the words make no difference, and Anthropic's dated ID is an alias.
	for _, field := range []string{
		"claude-haiku-4-5", "claude-haiku-4.5", "anthropic/claude-haiku-4.5", "deployment:anthropic-claude-haiku-4.5",
		"claude-haiku-4-5-20251001", "claude-4.5-haiku", "model:Claude_4.5_Haiku", "claude-haiku4.5",
		"anthropic/claude-4.5-haiku-20251001", "deployment:claude-haiku-4.5-anthropic",
	} {
		deployment, ok := testDeploymentForRoute(schemas.Anthropic, field, RouteChat)
		if !ok || deployment.ID != "anthropic-claude-haiku-4-5" || deployment.Upstream.Model != "claude-haiku-4-5-20251001" {
			t.Fatalf("%s did not select Claude Haiku 4.5: %#v", field, deployment)
		}
	}
	for field, want := range map[string]string{
		"anthropic/gpt-5.5-2026-04-23":     "gpt-5.5-2026-04-23 is a model by openai, not by anthropic.",
		"openai/openai/gpt-5.5-2026-04-23": `Write "openai/openai/gpt-5.5-2026-04-23" as author/model`,
		"provider:openai anthropic":        "anthropic is an author and a provider, not a model. Write author:anthropic or provider:anthropic.",
		"anthropic":                        "anthropic is an author and a provider, not a model. Write author:anthropic or provider:anthropic.",
		"azure":                            "azure is a provider, not a model. Write provider:azure.",
		"model:azure":                      "azure is a provider, not a model. Write provider:azure.",
		"openai-responses":                 "openai-responses is a route, not a model. Write route:openai-responses.",
		"claude":                           "claude is a group, not a model. Write group:claude.",
		"provider:openai gpt-6":            "gpt-6 is a group, not a model. Write group:gpt-6.",
		"glm-5.3-flash-uncensored":         "The catalog has no model glm-5.3-flash-uncensored. GET /v1/models lists the IDs.",
		"openai-gpt-5.6-sol":               "openai-gpt-5.6-sol is a deployment, not a model. Write deployment:openai-gpt-5.6-sol.",
		"openai/openai-gpt-5.6-sol":        "openai-gpt-5.6-sol is a deployment, not a model. Write deployment:openai-gpt-5.6-sol.",
		"group:gpt-5.6-sol":                "gpt-5.6-sol is a model, not a group. Write gpt-5.6-sol.",
		"deployment:gpt-5.6-sol":           "gpt-5.6-sol is a model, not a deployment. Write gpt-5.6-sol.",
		// Beside a provider's name, as LiteLLM writes it, the model stays.
		"chutes/glm-5.2":           "chutes is a provider, not an author. Write provider:chutes glm-5.2.",
		"openai-responses/glm-5.2": "openai-responses is a route, not an author. Write route:openai-responses glm-5.2.",
		"claude/claude-haiku-4-5":  "The catalog has no author claude.",
		// A group is its author's own, so the group's name is enough.
		"openai/gpt-6":                        "gpt-6 is a group, not a model. Write group:gpt-6.",
		"openai/azure":                        "azure is a provider, not a model. Write author:openai provider:azure.",
		"openai/anthropic":                    "anthropic is a provider, not a model. Write author:openai provider:anthropic.",
		"vendor:openai":                       `Unknown term "vendor:openai"`,
		"provider:":                           `Write "provider:" as kind:ID`,
		":gpt-5.6-sol":                        `Write ":gpt-5.6-sol" as kind:ID`,
		"provider:azure provider:openai":      "names more than one provider",
		"gpt-5.5-2026-04-23 claude-haiku-4-5": "names more than one model, group or deployment",
		"gpt-5.6 group:gpt-6":                 "names more than one model, group or deployment",
		"model:openai/gpt-5.6-sol":            `Write "model:openai/gpt-5.6-sol" as kind:ID, such as provider:azure, or author/model alone.`,
		"group:gpt-5.7":                       "The catalog has no group gpt-5.7.",
		"deployment:openai-gpt-5.7":           "The catalog has no deployment openai-gpt-5.7.",
		"gpt-5.5-latest":                      "The catalog has no model gpt-5.5-latest. GET /v1/models lists the IDs.",
		"anthropic-claude-opus-4-8-us-fast":   "The catalog has no model anthropic-claude-opus-4-8-us-fast.",
		"auto provider:azure":                 "Write auto alone, or leave it out beside other terms.",
		"model:auto":                          "Write auto alone, or leave it out beside other terms.",
		strings.Repeat("a", 1025):             "at most 1,024 bytes",
	} {
		_, err := snap.parseModelSelection(field)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", field, err, want)
		}
	}
	// A term with the author also names a model that has retired without the end of its ID.
	snap.index.retired[recordKey("model", nameKey("glm-4.9-uncensored-dealignai"))] = "2026-01-15"
	if _, err := snap.parseModelSelection("dealignai/GLM-4.9-Uncensored"); PublicError(err) != modelRetired("2026-01-15") {
		t.Errorf("a retired model by its author and name: %v", err)
	}
	// So does one for a model that Stogas does not serve, also where the rest of the ID is another author's model.
	for _, id := range []string{"glm-4.8-uncensored", "glm-5.2"} {
		snap.index.unsupported[recordKey("model", nameKey(id+"-dealignai"))] = true
		if _, err := snap.parseModelSelection("dealignai/" + id); PublicError(err) != modelUnsupported() {
			t.Errorf("%s, which Stogas does not serve, by its author and name: %v", id, err)
		}
	}
}

// Several publishers can make their own weights of one model. A policy finds them by the model that
// they were made from, and takes any of them in its order. The original's group holds none of them.
func TestModelsMadeFromAnother(t *testing.T) {
	loadTestCatalog(t)
	const (
		made = `'glm-5.3-flash' in model.baseModelIds`
		// The publisher that released last sells at the higher price.
		newest, cheapest = "chutes-glm-5.3-flash-uncensored-dealignai#0", "chutes-glm-5.3-flash-uncensored-orcarouter#0"
		byAge, byPrice   = `"sort":[{"by":"model.releaseDate","direction":"desc"}]`, `"sort":[{"by":"blendedPrice(3, 1)"}]`
	)
	filter := func(expression string) string { return `,"filter":"` + expression + `"` }
	for _, test := range []struct {
		name, model, routing string
		want                 []string
	}{
		{"the newest", "", byAge + filter(made), []string{newest, cheapest}},
		{"the cheapest", "", byPrice + filter(made), []string{cheapest, newest}},
		{"the cheapest without refusals", "", byPrice + filter("model.refusalsRemoved && "+made), []string{cheapest, newest}},
		{"by another spelling of the original's name", "", byPrice + filter(`'GLM_5.3-Flash' in model.baseModelIds`), []string{cheapest, newest}},
		{"one publisher's", "author:dealignai", byPrice + filter(made), []string{newest}},
		{"none of the original's group", "group:glm", byPrice + filter(made), nil},
		{"none, for a key that refuses such weights", "", byPrice + filter("!model.refusalsRemoved && "+made), nil},
		{"none, for a key that refuses the weights of the original's author", "dealignai/glm-5.3-flash-uncensored", byPrice + filter("!('z-ai' in model.originAuthorIds)"), nil},
		{"none, for a key that refuses that author by an alias", "dealignai/glm-5.3-flash-uncensored", byPrice + filter("!('ZAI_org' in model.originAuthorIds)"), nil},
		{"none, for a key that refuses weights from China", "dealignai/glm-5.3-flash-uncensored", byPrice + filter("!('CN' in model.originCountries)"), nil},
		{"one, for a key that refuses only publishers from China", "dealignai/glm-5.3-flash-uncensored", byPrice + filter("author.headquarteredCountry != 'CN'"), []string{newest}},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := RequestInput{
				Policy:               composedPolicy(t, `{"routing":{"fallbacks":2,`+test.routing+`}}`),
				AvailableCredentials: map[string][]int{"chutes": {0}},
			}
			simulation := simulate(input, RouteChat, test.model, "")
			if got := describePairs(simulation.Pairs); !slices.Equal(got, test.want) {
				t.Fatalf("pairs %v, want %v (error %v)", got, test.want, simulation.Err)
			}
			if code := PublicError(simulation.Err).Code; test.want == nil && code != ErrModelUnavailable.Code {
				t.Fatalf("error %v, want the code %s", simulation.Err, ErrModelUnavailable.Code)
			}
		})
	}
}

// The weights of a served model can come from a model or an author that Stogas does not serve, which a
// policy names in any spelling.
func TestPoliciesNameOriginsThatStogasDoesNotServe(t *testing.T) {
	snap := loadTestCatalog(t)
	const id, base, author = "glm-5.3-flash-uncensored-dealignai", "kimi-k2.6", "mistral-ai"
	if _, served := snap.graph.Models[base]; served {
		t.Fatalf("the test catalog serves %s, so this test checks nothing", base)
	}
	model := snap.graph.Models[id]
	model.BaseModelIDs = append(slices.Clone(model.BaseModelIDs), base)
	model.OriginAuthorIDs = append(slices.Clone(model.OriginAuthorIDs), author)
	snap.graph.Models[id] = model
	for expression, admits := range map[string]bool{
		`'kimi-k2.6' in model.baseModelIds`:        true,
		`'Kimi_K2.6' in model.baseModelIds`:        true,
		`!('Kimi_K2.6' in model.baseModelIds)`:     false,
		`'kimi-k2.5' in model.baseModelIds`:        false,
		`'Mistral.AI' in model.originAuthorIds`:    true,
		`!('Mistral.AI' in model.originAuthorIds)`: false,
	} {
		simulation := simulate(RequestInput{
			Policy:               composedPolicy(t, `{"routing":{"filter":"`+expression+`"}}`),
			AvailableCredentials: map[string][]int{"chutes": {0}},
		}, RouteChat, id, "")
		if admitted := len(simulation.Pairs) == 1; admitted != admits {
			t.Errorf("%s admits the model: %t, want %t (error %v)", expression, admitted, admits, simulation.Err)
		}
	}
}

// Policies read request.model in one spelling: each kind once, in a fixed order, with the
// catalog's IDs, so no spelling of the same selection escapes a rule. A request that names nothing
// has no terms, which is a value of its own and no missing fact.
func TestModelSelectionReadsAsCanonicalTerms(t *testing.T) {
	loadTestCatalog(t)
	snap := active.Load()
	for field, want := range map[string][]string{
		"":                              {},
		"auto":                          {},
		" AUTO ":                        {},
		"GPT-5.5":                       {"model:gpt-5.5-2026-04-23"},
		"provider:Azure openai/gpt_5.5": {"author:openai", "provider:azure", "model:gpt-5.5-2026-04-23"},
		"claude-4.5-haiku":              {"model:claude-haiku-4-5"},
		"Group:GPT-5.6 provider:openai": {"provider:openai", "group:gpt-5.6"},
		"deployment:openai-gpt-5.6-sol": {"deployment:openai-gpt-5.6-sol"},
		"route:openai-responses author:anthropic": {"author:anthropic", "route:openai-responses"},
	} {
		selection, err := snap.parseModelSelection(field)
		if err != nil {
			t.Fatalf("%q: %v", field, err)
		}
		if got := selection.Terms(); got == nil || !slices.Equal(got, want) {
			t.Errorf("%q reads as %q, want %q", field, got, want)
		}
	}
}

func TestProviderRestrictionKeepsThePolicyOrder(t *testing.T) {
	loadTestCatalog(t)
	for _, route := range []Route{RouteChat, RouteResponses} {
		path := "/v1/responses"
		body := `{"model":"gpt-5.6-sol","input":"hello","provider":{"only":["azure"]}}`
		if route == RouteChat {
			path = "/v1/chat/completions"
			body = `{"model":"gpt-5.6-sol","messages":[{"role":"user","content":"hello"}],"provider":{"only":["azure"]}}`
		}
		resolution, err := ResolveRequest(RequestInput{Method: "POST", Path: path, Body: []byte(body), Policy: policyConfig(3)})
		if err != nil || resolution.Deployment.ID != "azure-gpt-5.6-sol" {
			t.Fatalf("provider restriction skipped the cheapest region: resolution=%#v err=%v", resolution, err)
		}
	}
}

func TestResolveRequestSupportsModelProviderAndDeploymentSelectors(t *testing.T) {
	loadTestCatalog(t)
	tests := []struct {
		deployment string
		provider   schemas.ModelProvider
		selector   string
	}{
		{selector: "provider:openai gpt-5.6-sol", provider: schemas.OpenAI, deployment: "openai-gpt-5.6-sol"},
		{selector: "provider:azure deployment:azure-gpt-5.6-sol", provider: schemas.Azure, deployment: "azure-gpt-5.6-sol"},
		{selector: "deployment:openai-gpt-5.6-sol", provider: schemas.OpenAI, deployment: "openai-gpt-5.6-sol"},
	}
	for _, route := range []struct {
		body string
		path string
	}{
		{path: "/v1/chat/completions", body: `{"model":"%s","messages":[{"role":"user","content":"hello"}]}`},
		{path: "/v1/responses", body: `{"model":"%s","input":"hello"}`},
	} {
		for _, test := range tests {
			t.Run(route.path+"/"+test.selector, func(t *testing.T) {
				resolution, err := ResolveRequest(RequestInput{
					Method: "POST",
					Path:   route.path,
					Body:   []byte(fmt.Sprintf(route.body, test.selector)),
				})
				if err != nil {
					t.Fatal(err)
				}
				if resolution.Provider != test.provider || resolution.Deployment.ID != test.deployment {
					t.Fatalf("resolution = %s/%s, want %s/%s", resolution.Provider, resolution.Deployment.ID, test.provider, test.deployment)
				}
			})
		}
	}
}

func TestRequestCompatibilityPrecedesProviderPreference(t *testing.T) {
	loadTestCatalog(t)
	for _, path := range []string{"/v1/chat/completions", "/v1/responses"} {
		body := `{"model":"gpt-5.5","input":"hello","service_tier":"flex"}`
		if path == "/v1/chat/completions" {
			body = `{"model":"gpt-5.5","messages":[{"role":"user","content":"hello"}],"service_tier":"flex"}`
		}
		resolution, err := ResolveRequest(RequestInput{Method: "POST", Path: path, Body: []byte(body)})
		if err != nil {
			t.Fatalf("%s Flex request: %v", path, err)
		}
		if resolution.Provider != schemas.OpenAI || resolution.Deployment.ID != "openai-gpt-5.5-2026-04-23-flex" {
			t.Fatalf("%s Flex resolution = %s/%s", path, resolution.Provider, resolution.Deployment.ID)
		}
	}

	ordered, err := ResolveRequest(RequestInput{
		Method: "POST",
		Path:   "/v1/responses",
		Body:   []byte(`{"model":"gpt-5.5","input":"hello","service_tier":"flex","provider":{"order":["azure","openai"]}}`),
	})
	if err != nil || ordered.Provider != schemas.OpenAI {
		t.Fatalf("incompatible preferred provider was selected: resolution=%#v err=%v", ordered, err)
	}

	if _, err := ResolveRequest(RequestInput{
		Method: "POST",
		Path:   "/v1/responses",
		Body:   []byte(`{"model":"gpt-5.5","input":"hello","service_tier":"flex","provider":{"only":["azure"]}}`),
	}); !errors.Is(err, ErrProviderSelection) {
		t.Fatalf("strict provider rule error = %v, want provider selection error", err)
	}
}

// An output limit is the most that the client allows, so a deployment that writes less serves the
// request in the order that the policy gives, as a request without a limit, and the next pair still
// sends the client's limit. A limit above every candidate's maximum is served the same way.
func TestOutputLimitAboveADeploymentsMaximumServesAsNoLimit(t *testing.T) {
	snap := loadTestCatalog(t)
	largest := snap.graph.Deployments["openai-gpt-5.6-sol"].MaxOutputTokens
	smallest := largest / 2
	for id, deployment := range snap.graph.Deployments {
		if deployment.ModelID == "gpt-5.6-sol" && !strings.HasPrefix(id, "openai-") {
			smaller := *deployment
			smaller.MaxOutputTokens = smallest
			snap.graph.Deployments[id] = &smaller
		}
	}
	// sent is the output limit that the provider gets, after the adapter's checks have left out
	// what the deployment goes without.
	sent := func(t *testing.T, resolution *ResolvedRequest) *int {
		t.Helper()
		resolution.KeepCarriedPreferences()
		request, err := resolution.ToBifrost(nil)
		if err != nil {
			t.Fatal(err)
		}
		if request.ChatRequest != nil {
			return request.ChatRequest.Params.MaxCompletionTokens
		}
		return request.ResponsesRequest.Params.MaxOutputTokens
	}
	for path, body := range map[string]string{
		"/v1/chat/completions": `{"model":"gpt-5.6-sol","messages":[{"role":"user","content":"hello"}],"max_tokens":%d}`,
		"/v1/responses":        `{"model":"gpt-5.6-sol","input":"hello","max_output_tokens":%d}`,
	} {
		t.Run(path, func(t *testing.T) {
			config := policyConfig(2)
			config.Routing.Query = orderedQuery(t, "", "azure-gpt-5.6-sol", "openai-gpt-5.6-sol")
			resolve := func(limit int) (*ResolvedRequest, error) {
				return ResolveRequest(RequestInput{
					Method: "POST", Path: path, Body: []byte(fmt.Sprintf(body, limit)), Policy: config,
					AvailableCredentials: map[string][]int{"azure": {1}, "openai": {2}},
				})
			}
			resolution, err := resolve(smallest + 1)
			if err != nil || resolution.Deployment.ID != "azure-gpt-5.6-sol" {
				t.Fatalf("resolution=%v err=%v, want the Azure deployment that the policy puts first", resolution, err)
			}
			next, err := resolution.NextPair(nil, AccountFailure)
			if err != nil || next.Deployment.ID != "openai-gpt-5.6-sol" {
				t.Fatalf("next=%v err=%v, want OpenAI", next, err)
			}
			if resolution.HeldOutputTokens() != smallest {
				t.Fatalf("held=%d, want the deployment maximum %d", resolution.HeldOutputTokens(), smallest)
			}
			if limit := sent(t, resolution); limit != nil || len(resolution.RawBody()["max_tokens"])+len(resolution.RawBody()["max_output_tokens"]) != 0 {
				t.Fatalf("sent %v with body %v, want no limit", limit, resolution.RawBody())
			}
			if next.HeldOutputTokens() != smallest+1 {
				t.Fatalf("next held=%d, want the client's limit %d", next.HeldOutputTokens(), smallest+1)
			}
			if limit := sent(t, next); limit == nil || *limit != smallest+1 {
				t.Fatalf("next sent %v, want the client's limit %d", limit, smallest+1)
			}

			// A limit above every deployment's maximum is a cap that each already meets.
			resolution, err = resolve(largest + 1)
			if err != nil || resolution.HeldOutputTokens() != smallest {
				t.Fatalf("resolution=%v err=%v, want the first deployment with its maximum held", resolution, err)
			}
			if limit := sent(t, resolution); limit != nil {
				t.Fatalf("sent %v, want no limit", limit)
			}
		})
	}
}

func TestUnusablePreferredProviderLeavesThePolicyOrder(t *testing.T) {
	snap := loadTestCatalog(t)

	openAI := *snap.graph.Deployments["openai-gpt-5.6-sol"]
	openAI.Routes = maps.Clone(openAI.Routes)
	for id, route := range openAI.Routes {
		route.Capabilities.Streaming = false
		openAI.Routes[id] = route
	}
	snap.graph.Deployments["openai-gpt-5.6-sol"] = &openAI

	chutes := *snap.graph.Deployments["chutes-glm-5.1"]
	chutes.ModelID = "gpt-5.6-sol"
	chutes.Upstream.Model = "gpt-5.6-sol"
	snap.graph.Deployments["chutes-gpt-5.6-sol"] = &chutes
	snap.index = newSelectorIndex(snap.graph)

	// OpenAI cannot stream here. The copied Chutes price is lower than every
	// Azure price, so it leads unless Azure is ranked first.
	for providerRule, want := range map[string]string{
		``:                                 "chutes-gpt-5.6-sol",
		`,"provider":{"order":["openai"]}`: "chutes-gpt-5.6-sol",
		`,"provider":{"order":["openai","azure"]}`: "azure-gpt-5.6-sol",
	} {
		resolution, err := ResolveRequest(RequestInput{
			Method: "POST",
			Path:   "/v1/chat/completions",
			Body:   []byte(`{"model":"gpt-5.6-sol","messages":[{"role":"user","content":"hello"}],"stream":true` + providerRule + `}`),
			Policy: policyConfig(3),
		})
		if err != nil || resolution.Deployment.ID != want {
			t.Fatalf("%q: resolution=%v err=%v, want %s", providerRule, resolution, err, want)
		}
	}
}

func TestServiceTierSpellingsSelectOneTier(t *testing.T) {
	loadTestCatalog(t)
	// Claude runs in several regions, so the request must choose one.
	multiRegion := `"policy":{"routing":{"filter":"deployment.upstream.inferenceGeo == 'global'"}}`
	source, err := policy.CompileSource([]byte(`{"delegation":{"requests":{"allow":["routing.filter"]}},"routing":{"sort":[{"by":"model.releaseDate","direction":"desc"},{"by":"blendedPrice(3, 1)"},{"by":"deployment.id"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		fields     string
		deployment string
		wire       schemas.BifrostServiceTier
		// requested is the tier that the record keeps as asked for.
		requested string
		err       error
	}{
		{fields: `"model":"provider:openai gpt-5.5"`, deployment: "openai-gpt-5.5-2026-04-23", wire: "default"},
		{fields: `"model":"provider:openai gpt-5.5","service_tier":"auto"`, deployment: "openai-gpt-5.5-2026-04-23", wire: "default"},
		{fields: `"model":"provider:openai gpt-5.5","service_tier":"standard"`, deployment: "openai-gpt-5.5-2026-04-23", wire: "default", requested: "standard"},
		{fields: `"model":"provider:openai gpt-5.5","service_tier":"priority"`, deployment: "openai-gpt-5.5-2026-04-23-fast", wire: "fast", requested: "fast"},
		{fields: `"model":"provider:openai gpt-5.5","service_tier":"flex"`, deployment: "openai-gpt-5.5-2026-04-23-flex", wire: "flex", requested: "flex"},
		{fields: `"model":"provider:azure gpt-5.6-sol","service_tier":"fast"`, deployment: "azure-gpt-5.6-sol-fast", wire: "priority", requested: "fast"},
		{fields: `"model":"provider:azure gpt-6-astra","service_tier":"flex"`, deployment: "azure-gpt-6-astra-flex", wire: "flex", requested: "flex"},
		{fields: `"model":"provider:openai gpt-6-astra","service_tier":"ultrafast"`, deployment: "openai-gpt-6-astra-ultrafast", wire: "ultrafast", requested: "ultrafast"},
		{fields: `"model":"provider:anthropic claude-opus-5","service_tier":"fast",` + multiRegion, deployment: "anthropic-claude-opus-5-fast", wire: "default", requested: "fast"},
		{fields: `"model":"provider:anthropic claude-opus-5","service_tier":"auto",` + multiRegion, deployment: "anthropic-claude-opus-5", wire: "auto"},
		{fields: `"model":"provider:azure claude-fable-5-1","service_tier":"default"`, deployment: "azure-claude-fable-5-1-v1-anthropic-hosted", requested: "standard"},
		// Azure sells Claude Fast as its own model, so the request names no tier.
		{fields: `"model":"provider:azure claude-opus-5-5","service_tier":"fast"`, deployment: "azure-claude-opus-5-5-v2-fast", requested: "fast"},
		// A route without the requested Fast or Ultrafast runs the model at the next tier down.
		{fields: `"model":"provider:openai gpt-5.6-sol","service_tier":"ultrafast"`, deployment: "openai-gpt-5.6-sol-fast", wire: "fast", requested: "ultrafast"},
		{fields: `"model":"provider:openai gpt-5.5","service_tier":"ultrafast"`, deployment: "openai-gpt-5.5-2026-04-23-fast", wire: "fast", requested: "ultrafast"},
		{fields: `"model":"deployment:openai-gpt-5.5-2026-04-23","service_tier":"fast"`, deployment: "openai-gpt-5.5-2026-04-23", wire: "default", requested: "fast"},
		{fields: `"model":"provider:anthropic claude-opus-4-8","service_tier":"flex"`, err: onlyAtTier("standard")},
		{fields: `"model":"deployment:openai-gpt-5.5-2026-04-23-flex","service_tier":"fast"`, err: onlyAtTier("flex")},
		{fields: `"model":"provider:openai gpt-5.5","service_tier":"scale"`, err: unsupportedValue("service_tier", "scale", tierWords)},
		{fields: `"model":"provider:anthropic claude-opus-4-8","service_tier":"standard_only"`, err: unsupportedValue("service_tier", "standard_only", tierWords)},
	} {
		resolution, err := ResolveRequest(RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(`{"input":"hello",` + test.fields + `}`), Policy: config})
		if test.err != nil {
			if !errors.Is(err, test.err) {
				t.Fatalf("%s error = %v, want %v", test.fields, err, test.err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("resolve %s: %v", test.fields, err)
		}
		wire := resolution.responses.ResponsesParameters.ServiceTier
		if resolution.Deployment.ID != test.deployment || (wire == nil) != (test.wire == "") || wire != nil && *wire != test.wire {
			t.Fatalf("%s selected %s with service_tier %v, want %s with %q", test.fields, resolution.Deployment.ID, wire, test.deployment, test.wire)
		}
		if requested := resolution.RequestedTier(); requested != test.requested {
			t.Fatalf("%s records %q as asked for, want %q", test.fields, requested, test.requested)
		}
	}
}

// onlyAtTier and onlyInMode are the refusals of a request that these tiers or this mode would serve.
func onlyAtTier(tiers string) APIError {
	refusal := ErrServiceTierUnavailable
	refusal.Message = "Your key can use the model only at service_tier " + tiers + "."
	return refusal
}

func onlyInMode(mode string) APIError {
	refusal := ErrReasoningModeUnavailable
	refusal.Message = "Your key can use the model only with reasoning.mode " + mode + "."
	return refusal
}

func TestReasoningModeSelectsDeployments(t *testing.T) {
	loadTestCatalog(t)
	allowing := func(deployments ...string) *policy.Config {
		config := policyConfig(2)
		config.Routing.Nodes = allowDeployments(deployments...)
		return config
	}
	for _, test := range []struct {
		fields     string
		config     *policy.Config
		deployment string
		effort     string
		err        error
	}{
		{fields: `"model":"provider:openai gpt-5.6-sol","reasoning":{"mode":"pro"}`, deployment: "openai-gpt-5.6-sol-pro"},
		{fields: `"model":"provider:openai gpt-5.6-sol","reasoning":{"mode":"standard","effort":"high"}`, deployment: "openai-gpt-5.6-sol", effort: "high"},
		{fields: `"model":"provider:openai gpt-5.6-sol","reasoning":{"mode":null}`, deployment: "openai-gpt-5.6-sol"},
		{fields: `"model":"provider:openai gpt-5.6-sol","reasoning":{"mode":"pro"},"service_tier":"flex"`, deployment: "openai-gpt-5.6-sol-pro-flex"},
		{fields: `"model":"provider:azure gpt-6-astra","reasoning":{"mode":"pro"}`, deployment: "azure-gpt-6-astra-pro"},
		{fields: `"model":"deployment:openai-gpt-5.6-sol-pro","reasoning":{"mode":"pro"}`, deployment: "openai-gpt-5.6-sol-pro"},
		// A group selects its newest model in the mode.
		{fields: `"model":"provider:openai group:gpt-6","reasoning":{"mode":"pro"}`, deployment: "openai-gpt-6.1-sol-pro"},
		{fields: `"model":"deployment:openai-gpt-5.6-sol-pro","reasoning":{"mode":"standard"}`, err: onlyInMode(ModePro)},
		{fields: `"model":"deployment:openai-gpt-5.6-sol","reasoning":{"mode":"pro"}`, err: onlyInMode(ModeStandard)},
		{fields: `"model":"provider:openai gpt-5.5","reasoning":{"mode":"pro"}`, err: onlyInMode(ModeStandard)},
		{fields: `"model":"group:claude","reasoning":{"mode":"pro"}`, err: onlyInMode(ModeStandard)},
		// The mode applies before the tier.
		{fields: `"model":"provider:openai gpt-5.5","reasoning":{"mode":"pro"},"service_tier":"ultrafast"`, err: onlyInMode(ModeStandard)},
		{fields: `"model":"provider:openai gpt-6-astra","reasoning":{"mode":"pro"},"service_tier":"ultrafast"`, deployment: "openai-gpt-6-astra-pro-fast"},
		{fields: `"model":"provider:openai gpt-5.6-sol","reasoning":{"mode":"turbo"}`, err: unsupportedValue("reasoning.mode", "turbo", modeWords)},
		{fields: `"model":"provider:openai gpt-5.6-sol","reasoning":{"mode":1}`, err: invalidField("reasoning.mode", json.RawMessage("1"), "a string")},
		// A key that allows only some deployments names the field that its allowed nodes exclude.
		{fields: `"model":"provider:openai gpt-5.6-sol","reasoning":{"mode":"pro"},"service_tier":"flex"`, config: allowing("deployment:openai-gpt-5.6-sol-pro"), err: onlyAtTier("standard")},
		{fields: `"model":"provider:openai gpt-5.6-sol","reasoning":{"mode":"pro"},"service_tier":"flex"`, config: allowing("deployment:openai-gpt-5.6-sol-flex"), err: onlyInMode(ModeStandard)},
		{fields: `"model":"provider:openai gpt-5.6-sol","reasoning":{"mode":"standard"}`, config: allowing("deployment:openai-gpt-5.6-sol-pro"), err: onlyInMode(ModePro)},
		// A field that the request leaves out selects standard mode and the Standard tier, so the refusal
		// says what to write in it.
		{fields: `"model":"provider:openai gpt-5.6-sol"`, config: allowing("deployment:openai-gpt-5.6-sol-pro"), err: onlyInMode(ModePro)},
		{fields: `"model":"provider:openai gpt-5.6-sol","reasoning":{"mode":"pro"}`, config: allowing("deployment:openai-gpt-5.6-sol-pro-flex"), err: onlyAtTier("flex")},
		{fields: `"model":"provider:openai gpt-5.6-sol","reasoning":{"mode":"pro"},"service_tier":"fast"`, config: allowing("deployment:openai-gpt-5.6-sol-pro-flex"), err: onlyAtTier("flex")},
		// A key that can use no Claude model gets no mode named.
		{fields: `"model":"group:claude","reasoning":{"mode":"pro"}`, config: allowing("deployment:openai-gpt-5.6-sol"), err: ErrModelUnavailable},
	} {
		config := test.config
		if config == nil {
			config = policyConfig(3)
		}
		resolution, err := ResolveRequest(RequestInput{Method: "POST", Path: "/v1/responses", Body: []byte(`{"input":"hello",` + test.fields + `}`), Policy: config})
		if test.err != nil {
			if !errors.Is(err, test.err) {
				t.Fatalf("%s error = %v, want %v", test.fields, err, test.err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("resolve %s: %v", test.fields, err)
		}
		// The deployment owns the mode that reaches the provider.
		var mode, effort string
		if reasoning := resolution.responses.ResponsesParameters.Reasoning; reasoning != nil {
			mode, effort = ptrValue(reasoning.Mode), ptrValue(reasoning.Effort)
		}
		if resolution.Deployment.ID != test.deployment || mode != resolution.Deployment.Upstream.ReasoningMode || effort != test.effort {
			t.Fatalf("%s selected %s with mode %q and effort %q, want %s with effort %q", test.fields, resolution.Deployment.ID, mode, effort, test.deployment, test.effort)
		}
	}
	// Chat Completions select a mode too. A deployment that takes only Responses gets its own mode
	// through the translation, and no mode reaches a deployment that takes Chat Completions.
	chat := func(mode string) *ResolvedRequest {
		t.Helper()
		resolution, err := ResolveRequest(RequestInput{
			Method: "POST",
			Path:   "/v1/chat/completions",
			Body:   []byte(`{"model":"provider:openai gpt-5.6-sol","messages":[{"role":"user","content":"hello"}],"reasoning":{"mode":"` + mode + `"}}`),
		})
		if err != nil {
			t.Fatalf("resolve Chat Completions in %s mode: %v", mode, err)
		}
		return resolution
	}
	if standard := chat("standard"); standard.Deployment.ID != "openai-gpt-5.6-sol" || standard.Bridged() || standard.chat.Reasoning != nil {
		t.Fatalf("standard mode selected %s with reasoning %+v", standard.Deployment.ID, standard.chat.Reasoning)
	}
	pro := chat("pro")
	if pro.Deployment.ID != "openai-gpt-5.6-sol-pro" || !pro.Bridged() || pro.chat.Reasoning != nil {
		t.Fatalf("pro mode selected %s with reasoning %+v", pro.Deployment.ID, pro.chat.Reasoning)
	}
	if err := pro.Translate(); err != nil {
		t.Fatal(err)
	}
	if reasoning := pro.responses.Reasoning; reasoning == nil || ptrValue(reasoning.Mode) != ModePro {
		t.Fatalf("translated reasoning = %+v", reasoning)
	}
}

func ptrValue[T any](value *T) T {
	var zero T
	if value == nil {
		return zero
	}
	return *value
}

func TestAzureGPT56PriorityAndProAreIndependentDeploymentAxes(t *testing.T) {
	loadTestCatalog(t)
	for _, tier := range []string{"sol", "terra"} {
		model := "gpt-5.6-" + tier
		priorityID := "azure-" + model + "-fast"
		for _, serviceTier := range []string{"fast", "priority"} {
			resolution, err := ResolveRequest(RequestInput{
				Method: "POST",
				Path:   "/v1/responses",
				Body:   []byte(`{"model":"` + model + `","provider":"azure","input":"hello","service_tier":"` + serviceTier + `"}`),
			})
			if err != nil {
				t.Fatalf("resolve Azure %s %s request: %v", model, serviceTier, err)
			}
			if resolution.Deployment.ID != priorityID ||
				resolution.Deployment.Upstream.ServiceTier != TierFast ||
				resolution.Deployment.Upstream.ReasoningMode != "" {
				t.Fatalf("unexpected Azure Priority deployment: %#v", resolution.Deployment)
			}
			request, err := resolution.ToBifrost(schemas.NewBifrostContext(t.Context(), schemas.NoDeadline))
			if err != nil || request.ResponsesRequest == nil ||
				request.ResponsesRequest.Params.ServiceTier == nil ||
				*request.ResponsesRequest.Params.ServiceTier != schemas.BifrostServiceTierPriority {
				t.Fatalf("Azure Priority did not reach the provider request: request=%#v err=%v", request, err)
			}
		}

		proPriorityID := "azure-" + model + "-pro-fast"
		resolution, err := ResolveRequest(RequestInput{
			Method: "POST",
			Path:   "/v1/responses",
			Body:   []byte(`{"model":"deployment:azure-` + model + `-pro-fast","input":"hello"}`),
		})
		if err != nil {
			t.Fatalf("resolve Azure Pro Priority deployment: %v", err)
		}
		if resolution.Deployment.ID != proPriorityID ||
			resolution.Deployment.Upstream.ReasoningMode != "pro" ||
			resolution.Deployment.Upstream.ServiceTier != TierFast {
			t.Fatalf("unexpected Azure Pro Priority deployment: %#v", resolution.Deployment)
		}
		request, err := resolution.ToBifrost(schemas.NewBifrostContext(t.Context(), schemas.NoDeadline))
		if err != nil || request.ResponsesRequest == nil ||
			request.ResponsesRequest.Params.Reasoning == nil ||
			request.ResponsesRequest.Params.Reasoning.Mode == nil ||
			*request.ResponsesRequest.Params.Reasoning.Mode != "pro" ||
			request.ResponsesRequest.Params.ServiceTier == nil ||
			*request.ResponsesRequest.Params.ServiceTier != schemas.BifrostServiceTierPriority {
			t.Fatalf("Azure Pro Priority axes did not reach the provider request: request=%#v err=%v", request, err)
		}

		actual := ranAtStandard(schemas.Azure, resolution.Deployment)
		if actual.ID != "azure-"+model+"-pro" ||
			actual.Hosting != resolution.Deployment.Hosting ||
			actual.Upstream.DeploymentType != resolution.Deployment.Upstream.DeploymentType {
			t.Fatalf("Azure Priority downgrade lost Pro, host, or deployment type: %#v", actual)
		}
	}

	// A named deployment without Priority runs at its own Standard tier, as Azure runs Priority
	// at Standard above its ramp rate.
	for _, model := range []string{"azure-gpt-5.6-luna", "azure-gpt-5.6-luna-pro"} {
		resolution, err := ResolveRequest(RequestInput{
			Method: "POST",
			Path:   "/v1/responses",
			Body:   []byte(`{"model":"deployment:` + model + `","input":"hello","service_tier":"priority"}`),
		})
		if err != nil || resolution.Deployment.ID != model || resolution.responses.ResponsesParameters.ServiceTier == nil ||
			*resolution.responses.ResponsesParameters.ServiceTier != "default" {
			t.Fatalf("%s Priority = %v, %v, want it at Standard", model, resolution, err)
		}
	}
}

func TestAzureClaudeUsesNativeRoute(t *testing.T) {
	loadTestCatalog(t)
	for _, input := range []RequestInput{
		{
			Method: "POST",
			Path:   "/v1/chat/completions",
			Body:   []byte(`{"model":"provider:azure claude-fable-5-1","messages":[{"role":"user","content":"hello"}],"max_completion_tokens":8192}`),
		},
		{
			Method: "POST",
			Path:   "/v1/responses",
			Body:   []byte(`{"model":"provider:azure claude-fable-5-1","input":"hello","max_output_tokens":8192}`),
		},
	} {
		resolution, err := ResolveRequest(input)
		if err != nil {
			t.Fatalf("resolve Azure Claude request: %v", err)
		}
		if resolution.Provider != schemas.Azure || resolution.Deployment.ID != "azure-claude-fable-5-1-v1-anthropic-hosted" ||
			resolution.Deployment.RouteID != "azure-anthropic-messages" {
			t.Fatalf("unexpected Azure Claude resolution: %#v", resolution)
		}
	}
}

func TestGPT56ReasoningEffortsFollowTheSelectedRoute(t *testing.T) {
	loadTestCatalog(t)
	for _, test := range []struct {
		provider schemas.ModelProvider
		model    string
	}{
		{provider: schemas.OpenAI, model: "deployment:openai-gpt-5.6-sol"},
		{provider: schemas.Azure, model: "deployment:azure-gpt-5.6-sol"},
	} {
		chat, ok := testDeploymentForRoute(test.provider, test.model, RouteChat)
		if !ok || !slices.Equal(chat.ReasoningEfforts, []string{"low", "medium", "high", "xhigh"}) {
			t.Fatalf("%s Chat reasoning efforts = %#v", test.model, chat.ReasoningEfforts)
		}
		responses, ok := testDeploymentForRoute(test.provider, test.model, RouteResponses)
		if !ok || !slices.Equal(responses.ReasoningEfforts, []string{"low", "medium", "high", "xhigh", "max"}) {
			t.Fatalf("%s Responses reasoning efforts = %#v", test.model, responses.ReasoningEfforts)
		}
	}

	// A Chat Completions request for max goes through Responses, unless Responses cannot carry
	// another of its fields.
	for fields, want := range map[string]string{``: "max", `,"stop":["END"]`: "xhigh"} {
		resolution, err := ResolveRequest(RequestInput{
			Method: "POST",
			Path:   "/v1/chat/completions",
			Body:   []byte(`{"model":"deployment:azure-gpt-5.6-sol","messages":[{"role":"user","content":"hello"}],"reasoning":{"effort":"max"}` + fields + `}`),
		})
		if err != nil {
			t.Fatalf("resolve Azure GPT-5.6 Chat request: %v", err)
		}
		if effort, ok := resolution.ReasoningEffort(); !ok || effort != want {
			t.Fatalf("Azure GPT-5.6 Chat max effort with %q = %q, present=%v, want %s", fields, effort, ok, want)
		}
	}

	resolution, err := ResolveRequest(RequestInput{
		Method: "POST",
		Path:   "/v1/responses",
		Body:   []byte(`{"model":"deployment:azure-gpt-5.6-sol","input":"hello","reasoning":{"effort":"max"}}`),
	})
	if err != nil {
		t.Fatalf("resolve Azure GPT-5.6 Responses request: %v", err)
	}
	if resolution.responses == nil || resolution.responses.ResponsesParameters.Reasoning == nil ||
		resolution.responses.ResponsesParameters.Reasoning.Effort == nil ||
		*resolution.responses.ResponsesParameters.Reasoning.Effort != "max" {
		t.Fatalf("Azure GPT-5.6 Responses did not preserve max: %#v", resolution.responses)
	}
}

func TestDeploymentLifecycleCutoffsFailClosed(t *testing.T) {
	now := time.Date(2026, time.July, 27, 12, 0, 0, 0, time.UTC)
	for name, deployment := range map[string]*compiledDeployment{
		"active": {
			RetirementDate: nil,
		},
		"future retirement": {
			RetirementDate: new("2026-07-28"),
		},
	} {
		if !deploymentAvailableAt(deployment, now) {
			t.Fatalf("%s deployment was unavailable", name)
		}
	}
	for name, deployment := range map[string]*compiledDeployment{
		"retired": {
			RetirementDate: new("2026-07-23"),
		},
	} {
		if deploymentAvailableAt(deployment, now) {
			t.Fatalf("%s deployment remained available", name)
		}
	}
}

func TestRetiredAnthropicOpus41IsNotRoutableOrListed(t *testing.T) {
	loadTestCatalog(t)
	for _, selector := range []string{
		"claude-opus-4-1",
		"claude-opus-4.1",
		"anthropic-claude-opus-4-1-20250805",
	} {
		if deployment, ok := testDeploymentForRoute(schemas.Anthropic, selector, RouteChat); ok {
			t.Fatalf("retired selector %q remained routable: %#v", selector, deployment)
		}
	}

	for _, model := range activeState().publicModels(time.Now()).Data {
		if strings.Contains(model.ID, "claude-opus-4-1") || model.ID == "claude-opus-4.1" {
			t.Fatalf("retired Claude Opus 4.1 selector remained listed: %q", model.ID)
		}
	}
}

func TestRequestedTierMovesOnlyModelSelectors(t *testing.T) {
	loadTestCatalog(t)
	for tier, want := range map[string]string{TierFlex: "openai-gpt-5.5-2026-04-23-flex", TierFast: "openai-gpt-5.5-2026-04-23-fast"} {
		if deployment, ok := testDeploymentAt(schemas.OpenAI, "gpt-5.5-2026-04-23", RouteResponses, variant{tier: tier}); !ok || deployment.ID != want {
			t.Fatalf("%s request selected %#v, want %s", tier, deployment, want)
		}
	}
	for _, selector := range []string{"deployment:openai-gpt-5.5-2026-04-23", "deployment:openai-gpt-5.5-2026-04-23-fast"} {
		if deployment, ok := testDeploymentAt(schemas.OpenAI, selector, RouteResponses, variant{tier: TierFlex}); ok {
			t.Fatalf("a requested tier retargeted the exact selector %s to %s", selector, deployment.ID)
		}
	}
	fastUS, ok := testDeploymentForRoute(schemas.Anthropic, "deployment:anthropic-claude-opus-5-fast-us", RouteResponses)
	if !ok {
		t.Fatal("Claude Opus 5 Fast US is missing")
	}
	if standardUS := ranAtStandard(schemas.Anthropic, fastUS); standardUS.ID != "anthropic-claude-opus-5-us" {
		t.Fatalf("Standard sibling of %s = %#v, want anthropic-claude-opus-5-us", fastUS.ID, standardUS)
	}
	// Azure's Claude Fast model has its own name but is the same deployment at another tier.
	azureFastUS, ok := testDeploymentForRoute(schemas.Azure, "deployment:azure-claude-opus-5-5-v2-fast-us", RouteResponses)
	if !ok {
		t.Fatal("Azure Claude Opus 5.5 Fast US is missing")
	}
	if standardUS := ranAtStandard(schemas.Azure, azureFastUS); standardUS.ID != "azure-claude-opus-5-5-v2-us" {
		t.Fatalf("Standard sibling of %s = %#v, want azure-claude-opus-5-5-v2-us", azureFastUS.ID, standardUS)
	}
}

// Only the policy decides which model of a group serves: no hidden rule picks
// the newest one. The test default sorts by release date, then price.
func TestGroupsFollowThePolicyOrder(t *testing.T) {
	loadTestCatalog(t)
	openAI, anthropic := map[string][]int{"openai": {0}}, map[string][]int{"anthropic": {0}}
	for _, test := range []struct {
		body        string
		credentials map[string][]int
		policy      string
		deployment  string
		code        string
		// held lists the account options that the credentials hold.
		held []string
	}{
		// gpt-5.5 is OpenAI's alias of its snapshot, and the group needs group:.
		{body: `{"model":"gpt-5.5","input":"hello"}`, credentials: openAI, deployment: "openai-gpt-5.5-2026-04-23"},
		{body: `{"model":"group:gpt-6","input":"hello"}`, credentials: openAI, deployment: "openai-gpt-6.1-sol"},
		// GPT-6.1 Sol's version for healthcare is newer, so an order by date alone takes it.
		{
			body:        `{"model":"group:gpt-6","input":"hello"}`,
			credentials: openAI,
			policy:      `{"routing":{"sort":[{"by":"model.releaseDate","direction":"desc"},{"by":"deployment.id"}]}}`,
			deployment:  "openai-gpt-6.1-sol-healthcare",
		},
		{body: `{"model":"provider:openai group:gpt-6","input":"hello"}`, credentials: openAI, deployment: "openai-gpt-6.1-sol"},
		{body: `{"model":"group:gpt-6","input":"hello","service_tier":"flex"}`, credentials: openAI, deployment: "openai-gpt-6.1-sol-flex"},
		{body: `{"model":"provider:anthropic group:gpt-6","input":"hello"}`, code: ErrModelUnavailable.Code},
		{body: `{"model":"gpt-6","input":"hello"}`, credentials: openAI, code: "invalid_request"},
		// Every Claude Mythos deployment requires an account option, so the group serves only the
		// credentials that hold it.
		{body: `{"model":"group:claude-mythos","input":"hello"}`, credentials: anthropic, code: ErrByokAccountOption.Code},
		{body: `{"model":"group:claude-mythos","input":"hello"}`, credentials: anthropic, held: []string{"claude-mythos-access"}, deployment: "anthropic-claude-mythos-5-1"},
		// Without a sort, the models of a group tie.
		{body: `{"model":"group:gpt-5.6","input":"hello"}`, credentials: openAI, policy: `{}`, code: ErrModelAmbiguous.Code},
		// GPT-5.6 Luna, Sol and Terra share a release date, so price decides for the group, while
		// gpt-5.6 alone names GPT-5.6 Sol, as at OpenAI.
		{body: `{"model":"group:gpt-5.6","input":"hello"}`, credentials: openAI, deployment: "openai-gpt-5.6-luna"},
		{body: `{"model":"gpt-5.6","input":"hello"}`, credentials: openAI, policy: `{}`, deployment: "openai-gpt-5.6-sol"},
		{
			body:        `{"model":"group:gpt-5.6","input":"hello"}`,
			credentials: openAI,
			policy:      `{"routing":{"sort":[{"by":"blendedPrice(3, 1)","direction":"asc"}]}}`,
			deployment:  "openai-gpt-5.6-luna",
		},
		// A price sort alone picks the cheapest Claude, whatever its age.
		{
			body:        `{"model":"group:claude","input":"hello"}`,
			credentials: anthropic,
			policy:      `{"routing":{"sort":[{"by":"blendedPrice(3, 1)"},{"by":"deployment.id"}]}}`,
			deployment:  "anthropic-claude-haiku-5-5",
		},
		{
			body:        `{"model":"group:claude","input":"hello"}`,
			credentials: anthropic,
			policy:      `{"routing":{"filter":"'claude-opus' in model.groupIds","sort":[{"by":"model.releaseDate","direction":"desc"},{"by":"blendedPrice(3, 1)"},{"by":"deployment.id"}]}}`,
			deployment:  "anthropic-claude-opus-5-5",
		},
	} {
		config := policyConfig(3)
		if test.policy != "" {
			source, err := policy.CompileSource([]byte(test.policy))
			if err != nil {
				t.Fatal(err)
			}
			if config, err = policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}}); err != nil {
				t.Fatal(err)
			}
		}
		resolved, err := ResolveRequest(RequestInput{
			AvailableCredentials: test.credentials,
			Body:                 []byte(test.body),
			Method:               "POST",
			Path:                 "/v1/responses",
			Policy:               config,
			CredentialOptions:    func(schemas.ModelProvider, int, Deployment) []string { return test.held },
		})
		if test.code != "" {
			if err == nil || PublicError(err).Code != test.code {
				t.Fatalf("%s: want %s, got %#v, %v", test.body, test.code, resolved, err)
			}
			continue
		}
		if err != nil || resolved.Deployment.ID != test.deployment {
			t.Fatalf("%s: want %s, got %#v, %v", test.body, test.deployment, resolved, err)
		}
	}

	listed := map[string]bool{}
	for _, model := range activeState().publicModels(time.Now()).Data {
		listed[model.ID] = true
	}
	// Every group with an available deployment is listed as group:<id>, even one whose newest
	// models share a release date, since policies choose, and one whose deployments all require an
	// account option, since a credential can hold it. An alias that shares a group's ID is listed
	// as itself as well.
	for selector, want := range map[string]bool{
		"gpt-5.5": true, "group:gpt-5.5": true, "group:gpt-6": true, "gpt-6": false, "gpt-5.6": true,
		"group:gpt-5.6": true, "group:claude-mythos": true, "claude-haiku-4-5-20251001": true,
		// A spelling of an ID needs no entry of its own.
		"claude-4.5-haiku": false,
		// A deployment is listed in the one form that the model field takes.
		"deployment:openai-gpt-5.6-sol": true, "openai-gpt-5.6-sol": false,
	} {
		if listed[selector] != want {
			t.Fatalf("/v1/models lists %s: %t, want %t", selector, listed[selector], want)
		}
	}
}

// A model has the smallest limits of the deployments that a request with nothing but its name can reach. A Fast one,
// which only a request for the tier or its own name reaches, does not count. What one of them reads, the model takes,
// and its efforts are those that it tells apart. A group and auto stand for their newest model, the first by ID among
// several.
func TestTheModelListStatesWhatARequestCanCountOn(t *testing.T) {
	snap, listed := loadTestCatalog(t), map[string]PublicModel{}
	for _, model := range snap.publicModels(time.Now()).Data {
		listed[model.ID] = model
	}
	for name, want := range map[string]struct {
		context, output int
		input           []string
		efforts         []string // nil for a model that does not reason
	}{
		"gpt-5.5":                                   {922_000, 128_000, []string{"file", "image", "text"}, []string{"none", "low", "medium", "high", "xhigh"}},
		"deployment:openai-gpt-5.5-2026-04-23":      {1_050_000, 128_000, []string{"file", "image", "text"}, []string{"none", "low", "medium", "high", "xhigh"}},
		"deployment:openai-gpt-5.5-2026-04-23-fast": {272_000, 128_000, []string{"file", "image", "text"}, []string{"none", "low", "medium", "high", "xhigh"}},
		// Two deployments differ in the output that they write.
		"glm-5.2": {1_048_576, 65_535, []string{"text"}, []string{"none", "high", "max"}},
		// It takes a budget, which each effort is another share of.
		"claude-haiku-4-5": {200_000, 64_000, []string{"file", "image", "text"}, []string{"none", "minimal", "low", "medium", "high", "xhigh", "max"}},
		// It always reasons.
		"claude-fable-5": {1_000_000, 128_000, []string{"file", "image", "text"}, []string{"low", "medium", "high", "xhigh", "max"}},
		// It always reasons and has no setting for how much.
		"deployment:chutes-ergo":                   {1_048_576, 131_072, []string{"text"}, []string{}},
		"deployment:azure-mistral-large-2512-v1":   {262_144, 262_144, []string{"image", "text"}, nil},
		"deployment:google-cloud-gemini-3.5-flash": {1_048_576, 65_536, []string{"audio", "file", "image", "text", "video"}, []string{"minimal", "low", "medium", "high"}},
	} {
		model := listed[name]
		var efforts []string
		if model.Reasoning != nil {
			efforts = model.Reasoning.SupportedEfforts
		}
		if model.ContextLength != want.context || model.MaxOutputTokens != want.output || !slices.Equal(model.Architecture.InputModalities, want.input) ||
			!slices.Equal(model.Architecture.OutputModalities, []string{"text"}) || !slices.Equal(efforts, want.efforts) || (model.Reasoning == nil) != (want.efforts == nil) {
			t.Errorf("%s = %+v with the efforts %v, want %+v", name, model, efforts, want)
		}
	}

	// A group shows its newest model. One that needs a provider's approval, or that was made from another, shows only
	// where the group has no other.
	open := map[string]bool{}
	for _, deployment := range snap.graph.Deployments {
		open[deployment.ModelID] = open[deployment.ModelID] || len(deployment.RequiredAccountOptions) == 0
	}
	newest, ranks := map[string]PublicModel{}, map[string][]int64{}
	for _, modelID := range slices.Sorted(maps.Keys(snap.graph.Models)) {
		model, serves := listed[modelID]
		if !serves {
			continue
		}
		rank := []int64{0, 0, model.Created}
		if open[modelID] {
			rank[0] = 1
		}
		if len(snap.graph.Models[modelID].BaseModelIDs) == 0 {
			rank[1] = 1
		}
		names := []string{"auto"}
		for _, groupID := range snap.graph.Models[modelID].GroupIDs {
			names = append(names, "group:"+groupID)
		}
		for _, name := range names {
			if slices.Compare(ranks[name], rank) < 0 {
				newest[name], ranks[name] = model, rank
			}
		}
	}
	for name, want := range newest {
		if want.ID = name; name == "auto" {
			want.OwnedBy = "stogas"
		}
		if !reflect.DeepEqual(listed[name], want) {
			t.Errorf("%s is listed as %+v, want %+v", name, listed[name], want)
		}
	}
	if len(newest) < 20 {
		t.Fatalf("the test catalog has only %d groups", len(newest))
	}
}

// A model that no longer serves is not found, for the reason that a request for it would hear, and a gateway without a
// catalog does not say that a model is missing.
func TestAModelThatServesNothingIsNotFound(t *testing.T) {
	useFallback(t)
	for name, want := range map[string]APIError{
		"claude-opus-4-1": {Code: "model_retired", Message: "The requested model retired on 2026-08-05. Choose another model."},
		"gpt-9":           {Code: "model_not_found", Message: "The catalog has no model gpt-9. GET /v1/models lists the IDs."},
	} {
		want.StatusCode, want.Type, want.Param = http.StatusNotFound, ErrorTypeInvalidRequest, "model"
		if model, err := DescribeModel(name); err != error(want) {
			t.Errorf("%q = %+v, %#v, want %#v", name, model, err, want)
		}
	}
	active.Store(nil)
	if model, err := DescribeModel("gpt-5.5"); err != error(ErrCatalogUnavailable) {
		t.Errorf("without a catalog = %+v, %#v", model, err)
	}
}

// testdata/names.json says which names are one and which are two. The rule stands twice, here and in
// the catalog's own build, whose tests of the same table keep the two alike.
func TestNamesMatchAsTheTableSays(t *testing.T) {
	raw, err := os.ReadFile("testdata/names.json")
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		Same      [][]string
		Different [][2]string
	}
	if err := json.Unmarshal(raw, &table); err != nil || len(table.Same) == 0 || len(table.Different) == 0 {
		t.Fatalf("read the table: %v", err)
	}
	for _, names := range table.Same {
		for _, name := range names[1:] {
			if nameKey(name) != nameKey(names[0]) {
				t.Errorf("%s and %s are two names: %s, %s", names[0], name, nameKey(names[0]), nameKey(name))
			}
		}
	}
	for _, names := range table.Different {
		if nameKey(names[0]) == nameKey(names[1]) {
			t.Errorf("%s and %s are one name: %s", names[0], names[1], nameKey(names[0]))
		}
	}
}

// testdata/reasoning-efforts.json says what each effort of a request runs as: for every set of
// levels that a deployment can have, and for a model of every form, where source is the page on
// which the author publishes the same. The Playground, which shows it before a request, tests its own
// copy of the rule against this table.
func TestEffortsRunAsTheTableSays(t *testing.T) {
	raw, err := os.ReadFile("testdata/reasoning-efforts.json")
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		Levels map[string]string
		Models []struct {
			Name, Reasoning, Runs  string
			ReasoningEfforts       []string
			ReasoningEffortAliases map[string]string
			ReasoningMaxTokens     bool
		}
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	check := func(name string, deployment Deployment, want string) {
		var runs []string
		for _, effort := range append([]string{"none"}, policy.ReasoningEfforts...) {
			got, err := normalizeReasoningEffort(effort, deployment, 64000)
			switch {
			case err != nil:
				t.Fatalf("%s at %s: %v", name, effort, err)
			case got.Effort != nil:
				runs = append(runs, *got.Effort)
			case got.MaxTokens != nil:
				runs = append(runs, "budget")
			case got.Enabled == nil:
				runs = append(runs, "-")
			case *got.Enabled:
				runs = append(runs, "on")
			default:
				runs = append(runs, "none")
			}
		}
		if got := strings.Join(runs, " "); got != want {
			t.Errorf("%s runs none and each level as\n%s, want\n%s", name, got, want)
		}
	}
	if sets := 1<<len(policy.ReasoningEfforts) - 1; len(table.Levels) != sets {
		t.Errorf("the table has %d sets of levels, want %d", len(table.Levels), sets)
	}
	for levels, want := range table.Levels {
		// A model that always reasons serves none as its lowest level.
		lowest, _, _ := strings.Cut(want, " ")
		check(levels, Deployment{Reasoning: "required", ReasoningEfforts: strings.Split(levels, ",")}, lowest+" "+want)
	}
	for _, model := range table.Models {
		deployment := Deployment{Reasoning: model.Reasoning, ReasoningEfforts: model.ReasoningEfforts, ReasoningEffortAliases: model.ReasoningEffortAliases}
		if model.ReasoningMaxTokens {
			deployment.ReasoningMaxTokens = &ReasoningMaxTokens{Minimum: 1024, Maximum: 32000}
		}
		check(model.Name, deployment, model.Runs)
	}
}

// A reasoning control only tunes how much the model thinks, so each deployment serves each control
// with the nearest setting that it has, and no control keeps a request from a deployment.
func TestEveryDeploymentServesEveryReasoningControlWithItsNearestSetting(t *testing.T) {
	levels := []string{"low", "medium", "high"}
	budget := &ReasoningMaxTokens{Minimum: 1024, Maximum: 32000}
	nothing := normalizedReasoning{}
	effort := func(value string) normalizedReasoning { return normalizedReasoning{Effort: &value} }
	tokens := func(value int) normalizedReasoning { return normalizedReasoning{MaxTokens: &value} }
	enabled := func(value bool) normalizedReasoning { return normalizedReasoning{Enabled: &value} }
	same := func(got, want normalizedReasoning) bool {
		equal := func(a, b any) bool { return fmt.Sprint(a) == fmt.Sprint(b) }
		deref := func(r normalizedReasoning) []any {
			out := []any{nil, nil, nil}
			if r.Effort != nil {
				out[0] = *r.Effort
			}
			if r.Enabled != nil {
				out[1] = *r.Enabled
			}
			if r.MaxTokens != nil {
				out[2] = *r.MaxTokens
			}
			return out
		}
		return equal(deref(got), deref(want))
	}
	for _, test := range []struct {
		name       string
		deployment Deployment
		limit      int
		normalize  func(Deployment, int) (normalizedReasoning, error)
		want       normalizedReasoning
	}{
		{"an effort for a model without reasoning", Deployment{Reasoning: "unsupported"}, 64000,
			func(d Deployment, limit int) (normalizedReasoning, error) {
				return normalizeReasoningEffort("high", d, limit)
			}, nothing},
		{"a switch for a model without reasoning", Deployment{Reasoning: "unsupported"}, 64000,
			func(d Deployment, limit int) (normalizedReasoning, error) {
				return normalizeReasoningEnabled(true, d, limit)
			}, nothing},
		{"a budget for a model without reasoning", Deployment{Reasoning: "unsupported"}, 64000,
			func(d Deployment, limit int) (normalizedReasoning, error) {
				return normalizeReasoningMaxTokens(4096, d, limit)
			}, nothing},
		{"none for a model that always reasons at a level", Deployment{Reasoning: "required", ReasoningEfforts: levels}, 64000,
			func(d Deployment, limit int) (normalizedReasoning, error) {
				return normalizeReasoningEffort("none", d, limit)
			}, effort("low")},
		{"none for a model that always reasons inside a budget", Deployment{Reasoning: "required", ReasoningMaxTokens: budget}, 64000,
			func(d Deployment, limit int) (normalizedReasoning, error) {
				return normalizeReasoningEffort("none", d, limit)
			}, tokens(1024)},
		{"an effort for a model that always reasons without a setting", Deployment{Reasoning: "required"}, 64000,
			func(d Deployment, limit int) (normalizedReasoning, error) {
				return normalizeReasoningEffort("high", d, limit)
			}, nothing},
		{"a small budget for a model with levels", Deployment{Reasoning: "optional", ReasoningEfforts: levels}, 64000,
			func(d Deployment, limit int) (normalizedReasoning, error) {
				return normalizeReasoningMaxTokens(4096, d, limit)
			}, effort("low")},
		{"a middle budget for a model with levels", Deployment{Reasoning: "optional", ReasoningEfforts: levels}, 64000,
			func(d Deployment, limit int) (normalizedReasoning, error) {
				return normalizeReasoningMaxTokens(27788, d, limit)
			}, effort("medium")},
		{"a large budget for a model with levels", Deployment{Reasoning: "optional", ReasoningEfforts: levels}, 64000,
			func(d Deployment, limit int) (normalizedReasoning, error) {
				return normalizeReasoningMaxTokens(51404, d, limit)
			}, effort("high")},
		{"a budget for a model with a switch", Deployment{Reasoning: "optional"}, 64000,
			func(d Deployment, limit int) (normalizedReasoning, error) {
				return normalizeReasoningMaxTokens(4096, d, limit)
			}, enabled(true)},
		{"a budget below the deployment's minimum", Deployment{Reasoning: "optional", ReasoningMaxTokens: budget}, 64000,
			func(d Deployment, limit int) (normalizedReasoning, error) {
				return normalizeReasoningMaxTokens(500, d, limit)
			}, tokens(1024)},
		{"a budget above the deployment's maximum", Deployment{Reasoning: "optional", ReasoningMaxTokens: budget}, 64000,
			func(d Deployment, limit int) (normalizedReasoning, error) {
				return normalizeReasoningMaxTokens(50000, d, limit)
			}, tokens(32000)},
		{"an effort with no room for the smallest budget", Deployment{Reasoning: "optional", ReasoningMaxTokens: budget}, 1024,
			func(d Deployment, limit int) (normalizedReasoning, error) {
				return normalizeReasoningEffort("low", d, limit)
			}, effort("none")},
		{"a budget with no room for the smallest budget", Deployment{Reasoning: "optional", ReasoningMaxTokens: budget}, 800,
			func(d Deployment, limit int) (normalizedReasoning, error) {
				return normalizeReasoningMaxTokens(500, d, limit)
			}, effort("none")},
	} {
		if got, err := test.normalize(test.deployment, test.limit); err != nil || !same(got, test.want) {
			t.Errorf("%s: %+v, err=%v", test.name, got, err)
		}
	}
	// A model that must reason cannot answer inside an output limit below its smallest budget.
	if _, err := normalizeReasoningEffort("low", Deployment{Reasoning: "required", ReasoningMaxTokens: budget}, 1024); err == nil {
		t.Fatal("a model that always reasons took an output limit below its smallest reasoning budget")
	}
}

// A deployment that takes a budget but no levels gets each positive effort as its share of the output
// token limit above the minimum, so the effort reaches every provider as the same number.
func TestReasoningEffortSelectsABudgetWhereADeploymentHasNoLevels(t *testing.T) {
	budgeted := Deployment{Reasoning: "optional", ReasoningMaxTokens: &ReasoningMaxTokens{Minimum: 1024, Maximum: 63999}}
	for effort, want := range map[string]int{
		"minimal": 2598, "low": 10470, "medium": 27788, "high": 51404, "xhigh": 58961, "max": 63999,
	} {
		got, err := normalizeReasoningEffort(effort, budgeted, 64000)
		if err != nil || got.MaxTokens == nil || *got.MaxTokens != want || got.Effort != nil || got.Enabled != nil {
			t.Fatalf("%s = %#v, err=%v, want a budget of %d", effort, got, err, want)
		}
	}
	for _, test := range []struct {
		name       string
		effort     string
		deployment Deployment
		limit      int
		want       int
	}{
		{"a smaller output token limit", "high", budgeted, 4096, 3481},
		{"the deployment maximum", "max", Deployment{Reasoning: "optional", ReasoningMaxTokens: &ReasoningMaxTokens{Minimum: 1024, Maximum: 32000}}, 64000, 32000},
		{"one token above the minimum", "max", budgeted, 1025, 1024},
		{"an always-on deployment", "low", Deployment{Reasoning: "required", ReasoningMaxTokens: budgeted.ReasoningMaxTokens}, 64000, 10470},
	} {
		got, err := normalizeReasoningEffort(test.effort, test.deployment, test.limit)
		if err != nil || got.MaxTokens == nil || *got.MaxTokens != test.want {
			t.Fatalf("%s: %#v, err=%v, want a budget of %d", test.name, got, err, test.want)
		}
	}
	if got, err := normalizeReasoningEffort("none", budgeted, 64000); err != nil || got.Effort == nil || *got.Effort != "none" || got.Enabled != nil || got.MaxTokens != nil {
		t.Fatalf("none = %#v, err=%v, want the effort none", got, err)
	}
	if got, err := normalizeReasoningEnabled(true, budgeted, 64000); err != nil || got.MaxTokens == nil || *got.MaxTokens != 27788 {
		t.Fatalf("enabled = %#v, err=%v, want the medium budget", got, err)
	}

	effort := func(value string) *string { return &value }
	enabled := func(value bool) *bool { return &value }
	for _, test := range []struct {
		name      string
		reasoning schemas.ChatReasoning
		want      schemas.ChatReasoning
	}{
		{"an effort", schemas.ChatReasoning{Effort: effort("high")}, schemas.ChatReasoning{MaxTokens: new(51404)}},
		{"reasoning on", schemas.ChatReasoning{Enabled: enabled(true)}, schemas.ChatReasoning{MaxTokens: new(27788)}},
		{"reasoning on with an effort", schemas.ChatReasoning{Enabled: enabled(true), Effort: effort("low")}, schemas.ChatReasoning{MaxTokens: new(10470)}},
		{"reasoning off", schemas.ChatReasoning{Enabled: enabled(false)}, schemas.ChatReasoning{Effort: effort("none")}},
		{"a manual budget", schemas.ChatReasoning{MaxTokens: new(2048)}, schemas.ChatReasoning{MaxTokens: new(2048)}},
	} {
		reasoning := test.reasoning
		if err := normalizeChatReasoning(&reasoning, budgeted, 64000); err != nil || !reflect.DeepEqual(reasoning, test.want) {
			t.Fatalf("chat with %s = %#v, err=%v, want %#v", test.name, reasoning, err, test.want)
		}
	}

	for _, test := range []struct {
		name      string
		reasoning schemas.ResponsesParametersReasoning
		want      schemas.ResponsesParametersReasoning
	}{
		{"an effort", schemas.ResponsesParametersReasoning{Effort: effort("low")}, schemas.ResponsesParametersReasoning{MaxTokens: new(10470)}},
		{"reasoning off", schemas.ResponsesParametersReasoning{Effort: effort("none")}, schemas.ResponsesParametersReasoning{Effort: effort("none")}},
		{"a manual budget", schemas.ResponsesParametersReasoning{MaxTokens: new(2048)}, schemas.ResponsesParametersReasoning{MaxTokens: new(2048)}},
	} {
		reasoning := test.reasoning
		if err := normalizeResponsesReasoning(&reasoning, false, budgeted, 64000); err != nil || !reflect.DeepEqual(reasoning, test.want) {
			t.Fatalf("Responses with %s = %#v, err=%v, want %#v", test.name, reasoning, err, test.want)
		}
	}
	both := schemas.ResponsesParametersReasoning{Effort: effort("low"), MaxTokens: new(2048)}
	if err := normalizeResponsesReasoning(&both, false, budgeted, 64000); err == nil {
		t.Fatal("Responses accepted an effort together with a manual budget")
	}
	// Responses have no reasoning switch, so a deployment that only turns reasoning on and off gets the effort none
	// for off, and for on nothing where the model reasons by default and otherwise high.
	for _, test := range []struct{ byDefault, asked, want string }{
		{"enabled", "low", ""}, {"enabled", "none", "none"}, {"none", "max", "high"}, {"none", "none", "none"},
		{"", "low", "high"}, {"", "none", "none"},
	} {
		deployment := Deployment{Reasoning: "optional"}
		if test.byDefault != "" {
			deployment.ReasoningDefault = &test.byDefault
		}
		reasoning, got := schemas.ResponsesParametersReasoning{Effort: &test.asked}, ""
		err := normalizeResponsesReasoning(&reasoning, false, deployment, 64000)
		if reasoning.Effort != nil {
			got = *reasoning.Effort
		}
		if err != nil || got != test.want {
			t.Errorf("Responses with the effort %s where the default is %q = %q, err=%v, want %q", test.asked, test.byDefault, got, err, test.want)
		}
	}
}

func TestResolvedRequestPinsCatalogIdentityAndFiveNodeChain(t *testing.T) {
	snap := loadTestCatalog(t)
	resolution, err := ResolveRequest(RequestInput{
		Method: "POST",
		Path:   "/v1/responses",
		Body:   []byte(`{"model":"provider:openai gpt-5.5","input":"hello","reasoning":{"effort":"high"}}`),
	})
	if err != nil {
		t.Fatalf("resolve request: %v", err)
	}
	if resolution.Deployment.snapshot != snap {
		t.Fatal("request did not pin the active catalog snapshot")
	}
	want := policy.Selection{
		policy.AuthorKind: "openai", policy.ModelKind: "gpt-5.5-2026-04-23", policy.DeploymentKind: "openai-gpt-5.5-2026-04-23",
		policy.RouteKind: "openai-responses", policy.ProviderKind: "openai",
	}
	if got := resolution.Deployment.path().Selection; got != want {
		t.Fatalf("the deployment lies under %v, want %v", got, want)
	}
	if identity := resolution.CatalogIdentity(); identity != snap.identity {
		t.Fatalf("catalog identity = %#v, want %#v", identity, snap.identity)
	}
	expectedHash := snap.chains[resolution.Deployment.ID]["openai-responses"]
	if !validSHA512Digest(expectedHash) || resolution.Deployment.ChainHash != expectedHash {
		t.Fatalf("request selected the wrong historical chain: %s", resolution.Deployment.ChainHash)
	}
}

// The public catalog states every fact of how content is handled on each deployment, and on no other
// record, so readers never combine records themselves.
func TestCatalogStatesDataHandlingOnDeploymentsAlone(t *testing.T) {
	release := testCatalogRelease(t)
	var fields map[string]any
	encoded, _ := json.Marshal(DataHandling{})
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal(err)
	}
	states := func(kind string, records any) {
		t.Helper()
		listed, _ := records.(map[string]any)
		for id, record := range listed {
			if _, ok := record.(map[string]any)["dataHandling"]; ok {
				t.Errorf("%s %s states data handling, which its deployments state", kind, id)
			}
		}
	}
	for kind, records := range release.root["summaries"].(map[string]any) {
		states(kind, records)
	}
	stated := 0
	for _, part := range release.parts {
		graph := part["graph"].(map[string]any)
		states("models", graph["models"])
		states("routes", graph["routes"])
		// The deployments name these by position.
		for position, handling := range part["facts"].(map[string]any)["dataHandling"].([]any) {
			stated++
			for field := range fields {
				if _, ok := handling.(map[string]any)[field]; !ok {
					t.Fatalf("data handling %d lacks %s", position, field)
				}
			}
		}
	}
	if stated == 0 {
		t.Fatal("no deployment states data handling")
	}
}

func TestPricingIsMaterializedOnDeployments(t *testing.T) {
	loadTestCatalog(t)
	deployment, ok := testDeploymentForRoute(schemas.OpenAI, "gpt-5.5-2026-04-23", RouteResponses)
	if !ok {
		t.Fatal("GPT-5.5 deployment unavailable")
	}
	if deployment.Pricing["openai_responses_web_search_calls"][billing.RatePerThousandCalls] == "" {
		t.Fatalf("route pricing was not materialized: %#v", deployment.Pricing)
	}
}

func TestChutesTEEStatusIsMaterializedPerDeployment(t *testing.T) {
	loadTestCatalog(t)
	standard, ok := testDeploymentForRoute(
		ProviderChutes,
		"deployment:chutes-qwen3.6-27b",
		RouteChat,
	)
	if !ok || !standard.DataHandling.TEE || standard.DataHandling.TEEVerified {
		t.Fatalf("unexpected Chutes TEE status: %#v", standard.DataHandling)
	}
}

func TestSnapshotValidationRejectsBrokenReferences(t *testing.T) {
	var whole map[string]any
	if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
		t.Fatal(err)
	}
	graph := whole["graph"].(map[string]any)
	deployments := graph["deployments"].(map[string]any)
	deployment := deployments["openai-gpt-5.5-2026-04-23"].(map[string]any)
	routes := deployment["routes"].(map[string]any)
	routes["missing-route"] = routes["openai-responses"]
	delete(routes, "openai-responses")
	broken, err := json.Marshal(whole)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := snapshotFromCatalogBytes(broken); err == nil ||
		!strings.Contains(err.Error(), "unknown route") {
		t.Fatalf("broken route reference was accepted: %v", err)
	}
}

// Bedrock's geographies are its inference profiles: Claude Platform on AWS takes only Anthropic's
// global and us, or none for models before Claude 4.6, and a profile's ID names its geography.
func TestSnapshotValidationKeepsBedrockGeographiesToTheirProfiles(t *testing.T) {
	for _, test := range []struct{ deployment, geo, model, want string }{
		{"aws-claude-haiku-5-5-eu", "", "eu.anthropic.claude-haiku-5-5", "invalid aws upstream selector"},
		{"google-cloud-claude-fable-5-1", "", "claude-fable-5-1", "invalid google-cloud upstream selector"},
		{"aws-claude-fable-5-1-anthropic-hosted", "eu", "claude-fable-5-1", "invalid aws upstream selector"},
		{"aws-claude-haiku-5-5-eu", "eu", "us.anthropic.claude-haiku-5-5", "must name the eu inference profile"},
		{"aws-claude-haiku-5-5-ca", "jp", "ca.anthropic.claude-haiku-5-5", "must name the jp inference profile"},
		{"aws-claude-haiku-5-5-eu", "global", "anthropic.claude-haiku-5-5", "must name the global inference profile"},
	} {
		var whole map[string]any
		if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
			t.Fatal(err)
		}
		deployment := whole["graph"].(map[string]any)["deployments"].(map[string]any)[test.deployment].(map[string]any)
		upstream := deployment["upstream"].(map[string]any)
		upstream["inferenceGeo"], upstream["model"] = test.geo, test.model
		data, err := json.Marshal(whole)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := snapshotFromCatalogBytes(data); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s with %s and %s: got %v, want %q", test.deployment, test.geo, test.model, err, test.want)
		}
	}
	// Anthropic's own offering on each cloud serves its models before Claude 4.6 with no geography.
	snapshot, err := snapshotFromCatalogBytes(testCatalogJSON)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"aws-claude-opus-4-5-anthropic-hosted", "google-cloud-claude-haiku-4-5-anthropic-hosted"} {
		if deployment, ok := snapshot.graph.Deployments[id]; !ok || deployment.Upstream.InferenceGeo != "" || deployment.Hosting != "anthropic" {
			t.Errorf("%s: %#v", id, deployment.Upstream)
		}
	}
}

// A Bedrock deployment lists the Regions that can call it, each inside the place where it processes.
// Only the global profile, which every Region can call, lists none.
func TestSnapshotValidationKeepsBedrockRegionsToTheirPlace(t *testing.T) {
	const own, list = "anthropic.claude-haiku-5-5", "invalid list of Bedrock Regions"
	for _, test := range []struct {
		deployment, geo, model string
		regions                []any
		want                   string
	}{
		{"aws-claude-haiku-5-5-eu", "eu", "eu." + own, []any{"eu-central-1", "eu-west-1"}, ""},
		{"aws-claude-haiku-5-5-eu", "eu", own, []any{"eu-central-1", "eu-west-1"}, ""},
		{"aws-claude-haiku-5-5-eu", "eu-west-1", own, []any{"eu-west-1"}, ""},
		{"aws-claude-haiku-5-5", "global", "global." + own, nil, ""},
		{"aws-claude-haiku-5-5", "global", "global." + own, []any{"us-east-1"}, list},
		{"aws-claude-haiku-5-5-eu", "eu", "eu." + own, nil, list},
		{"aws-claude-haiku-5-5-eu", "eu", own, []any{}, list},
		{"aws-claude-haiku-5-5-eu", "eu", own, []any{"eu-west-1", "eu-west-1"}, list},
		{"aws-claude-haiku-5-5-eu", "eu", own, []any{"us-gov-west-1"}, list},
		{"aws-claude-haiku-5-5-eu", "eu-west-1", own, []any{"eu-central-1"}, list},
		{"aws-claude-haiku-5-5-eu", "eu-west-1", own, []any{"eu-central-1", "eu-west-1"}, list},
		{"aws-claude-haiku-5-5-eu", "eu", own, []any{"eu-west-1", "eu-west-2"}, "aws-eu-west-2, which does not lie in eu"},
		{"aws-claude-haiku-5-5-eu", "eu", "eu." + own, []any{"us-east-1"}, "aws-us-east-1, which does not lie in eu"},
		{"aws-claude-haiku-5-5-eu", "eu", own, []any{"eu-west-9"}, "aws-eu-west-9, which does not lie in eu"},
		{"aws-claude-fable-5-1-anthropic-hosted", "us", "claude-fable-5-1", []any{"us-east-1"}, "invalid aws upstream selector"},
		{"google-cloud-claude-fable-5-1", "us", "claude-fable-5-1", []any{"us-east-1"}, "invalid google-cloud upstream selector"},
	} {
		var whole map[string]any
		if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
			t.Fatal(err)
		}
		deployment := whole["graph"].(map[string]any)["deployments"].(map[string]any)[test.deployment].(map[string]any)
		upstream := deployment["upstream"].(map[string]any)
		upstream["inferenceGeo"], upstream["model"] = test.geo, test.model
		if delete(upstream, "regions"); test.regions != nil {
			upstream["regions"] = test.regions
		}
		data, err := json.Marshal(whole)
		if err != nil {
			t.Fatal(err)
		}
		_, err = snapshotFromCatalogBytes(data)
		if test.want == "" && err != nil || test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
			t.Errorf("%s in %s with %v: got %v, want %q", test.model, test.geo, test.regions, err, test.want)
		}
	}
}

// bedrock-mantle runs no inference profile, so a deployment there names the model's own ID, and each
// route of AWS serves either Claude or the other models, and either Amazon's hosting or Anthropic's.
func TestCloudSelectorsKeepAWSRoutesApart(t *testing.T) {
	const claude, gemma, gpt = "anthropic.claude-opus-5-5", "google.gemma-4-31b", "openai.gpt-6.1-sol"
	us := []string{"us-east-1", "us-west-2"}
	for _, test := range []struct {
		route, hosting, model, upstream, geo string
		regions                              []string
		served                               bool
	}{
		{"aws-bedrock-mantle-messages", "amazon", "claude-opus-5-5", claude, "us-east-1", []string{"us-east-1"}, true},
		{"aws-bedrock-runtime-messages", "amazon", "claude-opus-5-5", claude, "us-east-1", []string{"us-east-1"}, true},
		{"aws-bedrock-runtime-messages", "amazon", "claude-opus-5-5", "us." + claude, "us", us, true},
		{"aws-bedrock-mantle-messages", "amazon", "claude-opus-5-5", "us." + claude, "us", us, false},
		{"aws-bedrock-mantle-chat-completions", "amazon", "claude-opus-5-5", claude, "us-east-1", []string{"us-east-1"}, false},
		{"aws-bedrock-mantle-responses", "amazon", "claude-opus-5-5", claude, "us-east-1", []string{"us-east-1"}, false},
		{"aws-bedrock-mantle-messages", "anthropic", "claude-opus-5-5", "claude-opus-5-5", "us", nil, false},
		{"aws-claude-platform-messages", "anthropic", "claude-opus-5-5", "claude-opus-5-5", "us", nil, true},
		{"aws-claude-platform-messages", "amazon", "claude-opus-5-5", claude, "us-east-1", []string{"us-east-1"}, false},
		{"aws-bedrock-mantle-responses", "amazon", "gemma-4-31b", gemma, "us", us, true},
		{"aws-bedrock-mantle-chat-completions", "amazon", "gemma-4-31b", gemma, "us", us, true},
		{"aws-bedrock-mantle-messages", "amazon", "gemma-4-31b", gemma, "us", us, false},
		{"aws-bedrock-runtime-responses", "amazon", "grok-4.7", "us.xai.grok-4.7", "us", us, true},
		{"aws-bedrock-mantle-responses", "amazon", "grok-4.7", "us.xai.grok-4.7", "us", us, false},
		{"aws-bedrock-runtime-openai-responses", "amazon", "gpt-6.1-sol", "us." + gpt, "us", us, true},
		{"aws-bedrock-mantle-openai-responses", "amazon", "gpt-6.1-sol", gpt, "us-east-1", []string{"us-east-1"}, true},
		{"aws-bedrock-mantle-openai-responses", "amazon", "gpt-6.1-sol", "us." + gpt, "us", us, false},
		{"aws-bedrock-runtime-openai-responses", "amazon", "claude-opus-5-5", "us." + claude, "us", us, false},
		{"aws-bedrock-messages", "amazon", "claude-opus-5-5", "us." + claude, "us", us, false},
	} {
		err := validateCloudSelector("test", "aws", "amazon", strings.HasPrefix(test.model, "claude-"), &compiledDeployment{
			Hosting: test.hosting, ModelID: test.model, Routes: map[string]compiledDeploymentRoute{test.route: {}},
			Upstream: compiledUpstream{InferenceGeo: test.geo, Model: test.upstream, Regions: test.regions},
		})
		if test.served && err != nil || !test.served && (err == nil || err.Error() != "deployment test cannot use route "+test.route) {
			t.Errorf("%s in %s on %s: %v", test.upstream, test.geo, test.route, err)
		}
	}
}

func TestSnapshotValidationRequiresBoundedInputCeiling(t *testing.T) {
	for _, limit := range []any{nil, 0, -1, 1050001} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			var whole map[string]any
			if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
				t.Fatal(err)
			}
			deployment := whole["graph"].(map[string]any)["deployments"].(map[string]any)["openai-gpt-5.6-sol"].(map[string]any)
			if limit == nil {
				delete(deployment, "maxInputTokens")
			} else {
				deployment["maxInputTokens"] = limit
			}
			data, err := json.Marshal(whole)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := snapshotFromCatalogBytes(data); err == nil {
				t.Fatalf("accepted invalid input ceiling %v", limit)
			}
		})
	}
}

func TestSnapshotValidationRequiresEachResolvedChain(t *testing.T) {
	for _, hash := range []string{"", "invalid", "sha512:" + strings.Repeat("a", 127)} {
		for state, change := range map[string]func(*compiledCatalog, map[string]string){
			"base": func(whole *compiledCatalog, hashes map[string]string) {
				whole.Chains["openai-gpt-5.5-2026-04-23"] = hashes
			},
			"dated": func(whole *compiledCatalog, hashes map[string]string) {
				whole.Schedule = []scheduleEntry{{Start: time.Now(), Chains: chainHashes{"openai-gpt-5.5-2026-04-23": hashes}}}
			},
		} {
			var whole compiledCatalog
			if err := decodeStrict(testCatalogJSON, &whole); err != nil {
				t.Fatal(err)
			}
			hashes := maps.Clone(whole.Chains["openai-gpt-5.5-2026-04-23"])
			hashes["openai-responses"] = hash
			change(&whole, hashes)
			if _, err := snapshotFromCompiled(whole); err == nil || !strings.Contains(err.Error(), "invalid chain hash") {
				t.Fatalf("the %s state accepted the chain hash %q: %v", state, hash, err)
			}
		}
	}
}

func TestSnapshotValidationBoundsExplicitAliases(t *testing.T) {
	var whole map[string]any
	if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
		t.Fatal(err)
	}
	graph := whole["graph"].(map[string]any)
	models := graph["models"].(map[string]any)
	model := models["claude-haiku-4-5"].(map[string]any)
	aliases := make([]any, maxAliasesPerNode+1)
	for index := range aliases {
		aliases[index] = fmt.Sprintf("bounded-alias-%d", index)
	}
	model["aliases"] = aliases
	broken, err := json.Marshal(whole)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := snapshotFromCatalogBytes(broken); err == nil ||
		!strings.Contains(err.Error(), "too many aliases") {
		t.Fatalf("catalog with an unbounded alias list was accepted: %v", err)
	}
}

// Each name finds one record of a kind, so IDs and aliases that match must be of one record. A model
// may have its own name in another spelling, and a name that a record of another kind has.
func TestSnapshotValidationRefusesNamesOfTwoRecords(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(graph map[string]any)
		// The records that share the name, which the error names in either order.
		records []string
	}{
		{"a model alias spells another model", func(graph map[string]any) {
			graph["models"].(map[string]any)["claude-haiku-4-5"].(map[string]any)["aliases"] = []any{"claude-opus-4.8"}
		}, []string{"claude-haiku-4-5", "claude-opus-4-8"}},
		{"a model alias has the words of another model in another order", func(graph map[string]any) {
			graph["models"].(map[string]any)["claude-haiku-4-5"].(map[string]any)["aliases"] = []any{"opus4.8-claude"}
		}, []string{"claude-haiku-4-5", "claude-opus-4-8"}},
		{"a model alias spells auto, which names no model", func(graph map[string]any) {
			graph["models"].(map[string]any)["claude-haiku-4-5"].(map[string]any)["aliases"] = []any{"Auto"}
		}, []string{"claude-haiku-4-5", "any model"}},
		{"a group spells another group", func(graph map[string]any) {
			model := graph["models"].(map[string]any)["claude-haiku-4-5"].(map[string]any)
			model["groupIds"] = append(model["groupIds"].([]any), "claude.haiku")
		}, []string{"claude.haiku", "claude-haiku"}},
		{"a provider alias spells another provider", func(graph map[string]any) {
			graph["providers"].(map[string]any)["openai"].(map[string]any)["aliases"] = []any{"Google_Cloud"}
		}, []string{"openai", "google-cloud"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var whole map[string]any
			if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
				t.Fatal(err)
			}
			test.edit(whole["graph"].(map[string]any))
			broken, err := json.Marshal(whole)
			if err != nil {
				t.Fatal(err)
			}
			_, err = snapshotFromCatalogBytes(broken)
			if err == nil || !strings.Contains(err.Error(), "is shared by") ||
				!strings.Contains(err.Error(), test.records[0]) || !strings.Contains(err.Error(), test.records[1]) {
				t.Fatalf("got %v, want a name shared by %v", err, test.records)
			}
		})
	}
	var whole map[string]any
	if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
		t.Fatal(err)
	}
	whole["graph"].(map[string]any)["models"].(map[string]any)["claude-haiku-4-5"].(map[string]any)["aliases"] = []any{"claude-4.5-haiku", "claude-opus", "openai_gpt-5.6-sol"}
	own, err := json.Marshal(whole)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := snapshotFromCatalogBytes(own); err != nil {
		t.Fatalf("a model's own spelling and the names of a group and a deployment were refused: %v", err)
	}
}

func TestSnapshotValidationAllowsDistinctSignedAzureModelSelectors(t *testing.T) {
	var whole map[string]any
	if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
		t.Fatal(err)
	}
	graph := whole["graph"].(map[string]any)
	deployments := graph["deployments"].(map[string]any)
	deployment := deployments["azure-deepseek-v4-pro"].(map[string]any)
	upstream := deployment["upstream"].(map[string]any)
	upstream["model"] = "reviewed-provider-selector"
	broken, err := json.Marshal(whole)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := snapshotFromCatalogBytes(broken); err != nil {
		t.Fatalf("distinct signed Azure provider selector was rejected: %v", err)
	}
}

func TestSnapshotValidationPreservesExactUSDRates(t *testing.T) {
	for _, rate := range []string{"0", "0.001", "0.042", "0.000000000000000000000000000000000001", "1000000000000", "-1", "01", "0.010", "1e15", "1000000000000.000000000000000000000000000000000001"} {
		t.Run(rate, func(t *testing.T) {
			var whole map[string]any
			if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
				t.Fatal(err)
			}
			deployment := whole["graph"].(map[string]any)["deployments"].(map[string]any)["openai-gpt-5.5-2026-04-23"].(map[string]any)
			deployment["pricing"].(map[string]any)[billing.MeterOutputTokens] = map[string]any{billing.RatePerMillionTokens: rate}
			data, err := json.Marshal(whole)
			if err != nil {
				t.Fatal(err)
			}
			loaded, err := snapshotFromCatalogBytes(data)
			switch rate {
			case "-1", "01", "0.010", "1e15", "1000000000000.000000000000000000000000000000000001":
				if err == nil {
					t.Fatal("invalid monetary rate was accepted")
				}
			default:
				if err != nil {
					t.Fatalf("valid monetary rate rejected: %v", err)
				}
				if got := loaded.graph.Deployments["openai-gpt-5.5-2026-04-23"].Routes["openai-responses"].Pricing[billing.MeterOutputTokens][billing.RatePerMillionTokens]; got != rate {
					t.Fatalf("rate changed: got %s, want %s", got, rate)
				}
			}
		})
	}
}

func TestSnapshotValidationRejectsUnbillablePricingAndReasoning(t *testing.T) {
	for _, test := range []struct {
		name  string
		apply func(deployment, route map[string]any)
		want  string
	}{
		{
			name: "missing input price",
			apply: func(deployment, _ map[string]any) {
				delete(deployment["pricing"].(map[string]any), billing.MeterInputTokens)
			},
			want: "missing required pricing meter",
		},
		{
			// A 30-minute write would otherwise be billed as ordinary input.
			name: "12-hour cache writes without default ones",
			apply: func(deployment, _ map[string]any) {
				pricing := deployment["pricing"].(map[string]any)
				delete(pricing, billing.MeterCacheWriteInputTokens)
				pricing[billing.MeterCacheWrite12hInputTokens] = map[string]any{billing.RatePerMillionTokens: "1"}
			},
			want: "prices 12-hour cache writes without default ones",
		},
		{
			name:  "unknown effort",
			apply: func(_, route map[string]any) { route["reasoningEfforts"] = []any{"low", "future"} },
			want:  "unsupported reasoning effort",
		},
		{
			name:  "unordered efforts",
			apply: func(_, route map[string]any) { route["reasoningEfforts"] = []any{"high", "low"} },
			want:  "canonical order",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			var whole map[string]any
			if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
				t.Fatal(err)
			}
			deployment := whole["graph"].(map[string]any)["deployments"].(map[string]any)["openai-gpt-5.5-2026-04-23"].(map[string]any)
			test.apply(deployment, deployment["routes"].(map[string]any)["openai-responses"].(map[string]any))
			broken, err := json.Marshal(whole)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := snapshotFromCatalogBytes(broken); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("catalog was accepted or failed for another reason: %v", err)
			}
		})
	}
}

// A deployment lists each company, other than the provider's and the hosting, that receives a
// request, once and in order, and the catalog lists every company that a record names.
func TestSnapshotValidationChecksTheCompanies(t *testing.T) {
	const hosted, own = "azure-claude-fable-5-1-v1-anthropic-hosted", "azure-gpt-5.6-sol"
	const invalid = "has an invalid list of companies that requests are shared with"
	for _, test := range []struct {
		name, deployment string
		sharedWith       any
		want             string
	}{
		{"no other company", hosted, []any{}, ""},
		{"a company that requests are shared with", hosted, []any{"fireworks"}, ""},
		{"companies that the provider does not name", own, []any{"openai", "unknown"}, ""},
		{"no list", hosted, nil, invalid},
		{"the provider's company", own, []any{"microsoft"}, invalid},
		{"the hosting", hosted, []any{"anthropic"}, invalid},
		{"a company twice", hosted, []any{"fireworks", "fireworks"}, invalid},
		{"companies out of order", hosted, []any{"openai", "fireworks"}, invalid},
		{"a company that the catalog does not list", hosted, []any{"example"}, "shares requests with a company that the catalog does not list"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var whole map[string]any
			if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
				t.Fatal(err)
			}
			whole["graph"].(map[string]any)["deployments"].(map[string]any)[test.deployment].(map[string]any)["dataHandling"].(map[string]any)["sharedWith"] = test.sharedWith
			data, err := json.Marshal(whole)
			if err != nil {
				t.Fatal(err)
			}
			loaded, err := snapshotFromCatalogBytes(data)
			if test.want != "" {
				if err == nil || !strings.Contains(err.Error(), test.want) {
					t.Fatalf("catalog was accepted or failed for another reason: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := loaded.graph.Deployments[test.deployment].DataHandling.SharedWith; len(got) != len(test.sharedWith.([]any)) {
				t.Fatalf("shares with %v, want %v", got, test.sharedWith)
			}
		})
	}
	for _, test := range []struct {
		name   string
		change func(whole, graph map[string]any)
		want   string
	}{
		{"a hosting that the catalog does not list", func(_, graph map[string]any) {
			graph["deployments"].(map[string]any)[hosted].(map[string]any)["hosting"] = "example"
		}, "names a hosting that the catalog does not list"},
		{"a provider without its company", func(whole, _ map[string]any) {
			delete(whole["companies"].(map[string]any), "microsoft")
		}, `provider azure names company "microsoft", which the catalog does not list with its headquarters`},
		{"an author whose headquarters differ from its company's", func(whole, _ map[string]any) {
			whole["companies"].(map[string]any)["openai"].(map[string]any)["headquarteredCountry"] = "CA"
		}, `names company "openai", which the catalog does not list with its headquarters`},
		{"an author without a company that states a country", func(_, graph map[string]any) {
			graph["authors"].(map[string]any)["openai"].(map[string]any)["companyId"] = "unknown"
		}, `author openai names company "unknown", which the catalog does not list with its headquarters`},
		{"a company headquartered in a place that is no country", func(whole, _ map[string]any) {
			whole["companies"].(map[string]any)["openai"].(map[string]any)["headquarteredCountry"] = "world"
		}, `company openai is invalid or headquartered in "world", which is not a country of the catalog`},
		// Every use of a country names one of the catalog's places.
		{"a company headquartered in a country that the catalog does not list", func(whole, _ map[string]any) {
			whole["companies"].(map[string]any)["openai"].(map[string]any)["headquarteredCountry"] = "XX"
		}, `company openai is invalid or headquartered in "XX", which is not a country of the catalog`},
		{"a company named unknown", func(whole, _ map[string]any) {
			whole["companies"].(map[string]any)["unknown"] = map[string]any{"name": "Unknown", "headquarteredCountry": "US"}
		}, "company unknown is invalid or headquartered"},
		{"a hosted tool that shares content with an unlisted company", func(_, graph map[string]any) {
			route := graph["deployments"].(map[string]any)["anthropic-claude-opus-5"].(map[string]any)["routes"].(map[string]any)["anthropic-messages"].(map[string]any)
			route["hostedTools"].(map[string]any)["web_fetch"].(map[string]any)["dataHandling"].(map[string]any)["sharedWith"] = []any{"example"}
		}, "has an invalid list of companies that web_fetch shares content with"},
		{"certifications out of the catalog's order", func(_, graph map[string]any) {
			graph["deployments"].(map[string]any)["anthropic-claude-opus-5"].(map[string]any)["dataHandling"].(map[string]any)["certifications"] = []any{"iso-27001", "soc2-type2"}
		}, "has an invalid list of certifications"},
		{"a certification that the gateway does not know", func(_, graph map[string]any) {
			graph["deployments"].(map[string]any)["anthropic-claude-opus-5"].(map[string]any)["dataHandling"].(map[string]any)["certifications"] = []any{"soc-2"}
		}, "certifications"},
		{"a part of a request that this release does not know", func(_, graph map[string]any) {
			graph["deployments"].(map[string]any)["anthropic-claude-opus-5"].(map[string]any)["hipaaExcludes"] = []any{"async_tools", "message_threads"}
		}, "has an invalid list of what its agreement leaves out"},
		{"what an agreement leaves out, out of order", func(_, graph map[string]any) {
			graph["deployments"].(map[string]any)["anthropic-claude-opus-5"].(map[string]any)["hipaaExcludes"] = []any{"tool_search", "async_tools"}
		}, "has an invalid list of what its agreement leaves out"},
		{"what an agreement leaves out that the deployment does not list", func(_, graph map[string]any) {
			graph["deployments"].(map[string]any)["anthropic-claude-opus-5"].(map[string]any)["dataHandling"].(map[string]any)["certifications"] = []any{"soc2-type2"}
			delete(graph["deployments"].(map[string]any)["anthropic-claude-opus-5"].(map[string]any)["routes"].(map[string]any)["anthropic-messages"].(map[string]any), "hostedTools")
		}, "names what an agreement leaves out that it does not list"},
		{"a deployment without its list of certifications", func(_, graph map[string]any) {
			delete(graph["deployments"].(map[string]any)["anthropic-claude-opus-5"].(map[string]any)["dataHandling"].(map[string]any), "certifications")
		}, "certifications"},
		{"a hosted tool that lists a certification twice", func(_, graph map[string]any) {
			route := graph["deployments"].(map[string]any)["anthropic-claude-opus-5"].(map[string]any)["routes"].(map[string]any)["anthropic-messages"].(map[string]any)
			route["hostedTools"].(map[string]any)["web_fetch"].(map[string]any)["dataHandling"].(map[string]any)["certifications"] = []any{"soc2-type2", "soc2-type2"}
		}, "has an invalid list of certifications that cover web_fetch"},
		{"a hosted tool covered by a certification that its deployment lacks", func(_, graph map[string]any) {
			route := graph["deployments"].(map[string]any)["anthropic-claude-opus-5"].(map[string]any)["routes"].(map[string]any)["anthropic-messages"].(map[string]any)
			route["hostedTools"].(map[string]any)["web_fetch"].(map[string]any)["dataHandling"].(map[string]any)["certifications"] = []any{"soc2-type2", "pci-dss"}
		}, "has an invalid list of certifications that cover web_fetch"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var whole map[string]any
			if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
				t.Fatal(err)
			}
			test.change(whole, whole["graph"].(map[string]any))
			data, err := json.Marshal(whole)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := snapshotFromCatalogBytes(data); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("catalog was accepted or failed for another reason: %v", err)
			}
		})
	}
}

func TestSnapshotValidationRejectsVerifiedTEEWithoutTEEProcessing(t *testing.T) {
	var whole map[string]any
	if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
		t.Fatal(err)
	}
	graph := whole["graph"].(map[string]any)
	deployments := graph["deployments"].(map[string]any)
	deployment := deployments["chutes-qwen3.6-27b"].(map[string]any)
	dataHandling := deployment["dataHandling"].(map[string]any)
	dataHandling["tee"] = false
	dataHandling["teeVerified"] = true
	broken, err := json.Marshal(whole)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := snapshotFromCatalogBytes(broken); err == nil ||
		!strings.Contains(err.Error(), "verifies a TEE that is not enabled") {
		t.Fatalf("catalog with impossible TEE verification was accepted: %v", err)
	}
}

func TestSnapshotValidationRejectsReasoningThatTheModelLacks(t *testing.T) {
	var whole map[string]any
	if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
		t.Fatal(err)
	}
	graph := whole["graph"].(map[string]any)
	deployments := graph["deployments"].(map[string]any)
	deployment := deployments["azure-mistral-large-2512-v1"].(map[string]any)
	deployment["reasoning"] = "optional"
	broken, err := json.Marshal(whole)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := snapshotFromCatalogBytes(broken); err == nil ||
		!strings.Contains(err.Error(), "enables model-unsupported reasoning") {
		t.Fatalf("catalog that gives reasoning to a model without it was accepted: %v", err)
	}
}

// An alias names a level that the model lacks and runs as one that it has, or as none where the
// model can stop reasoning.
func TestSnapshotValidationRejectsEffortAliasesThatTheModelCannotRun(t *testing.T) {
	for _, test := range []struct {
		name, model, alias, runs string
		valid                    bool
	}{
		{"another level", "claude-opus-4-6", "xhigh", "medium", true},
		{"no reasoning", "claude-opus-4-6", "xhigh", "none", true},
		{"an alias that is a level", "claude-opus-4-6", "high", "low", false},
		{"an alias off the scale", "claude-opus-4-6", "ultra", "max", false},
		{"a level that the model lacks", "claude-opus-4-6", "xhigh", "minimal", false},
		{"no reasoning on a model that always reasons", "claude-opus-5-5", "minimal", "none", false},
	} {
		var whole map[string]any
		if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
			t.Fatal(err)
		}
		whole["graph"].(map[string]any)["models"].(map[string]any)[test.model].(map[string]any)["reasoningEffortAliases"] = map[string]any{test.alias: test.runs}
		changed, err := json.Marshal(whole)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := snapshotFromCatalogBytes(changed); (err == nil) != test.valid || err != nil && !strings.Contains(err.Error(), "has an invalid alias of the reasoning effort "+test.alias) {
			t.Errorf("%s: %v", test.name, err)
		}
	}
}

func TestSnapshotValidationRejectsRoutesWithoutCompiledTransportContracts(t *testing.T) {
	var whole map[string]any
	if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
		t.Fatal(err)
	}
	graph := whole["graph"].(map[string]any)
	routes := graph["routes"].(map[string]any)
	routes["openai-uncompiled"] = map[string]any{
		"interface":  "responses",
		"providerId": "openai",
	}
	broken, err := json.Marshal(whole)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := snapshotFromCatalogBytes(broken); err == nil ||
		!strings.Contains(err.Error(), "not a compiled gateway transport contract") {
		t.Fatalf("uncompiled route was accepted: %v", err)
	}
}

// The gateway calls each route's API in its own code, so a catalog that names another one for a route is refused.
func TestSnapshotValidationRejectsAnotherAPIOfARoute(t *testing.T) {
	var whole map[string]any
	if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
		t.Fatal(err)
	}
	whole["graph"].(map[string]any)["routes"].(map[string]any)["chutes-chat-completions-tee"].(map[string]any)["interface"] = "responses"
	changed, err := json.Marshal(whole)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := snapshotFromCatalogBytes(changed); err == nil || !strings.Contains(err.Error(), "is not a compiled gateway transport contract") {
		t.Fatalf("catalog that names another API for a route than the gateway calls was accepted: %v", err)
	}
}

func TestCatalogErrorsRemainPubliclyStable(t *testing.T) {
	if !errors.Is(PublicError(ErrModelUnavailable), ErrModelUnavailable) {
		t.Fatal("catalog API errors must survive public normalization")
	}
	if got := PublicError(errors.New("secret")); got.Message != "Internal server error" {
		t.Fatalf("unexpected public error: %#v", got)
	}
}

// restoreActiveCatalog puts back the catalog that was active when the test started, once it ends,
// so that a catalog that the test installs or changes reaches none of the tests that -shuffle runs
// after it.
func restoreActiveCatalog(tb testing.TB) {
	tb.Helper()
	prior := active.Load()
	tb.Cleanup(func() { active.Store(prior) })
}

// loadTestCatalog makes a copy of the test catalog active until the test ends, for a test that
// changes it.
func loadTestCatalog(t *testing.T) *snapshot {
	t.Helper()
	restoreActiveCatalog(t)
	snap := testSnapshot(t)
	active.Store(snap)
	return snap
}

// Policies check compared strings against the same vocabulary, so a catalog value outside it
// would be impossible to name in a policy.
func TestSnapshotRejectsValuesThatPoliciesCannotName(t *testing.T) {
	deployment := func(graph map[string]any) map[string]any {
		return graph["deployments"].(map[string]any)["azure-gpt-5.6-sol"].(map[string]any)
	}
	upstream := func(graph map[string]any) map[string]any { return deployment(graph)["upstream"].(map[string]any) }
	deploymentRoute := func(graph map[string]any) map[string]any {
		return deployment(graph)["routes"].(map[string]any)["azure-chat-completions"].(map[string]any)
	}
	const vocabulary = "outside the policy vocabulary"
	for _, tc := range []struct {
		name  string
		apply func(graph map[string]any)
		want  string
	}{
		{"hosting", func(g map[string]any) { deployment(g)["hosting"] = "Microsoft" }, "names a hosting that the catalog does not list"},
		{"deployment type", func(g map[string]any) { upstream(g)["deploymentType"] = "GlobalStandard" }, vocabulary},
		{"weight precision", func(g map[string]any) { deployment(g)["weightPrecision"] = "fp7" }, vocabulary},
		// Locations are the catalog's places, which name the European Union eu.
		{"processing location", func(g map[string]any) {
			deployment(g)["dataHandling"].(map[string]any)["processingLocation"] = "EU"
		}, "names a location that the catalog does not list"},
		{"country of origin", func(g map[string]any) {
			g["models"].(map[string]any)["gpt-5.6-sol"].(map[string]any)["originCountries"] = []any{"us"}
		}, vocabulary},
		// An extension without its dot, which the route lists too, so that only the vocabulary
		// refuses it.
		{"extension", func(g map[string]any) {
			for _, node := range []map[string]any{g["routes"].(map[string]any)["azure-chat-completions"].(map[string]any), deploymentRoute(g)} {
				node["documentFormats"] = map[string]any{"extensions": []any{"pdf"}, "mediaTypes": []any{"application/pdf"}}
			}
		}, vocabulary},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var whole map[string]any
			if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
				t.Fatal(err)
			}
			tc.apply(whole["graph"].(map[string]any))
			raw, err := json.Marshal(whole)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := snapshotFromCatalogBytes(raw); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestSnapshotRejectsIncompleteOrAmbiguousFileFormats(t *testing.T) {
	route := func(graph map[string]any) map[string]any {
		return graph["routes"].(map[string]any)["openai-responses"].(map[string]any)
	}
	// served is the deployment's record on the route, which states the formats that the provider
	// reads for its model.
	served := func(graph map[string]any) map[string]any {
		deployment := graph["deployments"].(map[string]any)["openai-gpt-5.6-sol"].(map[string]any)
		return deployment["routes"].(map[string]any)["openai-responses"].(map[string]any)
	}
	for _, tc := range []struct {
		name  string
		apply func(map[string]any)
	}{
		{"missing formats", func(g map[string]any) { delete(route(g), "documentFormats") }},
		{"missing array", func(g map[string]any) { delete(route(g)["documentFormats"].(map[string]any), "mediaTypes") }},
		{"wildcard MIME", func(g map[string]any) { route(g)["documentFormats"].(map[string]any)["mediaTypes"] = []any{"text/*"} }},
		{"duplicate extension", func(g map[string]any) {
			route(g)["documentFormats"].(map[string]any)["extensions"] = []any{".pdf", ".pdf"}
		}},
		{"deployment without formats", func(g map[string]any) { delete(served(g), "documentFormats") }},
		{"deployment that reads a format that its route does not", func(g map[string]any) {
			formats := served(g)["documentFormats"].(map[string]any)
			formats["extensions"] = append(formats["extensions"].([]any), ".zzz")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var whole map[string]any
			if err := json.Unmarshal(testCatalogJSON, &whole); err != nil {
				t.Fatal(err)
			}
			tc.apply(whole["graph"].(map[string]any))
			raw, err := json.Marshal(whole)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := snapshotFromCatalogBytes(raw); err == nil {
				t.Fatal("invalid document formats accepted")
			}
		})
	}
}

// Every refusal that the package builds reaches request logs with the code that clients get,
// because the logs keep only codes in the public vocabulary and record any other as its status
// category.
func TestRequestLogsKeepEveryCatalogErrorCode(t *testing.T) {
	files := token.NewFileSet()
	constants := map[string]string{}
	var codes []ast.Expr
	sources, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range sources {
		if strings.HasSuffix(source, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(files, source, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			switch node := node.(type) {
			case *ast.ValueSpec:
				for i, value := range node.Values {
					if literal, ok := value.(*ast.BasicLit); ok && literal.Kind == token.STRING {
						constants[node.Names[i].Name], _ = strconv.Unquote(literal.Value)
					}
				}
			case *ast.CompositeLit:
				if name, ok := node.Type.(*ast.Ident); ok && name.Name == "APIError" {
					for _, element := range node.Elts {
						if field, ok := element.(*ast.KeyValueExpr); ok && field.Key.(*ast.Ident).Name == "Code" {
							codes = append(codes, field.Value)
						}
					}
				}
			}
			return true
		})
	}
	checked := 0
	for _, expression := range codes {
		var code string
		switch value := expression.(type) {
		case *ast.BasicLit:
			code, _ = strconv.Unquote(value.Value)
		case *ast.Ident:
			code = constants[value.Name]
		case *ast.SelectorExpr:
			// Another error's code, such as ErrModelUnavailable.Code, which its own literal covers.
			continue
		}
		if code == "" || billing.NormalizeStogasErrorCode(code, 400) != code {
			t.Errorf("%s: request logs record %q as another code", files.Position(expression.Pos()), code)
		}
		checked++
	}
	if checked < 20 {
		t.Fatalf("found only %d error codes", checked)
	}
}
