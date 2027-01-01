package stogashttp

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// A request to use a secret holds only the fields of its use, as one JSON object. Control sends no
// other, so anything else is a mistake that the gateway refuses before it uses a secret, and no
// answer repeats one.
func TestStoredByokRequestsTakeOnlyTheirFields(t *testing.T) {
	const (
		target = `"target":{"endpoint":"https://stogas-east.openai.azure.com","storageLocation":"US"}`
	)
	grant := &billing.StoredByokGrant{
		OrganizationID: "0196f0f4-0000-7000-8000-000000000001", ByokID: "0196f0f4-0000-7000-8000-000000000002",
		Provider: "azure", Scope: billing.StoredByokProbe,
	}
	for _, test := range []struct {
		name, path, body string
		valid            bool
	}{
		{"a probe", storedByokProbePath, `{"secret":"sk-new"}`, true},
		{"a probe of a saved secret", storedByokProbePath, `{"encryptedSecret":"v1.a.b"}`, true},
		{"an Azure probe", storedByokProbePath, `{"secret":"sk-new",` + target + "}\n", true},
		{"an unknown field", storedByokProbePath, `{"secret":"sk-new","provider":"openai"}`, false},
		{"a check's start in a probe", storedByokProbePath, `{"secret":"sk-new","startedAt":"2026-11-03T12:00:00.123Z"}`, false},
		{"an account in a probe", storedByokProbePath, `{"secret":"sk-new","azureAccountId":"/subscriptions/00000000-0000-4000-8000-000000000003"}`, false},
		{"an unknown field of the target", storedByokProbePath, `{"secret":"sk-new","target":{"endpoint":"https://stogas-east.openai.azure.com","accountId":"a"}}`, false},
		{"a second value", storedByokProbePath, `{"secret":"sk-new"} {}`, false},
		{"trailing text", storedByokProbePath, `{"secret":"sk-new"}x`, false},
		{"an array", storedByokProbePath, `[{"secret":"sk-new"}]`, false},
		{"no body", storedByokProbePath, ``, false},
		{"a query", storedByokProbePath + "?debug=1", `{"secret":"sk-new"}`, false},
		{"over 16 KiB", storedByokProbePath, `{"secret":"` + strings.Repeat("a", storedByokMaxBody) + `"}`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := newTestRequest(t)
			ctx.request.Method = http.MethodPost
			testRequestURI(ctx, test.path)
			testRequestBody(ctx, test.body)
			ctx.credential = &apiCredential{Stored: grant}
			server := &Server{}
			server.probeStoredByok(ctx)
			// Without a runtime, a request that parses stops where it needs the gateway's keys.
			response := testResponse(ctx)
			want, code := http.StatusBadRequest, `"invalid_request"`
			if test.valid {
				want, code = http.StatusServiceUnavailable, `"gateway_unavailable"`
			}
			if response.Code != want || !strings.Contains(response.Body.String(), code) || strings.Contains(response.Body.String(), "sk-new") {
				t.Fatalf("status %d: %s", response.Code, response.Body.String())
			}
		})
	}
}

// reachOf asks which deployments a credential with the stated facts reaches, and gives the answer by
// deployment, or the status of a refusal.
func reachOf(t *testing.T, provider, body string) (map[string]storedByokReachDeployment, int) {
	t.Helper()
	reached, _, status := reachAndRegions(t, provider, body)
	return reached, status
}

// reachAndRegions gives with the answer of reachOf the Regions that the credential can name.
func reachAndRegions(t *testing.T, provider, body string) (map[string]storedByokReachDeployment, []string, int) {
	t.Helper()
	ctx := newTestRequest(t)
	ctx.request.Method = http.MethodPost
	testRequestURI(ctx, storedByokReachPath)
	testRequestBody(ctx, body)
	ctx.credential = &apiCredential{Stored: &billing.StoredByokGrant{Provider: provider, Scope: billing.StoredByokReach}}
	(&Server{}).reachStoredByok(ctx)
	response := testResponse(ctx)
	if response.Code != http.StatusOK {
		return nil, nil, response.Code
	}
	var answer struct {
		Deployments []storedByokReachDeployment `json:"deployments"`
		Regions     []string                    `json:"regions"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &answer); err != nil {
		t.Fatal(err)
	}
	if answer.Regions == nil || !slices.IsSorted(answer.Regions) || len(slices.Compact(slices.Clone(answer.Regions))) != len(answer.Regions) {
		t.Fatalf("Regions %v", answer.Regions)
	}
	reached := make(map[string]storedByokReachDeployment, len(answer.Deployments))
	for i, deployment := range answer.Deployments {
		if i > 0 && deployment.ID <= answer.Deployments[i-1].ID {
			t.Fatalf("%s comes after %s", deployment.ID, answer.Deployments[i-1].ID)
		}
		reached[deployment.ID] = deployment
	}
	return reached, answer.Regions, http.StatusOK
}

// withReason lists the deployments that the credential does not reach for a reason, or with none
// those that it reaches.
func withReason(reach map[string]storedByokReachDeployment, reason string) []string {
	var ids []string
	for id, deployment := range reach {
		if deployment.Reason == reason {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

// Each part of what an owner states takes deployments away for its own reason, and what is left is
// what a key with that credential alone serves. The catalog changes, so the test names no
// deployment: it follows the answer's own.
func TestReachSaysWhatKeepsACredentialFromADeployment(t *testing.T) {
	const bedrock = `"target":{"hosting":["amazon"],"regions":["eu-west-1"]}`
	europe, _ := reachOf(t, "aws", `{`+bedrock+`}`)
	if reached, hosting, region := withReason(europe, ""), withReason(europe, reachHosting), withReason(europe, reachRegion); len(reached) == 0 || len(hosting) == 0 || len(region) == 0 {
		t.Fatalf("Bedrock in Ireland reaches %d deployments and misses %d for who runs them and %d for the Region", len(reached), len(hosting), len(region))
	}
	for id, deployment := range europe {
		if (deployment.Reason == reachHosting) != (deployment.Hosting != "") || (deployment.Reason == catalog.RemovedAccountOption) != (len(deployment.AccountOptions) > 0) {
			t.Fatalf("%s: %+v", id, deployment)
		}
	}

	// The gateway says of a key with the same credential that it serves what the credential reaches.
	snapshot := &billing.KeyConfigSnapshot{Credentials: map[string][]billing.CredentialSelection{"aws": {{
		Mode: catalog.CredentialStored, Credential: &billing.CachedCredential{Target: &billing.CloudTarget{Hosting: []string{"amazon"}, Regions: []string{"eu-west-1"}}},
	}}}}
	now := time.Now()
	input := simulatedRoutingInput(snapshot, now)
	input.CredentialClass = nil // which only a snapshot from the database numbers
	if served, ok := catalog.ServedDeployments(&input, now); !ok || !slices.Equal(served, withReason(europe, "")) {
		t.Fatalf("the key serves %v, and the credential reaches %v", served, withReason(europe, ""))
	}

	// A workspace adds what Anthropic runs, and another Region has other deployments.
	workspace, _ := reachOf(t, "aws", `{"target":{"hosting":["amazon","anthropic"],"regions":["eu-west-1"]}}`)
	if len(withReason(workspace, reachHosting)) > 0 || !slices.Equal(withReason(workspace, reachRegion), withReason(europe, reachRegion)) {
		t.Fatal("a workspace leaves deployments that another company runs")
	}
	virginia, _ := reachOf(t, "aws", `{"target":{"hosting":["amazon"],"regions":["us-east-1"]}}`)
	if len(virginia) != len(europe) || slices.Equal(withReason(virginia, reachRegion), withReason(europe, reachRegion)) {
		t.Fatal("two Regions of AWS serve the same deployments")
	}
	// Two Regions reach what either reaches, and a credential that names none misses nothing for them.
	both, _ := reachOf(t, "aws", `{"target":{"hosting":["amazon"],"regions":["us-east-1","eu-west-1"]}}`)
	for id := range both {
		if missed := both[id].Reason == reachRegion; missed != (virginia[id].Reason == reachRegion && europe[id].Reason == reachRegion) {
			t.Errorf("%s: missed %t in two Regions, %+v in Virginia and %+v in Ireland", id, missed, virginia[id], europe[id])
		}
	}
	if every, _ := reachOf(t, "aws", `{"target":{"hosting":["amazon"]}}`); len(withReason(every, reachRegion)) > 0 || !slices.Equal(withReason(every, reachHosting), withReason(europe, reachHosting)) {
		t.Fatalf("a credential for every Region misses %v", withReason(every, reachRegion))
	}
	// Google Cloud answers a deployment at one location, so a list leaves the others.
	every, _ := reachOf(t, "google-cloud", `{"target":{"hosting":["google"]}}`)
	eu, _ := reachOf(t, "google-cloud", `{"target":{"hosting":["google"],"regions":["eu"]}}`)
	if missed := withReason(eu, reachRegion); len(withReason(every, reachRegion)) > 0 || len(missed) == 0 || len(missed) >= len(withReason(every, "")) {
		t.Fatalf("the eu location of Google Cloud misses %d deployments", len(missed))
	}

	// An option that a deployment requires opens it, and any one of several is enough.
	bare, _ := reachOf(t, "anthropic", `{}`)
	closed := withReason(bare, catalog.RemovedAccountOption)
	if len(closed) == 0 {
		t.Fatal("no deployment of Anthropic requires an account option")
	}
	for _, id := range closed {
		for _, option := range bare[id].AccountOptions {
			if held, _ := reachOf(t, "anthropic", `{"accountOptions":["`+option+`"]}`); held[id].Reason != "" {
				t.Errorf("%s stays closed with %s: %+v", id, option, held[id])
			}
		}
	}

	// Model access takes away what it leaves out, and a name that no record has matches nothing.
	open := withReason(bare, "")[0]
	only, _ := reachOf(t, "anthropic", `{"modelAccess":{"allow":["deployment:`+open+`"]}}`)
	if !slices.Equal(withReason(only, ""), []string{open}) {
		t.Fatalf("an allow list of %s leaves %v", open, withReason(only, ""))
	}
	without, _ := reachOf(t, "anthropic", `{"modelAccess":{"deny":["deployment:`+open+`","deployment:none"]}}`)
	if !slices.Equal(withReason(without, catalog.RemovedModelAccess), []string{open}) {
		t.Fatalf("a deny list of %s removes %v", open, withReason(without, catalog.RemovedModelAccess))
	}
}

// The form offers the Regions that change what a credential reaches: none for what Anthropic runs,
// which has one place for each workspace, or for a provider without Regions.
func TestReachListsTheRegionsThatACredentialCanName(t *testing.T) {
	for _, test := range []struct {
		provider, hosting string
		some              []string
	}{
		{"aws", `"amazon"`, []string{"ca-central-1", "eu-west-1", "us-east-1"}},
		{"aws", `"amazon","anthropic"`, []string{"ca-central-1", "eu-west-1", "us-east-1"}},
		{"aws", `"anthropic"`, nil},
		{"google-cloud", `"google"`, []string{"eu", "global", "us"}},
		{"google-cloud", `"anthropic","google"`, []string{"eu", "global", "us"}},
	} {
		// What the credential names now does not narrow what it can name.
		for _, named := range []string{``, `,"regions":["eu-west-1"]`} {
			_, regions, _ := reachAndRegions(t, test.provider, `{"target":{"hosting":[`+test.hosting+`]`+named+`}}`)
			if missing := slices.DeleteFunc(slices.Clone(test.some), func(region string) bool { return slices.Contains(regions, region) }); len(missing) > 0 || (test.some == nil) != (len(regions) == 0) {
				t.Errorf("%s run by %s lists %v without %v", test.provider, test.hosting, regions, missing)
			}
			if slices.ContainsFunc(regions, func(region string) bool { return strings.Contains(region, "gov") || strings.HasPrefix(region, "cn-") }) {
				t.Errorf("%s lists another partition in %v", test.provider, regions)
			}
		}
	}
	if _, regions, _ := reachAndRegions(t, "openai", `{}`); len(regions) > 0 {
		t.Errorf("OpenAI lists %v", regions)
	}
}

// Control sends the facts that a credential of the provider can have. Anything else is a mistake of
// ours, and an Azure credential serves what its resource holds instead.
func TestReachTakesOnlyTheFactsOfItsProvider(t *testing.T) {
	const aws = `"target":{"hosting":["amazon"],"regions":["us-east-1"]}`
	entry := func(length int) string {
		return `{"modelAccess":{"deny":["` + strings.Repeat("a", length) + `"]}}`
	}
	for _, test := range []struct {
		name, provider, body string
		status               int
	}{
		{"nothing stated", "openai", `{}`, http.StatusOK},
		{"every fact", "aws", `{` + aws + `,"accountOptions":["hipaa"],"modelAccess":{"allow":["group:claude"]}}`, http.StatusOK},
		{"an option that the catalog does not list", "openai", `{"accountOptions":["none"]}`, http.StatusOK},
		{"a list of 150,000 characters", "openai", entry(150_000), http.StatusOK},
		{"over 256 KiB", "openai", entry(storedByokReachMaxBody), http.StatusBadRequest},
		{"no target for AWS", "aws", `{}`, http.StatusBadRequest},
		{"every Region of AWS", "aws", `{"target":{"hosting":["amazon"]}}`, http.StatusOK},
		{"over 64 Regions", "aws", `{"target":{"hosting":["amazon"],"regions":["us-east-1"` + strings.Repeat(`,"us-east-1"`, 64) + `]}}`, http.StatusBadRequest},
		{"Regions for Azure", "azure", `{"target":{"endpoint":"https://stogas-east.openai.azure.com","regions":["eastus"]}}`, http.StatusBadRequest},
		{"a target for OpenAI", "openai", `{` + aws + `}`, http.StatusBadRequest},
		{"Azure", "azure", `{"target":{"endpoint":"https://stogas-east.openai.azure.com","storageLocation":"US"}}`, http.StatusBadRequest},
		{"model access without a list", "openai", `{"modelAccess":{}}`, http.StatusBadRequest},
		{"an unknown field", "openai", `{"secret":"sk-new"}`, http.StatusBadRequest},
		{"no body", "openai", ``, http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, status := reachOf(t, test.provider, test.body); status != test.status {
				t.Fatalf("status %d, want %d", status, test.status)
			}
		})
	}
	ctx := newTestRequest(t)
	ctx.request.Method = http.MethodPost
	testRequestURI(ctx, storedByokReachPath)
	testRequestBody(ctx, `{}`)
	ctx.credential = &apiCredential{Stored: &billing.StoredByokGrant{Provider: "openai", Scope: billing.StoredByokCheck}}
	(&Server{}).reachStoredByok(ctx)
	if response := testResponse(ctx); response.Code != http.StatusUnauthorized {
		t.Fatalf("a grant for a check answers %d", response.Code)
	}
}
