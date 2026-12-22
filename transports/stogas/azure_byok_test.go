package stogas

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/azureauth"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/outcome"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

func azureTestCredential(t *testing.T) string {
	t.Helper()
	encoded, err := json.Marshal(azureByokCredential{
		ClientID:     "00000000-0000-4000-8000-000000000002",
		ClientSecret: "azure-client-secret",
		Schema:       azureByokSchema,
		TenantID:     "00000000-0000-4000-8000-000000000001",
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func azureTestBinding() billing.AzureBinding {
	return billing.AzureBinding{
		DeploymentName:     "customer-sol",
		DeploymentType:     "global_standard",
		Endpoint:           "https://example.openai.azure.com",
		Hosting:            "microsoft",
		ModelFormat:        "OpenAI",
		ModelName:          "gpt-5.6-sol",
		ModelVersion:       "2026-07-09",
		ProcessingLocation: "world",
		StorageLocation:    "US",
	}
}

func azureTestResolution() *catalog.ResolvedRequest {
	return &catalog.ResolvedRequest{
		Deployment: catalog.Deployment{
			ID:      "azure-gpt-5.6-sol",
			ModelID: "gpt-5.6-sol",
			DataHandling: catalog.DataHandling{
				ProcessingLocation: "world",
				RetentionDays:      new(int),
				StorageLocation:    "unknown",
			},
			Hosting:   "microsoft",
			Locations: testPlaces,
			Upstream: catalog.Upstream{
				DeploymentType: "global_standard",
				Model:          "gpt-5.6-sol",
				ModelFormat:    "OpenAI",
				ModelVersion:   "2026-07-09",
				ServiceTier:    catalog.TierStandard,
			},
		},
		Provider: schemas.Azure,
		Route:    catalog.RouteChat,
	}
}

func TestAzureCredentialEligibilityUsesOnlyLiveCompatibleBindings(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*billing.AzureBinding)
		want   error
	}{
		{"compatible", func(*billing.AzureBinding) {}, nil},
		{"wrong model", func(b *billing.AzureBinding) { b.ModelName = "other" }, billing.ErrByokTarget},
		{"wrong version", func(b *billing.AzureBinding) { b.ModelVersion = "2026-07-10" }, billing.ErrByokTarget},
		{"wrong format", func(b *billing.AzureBinding) { b.ModelFormat = "Anthropic" }, billing.ErrByokTarget},
		{"wrong hosting", func(b *billing.AzureBinding) { b.Hosting = "anthropic" }, billing.ErrByokTarget},
		{"wrong deployment type", func(b *billing.AzureBinding) { b.DeploymentType = "data_zone_standard_us" }, billing.ErrByokTarget},
		{"untrusted endpoint", func(b *billing.AzureBinding) { b.Endpoint = "https://example.com" }, billing.ErrByokTarget},
		{"a name that Azure gives no deployment", func(b *billing.AzureBinding) { b.DeploymentName = "customer sol" }, billing.ErrByokTarget},
		{"a name of 65 characters", func(b *billing.AzureBinding) { b.DeploymentName = strings.Repeat("a", 65) }, billing.ErrByokTarget},
	} {
		t.Run(test.name, func(t *testing.T) {
			binding := azureTestBinding()
			test.change(&binding)
			snapshot := &billing.KeyConfigSnapshot{Credentials: map[string][]billing.CredentialSelection{"azure": {{Credential: &billing.CachedCredential{Bindings: []billing.AzureCredentialBinding{{AzureBinding: binding}}}}}}}
			target := CredentialTarget(snapshot)
			if _, got := target(schemas.Azure, 0, azureTestResolution().Deployment); got != (test.want == nil) {
				t.Fatalf("eligible=%v want=%v", got, test.want == nil)
			}
			if storage, serves := target(schemas.OpenAI, 0, catalog.Deployment{}); !serves || storage != "" {
				t.Fatal("Azure target metadata affected another provider")
			}
		})
	}
}

func TestAzureCredentialEligibilityRetainsMultipleTargetsAndRequestVariants(t *testing.T) {
	bindings := []billing.AzureCredentialBinding{
		{AzureBinding: azureTestBinding()},
		{AzureBinding: azureTestBinding()},
	}
	bindings[0].Endpoint = "https://example.com"
	bindings[1].DeploymentName = "another-target"
	snapshot := &billing.KeyConfigSnapshot{Credentials: map[string][]billing.CredentialSelection{
		"azure": {{Credential: &billing.CachedCredential{Bindings: bindings}}},
	}}
	target := CredentialTarget(snapshot)
	deployment := azureTestResolution().Deployment
	deployment.Upstream.ServiceTier = catalog.TierFast
	deployment.Upstream.ReasoningMode = "pro"
	if _, serves := target(schemas.Azure, 0, deployment); !serves {
		t.Fatal("an unusable target hid a usable target supporting the same request variants")
	}
	deployment.DataHandling.ProcessingLocation = "eu"
	if _, serves := target(schemas.Azure, 0, deployment); serves {
		t.Fatal("matching model identity bypassed the requested processing boundary")
	}
}

// Azure lets an account deploy Claude Mythos only once Anthropic approved it, so an Azure
// credential serves the deployment that its account holds without stating the option that the
// deployment requires, also for a group. A credential of another provider must hold the option.
func TestAzureDeploymentShowsTheAccountOptionItRequires(t *testing.T) {
	binding := azureTestBinding()
	binding.DeploymentName, binding.Endpoint = "customer-mythos", "https://example.services.ai.azure.com"
	binding.Hosting, binding.ModelFormat, binding.ModelName, binding.ModelVersion = "anthropic", "Anthropic", "claude-mythos-5", "1"
	binding.ProcessingLocation, binding.StorageLocation = "unknown", "US"
	credential := func(held ...string) []billing.CredentialSelection {
		return []billing.CredentialSelection{{Mode: "stored", ID: "credential", Credential: &billing.CachedCredential{
			ID: "credential", EncryptedSecret: "sealed", AccountOptions: held, Bindings: []billing.AzureCredentialBinding{{AzureBinding: binding}},
		}}}
	}
	for _, test := range []struct {
		name, model string
		credentials map[string][]billing.CredentialSelection
		deployment  string
		code        string
	}{
		{name: "Azure's own deployment", model: "provider:azure claude-mythos-5", credentials: map[string][]billing.CredentialSelection{"azure": credential()},
			deployment: "azure-claude-mythos-5-v1-anthropic-hosted"},
		{name: "Azure's own deployment in a group", model: "group:claude-mythos", credentials: map[string][]billing.CredentialSelection{"azure": credential()},
			deployment: "azure-claude-mythos-5-v1-anthropic-hosted"},
		{name: "another provider without the option", model: "group:claude-mythos", credentials: map[string][]billing.CredentialSelection{"anthropic": credential()},
			code: catalog.ErrByokAccountOption.Code},
		{name: "another provider with the option", model: "anthropic-claude-mythos-5",
			credentials: map[string][]billing.CredentialSelection{"anthropic": credential("claude-mythos-access")},
			deployment:  "anthropic-claude-mythos-5"},
		{name: "another provider with one of two options", model: "anthropic-claude-mythos-5-1",
			credentials: map[string][]billing.CredentialSelection{"anthropic": credential("life-sciences-verification-program")},
			deployment:  "anthropic-claude-mythos-5-1"},
	} {
		t.Run(test.name, func(t *testing.T) {
			snapshot := &billing.KeyConfigSnapshot{Credentials: test.credentials}
			available := map[string][]int{}
			for provider := range test.credentials {
				available[provider] = []int{0}
			}
			resolution, err := catalog.ResolveRequest(catalog.RequestInput{
				Body: []byte(`{"model":"` + test.model + `","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}`), Method: "POST", Path: "/v1/messages",
				AvailableCredentials: available,
				CredentialTarget:     CredentialTarget(snapshot),
				CredentialOptions:    CredentialAccountOptions(snapshot),
			})
			if test.code != "" {
				if err == nil || catalog.PublicError(err).Code != test.code {
					t.Fatalf("error %v, want %s", err, test.code)
				}
				// Either program opens Mythos 5.1, so the refusal names each option once.
				if message := catalog.PublicError(err).Message; !strings.Contains(message, "holds Claude Mythos access or Life Sciences Verification Program.") {
					t.Fatalf("the refusal does not name the options: %s", message)
				}
				return
			}
			if err != nil || resolution.Deployment.ID != test.deployment {
				t.Fatalf("deployment %v, %v, want %s", resolution, err, test.deployment)
			}
		})
	}
}

// An Azure pair names the deployment that the cached credential selects and takes back the
// encrypted reasoning of its resource, until its hold chooses another deployment, which the body
// then names and which binds what the pair returns.
func TestAzureReasoningFollowsTheResourceOfTheHeldDeployment(t *testing.T) {
	cached, moved, renamed := azureTestBinding(), azureTestBinding(), azureTestBinding()
	moved.Endpoint = "https://moved.openai.azure.com"
	renamed.DeploymentName = "customer-sol-2"
	snapshot := &billing.KeyConfigSnapshot{Credentials: map[string][]billing.CredentialSelection{
		"azure": {{Mode: "stored", ID: "credential", Credential: &billing.CachedCredential{
			ID: "credential", EncryptedSecret: "sealed", Bindings: []billing.AzureCredentialBinding{{AzureBinding: cached}},
		}}},
	}}
	tag := func(binding billing.AzureBinding) string { return snapshot.AccountTag("azure", 0, binding.Endpoint) }
	body := `{"model":"gpt-5.6-sol","input":[{"role":"user","content":"hi"},` +
		`{"type":"reasoning","id":"rs_cached","summary":[],"encrypted_content":"openai:` + tag(cached) + `:from-cached"},` +
		`{"type":"reasoning","id":"rs_moved","summary":[],"encrypted_content":"openai:` + tag(moved) + `:from-moved"},` +
		`{"role":"assistant","content":"Hello."},{"role":"user","content":"again"}]}`
	for held, want := range map[*billing.AzureBinding]string{&cached: "from-cached", &moved: "", &renamed: "from-cached"} {
		resolution, err := catalog.ResolveRequest(catalog.RequestInput{
			Body: []byte(body), Method: "POST", Path: "/v1/responses",
			AvailableCredentials: map[string][]int{"azure": {0}},
			CredentialTarget:     CredentialTarget(snapshot),
		})
		if err != nil {
			t.Fatal(err)
		}
		BindAccount(snapshot, resolution)
		if resolution.Model != cached.DeploymentName || resolution.ReportedModel() != "gpt-5.6-sol" {
			t.Fatalf("the body names %q before the hold, reporting %q", resolution.Model, resolution.ReportedModel())
		}
		state := NewState(resolution, "sk-test", nil, AdapterFor(resolution.Provider))
		if err := state.Adapter.ValidateRequest(state); err != nil {
			t.Fatal(err)
		}
		state.Authorization = &billing.Authorization{AzureBinding: held}
		wireModel := resolution.Model
		// ApplyUpstreamCredentials names the held deployment.
		if err := resolution.SetWireModel(held.DeploymentName); err != nil {
			t.Fatal(err)
		}
		if changed := BindHeldAccount(snapshot, state, wireModel); changed != (held != &cached) {
			t.Fatalf("held %s %s: changed %v", held.Endpoint, held.DeploymentName, changed)
		}
		request, err := resolution.ToBifrost(nil)
		if err != nil {
			t.Fatal(err)
		}
		if request.ResponsesRequest.Model != held.DeploymentName {
			t.Fatalf("held %s: body names %q", held.DeploymentName, request.ResponsesRequest.Model)
		}
		var kept []string
		for _, item := range request.ResponsesRequest.Input {
			if item.ResponsesReasoning != nil && item.ResponsesReasoning.EncryptedContent != nil {
				kept = append(kept, *item.ResponsesReasoning.EncryptedContent)
			}
		}
		if strings.Join(kept, ",") != want {
			t.Fatalf("held %s: reasoning %v, want %q", held.Endpoint, kept, want)
		}
		if bound := resolution.BindEncryptedReasoning("next"); bound != "openai:"+tag(*held)+":next" {
			t.Fatalf("held %s: reply reasoning %q", held.Endpoint, bound)
		}
	}
}

// A resource keeps data at rest in its Azure geography, so a pair stores where its credential's
// resource is: a policy that keeps storage in Europe reaches a Global Standard deployment in a
// German resource and not one in a US resource. The record states the resource's place, and the
// hold takes only a live deployment that keeps data there.
func TestAzureResourceGeographyNarrowsStorage(t *testing.T) {
	document, _ := json.Marshal(map[string]any{"routing": map[string]string{"filter": `"europe" in deployment.dataHandling.storageWithin`}})
	source, err := policy.CompileSource(document)
	if err != nil {
		t.Fatal(err)
	}
	config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
	if err != nil {
		t.Fatal(err)
	}
	for _, place := range []string{"DE", "US"} {
		binding := azureTestBinding()
		binding.StorageLocation = place
		snapshot := &billing.KeyConfigSnapshot{Credentials: map[string][]billing.CredentialSelection{
			"azure": {{Mode: "stored", Credential: &billing.CachedCredential{Bindings: []billing.AzureCredentialBinding{{AzureBinding: binding}}}}},
		}}
		resolution, err := catalog.ResolveRequest(catalog.RequestInput{
			Body: []byte(`{"model":"gpt-5.6-sol","input":"hello"}`), Method: "POST", Path: "/v1/responses", Policy: config,
			AvailableCredentials: map[string][]int{"azure": {0}},
			CredentialTarget:     CredentialTarget(snapshot),
		})
		if place == "US" {
			if err == nil {
				t.Fatalf("a US resource passed a policy that keeps storage in Europe: %s", resolution.Deployment.ID)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if got := resolution.EffectiveDataHandling().StorageLocation; resolution.Deployment.ID != "azure-gpt-5.6-sol" || got != "DE" {
			t.Fatalf("deployment %s stores in %s", resolution.Deployment.ID, got)
		}
		if held := billingUpstreamTarget(resolution).StorageLocations; !slices.Contains(held, "DE") || slices.Contains(held, "US") {
			t.Fatalf("the hold takes deployments that store in %v", held)
		}
	}
}

func TestAzureOnlyCredentialSelectsItsConfiguredDeploymentWithoutSecretAccess(t *testing.T) {
	snapshot := &billing.KeyConfigSnapshot{Credentials: map[string][]billing.CredentialSelection{
		"azure": {{Mode: "stored", Credential: &billing.CachedCredential{Bindings: []billing.AzureCredentialBinding{{AzureBinding: azureTestBinding()}}}}},
	}}
	for _, path := range []string{"/v1/chat/completions", "/v1/responses"} {
		body := `{"model":"gpt-5.6-sol","messages":[{"role":"user","content":"hello"}]}`
		if path == "/v1/responses" {
			body = `{"model":"gpt-5.6-sol","input":"hello"}`
		}
		resolved, err := catalog.ResolveRequest(catalog.RequestInput{
			Body: []byte(body), Method: "POST", Path: path,
			AvailableCredentials: map[string][]int{"azure": {0}},
			CredentialTarget:     CredentialTarget(snapshot),
		})
		if err != nil || resolved == nil || resolved.Deployment.ID != "azure-gpt-5.6-sol" {
			t.Fatalf("result=%v error=%v", resolved, err)
		}
	}
}

func TestParseAzureByokCredential(t *testing.T) {
	valid := azureTestCredential(t)
	parsed, err := parseAzureByokCredential(valid)
	if err != nil || parsed.ClientSecret != "azure-client-secret" {
		t.Fatalf("valid Azure credential = %#v, err=%v", parsed, err)
	}

	// An application without a secret signs in with the organization's federation token.
	federated := `{"clientId":"00000000-0000-4000-8000-000000000002","schema":"` + azureByokSchema + `","tenantId":"00000000-0000-4000-8000-000000000001"}`
	if parsed, err := parseAzureByokCredential(federated); err != nil || parsed.ClientSecret != "" {
		t.Fatalf("federated Azure credential = %#v, err=%v", parsed, err)
	}

	// A resource's API key signs in by itself.
	key := `{"apiKey":"azure-api-key","schema":"` + azureByokSchema + `"}`
	if parsed, err := parseAzureByokCredential(key); err != nil || parsed.APIKey != "azure-api-key" || parsed.ClientID != "" {
		t.Fatalf("Azure API key = %#v, err=%v", parsed, err)
	}

	tests := map[string]string{
		"secret with space":        strings.Replace(valid, "azure-client-secret", "azure secret", 1),
		"a key and an application": strings.Replace(valid, `"schema"`, `"apiKey":"azure-api-key","schema"`, 1),
		"a key with a tenant":      strings.Replace(key, `"schema"`, `"tenantId":"00000000-0000-4000-8000-000000000001","schema"`, 1),
		"a key with a space":       strings.Replace(key, "azure-api-key", "azure key", 1),
		"neither":                  `{"schema":"` + azureByokSchema + `"}`,
		"unknown schema":           strings.Replace(valid, azureByokSchema, "unknown", 1),
		"unknown field":            strings.Replace(valid, `"schema"`, `"extra":true,"schema"`, 1),
		"invalid client ID":        strings.Replace(valid, "00000000-0000-4000-8000-000000000002", "client", 1),
		"trailing JSON":            valid + `{}`,
	}
	for name, raw := range tests {
		t.Run(name, func(t *testing.T) {
			if _, parseErr := parseAzureByokCredential(raw); parseErr == nil {
				t.Fatal("expected Azure credential validation failure")
			}
		})
	}
}

type azureTokenFunc func(context.Context, azureauth.Credential) (string, error)

func (f azureTokenFunc) Token(ctx context.Context, credential azureauth.Credential) (string, error) {
	return f(ctx, credential)
}

// azureTestAccount is the account of an authorization, whose application gets a token when asked.
func azureTestAccount(authorization *billing.Authorization, resolution *catalog.ResolvedRequest) (providerAccount, error) {
	return newAzureAccount(authorization, resolution, azureTokenFunc(func(context.Context, azureauth.Credential) (string, error) { return "token", nil }))
}

func TestAzureAccountUsesOnlyTheAuthorizedExactBinding(t *testing.T) {
	binding := azureTestBinding()
	authorization := &billing.Authorization{
		AzureBinding:       &binding,
		UpstreamByok:       "00000000-0000-8000-8000-000000000001",
		UpstreamByokSecret: azureTestCredential(t),
	}
	resolution := azureTestResolution()
	account, err := azureTestAccount(authorization, resolution)
	if err != nil {
		t.Fatal(err)
	}
	if resolution.Model != "customer-sol" {
		t.Fatalf("wire model was not bound: %s", resolution.Model)
	}
	// Core never receives an application's secret: the account signs in for a token instead.
	if key := account.key; key.Value.GetValue() != "" || account.signIn == nil || key.AzureKeyConfig == nil ||
		key.AzureKeyConfig.Endpoint.GetValue() != binding.Endpoint ||
		key.AzureKeyConfig.ClientSecret != nil || key.AzureKeyConfig.ClientID != nil || key.AzureKeyConfig.TenantID != nil {
		t.Fatalf("unexpected Azure account: %#v", account)
	}
	// An API key is the key's own value, which core sends in the header of the model's API.
	keyed := *authorization
	keyed.UpstreamByokSecret = `{"apiKey":"azure-api-key","schema":"` + azureByokSchema + `"}`
	if account, err = azureTestAccount(&keyed, azureTestResolution()); err != nil || account.signIn != nil ||
		account.key.Value.GetValue() != "azure-api-key" || account.key.AzureKeyConfig.Endpoint.GetValue() != binding.Endpoint {
		t.Fatalf("Azure API key account: %#v, %v", account, err)
	}

	for _, upstream := range []catalog.Upstream{
		{DeploymentType: "global_standard", Model: "gpt-5.6-sol", ModelFormat: "OpenAI", ModelVersion: "2026-07-09", ServiceTier: catalog.TierFast},
		{DeploymentType: "global_standard", Model: "gpt-5.6-sol", ModelFormat: "OpenAI", ModelVersion: "2026-07-09", ReasoningMode: "pro"},
	} {
		resolution := azureTestResolution()
		resolution.Deployment.Upstream = upstream
		if _, variantErr := azureTestAccount(authorization, resolution); variantErr != nil || resolution.Model != "customer-sol" {
			t.Fatalf("request control variant selected %s, err=%v", resolution.Model, variantErr)
		}
	}
}

func TestAzureAccountRejectsTargetOrEndpointSubstitution(t *testing.T) {
	baseBinding := azureTestBinding()
	baseResolution := azureTestResolution()
	tests := map[string]func(*billing.AzureBinding, *catalog.ResolvedRequest){
		"deployment type": func(binding *billing.AzureBinding, _ *catalog.ResolvedRequest) {
			binding.DeploymentType = "data_zone_standard_us"
		},
		"hosting":       func(binding *billing.AzureBinding, _ *catalog.ResolvedRequest) { binding.Hosting = "fireworks" },
		"model format":  func(binding *billing.AzureBinding, _ *catalog.ResolvedRequest) { binding.ModelFormat = "Fireworks" },
		"model name":    func(binding *billing.AzureBinding, _ *catalog.ResolvedRequest) { binding.ModelName = "gpt-5.6-terra" },
		"model version": func(binding *billing.AzureBinding, _ *catalog.ResolvedRequest) { binding.ModelVersion = "2026-07-10" },
		"processing location": func(binding *billing.AzureBinding, _ *catalog.ResolvedRequest) {
			binding.ProcessingLocation = "ZZ"
		},
		"storage location": func(binding *billing.AzureBinding, _ *catalog.ResolvedRequest) {
			binding.StorageLocation = "multi-region"
		},
		"processing outside catalog boundary": func(_ *billing.AzureBinding, resolution *catalog.ResolvedRequest) {
			resolution.Deployment.DataHandling.ProcessingLocation = "eu"
		},
		"storage outside catalog boundary": func(_ *billing.AzureBinding, resolution *catalog.ResolvedRequest) {
			resolution.Deployment.DataHandling.StorageLocation = "SE"
		},
		"arbitrary host": func(binding *billing.AzureBinding, _ *catalog.ResolvedRequest) {
			binding.Endpoint = "https://attacker.example"
		},
		"nested account": func(binding *billing.AzureBinding, _ *catalog.ResolvedRequest) {
			binding.Endpoint = "https://a.b.openai.azure.com"
		},
		"userinfo": func(binding *billing.AzureBinding, _ *catalog.ResolvedRequest) {
			binding.Endpoint = "https://user@example.openai.azure.com"
		},
		"query": func(binding *billing.AzureBinding, _ *catalog.ResolvedRequest) { binding.Endpoint += "?x=1" },
		"project on deployment": func(binding *billing.AzureBinding, _ *catalog.ResolvedRequest) {
			binding.Endpoint = "https://example.services.ai.azure.com/api/projects/project"
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			binding := baseBinding
			resolution := *baseResolution
			resolution.Deployment = baseResolution.Deployment
			mutate(&binding, &resolution)
			_, err := azureTestAccount(&billing.Authorization{
				AzureBinding:       &binding,
				UpstreamByok:       "00000000-0000-8000-8000-000000000001",
				UpstreamByokSecret: azureTestCredential(t),
			}, &resolution)
			if err == nil {
				t.Fatal("expected exact Azure binding rejection")
			}
		})
	}
}

func TestAzureAccountAcceptsNarrowerLocations(t *testing.T) {
	binding := azureTestBinding()
	binding.ProcessingLocation = "eu"
	binding.StorageLocation = "SE"
	resolution := azureTestResolution()
	resolution.Deployment.DataHandling.ProcessingLocation = "eu"
	resolution.Deployment.DataHandling.StorageLocation = "europe"

	account, err := azureTestAccount(&billing.Authorization{
		AzureBinding:       &binding,
		UpstreamByok:       "00000000-0000-8000-8000-000000000001",
		UpstreamByokSecret: azureTestCredential(t),
	}, resolution)
	if err != nil || resolution.Model != binding.DeploymentName {
		t.Fatalf("narrower Azure binding was rejected: account=%#v err=%v", account, err)
	}
}

// The account's place states where Microsoft keeps content only under terms that commit to a
// retention. A preview, Flex or Instant record leaves retention and storage open, and Claude's
// content also goes to Anthropic, so a policy that requires a storage place must not pass on the
// account's region there.
func TestAzureAccountPlaceLeavesOpenStorageTermsUnknown(t *testing.T) {
	binding := azureTestBinding()
	resolution := azureTestResolution()
	if served := servingBinding(binding, resolution.Deployment); served.StorageLocation != "US" {
		t.Fatalf("a record that commits to a retention must store in the account's place, got %q", served.StorageLocation)
	}
	resolution.Deployment.DataHandling.RetentionDays = nil
	if served := servingBinding(binding, resolution.Deployment); served.StorageLocation != "unknown" || !validAzureBinding(served, resolution.Deployment) {
		t.Fatalf("open retention terms took the account's storage place: %#v", served)
	}
	thirty := 30
	resolution.Deployment.DataHandling.RetentionDays = &thirty
	resolution.Deployment.DataHandling.SharedWith = []string{"anthropic"}
	if served := servingBinding(binding, resolution.Deployment); served.StorageLocation != "unknown" {
		t.Fatalf("content that another company keeps took the account's storage place: %#v", served)
	}
	resolution.Deployment.DataHandling.StorageLocation = "US"
	if served := servingBinding(binding, resolution.Deployment); served.StorageLocation != "US" {
		t.Fatalf("the record's own storage place must stand, got %q", served.StorageLocation)
	}
}

func TestAzureBindingAcceptsResolvedNoStorageGuarantee(t *testing.T) {
	binding := azureTestBinding()
	binding.StorageLocation = "unknown"
	resolution := azureTestResolution()
	resolution.Deployment.DataHandling.StorageLocation = "none"
	// ARM records only where the account is, so a catalog no-storage guarantee replaces it.
	served := servingBinding(binding, resolution.Deployment)
	if served.StorageLocation != "none" || !validAzureBinding(served, resolution.Deployment) {
		t.Fatalf("resolved catalog no-storage guarantee was rejected: %#v", served)
	}
	if validAzureBinding(binding, resolution.Deployment) {
		t.Fatal("unresolved unknown storage must not establish a no-storage guarantee")
	}
	resolution.Deployment.DataHandling.StorageLocation = "europe"
	if servingBinding(binding, resolution.Deployment).StorageLocation != "unknown" {
		t.Fatal("a storage boundary replaced the account's storage location")
	}
	served.ProcessingLocation = "none"
	resolution.Deployment.DataHandling.StorageLocation = "none"
	if validAzureBinding(served, resolution.Deployment) {
		t.Fatal("no-storage must not be accepted as a processing location")
	}
}

func TestAzureBindingLocationsMustBeCatalogPlaces(t *testing.T) {
	resolution := azureTestResolution()
	for _, test := range []struct {
		processing, storage string
		want                bool
	}{
		{"world", "US", true},
		// A place that the catalog does not list lies within no boundary but world and unknown, and
		// even there it is refused, so a misspelled place never passes as a known one.
		{"world", "ZZ", false},
		{"ZZ", "US", false},
		{"unknown", "unknown", true},
	} {
		binding := azureTestBinding()
		binding.ProcessingLocation, binding.StorageLocation = test.processing, test.storage
		if got := validAzureBinding(binding, resolution.Deployment); got != test.want {
			t.Errorf("binding processing %s, storage %s: valid = %v, want %v", test.processing, test.storage, got, test.want)
		}
	}
}

func TestAzureAccountSupportsInstantProjectBinding(t *testing.T) {
	binding := azureTestBinding()
	binding.DeploymentName = "gpt-5.6-sol-2026-07-09"
	binding.DeploymentType = "instant"
	binding.Endpoint = "https://example.services.ai.azure.com/api/projects/Project_1"
	resolution := azureTestResolution()
	resolution.Deployment.ID = "azure-gpt-5.6-sol-instant"
	resolution.Deployment.Upstream.DeploymentType = "instant"
	account, err := azureTestAccount(&billing.Authorization{
		AzureBinding:       &binding,
		UpstreamByok:       "00000000-0000-8000-8000-000000000001",
		UpstreamByokSecret: azureTestCredential(t),
	}, resolution)
	if err != nil || resolution.Model != binding.DeploymentName || account.key.AzureKeyConfig == nil ||
		account.key.AzureKeyConfig.Endpoint.GetValue() != binding.Endpoint {
		t.Fatalf("instant binding = %#v, err=%v", account, err)
	}

	binding.Endpoint = "https://example.services.ai.azure.com"
	if _, err = azureTestAccount(&billing.Authorization{
		AzureBinding:       &binding,
		UpstreamByok:       "00000000-0000-8000-8000-000000000001",
		UpstreamByokSecret: azureTestCredential(t),
	}, resolution); err == nil {
		t.Fatal("instant binding accepted a non-project endpoint")
	}
}

func TestApplyUpstreamCredentialsInstallsAzureAccount(t *testing.T) {
	binding := azureTestBinding()
	state := &State{
		Pair: Pair{
			Authorization: &billing.Authorization{
				AzureBinding:       &binding,
				UpstreamByok:       "00000000-0000-8000-8000-000000000001",
				UpstreamByokSecret: azureTestCredential(t),
			},
			Resolution: azureTestResolution(),
		},
	}
	state.Authorization.OrganizationID = testOrganizationID
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	// The sign-in names the organization, whose token a federated application accepts.
	signIns := 0
	if err := applyUpstreamCredentials(ctx, state, azureTokenFunc(func(_ context.Context, credential azureauth.Credential) (string, error) {
		if credential.Scope != azureDataScope || credential.Secret != "azure-client-secret" || credential.OrganizationID != testOrganizationID {
			t.Fatal("incorrect Azure token credential")
		}
		signIns++
		return fmt.Sprintf("token-%d", signIns), nil
	}), cloudSignIns{}); err != nil {
		t.Fatal(err)
	}
	account, ok := providerAccountFrom(ctx)
	if !ok || account.key.AzureKeyConfig == nil || account.key.Value.GetValue() != signedByGateway ||
		account.key.ID != state.Authorization.UpstreamByok || account.url != "" || state.Resolution.Model != "customer-sol" {
		t.Fatalf("Azure account was not installed: %#v resolution=%#v", account, state.Resolution)
	}
	if key := account.key.AzureKeyConfig; key.ClientID != nil || key.ClientSecret != nil || key.TenantID != nil {
		t.Fatal("Azure SDK credentials retained")
	}
	// An API key needs no sign-in: the key's value reaches Azure as it is.
	keyed := &State{Pair: Pair{Authorization: &billing.Authorization{
		AzureBinding: &binding, UpstreamByok: "00000000-0000-8000-8000-000000000001",
		UpstreamByokSecret: `{"apiKey":"azure-api-key","schema":"` + azureByokSchema + `"}`,
	}, Resolution: azureTestResolution()}}
	keyedCtx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	if err := applyUpstreamCredentials(keyedCtx, keyed, nil, cloudSignIns{}); err != nil {
		t.Fatal(err)
	}
	if installed, _ := providerAccountFrom(keyedCtx); installed.key.Value.GetValue() != "azure-api-key" ||
		installed.signIn != nil || keyed.Resolution.Model != "customer-sol" {
		t.Fatalf("Azure API key was not installed: %#v", installed)
	}
	// No sign-in runs before the first call, and each call reads the token current when it starts.
	if signIns != 0 {
		t.Fatalf("signed in %d times before dispatch", signIns)
	}
	for _, want := range []string{"Bearer token-1", "Bearer token-2"} {
		if headers, err := signCall(account.signIn, nil); err != nil || headers["Authorization"] != want {
			t.Fatalf("call headers %v %v, want %q", headers, err, want)
		}
	}

	// A rejected application fails its call as a key that Azure rejects does, before anything is sent.
	ctx = schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	if err := applyUpstreamCredentials(ctx, state, azureTokenFunc(func(context.Context, azureauth.Credential) (string, error) {
		return "", azureauth.ErrCredential
	}), cloudSignIns{}); err != nil {
		t.Fatal(err)
	}
	account, _ = providerAccountFrom(ctx)
	if _, rejected := signCall(account.signIn, nil); rejected == nil || outcome.Of(rejected) != outcome.AuthenticationError ||
		!providerutils.RequestNotSent(rejected.Error.Error) {
		t.Fatalf("a rejected application answered %+v", rejected)
	}
}
