package catalog

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
)

func TestCredentialEligibilityPrecedesPoliciesAndTheirOrder(t *testing.T) {
	loadTestCatalog(t)
	for _, path := range []string{"/v1/chat/completions", "/v1/responses"} {
		for _, test := range []struct {
			name, model, extra, deployment, code string
			providers                            map[string][]int
			azureTarget                          string
			filter                               string
		}{
			{name: "one configured provider", model: "gpt-5.6-sol", providers: map[string][]int{"openai": {0}}, deployment: "openai-gpt-5.6-sol"},
			{name: "Azure target narrows region", model: "gpt-5.6-sol", providers: map[string][]int{"azure": {0}}, azureTarget: "azure-gpt-5.6-sol-us", deployment: "azure-gpt-5.6-sol-us"},
			{name: "unconfigured exact deployment", model: "deployment:openai-gpt-5.6-sol", providers: map[string][]int{"azure": {0}}, code: "model_unavailable"},
			{name: "no configured credentials", model: "gpt-5.6-sol", providers: map[string][]int{}, code: "model_unavailable"},
			{name: "no model and no credentials", providers: map[string][]int{}, code: "model_unavailable"},
			// Equal prices fall back to the lower deployment ID.
			{name: "two configured providers", model: "gpt-5.6-sol", providers: map[string][]int{"azure": {0}, "openai": {0}}, deployment: "azure-gpt-5.6-sol"},
			{name: "cheapest region first", model: "gpt-5.6-sol", providers: map[string][]int{"azure": {0}}, filter: `deployment.id != 'azure-gpt-5.6-sol' && deployment.id != 'azure-gpt-5.6-sol-instant'`, deployment: "azure-gpt-5.6-sol-apac"},
			{name: "provider still has regions", model: "provider:azure gpt-5.6-sol", providers: map[string][]int{"azure": {0}}, deployment: "azure-gpt-5.6-sol"},
			// The newest OpenAI model leads the test default; with no fallbacks the
			// models behind it change nothing.
			{name: "no model and several models", providers: map[string][]int{"openai": {0}}, deployment: "openai-gpt-6.1-sol"},
			{name: "no model and one model", providers: map[string][]int{"azure": {0}, "openai": {0}}, filter: `model.id == 'gpt-5.6-sol'`, deployment: "azure-gpt-5.6-sol"},
			{name: "strict provider unavailable", model: "gpt-5.6-sol", providers: map[string][]int{"azure": {0}}, extra: `,"provider":"openai"`, code: "provider_not_allowed"},
			{name: "exact selection retains policy", model: "deployment:openai-gpt-5.6-sol", providers: map[string][]int{"openai": {0}}, filter: `provider.id == 'azure'`, code: "model_unavailable"},
			{name: "policy narrows one region", model: "gpt-5.6-sol", providers: map[string][]int{"azure": {0}}, filter: `deployment.id == 'azure-gpt-5.6-sol-eu'`, deployment: "azure-gpt-5.6-sol-eu"},
			{name: "policy cannot restore missing provider", model: "gpt-5.6-sol", providers: map[string][]int{"azure": {0}}, filter: `provider.id == 'openai'`, code: "model_unavailable"},
			{name: "exact selection retains credential targets", model: "deployment:azure-gpt-5.6-sol-us", providers: map[string][]int{"azure": {0}}, azureTarget: "azure-gpt-5.6-sol", code: "byok_target_unavailable"},
			{name: "a policy and a target leave the general error", model: "gpt-5.6-sol", providers: map[string][]int{"azure": {0}}, azureTarget: "azure-gpt-5.6-sol", filter: `deployment.id == 'azure-gpt-5.6-sol-eu'`, code: "model_unavailable"},
			{name: "provider order chooses unique first group", model: "gpt-5.6-sol", providers: map[string][]int{"azure": {0}, "openai": {0}}, extra: `,"provider":{"order":["openai","azure"]}`, deployment: "openai-gpt-5.6-sol"},
			{name: "missing first provider is ineligible", model: "gpt-5.6-sol", providers: map[string][]int{"azure": {0}}, azureTarget: "azure-gpt-5.6-sol", extra: `,"provider":{"order":["openai","azure"]}`, deployment: "azure-gpt-5.6-sol"},
		} {
			t.Run(path+"/"+test.name, func(t *testing.T) {
				content := `"messages":[{"role":"user","content":"hello"}]`
				if path == "/v1/responses" {
					content = `"input":"hello"`
				}
				model := ""
				if test.model != "" {
					model = `"model":"` + test.model + `",`
				}
				config := policyConfig(1)
				if test.filter != "" {
					config.Routing.Query = mustRouting(t, test.filter, testDefaultSort())
				}
				checks, transforms := 0, 0
				resolved, err := ResolveRequest(RequestInput{
					Body: []byte(`{` + model + content + test.extra + `}`), Method: "POST", Path: path,
					Policy: config, AvailableCredentials: test.providers,
					CredentialTarget: func(provider schemas.ModelProvider, _ int, deployment Deployment) (string, bool) {
						return "", test.azureTarget == "" || provider != schemas.Azure || deployment.ID == test.azureTarget
					},
					CredentialPolicy: func(provider schemas.ModelProvider, _ int) (RequestPolicy, error) {
						if len(test.providers[string(provider)]) == 0 {
							t.Fatal("loaded policy for an unconfigured provider")
						}
						return RequestPolicy{Config: config, LoadRedactionPolicy: func() (*redaction.Policy, error) {
							transforms++
							return redaction.CompilePolicy(redaction.Options{})
						}}, nil
					},
					CheckCandidate: func(_ schemas.ModelProvider, _ int, _ Deployment) error { checks++; return nil },
				})
				if test.code != "" {
					if PublicError(err).Code != test.code || resolved != nil || checks != 0 || transforms != 0 {
						t.Fatalf("error=%v checks=%d transforms=%d", err, checks, transforms)
					}
				} else if err != nil || resolved == nil || resolved.Deployment.ID != test.deployment || checks != 1 || transforms != 1 {
					t.Fatalf("result=%v error=%v checks=%d transforms=%d", resolved, err, checks, transforms)
				}
			})
		}
	}
}

func TestReasoningCompatibilityFiltersBeforeCredentialPreparationAndRedaction(t *testing.T) {
	for _, path := range []string{"/v1/chat/completions", "/v1/responses"} {
		for _, test := range []struct {
			name, model, reasoning string
			wantDeployment         string
		}{
			{name: "a budget reaches a model with levels", model: "deployment:openai-gpt-5.6-sol", reasoning: `"reasoning":{"max_tokens":2048}`, wantDeployment: "openai-gpt-5.6-sol"},
			{name: "a budget below the minimum reaches a model with budgets", model: "deployment:anthropic-claude-sonnet-4-6", reasoning: `"reasoning":{"max_tokens":512}`, wantDeployment: "anthropic-claude-sonnet-4-6"},
			{name: "effort conflicts with manual budget", reasoning: `"reasoning":{"effort":"high","max_tokens":2048}`},
		} {
			t.Run(path+"/"+test.name, func(t *testing.T) {
				loadTestCatalog(t)
				config := policyConfig(1)
				config.Routing.Nodes = allowDeployments("openai-gpt-5.6-sol", "anthropic-claude-sonnet-4-6")
				content := `"messages":[{"role":"user","content":"private@example.com"}],"max_completion_tokens":4096`
				if path == "/v1/responses" {
					content = `"input":"private@example.com","max_output_tokens":4096`
				}
				if test.model != "" {
					content += `,"model":"` + test.model + `"`
				}
				checks, transforms := 0, 0
				resolved, err := ResolveRequest(RequestInput{
					Body: []byte(`{` + content + `,` + test.reasoning + `}`), Method: "POST", Path: path,
					Policy: config, AvailableCredentials: map[string][]int{"openai": {0}, "anthropic": {0}},
					CheckCandidate: func(schemas.ModelProvider, int, Deployment) error { checks++; return nil },
					LoadRedactionPolicy: func() (*redaction.Policy, error) {
						transforms++
						return redaction.CompilePolicy(redaction.Options{})
					},
				})
				if test.wantDeployment == "" {
					if err == nil || resolved != nil || PublicError(err).StatusCode != 400 || checks != 0 || transforms != 0 {
						t.Fatalf("incompatible request reached preparation: resolved=%v err=%v checks=%d transforms=%d", resolved, err, checks, transforms)
					}
					return
				}
				if err != nil || resolved == nil || resolved.Deployment.ID != test.wantDeployment || checks != 1 || transforms != 1 {
					t.Fatalf("compatible deployment was not selected first: resolved=%v err=%v checks=%d transforms=%d", resolved, err, checks, transforms)
				}
			})
		}
	}
}

func TestReasoningAliasesUseTheSameEarlyCatalogConstraints(t *testing.T) {
	loadTestCatalog(t)
	for _, input := range []RequestInput{
		{Path: "/v1/chat/completions", Body: []byte(`{"model":"deployment:anthropic-claude-sonnet-4-6","messages":[],"max_completion_tokens":512,"reasoning_max_tokens":512}`)},
		{Path: "/v1/chat/completions", Body: []byte(`{"model":"deployment:openai-gpt-5.6-sol","messages":[],"reasoning_effort":"invalid"}`)},
		{Path: "/v1/responses", Body: []byte(`{"model":"deployment:openai-gpt-5.6-sol","input":"hello","reasoning.effort":"invalid"}`)},
	} {
		input.Method = "POST"
		input.CheckCandidate = func(schemas.ModelProvider, int, Deployment) error {
			t.Fatal("incompatible reasoning alias reached credential preparation")
			return nil
		}
		if _, err := ResolveRequest(input); err == nil || PublicError(err).StatusCode != 400 {
			t.Fatalf("incompatible alias was accepted: %s, %v", input.Path, err)
		}
	}
}

func TestConditionalPolicyRedactsOnlyTheSelectedBranch(t *testing.T) {
	loadTestCatalog(t)
	source, err := policy.CompileSource([]byte(`{"rules":{"openai":{"when":"provider.id == 'openai'","redaction":{"literals":[{"values":["OPENAI_PRIVATE"]}]}},"other":{"when":"provider.id == 'anthropic'","redaction":{"literals":[{"values":["OTHER_PRIVATE"]}]}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/v1/chat/completions", "/v1/responses"} {
		body := map[string]any{"model": "deployment:openai-gpt-5.6-sol"}
		if path == "/v1/responses" {
			body["input"] = "OPENAI_PRIVATE and OTHER_PRIVATE"
		} else {
			body["messages"] = []map[string]string{{"role": "user", "content": "OPENAI_PRIVATE and OTHER_PRIVATE"}}
		}
		raw, _ := json.Marshal(body)
		resolved, err := ResolveRequest(RequestInput{Body: raw, Method: "POST", Path: path, Policy: config})
		if err != nil {
			t.Fatal(err)
		}
		text, _ := json.Marshal(resolved.RawBody())
		if strings.Contains(string(text), "OPENAI_PRIVATE") || !strings.Contains(string(text), "OTHER_PRIVATE") || resolved.StructuredPIIRedactionSummary().ItemsRedacted != 1 {
			t.Fatalf("wrong branch on %s: %s, %+v", path, text, resolved.StructuredPIIRedactionSummary())
		}
	}
}

func TestConditionalRulesExcludeOnlyTheirCandidates(t *testing.T) {
	loadTestCatalog(t)
	compose := func(rules string) *policy.Config {
		source, err := policy.CompileSource([]byte(`{"rules":` + rules + `}`))
		if err != nil {
			t.Fatal(err)
		}
		config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	denied := func(when string) string {
		return `{"closed":{"when":"` + when + `","access":{"schedule":{"deny":[{"days":["mon","tue","wed","thu","fri","sat","sun"],"start":"00:00","end":"24:00","timeZone":"UTC"}]}}}}`
	}
	// The request states no client address, which no network holds.
	networks := func(when string) string {
		return `{"office":{"when":"` + when + `","access":{"networks":{"allow":["198.51.100.0/24"]}}}}`
	}
	// The request states no client address, which is in no country.
	countries := func(when string) string {
		return `{"home":{"when":"` + when + `","access":{"countries":{"allow":["US"]}}}}`
	}
	// The request arrives over ordinary HTTPS, which the list does not admit.
	transports := func(when string) string {
		return `{"sealed":{"when":"` + when + `","access":{"transports":{"allow":["e2ee"]}}}}`
	}
	// Its connection used X25519 alone, which the list does not admit.
	keyExchanges := func(when string) string {
		return `{"hybrid":{"when":"` + when + `","access":{"keyExchanges":{"deny":["secp384r1"]}}}}`
	}
	// It proved the key with its secret, which the list does not admit.
	authentication := func(when string) string {
		return `{"keyless":{"when":"` + when + `","access":{"authentication":{"deny":["secret"]}}}}`
	}
	// A workload's request names GitHub's issuer, which the list does not admit. The key's secret
	// has no issuer.
	issuers := func(when string) string {
		return `{"tenant":{"when":"` + when + `","access":{"workloadIssuers":{"allow":["https://gitlab.example.com"]}}}}`
	}
	// The catalog states an Azure deployment type and no OpenAI deployment type.
	undecided := `{"typed":{"when":"deployment.upstream.deploymentType == 'global_standard'","input":{"asciiOnly":true}}}`
	for _, test := range []struct {
		name, rules, order, want, code, serves string
		credentials, workload                  bool
	}{
		{name: "deny period leaves another provider", rules: denied("provider.id == 'azure'"), order: "azure", want: "openai-gpt-5.6-sol"},
		{name: "deny period leaves another credential", rules: denied("provider.id == 'openai'"), want: "openai-gpt-5.6-sol", credentials: true},
		{name: "deny period on every candidate", rules: denied("provider.id != 'blocked'"), order: "azure", code: "schedule_denied"},
		{name: "networks leave another provider", rules: networks("provider.id == 'azure'"), order: "azure", want: "openai-gpt-5.6-sol"},
		{name: "networks on every candidate", rules: networks("provider.id != 'blocked'"), order: "azure", code: "network_denied"},
		{name: "countries leave another provider", rules: countries("provider.id == 'azure'"), order: "azure", want: "openai-gpt-5.6-sol"},
		{name: "countries on every candidate", rules: countries("provider.id != 'blocked'"), order: "azure", code: "country_denied"},
		{name: "connection modes leave another provider", rules: transports("provider.id == 'azure'"), order: "azure", want: "openai-gpt-5.6-sol"},
		{name: "connection modes on every candidate", rules: transports("provider.id != 'blocked'"), order: "azure", code: "transport_denied"},
		{name: "key exchanges leave another provider", rules: keyExchanges("provider.id == 'azure'"), order: "azure", want: "openai-gpt-5.6-sol"},
		{name: "key exchanges on every candidate", rules: keyExchanges("provider.id != 'blocked'"), order: "azure", code: "key_exchange_denied"},
		{name: "methods leave another provider", rules: authentication("provider.id == 'azure'"), order: "azure", want: "openai-gpt-5.6-sol"},
		{name: "methods leave another credential", rules: authentication("provider.id == 'openai'"), want: "openai-gpt-5.6-sol", credentials: true},
		{name: "methods on every candidate", rules: authentication("provider.id != 'blocked'"), order: "azure", code: "authentication_denied"},
		{name: "methods admit a workload", rules: authentication("provider.id != 'blocked'"), order: "azure", want: "azure-gpt-5.6-sol", workload: true},
		{name: "issuers leave another provider", rules: issuers("provider.id == 'azure'"), order: "azure", want: "openai-gpt-5.6-sol", workload: true},
		{name: "issuers on every candidate", rules: issuers("provider.id != 'blocked'"), order: "azure", code: "workload_issuer_denied", workload: true},
		{name: "issuers leave the key's secret alone", rules: issuers("provider.id != 'blocked'"), order: "azure", want: "azure-gpt-5.6-sol"},
		{name: "undecided condition leaves another provider", rules: undecided, order: "openai", want: "azure-gpt-5.6-sol"},
		{name: "undecided condition leaves another credential", rules: undecided, want: "openai-gpt-5.6-sol", credentials: true},
		{name: "undecided condition on every candidate", rules: `{"geo":{"when":"deployment.upstream.inferenceGeo == 'us'","input":{"asciiOnly":true}}}`, order: "azure", code: "invalid_request"},
		{name: "no credential serves the deployments", rules: `{"unused":{"when":"provider.id == 'chutes'","input":{"asciiOnly":true}}}`, order: "azure", code: "byok_target_unavailable", serves: "none"},
		{name: "a filter and a missing target leave the general error", rules: `{"only":{"routing":{"filter":"provider.id == 'azure'"}}}`, order: "azure", code: "model_unavailable", serves: "openai-gpt-5.6-sol"},
	} {
		t.Run(test.name, func(t *testing.T) {
			preferred := map[string]string{"azure": `"azure","openai"`, "openai": `"openai","azure"`}[test.order]
			input := RequestInput{
				Body: policyChatBody(`,"provider":{"order":[` + preferred + `]}`), Method: "POST", Path: "/v1/chat/completions",
				Arrival: policy.Arrival{Transport: policy.TransportHTTPS, KeyExchange: policy.KeyExchangeSecP384r1, Authentication: policy.AuthenticationSecret},
				Policy:  compose(test.rules), AvailableCredentials: map[string][]int{"azure": {0}, "openai": {0}},
				CredentialTarget: func(_ schemas.ModelProvider, _ int, deployment Deployment) (string, bool) {
					if test.serves != "" {
						return "", deployment.ID == test.serves
					}
					return "", deployment.ID == "openai-gpt-5.6-sol" || deployment.ID == "azure-gpt-5.6-sol"
				},
			}
			if test.workload {
				input.Arrival.Authentication, input.Arrival.WorkloadIssuer = policy.AuthenticationWorkload, "https://token.actions.githubusercontent.com"
			}
			if test.credentials {
				input.Body = []byte(`{"model":"deployment:openai-gpt-5.6-sol","messages":[{"role":"user","content":"hello"}]}`)
				input.Policy, input.AvailableCredentials = policyConfig(1), map[string][]int{"openai": {0, 1}}
				input.CredentialPolicy = func(_ schemas.ModelProvider, index int) (RequestPolicy, error) {
					if index == 0 {
						return RequestPolicy{Config: compose(test.rules)}, nil
					}
					return RequestPolicy{Config: policyConfig(1)}, nil
				}
			}
			resolved, err := ResolveRequest(input)
			if test.code != "" {
				if resolved != nil || PublicError(err).Code != test.code {
					t.Fatalf("result=%v error=%v", resolved, err)
				}
			} else if err != nil || resolved.Deployment.ID != test.want || test.credentials && resolved.CredentialIndex != 1 {
				t.Fatalf("result=%v error=%v", resolved, err)
			}
		})
	}
}

// A report-only rule changes no request. The request names it only when, as a required rule, it would
// have removed every candidate, with the code of that refusal.
func TestReportOnlyRulesNameOnlyWhatWouldHaveRefusedTheRequest(t *testing.T) {
	loadTestCatalog(t)
	compose := func(rule string) *policy.Config {
		source, err := policy.CompileSource([]byte(`{"rules":{"trial":{"mode":"report_only",` + rule + `}}}`))
		if err != nil {
			t.Fatal(err)
		}
		config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, ID: "org", Value: source}})
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	closed := `"access":{"schedule":{"deny":[{"days":["mon","tue","wed","thu","fri","sat","sun"],"start":"00:00","end":"24:00","timeZone":"UTC"}]}}`
	every, azure := `"when":"provider.id != 'blocked'",`, `"when":"provider.id == 'azure'",`
	for _, test := range []struct {
		name, rule, code string
		credentials      bool
	}{
		{name: "deny period on every candidate", rule: every + closed, code: "schedule_denied"},
		{name: "deny period on one provider", rule: azure + closed},
		{name: "networks", rule: `"access":{"networks":{"allow":["198.51.100.0/24"]}}`, code: "network_denied"},
		{name: "countries", rule: `"access":{"countries":{"allow":["US"]}}`, code: "country_denied"},
		{name: "connection modes", rule: `"access":{"transports":{"allow":["e2ee"]}}`, code: "transport_denied"},
		{name: "key exchanges", rule: `"access":{"keyExchanges":{"allow":["x25519mlkem768","mlkem1024-p384"]}}`, code: "key_exchange_denied"},
		{name: "methods", rule: `"access":{"authentication":{"allow":["workload"]}}`, code: "authentication_denied"},
		{name: "issuers of a request without a workload", rule: `"access":{"workloadIssuers":{"allow":["https://gitlab.example.com"]}}`},
		{name: "filter on every candidate", rule: `"routing":{"filter":"provider.id == 'chutes'"}`, code: "model_unavailable"},
		{name: "filter on one provider", rule: `"routing":{"filter":"provider.id == 'openai'"}`},
		{name: "lists on every candidate", rule: `"routing":{"nodes":{"deny":["provider:azure","provider:openai"]}}`, code: "model_unavailable"},
		{name: "undecided condition", rule: `"when":"deployment.upstream.inferenceGeo == 'us'",` + closed, code: "invalid_request"},
		{name: "condition that matches nothing", rule: `"when":"provider.id == 'blocked'",` + closed},
		{name: "one credential's policy", rule: every + closed, credentials: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := RequestInput{
				Body: policyChatBody(`,"provider":{"order":["azure","openai"]}`), Method: "POST", Path: "/v1/chat/completions",
				Arrival: policy.Arrival{Transport: policy.TransportHTTPS, KeyExchange: policy.KeyExchangeSecP384r1, Authentication: policy.AuthenticationSecret},
				Policy:  compose(test.rule), PolicyVersions: &billing.PolicyVersions{{ID: "org"}}, AvailableCredentials: map[string][]int{"azure": {0}, "openai": {0}},
				CredentialTarget: func(_ schemas.ModelProvider, _ int, deployment Deployment) (string, bool) {
					return "", deployment.ID == "openai-gpt-5.6-sol" || deployment.ID == "azure-gpt-5.6-sol"
				},
			}
			want := "azure-gpt-5.6-sol"
			if test.credentials {
				input.Body = []byte(`{"model":"deployment:openai-gpt-5.6-sol","messages":[{"role":"user","content":"hello"}]}`)
				input.Policy, input.AvailableCredentials = policyConfig(1), map[string][]int{"openai": {0, 1}}
				input.CredentialPolicy = func(_ schemas.ModelProvider, index int) (RequestPolicy, error) {
					if index == 0 {
						return RequestPolicy{Config: compose(test.rule)}, nil
					}
					return RequestPolicy{Config: policyConfig(1)}, nil
				}
				want = "openai-gpt-5.6-sol"
			}
			resolved, err := ResolveRequest(input)
			if err != nil || resolved.Deployment.ID != want || resolved.CredentialIndex != 0 {
				t.Fatalf("result=%v error=%v", resolved, err)
			}
			var codes []string
			for _, refusal := range resolved.ReportOnlyRefusals() {
				if refusal.Scope != policy.OrganizationScope || refusal.ID != "org" || refusal.Rule != "trial" {
					t.Fatalf("refusal %+v", refusal)
				}
				codes = append(codes, refusal.Code)
			}
			if test.code == "" && len(codes) > 0 || test.code != "" && !slices.Equal(codes, []string{test.code}) {
				t.Fatalf("report codes %v, want %q", codes, test.code)
			}
		})
	}
}

// Report-only rules of several policies each name their own policy, a rule that excludes the key
// is skipped like a required one, required settings decide which candidates a report-only rule is
// checked on, and neither their number nor their cost can fail the request.
func TestReportOnlyRulesInWorstCases(t *testing.T) {
	loadTestCatalog(t)
	const key = "018f6f3d-0000-7000-8000-000000000003"
	source := func(raw string) *policy.Source {
		compiled, err := policy.CompileSource([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		return compiled
	}
	e2ee := `"mode":"report_only","access":{"transports":{"allow":["e2ee"]}}`
	many := make([]string, 40)
	for index := range many {
		many[index] = fmt.Sprintf(`"rule_%02d":{%s}`, index, e2ee)
	}
	tools := make([]string, 20_000)
	for index := range tools {
		tools[index] = fmt.Sprintf(`{"type":"function","function":{"name":"lookup_%05d","parameters":{}}}`, index)
	}
	costly := `!request.clientTools.exists(tool, tool.matches('^(run|exec)_.*$'))`
	for _, test := range []struct {
		name, org, folder, body string
		// twice saves the organization's policy at the folder too, as one compiled policy.
		twice   bool
		want    []string
		refused string
	}{
		{name: "the same name in two policies", org: `{"rules":{"trial":{` + e2ee + `}}}`, folder: `{"rules":{"trial":{` + e2ee + `}}}`,
			want: []string{"organization/org/trial/transport_denied", "folder/folder/trial/transport_denied"}},
		{name: "a rule that excludes the key", org: `{"rules":{"trial":{"exclude":["key:` + key + `"],` + e2ee + `},"other":{` + e2ee + `}}}`,
			want: []string{"organization/org/other/transport_denied"}},
		{name: "more rules than a record lists", org: `{"rules":{` + strings.Join(many, ",") + `}}`, want: make([]string, 32)},
		// Required settings keep only Azure, so a report-only rule that removes Azure would refuse the
		// request, and one that removes OpenAI changes nothing.
		{name: "on the candidates that required settings keep",
			org:  `{"routing":{"nodes":{"allow":["provider:azure"]}},"rules":{"no_azure":{"mode":"report_only","routing":{"nodes":{"deny":["provider:azure"]}}},"no_openai":{"mode":"report_only","routing":{"nodes":{"deny":["provider:openai"]}}}}}`,
			want: []string{"organization/org/no_azure/model_unavailable"}},
		// The rule's expression costs more than a policy may spend. The request's own policies keep
		// their allowance, so the request runs and the record names the rule first, as it does
		// every rule whose expression failed. The rules checked before it give their own results.
		// An expression after it cannot run, so its rule does not list, although it alone would
		// have removed every candidate.
		{name: "an expression past the work limit", body: `,"tools":[` + strings.Join(tools, ",") + `]`,
			org:  `{"routing":{"filter":"size(request.clientTools) < 50000"},"rules":{"costly":{"mode":"report_only","routing":{"filter":"` + costly + `"}},"a_first":{` + e2ee + `},"z_later":{"mode":"report_only","routing":{"filter":"provider.id == 'blocked'"}}}}`,
			want: []string{"organization/org/costly/policy_work_limit_exceeded", "organization/org/a_first/transport_denied"}},
		{name: "a condition past the work limit", body: `,"tools":[` + strings.Join(tools, ",") + `]`,
			org:  `{"rules":{"costly":{"mode":"report_only","when":"` + costly + `","access":{"countries":{"deny":["US"]}}}}}`,
			want: []string{"organization/org/costly/policy_work_limit_exceeded"}},
		// An enforced rule whose expression fails for one candidate refuses the request, so a
		// report-only rule that fails only for a later candidate lists with that failure.
		{name: "an expression that fails for a later candidate",
			org:  `{"rules":{"broken":{"mode":"report_only","routing":{"filter":"provider.id == 'azure' || 1 / size(request.clientTools) > 0"}}}}`,
			want: []string{"organization/org/broken/invalid_request"}},
		// The parts of an expression that read only the request run once for all candidates.
		{name: "an expression over a long list on every candidate", body: `,"tools":[` + strings.Join(tools, ",") + `]`,
			org:  `{"rules":{"trial":{"mode":"report_only","routing":{"filter":"!('run' in request.clientTools) && !('exec' in request.clientTools) && !('sh' in request.clientTools) && !(provider.id in ['azure', 'openai'])"}}}}`,
			want: []string{"organization/org/trial/model_unavailable"}},
		// Policies of equal content compile once and share an allowance. A rule's expressions run
		// once for a candidate, so the policy costs what it costs alone, and both copies list.
		{name: "one policy at two scopes", twice: true, body: `,"tools":[` + strings.Join(tools, ",") + `]`,
			org:  `{"rules":{"trial":{"when":"!('run' in request.clientTools) && !('exec' in request.clientTools) && provider.id != 'blocked'",` + e2ee + `}}}`,
			want: []string{"organization/org/trial/transport_denied", "folder/folder/trial/transport_denied"}},
		// A request that required settings refuse fails as it would without the report-only rule.
		{name: "a refused request", org: `{"access":{"transports":{"allow":["attested_tls"]}},"rules":{"trial":{` + e2ee + `}}}`, refused: "transport_denied"},
	} {
		t.Run(test.name, func(t *testing.T) {
			chain := []policy.ScopedSource{{Scope: policy.OrganizationScope, ID: "org", Value: source(test.org)}}
			if test.twice {
				chain = append(chain, policy.ScopedSource{Scope: policy.FolderScope, ID: "folder", Value: chain[0].Value})
			}
			if test.folder != "" {
				chain = append(chain, policy.ScopedSource{Scope: policy.FolderScope, ID: "folder", Value: source(test.folder)})
			}
			chain = append(chain, policy.ScopedSource{Scope: policy.KeyScope, ID: key, Value: source(`{}`)})
			versions := make(billing.PolicyVersions, len(chain))
			for i, place := range chain {
				versions[i].ID = place.ID
			}
			config, err := policy.ComposeSources(chain)
			if err != nil {
				t.Fatal(err)
			}
			resolved, err := ResolveRequest(RequestInput{
				Body: policyChatBody(`,"provider":{"order":["azure","openai"]}` + test.body), Method: "POST", Path: "/v1/chat/completions",
				Arrival: policy.Arrival{Transport: policy.TransportHTTPS}, Policy: config, PolicyVersions: &versions, AvailableCredentials: map[string][]int{"azure": {0}, "openai": {0}},
				CredentialTarget: func(_ schemas.ModelProvider, _ int, deployment Deployment) (string, bool) {
					return "", deployment.ID == "openai-gpt-5.6-sol" || deployment.ID == "azure-gpt-5.6-sol"
				},
			})
			if test.refused != "" {
				if err == nil || PublicError(err).Code != test.refused {
					t.Fatalf("result=%v error=%v", resolved, err)
				}
				return
			}
			if err != nil || resolved.Deployment.ID != "azure-gpt-5.6-sol" {
				t.Fatalf("result=%v error=%v", resolved, err)
			}
			var got []string
			for _, refusal := range resolved.ReportOnlyRefusals() {
				got = append(got, fmt.Sprintf("%s/%s/%s/%s", refusal.Scope, refusal.ID, refusal.Rule, refusal.Code))
			}
			if test.want[0] == "" {
				if len(got) != len(test.want) || got[0] != "organization/org/rule_00/transport_denied" {
					t.Fatalf("%d refusals, first %v", len(got), got[:min(1, len(got))])
				}
				return
			}
			if !slices.Equal(got, test.want) {
				t.Fatalf("refusals %v, want %v", got, test.want)
			}
		})
	}
}

func TestFallbackUsesTheDefaultOrderWithinAProvider(t *testing.T) {
	loadTestCatalog(t)
	var attempts []string
	resolved, err := ResolveRequest(RequestInput{
		Body: policyChatBody(`,"provider":{"order":["openai","azure"]}`), Method: "POST", Path: "/v1/chat/completions", Policy: policyConfig(2),
		CheckCandidate: func(_ schemas.ModelProvider, _ int, deployment Deployment) error {
			attempts = append(attempts, deployment.ID)
			if len(attempts) == 1 {
				return errors.New("credential could not be decrypted")
			}
			return nil
		},
	})
	if err != nil || resolved.Deployment.ID != "azure-gpt-5.6-sol" || !reflect.DeepEqual(attempts, []string{"openai-gpt-5.6-sol", "azure-gpt-5.6-sol"}) {
		t.Fatalf("attempts=%v result=%v error=%v", attempts, resolved, err)
	}
}

func TestOnlyTheSelectedCredentialTransformsInput(t *testing.T) {
	loadTestCatalog(t)
	for _, path := range []string{"/v1/chat/completions", "/v1/responses"} {
		for _, fallback := range []bool{false, true} {
			t.Run(path+map[bool]string{false: "/first", true: "/fallback"}[fallback], func(t *testing.T) {
				raw := map[string]any{"model": "gpt-5.6-sol", "provider": map[string]any{"only": []string{"openai", "azure"}, "order": []string{"openai", "azure"}}}
				if path == "/v1/responses" {
					raw["input"] = "OPENAI_PRIVATE and AZURE_PRIVATE"
				} else {
					raw["messages"] = []map[string]string{{"role": "user", "content": "OPENAI_PRIVATE and AZURE_PRIVATE"}}
				}
				body, _ := json.Marshal(raw)
				loads := 0
				resolved, err := ResolveRequest(RequestInput{Body: body, Method: "POST", Path: path, Policy: policyConfig(2),
					CredentialTarget: func(_ schemas.ModelProvider, _ int, deployment Deployment) (string, bool) {
						return "", deployment.ID == "openai-gpt-5.6-sol" || deployment.ID == "azure-gpt-5.6-sol"
					},
					CheckCandidate: func(provider schemas.ModelProvider, _ int, _ Deployment) error {
						if loads != 0 {
							t.Fatal("redaction ran before credential selection finished")
						}
						if fallback && provider == schemas.OpenAI {
							return errors.New("credential unavailable")
						}
						return nil
					},
					CredentialPolicy: func(provider schemas.ModelProvider, _ int) (RequestPolicy, error) {
						literal := "OPENAI_PRIVATE"
						if provider == schemas.Azure {
							literal = "AZURE_PRIVATE"
						}
						return RequestPolicy{Config: policyConfig(2), LoadRedactionPolicy: func() (*redaction.Policy, error) {
							loads++
							return redaction.CompilePolicy(redaction.Options{Literals: []redaction.Literal{{Text: literal}}})
						}}, nil
					},
				})
				if err != nil || resolved == nil || loads != 1 {
					t.Fatalf("loads=%d error=%v", loads, err)
				}
				removed, retained := "OPENAI_PRIVATE", "AZURE_PRIVATE"
				if fallback {
					removed, retained = retained, removed
				}
				encoded, _ := json.Marshal(resolved.RawBody())
				if strings.Contains(string(encoded), removed) || !strings.Contains(string(encoded), retained) {
					t.Fatal("wrong selected dictionary")
				}
				if _, known := resolved.EstimatedInputTokens(); !known {
					t.Fatal("missing selected estimate")
				}
				upstream, err := resolved.ToBifrost(schemas.NewBifrostContext(t.Context(), schemas.NoDeadline))
				wire, _ := json.Marshal(upstream)
				if err != nil || strings.Contains(string(wire), removed) || !strings.Contains(string(wire), retained) {
					t.Fatal("conversion lost the selected transformation")
				}
			})
		}
	}
}

func TestCredentialFilteringRunsBeforeItsDictionaryAndCannotWeakenTheKey(t *testing.T) {
	loadTestCatalog(t)
	base := policyConfig(2)
	base.Routing.Nodes = allowDeployments("provider:openai", "provider:azure")
	loads := 0
	resolved, err := ResolveRequest(RequestInput{Body: policyChatBody(""), Method: "POST", Path: "/v1/chat/completions", Policy: base, CredentialPolicy: func(provider schemas.ModelProvider, _ int) (RequestPolicy, error) {
		config := policyConfig(2)
		config.Routing.Nodes = allowDeployments("azure-gpt-5.6-sol")
		if provider == schemas.OpenAI {
			config.Routing.Nodes = allowDeployments()
		}
		return RequestPolicy{Config: config, LoadRedactionPolicy: func() (*redaction.Policy, error) {
			if provider == schemas.OpenAI {
				t.Fatal("compiled a dictionary for an excluded candidate")
			}
			loads++
			return redaction.CompilePolicy(redaction.Options{})
		}}, nil
	}})
	if err != nil || resolved == nil || loads != 1 {
		t.Fatalf("resolution=%v loads=%d error=%v", resolved, loads, err)
	}
	for _, candidate := range []*ResolvedRequest{resolved} {
		if candidate.Provider != schemas.Azure {
			t.Fatal("credential restriction was not enforced")
		}
	}
}

func TestRequestPolicyCompilesOnceAndCombinesRedactionBeforeScanning(t *testing.T) {
	loadTestCatalog(t)
	for _, path := range []string{"/v1/chat/completions", "/v1/responses"} {
		t.Run(path, func(t *testing.T) {
			org, err := policy.CompileSource([]byte(`{"routing":{"fallbacks": 1,"sort":[{"by":"blendedPrice(3, 1)"},{"by":"deployment.id"}]},"redaction":{"literals":[{"values":["SAVED_PRIVATE"]}]}}`))
			if err != nil {
				t.Fatal(err)
			}
			key, err := policy.CompileSource([]byte(`{}`))
			if err != nil {
				t.Fatal(err)
			}
			credential, err := policy.CompileSource([]byte(`{"delegation":{"requests":{"allow":["redaction","textExtraction","input"]}}}`))
			if err != nil {
				t.Fatal(err)
			}
			base, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: org}, {Scope: policy.KeyScope, Value: key}})
			if err != nil {
				t.Fatal(err)
			}
			selected, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: org}, {Scope: policy.CredentialScope, Value: credential}, {Scope: policy.KeyScope, Value: key}})
			if err != nil {
				t.Fatal(err)
			}
			matcher, err := policy.CompileRedaction(base)
			if err != nil {
				t.Fatal(err)
			}
			original, _ := json.Marshal(selected)
			raw := map[string]any{"model": "gpt-5.6-sol", "provider": map[string]any{"only": []string{"openai", "azure"}, "order": []string{"openai", "azure"}}, "policy": map[string]any{"input": map[string]any{"asciiOnly": true}, "redaction": map[string]any{"literals": []any{map[string]any{"values": []string{"REQUEST_PRIVATE"}}}}}}
			if path == "/v1/responses" {
				raw["input"] = "SAVED_PRIVATE REQUEST_PRIVATE"
			} else {
				raw["messages"] = []map[string]string{{"role": "user", "content": "SAVED_PRIVATE REQUEST_PRIVATE"}}
			}
			body, _ := json.Marshal(raw)
			compilations, loads := 0, 0
			resolved, err := ResolveRequest(RequestInput{Body: body, Method: "POST", Path: path, Policy: base,
				CompileRequestPolicy: func(raw []byte) (*policy.Request, error) { compilations++; return policy.CompileRequest(raw, "", nil) },
				CredentialPolicy: func(provider schemas.ModelProvider, _ int) (RequestPolicy, error) {
					return RequestPolicy{Config: selected, LoadRedactionPolicy: func() (*redaction.Policy, error) { loads++; return matcher, nil }}, nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if resolved == nil || compilations != 1 || loads != 1 {
				t.Fatalf("duplicate work: compilations=%d loads=%d", compilations, loads)
			}
			for _, candidate := range []*ResolvedRequest{resolved} {
				encoded, _ := json.Marshal(candidate.RawBody())
				if strings.Contains(string(encoded), "SAVED_PRIVATE") || strings.Contains(string(encoded), "REQUEST_PRIVATE") || strings.Contains(string(encoded), `"policy"`) {
					t.Fatalf("unredacted text or policy reached upstream: %s", encoded)
				}
				if _, known := candidate.EstimatedInputTokens(); !known {
					t.Fatal("request redaction lost token estimation")
				}
			}
			after, _ := json.Marshal(selected)
			if string(original) != string(after) {
				t.Fatal("request changed saved policy")
			}
			delete(raw, "policy")
			body, _ = json.Marshal(raw)
			next, err := ResolveRequest(RequestInput{Body: body, Method: "POST", Path: path, Policy: base, RedactionPolicy: matcher})
			if err != nil {
				t.Fatal(err)
			}
			encoded, _ := json.Marshal(next.RawBody())
			if !strings.Contains(string(encoded), "REQUEST_PRIVATE") || strings.Contains(string(encoded), "SAVED_PRIVATE") {
				t.Fatal("a request's section leaked into a subsequent request")
			}
		})
	}
}

func TestOrderedCredentialsChooseWithinOneDeployment(t *testing.T) {
	loadTestCatalog(t)
	for _, path := range []string{"/v1/chat/completions", "/v1/responses"} {
		for _, test := range []struct {
			name                      string
			indexes                   []int
			limit                     int
			firstFails, firstFiltered bool
			want                      int
			attempts                  int
			failed                    bool
		}{
			{name: "preference order", indexes: []int{0, 1}, limit: 1, want: 0, attempts: 1},
			{name: "unlisted credential left out", indexes: []int{1}, limit: 1, want: 1, attempts: 1},
			{name: "credential policy excludes first", indexes: []int{0, 1}, limit: 1, firstFiltered: true, want: 1, attempts: 1},
			{name: "failure cannot fall back by default", indexes: []int{0, 1}, limit: 1, firstFails: true, attempts: 1, failed: true},
			{name: "explicit preparation fallback", indexes: []int{0, 1}, limit: 2, firstFails: true, want: 1, attempts: 2},
		} {
			t.Run(path+"/"+test.name, func(t *testing.T) {
				body := `{"model":"deployment:openai-gpt-5.6-sol","messages":[{"role":"user","content":"hello"}]}`
				if path == "/v1/responses" {
					body = `{"model":"deployment:openai-gpt-5.6-sol","input":"hello"}`
				}
				attempts, transforms := []int{}, []int{}
				failure := errors.New("unusable selected credential")
				resolved, err := ResolveRequest(RequestInput{
					Body: []byte(body), Method: "POST", Path: path,
					Policy:               policyConfig(test.limit),
					AvailableCredentials: map[string][]int{"openai": test.indexes},
					CredentialPolicy: func(_ schemas.ModelProvider, index int) (RequestPolicy, error) {
						config := policyConfig(test.limit)
						config.Timeouts = &policy.Timeouts{TotalSeconds: new(100 + index), OutputIdleSeconds: new(10 + index)}
						if index == 0 && test.firstFiltered {
							config.Routing.Query = mustRouting(t, "false", nil)
						}
						return RequestPolicy{Config: config, LoadRedactionPolicy: func() (*redaction.Policy, error) {
							transforms = append(transforms, index)
							return redaction.CompilePolicy(redaction.Options{})
						}}, nil
					},
					CheckCandidate: func(_ schemas.ModelProvider, index int, _ Deployment) error {
						attempts = append(attempts, index)
						if index == 0 && test.firstFails {
							return failure
						}
						return nil
					},
				})
				if len(attempts) != test.attempts {
					t.Fatalf("attempts=%v, want %d", attempts, test.attempts)
				}
				if test.failed {
					if !errors.Is(err, failure) || resolved != nil || len(transforms) != 0 {
						t.Fatalf("failed choice transformed or rerouted: %v %v", err, transforms)
					}
				} else if err != nil || resolved.CredentialIndex != test.want || len(transforms) != 1 || transforms[0] != test.want {
					t.Fatalf("selection=%v error=%v transforms=%v", resolved, err, transforms)
				} else if resolved.RequestTimeouts().Total() != time.Duration(100+test.want)*time.Second || resolved.RequestTimeouts().OutputIdle() != time.Duration(10+test.want)*time.Second {
					t.Fatal("resolved request lost or mixed the selected credential's timeout policy")
				}
			})
		}
	}
}

// A root that fails for another reason than its absence fails the request
// before any pair is prepared, when the fallback count lets the request try
// its pair; pairs beyond that count are not checked.
func TestARootFailureStopsThePlanThatReachesItsPair(t *testing.T) {
	loadTestCatalog(t)
	missing := errors.New("wrong root")
	for _, test := range []struct {
		limit   int
		checked []int
		err     error
	}{
		{limit: 1, checked: []int{0}},
		{limit: 2, checked: []int{0, 1}, err: missing},
	} {
		var checked []int
		prepared := 0
		resolved, err := ResolveRequest(RequestInput{
			Body:   []byte(`{"model":"deployment:openai-gpt-5.6-sol","messages":[{"role":"user","content":"hello"}]}`),
			Method: "POST", Path: "/v1/chat/completions", Policy: policyConfig(test.limit),
			AvailableCredentials: map[string][]int{"openai": {0, 1, 2}},
			CheckRoots: func(pairs []PlannedPair, plan bool) error {
				failed := false
				for _, pair := range pairs {
					if pair.Provider != schemas.OpenAI || pair.Policy == nil {
						t.Fatalf("planned pair %+v lost its provider or policy", pair)
					}
					if plan {
						checked = append(checked, pair.Credential)
					}
					failed = failed || pair.Credential == 1
				}
				if failed {
					return missing
				}
				return nil
			},
			CheckCandidate: func(schemas.ModelProvider, int, Deployment) error { prepared++; return nil },
		})
		if !slices.Equal(checked, test.checked) || !errors.Is(err, test.err) {
			t.Fatalf("limit %d: checked %v, error %v", test.limit, checked, err)
		}
		if test.err != nil && (prepared != 0 || resolved != nil) {
			t.Fatalf("limit %d: prepared %d pairs before failing", test.limit, prepared)
		}
		if test.err == nil && (err != nil || resolved.CredentialIndex != 0) {
			t.Fatalf("limit %d: resolved %v, %v", test.limit, resolved, err)
		}
	}
}

// A pair that lacks a root the request did not send leaves the plan before it
// takes a slot, whether it shares its policy with later credentials or has its
// own, and without a fallback. With every pair left out, the request names
// every missing label. A root that fails for another reason stays with its
// pair and fails the request. Only the check of the tried pairs is the plan's,
// which the gateway logs.
func TestPairsWithoutTheirRootsLeaveThePlan(t *testing.T) {
	loadTestCatalog(t)
	wrong := errors.Join(customerkey.ErrKey, errors.New("wrong root"))
	for _, test := range []struct {
		name     string
		shared   bool
		wrong    int
		missing  map[int]string
		want     int
		prepared []int
		planned  []int
		labels   []string
		removed  []int
	}{
		{name: "a shared policy's first credential", shared: true, wrong: -1, missing: map[int]string{0: "billing"}, want: 1, prepared: []int{1}, planned: []int{1}, removed: []int{0}},
		{name: "the first credential with its own policy", wrong: -1, missing: map[int]string{0: "billing"}, want: 1, prepared: []int{1}, planned: []int{1}, removed: []int{0}},
		{name: "two credentials take no slot", shared: true, wrong: -1, missing: map[int]string{0: "billing", 1: "audit"}, want: 2, prepared: []int{2}, planned: []int{2}, removed: []int{0, 1}},
		{name: "every credential", shared: true, wrong: -1, missing: map[int]string{0: "billing", 1: "audit", 2: "audit"}, want: -1, labels: []string{"audit", "billing"}, removed: []int{0, 1, 2}},
		{name: "a root that does not open its content", shared: true, wrong: 0, want: -2, planned: []int{0}},
		{name: "nothing missing", shared: true, wrong: -1, want: 0, prepared: []int{0}, planned: []int{0}},
	} {
		t.Run(test.name, func(t *testing.T) {
			shared := policyConfig(1)
			var planned []int
			input := RequestInput{
				Body:   []byte(`{"model":"deployment:openai-gpt-5.6-sol","messages":[{"role":"user","content":"hello"}]}`),
				Method: "POST", Path: "/v1/chat/completions", Policy: shared,
				AvailableCredentials: map[string][]int{"openai": {0, 1, 2}},
				CredentialPolicy: func(_ schemas.ModelProvider, index int) (RequestPolicy, error) {
					if test.shared {
						return RequestPolicy{Config: shared}, nil
					}
					return RequestPolicy{Config: policyConfig(1)}, nil
				},
				CheckRoots: func(pairs []PlannedPair, plan bool) error {
					var labels []string
					for _, pair := range pairs {
						if plan {
							planned = append(planned, pair.Credential)
						}
						if pair.Credential == test.wrong {
							return wrong
						}
						if label := test.missing[pair.Credential]; label != "" && !slices.Contains(labels, label) {
							labels = append(labels, label)
						}
					}
					if len(labels) == 0 {
						return nil
					}
					slices.Sort(labels)
					return &customerkey.MissingError{Labels: labels}
				},
			}
			var prepared []int
			input.CheckCandidate = func(_ schemas.ModelProvider, index int, _ Deployment) error {
				prepared = append(prepared, index)
				return nil
			}
			resolved, err := ResolveRequest(input)
			var missing *customerkey.MissingError
			switch {
			case test.want >= 0 && (err != nil || resolved.CredentialIndex != test.want):
				t.Fatalf("resolved %v, %v; want credential %d", resolved, err, test.want)
			case test.want == -2 && (!errors.Is(err, wrong) || resolved != nil):
				t.Fatalf("resolved %v, %v; want the root's own failure", resolved, err)
			case test.want == -1 && (!errors.As(err, &missing) || !slices.Equal(missing.Labels, test.labels) || resolved != nil):
				t.Fatalf("resolved %v, %v; want labels %v", resolved, err, test.labels)
			case !slices.Equal(prepared, test.prepared):
				t.Fatalf("prepared %v, want %v", prepared, test.prepared)
			case !slices.Equal(planned, test.planned):
				t.Fatalf("plan check covered %v, want %v", planned, test.planned)
			}
			input.CheckCandidate = nil
			simulation := simulate(input, RouteChat, "deployment:openai-gpt-5.6-sol", "")
			var removed []int
			for _, entry := range simulation.Removed {
				if entry.Reason == RemovedEncryptionKey {
					if len(entry.Labels) != 1 || entry.Labels[0] != test.missing[*entry.Credential] {
						t.Fatalf("removal %+v does not name its label", entry)
					}
					removed = append(removed, *entry.Credential)
				}
			}
			if !slices.Equal(removed, test.removed) {
				t.Fatalf("simulation removed %v, want %v", removed, test.removed)
			}
		})
	}
}

// A pair whose policies set routing.missingEncryptionKeys to fail fails the request without its
// key before any pair is prepared, whether the request would call it first or only after another
// pair, so each request of a client that forgot the key fails alike. Pairs whose policies skip
// still leave the plan, and a credential that cannot serve the request never fails it. The
// simulation names the policy that fails the request.
func TestPoliciesCanFailRequestsWithoutTheirKeys(t *testing.T) {
	loadTestCatalog(t)
	const sort = `"sort":[{"by":"model.releaseDate","direction":"desc"},{"by":"blendedPrice(3, 1)"},{"by":"deployment.id"}]`
	compose := func(organization, credential string) *policy.Config {
		sources := []policy.ScopedSource{{Scope: policy.OrganizationScope}}
		var err error
		if sources[0].Value, err = policy.CompileSource([]byte(organization)); err != nil {
			t.Fatal(err)
		}
		if credential != "" {
			source, err := policy.CompileSource([]byte(credential))
			if err != nil {
				t.Fatal(err)
			}
			sources = append(sources, policy.ScopedSource{Scope: policy.CredentialScope, ID: "credential", Value: source})
		}
		config, err := policy.ComposeSources(sources)
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	versions := billing.PolicyVersions{{ID: "org"}, {ID: "credential"}}
	fails := `{"routing":{"fallbacks":1,"missingEncryptionKeys":"refuse",` + sort + `}}`
	skips := `{"routing":{"fallbacks":1,` + sort + `}}`
	for _, test := range []struct {
		name       string
		policy     string
		strict     int
		unservable int
		missing    map[int]string
		want       int
		labels     []string
		// origin is the source in the pair's chain, the organization's or the credential's, that fails the request.
		origin int
	}{
		{name: "the first pair", policy: fails, strict: -1, unservable: -1, missing: map[int]string{0: "billing"}, want: -1, labels: []string{"billing"}},
		{name: "a pair after one that serves", policy: fails, strict: -1, unservable: -1, missing: map[int]string{2: "audit"}, want: -1, labels: []string{"audit"}},
		{name: "a credential's own policy", policy: skips, strict: 1, unservable: -1, missing: map[int]string{0: "billing", 1: "audit"}, want: -1, labels: []string{"audit"}, origin: 1},
		{name: "a credential's own policy with its key sent", policy: skips, strict: 1, unservable: -1, missing: map[int]string{0: "billing"}, want: 1},
		{name: "a credential that cannot serve the request", policy: fails, strict: -1, unservable: 0, missing: map[int]string{0: "billing"}, want: 1},
		{name: "every policy skips", policy: skips, strict: -1, unservable: -1, missing: map[int]string{0: "billing"}, want: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			config := compose(test.policy, "")
			input := RequestInput{
				Body:   []byte(`{"model":"deployment:openai-gpt-5.6-sol","messages":[{"role":"user","content":"hello"}]}`),
				Method: "POST", Path: "/v1/chat/completions", Policy: config,
				AvailableCredentials: map[string][]int{"openai": {0, 1, 2}},
				CredentialTarget: func(_ schemas.ModelProvider, index int, _ Deployment) (string, bool) {
					return "", index != test.unservable
				},
				CredentialPolicy: func(_ schemas.ModelProvider, index int) (RequestPolicy, error) {
					if index == test.strict {
						return RequestPolicy{Config: compose(test.policy, `{"routing":{"missingEncryptionKeys":"refuse"}}`), Versions: &versions}, nil
					}
					return RequestPolicy{Config: config, Versions: &versions}, nil
				},
				CheckRoots: func(pairs []PlannedPair, _ bool) error {
					var labels []string
					for _, pair := range pairs {
						if label := test.missing[pair.Credential]; label != "" && !slices.Contains(labels, label) {
							labels = append(labels, label)
						}
					}
					if len(labels) == 0 {
						return nil
					}
					slices.Sort(labels)
					return &customerkey.MissingError{Labels: labels}
				},
			}
			prepared := 0
			input.CheckCandidate = func(schemas.ModelProvider, int, Deployment) error { prepared++; return nil }
			resolved, err := ResolveRequest(input)
			if got := PublicError(err).RefusedBy.Policy.ID; test.want < 0 && got != versions[test.origin].ID {
				t.Fatalf("the refusal names %q, want %q", got, versions[test.origin].ID)
			}
			var missing *customerkey.MissingError
			switch {
			case test.want >= 0 && (err != nil || resolved.CredentialIndex != test.want):
				t.Fatalf("resolved %v, %v; want credential %d", resolved, err, test.want)
			case test.want < 0 && (!errors.As(err, &missing) || !slices.Equal(missing.Labels, test.labels) || resolved != nil || prepared != 0):
				t.Fatalf("resolved %v after preparing %d pairs, %v; want labels %v", resolved, prepared, err, test.labels)
			}
			input.CheckCandidate = nil
			simulation := simulate(input, RouteChat, "deployment:openai-gpt-5.6-sol", "")
			failure := (*MissingKeysError)(nil)
			if found := errors.As(simulation.Err, &failure); found != (test.want < 0) {
				t.Fatalf("simulation error %v", simulation.Err)
			} else if found && failure.Origin.Source != test.origin {
				t.Fatalf("simulation names source %d, want %d", failure.Origin.Source, test.origin)
			}
		})
	}
}

func TestCredentialOrderCannotChooseBetweenDeployments(t *testing.T) {
	loadTestCatalog(t)
	var attempts []string
	resolved, err := ResolveRequest(RequestInput{
		Body:   []byte(`{"model":"provider:azure gpt-5.6-sol","messages":[{"role":"user","content":"hello"}],"provider":{"order":["azure"]}}`),
		Method: "POST", Path: "/v1/chat/completions", Policy: policyConfig(3),
		AvailableCredentials: map[string][]int{"azure": {1, 0}},
		// Credential 1 runs only the US Data Zone, so it cannot move that
		// deployment ahead of the cheaper Global one that credential 0 runs.
		CredentialTarget: func(_ schemas.ModelProvider, index int, deployment Deployment) (string, bool) {
			return "", deployment.ID == []string{"azure-gpt-5.6-sol", "azure-gpt-5.6-sol-us"}[index]
		},
		CheckCandidate: func(_ schemas.ModelProvider, index int, deployment Deployment) error {
			attempts = append(attempts, fmt.Sprint(deployment.ID, "/", index))
			return nil
		},
	})
	if err != nil || resolved.CredentialIndex != 0 || !reflect.DeepEqual(attempts, []string{"azure-gpt-5.6-sol/0"}) {
		t.Fatalf("attempts=%v result=%v error=%v", attempts, resolved, err)
	}
}

// The organization's, a credential's and the request's policies each come
// near the node limit of one policy. A chain has no total, so they combine and
// the request resolves.
func TestPoliciesNearTheirOwnLimitsCombineWithARequestPolicy(t *testing.T) {
	loadTestCatalog(t)
	makeSource := func(identity string, rules, terms int, request bool) []byte {
		definitions := make(map[string]any, rules)
		for index := range rules {
			conditions := make([]string, terms)
			for term := range conditions {
				conditions[term] = fmt.Sprintf("provider.id != 'blocked-%s-%d-%d'", identity, index, term)
			}
			definitions[fmt.Sprintf("rule_%d", index)] = map[string]any{
				"when": strings.Join(conditions, " && "), "input": map[string]bool{"asciiOnly": true},
			}
		}
		document := map[string]any{"rules": definitions}
		if !request {
			document["delegation"] = map[string]bool{"requests": true}
		}
		raw, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	organization, err := policy.CompileSource(makeSource("org", 3, 250, false))
	if err != nil {
		t.Fatal(err)
	}
	credential, err := policy.CompileSource(makeSource("credential", 3, 250, false))
	if err != nil {
		t.Fatal(err)
	}
	large, err := policy.ComposeSources([]policy.ScopedSource{
		{Scope: policy.OrganizationScope, Value: organization},
		{Scope: policy.CredentialScope, Value: credential},
	})
	if err != nil {
		t.Fatal(err)
	}
	small, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: organization}})
	if err != nil {
		t.Fatal(err)
	}
	request := json.RawMessage(makeSource("request", 1, 150, true))
	for _, path := range []string{"/v1/chat/completions", "/v1/responses"} {
		t.Run(path, func(t *testing.T) {
			document := map[string]any{"model": "deployment:openai-gpt-5.6-sol", "policy": request}
			if path == "/v1/responses" {
				document["input"] = "hello"
			} else {
				document["messages"] = []map[string]string{{"role": "user", "content": "hello"}}
			}
			body, err := json.Marshal(document)
			if err != nil {
				t.Fatal(err)
			}
			loads, checks := 0, 0
			_, err = ResolveRequest(RequestInput{
				Body: body, Method: "POST", Path: path,
				AvailableCredentials: map[string][]int{"openai": {0, 1}},
				CredentialPolicy: func(_ schemas.ModelProvider, index int) (RequestPolicy, error) {
					loads++
					config := large
					if index == 1 {
						config = small
					}
					return RequestPolicy{Config: config}, nil
				},
				CheckCandidate: func(schemas.ModelProvider, int, Deployment) error { checks++; return nil },
			})
			if err != nil || loads == 0 || checks != 1 {
				t.Fatalf("error=%v loads=%d checks=%d", err, loads, checks)
			}
		})
	}
}

func TestSharedPolicyGroupsPreserveInterleavedCredentialPreference(t *testing.T) {
	loadTestCatalog(t)
	for _, sorted := range []bool{false, true} {
		for _, path := range []string{"/v1/chat/completions", "/v1/responses"} {
			t.Run(fmt.Sprintf("sort_%t/%s", sorted, path), func(t *testing.T) {
				first := policyConfig(3)
				if sorted {
					first.Routing.Query = mustRouting(t, "", []policy.Sort{{By: "deployment.id", Direction: "asc"}})
				}
				other := *first
				other.Input = &policy.Input{ASCIIOnly: true}
				configs := []*policy.Config{first, &other, first}
				body := []byte(`{"model":"deployment:openai-gpt-5.6-sol","messages":[{"role":"user","content":"hello"}]}`)
				if path == "/v1/responses" {
					body = []byte(`{"model":"deployment:openai-gpt-5.6-sol","input":"hello"}`)
				}
				var attempts, transformed []int
				resolved, err := ResolveRequest(RequestInput{Body: body, Method: "POST", Path: path, AvailableCredentials: map[string][]int{"openai": {0, 1, 2}},
					CredentialPolicy: func(_ schemas.ModelProvider, index int) (RequestPolicy, error) {
						return RequestPolicy{Config: configs[index], LoadRedactionPolicy: func() (*redaction.Policy, error) {
							transformed = append(transformed, index)
							return redaction.CompilePolicy(redaction.Options{})
						}}, nil
					},
					CheckCandidate: func(_ schemas.ModelProvider, index int, _ Deployment) error {
						attempts = append(attempts, index)
						if index < 2 {
							return errors.New("unusable credential")
						}
						return nil
					},
				})
				if err != nil || resolved.CredentialIndex != 2 || !reflect.DeepEqual(attempts, []int{0, 1, 2}) || !reflect.DeepEqual(transformed, []int{2}) {
					t.Fatalf("selection=%v attempts=%v transformations=%v error=%v", resolved, attempts, transformed, err)
				}
				if resolved.policy.Config != nil {
					t.Fatal("inference retained the full policy graph")
				}
				if next, err := resolved.NextPair(nil, AccountFailure); next != nil || err == nil {
					t.Fatalf("a fourth pair exceeded the request's three: %v %v", next, err)
				}
			})
		}
	}
}

func TestInvalidEncryptedCandidateCannotFallBack(t *testing.T) {
	loadTestCatalog(t)
	for _, phase := range []string{"policy", "credential", "redaction"} {
		for _, failure := range []error{customerkey.ErrKey, customerkey.ErrEnvelope} {
			t.Run(phase+"/"+failure.Error(), func(t *testing.T) {
				prepared, redacted := []int{}, []int{}
				public := APIError{Code: "invalid_encrypted_content", StatusCode: 400, Type: ErrorTypeInvalidRequest, Message: "Invalid encrypted content"}
				failure = errors.Join(failure, public)
				resolved, err := ResolveRequest(RequestInput{
					Body:   []byte(`{"model":"deployment:openai-gpt-5.6-sol","messages":[{"role":"user","content":"private"}]}`),
					Method: "POST", Path: "/v1/chat/completions", Policy: policyConfig(2),
					AvailableCredentials: map[string][]int{"openai": {0, 1}},
					CredentialPolicy: func(_ schemas.ModelProvider, index int) (RequestPolicy, error) {
						if phase == "policy" && index == 0 {
							return RequestPolicy{}, failure
						}
						return RequestPolicy{Config: policyConfig(2), LoadRedactionPolicy: func() (*redaction.Policy, error) {
							redacted = append(redacted, index)
							if phase == "redaction" && index == 0 {
								return nil, failure
							}
							return redaction.CompilePolicy(redaction.Options{})
						}}, nil
					},
					CheckCandidate: func(_ schemas.ModelProvider, index int, _ Deployment) error {
						prepared = append(prepared, index)
						if phase == "credential" && index == 0 {
							return failure
						}
						return nil
					},
				})
				if resolved != nil || !errors.Is(err, failure) || PublicError(err).Code != public.Code {
					t.Fatalf("cryptographic error did not terminate with its public error: result=%v error=%v", resolved, err)
				}
				for _, indexes := range [][]int{prepared, redacted} {
					for _, index := range indexes {
						if index != 0 {
							t.Fatal("tried a fallback after invalid encrypted content")
						}
					}
				}
			})
		}
	}
}

func TestLocalPairFailuresUseTheirSlots(t *testing.T) {
	loadTestCatalog(t)
	strict := policyConfig(3)
	strict.Input = &policy.Input{ASCIIOnly: true}
	open := policyConfig(3)
	open.Routing.Retries = 2
	configs := []*policy.Config{strict, open, open}
	input := func(reserve func(int, int) error) RequestInput {
		return RequestInput{
			Body:   []byte(`{"model":"deployment:openai-gpt-5.6-sol","messages":[{"role":"user","content":"héllo"}]}`),
			Method: "POST", Path: "/v1/chat/completions",
			AvailableCredentials: map[string][]int{"openai": {0, 1, 2}},
			CredentialPolicy: func(_ schemas.ModelProvider, index int) (RequestPolicy, error) {
				return RequestPolicy{Config: configs[index]}, nil
			},
			ReserveBody: reserve,
		}
	}
	// The first credential's policy rejects the input, so the second serves it.
	resolved, err := ResolveRequest(input(nil))
	if err != nil || resolved.CredentialIndex != 1 || resolved.Retries() != 2 {
		t.Fatalf("resolution=%+v error=%v", resolved, err)
	}
	next, err := resolved.NextPair(nil, AccountFailure)
	if err != nil || next.CredentialIndex != 2 {
		t.Fatalf("next=%+v error=%v", next, err)
	}
	if last, err := next.NextPair(nil, AccountFailure); last != nil || PublicError(err).Code != "input_ascii_required" {
		t.Fatalf("a fourth pair or the wrong first error: %+v %v", last, err)
	}

	// Every pair needs the same memory, so a failed reservation stops the walk.
	capacity, reserved := errors.New("memory unavailable"), 0
	if _, err := ResolveRequest(input(func(int, int) error { reserved++; return capacity })); !errors.Is(err, capacity) || reserved != 1 {
		t.Fatalf("reservations=%d error=%v", reserved, err)
	}
}

// A credential's kind is a fact of its pair, so the pairs of one deployment and policy that differ
// only in kind are separate candidates, and a rule that reads the kind applies to its pairs alone.
func TestPoliciesReadEachCredentialsKind(t *testing.T) {
	loadTestCatalog(t)
	kinds := []string{CredentialManaged, CredentialStored, "encrypted"}
	input := func(raw string, order ...int) RequestInput {
		t.Helper()
		source, err := policy.CompileSource([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
		if err != nil {
			t.Fatal(err)
		}
		return RequestInput{Policy: config, AvailableCredentials: map[string][]int{"chutes": order},
			CredentialKind: func(_ schemas.ModelProvider, index int) string { return kinds[index] }}
	}
	for _, test := range []struct {
		name, filter string
		want         []int
	}{
		{"every kind", "true", []int{0, 1, 2}},
		{"a customer's own", "credential.kind != 'managed'", []int{1, 2}},
		{"customer encrypted", "credential.kind == 'encrypted'", []int{2}},
	} {
		t.Run(test.name, func(t *testing.T) {
			simulation := simulate(input(`{"routing":{"filter":"`+test.filter+`"}}`, 0, 1, 2), RouteChat, "deployment:chutes-kimi-k3", "")
			var got []int
			for _, pair := range simulation.Pairs {
				got = append(got, pair.Credential)
			}
			if !slices.Equal(got, test.want) {
				t.Fatalf("credentials %v (%v), want %v", got, simulation.Err, test.want)
			}
		})
	}

	// Each pair holds against the limits of its own credential, so a fallback
	// to another kind of credential changes the limits that it holds.
	const budget = `{"routing":{"fallbacks":1},"limits":{"managed_budget":{"usd":"100","when":"credential.kind == 'managed'"}}}`
	for _, test := range []struct {
		order  []int
		limits [][]string
	}{
		{[]int{0, 1}, [][]string{{"managed_budget"}, nil}},
		{[]int{1, 0}, [][]string{nil, {"managed_budget"}}},
	} {
		request := input(budget, test.order...)
		request.Body, request.Method, request.Path = []byte(`{"model":"deployment:chutes-kimi-k3","messages":[{"role":"user","content":"hi"}]}`), "POST", "/v1/chat/completions"
		resolved, err := ResolveRequest(request)
		for pair, want := range test.limits {
			if pair > 0 {
				resolved, err = resolved.NextPair(nil, AccountFailure)
			}
			if err != nil {
				t.Fatal(err)
			}
			var limits []string
			for _, match := range resolved.ActiveLimits() {
				limits = append(limits, match.Name)
			}
			if resolved.CredentialIndex != test.order[pair] || !slices.Equal(limits, want) {
				t.Fatalf("credentials %v, pair %d: credential %d with limits %v, want %d with %v", test.order, pair, resolved.CredentialIndex, limits, test.order[pair], want)
			}
		}
	}
}

// A balanced list's draw orders the credentials of each deployment, once for each provider, and
// the list order stays where nothing draws.
func TestTheCredentialDrawOrdersEachDeployment(t *testing.T) {
	loadTestCatalog(t)
	source, err := policy.CompileSource([]byte(`{"routing":{"fallbacks":2}}`))
	if err != nil {
		t.Fatal(err)
	}
	config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
	if err != nil {
		t.Fatal(err)
	}
	asked := 0
	simulation := simulate(RequestInput{Policy: config, AvailableCredentials: map[string][]int{"openai": {0, 1, 2}},
		OrderCredentials: func(provider schemas.ModelProvider, indexes []int, _ func() uint64) []int {
			if provider != schemas.OpenAI || !slices.Equal(indexes, []int{0, 1, 2}) {
				t.Fatalf("drew %s %v", provider, indexes)
			}
			asked++
			return []int{2, 0, 1}
		}}, RouteResponses, "deployment:openai-gpt-5.6-sol", "")
	if simulation.Err != nil {
		t.Fatal(simulation.Err)
	}
	var got []int
	for _, pair := range simulation.Pairs {
		got = append(got, pair.Credential)
	}
	if !slices.Equal(got, []int{2, 0, 1}) || asked != 1 {
		t.Fatalf("credentials %v, %d draws", got, asked)
	}
}

// A request whose own policy does not compile hears which setting is wrong and what to write there, in
// the form that this API gives the place of any field.
func TestInvalidRequestPolicyNamesTheSetting(t *testing.T) {
	loadTestCatalog(t)
	org, err := policy.CompileSource([]byte(`{"delegation":{"requests":{"allow":["routing","redaction","export"]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	base, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: org}})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ request, param, message string }{
		{`{"routing":{"filter":"provider.id == ''"}}`, "policy.routing.filter", "provider.id cannot be ''; use a catalog ID, which uses letters, digits, '.', '_' and '-'"},
		{`{"routing":{"retries":9}}`, "policy.routing.retries", "Use a whole number from 0 to 3"},
		{`{"routing":{"nodes":{"allow":["gpt-5.6-sol","openai/*"]}}}`, "policy.routing.nodes.allow[1]", "Name an author, a provider or a group to take all of its models, such as author:openai"},
		{`{"routing":{"sort":[{"by":"model.id"},{"order":["gpt-5.6-sol","gpt-5.6-sol"]}]}}`, "policy.routing.sort[1].order[1]", "List each entry once"},
		// An entry of a list names a model unless it states another kind.
		{`{"routing":{"nodes":{"allow":["claude"]}}}`, "policy", "claude is a group, not a model. Write group:claude"},
		{`{"routing":{"sort":[{"order":["azure"]}]}}`, "policy", "azure is a provider, not a model. Write provider:azure"},
		{`{"redaction":{"customPattern":"EMP-("}}`, "policy.redaction.customPattern", "This is not a regular expression in RE2 syntax: missing closing )"},
		{`{"export":{"destinations":[{"url":"https://collector.example/","redaction":{"customPattern":"x*"}}]}}`, "policy.export.destinations[0].redaction.customPattern", "This matches empty text, so make it require a character"},
		{`{"limits":{"day":{"amount":"5"}}}`, "policy.limits", "The policy of a request cannot set this"},
		{`"strict"`, "policy", "Use an object"},
	} {
		body := []byte(`{"model":"gpt-5.6-sol","messages":[{"role":"user","content":"hi"}],"policy":` + test.request + `}`)
		_, err = ResolveRequest(RequestInput{Body: body, Method: "POST", Path: "/v1/chat/completions", Policy: base})
		var apiErr APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != 400 || apiErr.Param != test.param || apiErr.Message != "Invalid '"+test.param+"': "+test.message+"." {
			t.Fatalf("%s: error %#v", test.request, err)
		}
	}
	// Whether a key may send a policy is decided first, so its names tell nothing.
	body := []byte(`{"model":"gpt-5.6-sol","messages":[{"role":"user","content":"hi"}],"policy":{"access":{"networks":{"allow":["10.0.0.0/8"]}},"routing":{"nodes":{"allow":["claude"]}}}}`)
	_, err = ResolveRequest(RequestInput{Body: body, Method: "POST", Path: "/v1/chat/completions", Policy: base})
	var apiErr APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 403 {
		t.Fatalf("a policy that the key may not send: error %#v", err)
	}
}
