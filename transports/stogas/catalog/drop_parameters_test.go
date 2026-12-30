package catalog

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// byID is a policy that tries deployments in the order of their IDs.
const byID = `{"routing":{"sort":[{"by":"deployment.id"}]}}`

// composedPolicies combines policies, each a scope and a document, as the settings of one key.
func composedPolicies(t *testing.T, policies ...any) *policy.Config {
	t.Helper()
	var scoped []policy.ScopedSource
	for index := 0; index < len(policies); index += 2 {
		source, err := policy.CompileSource([]byte(policies[index+1].(string)))
		if err != nil {
			t.Fatal(err)
		}
		scoped = append(scoped, policy.ScopedSource{Scope: policies[index].(policy.Scope), Value: source})
	}
	config, err := policy.ComposeSources(scoped)
	if err != nil {
		t.Fatal(err)
	}
	return config
}

// TestAPolicyDecidesWhatADeploymentMayLeaveOut routes a model that Azure and Chutes serve, Azure's deployment first.
// Azure's takes no top_k or repetition penalty, neither takes a verbosity, and no provider gets a field that nobody
// knows. The setting removes the deployments that would leave out what it keeps, wherever a policy sets it, and where
// none is left the error names the parameters that the deployment with the fewest of them lacks.
func TestAPolicyDecidesWhatADeploymentMayLeaveOut(t *testing.T) {
	loadTestCatalog(t)
	const (
		azure, chutes = "azure-glm-5.2-v1-fireworks-hosted-us", "chutes-glm-5.2"
		grammar       = `"tools":[{"type":"custom","custom":{"name":"f","format":{"type":"grammar","grammar":{"syntax":"regex","definition":"[a-z]+"}}}}]`
		none          = " No deployment for this request takes all the parameters that %s requires."
	)
	for _, test := range []struct{ name, setting, settings, served, refusal, param string }{
		{name: "everything may go", setting: `true`, settings: `"top_k":5,"verbosity":"low","future_field":1`, served: azure},
		{name: "nothing may go", setting: `false`, settings: `"top_k":5`, served: chutes},
		{name: "nothing would go", setting: `false`, settings: `"temperature":0.2`, served: azure},
		{name: "no deployment takes everything", setting: `false`, settings: `"top_k":5,"verbosity":"low"`, refusal: "Unsupported parameter: 'verbosity'.", param: "verbosity"},
		{name: "one may go", setting: `{"allow":["verbosity"]}`, settings: `"top_k":5,"verbosity":"low"`, served: chutes},
		{name: "one may not go", setting: `{"deny":["repetition_penalty"]}`, settings: `"top_k":5,"repetition_penalty":1.1`, served: chutes},
		{name: "one may not go that the request lacks", setting: `{"deny":["repetition_penalty"]}`, settings: `"top_k":5`, served: azure},
		{name: "two may not go", setting: `{"deny":["verbosity","prediction"]}`, settings: `"verbosity":"low","prediction":{"type":"content","content":"x"}`,
			refusal: "Unsupported parameters: 'prediction', 'verbosity'.", param: "prediction"},
		{name: "an unknown field", setting: `false`, settings: `"stream":true,"stream_options":{"future_field":1}`, refusal: "Unknown parameter: 'stream_options.future_field'.", param: "stream_options.future_field"},
		{name: "unknown fields beside a parameter", setting: `false`, settings: `"verbosity":"low","zeta":1,"alpha":1`,
			refusal: "Unsupported parameter: 'verbosity'. Unknown parameters: 'alpha', 'zeta'.", param: "verbosity"},
		{name: "unknown fields may go", setting: `{"allow":["unknown_fields"]}`, settings: `"future_field":1`, served: azure},
		{name: "only unknown fields may not go", setting: `{"deny":["unknown_fields"]}`, settings: `"verbosity":"low"`, served: azure},
		{name: "a grammar", setting: `{"deny":["tool_settings"]}`, settings: grammar, refusal: "Unsupported parameter: 'tools.custom.format'.", param: "tools.custom.format"},
		{name: "a grammar may go", setting: `{"deny":["tools"]}`, settings: grammar, served: azure},
		{name: "a search", setting: `{"deny":["tools"]}`, settings: `"web_search_options":{}`, refusal: "Unsupported parameter: 'web_search_options'.", param: "web_search_options"},
		{name: "a search may go", setting: `{"allow":["tools"]}`, settings: `"web_search_options":{}`, served: azure},
		{name: "a custom tool without a grammar", setting: `false`, settings: `"tools":[{"type":"custom","custom":{"name":"f"}}]`, served: azure},
	} {
		t.Run(test.name, func(t *testing.T) {
			setting := `{"routing":{"dropParameters":` + test.setting + `}`
			for where, document := range map[string]string{
				"routing.dropParameters of the key policy": setting + `}`,
				`rule "always" of the key policy`:          `{"rules":{"always":` + setting + `}}}`,
				`rule "matched" of the key policy`:         `{"rules":{"matched":{"when":"'model' in request.params",` + setting[1:] + `}}}`,
			} {
				resolved, err := ResolveRequest(RequestInput{Method: "POST", Path: "/v1/chat/completions",
					Policy: composedPolicies(t, policy.OrganizationScope, byID, policy.KeyScope, document),
					Body:   requestBody("glm-5.2", test.settings+`,"messages":[{"role":"user","content":"hi"}]`)})
				if test.refusal == "" {
					if err != nil || resolved.Deployment.ID != test.served {
						t.Errorf("%s: %v, %v, want %s", where, resolved, err, test.served)
					}
					continue
				}
				refusal := PublicError(err)
				if err == nil || refusal.StatusCode != 400 || refusal.Code != "unsupported_parameter" || refusal.Param != test.param || refusal.Message != test.refusal+fmt.Sprintf(none, where) {
					t.Errorf("%s: %+v", where, refusal)
				}
			}
		})
	}
	// A rule that does not match and a key without the setting change nothing.
	for _, document := range []string{`{}`, `{"rules":{"r":{"when":"'seed' in request.params","routing":{"dropParameters":false}}}}`} {
		resolved, err := ResolveRequest(RequestInput{Method: "POST", Path: "/v1/chat/completions", Policy: composedPolicies(t, policy.OrganizationScope, byID, policy.KeyScope, document),
			Body: requestBody("glm-5.2", `"top_k":5,"messages":[{"role":"user","content":"hi"}]`)})
		if err != nil || resolved.Deployment.ID != azure {
			t.Errorf("%s: %v, %v, want %s", document, resolved, err, azure)
		}
	}
}

// TestARequestCanRequireItsParameters sends OpenRouter's require_parameters, which every key may. It keeps the
// parameters that the gateway knows, as OpenRouter's does, and a policy's own setting applies beside it.
func TestARequestCanRequireItsParameters(t *testing.T) {
	loadTestCatalog(t)
	const (
		azure, chutes = "azure-glm-5.2-v1-fireworks-hosted-us", "chutes-glm-5.2"
		takesAll      = " No deployment for this request takes all the parameters that "
		byRequest     = takesAll + "provider.require_parameters requires."
		byPolicy      = takesAll + "routing.dropParameters of the organization policy requires."
		byBoth        = takesAll + `rule "chutes" of the organization policy and provider.require_parameters require.`
	)
	for _, test := range []struct{ name, provider, policy, rules, settings, served, refusal string }{
		{name: "off", provider: `{"require_parameters":false}`, settings: `"top_k":5`, served: azure},
		{name: "null", provider: `{"require_parameters":null}`, settings: `"top_k":5`, served: azure},
		{name: "on", provider: `{"require_parameters":true}`, settings: `"top_k":5`, served: chutes},
		{name: "on with an order", provider: `{"require_parameters":true,"order":["azure"]}`, settings: `"top_k":5`, served: chutes},
		{name: "on with a provider that lacks it", provider: `{"require_parameters":true,"only":["azure"]}`, settings: `"top_k":5`, refusal: "Unsupported parameter: 'top_k'." + byRequest},
		{name: "an unknown field", provider: `{"require_parameters":true}`, settings: `"future_field":1`, served: azure},
		{name: "a parameter that a policy lets go", provider: `{"require_parameters":true}`, policy: `true`, settings: `"verbosity":"low"`, refusal: "Unsupported parameter: 'verbosity'." + byRequest},
		{name: "an unknown field that a policy keeps", provider: `{"require_parameters":true}`, policy: `{"deny":["unknown_fields"]}`, settings: `"top_k":5,"future_field":1`,
			refusal: "Unknown parameter: 'future_field'." + byPolicy},
		{name: "what a policy keeps at one deployment", provider: `{"require_parameters":true}`, rules: `{"chutes":{"when":"provider.id == 'chutes'","routing":{"dropParameters":{"deny":["unknown_fields"]}}}}`,
			settings: `"top_k":5,"future_field":1`, refusal: "Unsupported parameter: 'top_k'." + byBoth},
		{name: "what the request and a policy both keep", provider: `{"require_parameters":true}`, policy: `false`, settings: `"verbosity":"low"`, refusal: "Unsupported parameter: 'verbosity'." + byPolicy},
		{name: "off beside a policy", provider: `{"require_parameters":false}`, policy: `false`, settings: `"top_k":5`, served: chutes},
	} {
		t.Run(test.name, func(t *testing.T) {
			routing := `{"routing":{"sort":[{"by":"deployment.id"}]`
			if test.policy != "" {
				routing += `,"dropParameters":` + test.policy
			}
			if routing += `}`; test.rules != "" {
				routing += `,"rules":` + test.rules
			}
			resolved, err := ResolveRequest(RequestInput{Method: "POST", Path: "/v1/chat/completions", Policy: composedPolicy(t, routing+`}`),
				Body: requestBody("glm-5.2", test.settings+`,"provider":`+test.provider+`,"messages":[{"role":"user","content":"hi"}]`)})
			if test.refusal == "" {
				if err != nil || resolved.Deployment.ID != test.served {
					t.Fatalf("%v, %v, want %s", resolved, err, test.served)
				}
				return
			}
			if refusal := PublicError(err); err == nil || refusal.Code != "unsupported_parameter" || refusal.Message != test.refusal {
				t.Fatalf("%+v, want %s", refusal, test.refusal)
			}
		})
	}
	for _, provider := range []string{`{"require_parameters":"yes"}`, `{"require_parameters":1}`, `{"requireParameters":true}`, `{}`} {
		if _, err := ResolveRequest(RequestInput{Method: "POST", Path: "/v1/chat/completions",
			Body: requestBody("glm-5.2", `"provider":`+provider+`,"messages":[{"role":"user","content":"hi"}]`)}); err == nil || err.Error() != errProviderPreferenceShape.Message {
			t.Errorf("%s: %v", provider, err)
		}
	}
}

// TestARefusalNamesThePolicyThatKeepsAParameter: each credential's own policy decides for its pairs, a refusal names the
// one policy that made it, and a report-only rule only reports what it would refuse.
func TestARefusalNamesThePolicyThatKeepsAParameter(t *testing.T) {
	loadTestCatalog(t)
	body := requestBody("deployment:azure-glm-5.2-v1-fireworks-hosted-us", `"top_k":5,"messages":[{"role":"user","content":"hi"}]`)
	key := composedPolicy(t, `{}`)
	keeps := composedPolicies(t, policy.OrganizationScope, `{}`, policy.CredentialScope, `{"routing":{"dropParameters":{"deny":["top_k"]}}}`)
	resolve := func(first, second *policy.Config) (*ResolvedRequest, error) {
		return ResolveRequest(RequestInput{Method: "POST", Path: "/v1/chat/completions", Body: body, Policy: key, AvailableCredentials: map[string][]int{"azure": {0, 1}},
			CredentialPolicy: func(_ schemas.ModelProvider, index int) (RequestPolicy, error) {
				return RequestPolicy{Config: []*policy.Config{first, second}[index]}, nil
			}})
	}
	if resolved, err := resolve(keeps, key); err != nil || resolved.CredentialIndex != 1 {
		t.Errorf("the credential without the setting does not serve: %+v, %v", resolved, err)
	}
	_, err := resolve(keeps, keeps)
	if by := PublicError(err).RefusedBy; by != (billing.RefusedBy{Policy: billing.PolicyName{Scope: policy.CredentialScope}}) {
		t.Errorf("refused by %+v", by)
	}
	resolved, err := ResolveRequest(RequestInput{Method: "POST", Path: "/v1/chat/completions", Body: body,
		Policy: composedPolicy(t, `{"rules":{"later":{"mode":"report_only","routing":{"dropParameters":{"deny":["top_k"]}}}}}`)})
	if err != nil {
		t.Fatal(err)
	}
	if reports := resolved.ReportOnlyRefusals(); len(reports) != 1 || reports[0].Rule != "later" || reports[0].Code != "unsupported_parameter" {
		t.Errorf("reports = %+v", reports)
	}
}

// TestASimulationShowsWhichParametersRemoveADeployment: the simulator names what a deployment lacks and the setting that
// keeps it, or no setting where the request itself requires its parameters.
func TestASimulationShowsWhichParametersRemoveADeployment(t *testing.T) {
	loadTestCatalog(t)
	const azure = "azure-glm-5.2-v1-fireworks-hosted-us"
	for document, request := range map[string]string{
		`{"rules":{"strict":{"routing":{"dropParameters":false}}}}`: `"top_k":5,"repetition_penalty":1.1`,
		`{}`: `"top_k":5,"repetition_penalty":1.1,"provider":{"require_parameters":true}`,
	} {
		simulation := SimulateRouting(RequestInput{Body: requestBody("glm-5.2", request), Policy: composedPolicies(t, policy.OrganizationScope, byID, policy.KeyScope, document)}, RouteChat)
		if simulation.Err != nil {
			t.Fatalf("%s: %v", document, simulation.Err)
		}
		index := slices.IndexFunc(simulation.Removed, func(removed RemovedCandidate) bool { return removed.Deployment == azure })
		if index < 0 {
			t.Fatalf("%s: nothing removed %s", document, azure)
		}
		removed := simulation.Removed[index]
		if removed.Reason != RemovedParameters || !slices.Equal(removed.Parameters, []string{"repetition_penalty", "top_k"}) ||
			strings.Contains(document, "strict") != (removed.Origin != nil && removed.Origin.Rule == "strict") {
			t.Errorf("%s: %+v", document, removed)
		}
	}
}
