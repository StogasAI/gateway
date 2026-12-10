package policy

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

const (
	githubIssuer = "https://token.actions.githubusercontent.com"
	tenantIssuer = "https://login.microsoftonline.com/7d0c2a52-4c1e-4f4e-9d1b-5b3c8f0e6a21/v2.0"
)

func TestAuthenticationListsAdmitOnlyTheirMethods(t *testing.T) {
	for raw, admitted := range map[string][]string{
		// The common intent: workloads and the Playground, never the key's secret.
		`{"access":{"authentication":{"deny":["secret"]}}}`:                                {AuthenticationWorkload, AuthenticationDashboard},
		`{"access":{"authentication":{"allow":["workload"]}}}`:                             {AuthenticationWorkload},
		`{"access":{"authentication":{"allow":["secret","dashboard"],"deny":["secret"]}}}`: {AuthenticationDashboard},
		`{"access":{"authentication":{"deny":[]}}}`:                                        authentications,
	} {
		source := ruleSource(t, raw)
		for _, method := range authentications {
			if source.Config.AuthenticationDenied(method) == slices.Contains(admitted, method) {
				t.Errorf("%s: %s admitted=%v", raw, method, !slices.Contains(admitted, method))
			}
		}
	}
	for raw, message := range map[string]string{
		`{"access":{"authentication":{}}}`:                                         "allow or deny",
		`{"access":{"authentication":["secret"]}}`:                                 "cannot unmarshal",
		`{"access":{"authentication":{"allow":["oidc"]}}}`:                         `access.authentication.allow has "oidc", which is not secret, workload or dashboard`,
		`{"access":{"authentication":{"deny":["Secret"]}}}`:                        `access.authentication.deny has "Secret"`,
		`{"access":{"authentication":{"deny":["secret","secret"]}}}`:               "access.authentication.deny lists secret twice",
		`{"access":{"authentication":{"allow":[]}}}`:                               "allow requires at least one method",
		`{"access":{"authentication":{"allow":["workload"],"deny":["workload"]}}}`: "deny holds every method that allow lists",
	} {
		if _, err := CompileSource([]byte(raw)); err == nil || !strings.Contains(err.Error(), message) {
			t.Errorf("%s: %v, want %q", raw, err, message)
		}
	}
}

// Tokens state their issuer exactly as written, so a list compares issuers the same way: a
// trailing slash or another case is another issuer.
func TestWorkloadIssuerListsCompareIssuersAsWritten(t *testing.T) {
	tenantOnly := ruleSource(t, `{"access":{"workloadIssuers":{"allow":["`+tenantIssuer+`"]}}}`).Config
	noGitHub := ruleSource(t, `{"access":{"workloadIssuers":{"deny":["`+githubIssuer+`"]}}}`).Config
	for issuer, admitted := range map[string][2]bool{
		tenantIssuer:       {true, true},
		tenantIssuer + "/": {false, true},
		"https://LOGIN.microsoftonline.com/7d0c2a52-4c1e-4f4e-9d1b-5b3c8f0e6a21/v2.0": {false, true},
		githubIssuer:       {false, false},
		githubIssuer + "/": {false, true},
	} {
		if tenantOnly.WorkloadIssuerDenied(issuer) == admitted[0] || noGitHub.WorkloadIssuerDenied(issuer) == admitted[1] {
			t.Errorf("%s: admitted by the allow list=%v and by the deny list=%v", issuer, !tenantOnly.WorkloadIssuerDenied(issuer), !noGitHub.WorkloadIssuerDenied(issuer))
		}
	}
	for _, issuer := range []string{
		"https://issuer.example",
		"https://issuer.example:8443/tenants/a_b-c~d/v2.0/",
		"https://" + strings.Repeat("a", maxIssuerLength-len("https://")),
	} {
		if _, err := CompileSource([]byte(`{"access":{"workloadIssuers":{"deny":["` + issuer + `"]}}}`)); err != nil {
			t.Errorf("%s: %v", issuer, err)
		}
	}
	const notAnIssuer = "which is not an https URL without a query or fragment"
	for _, issuer := range []string{
		"http://issuer.example",
		"HTTPS://issuer.example",
		"issuer.example",
		"https://",
		"https:///path",
		"https://issuer.example?tenant=a",
		"https://issuer.example/#a",
		"https://user@issuer.example",
		"https://user:password@issuer.example",
		"https://issuer.example/a b",
		"https://issuer.example/ä",
		"https://issuer.example/@a",
		"https://issuer.example/\x7f",
		"https://issuer.example:port",
		"https://" + strings.Repeat("a", maxIssuerLength-len("https://")+1),
	} {
		raw, _ := json.Marshal(map[string]any{"access": map[string]any{"workloadIssuers": map[string]any{"allow": []string{issuer}}}})
		if _, err := CompileSource(raw); err == nil || !strings.Contains(err.Error(), notAnIssuer) {
			t.Errorf("%q: %v, want %q", issuer, err, notAnIssuer)
		}
	}
	for raw, message := range map[string]string{
		`{"access":{"workloadIssuers":{}}}`:                                                                 "allow or deny",
		`{"access":{"workloadIssuers":{"allow":[]}}}`:                                                       "allow requires at least one issuer",
		`{"access":{"workloadIssuers":{"deny":["` + githubIssuer + `","` + githubIssuer + `"]}}}`:           "access.workloadIssuers.deny lists " + githubIssuer + " twice",
		`{"access":{"workloadIssuers":{"allow":["` + githubIssuer + `"],"deny":["` + githubIssuer + `"]}}}`: "deny holds every issuer that allow lists",
	} {
		if _, err := CompileSource([]byte(raw)); err == nil || !strings.Contains(err.Error(), message) {
			t.Errorf("%s: %v, want %q", raw, err, message)
		}
	}
}

func TestEveryPolicysAuthenticationListsApply(t *testing.T) {
	config, err := ComposeSources([]ScopedSource{
		{Scope: OrganizationScope, Value: ruleSource(t, `{"access":{"authentication":{"deny":["secret"]},"workloadIssuers":{"allow":["`+tenantIssuer+`","`+githubIssuer+`"]}}}`)},
		{Scope: KeyScope, Value: ruleSource(t, `{"access":{"authentication":{"allow":["secret","workload"]},"workloadIssuers":{"deny":["`+githubIssuer+`"]}}}`)},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range authentications {
		if admitted := method == AuthenticationWorkload; config.AuthenticationDenied(method) == admitted {
			t.Errorf("%s admitted=%v", method, !admitted)
		}
	}
	if config.WorkloadIssuerDenied(tenantIssuer) || !config.WorkloadIssuerDenied(githubIssuer) || !config.WorkloadIssuerDenied("https://gitlab.com") {
		t.Error("the issuer lists did not combine")
	}
	// Each list is its own setting: one leaves the other alone, and a nearer empty deny list
	// replaces a default one.
	org := ruleSource(t, `{"rules":{"keyless":{"mode":"default","access":{"authentication":{"deny":["secret"]}}}}}`)
	for key, admitted := range map[string]bool{
		`{"access":{"workloadIssuers":{"deny":[]}}}`:         false,
		`{"access":{"keyExchanges":{"deny":[]}}}`:            false,
		`{"access":{"authentication":{"deny":[]}}}`:          true,
		`{"access":{"authentication":{"allow":["secret"]}}}`: true,
	} {
		config, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: org}, {Scope: KeyScope, Value: ruleSource(t, key)}})
		if err != nil {
			t.Fatal(err)
		}
		active, err := config.Activate(ruleValues{})
		if err != nil {
			t.Fatal(err)
		}
		if active.AuthenticationDenied(AuthenticationSecret) == admitted {
			t.Errorf("%s: the key's secret admitted=%v", key, !admitted)
		}
	}
}
