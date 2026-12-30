package catalog

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/maximhq/bifrost/transports/stogas/processing/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/screening/screeningconfig"
)

// everyPlace is a chain with a policy at every scope and with several folders and roles, whose
// scopes alone would not tell them apart.
var everyPlace = []policy.ScopedSource{
	{Scope: policy.OrganizationScope, ID: "org"},
	{Scope: policy.FolderScope, ID: "first"}, {Scope: policy.FolderScope, ID: "second"},
	{Scope: policy.FolderScope, ID: "third"}, {Scope: policy.FolderScope, ID: "fourth"},
	{Scope: policy.RoleScope, ID: "support"}, {Scope: policy.RoleScope, ID: "research"},
	{Scope: policy.MemberScope, ID: "member"}, {Scope: policy.CredentialScope, ID: "credential"},
	{Scope: policy.KeyScope, ID: "key"}, {Scope: policy.RequestScope},
}

// deploymentBody is a chat request that names its deployment, so that no other one ties with it.
func deploymentBody(content, extra string) []byte {
	return []byte(`{"model":"deployment:openai-gpt-5.6-sol","messages":[{"role":"user","content":` + content + `}]` + extra + `}`)
}

// composeChain composes the settings of each place of a chain, which are empty where it has none.
// The places' IDs name them as a key's settings do.
func composeChain(t testing.TB, places []policy.ScopedSource, settings ...string) RequestPolicy {
	t.Helper()
	sources, versions := slices.Clone(places), billing.PolicyVersions{}
	for i := range sources {
		source, err := policy.CompileSource([]byte("{" + settings[i] + "}"))
		if err != nil {
			t.Fatal(err)
		}
		sources[i].Value = source
		if sources[i].Scope != policy.RequestScope {
			versions = append(versions, billing.PolicyVersion{Scope: sources[i].Scope, ID: sources[i].ID})
		}
	}
	config, err := policy.ComposeSources(sources)
	if err != nil {
		t.Fatal(err)
	}
	return RequestPolicy{Config: config, Versions: &versions}
}

// A request that routing removes entirely names the policies that removed it, in the order that
// they compose, so the client knows that a policy, not the model or a credential, left nothing. The
// record names the policy that did it alone.
func TestRoutingRefusalNamesThePolicies(t *testing.T) {
	loadTestCatalog(t)
	providers := func(list, provider string) string {
		return `"routing":{"nodes":{"` + list + `":["provider:` + provider + `"]}}`
	}
	const several = "The routing lists and filters of the %s leave no deployment for this request. Change the request or the %s."
	folder := func(id string) billing.PolicyName { return billing.PolicyName{Scope: policy.FolderScope, ID: id} }
	for _, test := range []struct {
		name, organization, outer, inner, key string
		message                               string
		by                                    billing.RefusedBy
	}{
		{name: "policies of two scopes", organization: providers("deny", "openai"), key: providers("allow", "openai"),
			message: fmt.Sprintf(several, "organization and key policies", "policies")},
		{name: "two folders", outer: providers("deny", "openai"), inner: providers("allow", "openai"),
			message: fmt.Sprintf(several, "folder policies", "policies")},
		{name: "a list and a filter", organization: providers("deny", "openai"), key: `"routing":{"filter":"deployment.contextWindowTokens < 10"}`,
			message: fmt.Sprintf(several, "organization and key policies", "policies")},
		{name: "a list that leaves nodes to no other policy", organization: providers("deny", "chutes"), key: `"routing":{"filter":"deployment.contextWindowTokens < 10"}`,
			message: fmt.Sprintf(several, "key policy", "policy"), by: billing.RefusedBy{Policy: billing.PolicyName{Scope: policy.KeyScope, ID: "key"}}},
		{name: "two folders with a rule of one name", outer: `"rules":{"home":{` + providers("deny", "openai") + `}}`, inner: `"rules":{"home":{` + providers("allow", "openai") + `}}`,
			message: fmt.Sprintf(several, "folder policies", "policies")},
		{name: "one folder", inner: providers("allow", "chutes"),
			message: fmt.Sprintf(several, "folder policy", "policy"), by: billing.RefusedBy{Policy: folder("inner")}},
		{name: "two settings of one folder", outer: `"routing":{"nodes":{"deny":["provider:openai"]},"filter":"provider.id == 'openai'"}`,
			message: fmt.Sprintf(several, "folder policy", "policy"), by: billing.RefusedBy{Policy: folder("outer")}},
		{name: "two rules of one folder", outer: `"rules":{"home":{` + providers("deny", "openai") + `},"away":{` + providers("allow", "openai") + `}}`,
			message: fmt.Sprintf(several, "folder policy", "policy"), by: billing.RefusedBy{Policy: folder("outer")}},
		{name: "one rule", outer: `"rules":{"home":{` + providers("allow", "chutes") + `}}`,
			message: `Rule "home" of the folder policy leaves no deployment for this request. Change the request or the rule.`,
			by:      billing.RefusedBy{Policy: folder("outer"), Rule: "home"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			value := composeChain(t, []policy.ScopedSource{
				{Scope: policy.OrganizationScope, ID: "org"}, {Scope: policy.FolderScope, ID: "outer"},
				{Scope: policy.FolderScope, ID: "inner"}, {Scope: policy.KeyScope, ID: "key"},
			}, test.organization, test.outer, test.inner, test.key)
			_, err := ResolveRequest(RequestInput{Body: policyChatBody(""), Method: "POST", Path: "/v1/chat/completions", Policy: value.Config, PolicyVersions: value.Versions})
			if public := PublicError(err); public.Code != ErrModelUnavailable.Code || public.Message != test.message || public.RefusedBy != test.by {
				t.Fatalf("refusal = %+v", public)
			}
		})
	}
}

// refusingSetting is a setting that refuses a request.
type refusingSetting struct {
	// admits is the same setting of the other policies, which admits the request.
	name, admits, refuses, code string
	path, body                  string
	// rule marks what only a rule can hold.
	rule bool
	// policy marks what a policy decides with all of its rules.
	policy bool
	// ownFirst marks what the policies' own settings decide before those of any rule.
	ownFirst bool
}

// refusingSettings loads the test catalog and lists the settings.
func refusingSettings(t *testing.T) []refusingSetting {
	loadTestCatalog(t)
	list := func(name, entry string) string { return `"access":{"` + name + `":{"allow":["` + entry + `"]}}` }
	section := func(presets, more string) string {
		return `"plugins":{"redaction":{"presets":["` + presets + `"]` + more + `}}`
	}
	// Every pair of 400 names costs more than a policy may spend.
	const heavy = "request.clientTools.all(tool, request.clientTools.all(other, size(other) > 0))"
	tools := make([]string, 400)
	for i := range tools {
		tools[i] = fmt.Sprintf(`{"type":"function","function":{"name":"tool-%d"}}`, i)
	}
	content := func(content string) string { return string(deploymentBody(content, "")) }
	const image = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
	picture := content(`[{"type":"text","text":"hello"},{"type":"image_url","image_url":{"url":"data:image/png;base64,` + image + `"}}]`)
	const email, phone = "email_address", "phone_number"
	held := `{"model":"deployment:openai-gpt-5.6-sol","input":"hello","store":false,"previous_response_id":"resp_1"}`
	return []refusingSetting{
		{name: "lists", admits: `"routing":{"nodes":{"deny":["provider:chutes"]}}`, refuses: `"routing":{"nodes":{"allow":["provider:chutes"]}}`, code: "model_unavailable", ownFirst: true},
		{name: "filter", admits: `"routing":{"filter":"provider.id != 'chutes'"}`, refuses: `"routing":{"filter":"provider.id == 'chutes'"}`, code: "model_unavailable", ownFirst: true},
		{name: "schedule", refuses: `"access":{"schedule":{"deny":[{"days":["mon","tue","wed","thu","fri","sat","sun"],"start":"00:00","end":"24:00","timeZone":"UTC"}]}}`, code: "schedule_denied"},
		{name: "networks", admits: list("networks", "203.0.113.0/24"), refuses: list("networks", "198.51.100.0/24"), code: "network_denied"},
		{name: "countries", admits: list("countries", "US"), refuses: list("countries", "eu"), code: "country_denied"},
		{name: "connection modes", admits: list("transports", "https"), refuses: list("transports", "e2ee"), code: "transport_denied"},
		{name: "key exchanges", admits: list("keyExchanges", "secp384r1"), refuses: list("keyExchanges", "mlkem1024-p384"), code: "key_exchange_denied"},
		{name: "methods", admits: list("authentication", "workload"), refuses: list("authentication", "secret"), code: "authentication_denied"},
		{name: "issuers", admits: list("workloadIssuers", "https://a.example.com"), refuses: list("workloadIssuers", "https://b.example.com"), code: "workload_issuer_denied"},
		{name: "undecided condition", refuses: `"when":"deployment.upstream.inferenceGeo == 'us'","input":{"asciiOnly":true}`, code: "invalid_request", rule: true},
		// A policy's allowance covers all of its rules.
		{name: "work", refuses: `"routing":{"filter":"` + heavy + `"}`, code: "policy_work_limit_exceeded", policy: true,
			body: string(deploymentBody(`"hello"`, `,"tools":[`+strings.Join(tools, ",")+`]`))},
		{name: "ASCII", refuses: `"input":{"asciiOnly":true}`, code: "input_ascii_required", body: content(`"héllo"`)},
		{name: "media types", admits: `"input":{"mediaTypes":{"allow":["image/*"]}}`, refuses: `"input":{"mediaTypes":{"deny":["image/png"]}}`, code: AttachmentUnsupported, body: picture},
		{name: "media types of an unknown file", admits: `"plugins":{"textExtraction":{"text":"off"}}`, refuses: `"input":{"mediaTypes":{"deny":["image/png"]}}`, code: AttachmentUnsupported,
			body: content(`[{"type":"image_url","image_url":{"url":"https://files.example/picture"}}]`)},
		{name: "an attachment that ASCII cannot check", refuses: `"input":{"asciiOnly":true}`, code: AttachmentUnsupported, body: picture},
		{name: "an attachment that a redaction cannot check", admits: section(email, `,"action":"record"`), refuses: section(email, ""), code: AttachmentUnsupported, body: picture},
		{name: "held content that a redaction cannot check", admits: section(email, `,"parts":["response"]`), refuses: section(email, ""), code: ProviderStateUnsupported,
			path: "/v1/responses", body: held},
		{name: "a refusing redaction", admits: section(phone, `,"action":"refuse"`), refuses: section(email, `,"action":"refuse"`), code: "redaction_refused", body: content(`"mail a@corp.io"`)},
		{name: "a pattern that refuses", admits: `"plugins":{"redaction":{"customPattern":"ticket-[0-9]{9}","action":"refuse"}}`,
			refuses: `"plugins":{"redaction":{"customPattern":"case [0-9]+","action":"refuse"}}`, code: "redaction_refused", body: content(`"see case 12"`)},
		{name: "terms that refuse", admits: `"plugins":{"redaction":{"literals":[{"values":["Acme Bank"]}],"action":"refuse"}}`,
			refuses: `"plugins":{"redaction":{"literals":[{"values":["Project Zephyr"]}],"action":"refuse"}}`, code: "redaction_refused", body: content(`"about Project Zephyr"`)},
		{name: "an identifier that a redaction refuses", admits: section(phone, `,"action":"refuse"`), refuses: section(email, `,"action":"refuse"`), code: "redaction_refused",
			body: string(deploymentBody(`"hello"`, `,"user":"a@corp.io"`))},
		{name: "log probabilities of a redacted response", admits: section(email, ""), refuses: section(email, `,"parts":["response"]`), code: "", body: string(deploymentBody(`"hello"`, `,"logprobs":true`))},
	}
}

// request is a request of a workload that a setting can refuse under the policies.
func (s refusingSetting) request(value RequestPolicy) RequestInput {
	if s.path == "" {
		s.path = "/v1/chat/completions"
	}
	if s.body == "" {
		s.body = string(deploymentBody(`"hello"`, ""))
	}
	return RequestInput{Body: []byte(s.body), Method: "POST", Path: s.path, Policy: value.Config, PolicyVersions: value.Versions,
		Arrival: policy.Arrival{Transport: policy.TransportHTTPS, KeyExchange: policy.KeyExchangeSecP384r1,
			Authentication: policy.AuthenticationWorkload, WorkloadIssuer: "https://a.example.com",
			Client: policy.Client{Address: netip.MustParseAddr("203.0.113.5"), Country: "US"}}}
}

// A refusal names the policy that decided, and its rule, wherever the chain holds them. The other
// policies admit the request with a setting of the same kind.
func TestARefusalNamesItsPolicyAtEveryPlaceOfTheChain(t *testing.T) {
	for _, test := range refusingSettings(t) {
		for place, holder := range everyPlace {
			for _, rule := range []bool{false, true} {
				if test.rule && !rule {
					continue
				}
				settings := slices.Repeat([]string{test.admits}, len(everyPlace))
				settings[place] = test.refuses
				want := billing.RefusedBy{Policy: billing.PolicyName{Scope: holder.Scope, ID: holder.ID}}
				if rule {
					settings[place] = `"rules":{"own":{` + test.refuses + `}}`
					want.Rule = "own"
				}
				if test.policy {
					want.Rule = ""
				}
				_, err := ResolveRequest(test.request(composeChain(t, everyPlace, settings...)))
				if public := PublicError(err); public.Code != test.code || public.StatusCode >= 500 || public.RefusedBy != want {
					t.Errorf("%s of %s %q, rule %t: %+v, want %+v", test.name, holder.Scope, holder.ID, rule, public, want)
				}
			}
		}
	}
}

// Of several policies that refuse a request's only deployment, the refusal names the first in the
// order of the chain, where a policy's own settings stand before its rules. Routing lists and
// filters that no rule holds decide first.
func TestOfSeveralPoliciesARefusalNamesTheFirst(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	for _, test := range refusingSettings(t) {
		if test.rule || test.policy {
			continue
		}
		for range 60 {
			settings := slices.Repeat([]string{test.admits}, len(everyPlace))
			var refusing []billing.RefusedBy
			for refusing == nil {
				for place, holder := range everyPlace {
					name := billing.PolicyName{Scope: holder.Scope, ID: holder.ID}
					var rules []string
					settings[place] = test.admits
					if random.IntN(4) == 0 {
						settings[place], refusing = test.refuses, append(refusing, billing.RefusedBy{Policy: name})
					}
					for _, rule := range []string{"a", "b"} {
						if random.IntN(6) == 0 {
							rules, refusing = append(rules, `"`+rule+`":{`+test.refuses+`}`), append(refusing, billing.RefusedBy{Policy: name, Rule: rule})
						}
					}
					if rules != nil {
						settings[place] = strings.TrimPrefix(settings[place]+`,"rules":{`+strings.Join(rules, ",")+`}`, ",")
					}
				}
			}
			want := refusing[0]
			if own := slices.IndexFunc(refusing, func(by billing.RefusedBy) bool { return by.Rule == "" }); test.ownFirst && own >= 0 {
				want = refusing[own]
			}
			_, err := ResolveRequest(test.request(composeChain(t, everyPlace, settings...)))
			if public := PublicError(err); public.Code != test.code || public.RefusedBy != want {
				t.Fatalf("%s with %q: %+v, want %+v", test.name, settings, public, want)
			}
		}
	}
}

// Keys with equal policies share one composed configuration, whatever organization they are of. A
// refusal still names the resource of the key that sent the request.
func TestKeysWithEqualPoliciesNameTheirOwnResources(t *testing.T) {
	loadTestCatalog(t)
	const folder = `"access":{"countries":{"allow":["US"]}},"rules":{"trial":{"mode":"report_only","access":{"countries":{"allow":["eu"]}}}}`
	places := []policy.ScopedSource{{Scope: policy.OrganizationScope}, {Scope: policy.FolderScope}, {Scope: policy.KeyScope}}
	config := composeChain(t, places, "", folder, "").Config
	for _, owner := range []string{"one", "other"} {
		input := RequestInput{Body: deploymentBody(`"hello"`, ""), Method: "POST", Path: "/v1/chat/completions", Policy: config,
			PolicyVersions: &billing.PolicyVersions{{ID: owner + " organization"}, {ID: owner + " folder"}, {ID: owner + " key"}},
			Arrival:        policy.Arrival{Client: policy.Client{Country: "BR"}}}
		_, err := ResolveRequest(input)
		if want := (billing.RefusedBy{Policy: billing.PolicyName{Scope: policy.FolderScope, ID: owner + " folder"}}); PublicError(err).RefusedBy != want {
			t.Errorf("a refusal of the %s key: %+v, want %+v", owner, PublicError(err), want)
		}
		input.Arrival.Client.Country = "US"
		resolved, err := ResolveRequest(input)
		if err != nil {
			t.Fatal(err)
		}
		if want := []billing.ReportOnlyRefusal{{Scope: policy.FolderScope, ID: owner + " folder", Rule: "trial", Code: "country_denied"}}; !slices.Equal(resolved.ReportOnlyRefusals(), want) {
			t.Errorf("report-only refusals of the %s key: %+v, want %+v", owner, resolved.ReportOnlyRefusals(), want)
		}
	}
}

// Credentials with equal policies share one configuration too, but each holds a policy of its own.
// So a setting of theirs that leaves a request nothing is named only where one credential could serve
// it, and a report-only rule of theirs lists only there.
func TestCredentialsWithEqualPoliciesAreSeveral(t *testing.T) {
	loadTestCatalog(t)
	places := []policy.ScopedSource{{Scope: policy.OrganizationScope, ID: "org"}, {Scope: policy.CredentialScope}, {Scope: policy.KeyScope, ID: "key"}}
	const trial = `"rules":{"trial":{"mode":"report_only","access":{"countries":{"allow":["eu"]}}}}`
	for _, test := range []struct {
		name, organization, credential, code string
		// alone and shared are the policies that the request names with one credential and with two.
		alone, shared string
	}{
		{name: "lists", credential: `"routing":{"nodes":{"allow":["provider:chutes"]}}`, code: "model_unavailable", alone: "first"},
		{name: "lists of a rule", credential: `"rules":{"own":{"routing":{"nodes":{"allow":["provider:chutes"]}}}}`, code: "model_unavailable", alone: "first own"},
		{name: "filter", credential: `"routing":{"filter":"deployment.contextWindowTokens < 10"}`, code: "model_unavailable", alone: "first"},
		{name: "media types", credential: `"input":{"mediaTypes":{"deny":["image/png"]}}`, code: AttachmentUnsupported, alone: "first"},
		{name: "media types of the organization", organization: `"input":{"mediaTypes":{"deny":["image/png"]}}`, code: AttachmentUnsupported, alone: "org", shared: "org"},
		{name: "a filter of the organization", organization: `"routing":{"filter":"deployment.contextWindowTokens < 10"}`, credential: `"routing":{"retries":1}`, code: "model_unavailable", alone: "org", shared: "org"},
	} {
		value := composeChain(t, places, test.organization, test.credential, "")
		for count, want := range map[int]string{1: test.alone, 2: test.shared} {
			ids := []string{"first", "second"}
			_, err := ResolveRequest(RequestInput{
				Body:   deploymentBody(`[{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}}]`, ""),
				Method: "POST", Path: "/v1/chat/completions", Policy: composeChain(t, places[:1], test.organization).Config, PolicyVersions: &billing.PolicyVersions{{ID: "org"}},
				AvailableCredentials: map[string][]int{"openai": []int{0, 1}[:count]},
				CredentialPolicy: func(_ schemas.ModelProvider, index int) (RequestPolicy, error) {
					return RequestPolicy{Config: value.Config, Versions: &billing.PolicyVersions{{ID: "org"}, {ID: ids[index]}, {ID: "key"}}}, nil
				},
			})
			public := PublicError(err)
			if got := strings.TrimSpace(public.RefusedBy.Policy.ID + " " + public.RefusedBy.Rule); public.Code != test.code || got != want {
				t.Errorf("%s with %d credentials: %+v, want %q", test.name, count, public, want)
			}
		}
	}
	value := composeChain(t, places, "", trial, "")
	for _, test := range []struct {
		name        string
		credentials []int
		// missing are the credentials whose encryption key the request lacks.
		missing []int
		want    string
	}{
		{name: "one credential", credentials: []int{0}, want: "first"},
		{name: "two credentials", credentials: []int{0, 1}},
		// The first credential finds the candidate that the second one then serves.
		{name: "the second serves alone", credentials: []int{0, 1}, missing: []int{0}, want: "second"},
	} {
		resolved, err := ResolveRequest(RequestInput{
			Body: deploymentBody(`"hello"`, ""), Method: "POST", Path: "/v1/chat/completions",
			Policy: policyConfig(1), Arrival: policy.Arrival{Client: policy.Client{Country: "US"}}, AvailableCredentials: map[string][]int{"openai": test.credentials},
			CredentialPolicy: func(_ schemas.ModelProvider, index int) (RequestPolicy, error) {
				return RequestPolicy{Config: value.Config, Versions: &billing.PolicyVersions{{ID: "org"}, {ID: []string{"first", "second"}[index]}, {ID: "key"}}}, nil
			},
			CheckRoots: func(pairs []PlannedPair, _ bool) error {
				if slices.ContainsFunc(pairs, func(pair PlannedPair) bool { return slices.Contains(test.missing, pair.Credential) }) {
					return &customerkey.MissingError{Labels: []string{"billing"}}
				}
				return nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		var want []billing.ReportOnlyRefusal
		if test.want != "" {
			want = []billing.ReportOnlyRefusal{{Scope: policy.CredentialScope, ID: test.want, Rule: "trial", Code: "country_denied"}}
		}
		if !slices.Equal(resolved.ReportOnlyRefusals(), want) {
			t.Errorf("%s: %+v, want %+v", test.name, resolved.ReportOnlyRefusals(), want)
		}
	}
}

// A request that sets what a policy withholds names the first policy that leaves it out. Where the
// policies above withhold it from the only policy that lists it, no single one does.
func TestADeniedRequestPolicyNamesWhoWithholdsIt(t *testing.T) {
	loadTestCatalog(t)
	places := []policy.ScopedSource{{Scope: policy.OrganizationScope, ID: "org"}, {Scope: policy.FolderScope, ID: "folder"}, {Scope: policy.KeyScope, ID: "key"}}
	requests := func(sections string) string { return `"delegation":{"requests":{"allow":[` + sections + `]}}` }
	const filter, sort, denied = `"routing.filter"`, `"routing.sort"`, "The policies of this API key do not let a request policy set "
	for name, test := range map[string]struct {
		settings [3]string
		message  string
		want     string
	}{
		"every list holds them":         {settings: [3]string{requests(filter + "," + sort), requests(filter + "," + sort + `,"input"`), ""}},
		"one list leaves one out":       {settings: [3]string{requests(filter + "," + sort), requests(sort), requests(filter)}, message: denied + "routing.filter and routing.sort.", want: "folder"},
		"two lists leave the same out":  {settings: [3]string{requests(sort), requests(filter + "," + sort), requests(sort)}, message: denied + "routing.filter.", want: "org"},
		"no list":                       {message: denied + "routing.filter and routing.sort."},
		"withheld from the only list":   {settings: [3]string{`"delegation":{"keys":{"deny":["routing.sort"]}}`, "", requests(filter + "," + sort)}, message: denied + "routing.sort."},
		"no list and no own credential": {message: "The policies of this API key do not allow request policies."},
	} {
		value := composeChain(t, places, test.settings[:]...)
		input := RequestInput{Body: deploymentBody(`"hello"`, `,"policy":{"routing":{"filter":"provider.id != 'chutes'","sort":[{"by":"provider.id"}]}}`), Method: "POST", Path: "/v1/chat/completions",
			CredentialPolicy: func(schemas.ModelProvider, int) (RequestPolicy, error) { return value, nil }}
		if name == "no list and no own credential" {
			input.Policy, input.PolicyVersions, input.CredentialPolicy = value.Config, value.Versions, nil
		}
		_, err := ResolveRequest(input)
		if public := PublicError(err); public.Message != test.message || err != nil && (public.Param != "policy" || public.StatusCode != 403) || public.RefusedBy.Policy.ID != test.want {
			t.Errorf("%s: %+v, want %q", name, public, test.want)
		}
	}
}

// A tier or a mode that the policies leave a model without names the policy that excludes it.
func TestAnUnavailableVariantNamesThePolicyThatExcludesIt(t *testing.T) {
	loadTestCatalog(t)
	places := []policy.ScopedSource{{Scope: policy.OrganizationScope, ID: "org"}, {Scope: policy.FolderScope, ID: "folder"}}
	allow := func(deployment string) string {
		return `"routing":{"nodes":{"allow":["deployment:` + deployment + `"]}}`
	}
	const model, tier, mode = `"model":"provider:openai gpt-5.6-sol"`, `,"service_tier":"flex"`, `,"reasoning":{"mode":"pro"}`
	for _, test := range []struct {
		name, organization, folder, fields string
		err                                APIError
		want                               string
	}{
		{"a tier that the model has nowhere", "", "", `"model":"provider:anthropic claude-opus-4-8"` + tier, onlyAtTier("standard"), ""},
		{"a tier that one policy excludes", "", allow("openai-gpt-5.6-sol"), model + tier, onlyAtTier("standard"), "folder"},
		{"a tier that both policies exclude", allow("openai-gpt-5.6-sol"), allow("openai-gpt-5.6-sol"), model + tier, onlyAtTier("standard"), "org"},
		{"a mode that one policy excludes", allow("openai-gpt-5.6-sol"), "", model + mode, onlyInMode(ModeStandard), "org"},
		{"a tier that the request leaves out", allow("openai-gpt-5.6-sol-flex"), "", model, onlyAtTier("flex"), "org"},
		{"a mode that the request leaves out", "", allow("openai-gpt-5.6-sol-pro"), model, onlyInMode(ModePro), "folder"},
	} {
		value := composeChain(t, places, test.organization, test.folder)
		_, err := ResolveRequest(RequestInput{Body: []byte(`{"input":"hello",` + test.fields + `}`), Method: "POST", Path: "/v1/responses", Policy: value.Config, PolicyVersions: value.Versions})
		if public := PublicError(err); public.Code != test.err.Code || public.Message != test.err.Message || public.RefusedBy.Policy.ID != test.want {
			t.Errorf("%s: %+v, want %q", test.name, public, test.want)
		}
	}
}

// What a request opens can pass the bounds of one policy, which the refusal names, and a plugin that
// refuses a request or its response later is found by its settings: each check of a service by the first
// policy that asks for it.
func TestOpenedSectionsNameTheirPolicies(t *testing.T) {
	loadTestCatalog(t)
	places := []policy.ScopedSource{{Scope: policy.OrganizationScope, ID: "org"}, {Scope: policy.FolderScope, ID: "folder"}, {Scope: policy.KeyScope, ID: "key"}}
	destinations := make([]string, exportconfig.MaxDestinations)
	for i := range destinations {
		destinations[i] = fmt.Sprintf(`{"url":"https://collector.example/%d"}`, i)
	}
	full := `"plugins":{"export":{"destinations":[` + strings.Join(destinations, ",") + `]}}`
	service := screeningconfig.Service{URL: "https://check.example/"}
	screens := `"plugins":{"screening":{"services":[{"url":"https://check.example/"}]}}`
	checksResponses := `"plugins":{"screening":{"services":[{"url":"https://check.example/","checks":["response"]}]}}`
	resolve := func(value RequestPolicy, opened *policy.Processing) (*ResolvedRequest, error) {
		return ResolveRequest(RequestInput{Body: deploymentBody(`"hello"`, ""), Method: "POST", Path: "/v1/chat/completions",
			CredentialPolicy: func(schemas.ModelProvider, int) (RequestPolicy, error) {
				value.LoadActiveProcessing = func(config *policy.Config) (*policy.ActiveProcessing, error) {
					// The organization's policy encrypts what the request opens.
					sealed := *config
					sealed.ActiveEncryptedSections = []policy.EncryptedSections{{}}
					active, err := sealed.WithOpened([]*policy.Processing{opened})
					return &policy.ActiveProcessing{Config: active}, err
				}
				return value, nil
			}})
	}
	ninth := &policy.Processing{Export: &exportconfig.Config{Destinations: []exportconfig.Destination{{URL: "https://sealed.example/"}}}}
	_, err := resolve(composeChain(t, places, full, "", ""), ninth)
	if want := (billing.RefusedBy{Policy: billing.PolicyName{Scope: policy.OrganizationScope, ID: "org"}}); PublicError(err).RefusedBy != want {
		t.Errorf("a ninth destination: %+v, want %+v", PublicError(err), want)
	}
	sealed := &policy.Processing{Screening: &screeningconfig.Config{Services: []screeningconfig.Service{{URL: "https://sealed.example/"}}}}
	resolved, err := resolve(composeChain(t, places, checksResponses, `"rules":{"checked":{`+screens+`}}`, screens), sealed)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		settings [64]byte
		want     billing.RefusedBy
	}{
		{service.Identity(screeningconfig.CheckRequest), billing.RefusedBy{Policy: billing.PolicyName{Scope: policy.FolderScope, ID: "folder"}, Rule: "checked"}},
		{service.Identity(screeningconfig.CheckResponse), billing.RefusedBy{Policy: billing.PolicyName{Scope: policy.OrganizationScope, ID: "org"}}},
		{sealed.Screening.Services[0].Identity(screeningconfig.CheckRequest), billing.RefusedBy{Policy: billing.PolicyName{Scope: policy.OrganizationScope, ID: "org"}}},
		{screeningconfig.Service{URL: "https://unknown.example/"}.Identity(screeningconfig.CheckRequest), billing.RefusedBy{}},
	} {
		if got := resolved.RefusedBy(test.settings); got != test.want {
			t.Errorf("refused by %+v, want %+v", got, test.want)
		}
	}
	if got := (*ResolvedRequest)(nil).RefusedBy(service.Identity(screeningconfig.CheckRequest)); got != (billing.RefusedBy{}) {
		t.Errorf("no request names %+v", got)
	}
	// The organization's text stands first, also where it opens after the others are known.
	resolved, err = resolve(composeChain(t, places, "", `"plugins":{"instructions":{"text":"Be brief."}}`, ""), &policy.Processing{Instructions: &policy.Instructions{Text: "Be careful."}})
	if err != nil || resolved.AddedInstructions() != "Be careful.\n\nBe brief." {
		t.Errorf("opened instructions: %q, %v", resolved.AddedInstructions(), err)
	}
}
