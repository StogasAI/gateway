package policy

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"

	"github.com/maximhq/bifrost/transports/stogas/plugins/redaction"
)

func TestCELCompilationBudgetSharesRepeatedExpressionsAndBoundsDistinctWork(t *testing.T) {
	conditions := make([]string, 250)
	for i := range conditions {
		conditions[i] = fmt.Sprintf(`model.id != "model-%d"`, i)
	}
	condition := strings.Join(conditions, " && ")
	makeSource := func(count, identity int, repeated bool) []byte {
		rules := make(map[string]any)
		for i := range count {
			when := condition
			if !repeated {
				when += fmt.Sprintf(` && provider.id != "blocked-%d-%d"`, identity, i)
			}
			rules[fmt.Sprintf("rule_%d", i)] = map[string]any{"when": when, "input": map[string]bool{"asciiOnly": true}}
		}
		raw, _ := json.Marshal(map[string]any{"rules": rules})
		return raw
	}
	shared, err := CompileSource(makeSource(30, 0, true))
	if err != nil {
		t.Fatal(err)
	}
	if shared.Rules[0].When != shared.Rules[29].When || shared.ExpressionBytes() != shared.Rules[0].When.bytes {
		t.Fatal("repeated expressions were rebuilt or their retained memory was counted repeatedly")
	}
	oversized := makeSource(8, 0, false)
	if _, err := CompileSource(oversized); err == nil || !strings.Contains(err.Error(), "CEL compilation limit") {
		t.Fatalf("source work limit was bypassed: %v", err)
	}
	if _, err := InspectSource(oversized); err == nil || !strings.Contains(err.Error(), "CEL compilation limit") {
		t.Fatalf("inspection did not enforce the source work limit: %v", err)
	}
	// The node limit bounds each policy. Policies near it combine, since a
	// chain has no total that another policy's edit could pass.
	inspector := NewInspector(nil, false)
	var sources []ScopedSource
	for i, scope := range []Scope{OrganizationScope, RoleScope, RoleScope, KeyScope} {
		raw := makeSource(3, i, false)
		source, err := CompileSource(raw)
		if err != nil {
			t.Fatal(err)
		}
		sources = append(sources, ScopedSource{Scope: scope, Value: source})
		if err := inspector.Add(InspectionSource{Scope: scope, ID: fmt.Sprint(i), Config: raw}); err != nil {
			t.Fatalf("source %d did not join the combined view: %v", i, err)
		}
	}
	if _, err := ComposeSources(sources); err != nil {
		t.Fatalf("policies within their own limits did not combine: %v", err)
	}
	if _, err := inspector.Finish(); err != nil {
		t.Fatalf("policies within their own limits have no combined view: %v", err)
	}
	// Reusing a sort program must not make a non-boolean condition valid.
	if _, err := CompileSource([]byte(`{"routing":{"sort":[{"by":"1","direction":"asc"}]},"rules":{"invalid":{"when":"1","input":{"asciiOnly":true}}}}`)); err == nil {
		t.Fatal("shared compilation bypassed the required condition type")
	}
}

func TestRuleFragmentsPreserveCanonicalIdentityAndStrictFields(t *testing.T) {
	// Includes alternate number spellings, HTML characters, Unicode property
	// names with different UTF-8/UTF-16 ordering, and a literal line separator.
	settings := `{"plugins":{"export":{"\ue000":1e+0,"\ud83d\ude00":-0},"redaction":{"literals":[{"values":["<>&\u2028é"]}]}},"routing":{"filter":"true"}}`
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(settings), &fields); err != nil {
		t.Fatal(err)
	}
	expectedRaw, _ := json.Marshal(fields)
	expected, err := jsoncanonicalizer.Transform(expectedRaw)
	if err != nil {
		t.Fatal(err)
	}
	// The identity excludes the document file's trailing newline.
	digest := sha512.Sum512(expected)
	expected = append(expected, '\n')
	parent, err := ParseSourceDocument([]byte(`{"rules":{"selected":` + settings + `}}`))
	if err != nil {
		t.Fatal(err)
	}
	fragment := parent.rules["selected"].source
	if !bytes.Equal(fragment.CanonicalJSON(), expected) || fragment.Digest() != hex.EncodeToString(digest[:]) {
		t.Fatal("rule fragment changed canonical bytes or identity")
	}
	for _, raw := range []string{
		`{"rules":{"selected":{"Input":{"asciiOnly":true}}}}`,
		`{"rules":{"selected":{"input":{"ASCIIOnly":true}}}}`,
		`{"rules":{"selected":{"input":{"asciiOnly":null}}}}`,
		`{"rules":{"selected":{"plugins":{"redaction":{"presets":null}}}}}`,
		`{"limits":{"lifetime":{"usd":null}}}`,
		`{"rules":{"selected":{"rules":{"nested":{"input":{"asciiOnly":true}}}}}}`,
		`{"rules":null}`,
		`{"rules":{}}`,
	} {
		if _, err := CompileSource([]byte(raw)); err == nil {
			t.Fatalf("accepted invalid fields: %s", raw)
		}
	}
}

type ruleValues map[string]Value

func (v ruleValues) PolicyValue(path string) (Value, bool) { value, ok := v[path]; return value, ok }
func (v ruleValues) PolicyContext() *Context               { return &Context{} }
func (v ruleValues) PolicyTokenPrice(meter string, _ int64) (Value, bool) {
	return v.PolicyValue("deployment.pricing." + meter + ".per_mill_tokens")
}

// budgetRuleValues are the facts of one candidate of a request, which names the model and the
// deployment that they come from.
type budgetRuleValues struct {
	ruleValues
	budget     *CELBudget
	deployment string
}

func (v budgetRuleValues) PolicyContext() *Context {
	return &Context{Budget: v.budget, Records: testRecords("model", "deployment"+v.deployment, "route", "account")}
}

func TestEachPolicyHasItsOwnExpressionBudget(t *testing.T) {
	raw := `{"rules":{"first":{"when":"true","input":{"asciiOnly":true}},"second":{"when":"!false","input":{"asciiOnly":true}},"always":{"input":{"asciiOnly":true}}}}`
	parent, child := ruleSource(t, raw), ruleSource(t, strings.Replace(raw, "first", "other", 1))
	config, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: parent}, {Scope: KeyScope, Value: child}})
	if err != nil {
		t.Fatal(err)
	}
	// The key's policy has one unit left for its two conditions. The
	// organization's own allowance does not help it.
	values := budgetRuleValues{budget: NewCELBudget()}
	values.budget.policy(child.work).candidate = MaxPolicyCELCost - 1
	_, err = config.Activate(values)
	if origin, scope, ok := config.WorkLimitOrigin(err); !errors.Is(err, ErrPolicyWorkLimit) || !ok || origin.Source != 1 || scope != KeyScope {
		t.Fatalf("the key policy's rules escaped its work limit or the error names another policy: %v %v %s", err, origin, scope)
	}
	// A policy that used its allowance up leaves the other's untouched.
	values.budget = NewCELBudget()
	values.budget.policy(parent.work).candidate = MaxPolicyCELCost - 2
	_, err = config.Activate(values)
	if organization, key := values.budget.policy(parent.work).candidate, values.budget.policy(child.work).candidate; err != nil || organization != MaxPolicyCELCost || key != 2 {
		t.Fatalf("the organization's policy cost %d and the key's %d: %v", organization, key, err)
	}
}

// Policies of equal content compile once, so a policy that is saved at two
// scopes of a chain is one source twice, with one allowance. Its filter and
// its conditions run once for a candidate, so it costs what it costs alone.
func TestAPolicySavedAtTwoScopesRunsItsExpressionsOnce(t *testing.T) {
	source := ruleSource(t, `{"routing":{"filter":"!('a' in request.clientTools) && provider.id != 'x'"},"rules":{
		"first":{"when":"!('b' in request.clientTools) && provider.id != 'x'","input":{"asciiOnly":true}},
		"second":{"when":"!('b' in request.clientTools) && provider.id != 'x'","plugins":{"redaction":{"presets":["email_address"]}}}}}`)
	config, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: source}, {Scope: RoleScope, ID: "a", Value: source}, {Scope: RoleScope, ID: "b", Value: source}})
	if err != nil {
		t.Fatal(err)
	}
	values := budgetRuleValues{budget: NewCELBudget(), ruleValues: ruleValues{
		"request.clientTools": {Type: "string_list", Strings: make([]string, 30_000)}, "provider.id": {Type: "string", String: "y"},
	}}
	if at, _, err := config.Routing.Query.FirstFailure(values); err != nil || at >= 0 || len(config.Routing.Query.Filters) != 3 {
		t.Fatalf("filter %d of %d: %v", at, len(config.Routing.Query.Filters), err)
	}
	active, err := config.Activate(values)
	if err != nil || active.Input == nil || !active.Input.ASCIIOnly || len(active.PluginSources) == 0 {
		t.Fatalf("active %+v: %v", active, err)
	}
	if spent := values.budget.policy(source.work).total; spent < 60_000 || spent > 61_000 {
		t.Fatalf("three copies of one policy spent %d", spent)
	}
}

// A key can use thousands of credentials with policies of their own, and each
// is another policy in the request. Together they stop at what one chain may
// cost, and the refusal names the policy that cost the most, when the chain
// that met the total holds it.
func TestPoliciesOfManyCredentialsShareTheRequestTotal(t *testing.T) {
	const each = MaxPolicyCELCost - 1
	organization := ruleSource(t, `{"rules":{"organization":{"when":"true","input":{"asciiOnly":true}}}}`)
	for _, dearest := range []Scope{OrganizationScope, CredentialScope} {
		budget := NewCELBudget()
		activate := func(credential int) (*Config, error) {
			source := ruleSource(t, fmt.Sprintf(`{"rules":{"rule_%d":{"when":"true","input":{"asciiOnly":true}}}}`, credential))
			config, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: organization}, {Scope: CredentialScope, Value: source}, {Scope: KeyScope, Value: ruleSource(t, `{}`)}})
			if err != nil {
				t.Fatal(err)
			}
			budget.policy(source.work).total, budget.total = each, budget.total+each
			_, err = config.Activate(budgetRuleValues{budget: budget})
			return config, err
		}
		if dearest == OrganizationScope {
			budget.policy(organization.work).total, budget.total = 2*each, 2*each
		}
		for credential := 0; budget.total+each+2 <= MaxRequestCELCost; credential++ {
			if _, err := activate(credential); err != nil {
				t.Fatalf("credential policy %d failed within its own allowance and the total: %v", credential, err)
			}
		}
		config, err := activate(MaxSources + 1)
		_, scope, named := config.WorkLimitOrigin(err)
		if !errors.Is(err, ErrPolicyWorkLimit) || named != (dearest == OrganizationScope) || named && scope != dearest {
			t.Fatalf("the request's total let another policy run or the error names the wrong one: %v %t %s", err, named, scope)
		}
	}
}

func ruleSource(t *testing.T, raw string) *Source {
	t.Helper()
	source, err := CompileSource([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func TestRulesDefaultsAndRequirementsAreOrderIndependent(t *testing.T) {
	org := ruleSource(t, `{"delegation":{"requests":true},"rules":{"baseline":{"mode":"default","input":{"asciiOnly":true},"plugins":{"redaction":{"presets":["email_address"]}},"routing":{"sort":[{"by":"provider.id","direction":"asc"}]}}}}`)
	role := ruleSource(t, `{"rules":{"chat":{"when":"request.interface == 'chat_completions'","input":{"asciiOnly":false},"plugins":{"redaction":{"presets":["credit_card_number"]}}}}}`)
	other := ruleSource(t, `{"routing":{"filter":"provider.id != 'blocked'"}}`)
	for _, sources := range [][]ScopedSource{
		{{Scope: OrganizationScope, Value: org}, {Scope: RoleScope, Value: role}, {Scope: RoleScope, Value: other}},
		{{Scope: OrganizationScope, Value: org}, {Scope: RoleScope, Value: other}, {Scope: RoleScope, Value: role}},
	} {
		combined, err := ComposeSources(sources)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"chat_completions", "responses"} {
			active, err := combined.Activate(ruleValues{"request.interface": {Type: "string", String: name}})
			if err != nil {
				t.Fatal(err)
			}
			if active.Input != nil && active.Input.ASCIIOnly != (name == "responses") {
				t.Fatalf("wrong input requirement for %s", name)
			}
			if name == "responses" && active.Input == nil {
				t.Fatal("default input requirement disappeared")
			}
			preset := "email_address"
			if name == "chat_completions" {
				preset = "credit_card_number"
			}
			if len(active.PluginSources) != 1 || active.PluginSources[0].Redaction.Presets[0] != preset || active.Routing.Query.OrderBy[0].By != "provider.id" {
				t.Fatalf("wrong settings for %s: %+v", name, active)
			}
			if len(active.Routing.Query.Filters) != 1 {
				t.Fatal("required filter was lost while replacing defaults")
			}
		}
		if org.Config.Input != nil || org.Config.Plugins != nil || role.Config.Input != nil {
			t.Fatal("activation mutated a cached source")
		}
	}
}

func TestRulesRequestOverridesOnlyDefaults(t *testing.T) {
	org := ruleSource(t, `{"delegation":{"requests":{"allow":["routing.sort"]}},"routing":{"filter":"provider.id == 'openai'"},"rules":{"default_sort":{"mode":"default","routing":{"sort":[{"by":"provider.id","direction":"asc"}]}}}}`)
	base, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: org}})
	if err != nil {
		t.Fatal(err)
	}
	request, err := CompileRequest([]byte(`{"routing":{"sort":[{"by":"deployment.id","direction":"desc"}]}}`), "org", nil)
	if err != nil {
		t.Fatal(err)
	}
	combined, err := ApplyRequest(base, request)
	if err != nil {
		t.Fatal(err)
	}
	active, err := combined.Activate(ruleValues{"provider.id": {Type: "string", String: "openai"}})
	if err != nil || active.Routing.Query.OrderBy[0].By != "deployment.id" || len(active.Routing.Query.Filters) != 1 {
		t.Fatalf("request composition failed: %+v, %v", active, err)
	}
	preferred, err := CompileRequest([]byte(`{"rules":{"d":{"mode":"default","routing":{"sort":[{"by":"model.id"}]}}}}`), "org", nil)
	if err != nil {
		t.Fatal(err)
	}
	if combined, err = ApplyRequest(base, preferred); err != nil || combined.Routing.Query.OrderBy[0].By != "model.id" {
		t.Fatalf("request default did not replace the saved default: %+v, %v", combined, err)
	}
	strict := ruleSource(t, `{"delegation":{"requests":{"allow":["routing.sort"]}},"routing":{"sort":[{"by":"provider.id"}]}}`)
	required, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: strict}})
	if err != nil {
		t.Fatal(err)
	}
	if combined, err = ApplyRequest(required, preferred); err != nil || combined.Routing.Query.OrderBy[0].By != "provider.id" {
		t.Fatalf("request default replaced a saved requirement: %+v, %v", combined, err)
	}
	denied, err := CompileRequest([]byte(`{"rules":{"nested":{"routing":{"filter":"true"}}}}`), "org", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyRequest(base, denied); !errors.Is(err, ErrRequestPolicyDenied) {
		t.Fatalf("nested rule bypassed section permission: %v", err)
	}
}

func TestTimeoutRulesComposeIndependentlyWithoutMutatingSavedPolicies(t *testing.T) {
	org := ruleSource(t, `{"delegation":{"requests":{"allow":["timeouts.outputIdleSeconds"]}},"timeouts":{"totalSeconds":900},"rules":{"baseline":{"mode":"default","timeouts":{"outputIdleSeconds":90}},"openai":{"when":"provider.id == 'openai'","timeouts":{"outputIdleSeconds":60}}}}`)
	key := ruleSource(t, `{"timeouts":{"totalSeconds":1200}}`)
	base, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: org}, {Scope: KeyScope, Value: key}})
	if err != nil {
		t.Fatal(err)
	}
	request, err := CompileRequest([]byte(`{"timeouts":{"outputIdleSeconds":180}}`), "org", nil)
	if err != nil {
		t.Fatal(err)
	}
	combined, err := ApplyRequest(base, request)
	if err != nil {
		t.Fatal(err)
	}
	for _, config := range []*Config{combined, base, combined} {
		for _, provider := range []string{"openai", "anthropic"} {
			active, err := config.Activate(ruleValues{"provider.id": {Type: "string", String: provider}})
			if err != nil {
				t.Fatal(err)
			}
			wantTotal, wantIdle := 900*time.Second, 180*time.Second
			if config == base {
				wantIdle = 90 * time.Second
			}
			if provider == "openai" {
				wantIdle = 60 * time.Second
			}
			if active.Timeouts.Total() != wantTotal || active.Timeouts.OutputIdle() != wantIdle {
				t.Fatalf("%s timeouts = %+v, want %s/%s", provider, active.Timeouts, wantTotal, wantIdle)
			}
		}
	}
	for _, raw := range []string{`{"timeouts":{"totalSeconds":300}}`, `{"rules":{"bypass":{"timeouts":{"totalSeconds":300}}}}`} {
		denied, err := CompileRequest([]byte(raw), "org", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ApplyRequest(base, denied); !errors.Is(err, ErrRequestPolicyDenied) {
			t.Fatalf("request bypassed timeout field delegation: %v", err)
		}
	}
}

// TestRulesOfAnotherDeploymentHoldForTheRequest activates rules and limits for a request that OpenAI serves and Azure
// reads too, as an advisor does. What guards the request and its content holds as if Azure served it. Where the
// request may go and how the model runs stay as they are on OpenAI alone, whose defaults no rule for Azure replaces.
func TestRulesOfAnotherDeploymentHoldForTheRequest(t *testing.T) {
	config, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: ruleSource(t, `{
		"rules": {
			"defaults": {"mode": "default", "output": {"maxTokens": 9000, "maxReasoningEffort": "high"}, "timeouts": {"outputIdleSeconds": 90}, "routing": {"retries": 2}, "plugins": {"promptCaching": "5m"}},
			"azure": {
				"when": "provider.id == 'azure'",
				"access": {"networks": {"allow": ["198.51.100.0/24"]}, "countries": {"deny": ["FR"]}},
				"input": {"asciiOnly": true, "mediaTypes": {"allow": ["image/png"]}},
				"output": {"maxTokens": 100, "maxReasoningEffort": "low"},
				"timeouts": {"outputIdleSeconds": 15},
				"routing": {"retries": 0, "filter": "provider.id == 'azure'", "nodes": {"allow": ["provider:azure"]}, "missingEncryptionKeys": "refuse"},
				"plugins": {"classification": ["language"], "instructions": {"text": "Answer in German."}, "promptCaching": "1h", "redaction": {"presets": ["email_address"]}, "textExtraction": {"pdf": "always"}}
			}
		},
		"limits": {
			"azure_spend": {"usd": "5", "when": "provider.id == 'azure'"},
			"openai_spend": {"usd": "7", "when": "provider.id == 'openai'"}
		}
	}`)}})
	if err != nil {
		t.Fatal(err)
	}
	at := func(provider string) Values { return ruleValues{"provider.id": {Type: "string", String: provider}} }
	activate := func(values Values, others ...Values) *Config {
		t.Helper()
		active, err := config.Activate(values, others...)
		if err != nil {
			t.Fatal(err)
		}
		return active
	}
	guards := func(config *Config) []any {
		redacts, _ := config.RedactionOrigin(redaction.PartsOf(redaction.PartUser))
		return []any{config.Access, config.Input, config.Instructions(), config.Classification(), config.TextExtraction(), config.Routing.MissingEncryptionKeys, redacts}
	}
	runs := func(config *Config) []any {
		routing := config.Routing
		routing.MissingEncryptionKeys = ""
		return []any{config.Output, config.Timeouts, routing, config.PromptCaching()}
	}
	alone, azure, both := activate(at("openai")), activate(at("azure")), activate(at("openai"), at("azure"))
	if !reflect.DeepEqual(guards(both), guards(azure)) || reflect.DeepEqual(guards(both), guards(alone)) {
		t.Errorf("%+v guards the request, want %+v", guards(both), guards(azure))
	}
	if !reflect.DeepEqual(runs(both), runs(alone)) || reflect.DeepEqual(runs(both), runs(azure)) {
		t.Errorf("the model runs under %+v, want %+v", runs(both), runs(alone))
	}
	if replaced := both.ReplacedDefaults(); len(replaced) > 0 {
		t.Errorf("the defaults of the serving deployment gave way: %+v", replaced)
	}
	names := func(limits []LimitMatch) (names []string) {
		for _, limit := range limits {
			names = append(names, limit.Name)
		}
		return names
	}
	if got, want := names(both.ActiveLimits), []string{"azure_spend", "openai_spend"}; !slices.Equal(got, want) || slices.Equal(names(alone.ActiveLimits), want) {
		t.Errorf("the limits %v count the request, want %v", got, want)
	}
	// A rule that matches the serving deployment too holds in full, and a fact that the other lacks decides nothing.
	if again := activate(at("azure"), at("azure")); !reflect.DeepEqual(guards(again), guards(azure)) || !reflect.DeepEqual(runs(again), runs(azure)) {
		t.Errorf("Azure beside itself: %+v", again)
	}
	unknown := (*UnknownConditionError)(nil)
	if _, err := config.Activate(at("openai"), ruleValues{}); !errors.As(err, &unknown) || unknown.Origin.Rule != "azure" {
		t.Errorf("another deployment without the fact: %v", err)
	}
}

func TestRulesExplicitEmptySettingsReplaceDefaultsWithoutWeakeningRequirements(t *testing.T) {
	settings := `"access":{"schedule":{"deny":[{"days":["mon"],"start":"09:00","end":"17:00","timeZone":"UTC"}]}},"input":{"asciiOnly":true,"mediaTypes":{"allow":["image/png"]}},"output":{"maxTokens":8192,"maxReasoningEffort":"low"},"plugins":{"classification":["language"],"instructions":{"text":"Answer in German."},"redaction":{"presets":["email_address"]},"promptCaching":"1h"},"routing":{"nodes":{"allow":["provider:openai"]},"filter":"provider.id == 'openai'","sort":[{"by":"provider.id","direction":"asc"}],"retries":1,"fallbacks":0}`
	org := ruleSource(t, `{"rules":{"baseline":{"mode":"default",`+settings+`}}}`)
	empty := ruleSource(t, `{"access":{"schedule":{"deny":[]}},"input":{"asciiOnly":false,"mediaTypes":{"deny":[]}},"output":{"maxTokens":10000000,"maxReasoningEffort":"max"},"plugins":{"classification":[],"instructions":{},"redaction":{},"promptCaching":"off"},"routing":{"nodes":{"deny":[]},"filter":"true","sort":[],"retries":3,"fallbacks":2}}`)
	required := ruleSource(t, `{`+settings+`}`)
	for _, withRequired := range []bool{false, true} {
		for _, reverse := range []bool{false, true} {
			// The folder's required sort is broader than the key's empty one.
			sources := []ScopedSource{{Scope: OrganizationScope, Value: org}, {Scope: KeyScope, Value: empty}}
			if withRequired {
				sources = append(sources, ScopedSource{Scope: FolderScope, Value: required})
				if reverse {
					sources[1], sources[2] = sources[2], sources[1]
				}
			}
			combined, err := ComposeSources(sources)
			if err != nil {
				t.Fatal(err)
			}
			active, err := combined.Activate(ruleValues{"provider.id": {Type: "string", String: "openai"}})
			if err != nil {
				t.Fatal(err)
			}
			// Orderings stack, so the default sort applies beside an empty one.
			if (active.Input != nil && active.Input.ASCIIOnly) != withRequired || (active.Access.schedule().periods() > 0) != withRequired || len(active.Routing.Query.OrderBy) != 1 {
				t.Fatalf("required=%v: wrong active restrictions: %+v", withRequired, active)
			}
			// The smallest required value applies; the default rule's never does.
			if want := map[bool][2]int{false: {3, 2}, true: {1, 0}}[withRequired]; active.Routing.Retries != want[0] || active.Routing.Fallbacks != want[1] {
				t.Fatalf("required=%v: retries=%d fallbacks=%d, want %v", withRequired, active.Routing.Retries, active.Routing.Fallbacks, want)
			}
			if active.Routing.Admits(anyNames, &Path{Selection: Selection{ProviderKind: "azure"}}) == withRequired {
				t.Fatal("wrong catalog restriction")
			}
			if (active.MediaTypes() != nil && len(active.MediaTypes().Allow) > 0) != withRequired || (active.PromptCaching() == PromptCaching1h) != withRequired {
				t.Fatalf("required=%v: media types %+v, prompt caching %s", withRequired, active.MediaTypes(), active.PromptCaching())
			}
			if want := map[bool]Output{false: {new(10_000_000), "max"}, true: {new(8192), "low"}}[withRequired]; *active.Output.MaxTokens != *want.MaxTokens || active.Output.MaxReasoningEffort != want.MaxReasoningEffort {
				t.Fatalf("required=%v: output %d tokens at %s", withRequired, *active.Output.MaxTokens, active.Output.MaxReasoningEffort)
			}
			if want := map[bool]string{true: "Answer in German."}[withRequired]; active.Instructions() != want {
				t.Fatalf("required=%v: instructions %q", withRequired, active.Instructions())
			}
			if (len(active.Classification()) > 0) != withRequired {
				t.Fatalf("required=%v: classifiers %q", withRequired, active.Classification())
			}
			hasPreset := false
			for _, plugins := range active.PluginSources {
				hasPreset = hasPreset || len(plugins.Redaction.Presets) > 0
			}
			if hasPreset != withRequired {
				t.Fatal("wrong redaction requirement")
			}
			failed, _, err := active.Routing.Query.FirstFailure(ruleValues{"provider.id": {Type: "string", String: "anthropic"}})
			if err != nil || (failed >= 0) != withRequired {
				t.Fatalf("filter requirement changed: failed=%d error=%v", failed, err)
			}
		}
	}
}

// Every ordering applies. Required criteria run from the broadest scope to
// the closest, then default criteria from the closest scope to the broadest,
// so each later criterion orders the ties of the ones before it.
func TestRoutingOrderingsStack(t *testing.T) {
	required := func(by string) string { return `{"routing":{"sort":[{"by":"` + by + `"}]}}` }
	preferred := func(by string) string {
		return `{"rules":{"d":{"mode":"default","routing":{"sort":[{"by":"` + by + `"}]}}}}`
	}
	both := func(want, prefer string) string {
		return `{"routing":{"sort":[{"by":"` + want + `"}]},"rules":{"d":{"mode":"default","routing":{"sort":[{"by":"` + prefer + `"}]}}}}`
	}
	scopes := []Scope{OrganizationScope, FolderScope, FolderScope, KeyScope}
	for _, test := range []struct {
		name     string
		sources  [4]string
		sortBy   []string
		origins  []Origin
		required int
	}{
		{"requirements broadest first", [4]string{required("provider.id"), required("model.id"), "", required("deployment.id")},
			[]string{"provider.id", "model.id", "deployment.id"}, []Origin{{Source: 0}, {Source: 1}, {Source: 2}}, 3},
		{"requirements then defaults closest first", [4]string{preferred("provider.id"), required("model.id"), preferred("route.id"), preferred("deployment.id")},
			[]string{"model.id", "deployment.id", "route.id", "provider.id"}, []Origin{{Source: 1}, {Source: 3, Rule: "d"}, {Source: 2, Rule: "d"}, {Source: 0, Rule: "d"}}, 1},
		{"defaults only", [4]string{preferred("provider.id"), "", preferred("route.id"), `{}`},
			[]string{"route.id", "provider.id"}, []Origin{{Source: 1, Rule: "d"}, {Source: 0, Rule: "d"}}, 0},
		{"one policy requires and prefers", [4]string{both("provider.id", "random()"), "", "", required("model.id")},
			[]string{"provider.id", "model.id", "random()"}, []Origin{{Source: 0}, {Source: 1}, {Source: 0, Rule: "d"}}, 2},
		{"an equal criterion is left out", [4]string{preferred("provider.id"), required("provider.id"), "", preferred("model.id")},
			[]string{"provider.id", "model.id"}, []Origin{{Source: 1}, {Source: 2, Rule: "d"}}, 1},
		{"an empty requirement adds nothing", [4]string{preferred("provider.id"), "", "", `{"routing":{"sort":[]}}`},
			[]string{"provider.id"}, []Origin{{Source: 0, Rule: "d"}}, 0},
		{"none", [4]string{`{}`, "", "", `{}`}, nil, nil, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			var sources []ScopedSource
			for i, raw := range test.sources {
				if raw != "" {
					sources = append(sources, ScopedSource{Scope: scopes[i], Value: ruleSource(t, raw)})
				}
			}
			combined, err := ComposeSources(sources)
			if err != nil {
				t.Fatal(err)
			}
			active, err := combined.Activate(ruleValues{})
			if err != nil {
				t.Fatal(err)
			}
			for _, config := range []*Config{combined, active} {
				var sortBy []string
				if config.Routing.Query != nil {
					for _, criterion := range config.Routing.Query.OrderBy {
						sortBy = append(sortBy, criterion.By)
					}
				}
				if !slices.Equal(sortBy, test.sortBy) || !slices.Equal(config.SortOrigins(), test.origins) || config.RequiredSorts() != test.required {
					t.Fatalf("sort %q from %v, %d required", sortBy, config.SortOrigins(), config.RequiredSorts())
				}
			}
		})
	}
	org := ruleSource(t, `{"routing":{"sort":[{"order":["deployment:deployment-b"]},{"by":"provider.id"}]}}`)
	key := ruleSource(t, `{"routing":{"sort":[{"order":["deployment:deployment-a"]}]}}`)
	combined, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: org}, {Scope: KeyScope, Value: key}})
	if err != nil {
		t.Fatal(err)
	}
	sorts := combined.Routing.Query.OrderBy
	if len(sorts) != 3 || !slices.Equal(sorts[0].Order.entries, []string{"deployment:deployment-b"}) || sorts[1].By != "provider.id" || !slices.Equal(sorts[2].Order.entries, []string{"deployment:deployment-a"}) {
		t.Fatalf("ordering mixed policies: %+v", sorts)
	}
}

// A key's folders rank by level, from the top level inward, and the role and member policies
// beside the chain take no rank.
func TestFourFoldersRankByLevel(t *testing.T) {
	required := func(by string) string { return `{"routing":{"sort":[{"by":"` + by + `"}]}}` }
	preferred := func(by string) string {
		return `{"rules":{"d":{"mode":"default","routing":{"sort":[{"by":"` + by + `"}]}}}}`
	}
	empty := ruleSource(t, `{}`)
	combined, err := ComposeSources([]ScopedSource{
		{Scope: OrganizationScope, Value: ruleSource(t, preferred("provider.id"))},
		{Scope: FolderScope, Value: ruleSource(t, `{"rules":{"d":{"mode":"default","routing":{"sort":[{"by":"route.id"}],"affinity":"none"}}}}`)},
		{Scope: FolderScope, Value: ruleSource(t, `{"routing":{"sort":[{"by":"model.id"}],"fallbackOrder":"credentials"}}`)},
		{Scope: FolderScope, Value: ruleSource(t, `{"rules":{"d":{"mode":"default","routing":{"sort":[{"by":"random()"}],"affinity":"conversation"}}}}`)},
		{Scope: FolderScope, Value: ruleSource(t, `{"routing":{"sort":[{"by":"deployment.id"}],"fallbackOrder":"deployments"}}`)},
		{Scope: RoleScope, Value: empty},
		{Scope: RoleScope, Value: empty},
		{Scope: MemberScope, Value: empty},
		{Scope: KeyScope, Value: ruleSource(t, required("provider.id"))},
	})
	if err != nil {
		t.Fatal(err)
	}
	var sortBy []string
	for _, criterion := range combined.Routing.Query.OrderBy {
		sortBy = append(sortBy, criterion.By)
	}
	// Requirements from the top level inward, then defaults from the innermost outward. The
	// organization's default equals the key's requirement, so it adds nothing.
	if want := []string{"model.id", "deployment.id", "provider.id", "random()", "route.id"}; !slices.Equal(sortBy, want) {
		t.Fatalf("sort %q, want %q", sortBy, want)
	}
	if want := []Origin{{Source: 2}, {Source: 4}, {Source: 8}, {Source: 3, Rule: "d"}, {Source: 1, Rule: "d"}}; !slices.Equal(combined.SortOrigins(), want) || combined.RequiredSorts() != 3 {
		t.Fatalf("origins %v, %d required", combined.SortOrigins(), combined.RequiredSorts())
	}
	if combined.Routing.Affinity != "conversation" {
		t.Fatalf("affinity %q, want the innermost default", combined.Routing.Affinity)
	}
	if origin, _ := combined.FallbackOrderOrigin(); combined.Routing.FallbackOrder != FallbackOrderCredentials || origin.Source != 2 {
		t.Fatalf("fallback order %q from %v, want the outermost folder that sets one", combined.Routing.FallbackOrder, origin)
	}
}

func TestRuleOrderingsAreUnconditionalDefaults(t *testing.T) {
	sort := `"sort":[{"by":"provider.id","direction":"asc"}]`
	for _, raw := range []string{
		`{"rules":{"r":{"routing":{` + sort + `}}}}`,
		`{"rules":{"r":{"mode":"required","routing":{"sort":[{"order":["deployment:deployment-a"]}]}}}}`,
		`{"rules":{"r":{"when":"request.interface == 'chat_completions'","mode":"default","routing":{` + sort + `}}}}`,
		`{"rules":{"r":{"when":"provider.id == 'openai'","mode":"default","routing":{"sort":[]}}}}`,
		`{"rules":{"r":{"when":"[1].exists(deployment, deployment == 1)","routing":{"sort":[{"by":"random()"}]}}}}`,
	} {
		if _, err := CompileSource([]byte(raw)); err == nil || !strings.Contains(err.Error(), "only with mode default and no when") {
			t.Fatalf("conditional or required rule ordering accepted: %s: %v", raw, err)
		}
	}
	// A policy may require one ordering and prefer another, but it prefers
	// at most one.
	if _, err := CompileSource([]byte(`{"routing":{` + sort + `},"rules":{"r":{"mode":"default","routing":{"sort":[{"order":["deployment:deployment-a"]}]}}}}`)); err != nil {
		t.Fatalf("required and default ordering rejected: %v", err)
	}
	raw := `{"rules":{"a":{"mode":"default","routing":{` + sort + `}},"b":{"mode":"default","routing":{"sort":[{"order":["deployment:deployment-a"]}]}}}}`
	if _, err := CompileSource([]byte(raw)); err == nil || !strings.Contains(err.Error(), "set routing.sort in one rule at most") {
		t.Fatalf("second default ordering accepted: %s: %v", raw, err)
	}
	source := ruleSource(t, `{"rules":{"r":{"mode":"default","routing":{"filter":"provider.id != 'x'","sort":[{"order":["deployment:deployment-a"]},{"by":"provider.id","direction":"asc"}]}}}}`)
	if source.defaultOrdering == nil || len(source.defaultOrdering.sorts) != 2 || source.Rules[0].Value.orders() || len(source.Rules[0].Value.Config.Routing.Query.Filters) != 1 {
		t.Fatalf("default ordering did not move to its policy: %+v", source)
	}
}

// routing.affinity is what random() and balanced credential lists draw from, so it combines like
// the ordering: the broadest policy that requires one decides, else the closest default.
func TestRoutingAffinityTakesTheBroadestRequirementElseTheClosestDefault(t *testing.T) {
	required := func(value string) string { return `{"routing":{"affinity":"` + value + `"}}` }
	preferred := func(value string) string {
		return `{"rules":{"spread":{"mode":"default","routing":{"affinity":"` + value + `"}}}}`
	}
	scopes := []Scope{OrganizationScope, FolderScope, KeyScope, RequestScope}
	for _, test := range []struct {
		name    string
		sources [4]string
		want    string
		origin  *Origin
	}{
		{"none set", [4]string{`{}`, "", `{}`, ""}, "", nil},
		{"the broadest requirement", [4]string{required("none"), "", required("conversation"), ""}, "none", &Origin{Source: 0}},
		{"a requirement over a closer default", [4]string{preferred("none"), "", required("conversation"), ""}, "conversation", &Origin{Source: 1}},
		{"the closest default", [4]string{preferred("none"), preferred("conversation"), `{}`, ""}, "conversation", &Origin{Source: 1, Rule: "spread"}},
		{"a request's requirement over saved defaults", [4]string{preferred("conversation"), "", preferred("conversation"), required("none")}, "none", &Origin{Source: 2}},
		{"a request's requirement under a saved one", [4]string{`{}`, required("conversation"), "", required("none")}, "conversation", &Origin{Source: 1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var sources []ScopedSource
			for i, raw := range test.sources {
				if raw != "" {
					sources = append(sources, ScopedSource{Scope: scopes[i], Value: ruleSource(t, raw)})
				}
			}
			combined, err := ComposeSources(sources)
			if err != nil {
				t.Fatal(err)
			}
			active, err := combined.Activate(ruleValues{})
			if err != nil {
				t.Fatal(err)
			}
			for _, config := range []*Config{combined, active} {
				if config.Routing.Affinity != test.want || (config.affinityOrigin == nil) != (test.origin == nil) || test.origin != nil && *config.affinityOrigin != *test.origin {
					t.Fatalf("affinity %q from %+v", config.Routing.Affinity, config.affinityOrigin)
				}
				if config.Routing.Conversation() != (test.want != AffinityNone) {
					t.Fatalf("affinity %q reads as conversation %t", test.want, config.Routing.Conversation())
				}
			}
		})
	}
	// A member has several roles and a credential policy applies only to its own candidates, so
	// neither has one place in the chain.
	for _, scope := range []Scope{RoleScope, MemberScope, CredentialScope} {
		for _, raw := range []string{required("none"), preferred("none")} {
			_, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: ruleSource(t, `{}`)}, {Scope: scope, Value: ruleSource(t, raw)}})
			if err == nil || !strings.Contains(err.Error(), "routing.affinity") {
				t.Fatalf("%s policy set routing.affinity: %s: %v", scope, raw, err)
			}
		}
	}
	for _, raw := range []string{
		`{"routing":{"affinity":"session"}}`,
		`{"routing":{"affinity":""}}`,
		`{"rules":{"r":{"routing":{"affinity":"none"}}}}`,
		`{"rules":{"r":{"mode":"default","when":"request.interface == 'chat_completions'","routing":{"affinity":"none"}}}}`,
		`{"rules":{"r":{"mode":"default","exclude":["key:01900000-0000-7000-8000-000000000001"],"routing":{"affinity":"none"}}}}`,
		`{"rules":{"a":{"mode":"default","routing":{"affinity":"none"}},"b":{"mode":"default","routing":{"affinity":"conversation"}}}}`,
	} {
		if _, err := CompileSource([]byte(raw)); err == nil || !strings.Contains(err.Error(), "routing.affinity") {
			t.Fatalf("invalid affinity accepted: %s: %v", raw, err)
		}
	}
	// A default rule's affinity moves to its policy, and the rule keeps its other settings.
	source := ruleSource(t, `{"rules":{"r":{"mode":"default","routing":{"affinity":"none","fallbacks":1}}}}`)
	if source.defaultAffinity == nil || source.defaultAffinity.value != AffinityNone || source.Rules[0].Value.setsAffinity() || source.Rules[0].Value.settings&permissionFallbacks == 0 {
		t.Fatalf("default affinity did not move to its policy: %+v", source)
	}
}

// A routing simulation names the policy, and the rule, behind each decision.
func TestOriginsLocateTheDecidingPolicyAndRule(t *testing.T) {
	org := ruleSource(t, `{"routing":{"nodes":{"allow":["provider:openai","provider:anthropic"]},"filter":"provider.id != 'blocked'","fallbacks":2},"rules":{"order":{"mode":"default","routing":{"sort":[{"by":"provider.id"}]}}}}`)
	folder := ruleSource(t, `{"access":{"schedule":{"deny":[{"days":["mon"],"start":"09:00","end":"17:00","timeZone":"UTC"}]}},"routing":{"nodes":{"deny":["deployment:openai-c"]},"fallbacks":1},"rules":{"loose":{"mode":"default","routing":{"filter":"provider.id == 'never'"}}}}`)
	key := ruleSource(t, `{"rules":{"chat":{"when":"request.interface == 'chat_completions'","access":{"schedule":{"deny":[{"days":["tue"],"start":"00:00","end":"23:59","timeZone":"UTC"}]}},"routing":{"nodes":{"allow":["deployment:openai-a"]},"filter":"deployment.id != 'openai-b'"}}}}`)
	base, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: org}, {Scope: FolderScope, Value: folder}, {Scope: KeyScope, Value: key}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = base.Activate(ruleValues{})
	var unknown *UnknownConditionError
	if !errors.As(err, &unknown) || !errors.Is(err, ErrUnknownCondition) || unknown.Origin != (Origin{Source: 2, Rule: "chat"}) || unknown.Condition != "request.interface == 'chat_completions'" {
		t.Fatalf("undecided condition = %#v", err)
	}
	active, err := base.Activate(ruleValues{"request.interface": {Type: "string", String: "chat_completions"}})
	if err != nil {
		t.Fatal(err)
	}
	located := func(origin Origin, found bool) string {
		return fmt.Sprintf("%d%s %v", origin.Source, origin.Rule, found)
	}
	lists := func(provider, deployment string) string {
		return located(active.NodesOrigin(anyNames, &Path{Selection: Selection{ProviderKind: provider, DeploymentKind: deployment}}))
	}
	monday, tuesday := time.Date(2026, 10, 12, 10, 0, 0, 0, time.UTC), time.Date(2026, 10, 13, 10, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name      string
		got, want string
	}{
		// The folder's default filter yields to the organization's required one.
		{"first filter", located(active.FilterOrigin(0)), "0 true"},
		{"rule filter", located(active.FilterOrigin(1)), "2chat true"},
		{"no filter", located(active.FilterOrigin(2)), "0 false"},
		{"policy deny", located(active.DenyOrigin(monday)), "1 true"},
		{"rule deny", located(active.DenyOrigin(tuesday)), "2chat true"},
		{"inactive rule deny", located(base.DenyOrigin(tuesday)), "0 false"},
		{"policy allow list", lists("chutes", "chutes-gpt"), "0 true"},
		{"policy deny list", lists("openai", "openai-c"), "1 true"},
		{"rule lists", lists("openai", "openai-b"), "2chat true"},
		{"admitted", lists("openai", "openai-a"), "0 false"},
		{"smallest fallbacks", located(active.FallbacksOrigin()), "1 true"},
	} {
		if test.got != test.want {
			t.Errorf("%s: origin %s, want %s", test.name, test.got, test.want)
		}
	}
	if len(active.Routing.Query.Filters) != 2 || active.Routing.Fallbacks != 1 {
		t.Fatalf("composition changed: %+v", active.Routing)
	}
	required, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: ruleSource(t, `{}`)}, {Scope: KeyScope, Value: ruleSource(t, `{"routing":{"sort":[{"order":["deployment:a"]}]}}`)}})
	if err != nil {
		t.Fatal(err)
	}
	if got := required.SortOrigins(); !slices.Equal(got, []Origin{{Source: 1}}) || required.RequiredSorts() != 1 {
		t.Fatalf("required order origins %v", got)
	}
	if got := active.SortOrigins(); !slices.Equal(got, []Origin{{Source: 0, Rule: "order"}}) || active.RequiredSorts() != 0 {
		t.Fatalf("default order origins %v", got)
	}
	if got := located(required.FallbacksOrigin()); got != "0 false" {
		t.Fatalf("default fallbacks origin %s", got)
	}
	query := active.Routing.Query
	for _, test := range []struct {
		values ruleValues
		index  int
		known  bool
	}{
		{ruleValues{"provider.id": {Type: "string", String: "openai"}, "deployment.id": {Type: "string", String: "openai-a"}}, -1, true},
		{ruleValues{"provider.id": {Type: "string", String: "blocked"}}, 0, true},
		{ruleValues{"provider.id": {Type: "string", String: "openai"}}, 1, false},
		{ruleValues{"provider.id": {Type: "string", String: "openai"}, "deployment.id": {Type: "string", String: "openai-b"}}, 1, true},
	} {
		index, known, err := query.FirstFailure(test.values)
		if err != nil || index != test.index || known != test.known {
			t.Fatalf("first failure for %v = %d known %v: %v", test.values, index, known, err)
		}
	}
}

// A routing simulation shows, for each deployment that a request tries, which settings of the
// matched default rules a requirement or a nearer default replaces there, and which one does.
func TestReplacedDefaultsNameTheRequirementOnEachDeployment(t *testing.T) {
	fixture, _ := loadWebcryptoFixture(t)
	envelope, err := json.Marshal(fixture.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	org := ruleSource(t, `{"plugins":{"textExtraction":{"text":"always"}},"rules":{`+
		`"base":{"mode":"default","input":{"asciiOnly":true},"plugins":{"textExtraction":{"text":"off"},"redaction":{"presets":["email_address"]}},"routing":{"retries":2,"sort":[{"by":"provider.id"}]}},`+
		`"strict_openai":{"when":"provider.id == 'openai'","plugins":{"redaction":{"presets":["credit_card_number"]}}}}}`)
	folder := ruleSource(t, `{"rules":{`+
		`"openai_too":{"when":"provider.id == 'openai'","plugins":{"redaction":{"presets":["phone_number"]}}},`+
		`"private":{"mode":"default","when":"provider.id != 'openai'","plugins":{"redaction":{"encrypted":`+string(envelope)+`}}},`+
		`"never":{"mode":"default","when":"provider.id == 'none'","timeouts":{"outputIdleSeconds":5}}}}`)
	key := ruleSource(t, `{"routing":{"retries":0,"sort":[{"by":"provider.id","direction":"desc"}]},"rules":{`+
		`"chutes_redaction":{"when":"provider.id == 'chutes'","plugins":{"redaction":{}}}}}`)
	combined, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: org}, {Scope: FolderScope, Value: folder}, {Scope: KeyScope, Value: key}})
	if err != nil {
		t.Fatal(err)
	}
	// Before activation no rule has matched, so nothing is replaced yet.
	if got := combined.ReplacedDefaults(); got != nil {
		t.Fatalf("replaced before activation: %+v", got)
	}
	textExtraction := ReplacedDefault{Setting: "plugins.textExtraction.text", Default: Origin{Source: 0, Rule: "base"}, By: Origin{Source: 0}}
	retries := ReplacedDefault{Setting: "routing.retries", Default: Origin{Source: 0, Rule: "base"}, By: Origin{Source: 2}}
	for provider, want := range map[string][]ReplacedDefault{
		// Two required rules replace the default redaction; the first in the chain is named. The
		// unmatched default sets nothing, and orderings and input, which no requirement sets, stay.
		"openai": {
			{Setting: "plugins.redaction", Default: Origin{Source: 0, Rule: "base"}, By: Origin{Source: 0, Rule: "strict_openai"}, Others: 1},
			textExtraction, retries,
		},
		// No requirement sets redaction, so the folder's encrypted default replaces the organization's.
		"anthropic": {
			{Setting: "plugins.redaction", Default: Origin{Source: 0, Rule: "base"}, By: Origin{Source: 1, Rule: "private"}},
			textExtraction, retries,
		},
		// An empty redaction replaces each default redaction, encrypted or not.
		"chutes": {
			{Setting: "plugins.redaction", Default: Origin{Source: 0, Rule: "base"}, By: Origin{Source: 2, Rule: "chutes_redaction"}},
			textExtraction, retries,
			{Setting: "plugins.redaction", Default: Origin{Source: 1, Rule: "private"}, By: Origin{Source: 2, Rule: "chutes_redaction"}},
		},
	} {
		active, err := combined.Activate(ruleValues{"provider.id": {Type: "string", String: provider}})
		if err != nil {
			t.Fatal(err)
		}
		if got := active.ReplacedDefaults(); !slices.Equal(got, want) {
			t.Errorf("%s: replaced %+v, want %+v", provider, got, want)
		}
		// What the list names is what composition dropped.
		replaced := slices.ContainsFunc(active.ReplacedDefaults(), func(r ReplacedDefault) bool { return r.Default.Rule == "private" })
		if opaque := len(active.ActiveEncryptedPlugins) > 0; provider != "openai" && opaque == replaced {
			t.Errorf("%s: encrypted default applies %v, listed as replaced %v", provider, opaque, replaced)
		}
	}
}

// Each kind of setting that a default can lose to a requirement has one name, so a new kind
// cannot go unlisted.
func TestEveryReplaceableKindHasOneName(t *testing.T) {
	var kinds Permission
	var names []string
	for _, setting := range replaceableSettings {
		if kinds&setting.kind != 0 {
			t.Fatalf("%s repeats a kind", setting.name)
		}
		kinds |= setting.kind
		names = append(names, setting.name)
	}
	if want := requestPermissions &^ permissionSort &^ permissionAffinity &^ permissionEncryptedPlugins; kinds != want {
		t.Fatalf("named kinds %b, want %b", kinds, want)
	}
	if want := []string{
		"access.authentication", "access.countries", "access.keyExchanges", "access.networks", "access.schedule", "access.transports",
		"access.workloadIssuers", "input.asciiOnly", "input.mediaTypes", "output.maxReasoningEffort", "output.maxTokens",
		"plugins.classification", "plugins.export", "plugins.instructions", "plugins.pacing", "plugins.promptCaching", "plugins.redaction", "plugins.screening", "plugins.textExtraction.office",
		"plugins.textExtraction.pdf", "plugins.textExtraction.text", "routing.fallbackOrder", "routing.fallbacks",
		"routing.filter", "routing.missingEncryptionKeys", "routing.nodes", "routing.retries",
		"timeouts.outputIdleSeconds", "timeouts.totalSeconds",
	}; !slices.Equal(names, want) {
		t.Fatalf("names %q", names)
	}
}

func TestFallbacksAndTotalTimeoutCannotDependOnTheCandidate(t *testing.T) {
	for _, raw := range []string{
		`{"rules":{"r":{"when":"provider.id == 'chutes'","routing":{"fallbacks":0}}}}`,
		`{"rules":{"r":{"when":"request.interface == 'chat_completions' && author.id == 'openai'","routing":{"fallbacks":1}}}}`,
		`{"rules":{"r":{"when":"blendedPrice(3, 1) < decimal('5')","routing":{"fallbacks":1}}}}`,
		`{"rules":{"r":{"when":"'claude-opus' in model.groupIds","timeouts":{"totalSeconds":60}}}}`,
		`{"rules":{"r":{"when":"credential.kind == 'managed'","routing":{"fallbacks":0}}}}`,
		`{"rules":{"r":{"when":"provider.id == 'azure'","routing":{"fallbackOrder":"credentials"}}}}`,
		`{"rules":{"r":{"when":"request.store","routing":{"fallbacks":0}}}}`,
		`{"rules":{"r":{"when":"'seed' in request.droppedParams","routing":{"fallbacks":0}}}}`,
		`{"rules":{"r":{"when":"request.maxOutputTokens > 8192","timeouts":{"totalSeconds":600}}}}`,
		`{"rules":{"r":{"when":"request.reasoningEffort == 'max' && 'tools' in request.params","plugins":{"pacing":{"intervalMilliseconds":100}}}}}`,
	} {
		if _, err := CompileSource([]byte(raw)); err == nil || !strings.Contains(err.Error(), "its condition reads what differs by deployment: author, model, deployment, route, provider or credential fields, or "+
			"request.droppedParams, request.maxOutputTokens, request.reasoningEffort or request.store") {
			t.Fatalf("candidate-dependent fallbacks or total timeout accepted: %s: %v", raw, err)
		}
	}
	if _, err := ComposeSources([]ScopedSource{{Scope: CredentialScope, Value: ruleSource(t, `{"routing":{"fallbacks":1}}`)}}); err == nil {
		t.Fatal("a credential policy set routing.fallbacks")
	}
	if _, err := ComposeSources([]ScopedSource{{Scope: CredentialScope, Value: ruleSource(t, `{"routing":{"fallbackOrder":"deployments"}}`)}}); err == nil {
		t.Fatal("a credential policy set routing.fallbackOrder")
	}
	for _, raw := range []string{
		`{"rules":{"r":{"when":"request.interface == 'chat_completions'","routing":{"fallbacks":0},"timeouts":{"totalSeconds":60}}}}`,
		`{"rules":{"r":{"when":"'tools' in request.params","routing":{"fallbacks":0},"timeouts":{"totalSeconds":60}}}}`,
		`{"rules":{"r":{"when":"request.maxOutputTokens > 8192","timeouts":{"outputIdleSeconds":60}}}}`,
		`{"rules":{"r":{"when":"provider.id == 'openai'","routing":{"filter":"deployment.id != 'x'","nodes":{"allow":["provider:openai"]},"retries":2},"timeouts":{"outputIdleSeconds":60}}}}`,
	} {
		if _, err := CompileSource([]byte(raw)); err != nil {
			t.Fatalf("stable setting rejected: %s: %v", raw, err)
		}
	}
}

// Orderings come from one chain: organization, folders, key and request.
// A credential policy applies to only some candidates, and role and member
// policies apply beside the chain.
func TestOnlyTheOrderingChainSetsOrderings(t *testing.T) {
	org := ruleSource(t, `{}`)
	for _, raw := range []string{
		`{"routing":{"sort":[{"by":"provider.id","direction":"asc"}]}}`,
		`{"routing":{"sort":[]}}`,
		`{"routing":{"sort":[{"order":["deployment:deployment-a"]}]}}`,
		`{"rules":{"r":{"mode":"default","routing":{"sort":[{"by":"random()"}]}}}}`,
		`{"routing":{"affinity":"none"}}`,
		// Two roles of one member have no order, so neither could decide between two orders.
		`{"routing":{"fallbackOrder":"credentials"}}`,
		// A rule's settings join a request only when it matches, so saving checks them too.
		`{"rules":{"r":{"when":"request.interface == 'responses'","routing":{"fallbackOrder":"credentials"}}}}`,
		`{"rules":{"r":{"routing":{"fallbackOrder":"deployments"}}}}`,
	} {
		for _, scope := range []Scope{CredentialScope, RoleScope, MemberScope} {
			if _, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: org}, {Scope: scope, Value: ruleSource(t, raw)}}); err == nil || !strings.Contains(err.Error(), string(scope)+" policies cannot") {
				t.Fatalf("%s ordering accepted: %s: %v", scope, raw, err)
			}
		}
		for _, scope := range []Scope{FolderScope, KeyScope} {
			if _, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: org}, {Scope: scope, Value: ruleSource(t, raw)}}); err != nil {
				t.Fatalf("%s ordering rejected: %s: %v", scope, raw, err)
			}
		}
	}
	for _, raw := range []string{
		`{"routing":{"fallbacks":1}}`,
		`{"timeouts":{"totalSeconds":60}}`,
		`{"rules":{"r":{"when":"request.interface == 'chat_completions'","timeouts":{"totalSeconds":60}}}}`,
	} {
		if _, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: org}, {Scope: CredentialScope, Value: ruleSource(t, raw)}}); err == nil || !strings.Contains(err.Error(), "credential policies cannot") {
			t.Fatalf("credential request-wide setting accepted: %s: %v", raw, err)
		}
	}
	allowed := ruleSource(t, `{"routing":{"filter":"provider.id == 'openai'","retries":2},"timeouts":{"outputIdleSeconds":60},"rules":{"r":{"when":"provider.id == 'openai'","routing":{"nodes":{"allow":["provider:openai"]}}}}}`)
	if _, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: org}, {Scope: CredentialScope, Value: allowed}}); err != nil {
		t.Fatalf("credential restriction rejected: %v", err)
	}
}

func TestRuleConditionsAreTypedAndNeverTreatUnknownAsFalse(t *testing.T) {
	for _, condition := range []string{"request.estimatedInputTokens > 2", "estimated_cost('base') > decimal('1')", "provider.id"} {
		_, err := CompileSource([]byte(`{"rules":{"restricted":{"when":` + quoted(condition) + `,"input":{"asciiOnly":true}}}}`))
		if err == nil {
			t.Fatalf("invalid condition accepted: %s", condition)
		}
	}
	source := ruleSource(t, `{"rules":{"restricted":{"when":"deployment.weightPrecision == 'fp8'","input":{"asciiOnly":true}}}}`)
	config, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: source}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := config.Activate(ruleValues{}); !errors.Is(err, ErrUnknownCondition) {
		t.Fatalf("unknown condition silently omitted a restriction: %v", err)
	}
}

func TestRuleShapeRejectsNestedAuthorityAndLimits(t *testing.T) {
	for _, body := range []string{
		`{"limits":{"total":{"tokens":1}}}`, `{"input":{"asciiOnly":true},"limits":{"total":{"tokens":1}}}`,
		`{"when":"true"}`, `{"mode":null,"input":{"asciiOnly":true}}`,
		`{"delegation":{"requests":true}}`, `{"rules":{"again":{"input":{"asciiOnly":true}}}}`,
		`{"version":1,"input":{"asciiOnly":true}}`,
	} {
		if _, err := CompileSource([]byte(`{"rules":{"test":` + body + `}}`)); err == nil {
			t.Fatalf("invalid rule accepted: %s", body)
		}
	}
}

func TestRuleNamesExcludeTheNameEveryJavaScriptObjectInherits(t *testing.T) {
	rule := func(name string) []byte {
		return []byte(`{"rules":{"` + name + `":{"input":{"asciiOnly":true}}}}`)
	}
	for _, name := range []string{"constructor", "Upper", "9lives", "has space", strings.Repeat("a", 49)} {
		if _, err := CompileSource(rule(name)); err == nil {
			t.Fatalf("rule name %q accepted", name)
		}
	}
	for _, name := range []string{"prototype", "constructors", "a", strings.Repeat("a", 48), "to-string_2"} {
		if _, err := CompileSource(rule(name)); err != nil {
			t.Fatalf("rule name %q refused: %v", name, err)
		}
	}
}

// A report-only rule holds only settings that refuse a request by themselves, and its settings never
// join the request's, whatever its condition.
func TestReportOnlyRulesHoldOnlyRefusalsAndChangeNoSettings(t *testing.T) {
	for _, body := range []string{
		`{"access":{"transports":{"allow":["e2ee"]}}}`,
		`{"when":"provider.id == 'azure'","access":{"countries":{"deny":["US"]},"schedule":{"deny":[{"days":["mon"],"start":"00:00","end":"24:00","timeZone":"UTC"}]}}}`,
		`{"routing":{"filter":"provider.id == 'azure'","nodes":{"allow":["gpt-5.6-sol"],"deny":["provider:openai"]}}}`,
	} {
		source, err := CompileSource([]byte(`{"rules":{"trial":{"mode":"report_only",` + body[1:] + `}}`))
		if err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		config, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, ID: "org", Value: source}})
		if err != nil {
			t.Fatal(err)
		}
		active, err := config.Activate(testValues{})
		if err != nil {
			t.Fatal(err)
		}
		if active.Access != nil || active.Routing.Query != nil || active.Routing.Nodes != nil {
			t.Fatalf("%s: a report-only rule changed the settings: %+v", body, active)
		}
		if len(active.ReportOnlyRules) != 1 || active.ReportOnlyRules[0].Origin != (Origin{Rule: "trial"}) {
			t.Fatalf("%s: report-only rules %+v", body, active.ReportOnlyRules)
		}
	}
	for _, body := range []string{
		`{"input":{"asciiOnly":true}}`, `{"timeouts":{"totalSeconds":30}}`,
		`{"plugins":{"promptCaching":"5m"}}`, `{"routing":{"retries":1}}`, `{"routing":{"fallbacks":1}}`,
		`{"output":{"maxTokens":8192}}`, `{"plugins":{"instructions":{"text":"Answer in German."}}}`,
		`{"access":{"transports":{"allow":["e2ee"]}},"routing":{"fallbacks":0}}`,
	} {
		_, err := CompileSource([]byte(`{"rules":{"trial":{"mode":"report_only",` + body[1:] + `}}`))
		if err == nil || !strings.Contains(err.Error(), "mode report") {
			t.Fatalf("%s: %v", body, err)
		}
	}
}

func quoted(value string) string { return `"` + strings.ReplaceAll(value, `"`, `\"`) + `"` }

const (
	excludedFolder = "018f6f3d-0000-7000-8000-00000000000f"
	excludedChild  = "018f6f3d-0000-7000-8000-000000000001"
	excludedMember = "018f6f3d-0000-7000-8000-000000000002"
	excludedKey    = "018f6f3d-0000-7000-8000-000000000003"
	otherKey       = "018f6f3d-0000-7000-8000-000000000004"
)

func TestRulesSkipTheKeysThatTheyExclude(t *testing.T) {
	org := ruleSource(t, `{"limits":{"daily":{"requests":5,"exclude":["key:`+excludedKey+`","folder:`+excludedChild+`"]},"total":{"requests":9}},"rules":{
		"ascii":{"exclude":["key:`+excludedKey+`","folder:`+excludedChild+`"],"input":{"asciiOnly":true}},
		"members":{"exclude":["member:`+excludedMember+`"],"when":"request.interface == 'chat_completions'","timeouts":{"outputIdleSeconds":30}},
		"always":{"routing":{"retries":0}}}}`)
	folder := ruleSource(t, `{"rules":{"fallback":{"mode":"default","input":{"asciiOnly":false}},"folder":{"exclude":["key:`+excludedKey+`","folder:`+excludedChild+`","member:`+excludedMember+`"],"routing":{"fallbacks":0}}}}`)
	key := ruleSource(t, `{}`)
	chain := func(child, member, id string) []ScopedSource {
		return []ScopedSource{{Scope: OrganizationScope, ID: "org", Value: org}, {Scope: FolderScope, ID: excludedFolder, Value: folder},
			{Scope: FolderScope, ID: child, Value: key}, {Scope: MemberScope, ID: member, Value: key}, {Scope: KeyScope, ID: id, Value: key}}
	}
	values := ruleValues{"request.interface": {Type: "string", String: "chat_completions"}}
	for _, test := range []struct {
		name           string
		sources        []ScopedSource
		ascii          bool
		idle, limits   int
		fallbacks      int
		skippedInChain int
	}{
		{"no listed resource", chain(otherKey, otherKey, otherKey), true, 30, 1, 0, 0},
		{"listed key", chain(otherKey, otherKey, excludedKey), false, 30, 0, DefaultFallbacks, 3},
		{"listed nested folder", chain(excludedChild, otherKey, otherKey), false, 30, 0, DefaultFallbacks, 3},
		{"listed member", chain(otherKey, excludedMember, otherKey), true, 0, 1, DefaultFallbacks, 2},
		// An ID matches only the kind that lists it.
		{"key ID as a member", chain(otherKey, excludedKey, otherKey), true, 30, 1, 0, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			composed, err := ComposeSources(test.sources)
			if err != nil {
				t.Fatal(err)
			}
			active, err := composed.Activate(values)
			if err != nil {
				t.Fatal(err)
			}
			idle := 0
			if active.Timeouts != nil && active.Timeouts.OutputIdleSeconds != nil {
				idle = *active.Timeouts.OutputIdleSeconds
			}
			// A skipped requirement leaves the folder's default in place, and its limit counts nothing.
			if ascii := active.Input != nil && active.Input.ASCIIOnly; ascii != test.ascii || idle != test.idle || len(active.ActiveLimits) != test.limits ||
				active.Routing.Fallbacks != test.fallbacks || active.Routing.Retries != 0 {
				t.Fatalf("ascii=%v idle=%d limits=%v fallbacks=%d retries=%d", ascii, idle, active.ActiveLimits, active.Routing.Fallbacks, active.Routing.Retries)
			}
			skipped := 0
			for i, entry := range composed.sources {
				skipped += len(test.sources[i].Value.Rules) - len(entry.Value.Rules) + len(test.sources[i].Value.Limits) - len(entry.Value.Limits)
			}
			if skipped != test.skippedInChain || (skipped > 0) != (composed.copiedBytes > 0) {
				t.Fatalf("skipped=%d copied=%d", skipped, composed.copiedBytes)
			}
			if len(org.Rules) != 3 || len(org.Limits) != 1 || len(folder.Rules) != 2 {
				t.Fatal("composition changed a shared source")
			}
			// Keys share composed settings by this name, so it separates the chains that skip rules.
			if same := ChainDigest(test.sources) == ChainDigest(chain(otherKey, otherKey, otherKey)); same != (skipped == 0) {
				t.Fatalf("chain digest equal=%v with %d skipped rules and limits", same, skipped)
			}
			// A request policy keeps the saved chain's skipped rules out.
			request, err := CompileRequest([]byte(`{"routing":{"retries":0}}`), "org", nil)
			if err != nil {
				t.Fatal(err)
			}
			composed.RequestPermission = RequestPermission(requestPermissions)
			applied, err := ApplyRequest(composed, request)
			if err != nil {
				t.Fatal(err)
			}
			if active, err = applied.Activate(values); err != nil || (active.Input != nil && active.Input.ASCIIOnly) != test.ascii {
				t.Fatalf("request policy changed the skipped rules: %v", err)
			}
		})
	}
	// Chains that name no resources skip nothing and keep the digest of their content alone.
	bare := []ScopedSource{{Scope: OrganizationScope, Value: org}, {Scope: KeyScope, Value: key}}
	raw, _ := json.Marshal([][]string{{"organization", org.Digest}, {"key", key.Digest}})
	sum := sha512.Sum512(raw)
	if composed, err := ComposeSources(bare); err != nil || len(composed.sources[0].Value.Rules) != 3 || ChainDigest(bare) != hex.EncodeToString(sum[:]) {
		t.Fatalf("a chain without resource IDs skipped a rule or changed its digest: %v", err)
	}
}

func TestIncludeAndExcludeNameOnlyResourcesUnderTheirPolicy(t *testing.T) {
	for _, field := range []string{"include", "exclude"} {
		t.Run(field, func(t *testing.T) { testListsNameOnlyResourcesUnderTheirPolicy(t, field) })
	}
	// A resource cannot be both a target and an exception.
	both := `{"rules":{"r":{"include":["key:` + excludedKey + `"],"exclude":["key:` + otherKey + `","key:` + excludedKey + `"],"input":{"asciiOnly":true}}}}`
	if _, err := CompileSource([]byte(both)); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("a rule listed one key in both lists: %v", err)
	}
	// An ID of one kind in each list is two resources.
	if _, err := CompileSource([]byte(`{"rules":{"r":{"include":["key:` + excludedKey + `"],"exclude":["member:` + excludedKey + `"],"input":{"asciiOnly":true}}}}`)); err != nil {
		t.Fatalf("a key and a member with one ID: %v", err)
	}
}

func testListsNameOnlyResourcesUnderTheirPolicy(t *testing.T, field string) {
	rule := func(exclude string) string {
		return `{"rules":{"r":{"` + field + `":` + exclude + `,"input":{"asciiOnly":true}}}}`
	}
	for _, exclude := range []string{
		`{}`, `[]`, `null`, `"key:` + excludedKey + `"`, `[null]`, `[7]`, `{"keys":["` + excludedKey + `"]}`,
		`["` + excludedKey + `"]`, `["key"]`, `["key:"]`, `["key:every"]`, `["keys:` + excludedKey + `"]`, `["Key:` + excludedKey + `"]`, `["key: ` + excludedKey + `"]`,
		`["credential:` + excludedKey + `"]`, `["organization:` + excludedKey + `"]`, `["request:` + excludedKey + `"]`, `["member:service"]`,
		`["key:` + strings.ToUpper(excludedKey) + `"]`, `["key:` + excludedKey + `","key:` + excludedKey + `"]`,
	} {
		if _, err := CompileSource([]byte(rule(exclude))); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("exclude %s compiled: %v", exclude, err)
		}
	}
	// Every default ordering of a chain applies, so none can leave a key out, and the affinity
	// is set where the ordering is.
	for _, settings := range []string{`"routing":{"sort":[{"by":"provider.id"}]}`, `"routing":{"affinity":"none"}`} {
		if _, err := CompileSource([]byte(`{"rules":{"r":{"mode":"default","` + field + `":["key:` + excludedKey + `"],` + settings + `}}}`)); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("a default ordering took %s: %v", field, err)
		}
	}
	// The last scope is a folder that three folders hold, which excludes as every folder does.
	const deepFolder Scope = "folder at level 4"
	above := []Scope{OrganizationScope, FolderScope, deepFolder}
	empty := ruleSource(t, `{}`)
	for _, scope := range []Scope{OrganizationScope, FolderScope, deepFolder, RoleScope, MemberScope, CredentialScope, KeyScope} {
		for _, name := range []string{"folder:" + excludedKey, "role:" + excludedKey, "member:" + excludedKey, "key:" + excludedKey, "key:member", "key:service"} {
			if strings.HasPrefix(name, "role:") && field != "include" {
				// Only include lists roles, which the compiler refuses before any scope is known.
				if _, err := CompileSource([]byte(rule(`["` + name + `"]`))); !errors.Is(err, ErrInvalidConfig) {
					t.Errorf("%s listed a role: %v", field, err)
				}
				continue
			}
			source := ruleSource(t, rule(`["`+name+`"]`))
			sources := []ScopedSource{{Scope: OrganizationScope, Value: empty}, {Scope: scope, Value: source}, {Scope: KeyScope, Value: empty}}
			if scope == deepFolder {
				sources = []ScopedSource{{Scope: OrganizationScope, Value: empty}, {Scope: FolderScope, Value: empty}, {Scope: FolderScope, Value: empty}, {Scope: FolderScope, Value: empty}, {Scope: FolderScope, Value: source}, {Scope: KeyScope, Value: empty}}
			}
			if scope == OrganizationScope || scope == KeyScope {
				sources = []ScopedSource{{Scope: OrganizationScope, Value: empty}, {Scope: KeyScope, Value: empty}}
				sources[map[Scope]int{OrganizationScope: 0, KeyScope: 1}[scope]].Value = source
			}
			_, err := ComposeSources(sources)
			if allowed := slices.Contains(above, scope); allowed != (err == nil) || err != nil && !errors.Is(err, ErrInvalidConfig) {
				t.Errorf("%s policy with %s %s: allowed=%v err=%v", scope, field, name, allowed, err)
			}
		}
	}
	// A key cannot leave itself out of its own rule, and a request cannot leave its key out.
	own := ruleSource(t, rule(`["key:`+excludedKey+`"]`))
	if _, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: empty}, {Scope: KeyScope, ID: excludedKey, Value: own}}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("a key policy listed its own key in %s: %v", field, err)
	}
	parent, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: ruleSource(t, `{"delegation":{"requests":true}}`)}, {Scope: KeyScope, ID: excludedKey, Value: empty}})
	if err != nil {
		t.Fatal(err)
	}
	request, err := CompileRequest([]byte(rule(`["key:`+excludedKey+`"]`)), "org", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyRequest(parent, request); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("a request policy took %s: %v", field, err)
	}
}

// A rule with include applies to the keys below its policy whose chain holds a
// listed resource, less those that exclude lists, as Entra Conditional Access
// includes and excludes users. A chain with nothing below the policy, such as
// the policy's own preview, applies it.
func TestRulesApplyOnlyToTheKeysThatTheyInclude(t *testing.T) {
	org := ruleSource(t, `{"rules":{
		"team":{"include":["folder:`+excludedChild+`"],"exclude":["key:`+excludedKey+`"],"input":{"asciiOnly":true}},
		"person":{"include":["member:`+excludedMember+`","key:`+otherKey+`"],"timeouts":{"outputIdleSeconds":30}}},
		"limits":{"monthly":{"usd":"500","include":["folder:`+excludedChild+`"],"exclude":["key:`+excludedKey+`"]}}}`)
	empty := ruleSource(t, `{}`)
	chain := func(child, member, key string) []ScopedSource {
		return []ScopedSource{{Scope: OrganizationScope, ID: "org", Value: org}, {Scope: FolderScope, ID: excludedFolder, Value: empty},
			{Scope: FolderScope, ID: child, Value: empty}, {Scope: MemberScope, ID: member, Value: empty}, {Scope: KeyScope, ID: key, Value: empty}}
	}
	const elsewhere = "018f6f3d-0000-7000-8000-000000000009"
	for _, test := range []struct {
		name         string
		sources      []ScopedSource
		ascii        bool
		idle, limits int
	}{
		{"a key elsewhere", chain(elsewhere, elsewhere, elsewhere), false, 0, 0},
		{"a key in the included folder", chain(excludedChild, elsewhere, elsewhere), true, 0, 1},
		{"the excluded key in the included folder", chain(excludedChild, elsewhere, excludedKey), false, 0, 0},
		{"a key of the included member", chain(elsewhere, excludedMember, elsewhere), false, 30, 0},
		{"the included key", chain(elsewhere, elsewhere, otherKey), false, 30, 0},
		{"the included key in the included folder", chain(excludedChild, elsewhere, otherKey), true, 30, 1},
		// An ID matches only the kind that lists it.
		{"a member with the included key's ID", chain(elsewhere, otherKey, elsewhere), false, 0, 0},
		// A key in no folder and of no member holds only itself.
		{"a service key in no folder", []ScopedSource{{Scope: OrganizationScope, ID: "org", Value: org}, {Scope: KeyScope, ID: elsewhere, Value: empty}}, false, 0, 0},
		// The organization's own preview names nothing below it.
		{"the organization alone", []ScopedSource{{Scope: OrganizationScope, ID: "org", Value: org}}, true, 30, 1},
		// A folder's preview names the folder, which neither rule lists.
		{"another folder's preview", []ScopedSource{{Scope: OrganizationScope, ID: "org", Value: org}, {Scope: FolderScope, ID: elsewhere, Value: empty}}, false, 0, 0},
		{"the included folder's preview", []ScopedSource{{Scope: OrganizationScope, ID: "org", Value: org}, {Scope: FolderScope, ID: excludedChild, Value: empty}}, true, 0, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			composed, err := ComposeSources(test.sources)
			if err != nil {
				t.Fatal(err)
			}
			active, err := composed.Activate(ruleValues{})
			if err != nil {
				t.Fatal(err)
			}
			idle := 0
			if active.Timeouts != nil && active.Timeouts.OutputIdleSeconds != nil {
				idle = *active.Timeouts.OutputIdleSeconds
			}
			if ascii := active.Input != nil && active.Input.ASCIIOnly; ascii != test.ascii || idle != test.idle || len(active.ActiveLimits) != test.limits {
				t.Fatalf("ascii=%v idle=%d limits=%v", ascii, idle, active.ActiveLimits)
			}
			// The digest names the rules and limits that the chain skips after the organization's content.
			values := make([][]string, len(test.sources))
			for i, entry := range test.sources {
				values[i] = []string{string(entry.Scope), entry.Value.Digest}
			}
			for _, rule := range org.Rules {
				if !slices.ContainsFunc(composed.sources[0].Value.Rules, func(kept Rule) bool { return kept.Name == rule.Name }) {
					values[0] = append(values[0], "rules."+rule.Name)
				}
			}
			if len(composed.sources[0].Value.Limits) == 0 {
				values[0] = append(values[0], "limits.monthly")
			}
			raw, _ := json.Marshal(values)
			if sum := sha512.Sum512(raw); ChainDigest(test.sources) != hex.EncodeToString(sum[:]) {
				t.Fatalf("digest does not name the skipped rules and limits %v", values[0][2:])
			}
			if len(org.Rules) != 2 || len(org.Limits) != 1 {
				t.Fatal("composition changed a shared source")
			}
		})
	}
}

// An included role covers the keys of every member who holds it: one role of
// several is enough, an excluded member still skips the rule, and a key of no
// member holds no role. An organization and a folder list roles alike.
func TestRulesIncludeTheRolesOfAKeysMember(t *testing.T) {
	const includedRole, otherRole, otherMember = "018f6f3d-0000-7000-8000-00000000000a", "018f6f3d-0000-7000-8000-00000000000c", "018f6f3d-0000-7000-8000-00000000000d"
	listing := ruleSource(t, `{"rules":{"contractors":{"include":["role:`+includedRole+`"],"exclude":["member:`+excludedMember+`"],"input":{"asciiOnly":true}}}}`)
	empty := ruleSource(t, `{}`)
	for _, scope := range []Scope{OrganizationScope, FolderScope} {
		above := []ScopedSource{{Scope: OrganizationScope, ID: "org", Value: listing}, {Scope: FolderScope, ID: excludedFolder, Value: empty}}
		if scope == FolderScope {
			above = []ScopedSource{{Scope: OrganizationScope, ID: "org", Value: empty}, {Scope: FolderScope, ID: excludedFolder, Value: listing}}
		}
		for _, test := range []struct {
			name    string
			roles   []string
			member  string
			applies bool
		}{
			{"the included role among others", []string{otherRole, includedRole}, otherMember, true},
			{"another role", []string{otherRole}, otherMember, false},
			{"no role", nil, otherMember, false},
			{"the included role of the excluded member", []string{includedRole}, excludedMember, false},
			{"a service key", nil, "", false},
		} {
			sources := slices.Clone(above)
			for _, role := range test.roles {
				sources = append(sources, ScopedSource{Scope: RoleScope, ID: role, Value: empty})
			}
			if test.member != "" {
				sources = append(sources, ScopedSource{Scope: MemberScope, ID: test.member, Value: empty})
			}
			composed, err := ComposeSources(append(sources, ScopedSource{Scope: KeyScope, ID: otherKey, Value: empty}))
			if err != nil {
				t.Fatal(err)
			}
			active, err := composed.Activate(ruleValues{})
			if err != nil {
				t.Fatal(err)
			}
			if applies := active.Input != nil && active.Input.ASCIIOnly; applies != test.applies {
				t.Errorf("%s policy, %s: applies=%v", scope, test.name, applies)
			}
		}
	}
}

func TestInspectionMarksSkippedRulesWithoutTheirLists(t *testing.T) {
	org := `{"rules":{"ascii":{"exclude":["key:` + excludedKey + `","key:` + otherKey + `"],"input":{"asciiOnly":true}},"kept":{"plugins":{"promptCaching":"off"}}}}`
	folder := `{"rules":{"fallback":{"mode":"default","input":{"asciiOnly":false}}}}`
	inspect := func(key string) []any {
		inspection, err := InspectSources([]InspectionSource{{Scope: OrganizationScope, ID: "org", Config: json.RawMessage(org)},
			{Scope: FolderScope, ID: excludedFolder, Config: json.RawMessage(folder)}, {Scope: KeyScope, ID: key, Config: json.RawMessage(`{}`)}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(inspection.Effective["rules"])
		var rules []any
		if err := json.Unmarshal(raw, &rules); err != nil {
			t.Fatal(err)
		}
		return rules
	}
	skipped, applied := inspect(excludedKey), inspect("018f6f3d-0000-7000-8000-000000000009")
	ascii, fallback := skipped[0].(map[string]any), skipped[2].(map[string]any)
	if ascii["skipped"] != "key:"+excludedKey || ascii["config"].(map[string]any)["exclude"] != nil || fallback["replaced"] != nil || skipped[1].(map[string]any)["skipped"] != nil {
		t.Fatalf("skipped rule: %v, default: %v", ascii, fallback)
	}
	ascii, fallback = applied[0].(map[string]any), applied[2].(map[string]any)
	if ascii["skipped"] != nil || ascii["config"].(map[string]any)["exclude"] != nil || fallback["replaced"] == nil {
		t.Fatalf("applied rule: %v, default: %v", ascii, fallback)
	}
}

// A rule for other keys is no part of a key's combined policy, and its list of the keys that it
// applies to stays out of the one of a key that it holds.
func TestInspectionLeavesOutRulesForOtherKeys(t *testing.T) {
	org := `{"rules":{"team":{"include":["key:` + excludedKey + `","key:` + otherKey + `"],"input":{"asciiOnly":true}},"kept":{"plugins":{"promptCaching":"off"}}}}`
	inspect := func(key string) []map[string]any {
		inspection, err := InspectSources([]InspectionSource{{Scope: OrganizationScope, ID: "org", Config: json.RawMessage(org)},
			{Scope: KeyScope, ID: key, Config: json.RawMessage(`{}`)}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(inspection.Effective["rules"])
		var rules []map[string]any
		if err := json.Unmarshal(raw, &rules); err != nil {
			t.Fatal(err)
		}
		return rules
	}
	listed, other := inspect(excludedKey), inspect("018f6f3d-0000-7000-8000-000000000009")
	if len(listed) != 2 || listed[1]["name"] != "team" || listed[1]["skipped"] != nil || listed[1]["config"].(map[string]any)["include"] != nil {
		t.Fatalf("listed key: %v", listed)
	}
	if len(other) != 1 || other[0]["name"] != "kept" {
		t.Fatalf("other key: %v", other)
	}
}

// A kept rule's lists decide which keys its settings apply to, so a policy
// that can no longer set a section cannot change them either.
func TestChangingARulesListsNeedsTheRuleSectionsPermission(t *testing.T) {
	for _, field := range []string{"include", "exclude"} {
		folder := func(keys string) string {
			return `{"rules":{"ascii":{"` + field + `":[` + keys + `],"input":{"asciiOnly":true}}}}`
		}
		inspect := func(delegation, proposal, previous string) error {
			_, err := InspectSources([]InspectionSource{
				{Scope: OrganizationScope, ID: "org", Config: json.RawMessage(`{"delegation":{"folders":` + delegation + `}}`)},
				{Scope: FolderScope, ID: excludedFolder, Config: json.RawMessage(proposal)},
				{Scope: KeyScope, Config: json.RawMessage(`{}`)},
			}, &InspectionEdit{Scope: FolderScope, ID: excludedFolder, Previous: json.RawMessage(previous)})
			return err
		}
		one, two := `"key:`+excludedKey+`"`, `"key:`+excludedKey+`","key:`+otherKey+`"`
		if err := inspect(`{"allow":["limits"]}`, folder(one), folder(one)); err != nil {
			t.Fatalf("%s: an unchanged kept rule failed: %v", field, err)
		}
		for _, change := range [][2]string{{one, two}, {two, one}} {
			if err := inspect(`{"allow":["limits"]}`, folder(change[1]), folder(change[0])); !errors.Is(err, ErrPolicyEditForbidden) {
				t.Fatalf("%s of a kept rule changed from %s to %s: %v", field, change[0], change[1], err)
			}
			if err := inspect(`{"allow":["input"]}`, folder(change[1]), folder(change[0])); err != nil {
				t.Fatalf("%s of a permitted section could not change: %v", field, err)
			}
		}
	}
}

// A pair fails a request without its keys when any policy that applies to it says so, including
// the credential's own policy and a rule whose condition reads the candidate, and a requirement
// replaces a default as for every other setting.
func TestAnyPolicyOfAPairCanFailRequestsWithoutItsKeys(t *testing.T) {
	source := func(value string) *Source {
		if value == "" {
			return ruleSource(t, `{"routing":{"retries":1}}`)
		}
		return ruleSource(t, `{"routing":{"missingEncryptionKeys":"`+value+`"}}`)
	}
	skip, fail := MissingEncryptionKeysSkip, MissingEncryptionKeysRefuse
	for _, test := range []struct {
		organization, credential, key string
		want                          string
		origin                        int
	}{
		{"", "", "", "", -1},
		{skip, "", "", skip, -1},
		{"", "", fail, fail, 2},
		{fail, "", skip, fail, 0},
		{skip, fail, skip, fail, 1},
		{fail, fail, "", fail, 0},
	} {
		config, err := ComposeSources([]ScopedSource{
			{Scope: OrganizationScope, Value: source(test.organization)},
			{Scope: CredentialScope, Value: source(test.credential)},
			{Scope: KeyScope, Value: source(test.key)},
		})
		if err != nil {
			t.Fatal(err)
		}
		origin, set := config.MissingEncryptionKeysOrigin()
		if config.Routing.MissingEncryptionKeys != test.want || config.Routing.RefusesMissingKeys() != (test.want == fail) || set != (test.origin >= 0) || set && origin.Source != test.origin {
			t.Fatalf("%+v: composed %q, origin %+v %v", test, config.Routing.MissingEncryptionKeys, origin, set)
		}
	}
	if _, err := CompileSource([]byte(`{"routing":{"missingEncryptionKeys":"warn"}}`)); err == nil || !strings.Contains(err.Error(), "routing.missingEncryptionKeys must be skip or refuse") {
		t.Fatalf("an unknown choice compiled: %v", err)
	}
	// A rule's condition may read the candidate, because each pair decides for itself.
	org := ruleSource(t, `{"rules":{"own":{"when":"credential.kind == 'encrypted'","routing":{"missingEncryptionKeys":"refuse"}}}}`)
	config, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: org}})
	if err != nil {
		t.Fatal(err)
	}
	for kind, want := range map[string]bool{"encrypted": true, "managed": false} {
		active, err := config.Activate(ruleValues{"credential.kind": {Type: "string", String: kind}})
		if err != nil || active.Routing.RefusesMissingKeys() != want {
			t.Fatalf("credential kind %s: fails %v, %v", kind, active.Routing.RefusesMissingKeys(), err)
		}
	}
	// A key's requirement replaces the organization's default.
	defaults := ruleSource(t, `{"rules":{"strict":{"mode":"default","routing":{"missingEncryptionKeys":"refuse"}}}}`)
	for key, want := range map[string]bool{`{}`: true, `{"routing":{"missingEncryptionKeys":"skip"}}`: false} {
		config, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: defaults}, {Scope: KeyScope, Value: ruleSource(t, key)}})
		if err != nil {
			t.Fatal(err)
		}
		active, err := config.Activate(ruleValues{})
		if err != nil || active.Routing.RefusesMissingKeys() != want {
			t.Fatalf("key %s: fails %v, %v", key, active.Routing.RefusesMissingKeys(), err)
		}
	}
}

// The fallback orders have no strictest one, so the broadest policy that requires one decides it
// for every policy below.
func TestTheBroadestPolicyDecidesTheFallbackOrder(t *testing.T) {
	source := func(order string) *Source {
		if order == "" {
			return ruleSource(t, `{"routing":{"retries":1}}`)
		}
		return ruleSource(t, `{"routing":{"fallbackOrder":"`+order+`"}}`)
	}
	for _, test := range []struct{ organization, folder, key, want string }{
		{"", "", "", ""},
		{"", "", FallbackOrderDeployments, FallbackOrderDeployments},
		{"", FallbackOrderCredentials, FallbackOrderDeployments, FallbackOrderCredentials},
		{FallbackOrderFailure, FallbackOrderCredentials, FallbackOrderDeployments, FallbackOrderFailure},
		{FallbackOrderDeployments, "", FallbackOrderCredentials, FallbackOrderDeployments},
		{"", FallbackOrderProviders, FallbackOrderRoutes, FallbackOrderProviders},
		{FallbackOrderAuthors, FallbackOrderModels, "", FallbackOrderAuthors},
	} {
		config, err := ComposeSources([]ScopedSource{
			{Scope: OrganizationScope, Value: source(test.organization)},
			{Scope: FolderScope, Value: source(test.folder)},
			{Scope: KeyScope, Value: source(test.key)},
		})
		if err != nil {
			t.Fatal(err)
		}
		if got := config.Routing.FallbackOrder; got != test.want {
			t.Fatalf("organization %q, folder %q, key %q: order %q, want %q", test.organization, test.folder, test.key, got, test.want)
		}
		origin, set := config.FallbackOrderOrigin()
		if wantSource := slices.IndexFunc([]string{test.organization, test.folder, test.key}, func(order string) bool { return order != "" }); set != (wantSource >= 0) || set && origin.Source != wantSource {
			t.Fatalf("organization %q, folder %q, key %q: origin %+v, set %v", test.organization, test.folder, test.key, origin, set)
		}
	}
	// A rule may set the order when its condition reads the request alone.
	if _, err := CompileSource([]byte(`{"rules":{"long":{"when":"request.interface == 'responses'","routing":{"fallbackOrder":"deployments"}}}}`)); err != nil {
		t.Fatal(err)
	}
	// Rules have no order, and one request can match both.
	raw := `{"rules":{"a":{"when":"request.storedInput","routing":{"fallbackOrder":"credentials"}},"b":{"mode":"default","routing":{"fallbackOrder":"deployments"}}}}`
	if _, err := CompileSource([]byte(raw)); err == nil || !strings.Contains(err.Error(), "set routing.fallbackOrder in one rule at most") {
		t.Fatalf("two rules set the fallback order: %v", err)
	}
}

// Activation appends matched rules after every policy, so a rule's order must count at its own
// policy's place: a broader policy's rule decides over a narrower policy's own order, and a rule
// replaces its own policy's order for the requests it matches.
func TestAMatchedRuleSetsTheFallbackOrderAtItsPolicysPlace(t *testing.T) {
	order := func(own, rule string) *Source {
		document := map[string]any{"routing": map[string]any{"retries": 1}}
		if own != "" {
			document["routing"] = map[string]any{"fallbackOrder": own}
		}
		if rule != "" {
			document["rules"] = map[string]any{"responses": map[string]any{
				"when":    "request.interface == 'responses'",
				"routing": map[string]any{"fallbackOrder": rule},
			}}
		}
		raw, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		return ruleSource(t, string(raw))
	}
	type policy struct{ own, rule string }
	for _, test := range []struct {
		organization, folder, key policy
		interface_                string
		want                      string
		origin                    Origin
	}{
		// The organization's rule decides over the key's own order.
		{policy{}, policy{}, policy{FallbackOrderDeployments, ""}, "responses", FallbackOrderDeployments, Origin{Source: 2}},
		{policy{"", FallbackOrderCredentials}, policy{}, policy{FallbackOrderDeployments, ""}, "responses", FallbackOrderCredentials, Origin{Source: 0, Rule: "responses"}},
		{policy{"", FallbackOrderCredentials}, policy{}, policy{FallbackOrderDeployments, ""}, "messages", FallbackOrderDeployments, Origin{Source: 2}},
		// A rule replaces its own policy's order for the requests it matches.
		{policy{}, policy{FallbackOrderFailure, FallbackOrderCredentials}, policy{FallbackOrderDeployments, ""}, "responses", FallbackOrderCredentials, Origin{Source: 1, Rule: "responses"}},
		{policy{}, policy{FallbackOrderFailure, FallbackOrderCredentials}, policy{FallbackOrderDeployments, ""}, "messages", FallbackOrderFailure, Origin{Source: 1}},
		// A narrower policy's rule gives way to a broader policy's own order.
		{policy{}, policy{FallbackOrderFailure, ""}, policy{"", FallbackOrderCredentials}, "responses", FallbackOrderFailure, Origin{Source: 1}},
		{policy{}, policy{}, policy{"", FallbackOrderCredentials}, "responses", FallbackOrderCredentials, Origin{Source: 2, Rule: "responses"}},
	} {
		combined, err := ComposeSources([]ScopedSource{
			{Scope: OrganizationScope, Value: order(test.organization.own, test.organization.rule)},
			{Scope: FolderScope, Value: order(test.folder.own, test.folder.rule)},
			{Scope: KeyScope, Value: order(test.key.own, test.key.rule)},
		})
		if err != nil {
			t.Fatal(err)
		}
		active, err := combined.Activate(ruleValues{"request.interface": {Type: "string", String: test.interface_}})
		if err != nil {
			t.Fatal(err)
		}
		origin, set := active.FallbackOrderOrigin()
		if active.Routing.FallbackOrder != test.want || !set || origin != test.origin {
			t.Fatalf("%+v: order %q from %+v (%v), want %q from %+v", test, active.Routing.FallbackOrder, origin, set, test.want, test.origin)
		}
	}
}
