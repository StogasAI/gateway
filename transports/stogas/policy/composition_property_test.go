package policy

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// The scalar settings that compose by minimum. Fallbacks and the total wait
// cover the whole request; retries and the idle wait belong to each pair.
type scalarUnit struct {
	section, field string
	choices        []int
	requestWide    bool
}

var scalarUnits = []scalarUnit{
	{"routing", "retries", []int{0, 1, 2, 3}, false},
	{"routing", "fallbacks", []int{0, 1, 2}, true},
	{"timeouts", "totalSeconds", []int{1, 30, 600, 3600}, true},
	{"timeouts", "outputIdleSeconds", []int{1, 15, 300, 3600}, false},
	{"output", "maxTokens", []int{1, 1024, 8192, 10_000_000}, false},
}

// A policy part: a source's top level, which is required, or one of its rules.
type scalarPart struct {
	policy  int         // position in the chain
	values  map[int]int // unit index to value
	dflt    bool
	when    string
	matches func(provider, iface string) bool
}

var partConditions = []struct {
	when    string
	matches func(provider, iface string) bool
}{
	{"", func(string, string) bool { return true }},
	// Reads the candidate, so only per-pair settings may follow it.
	{"provider.id == 'openai'", func(provider, _ string) bool { return provider == "openai" }},
	{"request.interface == 'chat_completions'", func(_, iface string) bool { return iface == "chat_completions" }},
}

func randomPart(rng *rand.Rand, policy int, scope Scope, rule bool) scalarPart {
	part := scalarPart{policy: policy, values: map[int]int{}, matches: partConditions[0].matches}
	if rule {
		condition := partConditions[rng.IntN(len(partConditions))]
		part.when, part.matches, part.dflt = condition.when, condition.matches, lineScopes[scope] && rng.IntN(2) == 0
	}
	allowed := []int{}
	for index, unit := range scalarUnits {
		if unit.requestWide && strings.HasPrefix(part.when, "provider.") {
			continue
		}
		allowed = append(allowed, index)
		if rng.IntN(3) == 0 {
			part.values[index] = unit.choices[rng.IntN(len(unit.choices))]
		}
	}
	// A rule sets at least one setting.
	if rule && len(part.values) == 0 {
		index := allowed[rng.IntN(len(allowed))]
		part.values[index] = scalarUnits[index].choices[rng.IntN(len(scalarUnits[index].choices))]
	}
	return part
}

func (p scalarPart) fields() map[string]any {
	out := map[string]any{}
	for index, value := range p.values {
		unit := scalarUnits[index]
		section, _ := out[unit.section].(map[string]any)
		if section == nil {
			section = map[string]any{}
			out[unit.section] = section
		}
		section[unit.field] = value
	}
	return out
}

func scalarSourceJSON(t *testing.T, top scalarPart, rules []scalarPart, organization bool) []byte {
	t.Helper()
	doc := top.fields()
	if organization {
		doc["delegation"] = map[string]any{"requests": true}
	}
	if len(rules) > 0 {
		named := map[string]any{}
		for index, rule := range rules {
			body := rule.fields()
			if rule.when != "" {
				body["when"] = rule.when
			}
			if rule.dflt {
				body["mode"] = "default"
			}
			named[fmt.Sprintf("r%d", index)] = body
		}
		doc["rules"] = named
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// The documented composition: requirements intersect, so the smallest
// required value applies; defaults apply only to a unit that no matched part
// requires, and the nearest policy that has one decides, with the smallest of
// its own; with neither, the built-in value.
func referenceScalar(parts []scalarPart, unit int, provider, iface string) (int, bool) {
	required, preferred, nearest := []int{}, []int{}, -1
	for _, part := range parts {
		value, ok := part.values[unit]
		if !ok || !part.matches(provider, iface) {
			continue
		}
		if !part.dflt {
			required = append(required, value)
			continue
		}
		if part.policy > nearest {
			preferred, nearest = nil, part.policy
		}
		preferred = append(preferred, value)
	}
	if len(required) > 0 {
		return slices.Min(required), true
	}
	if len(preferred) > 0 {
		return slices.Min(preferred), true
	}
	return 0, false
}

func activeScalar(t *testing.T, config *Config, unit int) (int, bool) {
	t.Helper()
	switch scalarUnits[unit].field {
	case "retries":
		return config.Routing.Retries, true
	case "fallbacks":
		return config.Routing.Fallbacks, true
	case "totalSeconds":
		if config.Timeouts == nil || config.Timeouts.TotalSeconds == nil {
			return int(config.Timeouts.Total() / time.Second), false
		}
		return *config.Timeouts.TotalSeconds, true
	case "maxTokens":
		if config.Output == nil || config.Output.MaxTokens == nil {
			return 0, false
		}
		return *config.Output.MaxTokens, true
	default:
		if config.Timeouts == nil || config.Timeouts.OutputIdleSeconds == nil {
			return int(config.Timeouts.OutputIdle() / time.Second), false
		}
		return *config.Timeouts.OutputIdleSeconds, true
	}
}

// Every chain of saved policies, with required and default values, plain and
// conditional rules and a request policy, gives the value that the reference
// states, wherever the role and member policies, which hold no defaults, stand
// in it.
func TestScalarCompositionMatchesTheReferenceModelInEveryOrder(t *testing.T) {
	rng := rand.New(rand.NewPCG(9, 31))
	builtIn := map[string]int{"retries": 0, "fallbacks": DefaultFallbacks, "totalSeconds": int(MaxRequestTimeout / time.Second), "outputIdleSeconds": int(DefaultOutputIdleTimeout / time.Second), "maxTokens": 0}
	scopes := []Scope{FolderScope, FolderScope, RoleScope, RoleScope, MemberScope, KeyScope}
	for trial := range 3000 {
		var parts []scalarPart
		var sources []ScopedSource
		for index, scope := range append([]Scope{OrganizationScope}, scopes...) {
			if index > 0 && rng.IntN(3) == 0 {
				continue
			}
			top := randomPart(rng, index, scope, false)
			rules := make([]scalarPart, rng.IntN(3))
			for i := range rules {
				rules[i] = randomPart(rng, index, scope, true)
			}
			raw := scalarSourceJSON(t, top, rules, index == 0)
			source, err := CompileSource(raw)
			if err != nil {
				t.Fatalf("trial %d: %s: %v", trial, raw, err)
			}
			parts = append(append(parts, top), rules...)
			sources = append(sources, ScopedSource{Scope: scope, Value: source})
		}
		var request *Request
		if rng.IntN(2) == 0 {
			top := randomPart(rng, MaxSources, RequestScope, false)
			rules := make([]scalarPart, rng.IntN(2))
			for i := range rules {
				rules[i] = randomPart(rng, MaxSources, RequestScope, true)
			}
			raw := scalarSourceJSON(t, top, rules, false)
			compiled, err := CompileRequest(raw, "org", nil)
			if err != nil {
				t.Fatalf("trial %d: request %s: %v", trial, raw, err)
			}
			request, parts = compiled, append(append(parts, top), rules...)
		}
		// The other order puts each role and member policy at another place after the organization.
		var shuffled, beside []ScopedSource
		for _, source := range sources {
			if lineScopes[source.Scope] {
				shuffled = append(shuffled, source)
			} else {
				beside = append(beside, source)
			}
		}
		for _, source := range beside {
			shuffled = slices.Insert(shuffled, 1+rng.IntN(len(shuffled)), source)
		}
		var configs []*Config
		for _, chain := range [][]ScopedSource{sources, shuffled} {
			config, err := ComposeSources(chain)
			if err == nil && request != nil {
				config, err = ApplyRequest(config, request)
			}
			if err != nil {
				t.Fatalf("trial %d: compose: %v", trial, err)
			}
			configs = append(configs, config)
		}
		for provider, other := range map[string]string{"openai": "anthropic", "anthropic": "openai"} {
			for _, iface := range []string{"chat_completions", "responses"} {
				at := func(provider string) Values {
					return ruleValues{"provider.id": {Type: "string", String: provider}, "request.interface": {Type: "string", String: iface}}
				}
				for order, config := range configs {
					// A second deployment that reads the request changes none of these settings, because
					// each follows the deployment that serves it or covers the whole request.
					for _, others := range [][]Values{nil, {at(other)}} {
						active, err := config.Activate(at(provider), others...)
						if err != nil {
							t.Fatalf("trial %d: activate: %v", trial, err)
						}
						for unit := range scalarUnits {
							want, set := referenceScalar(parts, unit, provider, iface)
							if !set {
								want = builtIn[scalarUnits[unit].field]
							}
							if got, _ := activeScalar(t, active, unit); got != want {
								t.Fatalf("trial %d, order %d, %s/%s beside %d others: %s = %d, want %d", trial, order, provider, iface, len(others), scalarUnits[unit].field, got, want)
							}
						}
					}
				}
			}
		}
	}
}

// Every policy setting states whom it covers, which promise its value makes and
// how two values combine. A new section fails here until it joins this table,
// and the table must agree with what composition enforces.
func TestEverySettingDeclaresItsScopeAndCombination(t *testing.T) {
	type declared struct {
		// "candidate" and "deployment" settings may follow a rule that reads the
		// candidate. The first hold for every request that a matching deployment
		// reads, also as the advisor of another; the second only where it serves
		// the request. "request" settings cover every candidate; "saved" ones
		// only saved policies may set.
		scope string
		// Every policy's value must stay true of the result. A "restriction"
		// bounds what a request may do, so every bound holds and the narrowest
		// applies. A "step" makes the gateway do work, so every step runs and the
		// most work applies. An "order" ranks candidates; two orders cannot both
		// hold, so scope decides.
		kind    string
		combine string
	}
	settings := map[string]declared{
		"access.schedule":               {"candidate", "restriction", "union of deny periods"},
		"access.networks":               {"candidate", "restriction", "allowed networks intersect and denied networks join"},
		"access.countries":              {"candidate", "restriction", "allowed countries intersect and denied countries join"},
		"access.transports":             {"candidate", "restriction", "allowed modes intersect and denied modes join"},
		"access.keyExchanges":           {"candidate", "restriction", "allowed key exchanges intersect and denied key exchanges join"},
		"access.authentication":         {"candidate", "restriction", "allowed methods intersect and denied methods join"},
		"access.workloadIssuers":        {"candidate", "restriction", "allowed issuers intersect and denied issuers join"},
		"input.asciiOnly":               {"candidate", "restriction", "any true requires ASCII"},
		"input.mediaTypes":              {"candidate", "restriction", "allowed types intersect and denied types join"},
		"output.maxTokens":              {"deployment", "restriction", "minimum"},
		"output.maxReasoningEffort":     {"deployment", "restriction", "the lowest effort"},
		"plugins.instructions":          {"candidate", "step", "every text, the broadest policy's first"},
		"plugins.pacing":                {"request", "step", "the longest interval"},
		"limits":                        {"saved", "restriction", "every limit applies"},
		"plugins.redaction":             {"candidate", "step", "union of presets and expressions"},
		"plugins.encrypted":             {"candidate", "step", "hides an export, instructions, a redaction or a screening, which then combine as readable"},
		"plugins.textExtraction.text":   {"candidate", "step", "the strongest mode: always, then auto, then off"},
		"plugins.textExtraction.office": {"candidate", "step", "the strongest mode: always, then auto, then off"},
		"plugins.textExtraction.pdf":    {"candidate", "step", "the strongest mode: always, then auto, then off"},
		"plugins.export":                {"candidate", "step", "union of destinations"},
		"plugins.screening":             {"candidate", "step", "union of services, which must all allow"},
		"plugins.promptCaching":         {"deployment", "step", "the strongest mode: 12h, then 1h, then 5m, then off"},
		"plugins.classification":        {"candidate", "step", "union of classifiers"},
		"routing.filter":                {"deployment", "restriction", "every filter must match"},
		"routing.nodes":                 {"deployment", "restriction", "every policy's allow list applies and deny lists join"},
		"routing.retries":               {"deployment", "restriction", "minimum"},
		"routing.missingEncryptionKeys": {"candidate", "restriction", "refuse when any policy sets it"},
		"timeouts.outputIdleSeconds":    {"deployment", "restriction", "minimum"},
		"routing.sort":                  {"request", "order", "every ordering: required from the broadest, then defaults from the closest"},
		"routing.affinity":              {"request", "order", "one value: broadest required, else closest default"},
		"routing.fallbacks":             {"request", "restriction", "minimum"},
		"routing.fallbackOrder":         {"request", "order", "one value: broadest required, else closest default"},
		"timeouts.totalSeconds":         {"request", "restriction", "minimum"},
		"delegation":                    {"saved", "restriction", "permissions intersect"},
	}
	var covered, requestWide, savedOnly, served Permission
	for section, setting := range settings {
		bit, ok := permissionSections[section]
		if !ok || bit == 0 || bit&(bit-1) != 0 {
			t.Fatalf("%s is not one policy setting", section)
		}
		if covered&bit != 0 {
			t.Fatalf("%s is declared twice", section)
		}
		covered |= bit
		switch setting.scope {
		case "request":
			requestWide |= bit
		case "saved":
			savedOnly |= bit
		case "deployment":
			served |= bit
		case "candidate":
		default:
			t.Fatalf("%s has no scope", section)
		}
		switch setting.kind {
		case "order":
			// One request has one order of candidates.
			if setting.scope != "request" {
				t.Fatalf("%s orders candidates for one candidate", section)
			}
		case "restriction", "step":
		default:
			t.Fatalf("%s makes no promise", section)
		}
		if setting.combine == "" {
			t.Fatalf("%s has no combination", section)
		}
	}
	if covered != allPermissions {
		t.Fatalf("settings without a declaration: %b", allPermissions&^covered)
	}
	if requestWide != requestWidePermissions {
		t.Fatalf("request-wide settings %b differ from what composition enforces, %b", requestWide, requestWidePermissions)
	}
	if served != deploymentSettings {
		t.Fatalf("settings of the serving deployment %b differ from what activation withholds, %b", served, deploymentSettings)
	}
	if savedOnly != allPermissions&^requestPermissions {
		t.Fatalf("saved-only settings %b differ from what requests may not set, %b", savedOnly, allPermissions&^requestPermissions)
	}
}
