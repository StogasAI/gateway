package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// The gateway names a limit to the hold only when it counts some requests alone. The hold counts
// every other limit by itself, so a gateway cannot leave one out.
func TestOnlyLimitsForSomeRequestsWaitForTheRequest(t *testing.T) {
	source := ruleSource(t, `{"limits":{
		"chat":{"requests":5,"when":"request.interface == 'chat_completions'"},
		"openai":{"usd":"10","when":"provider.id == 'openai'"},
		"plain":{"tokens":100},
		"plain_each":{"tokens":100,"each":"key","exceptions":{"key:`+otherKey+`":50}},
		"team":{"usd":"100","include":["folder:`+excludedFolder+`"]},
		"others":{"usd":"100","exclude":["folder:`+excludedFolder+`"]}}}`)
	var names []string
	for _, limit := range source.Limits {
		names = append(names, limit.Name)
	}
	if want := []string{"chat", "openai", "others", "team"}; !slices.Equal(names, want) {
		t.Fatalf("limits %q, want %q", names, want)
	}
	empty := ruleSource(t, `{}`)
	chain := func(folder string) *Config {
		config, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, ID: "org", Value: source}, {Scope: FolderScope, ID: folder, Value: empty}, {Scope: KeyScope, ID: otherKey, Value: empty}})
		if err != nil {
			t.Fatal(err)
		}
		return config
	}
	values := func(iface, provider string) ruleValues {
		return ruleValues{"request.interface": {Type: "string", String: iface}, "provider.id": {Type: "string", String: provider}}
	}
	for _, test := range []struct {
		folder, iface, provider string
		want                    []string
	}{
		{excludedFolder, "chat_completions", "openai", []string{"chat", "openai", "team"}},
		{excludedFolder, "responses", "azure", []string{"team"}},
		{excludedChild, "responses", "openai", []string{"openai", "others"}},
		{excludedChild, "chat_completions", "azure", []string{"chat", "others"}},
	} {
		active, err := chain(test.folder).Activate(values(test.iface, test.provider))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, match := range active.ActiveLimits {
			if match.Source != 0 {
				t.Fatalf("limit %+v names another policy", match)
			}
			got = append(got, match.Name)
		}
		if !slices.Equal(got, test.want) {
			t.Errorf("%s %s %s: limits %q, want %q", test.folder, test.iface, test.provider, got, test.want)
		}
	}
	// A condition that a request cannot decide refuses it, and the error names the limit.
	var unknown *UnknownConditionError
	if _, err := chain(excludedFolder).Activate(ruleValues{}); !errors.As(err, &unknown) || unknown.Origin != (Origin{Source: 0, Limit: "chat"}) {
		t.Fatalf("an undecided limit: %v", err)
	}
}

// A limit keeps its usage under an edit that leaves its condition's meaning alone.
func TestALimitsConditionHasOneDigestInEverySpelling(t *testing.T) {
	digest := func(when string) string {
		return ruleSource(t, `{"limits":{"spend":{"usd":"10","when":`+quoted(when)+`}}}`).Limits[0].ConditionDigest()
	}
	first := digest("provider.id=='openai'")
	if first != digest(`( provider.id == "openai" )`) || first == digest("provider.id=='anthropic'") {
		t.Fatal("a condition's digest follows its spelling or misses its meaning")
	}
	// Whom a limit covers is no part of its counts, so its lists change no digest.
	listed := ruleSource(t, `{"limits":{"spend":{"usd":"10","include":["key:service"]}}}`)
	if listed.Limits[0].ConditionDigest() != "" {
		t.Fatal("a limit without a condition has a digest")
	}
	inspection, err := InspectSource([]byte(`{"limits":{"a":{"usd":"1"},"b":{"usd":"1","when":"provider.id == 'openai'"},"c":{"usd":"1","exclude":["key:member"]}}}`))
	if err != nil || len(inspection.Conditions) != 1 || inspection.Conditions["b"] != first {
		t.Fatalf("conditions %v: %v", inspection.Conditions, err)
	}
}

func TestLimitsTakeTheConditionsAndListsOfRules(t *testing.T) {
	for limit, want := range map[string]string{
		`{"usd":"1","when":""}`:                                           `limit "l" when requires a CEL condition`,
		`{"usd":"1","when":true}`:                                         `limit "l" when requires a CEL condition`,
		`{"usd":"1","when":"provider.id"}`:                                "",
		`{"usd":"1","when":"request.tier == 'gold'"}`:                     "",
		`{"usd":"1","include":{}}`:                                        `limit "l" include requires a list of folder:<ID>, role:<ID>, member:<ID>, key:<ID>, key:member or key:service`,
		`{"usd":"1","exclude":[]}`:                                        `limit "l" exclude requires a list of folder:<ID>, member:<ID>, key:<ID>, key:member or key:service`,
		`{"usd":"1","include":["credential:` + otherKey + `"]}`:           `limit "l" include has "credential:` + otherKey + `", but it takes folder:<ID>, role:<ID>, member:<ID>, key:<ID>, key:member or key:service, each with a lowercase UUIDv7`,
		`{"usd":"1","exclude":["role:` + otherKey + `"]}`:                 `limit "l" exclude has "role:` + otherKey + `", but it takes folder:<ID>, member:<ID>, key:<ID>, key:member or key:service, each with a lowercase UUIDv7`,
		`{"usd":"1","exclude":["key:every"]}`:                             `limit "l" exclude has "key:every", but it takes`,
		`{"usd":"1","exclude":["member:member"]}`:                         `limit "l" exclude has "member:member", but it takes`,
		`{"usd":"1","include":["key:service"],"exclude":["key:service"]}`: `limit "l" cannot list key:service in both include and exclude`,
		`{"usd":"1","each":"role"}`:                                       `limit "l" each must be folder, member or key`,
		`{"usd":"1","each":7}`:                                            `limit "l" each must be folder, member or key`,
		`{"usd":"1","each":null}`:                                         "cannot be null",
	} {
		_, err := CompileSource([]byte(`{"limits":{"l":` + limit + `}}`))
		if !errors.Is(err, ErrInvalidConfig) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", limit, err, want)
		}
	}
	for _, name := range []string{"constructor", "Upper", "9lives", "has space", strings.Repeat("a", 49)} {
		if _, err := CompileSource([]byte(`{"limits":{"` + name + `":{"usd":"1"}}}`)); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("limit name %q: %v", name, err)
		}
	}
	for _, raw := range []string{`{"limits":{}}`, `{"limits":[]}`, `{"limits":null}`, `{"limits":{"l":"10"}}`} {
		if _, err := CompileSource([]byte(raw)); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

// A limit counts each of a unit smaller than its policy's own resource, so the editor shows a
// limit that a scope cannot hold before anyone saves it.
func TestALimitCountsEachOfAUnitBelowItsScope(t *testing.T) {
	allowed := map[Scope][]string{
		OrganizationScope: {"folder", "member", "key"}, FolderScope: {"folder", "member", "key"},
		CredentialScope: {"folder", "member", "key"}, RoleScope: {"member", "key"}, MemberScope: {"key"}, KeyScope: nil,
	}
	for scope, units := range allowed {
		for _, each := range []string{"folder", "member", "key"} {
			for _, when := range []string{"", `,"when":"provider.id == 'openai'"`} {
				raw := `{"limits":{"cap":{"usd":"1","each":"` + each + `"` + when + `}}}`
				_, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: &Source{Config: &Config{}}}, {Scope: scope, Value: ruleSource(t, raw)}})
				if want := "policies cannot set a limit for each " + each; slices.Contains(units, each) && err != nil ||
					!slices.Contains(units, each) && (err == nil || !strings.HasSuffix(err.Error(), want)) {
					t.Errorf("%s policy %s: %v", scope, raw, err)
				}
			}
		}
	}
	if _, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: &Source{Config: &Config{}}}, {Scope: KeyScope, Value: ruleSource(t, `{"limits":{"cap":{"usd":"1"}}}`)}}); err != nil {
		t.Errorf("a key policy's own limit: %v", err)
	}
}

// The combined view shows each limit as it counts the chain: with the amount of the chain's own
// folder, member or key where an exception gives one, and without the limits that never count it.
func TestTheCombinedViewShowsLimitsAsTheyCountTheChain(t *testing.T) {
	const top, inner, member, key, elsewhere = excludedFolder, excludedChild, excludedMember, otherKey, "018f6f3d-0000-7000-8000-000000000009"
	limits := `{"limits":{
		"folders":{"usd":"10","each":"folder","exceptions":{"folder:` + top + `":"20","folder:` + inner + `":"30"}},
		"members":{"requests":10,"each":"member","per":{"count":1,"unit":"day"},"exceptions":{"member:` + member + `":20}},
		"keys":{"tokens":10,"each":"key","when":"provider.id == 'openai'","exceptions":{"key:` + key + `":20}},
		"services":{"usd":"1","include":["key:service"]},
		"team":{"usd":"2","exclude":["folder:` + inner + `"]},
		"total":{"usd":"3"}}}`
	empty := `{}`
	type source = InspectionSource
	at := func(scope Scope, id, config string) source {
		return source{Scope: scope, ID: id, Config: json.RawMessage(config)}
	}
	for _, test := range []struct {
		name    string
		sources []source
		want    []string
	}{
		{"a member key in the inner folder", []source{at(OrganizationScope, "org", limits), at(FolderScope, top, empty), at(FolderScope, inner, empty), at(MemberScope, member, empty), at(KeyScope, key, empty)}, []string{
			`folders {"each":"folder","usd":"20"}`, `keys {"each":"key","tokens":20,"when":"provider.id == 'openai'"}`,
			`members {"each":"member","per":{"count":1,"unit":"day"},"requests":20}`, `team {"usd":"2"} skipped by folder:` + inner, `total {"usd":"3"}`}},
		{"a service key in no folder", []source{at(OrganizationScope, "org", limits), at(KeyScope, elsewhere, empty)}, []string{
			`keys {"each":"key","tokens":10,"when":"provider.id == 'openai'"}`, `services {"usd":"1"}`, `team {"usd":"2"}`, `total {"usd":"3"}`}},
		// A folder's page speaks for each key in it.
		{"the outer folder's page", []source{at(OrganizationScope, "org", limits), at(FolderScope, top, empty)}, []string{
			`folders {"each":"folder","usd":"20"}`, `keys {"each":"key","tokens":10,"when":"provider.id == 'openai'"}`,
			`members {"each":"member","per":{"count":1,"unit":"day"},"requests":10}`, `team {"usd":"2"}`, `total {"usd":"3"}`}},
		{"the outer folder's editor, which names no key", []source{at(OrganizationScope, "org", limits), at(FolderScope, top, empty), at(KeyScope, "", empty)}, []string{
			`folders {"each":"folder","usd":"20"}`, `keys {"each":"key","tokens":10,"when":"provider.id == 'openai'"}`,
			`members {"each":"member","per":{"count":1,"unit":"day"},"requests":10}`, `team {"usd":"2"}`, `total {"usd":"3"}`}},
		{"the organization's page", []source{at(OrganizationScope, "org", limits)}, []string{
			`folders {"each":"folder","usd":"10"}`, `keys {"each":"key","tokens":10,"when":"provider.id == 'openai'"}`,
			`members {"each":"member","per":{"count":1,"unit":"day"},"requests":10}`, `services {"usd":"1"}`, `team {"usd":"2"}`, `total {"usd":"3"}`}},
		{"the organization's editor, which names no key", []source{at(OrganizationScope, "org", limits), at(KeyScope, "", empty)}, []string{
			`folders {"each":"folder","usd":"10"}`, `keys {"each":"key","tokens":10,"when":"provider.id == 'openai'"}`,
			`members {"each":"member","per":{"count":1,"unit":"day"},"requests":10}`, `services {"usd":"1"}`, `team {"usd":"2"}`, `total {"usd":"3"}`}},
		{"a member's new key", []source{at(OrganizationScope, "org", limits), at(MemberScope, member, empty), at(KeyScope, "", empty)}, []string{
			`folders {"each":"folder","usd":"10"}`, `keys {"each":"key","tokens":10,"when":"provider.id == 'openai'"}`,
			`members {"each":"member","per":{"count":1,"unit":"day"},"requests":20}`, `team {"usd":"2"}`, `total {"usd":"3"}`}},
		// A folder's limit counts the folders inside it, so the inner one is its folder, and a key that
		// lies in the folder itself is in none of them.
		{"a folder's limits and a key inside", []source{at(OrganizationScope, "org", empty), at(FolderScope, top, limits), at(FolderScope, inner, empty), at(KeyScope, key, empty)}, []string{
			`folders {"each":"folder","usd":"30"}`, `keys {"each":"key","tokens":20,"when":"provider.id == 'openai'"}`, `services {"usd":"1"}`, `team {"usd":"2"} skipped by folder:` + inner, `total {"usd":"3"}`}},
		{"a folder's limits and its own key", []source{at(OrganizationScope, "org", empty), at(FolderScope, top, limits), at(KeyScope, elsewhere, empty)}, []string{
			`keys {"each":"key","tokens":10,"when":"provider.id == 'openai'"}`, `services {"usd":"1"}`, `team {"usd":"2"}`, `total {"usd":"3"}`}},
	} {
		inspection, err := InspectSources(test.sources, nil)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		var got []string
		items, _ := inspection.Effective["limits"].([]map[string]any)
		for _, item := range items {
			line := fmt.Sprint(item["name"], " ", encode(item["config"]))
			if skipped := item["skipped"]; skipped != nil {
				line += fmt.Sprint(" skipped by ", skipped)
			}
			got = append(got, line)
		}
		if !slices.Equal(got, test.want) {
			t.Errorf("%s:\n got %q\nwant %q", test.name, got, test.want)
		}
	}
}

// Every key of a kind is one entry of a list of keys. A key's own chain says its kind: a member's
// key has its member, and a service key has none.
func TestListsNameEveryKeyOfAKind(t *testing.T) {
	empty := ruleSource(t, `{}`)
	member := []ScopedSource{{Scope: RoleScope, ID: excludedFolder, Value: empty}, {Scope: MemberScope, ID: excludedMember, Value: empty}, {Scope: KeyScope, ID: excludedKey, Value: empty}}
	service := []ScopedSource{{Scope: KeyScope, ID: excludedKey, Value: empty}}
	page := []ScopedSource{{Scope: FolderScope, ID: excludedChild, Value: empty}}
	for _, test := range []struct {
		lists                                   string
		member, service, memberPage, folderPage bool
	}{
		{`"include":["key:member"]`, true, false, true, false},
		{`"include":["key:service"]`, false, true, false, false},
		{`"exclude":["key:member"]`, false, true, false, true},
		{`"exclude":["key:service"]`, true, false, true, true},
		{`"include":["key:member","key:service"]`, true, true, true, false},
		{`"include":["key:service","member:` + excludedMember + `"]`, true, true, true, false},
		{`"include":["key:member"],"exclude":["key:` + excludedKey + `"]`, false, false, true, false},
		{`"include":["folder:` + excludedChild + `"],"exclude":["key:service"]`, false, false, false, true},
	} {
		for _, kind := range []string{"rule", "limit"} {
			document := `{"rules":{"r":{` + test.lists + `,"input":{"asciiOnly":true}}}}`
			if kind == "limit" {
				document = `{"limits":{"r":{` + test.lists + `,"usd":"1"}}}`
			}
			source := ruleSource(t, document)
			for name, chain := range map[string]struct {
				below   []ScopedSource
				applies bool
			}{
				"a member key": {member, test.member}, "a service key": {service, test.service},
				// The page of a member holds no key, and all its keys are the member's.
				"a member's page": {member[:2], test.memberPage}, "a folder's page": {page, test.folderPage},
			} {
				config, err := ComposeSources(append([]ScopedSource{{Scope: OrganizationScope, ID: "org", Value: source}}, chain.below...))
				if err != nil {
					t.Fatal(err)
				}
				active, err := config.Activate(ruleValues{})
				if err != nil {
					t.Fatal(err)
				}
				if applies := active.Input != nil && active.Input.ASCIIOnly || len(active.ActiveLimits) == 1; applies != chain.applies {
					t.Errorf("a %s with %s for %s: applies %v", kind, test.lists, name, applies)
				}
			}
		}
	}
}
