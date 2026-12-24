package policy

import (
	"strings"
	"testing"
)

// namedValues are facts of a catalog whose names read the given aliases as IDs.
type namedValues struct {
	testValues
	names *Names
}

func (v namedValues) PolicyContext() *Context { return &Context{Names: v.names} }

func testNames(ids map[string]string) *Names {
	return NewNames(func(kind, name string) (string, bool) {
		id, ok := ids[kind+":"+name]
		return id, ok
	})
}

func TestRoutingListsReadAliasesAsTheirRecords(t *testing.T) {
	names := testNames(map[string]string{"provider:gcp": "google-cloud", "model:claude-4.5-haiku": "claude-haiku-4-5"})
	// The organization names Google Cloud by its alias and the key by its ID, so the lists share
	// it only once each resolves.
	org := ruleSource(t, `{"routing":{"providers":{"allow":["gcp","openai"]},"models":{"deny":["claude-4.5-haiku"]}}}`)
	key := ruleSource(t, `{"routing":{"providers":{"allow":["google-cloud"]}}}`)
	config, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: org}, {Scope: KeyScope, Value: key}})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name            string
		names           *Names
		model, provider string
		admitted        bool
	}{
		{"alias and ID name one provider", names, "gemini", "google-cloud", true},
		{"denied by an alias", names, "claude-haiku-4-5", "google-cloud", false},
		{"outside the key's list", names, "gemini", "openai", false},
		{"no catalog names", nil, "gemini", "google-cloud", false},
	} {
		if config.Routing.Admits(test.names, CandidateIDs{Model: test.model, Provider: test.provider}) != test.admitted {
			t.Errorf("%s: admitted=%v", test.name, !test.admitted)
		}
	}
	if origin, refused := config.ListsOrigin(names, CandidateIDs{Model: "claude-haiku-4-5", Provider: "google-cloud"}); !refused || origin.Source != 0 {
		t.Fatalf("deny by alias located at %+v, refused=%v", origin, refused)
	}
}

func TestExpressionsReadNamedConstantsByTheCatalogInUse(t *testing.T) {
	expression, err := CompileCEL(`provider.id == "gcp" && model.id in ["claude-4.5-haiku"] && "gemini" in model.groupIds && "provider:gcp" in request.model && request.model.exists(term, term == "model:claude-4.5-haiku")`)
	if err != nil {
		t.Fatal(err)
	}
	facts := testValues{
		"provider.id":    {Type: "string", String: "google-cloud"},
		"model.id":       {Type: "string", String: "claude-haiku-4-5"},
		"model.groupIds": {Type: "string_list", Strings: []string{"gemini-3"}},
		"request.model":  {Type: "string_list", Strings: []string{"provider:google-cloud", "model:claude-haiku-4-5"}},
	}
	current := testNames(map[string]string{
		"provider:gcp": "google-cloud", "model:claude-4.5-haiku": "claude-haiku-4-5", "group:gemini": "gemini-3",
	})
	// A later catalog that gives the alias to another record reads it as that record.
	renamed := testNames(map[string]string{
		"provider:gcp": "google-cloud-next", "model:claude-4.5-haiku": "claude-haiku-4-5", "group:gemini": "gemini-3",
	})
	for _, test := range []struct {
		name    string
		values  Values
		matched bool
	}{
		{"current catalog", namedValues{facts, current}, true},
		{"no catalog names", facts, false},
		{"alias moved to another record", namedValues{facts, renamed}, false},
		{"current catalog again", namedValues{facts, current}, true},
	} {
		known, matched, _, err := expression.Evaluate(test.values)
		if err != nil || !known || matched != test.matched {
			t.Errorf("%s: known=%v matched=%v err=%v", test.name, known, matched, err)
		}
	}
}

// A field holds IDs alone, and request.model holds terms that state their kind. A comparison that
// mixes them up could never match, so it fails at save and says what to write.
func TestExpressionsSayHowToNameARecord(t *testing.T) {
	for expression, advice := range map[string]string{
		`model.id == 'model:gpt-5.6-sol'`:               "model.id cannot be 'model:gpt-5.6-sol'; compare model.id with 'gpt-5.6-sol'",
		`model.id != 'group:claude'`:                    "model.id cannot be 'group:claude'; compare model.groupIds with 'claude'",
		`provider.id in ['openai', 'provider:azure']`:   "provider.id cannot be 'provider:azure'; compare provider.id with 'azure'",
		`'group:claude' in model.groupIds`:              "model.groupIds cannot be 'group:claude'; compare model.groupIds with 'claude'",
		`model.id == 'openai/gpt-5.6-sol'`:              "model.id cannot be 'openai/gpt-5.6-sol'; use a catalog ID",
		`model.groupIds == 'claude'`:                    "model.groupIds is a list. Write 'claude' in model.groupIds",
		`'claude' != model.groupIds`:                    "model.groupIds is a list. Write 'claude' in model.groupIds",
		`model.groupIds.contains('claude')`:             "model.groupIds is a list. Write 'claude' in model.groupIds",
		`request.model.startsWith('group:claude')`:      "request.model is a list. Write 'group:claude' in request.model",
		`request.model == 'provider:azure group:gpt-6'`: "request.model is a list",
		`'provider:azure group:gpt-6' in request.model`: "request.model cannot be 'provider:azure group:gpt-6'; use one term with its kind",
		`'gpt-6' in request.model`:                      "request.model cannot be 'gpt-6'; use one term with its kind, which is author, provider, route, model, group or deployment",
		`request.model.exists(term, term == 'gpt-6')`:   "request.model cannot be 'gpt-6'",
	} {
		if _, err := CompileCEL(expression); err == nil || !strings.Contains(err.Error(), advice) {
			t.Errorf("%s: %v, want %q", expression, err, advice)
		}
	}
	for _, expression := range []string{
		`'group:claude' in request.model`, `size(request.model) == 0`, `!('model:gpt-5.5' in request.model)`,
		`request.model.exists(term, term.startsWith('provider:'))`, `request.model.exists(term, term in ['group:claude', 'group:gpt'])`,
		`model.groupIds == ['claude', 'claude-opus']`, `'claude' in model.groupIds`,
	} {
		if _, err := CompileCEL(expression); err != nil {
			t.Errorf("%s: %v", expression, err)
		}
	}
}

// A list of groups takes a model that any of them holds, by any name of the group, and a denied
// group takes out the models that it shares with an allowed one.
func TestGroupListsReadEveryGroupOfAModel(t *testing.T) {
	names := testNames(map[string]string{"group:claude_opus": "claude-opus"})
	opus, sonnet, gpt := []string{"claude", "claude-opus"}, []string{"claude", "claude-sonnet"}, []string{"gpt"}
	for _, test := range []struct {
		name string
		// policies are the organization's and the key's routing.groups.
		policies [2]string
		// admitted says whether they admit Opus, Sonnet, a GPT model and a model in no group.
		admitted [4]bool
	}{
		{"none", [2]string{`{"deny":[]}`, `{"deny":[]}`}, [4]bool{true, true, true, true}},
		{"allowed", [2]string{`{"allow":["claude"]}`, `{"deny":[]}`}, [4]bool{true, true, false, false}},
		{"denied", [2]string{`{"deny":["claude"]}`, `{"deny":[]}`}, [4]bool{false, false, true, true}},
		{"denied inside an allowed one, by another spelling", [2]string{`{"allow":["claude","gpt"],"deny":["claude_opus"]}`, `{"deny":[]}`}, [4]bool{false, true, true, false}},
		{"a group inside the parent's", [2]string{`{"allow":["claude"]}`, `{"allow":["claude-sonnet","gpt"]}`}, [4]bool{false, true, false, false}},
		{"groups that share no model", [2]string{`{"allow":["claude"]}`, `{"allow":["gpt"]}`}, [4]bool{false, false, false, false}},
		{"a group that the catalog does not list", [2]string{`{"allow":["claude-2030"]}`, `{"deny":[]}`}, [4]bool{false, false, false, false}},
	} {
		var sources []ScopedSource
		for index, scope := range []Scope{OrganizationScope, KeyScope} {
			sources = append(sources, ScopedSource{Scope: scope, Value: ruleSource(t, `{"routing":{"groups":`+test.policies[index]+`}}`)})
		}
		config, err := ComposeSources(sources)
		if err != nil {
			t.Fatal(err)
		}
		for index, groups := range [][]string{opus, sonnet, gpt, nil} {
			ids := CandidateIDs{Model: "model", Groups: groups}
			if got := config.Routing.Admits(names, ids); got != test.admitted[index] {
				t.Errorf("%s: %q admitted=%v", test.name, groups, got)
			}
			if _, refused := config.ListsOrigin(names, ids); refused == test.admitted[index] {
				t.Errorf("%s: %q refused=%v by a policy", test.name, groups, refused)
			}
		}
	}
}
