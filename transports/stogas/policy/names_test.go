package policy

import (
	"testing"
	"time"
)

// namedValues are facts of a catalog whose names read the given aliases as IDs.
type namedValues struct {
	testValues
	names *Names
}

func (v namedValues) PolicyNames() *Names { return v.names }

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
		if config.Routing.Admits(test.names, "author", test.model, "deployment", "route", test.provider) != test.admitted {
			t.Errorf("%s: admitted=%v", test.name, !test.admitted)
		}
	}
	if origin, refused := config.ListsOrigin(names, "author", "claude-haiku-4-5", "deployment", "route", "google-cloud"); !refused || origin.Source != 0 {
		t.Fatalf("deny by alias located at %+v, refused=%v", origin, refused)
	}
}

func TestExpressionsReadNamedConstantsByTheCatalogInUse(t *testing.T) {
	expression, err := CompileCEL(`provider.id == "gcp" && model.id in ["claude-4.5-haiku"] && "gemini" in model.groupIds && request.model == "provider:gcp model:claude-4.5-haiku"`)
	if err != nil {
		t.Fatal(err)
	}
	facts := testValues{
		"provider.id":    {Type: "string", String: "google-cloud"},
		"model.id":       {Type: "string", String: "claude-haiku-4-5"},
		"model.groupIds": {Type: "string_list", Strings: []string{"gemini-3"}},
		"request.model":  {Type: "string", String: "provider:google-cloud model:claude-haiku-4-5"},
	}
	current := testNames(map[string]string{
		"provider:gcp": "google-cloud", "model:claude-4.5-haiku": "claude-haiku-4-5", "group:gemini": "gemini-3",
	})
	// A later catalog that gives the alias to another record reads it as that record.
	renamed := testNames(map[string]string{
		"provider:gcp": "google-cloud-next", "model:claude-4.5-haiku": "claude-haiku-4-5", "group:gemini": "gemini-3",
	})
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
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
		known, matched, _, err := expression.Evaluate(test.values, now)
		if err != nil || !known || matched != test.matched {
			t.Errorf("%s: known=%v matched=%v err=%v", test.name, known, matched, err)
		}
	}
}
