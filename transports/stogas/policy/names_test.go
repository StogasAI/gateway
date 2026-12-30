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
		`model.id != 'Group:Claude'`:                    "model.id cannot be 'Group:Claude'; compare model.groupIds with 'claude'",
		`provider.id in ['openai', 'provider:azure']`:   "provider.id cannot be 'provider:azure'; compare provider.id with 'azure'",
		`'group:claude' in model.groupIds`:              "model.groupIds cannot be 'group:claude'; compare model.groupIds with 'claude'",
		`'model:glm-5' in model.baseModelIds`:           "model.baseModelIds cannot be 'model:glm-5'; compare model.baseModelIds with 'glm-5'",
		`'author:z-ai' in model.originAuthorIds`:        "model.originAuthorIds cannot be 'author:z-ai'; compare model.originAuthorIds with 'z-ai'",
		`'group:glm' in model.baseModelIds`:             "model.baseModelIds cannot be 'group:glm'; compare model.groupIds with 'glm'",
		`model.id == 'openai/gpt-5.6-sol'`:              "model.id cannot be 'openai/gpt-5.6-sol'; use a catalog ID",
		`model.groupIds == 'claude'`:                    "model.groupIds is a list, so write 'claude' in model.groupIds, or test each item, as in model.groupIds.exists(item, item == 'claude')",
		`'claude' != model.groupIds`:                    "model.groupIds is a list, so write 'claude' in model.groupIds, or test each item, as in model.groupIds.exists(item, item == 'claude')",
		`model.groupIds.contains('claude')`:             "model.groupIds is a list, so write 'claude' in model.groupIds, or test each item, as in model.groupIds.exists(item, item == 'claude')",
		`request.model.startsWith('group:claude')`:      "request.model is a list, so write 'group:claude' in request.model, or test each item, as in request.model.exists(item, item == 'group:claude')",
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
		// The name of a record ignores case, as in a list.
		`model.id == 'GPT-5_5'`, `provider.id in ['Azure', 'AWS']`, `'Group:Claude' in request.model`,
	} {
		if _, err := CompileCEL(expression); err != nil {
			t.Errorf("%s: %v", expression, err)
		}
	}
}
