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
	expression, err := compileCEL(`provider.id == "gcp" && model.id in ["claude-4.5-haiku"] && "gemini" in model.groupIds && "provider:gcp" in request.model && request.model.exists(term, term == "model:claude-4.5-haiku")`)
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
		`model.id == 'model:gpt-5.6-sol'`:               "model.id is never 'model:gpt-5.6-sol'. Compare model.id with 'gpt-5.6-sol'",
		`model.id != 'group:claude'`:                    "model.id is never 'group:claude'. Compare model.groupIds with 'claude'",
		`model.id != 'Group:Claude'`:                    "model.id is never 'Group:Claude'. Compare model.groupIds with 'claude'",
		`provider.id in ['openai', 'provider:azure']`:   "provider.id is never 'provider:azure'. Compare provider.id with 'azure'",
		`'group:claude' in model.groupIds`:              "model.groupIds is never 'group:claude'. Compare model.groupIds with 'claude'",
		`'model:glm-5' in model.baseModelIds`:           "model.baseModelIds is never 'model:glm-5'. Compare model.baseModelIds with 'glm-5'",
		`'author:z-ai' in model.originAuthorIds`:        "model.originAuthorIds is never 'author:z-ai'. Compare model.originAuthorIds with 'z-ai'",
		`'group:glm' in model.baseModelIds`:             "model.baseModelIds is never 'group:glm'. Compare model.groupIds with 'glm'",
		`model.id == 'openai/gpt-5.6-sol'`:              "model.id is never 'openai/gpt-5.6-sol'. Use an ID with lowercase letters, digits, '.', '_' and '-'",
		`model.groupIds == 'claude'`:                    "model.groupIds is a list. Write 'claude' in model.groupIds",
		`'claude' != model.groupIds`:                    "model.groupIds is a list. Write 'claude' in model.groupIds",
		`model.groupIds.contains('claude')`:             "model.groupIds is a list. Write 'claude' in model.groupIds",
		`request.model.startsWith('group:claude')`:      "request.model is a list. Write 'group:claude' in request.model",
		`request.model == 'provider:azure group:gpt-6'`: "request.model is a list",
		`'provider:azure group:gpt-6' in request.model`: "request.model is never 'provider:azure group:gpt-6'. Use a kind and an ID, such as 'model:gpt-5.6-sol' or 'group:claude'",
		`'gpt-6' in request.model`:                      "request.model is never 'gpt-6'. Use a kind and an ID, such as 'model:gpt-5.6-sol' or 'group:claude'",
		`request.model.exists(term, term == 'gpt-6')`:   "request.model is never 'gpt-6'",
	} {
		if _, err := compileCEL(expression); err == nil || !strings.Contains(err.Error(), advice) {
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
		if _, err := compileCEL(expression); err != nil {
			t.Errorf("%s: %v", expression, err)
		}
	}
}
