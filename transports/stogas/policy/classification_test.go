package policy

import (
	"crypto/rand"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestClassificationRequirementsAndDefaults(t *testing.T) {
	required := func(names string) string { return `{"classification":[` + names + `]}` }
	byDefault := func(names string) string {
		return `{"rules":{"classify":{"mode":"default","classification":[` + names + `]}}}`
	}
	for _, tc := range []struct {
		name    string
		sources []string
		want    []string
	}{
		{"omitted", []string{`{}`}, nil},
		{"default", []string{byDefault(`"language"`)}, []string{ClassifierLanguage}},
		{"an empty requirement replaces the default", []string{byDefault(`"language"`), required(``)}, []string{}},
		{"another section's requirement", []string{byDefault(`"language"`), `{"promptCaching":"off"}`}, []string{ClassifierLanguage}},
		// Each policy adds its classifiers, so an empty list never removes another policy's requirement.
		{"requirements join", []string{required(`"language"`), required(`"hidden_characters"`), required(``)}, []string{ClassifierHiddenCharacters, ClassifierLanguage}},
		{"defaults of one policy join", []string{`{"rules":{"a":{"mode":"default","classification":["hidden_characters"]},"b":{"mode":"default","classification":["language"]}}}`}, []string{ClassifierHiddenCharacters, ClassifierLanguage}},
		{"a nearer default replaces the others", []string{byDefault(`"language","hidden_characters"`), byDefault(`"hidden_characters"`)}, []string{ClassifierHiddenCharacters}},
		{"a nearer empty default replaces the others", []string{byDefault(`"language"`), byDefault(``)}, []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sources := []ScopedSource{{Scope: OrganizationScope, Value: ruleSource(t, `{}`)}}
			for _, raw := range tc.sources {
				sources = append(sources, ScopedSource{Scope: FolderScope, Value: ruleSource(t, raw)})
			}
			combined, err := ComposeSources(sources)
			if err != nil {
				t.Fatal(err)
			}
			active, err := combined.Activate(ruleValues{})
			if err != nil {
				t.Fatal(err)
			}
			if got := active.Classification(); !slices.Equal(got, tc.want) {
				t.Fatalf("classifiers = %q, want %q", got, tc.want)
			}
			// The combined policy tells an empty list, which replaces defaults, from a section that no policy sets.
			if got := shownProcessing(t, active); !slices.Equal(got.Classification(), tc.want) || (got.Processing.Classification == nil) != (tc.want == nil) {
				t.Fatalf("inspection gives %#v, and execution %q", got.Processing.Classification, tc.want)
			}
		})
	}
}

func TestClassificationTakesOnlyItsClassifiers(t *testing.T) {
	for _, value := range []string{`null`, `true`, `"language"`, `{}`, `["Language"]`, `["code"]`, `["language","language"]`, `[null]`, `[""]`} {
		if _, err := CompileSource([]byte(`{"classification":` + value + `}`)); err == nil {
			t.Errorf("accepted %s", value)
		}
	}
	for _, value := range []string{`[]`, `["language"]`, `["hidden_characters","language"]`} {
		if _, err := CompileSource([]byte(`{"classification":` + value + `}`)); err != nil {
			t.Errorf("refused %s: %v", value, err)
		}
	}
}

// asks is a model of a classification that sets one key, with "a" and "b" as its values.
func asks(model, key string) string {
	return `{"model":"` + model + `","metadata":{"` + key + `":["a","b"]}}`
}

func TestModelsOfAClassification(t *testing.T) {
	classify := func(entries ...string) string {
		return `{"classification":[` + strings.Join(entries, ",") + `]}`
	}
	byDefault := func(entries ...string) string {
		return `{"rules":{"classify":{"mode":"default",` + classify(entries...)[1:] + `}}`
	}
	for _, tc := range []struct {
		name string
		// The policies of the organization, a folder and a key.
		organization, folder, key string
		want                      []string
	}{
		{"none", `{}`, `{}`, `{}`, nil},
		{"the chain's order, broadest first", classify(asks("z", "one")), classify(asks("a", "two")), classify(asks("m", "three")), []string{"z", "a", "m"}},
		{"beside the gateway's own", classify(`"language"`, asks("z", "one")), `{}`, classify(asks("a", "two"), `"language"`), []string{"z", "a"}},
		{"an equal one once", classify(asks("z", "one")), classify(asks("z", "one")), classify(asks("z", "two")), []string{"z", "z"}},
		{"a rule at the place of its policy", `{"rules":{"r":` + classify(asks("z", "one")) + `}}`, classify(asks("a", "two")), `{}`, []string{"z", "a"}},
		{"a default", byDefault(asks("z", "one")), `{}`, `{}`, []string{"z"}},
		{"an empty list replaces a default", byDefault(asks("z", "one")), `{}`, classify(), nil},
		{"a nearer default replaces a farther one", byDefault(asks("z", "one")), `{}`, byDefault(asks("a", "two")), []string{"a"}},
		{"an empty list keeps a requirement", classify(asks("z", "one")), `{}`, classify(), []string{"z"}},
		{"a requirement of the key", `{"metadata":{"one":"x"}}`, classify(asks("z", "one")), classify(asks("a", "two")), []string{"a"}},
		{"a requirement of one of two keys", `{"metadata":{"one":"x"}}`, classify(`{"model":"z","metadata":{"one":["a","b"],"two":["a","b"]}}`), `{}`, []string{"z"}},
		{"a requirement below", classify(asks("z", "one")), `{}`, `{"metadata":{"one":"x"}}`, nil},
		{"a default of the key", `{"rules":{"label":{"mode":"default","metadata":{"one":"unknown"}}},` + classify(asks("z", "one"))[1:], `{}`, `{}`, []string{"z"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			active := activated(t, tc.organization, tc.folder, tc.key)
			var got []string
			for _, model := range active.ModelClassifiers() {
				got = append(got, model.Model)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("models %q, want %q", got, tc.want)
			}
		})
	}
}

// activated is the chain of an organization, a folder and a key with these policies.
func activated(t *testing.T, organization, folder, key string) *Config {
	t.Helper()
	combined, err := ComposeSources([]ScopedSource{
		{Scope: OrganizationScope, Value: ruleSource(t, organization)},
		{Scope: FolderScope, ID: "folder", Value: ruleSource(t, folder)},
		{Scope: KeyScope, ID: "key", Value: ruleSource(t, key)},
	})
	if err != nil {
		t.Fatal(err)
	}
	active, err := combined.Activate(ruleValues{})
	if err != nil {
		t.Fatal(err)
	}
	return active
}

func TestAnswersOfModelsJoinTheMetadata(t *testing.T) {
	active := activated(t, `{"metadata":{"team":"support"}}`, `{"rules":{"label":{"mode":"default","metadata":{"intent":"unknown","plan":"free"}}}}`, `{}`)
	sent := map[string]string{"intent": "sent", "user": "ada"}
	recorded := active.PolicyMetadata().Record(sent)
	before := maps.Clone(recorded)
	for _, tc := range []struct {
		name    string
		answers []map[string]string
		want    map[string]string
	}{
		{"none", nil, map[string]string{"team": "support", "intent": "sent", "plan": "free", "user": "ada"}},
		{"no answer", []map[string]string{nil, {}}, map[string]string{"team": "support", "intent": "sent", "plan": "free", "user": "ada"}},
		{"replaces what the request sent and a default", []map[string]string{{"intent": "question", "plan": "pro"}}, map[string]string{"team": "support", "intent": "question", "plan": "pro", "user": "ada"}},
		{"never a requirement", []map[string]string{{"team": "sales", "tone": "calm"}}, map[string]string{"team": "support", "intent": "sent", "plan": "free", "user": "ada", "tone": "calm"}},
		{"the first one holds", []map[string]string{{"intent": "question"}, {"intent": "refund", "tone": "calm"}}, map[string]string{"team": "support", "intent": "question", "plan": "free", "user": "ada", "tone": "calm"}},
	} {
		if got := active.PolicyMetadata().Classify(recorded, tc.answers); !maps.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
		if !maps.Equal(recorded, before) {
			t.Fatalf("%s changed the recorded pairs to %v", tc.name, recorded)
		}
	}
	// A request without metadata, under policies that set none.
	if got := (PolicyMetadata{}).Classify(nil, []map[string]string{{"intent": "question"}}); !maps.Equal(got, map[string]string{"intent": "question"}) {
		t.Errorf("without metadata: %v", got)
	}
}

// What a policy says about the customer's own models and services does not apply to the gateway's question, and every
// limit does.
func TestPoliciesOfAClassifiersRequest(t *testing.T) {
	const everything = `"classification":["language",{"model":"m","metadata":{"intent":["a","b"]}}],"instructions":{"text":"Answer in German."},` +
		`"screening":{"services":[{"url":"https://check.example/"}]},"promptCaching":"1h","redaction":{"presets":["email_address"]},` +
		`"export":{"destinations":[{"url":"https://logs.example/"}]},"textExtraction":{"pdf":"always"},"padding":"on"`
	for _, tc := range []struct{ name, organization, key string }{
		{"of the policies", `{` + everything + `,"routing":{"filter":"provider.id == 'openai'"}}`, `{"access":{"transports":{"deny":["https"]}}}`},
		{"of a rule", `{"rules":{"r":{` + everything + `,"routing":{"filter":"provider.id == 'openai'"}}}}`, `{"access":{"transports":{"deny":["https"]}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			active := activated(t, tc.organization, `{}`, tc.key)
			own := active.ForClassifier()
			if own.Classification() != nil || own.ModelClassifiers() != nil || own.Instructions() != "" || own.ScreeningConfig() != nil || own.PromptCaching() != "" {
				t.Fatalf("still applies: %v %v %q %v %q", own.Classification(), own.ModelClassifiers(), own.Instructions(), own.ScreeningConfig(), own.PromptCaching())
			}
			if own.ExportConfig() == nil || own.InputCheck() != "redaction" || own.TextExtraction() == nil || own.Padding() != "on" ||
				own.Access != active.Access || !reflect.DeepEqual(own.Routing, active.Routing) {
				t.Fatalf("lost a section: %+v", own)
			}
			if name, _, found := own.RequestCheck(); !found || name != "redaction" {
				t.Fatalf("checks %q", name)
			}
			if len(own.RefusingSettings()) != 0 || len(active.RefusingSettings()) == 0 {
				t.Fatal("a screening service can still block the question")
			}
			if len(active.ModelClassifiers()) != 1 || active.Instructions() == "" || active.ScreeningConfig() == nil || active.PromptCaching() == "" {
				t.Fatal("the request's own policies changed")
			}
		})
	}
}

func TestClassifiersRequestIsSmallAndShort(t *testing.T) {
	for _, tc := range []struct {
		name, policy string
		effort       string
		tokens       int
		seconds      int
	}{
		{"without caps", `{}`, "low", 0, 30},
		{"wider caps", `{"output":{"maxTokens":9000,"maxReasoningEffort":"high"},"timeouts":{"totalSeconds":600}}`, "low", 9000, 30},
		{"lower caps", `{"output":{"maxReasoningEffort":"minimal"},"timeouts":{"totalSeconds":5,"outputIdleSeconds":3}}`, "minimal", 0, 5},
		{"a block", `{"output":{"maxTokens":100,"maxReasoningEffort":"low","onExceed":"block"}}`, "low", 100, 30},
	} {
		active := activated(t, tc.policy, `{}`, `{}`)
		saved, _ := json.Marshal([]any{active.Output, active.Timeouts})
		own := active.ForClassifier()
		tokens := 0
		if own.Output.MaxTokens != nil {
			tokens = *own.Output.MaxTokens
		}
		if own.Output.MaxReasoningEffort != tc.effort || tokens != tc.tokens || own.Output.Blocks() || *own.Timeouts.TotalSeconds != tc.seconds {
			t.Errorf("%s: %+v %d tokens, %d seconds", tc.name, own.Output, tokens, *own.Timeouts.TotalSeconds)
		}
		if after, _ := json.Marshal([]any{active.Output, active.Timeouts}); string(after) != string(saved) {
			t.Errorf("%s changed the request's own caps from %s to %s", tc.name, saved, after)
		}
	}
}

// An encrypted section that says nothing about the question needs no key for it.
func TestClassifiersRequestNeedsOnlyTheKeysOfItsSections(t *testing.T) {
	root := make([]byte, 32)
	rand.Read(root)
	instructions := sealTest(t, root, "org", "policy/instructions/text", `"Answer in German."`)
	patterns := sealTest(t, root, "org", "policy/redaction/customPattern", `"EMP-[0-9]{6}"`)
	for _, tc := range []struct {
		name, policy string
		sections     int
	}{
		{"instructions", `{"instructions":{"text":` + instructions + `}}`, 0},
		{"instructions and a redaction", `{"instructions":{"text":` + instructions + `},"redaction":{"customPattern":` + patterns + `}}`, 1},
	} {
		active := activated(t, tc.policy, `{}`, `{}`)
		own := active.ForClassifier()
		if len(active.ActiveEncryptedSections) != 1 || len(own.ActiveEncryptedSections) != tc.sections {
			t.Fatalf("%s: %d encrypted sections, %d of the question", tc.name, len(active.ActiveEncryptedSections), len(own.ActiveEncryptedSections))
		}
		if tc.sections > 0 && own.ActiveEncryptedSections[0].Units != permissionRedaction {
			t.Errorf("%s: units %b", tc.name, own.ActiveEncryptedSections[0].Units)
		}
		if active.ActiveEncryptedSections[0].Units&permissionInstructions == 0 {
			t.Errorf("%s: the request's own section changed", tc.name)
		}
	}
}

func TestOnlyTheLineOfPoliciesAsksModels(t *testing.T) {
	for _, policy := range []string{`{"classification":[` + asks("m", "intent") + `]}`, `{"rules":{"r":{"when":"request.store","classification":[` + asks("m", "intent") + `]}}}`} {
		source := ruleSource(t, policy)
		for _, scope := range []Scope{OrganizationScope, FolderScope, KeyScope, RequestScope} {
			if err := (ScopedSource{Scope: scope, Value: source}).Fits(); err != nil {
				t.Errorf("%s: %v", scope, err)
			}
		}
		for _, scope := range []Scope{RoleScope, MemberScope, CredentialScope} {
			want := "The policy of a " + string(scope) + " cannot use a model in its classification"
			if err := (ScopedSource{Scope: scope, Value: source}).Fits(); err == nil || err.Error() != want {
				t.Errorf("%s: %v", scope, err)
			}
			if err := (ScopedSource{Scope: scope, Value: ruleSource(t, `{"classification":["language"]}`)}).Fits(); err != nil {
				t.Errorf("%s without a model: %v", scope, err)
			}
		}
	}
}
