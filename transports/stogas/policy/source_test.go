package policy

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
	"github.com/maximhq/bifrost/transports/stogas/plugins/redaction"
)

func FuzzSourceCanonicalIdentity(f *testing.F) {
	for _, seed := range []string{
		`{}`,
		`{"limits":{"numbers":[-0,1e-7,1e21,9007199254740993,333333333.33333329]}}`,
		`{"limits":{"\ue000":"<>&\u2028","\ud83d\ude00":"é"}}`,
		`{"input":{"asciiOnly":true,"asciiOnly":false}}`,
		`{"limits":{"value":"\ud800"}}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		before := bytes.Clone(raw)
		document, err := ParseSourceDocument(raw)
		if !bytes.Equal(raw, before) {
			t.Fatal("parsing mutated the caller's source")
		}
		if err != nil {
			return
		}
		canonical, err := jsoncanonicalizer.Transform(raw)
		if err != nil || !bytes.Equal(document.CanonicalJSON(), append(canonical, '\n')) {
			t.Fatalf("canonical identity differs from independent JCS implementation: %v", err)
		}
	})
}

// Control keeps each saved revision under this hash in policy_version.sha512, and
// a log's hash finds that revision only while both sides match these vectors.
func TestSourceDigestsMatchSharedVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/canonical-sha512.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Valid []struct {
			Name      string `json:"name"`
			JSON      string `json:"json"`
			Canonical string `json:"canonical"`
			SHA512    string `json:"sha512"`
		} `json:"valid"`
		Invalid []struct {
			Name string `json:"name"`
			JSON string `json:"json"`
		} `json:"invalid"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, vector := range vectors.Valid {
		document, err := ParseSourceDocument([]byte(vector.JSON))
		if err != nil {
			t.Fatalf("%s: %v", vector.Name, err)
		}
		independent, err := jsoncanonicalizer.Transform([]byte(vector.JSON))
		sum := sha512.Sum512([]byte(vector.Canonical))
		if err != nil || string(independent) != vector.Canonical || string(document.CanonicalJSON()) != vector.Canonical+"\n" ||
			hex.EncodeToString(sum[:]) != vector.SHA512 || document.Digest() != vector.SHA512 {
			t.Fatalf("%s: canonical form or digest differs from the shared vector", vector.Name)
		}
	}
	for _, vector := range vectors.Invalid {
		if _, err := ParseSourceDocument([]byte(vector.JSON)); err == nil {
			t.Fatalf("%s: accepted", vector.Name)
		}
	}
}

func TestSavedSourceCompositionMatchesCompilerCorpus(t *testing.T) {
	raw, err := os.ReadFile("testdata/source-policies.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus []struct {
		Name    string
		Sources [3]json.RawMessage
		// IDs name the three resources where a rule excludes one.
		IDs      [3]string
		Digest   string
		Compiled json.RawMessage
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	for _, row := range corpus {
		t.Run(row.Name, func(t *testing.T) {
			var sources []ScopedSource
			for i, document := range row.Sources {
				if string(document) == "null" {
					continue
				}
				value, compileErr := CompileSource(document)
				err = compileErr
				sources = append(sources, ScopedSource{Scope: []Scope{OrganizationScope, FolderScope, KeyScope}[i], ID: row.IDs[i], Value: value})
				if err != nil {
					t.Fatal(err)
				}
			}
			if got := ChainDigest(sources); got != row.Digest {
				t.Fatalf("digest=%s want=%s", got, row.Digest)
			}
			got, err := ComposeSources(sources)
			if err != nil {
				t.Fatal(err)
			}
			// Materialize only in the test to compare the old flat execution contract.
			// Runtime retains references to these sections and their individual matchers.
			if len(got.PluginSources) > 0 {
				p := &Redaction{Presets: []string{}}
				presets, patterns := map[string]bool{}, map[string]bool{}
				for _, part := range got.PluginSources {
					r := part.Redaction
					for _, s := range r.Presets {
						presets[s] = true
					}
					for _, s := range r.CustomPatterns {
						patterns[s] = true
					}
					p.Literals = append(p.Literals, r.Literals...)
				}
				for s := range presets {
					p.Presets = append(p.Presets, s)
				}
				for s := range patterns {
					p.CustomPatterns = append(p.CustomPatterns, s)
				}
				sort.Strings(p.Presets)
				sort.Strings(p.CustomPatterns)
				p.Literals = redaction.NormalizeLiterals(p.Literals)
				got.Plugins = &Plugins{Redaction: p}
			}
			actualJSON, _ := json.Marshal(got)
			expectedJSON := row.Compiled
			var a, b any
			json.Unmarshal(actualJSON, &a)
			json.Unmarshal(expectedJSON, &b)
			if !reflect.DeepEqual(a, b) {
				t.Fatalf("actual %s\nexpected %s", actualJSON, expectedJSON)
			}
		})
	}
}

func TestSavedSourceRejectsMalformedRuntimePolicy(t *testing.T) {
	for _, raw := range []string{
		`null`, `{"version":1}`, `{"version":2}`, `{"version":1,"version":1}`,
		`{"routing":null}`, `{"plugins":{"redaction":null}}`,
		`{"plugins":{"redaction":{"presets":null}}}`,
		`{"plugins":{"redaction":{"invented":true}}}`,
		`{"plugins":{"redaction":{"email_address":true}}}`,
		`{"plugins":{"redaction":{"presets":[]}}}`,
		`{"plugins":{"redaction":{"presets":["invented"]}}}`,
		`{"plugins":{"redaction":{"presets":["email_address","email_address"]}}}`,
		`{"plugins":{"redaction":{"Presets":["email_address"]}}}`,
		`{"routing":{"sortOverridable":false}}`,
		`{"routing":{"filter":"unknown == 1"}}`,
		`{"routing":{"retries":-1}}`, `{"routing":{"retries":4}}`, `{"routing":{"retries":1.5}}`, `{"routing":{"retries":null}}`,
		`{"routing":{"fallbacks":-1}}`, `{"routing":{"fallbacks":3}}`, `{"routing":{"fallbacks":null}}`,
		`{"routing":{"fallbacks":{"maxPreDispatchCandidates":2}}}`,
		`{"routing":{"fallbackOrder":"account"}}`, `{"routing":{"fallbackOrder":""}}`, `{"routing":{"fallbackOrder":null}}`, `{"routing":{"fallbackOrder":1}}`,
		// A model belongs to several groups, and every candidate of a request for a group shares it.
		`{"routing":{"fallbackOrder":"groups"}}`,
		`{"routing":{"sort":[{"deployments":[]}]}}`, `{"routing":{"sort":[{"deployments":["deployment","deployment"]}]}}`,
		`{"routing":{"sort":[{"deployments":["provider/model"]}]}}`, `{"routing":{"sort":[{"deployments":"deployment"}]}}`,
		`{"routing":{"sort":[{"by":"provider.id","direction":"up"}]}}`,
		`{"routing":{"sort":[{"by":"random()","direction":"asc"}]}}`,
		`{"routing":{"sort":[{"by":"random()"},{"by":"provider.id"}]}}`,
		`{"routing":{"sort":[{"by":"random() + 1"}]}}`, `{"routing":{"sort":[{"by":"random(random())"}]}}`,
		`{"routing":{"sort":[{"by":"random('3')"}]}}`, `{"routing":{"sort":[{"by":"random(1, 2)"}]}}`,
		`{"routing":{"sort":[{"by":"provider.random()"}]}}`,
		`{"routing":{"filter":"random() == 1"}}`, `{"rules":{"r":{"when":"random() > 0","routing":{"retries":1}}}}`,
		`{"timeouts":{"totalSeconds":0}}`, `{"timeouts":{"outputIdleSeconds":3601}}`,
		`{"timeouts":{"totalSeconds":1.5}}`, `{"timeouts":{"outputIdleSeconds":null}}`,
		`{"delegation":{"requests":"yes"}}`,
		`{"plugins":{"redaction":{"literals":[]}}}`,
		`{"plugins":{"redaction":{"literals":[{"values":[]}]}}}`,
		`{"plugins":{"redaction":{"literals":[{"values":["abcdefgh","short"],"fuzzy":true}]}}}`,
		`{"plugins":{"redaction":{"literals":[{"values":["abcdefgh"],"fuzzy":true,"wholeWord":false}]}}}`,
		`{"unexpected":true}`,
		`{"enabled":false}`, `{"expiresAt":"2027-01-01T00:00:00Z"}`,
		`{"plugins":{"redaction":{"literals":[{"text":"foo","surprise":true}]}}}`,
	} {
		if _, err := CompileSource([]byte(raw)); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	if _, err := ParseSourceDocument([]byte(strings.Repeat(" ", 2*MaxSourceBytes+1))); err == nil {
		t.Fatal("accepted oversized source")
	}
}

func TestCompositionKeepsParentsImmutableAndChecksCombinedLimits(t *testing.T) {
	org, err := CompileSource([]byte(`{"routing":{"filter": "provider.id == \"openai\""},"plugins":{"redaction":{"customPattern":"ABCD"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	key, err := CompileSource([]byte(`{"delegation":{"requests":["routing"]},"routing":{"filter": "model.id == \"model\"", "sort": [{"by":"provider.id","direction":"asc"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal(org.Config)
	combined, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: org}, {Scope: KeyScope, Value: key}})
	if err != nil {
		t.Fatal(err)
	}
	if combined.PluginSources[0] != org.Config.Plugins || combined.Routing.Query.Filters[0] != org.Config.Routing.Query.Filters[0] {
		t.Fatal("parent data was copied")
	}
	_, err = applyRequestJSON(combined, []byte(`{"routing":{"filter": "deployment.contextWindowTokens < 1000"}}`))
	if err != nil {
		t.Fatal(err)
	}
	after, _ := json.Marshal(org.Config)
	if string(before) != string(after) {
		t.Fatal("request changed parent")
	}
	for _, sources := range [][]ScopedSource{
		{{Scope: KeyScope, Value: key}},
		{{Scope: OrganizationScope}, {Scope: KeyScope, Value: key}},
		{{Scope: OrganizationScope, Value: org}, {Scope: KeyScope}},
		{{Scope: OrganizationScope, Value: org}, {Scope: Scope("unknown"), Value: key}, {Scope: KeyScope, Value: key}},
	} {
		if _, err := ComposeSources(sources); err == nil {
			t.Fatal("missing or invalid scope accepted")
		}
	}
	if _, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: org}}); err != nil {
		t.Fatalf("organization preview failed: %v", err)
	}
	forbidden, _ := CompileSource([]byte(`{"delegation":{"keys":true}}`))
	if _, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: org}, {Scope: KeyScope, Value: forbidden}}); err == nil {
		t.Fatal("key delegated editing")
	}
}

// A limit counts each of a unit smaller than its policy's own resource, in the policy itself and in
// its rules, so the editor shows a limit that a scope cannot hold before anyone saves it.
func TestALimitCountsEachOfAUnitBelowItsScope(t *testing.T) {
	allowed := map[Scope][]string{
		OrganizationScope: {"folder", "member", "key"}, FolderScope: {"folder", "member", "key"},
		CredentialScope: {"folder", "member", "key"}, RoleScope: {"member", "key"}, MemberScope: {"key"}, KeyScope: nil,
	}
	for scope, units := range allowed {
		for _, each := range []string{"folder", "member", "key"} {
			for _, raw := range []string{
				`{"limits":{"cap":{"usd":"1","each":"` + each + `"}}}`,
				`{"rules":{"openai":{"when":"provider.id == 'openai'","limits":{"cap":{"usd":"1","each":"` + each + `"}}}}}`,
			} {
				_, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: &Source{Config: &Config{}}}, {Scope: scope, Value: ruleSource(t, raw)}})
				if want := "policies cannot set a limit for each " + each; strings.Contains(strings.Join(units, " "), each) && err != nil ||
					!strings.Contains(strings.Join(units, " "), each) && (err == nil || !strings.HasSuffix(err.Error(), want)) {
					t.Errorf("%s policy %s: %v", scope, raw, err)
				}
			}
		}
	}
	// A limit without each, or one that Control refuses for its shape, sets nothing that a scope bounds.
	for _, raw := range []string{`{"limits":{"cap":{"usd":"1"}}}`, `{"limits":{"cap":{"usd":"1","each":7}}}`} {
		if _, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: &Source{Config: &Config{}}}, {Scope: KeyScope, Value: ruleSource(t, raw)}}); err != nil {
			t.Errorf("key policy %s: %v", raw, err)
		}
	}
}
