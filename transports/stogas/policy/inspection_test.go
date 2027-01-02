package policy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction/redactionconfig"
)

// inspectSources composes stored sources as the policy compiler's host does, one at a time.
func inspectSources(entries []InspectionSource, edit *InspectionEdit) (*Inspection, error) {
	inspector := NewInspector(edit)
	for _, entry := range entries {
		if err := inspector.Add(entry); err != nil {
			return nil, err
		}
	}
	return inspector.Finish()
}

func TestInspectionAtSavedResourceScopes(t *testing.T) {
	root := InspectionSource{Scope: OrganizationScope, ID: "org", Config: json.RawMessage(`{"input":{"asciiOnly":true}}`)}
	for _, scope := range []Scope{OrganizationScope, FolderScope, RoleScope, MemberScope, CredentialScope} {
		t.Run(string(scope), func(t *testing.T) {
			entries := []InspectionSource{root}
			if scope != OrganizationScope {
				entries = append(entries, InspectionSource{Scope: scope, ID: "resource", Config: json.RawMessage(`{"limits":{"total":{"tokens":50}}}`)})
			}
			result, err := inspectSources(entries, nil)
			if err != nil {
				t.Fatal(err)
			}
			if input, ok := result.Effective["input"].(*Input); !ok || !input.ASCIIOnly {
				t.Fatal("lost the organization requirement")
			}
			if scope != OrganizationScope {
				limits := result.Effective["limits"].([]map[string]any)
				if len(limits) != 1 || !reflect.DeepEqual(limits[0]["policy"], map[string]any{"scope": scope, "id": "resource"}) {
					t.Fatalf("lost counter identity: %v", limits)
				}
			}
		})
	}
	for _, entries := range [][]InspectionSource{nil, {{Scope: MemberScope, Config: root.Config}}} {
		if _, err := inspectSources(entries, nil); err == nil {
			t.Fatal("accepted sources without an organization")
		}
	}
}

func TestInspectionPreservesOpaqueSourcesWithoutChargingTheirEncodingToCompiledSize(t *testing.T) {
	envelope := customerkey.Envelope{
		Version: 1, KeyID: strings.Repeat("a", 128),
		Salt:  base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
		Nonce: base64.RawURLEncoding.EncodeToString(make([]byte, 12)),
		Blob:  base64.RawURLEncoding.EncodeToString(make([]byte, MaxSourceBytes-1024)),
	}
	encoded, _ := json.Marshal(map[string]any{"redaction": map[string]any{"encrypted": envelope}})
	entries := []InspectionSource{
		{Scope: OrganizationScope, Config: json.RawMessage(`{"redaction":{"presets":["email_address"]}}`)},
		{Scope: RoleScope, ID: "first", Config: encoded},
		{Scope: RoleScope, ID: "second", Config: encoded},
		{Scope: KeyScope, Config: json.RawMessage(`{}`)},
	}
	before, _ := json.Marshal(entries)
	result, err := inspectSources(entries, nil)
	if err != nil {
		t.Fatal(err)
	}
	opaque := result.Effective["uncheckedSections"].([]map[string]any)
	if len(opaque) != 2 || opaque[0]["policy"].(map[string]any)["id"] != "first" || opaque[1]["policy"].(map[string]any)["id"] != "second" {
		t.Fatalf("opaque identities changed: %v", opaque)
	}
	for _, item := range opaque {
		if config, named := item["config"]; item["section"] != "redaction" || !named || config != nil {
			t.Fatalf("the view has an encrypted section as %v", item)
		}
	}
	if redactions := result.Effective["redactions"].([]*redactionconfig.Config); len(redactions) != 1 || !slices.Equal(redactions[0].Presets, []string{"email_address"}) {
		t.Fatal("opaque sections displaced readable requirements")
	}
	after, _ := json.Marshal(entries)
	if string(before) != string(after) {
		t.Fatal("inspection mutated stored input")
	}
}

// Each source bounds its own decoded ciphertext. Sources at that bound
// combine, in the gateway and in the combined view.
func TestEncryptedSectionsNearTheSourceBoundCombine(t *testing.T) {
	for _, conditional := range []bool{false, true} {
		t.Run(fmt.Sprintf("conditional=%v", conditional), func(t *testing.T) {
			inspector := NewInspector(nil)
			var sources []ScopedSource
			for index := range 3 {
				envelope := customerkey.Envelope{Version: 1, KeyID: strings.Repeat("a", 128),
					Salt: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), Nonce: base64.RawURLEncoding.EncodeToString(make([]byte, 12)),
					Blob: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{byte(index)}, 250_000))}
				doc := map[string]any{"export": map[string]any{"encrypted": envelope}}
				if conditional {
					doc = map[string]any{"rules": map[string]any{"selected": doc}}
				}
				scope := RoleScope
				if index == 0 {
					scope = OrganizationScope
				}
				raw, _ := json.Marshal(doc)
				document, err := ParseSourceDocument(raw)
				if err != nil {
					t.Fatal(err)
				}
				source, err := document.compile(nil, &celCompiler{prepare: true})
				if err != nil {
					t.Fatal(err)
				}
				sources = append(sources, ScopedSource{Scope: scope, Value: source})
				if err := inspector.Add(InspectionSource{Scope: scope, ID: fmt.Sprint(index), Config: raw}); err != nil {
					t.Fatalf("source %d did not join the combined view: %v", index, err)
				}
				if _, err := ComposeSources(sources); err != nil {
					t.Fatalf("source %d did not combine: %v", index, err)
				}
			}
			if _, err := inspector.Finish(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestOpenedSourceKeepsReadableAndDecryptedSections(t *testing.T) {
	fixture, key := loadWebcryptoFixture(t)
	raw, _ := json.Marshal(map[string]any{"textExtraction": map[string]any{"text": "always"}, "redaction": map[string]any{"encrypted": fixture.Envelope}})
	document, err := ParseSourceDocument(raw)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := document.Open(fixture.OrganizationID, customerkey.Keys{"test": key})
	if err != nil {
		t.Fatal(err)
	}
	processing := opened.Config.Processing
	if processing == nil || processing.Redaction == nil || processing.TextExtraction["text"] != TextExtractionAlways {
		t.Fatal("opening lost a readable or decrypted section")
	}
}

func TestInspectionUsesExecutionPatternValidationAndTypedEditErrors(t *testing.T) {
	for _, expression := range []string{`^`, `(?=foo)`, `(a)\1`} {
		redaction := map[string]any{"customPattern": expression}
		for _, processing := range []map[string]any{
			{"redaction": redaction},
			{"export": map[string]any{"destinations": []any{map[string]any{"url": "https://collector.example/", "redaction": redaction}}}},
		} {
			raw, _ := json.Marshal(processing)
			if _, err := InspectSource(raw); err == nil {
				t.Errorf("accepted an unsafe or unsupported expression in %s", raw)
			}
			raw, _ = json.Marshal(map[string]any{"rules": map[string]any{"all": processing}})
			if _, err := InspectSource(raw); err == nil {
				t.Errorf("accepted an unsafe or unsupported expression in %s", raw)
			}
		}
	}
	entries := []InspectionSource{
		{Scope: OrganizationScope, Config: json.RawMessage(`{"delegation":{"keys":false}}`)},
		{Scope: KeyScope, ID: "key", Config: json.RawMessage(`{"input":{"asciiOnly":true}}`)},
	}
	_, err := inspectSources(entries, &InspectionEdit{Scope: KeyScope, ID: "key", Previous: json.RawMessage(`{}`)})
	if !errors.Is(err, ErrPolicyEditForbidden) {
		t.Fatalf("blocked child edit must keep its typed error: %v", err)
	}
	previous := entries[1].Config
	entries[1].Config = json.RawMessage(`{}`)
	if _, err := inspectSources(entries, &InspectionEdit{Scope: KeyScope, ID: "key", Previous: previous}); err != nil {
		t.Fatalf("a parent denial must still allow clearing a policy: %v", err)
	}
}

func TestInspectStoredChecksExpressionsAsAGatewayDoes(t *testing.T) {
	// Composition for display leaves the expressions of an unchanged source unchecked, so only
	// this compile tells whether a gateway runs a stored source.
	for name, config := range map[string]string{
		"filter that is no condition": `{"routing":{"filter":"provider.id"}}`,
		"field that does not exist":   `{"rules":{"r":{"when":"provider.missing == 'x'","input":{"asciiOnly":true}}}}`,
		"unsupported regex":           `{"rules":{"r":{"when":"request.model.matches('(?=x)')","input":{"asciiOnly":true}}}}`,
		"pattern that is no constant": `{"routing":{"filter":"request.clientTools.exists(tool, model.id.matches(tool))"}}`,
		"division by zero":            `{"routing":{"filter":"deployment.contextWindowTokens / 0 > 1"}}`,
	} {
		entries := []InspectionSource{{Scope: OrganizationScope, Config: json.RawMessage(config)}}
		if _, err := inspectSources(entries, nil); err != nil {
			t.Fatalf("%s: composition for display checks the expression: %v", name, err)
		}
		if _, err := InspectStored(json.RawMessage(config)); err == nil {
			t.Errorf("%s: a gateway refuses it", name)
		}
		if _, err := CompileSource(json.RawMessage(config)); err == nil {
			t.Fatalf("%s: a gateway compiles it", name)
		}
	}
	inspection, err := InspectStored(json.RawMessage(`{"rules":{"r":{"when":"provider.id == 'openai'","input":{"asciiOnly":true}}}}`))
	if err != nil || inspection.Digest == "" {
		t.Fatalf("a source that gateways run: %v", err)
	}
}

func TestInspectionChecksTheEditedPolicyAsASaveDoes(t *testing.T) {
	edit := &InspectionEdit{Scope: KeyScope, ID: "key", Previous: json.RawMessage(`{}`)}
	for name, config := range map[string]string{
		"filter that is no condition": `{"routing":{"filter":"provider.id"}}`,
		"unsafe redaction pattern":    `{"redaction":{"customPattern":"(a)\\1"}}`,
	} {
		if _, err := InspectSource(json.RawMessage(config)); err == nil {
			t.Fatalf("%s: a save accepts it", name)
		}
		entries := []InspectionSource{
			{Scope: OrganizationScope, Config: json.RawMessage(`{}`)},
			{Scope: KeyScope, ID: "key", Config: json.RawMessage(config)},
		}
		if _, err := inspectSources(entries, edit); err == nil {
			t.Errorf("%s: the preview accepts what a save refuses", name)
		}
	}
}

func TestInspectionSharesEqualProcessingAcrossDifferentSources(t *testing.T) {
	inspector := NewInspector(nil)
	for _, entry := range []InspectionSource{
		{Scope: OrganizationScope, Config: json.RawMessage(`{"redaction":{"literals":[{"values":["alice"]}]},"routing":{"filter": "provider.id != \"first\""}}`)},
		{Scope: KeyScope, Config: json.RawMessage(`{"redaction":{"literals":[{"values":["alice"]}]},"routing":{"filter": "provider.id != \"second\""}}`)},
	} {
		if err := inspector.Add(entry); err != nil {
			t.Fatal(err)
		}
	}
	if inspector.sources[0].Value.Config.Processing != inspector.sources[1].Value.Config.Processing {
		t.Fatal("equal sections must be compiled once within one inspection")
	}
	if inspector.sources[0].Value.Digest == inspector.sources[1].Value.Digest {
		t.Fatal("sharing a section changed source identity")
	}
	result, err := inspector.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if filter := result.Effective["routing"].(map[string]any)["filter"]; filter != `(provider.id != "first") && (provider.id != "second")` {
		t.Fatalf("sharing sections lost a filter: %v", filter)
	}
	if redactions := result.Effective["redactions"].([]*redactionconfig.Config); len(redactions) != 1 || len(redactions[0].Literals) != 1 {
		t.Fatalf("sharing sections repeated a literal: %+v", redactions)
	}
}

func BenchmarkInspectionSharedPolicies(b *testing.B) {
	values := make([]string, 1000)
	for i := range values {
		values[i] = strings.Repeat("x", 40) + string(rune('一'+i))
	}
	raw, _ := json.Marshal(map[string]any{"redaction": map[string]any{"literals": []any{map[string]any{"values": values}}}})
	entries := make([]InspectionSource, MaxSources)
	for i := range entries {
		entries[i] = InspectionSource{Scope: RoleScope, Config: raw}
	}
	entries[0].Scope, entries[len(entries)-1].Scope = OrganizationScope, KeyScope
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, err := inspectSources(entries, nil); err != nil {
			b.Fatal(err)
		}
	}
}

// Three policies near the size of one source combine: the combined view and
// the runtime have no total that another policy's size could pass.
func TestSourcesNearTheSizeBoundCombine(t *testing.T) {
	inspector := NewInspector(nil)
	var sources []ScopedSource
	for index, scope := range []Scope{OrganizationScope, RoleScope, KeyScope} {
		ids := make([]string, 14_500)
		for j := range ids {
			ids[j] = fmt.Sprintf("model-%05d", j+index)
		}
		raw, _ := json.Marshal(map[string]any{"routing": map[string]any{"nodes": map[string]any{"allow": ids}}})
		source, err := CompileSource(raw)
		if err != nil {
			t.Fatal(err)
		}
		sources = append(sources, ScopedSource{Scope: scope, Value: source})
		if err := inspector.Add(InspectionSource{Scope: scope, Config: raw}); err != nil {
			t.Fatalf("source %d did not join the combined view: %v", index, err)
		}
	}
	result, err := inspector.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if allowed := result.Effective["routing"].(map[string]any)["nodes"].(*EffectiveNodes).Allow; len(allowed) != 3 || len(allowed[2]) != 14_500 {
		t.Fatalf("the combined view holds %d allow lists, want each policy's own", len(allowed))
	}
	if _, err := ComposeSources(sources); err != nil {
		t.Fatalf("policies within their own size did not combine: %v", err)
	}
}

func TestInspectionSharesDictionaryBudgetAcrossDistinctSources(t *testing.T) {
	values := make([]string, 1000)
	for i := range values {
		values[i] = fmt.Sprintf("customer-%04d-%s", i, strings.Repeat("x", 40))
	}
	inspector := NewInspector(nil)
	for i := range MaxSources {
		scope := RoleScope
		if i == 0 {
			scope = OrganizationScope
		} else if i == MaxSources-1 {
			scope = KeyScope
		}
		raw, _ := json.Marshal(map[string]any{"routing": map[string]any{"filter": fmt.Sprintf(`model.id != "blocked-%d"`, i)},
			"redaction": map[string]any{"literals": []any{map[string]any{"values": values}}}})
		if err := inspector.Add(InspectionSource{Scope: scope, Config: raw}); err != nil {
			t.Fatal(err)
		}
	}
	result, err := inspector.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if redactions := result.Effective["redactions"].([]*redactionconfig.Config); len(redactions) != 1 || len(redactions[0].Literals) != len(values) {
		t.Fatalf("the shared dictionary does not show once: %d redactions", len(redactions))
	}
	if filter := result.Effective["routing"].(map[string]any)["filter"].(string); strings.Count(filter, " && ") != MaxSources-1 {
		t.Fatal("dictionary sharing removed an independent filter")
	}
}

func BenchmarkInspectionOpaqueRules(b *testing.B) {
	keyID := strings.Repeat("a", 128)
	entries := make([]InspectionSource, 36)
	for i := range entries {
		envelope := customerkey.Envelope{Version: 1, KeyID: keyID,
			Salt: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), Nonce: base64.RawURLEncoding.EncodeToString(make([]byte, 12)),
			Blob: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{byte(i)}, 14_000))}
		doc := map[string]any{"rules": map[string]any{"selected": map[string]any{"when": `provider.id == "openai"`, "redaction": map[string]any{"encrypted": envelope}}}}
		entries[i].Scope = RoleScope
		if i == 0 {
			entries[i].Scope = OrganizationScope
		}
		entries[i].Config, _ = json.Marshal(doc)
	}
	entries[len(entries)-1].Scope = KeyScope
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		inspector := NewInspector(nil)
		for _, entry := range entries {
			if err := inspector.Add(entry); err != nil {
				b.Fatal(err)
			}
		}
		if _, err := inspector.Finish(); err != nil {
			b.Fatal(err)
		}
	}
}

func TestInspectionShowsWhichPolicySetsEachSortCriterion(t *testing.T) {
	required := func(by string) string { return `{"routing":{"sort":[{"by":"` + by + `"}]}}` }
	preferred := func(by string) string {
		return `{"rules":{"d":{"mode":"default","routing":{"sort":[{"by":"` + by + `"}]}}}}`
	}
	run := func(policy map[string]any, rule string, criteria int) map[string]any {
		value := map[string]any{"policy": policy, "criteria": criteria}
		if rule != "" {
			value["rule"] = rule
		}
		return value
	}
	org := run(map[string]any{"scope": OrganizationScope}, "", 1)
	key := run(map[string]any{"scope": KeyScope, "id": "key"}, "", 1)
	orgRule := run(map[string]any{"scope": OrganizationScope}, "d", 1)
	keyRule := run(map[string]any{"scope": KeyScope, "id": "key"}, "d", 1)
	for _, test := range []struct {
		org, key string
		sorts    []string
		from     []map[string]any
	}{
		// Requirements run broadest first, then defaults closest first.
		{required("provider.id"), required("model.id"), []string{"provider.id", "model.id"}, []map[string]any{org, key}},
		{required("provider.id"), preferred("model.id"), []string{"provider.id", "model.id"}, []map[string]any{org, keyRule}},
		{preferred("provider.id"), preferred("model.id"), []string{"model.id", "provider.id"}, []map[string]any{keyRule, orgRule}},
		{preferred("provider.id"), required("model.id"), []string{"model.id", "provider.id"}, []map[string]any{key, orgRule}},
		{preferred("provider.id"), `{}`, []string{"provider.id"}, []map[string]any{orgRule}},
		// A criterion equal to an earlier one cannot break its ties.
		{required("provider.id"), preferred("provider.id"), []string{"provider.id"}, []map[string]any{org}},
		// One run names the policy of consecutive criteria.
		{
			`{"routing":{"sort":[{"by":"provider.id"},{"by":"model.id"}]}}`, preferred("route.id"),
			[]string{"provider.id", "model.id", "route.id"},
			[]map[string]any{run(map[string]any{"scope": OrganizationScope}, "", 2), keyRule},
		},
		{`{}`, `{"routing":{"sort":[]}}`, nil, nil},
	} {
		inspection, err := inspectSources([]InspectionSource{
			{Scope: OrganizationScope, Config: json.RawMessage(test.org)},
			{Scope: KeyScope, ID: "key", Config: json.RawMessage(test.key)},
		}, &InspectionEdit{Scope: KeyScope, ID: "key", Previous: json.RawMessage(test.key)})
		if err != nil {
			t.Fatal(err)
		}
		routing, _ := inspection.Effective["routing"].(map[string]any)
		sorts, _ := routing["sort"].([]Sort)
		var got []string
		for _, criterion := range sorts {
			got = append(got, criterion.By)
		}
		from, _ := routing["sortFrom"].([]map[string]any)
		if !slices.Equal(got, test.sorts) || !reflect.DeepEqual(from, test.from) || len(inspection.Notes) > 0 {
			t.Fatalf("%s + %s: sort %v from %v, notes %+v", test.org, test.key, got, from, inspection.Notes)
		}
	}
}

// A requirement of the edited policy combines with every other policy's
// requirement of the same setting, so the policy hears which ones do. Its
// defaults, its ordering and the settings that it alone requires need no note.
func TestInspectionNamesThePoliciesThatRequireTheSameSettings(t *testing.T) {
	org := `{"routing":{"fallbacks":1},"timeouts":{"totalSeconds":900}}`
	folder := `{"rules":{"openai":{"when":"provider.id == 'openai'","routing":{"retries":1}}}}`
	key := `{"routing":{"fallbacks":2,"retries":3,"sort":[{"by":"provider.id"}]},"timeouts":{"outputIdleSeconds":30},"rules":{"prefs":{"mode":"default","timeouts":{"totalSeconds":60}}}}`
	inspect := func(edit *InspectionEdit) []InspectionNote {
		t.Helper()
		inspection, err := inspectSources([]InspectionSource{
			{Scope: OrganizationScope, Config: json.RawMessage(org)},
			{Scope: FolderScope, ID: "folder", Config: json.RawMessage(folder)},
			{Scope: KeyScope, ID: "key", Config: json.RawMessage(key)},
		}, edit)
		if err != nil {
			t.Fatal(err)
		}
		return inspection.Notes
	}
	want := []InspectionNote{
		{Kind: "replaced", Scope: OrganizationScope, Sections: []string{"timeouts.totalSeconds"}},
		{Kind: "combined", Scope: OrganizationScope, Sections: []string{"routing.fallbacks"}},
		{Kind: "combined", Scope: FolderScope, ID: "folder", Sections: []string{"routing.retries"}},
	}
	if notes := inspect(&InspectionEdit{Scope: KeyScope, ID: "key", Previous: json.RawMessage(key)}); !reflect.DeepEqual(notes, want) {
		t.Fatalf("key notes: %+v", notes)
	}
	// The folder's rule shares its setting with the key alone.
	want = []InspectionNote{{Kind: "combined", Scope: KeyScope, ID: "key", Sections: []string{"routing.retries"}}}
	if notes := inspect(&InspectionEdit{Scope: FolderScope, ID: "folder", Previous: json.RawMessage(folder)}); !reflect.DeepEqual(notes, want) {
		t.Fatalf("folder notes: %+v", notes)
	}
}

func TestInspectionShowsWhichRequirementsReplaceDefaults(t *testing.T) {
	org := `{"textExtraction":{"text":"off"},"timeouts":{"totalSeconds":900},"rules":{"openai":{"when":"provider.id == 'openai'","timeouts":{"outputIdleSeconds":60}}}}`
	key := `{"routing":{"retries":1},"rules":{"prefs":{"mode":"default","redaction":{"presets":["credit_card_number"]},"textExtraction":{"text":"always"},"timeouts":{"totalSeconds":60,"outputIdleSeconds":30},"routing":{"retries":2,"sort":[{"by":"provider.id"}]}}}}`
	inspection, err := inspectSources([]InspectionSource{
		{Scope: OrganizationScope, Config: json.RawMessage(org)},
		{Scope: KeyScope, ID: "key", Config: json.RawMessage(key)},
	}, &InspectionEdit{Scope: KeyScope, ID: "key", Previous: json.RawMessage(key)})
	if err != nil {
		t.Fatal(err)
	}
	organization := map[string]any{"scope": OrganizationScope}
	own := map[string]any{"scope": KeyScope, "id": "key"}
	// A required section replaces the same section's default and no other: the
	// key's default redaction still applies. A condition limits the
	// replacement to the requests it matches, and the key's own requirement
	// replaces its own default. Nothing requires an ordering, so the default
	// sort applies.
	want := []map[string]any{
		{"setting": "routing.retries", "policy": own},
		{"setting": "textExtraction.text", "policy": organization},
		{"setting": "timeouts.outputIdleSeconds", "policy": organization, "rule": "openai", "conditional": true},
		{"setting": "timeouts.totalSeconds", "policy": organization},
	}
	rules, _ := inspection.Effective["rules"].([]map[string]any)
	if len(rules) != 2 || rules[0]["replaced"] != nil || !reflect.DeepEqual(rules[1]["replaced"], want) {
		t.Fatalf("replaced defaults: %+v", rules)
	}
	// The key hears about the organization's requirements, not its own.
	notes := []InspectionNote{
		{Kind: "replaced", Scope: OrganizationScope, Sections: []string{"textExtraction.text", "timeouts.totalSeconds"}},
		{Kind: "replaced", Scope: OrganizationScope, Sections: []string{"timeouts.outputIdleSeconds"}, Rules: []string{"openai"}},
	}
	if !reflect.DeepEqual(inspection.Notes, notes) {
		t.Fatalf("notes: %+v", inspection.Notes)
	}

	// A setting that one policy requires on every request is not repeated for
	// a rule that requires it on some.
	org = `{"timeouts":{"outputIdleSeconds":120},"rules":{"openai":{"when":"provider.id == 'openai'","timeouts":{"outputIdleSeconds":60}}}}`
	inspection, err = inspectSources([]InspectionSource{
		{Scope: OrganizationScope, Config: json.RawMessage(org)},
		{Scope: KeyScope, ID: "key", Config: json.RawMessage(key)},
	}, &InspectionEdit{Scope: KeyScope, ID: "key", Previous: json.RawMessage(key)})
	if err != nil {
		t.Fatal(err)
	}
	notes = []InspectionNote{{Kind: "replaced", Scope: OrganizationScope, Sections: []string{"timeouts.outputIdleSeconds"}}}
	if !reflect.DeepEqual(inspection.Notes, notes) {
		t.Fatalf("notes: %+v", inspection.Notes)
	}

	// Every ordering applies, so no requirement replaces a default one.
	preferred := `{"rules":{"d":{"mode":"default","routing":{"sort":[{"order":["provider:openai"]},{"by":"provider.id"}]}}}}`
	for _, test := range []struct{ org string }{
		{`{"routing":{"sort":[{"by":"model.id"}]}}`},
		{preferred},
	} {
		inspection, err = inspectSources([]InspectionSource{
			{Scope: OrganizationScope, Config: json.RawMessage(test.org)},
			{Scope: KeyScope, ID: "key", Config: json.RawMessage(preferred)},
		}, &InspectionEdit{Scope: KeyScope, ID: "key", Previous: json.RawMessage(preferred)})
		if err != nil {
			t.Fatal(err)
		}
		// A rule that sets only an ordering shows in routing.sortFrom instead.
		if rules := inspection.Effective["rules"]; rules != nil {
			t.Fatalf("%s: rules %+v", test.org, rules)
		}
		for _, note := range inspection.Notes {
			if note.Kind == "replaced" {
				t.Fatalf("%s: ordering note %+v", test.org, note)
			}
		}
	}
}

func TestInspectionListsADefaultOrderingOnce(t *testing.T) {
	inspect := func(key string) map[string]any {
		inspection, err := inspectSources([]InspectionSource{
			{Scope: OrganizationScope, Config: json.RawMessage(`{}`)},
			{Scope: KeyScope, ID: "key", Config: json.RawMessage(key)},
		}, &InspectionEdit{Scope: KeyScope, ID: "key", Previous: json.RawMessage(key)})
		if err != nil {
			t.Fatal(err)
		}
		return inspection.Effective
	}
	// The ordering shows in routing.sort, with its rule in routing.sortFrom.
	effective := inspect(`{"rules":{"d":{"mode":"default","routing":{"sort":[{"by":"provider.id"}]}}}}`)
	routing, _ := effective["routing"].(map[string]any)
	from, _ := routing["sortFrom"].([]map[string]any)
	if len(from) != 1 || from[0]["rule"] != "d" || effective["rules"] != nil {
		t.Fatalf("ordering only: %+v", effective)
	}
	// The rule keeps its other settings, without the ordering.
	effective = inspect(`{"rules":{"d":{"mode":"default","routing":{"retries":2,"sort":[{"by":"provider.id"}]},"timeouts":{"totalSeconds":60}}}}`)
	rules, _ := effective["rules"].([]map[string]any)
	if len(rules) != 1 {
		t.Fatalf("rules: %+v", effective["rules"])
	}
	config, _ := rules[0]["config"].(map[string]json.RawMessage)
	if string(config["routing"]) != `{"retries":2}` || string(config["timeouts"]) == "" || string(config["mode"]) != `"default"` {
		t.Fatalf("config: %s %s %s", config["routing"], config["timeouts"], config["mode"])
	}
	// A rule with a when cannot set an ordering, so other rules list as written.
	effective = inspect(`{"rules":{"openai":{"when":"provider.id == 'openai'","routing":{"retries":1}}}}`)
	rules, _ = effective["rules"].([]map[string]any)
	config, _ = rules[0]["config"].(map[string]json.RawMessage)
	if len(rules) != 1 || string(config["routing"]) != `{"retries":1}` {
		t.Fatalf("conditional rule: %+v", rules)
	}
}

func TestInspectionBoundsReplacedDefaults(t *testing.T) {
	// Each replaced setting names one requirement and counts the others, so
	// many rules cannot multiply the preview.
	var org, key strings.Builder
	org.WriteString(`{"rules":{`)
	key.WriteString(`{"timeouts":{"totalSeconds":600},"rules":{`)
	for i := range 300 {
		if i > 0 {
			org.WriteString(",")
			key.WriteString(",")
		}
		fmt.Fprintf(&org, `"r%03d":{"when":"model.id == 'm%d'","timeouts":{"outputIdleSeconds":60}}`, i, i)
		fmt.Fprintf(&key, `"d%03d":{"mode":"default","timeouts":{"outputIdleSeconds":30,"totalSeconds":900}}`, i)
	}
	org.WriteString(`},"textExtraction":{"text":"off"}}`)
	key.WriteString(`}}`)
	folder := `{"rules":{"strict":{"textExtraction":{"text":"off"}}}}`
	inspection, err := inspectSources([]InspectionSource{
		{Scope: OrganizationScope, Config: json.RawMessage(org.String())},
		{Scope: FolderScope, ID: "folder", Config: json.RawMessage(folder)},
		{Scope: KeyScope, ID: "key", Config: json.RawMessage(key.String())},
	}, &InspectionEdit{Scope: KeyScope, ID: "key", Previous: json.RawMessage(key.String())})
	if err != nil {
		t.Fatal(err)
	}
	rules, _ := inspection.Effective["rules"].([]map[string]any)
	if len(rules) != 601 {
		t.Fatalf("rules: %d", len(rules))
	}
	want := []map[string]any{
		{"setting": "timeouts.outputIdleSeconds", "policy": map[string]any{"scope": OrganizationScope}, "rule": "r000", "conditional": true, "others": 299},
		{"setting": "timeouts.totalSeconds", "policy": map[string]any{"scope": KeyScope, "id": "key"}},
	}
	for _, rule := range rules {
		if rule["policy"].(map[string]any)["scope"] == KeyScope && !reflect.DeepEqual(rule["replaced"], want) {
			t.Fatalf("%s: %+v", rule["name"], rule["replaced"])
		}
	}
	// The key's own requirement replaces its default total wait, so only the
	// organization's rules are named, at most ten of them.
	note := inspection.Notes
	if len(note) != 1 || note[0].RuleCount != 300 || len(note[0].Rules) != maxNoteRules || note[0].Rules[0] != "r000" ||
		!reflect.DeepEqual(note[0].Sections, []string{"timeouts.outputIdleSeconds"}) {
		t.Fatalf("notes: %+v", note)
	}

	// A required rule without a condition replaces a default on every
	// request, and the first requirement is named with how many others agree.
	key = strings.Builder{}
	key.WriteString(`{"rules":{"d":{"mode":"default","textExtraction":{"text":"always"}}}}`)
	inspection, err = inspectSources([]InspectionSource{
		{Scope: OrganizationScope, Config: json.RawMessage(`{"textExtraction":{"text":"off"}}`)},
		{Scope: FolderScope, ID: "folder", Config: json.RawMessage(folder)},
		{Scope: KeyScope, ID: "key", Config: json.RawMessage(key.String())},
	}, &InspectionEdit{Scope: KeyScope, ID: "key", Previous: json.RawMessage(key.String())})
	if err != nil {
		t.Fatal(err)
	}
	rules, _ = inspection.Effective["rules"].([]map[string]any)
	want = []map[string]any{{"setting": "textExtraction.text", "policy": map[string]any{"scope": OrganizationScope}, "others": 1}}
	if !reflect.DeepEqual(rules[len(rules)-1]["replaced"], want) {
		t.Fatalf("replaced: %+v", rules[len(rules)-1]["replaced"])
	}
	notes := []InspectionNote{
		{Kind: "replaced", Scope: OrganizationScope, Sections: []string{"textExtraction.text"}},
		{Kind: "replaced", Scope: FolderScope, ID: "folder", Sections: []string{"textExtraction.text"}},
	}
	if !reflect.DeepEqual(inspection.Notes, notes) {
		t.Fatalf("notes: %+v", inspection.Notes)
	}
}

func TestInspectionNamesWhoSetsEachSetting(t *testing.T) {
	org := `{"routing":{"retries":1,"filter":"provider.id != 'x'","fallbacks":2,"fallbackAfterSeconds":10},"timeouts":{"totalSeconds":900},"input":{"asciiOnly":true}}`
	key := `{"routing":{"retries":2,"filter":"model.id != 'y'","fallbacks":1,"fallbackAfterSeconds":20},"timeouts":{"totalSeconds":60,"outputIdleSeconds":30}}`
	inspection, err := inspectSources([]InspectionSource{
		{Scope: OrganizationScope, Config: json.RawMessage(org)},
		{Scope: KeyScope, ID: "key", Config: json.RawMessage(key)},
	}, &InspectionEdit{Scope: KeyScope, ID: "key", Previous: json.RawMessage(key)})
	if err != nil {
		t.Fatal(err)
	}
	organization := map[string]any{"scope": OrganizationScope}
	own := map[string]any{"scope": KeyScope, "id": "key"}
	// The smallest value names the policy that sets it, and filters combine
	// from both.
	want := []map[string]any{
		{"setting": "input.asciiOnly", "policy": organization},
		{"setting": "routing.fallbacks", "policy": own},
		{"setting": "routing.fallbackAfterSeconds", "policy": organization},
		{"setting": "routing.filter", "policy": organization},
		{"setting": "routing.filter", "policy": own},
		{"setting": "routing.retries", "policy": organization},
		{"setting": "timeouts.outputIdleSeconds", "policy": own},
		{"setting": "timeouts.totalSeconds", "policy": own},
	}
	if !reflect.DeepEqual(inspection.Effective["setBy"], want) {
		t.Fatalf("setBy: %+v", inspection.Effective["setBy"])
	}
}

// replacedSetting is a setting of a matched default rule that a requirement of the same kind, or a nearer policy's
// default, replaces for one request and deployment. By is the first requirement in the chain that sets the same kind,
// or without one the nearest default, and Others counts the rest.
type replacedSetting struct {
	Setting     string
	Default, By Origin
	Others      int
}

// replacedSettings lists what activation left out of the default rules that matched, by rule in the chain's order.
func replacedSettings(c *Config) (out []replacedSetting) {
	for i, entry := range c.sources {
		replaced := entry.Value.settings &^ c.allowedSettings(entry.Value)
		if !entry.Value.defaultSettings {
			continue
		}
		for _, setting := range replaceableSettings {
			if replaced&setting.kind == 0 {
				continue
			}
			required := c.requiredSettings&setting.kind != 0
			found := replacedSetting{Setting: setting.name, Default: c.origin(i), Others: -1}
			for j, by := range c.sources {
				if by.Value.settings&setting.kind == 0 || by.Value.defaultSettings == required || !required && by.Value.yielded&setting.kind != 0 {
					continue
				}
				if origin := c.origin(j); found.Others < 0 || origin.before(found.By) {
					found.By = origin
				}
				found.Others++
			}
			out = append(out, found)
		}
	}
	return out
}

// The combined view's replaced defaults agree with request activation: a
// setting marked replaced on every request is replaced whatever the request,
// one marked conditional only when the rule that replaces it matches, and an
// unmarked one never. Both name the same policy and rule.
func TestReplacedDefaultsAgreeWithActivation(t *testing.T) {
	type setting struct{ section, field, value string }
	pool := []setting{
		{"input", "asciiOnly", "true"},
		{"timeouts", "totalSeconds", "600"},
		{"timeouts", "outputIdleSeconds", "60"},
		{"routing", "retries", "1"},
		{"routing", "filter", `"provider.id != 'x'"`},
		{"routing", "nodes", `{"allow":["provider:openai"]}`},
		{"routing", "nodes", `{"deny":["group:gpt"]}`},
		{"input", "mediaTypes", `{"deny":["image/svg+xml"]}`},
		{"textExtraction", "text", `"off"`},
		{"redaction", "presets", `["email_address"]`},
	}
	const when = "request.interface == 'chat_completions'"
	scopes := []Scope{OrganizationScope, FolderScope, FolderScope, KeyScope}
	rng := rand.New(rand.NewPCG(7, 11))
	// How often each case was checked, so the generator keeps reaching them.
	seen := map[string]int{}
	settings := func(count int) map[string]map[string]json.RawMessage {
		out := map[string]map[string]json.RawMessage{}
		for range count {
			s := pool[rng.IntN(len(pool))]
			if out[s.section] == nil {
				out[s.section] = map[string]json.RawMessage{}
			}
			out[s.section][s.field] = json.RawMessage(s.value)
		}
		return out
	}
	object := func(parts map[string]map[string]json.RawMessage) map[string]any {
		out := map[string]any{}
		for section, fields := range parts {
			if section == "input" {
				out[section] = map[string]any{"asciiOnly": true}
				continue
			}
			out[section] = fields
		}
		return out
	}
	for trial := range 400 {
		var entries []InspectionSource
		var sources []ScopedSource
		for place, scope := range scopes {
			config := object(settings(rng.IntN(3)))
			ordered := false
			if rng.IntN(4) == 0 {
				routing, _ := config["routing"].(map[string]json.RawMessage)
				if routing == nil {
					routing = map[string]json.RawMessage{}
				}
				routing["sort"] = json.RawMessage(`[{"by":"provider.id"}]`)
				config["routing"], ordered = routing, true
			}
			rules := map[string]any{}
			for index := range rng.IntN(4) {
				rule := object(settings(1 + rng.IntN(2)))
				switch rng.IntN(3) {
				case 0:
					rule["mode"] = "default"
					if !ordered && rng.IntN(3) == 0 {
						routing, _ := rule["routing"].(map[string]json.RawMessage)
						if routing == nil {
							routing = map[string]json.RawMessage{}
						}
						routing["sort"] = json.RawMessage(`[{"by":"model.id"}]`)
						rule["routing"], ordered = routing, true
					} else if rng.IntN(2) == 0 {
						rule["when"] = when
					}
				case 1:
					rule["when"] = when
				}
				rules[fmt.Sprintf("r%d", index)] = rule
			}
			if len(rules) > 0 {
				config["rules"] = rules
			}
			raw, _ := json.Marshal(config)
			source, err := CompileSource(raw)
			if err != nil {
				t.Fatalf("trial %d %s: %v: %s", trial, scope, err, raw)
			}
			id := ""
			if scope != OrganizationScope {
				id = fmt.Sprint(scope, "-", place)
			}
			entries = append(entries, InspectionSource{Scope: scope, ID: id, Config: raw})
			sources = append(sources, ScopedSource{Scope: scope, Value: source})
		}
		inspection, err := inspectSources(entries, nil)
		if err != nil {
			t.Fatalf("trial %d: %v", trial, err)
		}
		combined, err := ComposeSources(sources)
		if err != nil {
			t.Fatal(err)
		}
		active := map[bool]*Config{}
		for _, matched := range []bool{true, false} {
			iface := "responses"
			if matched {
				iface = "chat_completions"
			}
			active[matched], err = combined.Activate(ruleValues{"request.interface": {Type: "string", String: iface}})
			if err != nil {
				t.Fatal(err)
			}
		}
		routing, _ := inspection.Effective["routing"].(map[string]any)
		from, _ := routing["sortFrom"].([]map[string]any)
		for _, run := range from {
			if run["rule"] != nil {
				seen["ordering"]++
			}
		}
		rules, _ := inspection.Effective["rules"].([]map[string]any)
		for _, item := range rules {
			reference := item["policy"].(map[string]any)
			name := item["name"].(string)
			fields := map[string]json.RawMessage{}
			raw, _ := json.Marshal(item["config"])
			_ = json.Unmarshal(raw, &fields)
			var mode string
			_ = json.Unmarshal(fields["mode"], &mode)
			marked := map[string]map[string]any{}
			list, _ := item["replaced"].([]map[string]any)
			for _, entry := range list {
				marked[entry["setting"].(string)] = entry
			}
			if mode != "default" {
				if len(list) > 0 {
					t.Fatalf("trial %d: required rule %s marked %+v", trial, name, list)
				}
				continue
			}
			position := slices.IndexFunc(entries, func(entry InspectionSource) bool {
				return reflect.DeepEqual(inspectionReference(entry), reference)
			})
			for _, setting := range ruleSettings(fields) {
				entry := marked[setting]
				// A default ordering is never replaced: it joins routing.sort,
				// which names its rule, and leaves the rule's own listing.
				if settingsMask(permissionSections[setting])&permissionSort != 0 {
					t.Fatalf("trial %d: rule %s lists its ordering %s", trial, name, setting)
				}
				for _, matched := range []bool{true, false} {
					// A rule that does not match sets nothing that others could replace.
					if fields["when"] != nil && !matched {
						continue
					}
					index := slices.IndexFunc(replacedSettings(active[matched]), func(replaced replacedSetting) bool {
						return replaced.Default == Origin{Source: position, Rule: name} && replaced.Setting == setting
					})
					want := entry != nil && (entry["conditional"] == nil || matched)
					switch {
					case entry == nil:
						seen["kept"]++
					case entry["conditional"] != nil:
						seen["conditional"]++
					default:
						seen["always"]++
					}
					if (index >= 0) != want {
						t.Fatalf("trial %d: %s rule %s %s matched=%v: replaced %v, marked %+v\n%s", trial, reference["scope"], name, setting, matched, index >= 0, entry, entries)
					}
					// Where only one kind of rule applies, both name the same one first.
					if index < 0 || entry["conditional"] == nil && matched {
						continue
					}
					by := replacedSettings(active[matched])[index].By
					rule, _ := entry["rule"].(string)
					if by.Rule != rule || !reflect.DeepEqual(inspectionReference(entries[by.Source]), entry["policy"]) {
						t.Fatalf("trial %d: %s rule %s %s matched=%v: replaced by %+v, marked %+v\n%s", trial, reference["scope"], name, setting, matched, by, entry, entries)
					}
					if required := entries[by.Source]; required.Scope != "" && slices.ContainsFunc(sources[by.Source].Value.Rules, func(other Rule) bool { return other.Name == by.Rule && other.Default }) {
						seen["nearer default"]++
					}
				}
			}
		}
	}
	for _, name := range []string{"kept", "always", "conditional", "ordering", "nearer default"} {
		if seen[name] < 20 {
			t.Fatalf("checked %s %d times: %v", name, seen[name], seen)
		}
	}
	t.Logf("checked %v", seen)
}

func TestInspectSourceListsTheCatalogNamesThatItUses(t *testing.T) {
	result, err := InspectSource([]byte(`{
		"routing":{
			"nodes":{"allow":["gpt-5.5","anthropic/claude-sonnet-5-5","provider:azure group:gpt-5"],"deny":["group:gpt-image"]},
			"filter":"model.id != 'gpt-4o-mini' && 'frontier' in model.groupIds && !('model:gpt-5' in request.model) && request.interface != 'responses'",
			"sort":[{"order":["provider:openai","gpt-5.5"]},{"by":"deployment.id == 'openai-gpt-5.5' ? 0 : 1"}]
		},
		"rules":{
			"cheap":{"when":"author.id == 'openai' || 'deepseek' in model.originAuthorIds && !('glm-5' in model.baseModelIds)","routing":{"nodes":{"deny":["azure-gpt-5.5"]}}},
			"order":{"mode":"default","routing":{"sort":[{"order":["group:claude"]}]}},
			"sorted":{"when":"request.interface == 'messages'","classification":[{"model":"gemini-3.5-flash-lite","metadata":{"intent":["bug","other"]}}]}
		},
		"classification":["language",{"model":"author:google gpt-6-luna","metadata":{"team":["sales","support"]}}]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	// An entry of a list is a selector, which states its own kinds.
	want := []InspectionName{
		{"", "anthropic/claude-sonnet-5-5"},
		{"", "author:google gpt-6-luna"},
		{"", "azure-gpt-5.5"},
		{"", "gemini-3.5-flash-lite"},
		{"", "gpt-5.5"},
		{"", "group:claude"},
		{"", "group:gpt-image"},
		{"", "provider:azure group:gpt-5"},
		{"", "provider:openai"},
		{"author", "openai"},
		{"baseModel", "glm-5"},
		{"deployment", "openai-gpt-5.5"},
		{"group", "frontier"},
		{"model", "gpt-4o-mini"},
		{"model", "gpt-5"},
		{"originAuthor", "deepseek"},
	}
	if !slices.Equal(result.Names, want) {
		t.Fatalf("names = %v, want %v", result.Names, want)
	}
}
