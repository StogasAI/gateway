package policy

import (
	"encoding/json"
	"errors"
	"testing"
)

// Any policy of a chain turns padding on, and a policy that sets it to false leaves it as it
// was, so a key or a request cannot remove what an organization requires.
func TestPaddingOfAnyPolicyApplies(t *testing.T) {
	for name, tc := range map[string]struct {
		sources []string
		pads    bool
	}{
		"no policy sets it":      {[]string{`{}`, `{"timeouts":{"totalSeconds":30}}`}, false},
		"the organization":       {[]string{`{"output":{"padding":true}}`, `{}`}, true},
		"a key":                  {[]string{`{}`, `{"output":{"padding":true}}`}, true},
		"false removes nothing":  {[]string{`{"output":{"padding":true}}`, `{"output":{"padding":false}}`}, true},
		"false alone":            {[]string{`{"output":{"padding":false}}`}, false},
		"a rule that applies":    {[]string{`{"rules":{"padded":{"when":"request.interface == 'messages'","output":{"padding":true}}}}`}, true},
		"a rule that does not":   {[]string{`{"rules":{"padded":{"when":"request.interface == 'responses'","output":{"padding":true}}}}`}, false},
		"an empty output object": {[]string{`{"output":{}}`}, false},
	} {
		t.Run(name, func(t *testing.T) {
			entries := make([]ScopedSource, len(tc.sources))
			for i, source := range tc.sources {
				scope := OrganizationScope
				if i > 0 {
					scope = KeyScope
				}
				entries[i] = ScopedSource{Scope: scope, Value: ruleSource(t, source)}
			}
			combined, err := ComposeSources(entries)
			if err != nil {
				t.Fatal(err)
			}
			active, err := combined.Activate(ruleValues{"request.interface": {Type: "string", String: "messages"}})
			if err != nil {
				t.Fatal(err)
			}
			if got := active.Output.Pads(); got != tc.pads {
				t.Fatalf("pads %v, want %v", got, tc.pads)
			}
		})
	}
	for _, source := range []string{`{"output":{"padding":"on"}}`, `{"output":{"padding":true,"block":64}}`, `{"output":true}`} {
		if _, err := CompileSource([]byte(source)); err == nil {
			t.Errorf("%s compiled", source)
		}
	}
	// A request has one reply, so no fallback may change whether it is padded.
	if _, err := CompileSource([]byte(`{"rules":{"padded":{"when":"provider.id == 'openai'","output":{"padding":true}}}}`)); err == nil {
		t.Error("a rule on the provider set padding")
	}
	if _, err := ComposeSources([]ScopedSource{{Scope: CredentialScope, Value: ruleSource(t, `{"output":{"padding":true}}`)}}); err == nil {
		t.Error("a credential policy set padding")
	}
}

// Padding is a setting of its own name, which an edit needs permission for like any other.
func TestPaddingNeedsItsPermission(t *testing.T) {
	var permission Permission
	if err := json.Unmarshal([]byte(`["output"]`), &permission); err != nil {
		t.Fatal(err)
	}
	if raw, _ := json.Marshal(permission); permission != permissionPadding || string(raw) != `["output.padding"]` {
		t.Fatalf("permission %b written as %s", permission, raw)
	}
	edit := &InspectionEdit{Scope: KeyScope, Previous: json.RawMessage(`{}`)}
	for delegated, allowed := range map[string]bool{`["timeouts"]`: false, `["output"]`: true, `["output.padding"]`: true} {
		_, err := InspectSources([]InspectionSource{
			{Scope: OrganizationScope, ID: "org", Config: json.RawMessage(`{"delegation":{"keys":` + delegated + `}}`)},
			{Scope: KeyScope, Config: json.RawMessage(`{"output":{"padding":true}}`)},
		}, edit)
		if allowed != (err == nil) || !allowed && !errors.Is(err, ErrPolicyEditForbidden) {
			t.Errorf("keys may set %s: %v", delegated, err)
		}
	}
}
