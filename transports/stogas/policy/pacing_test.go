package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// The longest interval that any policy of a chain sets wins, so a key or a request cannot remove or
// shorten what an organization requires. A requirement replaces a default, as for every plugin.
func TestPacingOfEveryPolicyCombines(t *testing.T) {
	section := func(pacing string) string { return `{"plugins":{"pacing":` + pacing + `}}` }
	every := func(milliseconds int) string {
		return section(fmt.Sprintf(`{"intervalMilliseconds":%d}`, milliseconds))
	}
	inRule := func(rule, pacing string) string {
		return `{"rules":{"paced":{` + rule + `,"plugins":{"pacing":` + pacing + `}}}}`
	}
	for name, tc := range map[string]struct {
		sources []string
		want    int
	}{
		"no policy sets it":      {[]string{`{}`, `{"timeouts":{"totalSeconds":30}}`}, 0},
		"the organization":       {[]string{every(100), `{}`}, 100},
		"a key":                  {[]string{`{}`, every(100)}, 100},
		"a shorter one":          {[]string{every(100), every(50)}, 100},
		"a longer one":           {[]string{every(100), every(250)}, 250},
		"an empty one":           {[]string{every(100), section(`{}`)}, 100},
		"a default":              {[]string{inRule(`"mode":"default"`, `{"intervalMilliseconds":100}`)}, 100},
		"a requirement replaces": {[]string{inRule(`"mode":"default"`, `{"intervalMilliseconds":100}`), every(50)}, 50},
		"an empty one replaces":  {[]string{inRule(`"mode":"default"`, `{"intervalMilliseconds":100}`), section(`{}`)}, 0},
		"another plugin's requirement leaves the default": {[]string{inRule(`"mode":"default"`, `{"intervalMilliseconds":100}`), `{"plugins":{"promptCaching":"off"}}`}, 100},
		"a rule that applies":                             {[]string{inRule(`"when":"request.interface == 'messages'"`, `{"intervalMilliseconds":100}`)}, 100},
		"a rule that does not":                            {[]string{inRule(`"when":"request.interface == 'responses'"`, `{"intervalMilliseconds":100}`)}, 0},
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
			if got := active.Pacing().IntervalMilliseconds; got != tc.want {
				t.Fatalf("an interval of %d ms, want %d", got, tc.want)
			}
		})
	}
	for _, pacing := range []string{`true`, `100`, `{"interval":100}`, `{"intervalMilliseconds":"100"}`, `{"intervalMilliseconds":100,"block":64}`, `{"intervalMilliseconds":0}`, `{"intervalMilliseconds":49}`, `{"intervalMilliseconds":2001}`, `{"intervalMilliseconds":1.5}`} {
		if _, err := CompileSource([]byte(section(pacing))); err == nil {
			t.Errorf("%s compiled", pacing)
		}
	}
	for _, pacing := range []string{`{}`, `{"intervalMilliseconds":50}`, `{"intervalMilliseconds":2000}`} {
		if _, err := CompileSource([]byte(section(pacing))); err != nil {
			t.Errorf("%s: %v", pacing, err)
		}
	}
	// A request has one reply, so no fallback may change how it is sent.
	if _, err := CompileSource([]byte(inRule(`"when":"provider.id == 'openai'"`, `{"intervalMilliseconds":100}`))); err == nil {
		t.Error("a rule on the provider set pacing")
	}
	if _, err := ComposeSources([]ScopedSource{{Scope: CredentialScope, Value: ruleSource(t, every(100))}}); err == nil {
		t.Error("a credential policy set pacing")
	}
}

// An edit needs permission for each plugin and for each cap of the output, by its own name or by its section's.
func TestSettingsNeedTheirPermissions(t *testing.T) {
	for name, setting := range map[string]struct {
		permission Permission
		config     string
	}{
		"plugins.pacing":            {permissionPacing, `{"plugins":{"pacing":{"intervalMilliseconds":100}}}`},
		"plugins.screening":         {permissionScreening, `{"plugins":{"screening":{"services":[{"url":"https://check.example/"}]}}}`},
		"plugins.instructions":      {permissionInstructions, `{"plugins":{"instructions":{"text":"Be careful."}}}`},
		"output.maxTokens":          {permissionMaxTokens, `{"output":{"maxTokens":8192}}`},
		"output.maxReasoningEffort": {permissionMaxReasoningEffort, `{"output":{"maxReasoningEffort":"low"}}`},
		"output.onExceed":           {permissionOnExceed, `{"output":{"onExceed":"refuse"}}`},
	} {
		var permission Permission
		if err := json.Unmarshal([]byte(`{"allow":["`+name+`"]}`), &permission); err != nil {
			t.Fatal(err)
		}
		if raw, _ := json.Marshal(permission); permission != setting.permission || string(raw) != `{"allow":["`+name+`"]}` {
			t.Fatalf("permission %b written as %s", permission, raw)
		}
		section, _, _ := strings.Cut(name, ".")
		edit := &InspectionEdit{Scope: KeyScope, Previous: json.RawMessage(`{}`)}
		for delegated, allowed := range map[string]bool{"timeouts": false, "plugins.redaction": false, section: true, name: true} {
			_, err := InspectSources([]InspectionSource{
				{Scope: OrganizationScope, ID: "org", Config: json.RawMessage(`{"delegation":{"keys":{"allow":["` + delegated + `"]}}}`)},
				{Scope: KeyScope, Config: json.RawMessage(setting.config)},
			}, edit)
			if allowed != (err == nil) || !allowed && !errors.Is(err, ErrPolicyEditForbidden) {
				t.Errorf("%s: keys may set %s: %v", name, delegated, err)
			}
		}
	}
}
