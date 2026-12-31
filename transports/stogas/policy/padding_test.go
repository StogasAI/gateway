package policy

import "testing"

// On wins over every off, so a key or a request cannot turn off what its organization requires, and a
// requirement replaces a default, as for every section.
func TestPaddingOfEveryPolicyCombines(t *testing.T) {
	const on, off = `{"padding":"on"}`, `{"padding":"off"}`
	inRule := func(rule, mode string) string {
		return `{"rules":{"r":{` + rule + `,"padding":"` + mode + `"}}}`
	}
	for name, tc := range map[string]struct {
		sources []string
		want    string
	}{
		"no policy sets it":         {[]string{`{}`, `{"pacing":{"intervalMilliseconds":100}}`}, ""},
		"the organization":          {[]string{off, `{}`}, PaddingOff},
		"a key":                     {[]string{`{}`, off}, PaddingOff},
		"off against on":            {[]string{on, off}, PaddingOn},
		"on against off":            {[]string{off, on}, PaddingOn},
		"a default":                 {[]string{inRule(`"mode":"default"`, "off")}, PaddingOff},
		"off replaces a default":    {[]string{inRule(`"mode":"default"`, "on"), off}, PaddingOff},
		"the nearest default":       {[]string{inRule(`"mode":"default"`, "on"), inRule(`"mode":"default"`, "off")}, PaddingOff},
		"another section leaves it": {[]string{inRule(`"mode":"default"`, "off"), `{"pacing":{}}`}, PaddingOff},
		"a rule that applies":       {[]string{inRule(`"when":"request.interface == 'messages'"`, "off")}, PaddingOff},
		"a rule that does not":      {[]string{inRule(`"when":"request.interface == 'responses'"`, "off")}, ""},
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
			if got := active.Padding(); got != tc.want {
				t.Fatalf("padding = %q, want %q", got, tc.want)
			}
			if got := shownProcessing(t, active).Padding(); got != tc.want {
				t.Fatalf("inspection gives %q, and execution %q", got, tc.want)
			}
		})
	}
	for _, value := range []string{`true`, `false`, `null`, `""`, `"On"`, `"auto"`, `512`, `{}`, `["off"]`} {
		if _, err := CompileSource([]byte(`{"padding":` + value + `}`)); err == nil {
			t.Errorf("accepted %s", value)
		}
	}
	// A request has one reply, so no fallback may change how it is sent.
	if _, err := CompileSource([]byte(inRule(`"when":"provider.id == 'openai'"`, "off"))); err == nil {
		t.Error("a rule on the provider set padding")
	}
	if _, err := ComposeSources([]ScopedSource{{Scope: CredentialScope, Value: ruleSource(t, off)}}); err == nil {
		t.Error("a credential policy set padding")
	}
}
