package policy

import (
	"encoding/json"
	"errors"
	"testing"
)

// Each part that any policy of a chain turns on applies and the longest interval wins, so a
// key or a request cannot remove what an organization requires. A requirement replaces a
// default, as for every plugin.
func TestPaddingOfEveryPolicyCombines(t *testing.T) {
	plugin := func(padding string) string { return `{"plugins":{"padding":` + padding + `}}` }
	byDefault := func(padding string) string {
		return `{"rules":{"padded":{"mode":"default","plugins":{"padding":` + padding + `}}}}`
	}
	for name, tc := range map[string]struct {
		sources []string
		want    Padding
	}{
		"no policy sets it":      {[]string{`{}`, `{"timeouts":{"totalSeconds":30}}`}, Padding{}},
		"the organization":       {[]string{plugin(`{"providerRequest":true}`), `{}`}, Padding{ProviderRequest: true}},
		"a key":                  {[]string{`{}`, plugin(`{"providerRequest":true}`)}, Padding{ProviderRequest: true}},
		"false removes nothing":  {[]string{plugin(`{"providerRequest":true}`), plugin(`{"providerRequest":false}`)}, Padding{ProviderRequest: true}},
		"parts join":             {[]string{plugin(`{"intervalMilliseconds":100}`), plugin(`{"providerRequest":true}`)}, Padding{ProviderRequest: true, IntervalMilliseconds: 100}},
		"the longest interval":   {[]string{plugin(`{"intervalMilliseconds":100}`), plugin(`{"intervalMilliseconds":250}`)}, Padding{IntervalMilliseconds: 250}},
		"a default":              {[]string{byDefault(`{"providerRequest":true}`)}, Padding{ProviderRequest: true}},
		"a requirement replaces": {[]string{byDefault(`{"providerRequest":true}`), plugin(`{"providerRequest":false}`)}, Padding{}},
		"an empty one replaces":  {[]string{byDefault(`{"providerRequest":true}`), plugin(`{}`)}, Padding{}},
		"another plugin's requirement leaves the default": {[]string{byDefault(`{"providerRequest":true}`), `{"plugins":{"promptCaching":"off"}}`}, Padding{ProviderRequest: true}},
		"a rule that applies":                             {[]string{`{"rules":{"padded":{"when":"request.interface == 'messages'","plugins":{"padding":{"providerRequest":true}}}}}`}, Padding{ProviderRequest: true}},
		"a rule that does not":                            {[]string{`{"rules":{"padded":{"when":"request.interface == 'responses'","plugins":{"padding":{"providerRequest":true}}}}}`}, Padding{}},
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
				t.Fatalf("padding %+v, want %+v", got, tc.want)
			}
		})
	}
	for _, padding := range []string{`true`, `{"providerRequest":"on"}`, `{"providerRequest":true,"block":64}`, `{"response":true}`, `{"intervalMilliseconds":0}`, `{"intervalMilliseconds":49}`, `{"intervalMilliseconds":2001}`, `{"intervalMilliseconds":1.5}`} {
		if _, err := CompileSource([]byte(plugin(padding))); err == nil {
			t.Errorf("%s compiled", padding)
		}
	}
	for _, padding := range []string{`{}`, `{"intervalMilliseconds":50}`, `{"intervalMilliseconds":2000}`, `{"providerRequest":false}`} {
		if _, err := CompileSource([]byte(plugin(padding))); err != nil {
			t.Errorf("%s: %v", padding, err)
		}
	}
	// A request has one reply, so no fallback may change how it is sent.
	if _, err := CompileSource([]byte(`{"rules":{"padded":{"when":"provider.id == 'openai'","plugins":{"padding":{"providerRequest":true}}}}}`)); err == nil {
		t.Error("a rule on the provider set padding")
	}
	if _, err := ComposeSources([]ScopedSource{{Scope: CredentialScope, Value: ruleSource(t, plugin(`{"providerRequest":true}`))}}); err == nil {
		t.Error("a credential policy set padding")
	}
}

// Padding and screening are plugins of their own names, which an edit needs permission for like
// any other.
func TestPluginsNeedTheirPermissions(t *testing.T) {
	for name, plugin := range map[string]struct {
		permission Permission
		settings   string
	}{
		"plugins.padding":   {permissionPadding, `{"padding":{"providerRequest":true}}`},
		"plugins.screening": {permissionScreening, `{"screening":{"services":[{"url":"https://check.example/"}]}}`},
	} {
		var permission Permission
		if err := json.Unmarshal([]byte(`{"allow":["`+name+`"]}`), &permission); err != nil {
			t.Fatal(err)
		}
		if raw, _ := json.Marshal(permission); permission != plugin.permission || string(raw) != `{"allow":["`+name+`"]}` {
			t.Fatalf("permission %b written as %s", permission, raw)
		}
		edit := &InspectionEdit{Scope: KeyScope, Previous: json.RawMessage(`{}`)}
		for delegated, allowed := range map[string]bool{`"timeouts"`: false, `"plugins.redaction"`: false, `"plugins"`: true, `"` + name + `"`: true} {
			_, err := InspectSources([]InspectionSource{
				{Scope: OrganizationScope, ID: "org", Config: json.RawMessage(`{"delegation":{"keys":{"allow":[` + delegated + `]}}}`)},
				{Scope: KeyScope, Config: json.RawMessage(`{"plugins":` + plugin.settings + `}`)},
			}, edit)
			if allowed != (err == nil) || !allowed && !errors.Is(err, ErrPolicyEditForbidden) {
				t.Errorf("%s: keys may set %s: %v", name, delegated, err)
			}
		}
	}
}
