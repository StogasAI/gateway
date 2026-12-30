package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/processing/screening/screeningconfig"
)

// Every policy's services must allow a request, so a policy adds services and never takes away or
// weakens another's. What the editor shows is what a request gets.
func TestServicesOfEveryPolicyScreen(t *testing.T) {
	const check = `{"url":"https://check.example/"}`
	screen := func(services string) string { return `{"plugins":{"screening":{"services":[` + services + `]}}}` }
	rule := func(when, services string) string {
		return `{"rules":{"checked":{` + when + `"plugins":{"screening":{"services":[` + services + `]}}}}}`
	}
	for _, tc := range []struct {
		name, org, key, request, want string
	}{
		{"no policy screens", `{}`, `{}`, "", `null`},
		{"an empty list removes nothing", screen(check), screen(``), "", `{"services":[` + check + `]}`},
		{"the same service twice", screen(check), screen(check), "", `{"services":[` + check + `]}`},
		{"a weaker copy is another check", screen(check), screen(`{"url":"https://check.example/","content":"none","onFailure":"allow"}`), "",
			`{"services":[` + check + `,{"url":"https://check.example/","content":"none","onFailure":"allow"}]}`},
		{"a key adds its own", screen(check), screen(`{"url":"https://other.example/"}`), "", `{"services":[` + check + `,{"url":"https://other.example/"}]}`},
		{"a request adds its own", screen(check), `{}`, screen(`{"url":"https://other.example/"}`), `{"services":[` + check + `,{"url":"https://other.example/"}]}`},
		{"a default", rule(`"mode":"default",`, check), `{}`, "", `{"services":[` + check + `]}`},
		{"a requirement replaces a default", rule(`"mode":"default",`, check), screen(`{"url":"https://other.example/"}`), "", `{"services":[{"url":"https://other.example/"}]}`},
		{"an empty list replaces a default", rule(`"mode":"default",`, check), screen(``), "", `{"services":[]}`},
		{"a rule that applies", rule(`"when":"provider.id == 'openai'",`, check), `{}`, "", `{"services":[` + check + `]}`},
		{"a rule that does not", rule(`"when":"provider.id == 'azure'",`, check), `{}`, "", `null`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			org := tc.org
			if tc.request != "" {
				org = `{"delegation":{"requests":{"allow":["plugins.screening"]}},` + org[1:]
			}
			combined, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: ruleSource(t, org)}, {Scope: KeyScope, Value: ruleSource(t, tc.key)}})
			if err != nil {
				t.Fatal(err)
			}
			if tc.request != "" {
				request, err := CompileRequest([]byte(tc.request), "org", nil)
				if err != nil {
					t.Fatal(err)
				}
				if combined, err = ApplyRequest(combined, request); err != nil {
					t.Fatal(err)
				}
			}
			active, err := combined.Activate(ruleValues{"provider.id": {Type: "string", String: "openai"}})
			if err != nil {
				t.Fatal(err)
			}
			services, err := active.ScreeningConfig()
			if err != nil {
				t.Fatal(err)
			}
			inspected, err := inspectionProcessing(active.ProcessingSources)
			if err != nil {
				t.Fatal(err)
			}
			shown := (*screeningconfig.Config)(nil)
			if inspected != nil {
				shown = inspected.Screening
			}
			for name, config := range map[string]*screeningconfig.Config{"request": services, "editor": shown} {
				if got, _ := json.Marshal(config); string(got) != tc.want {
					t.Errorf("%s: %s, want %s", name, got, tc.want)
				}
			}
		})
	}
	// A request may add services only where its policies let it.
	request, err := CompileRequest([]byte(screen(check)), "org", nil)
	if err != nil {
		t.Fatal(err)
	}
	for section, allowed := range map[string]bool{"plugins.redaction": false, "plugins.screening": true, "plugins": true} {
		base, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: ruleSource(t, `{"delegation":{"requests":{"allow":["`+section+`"]}}}`)}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = ApplyRequest(base, request); allowed != (err == nil) || !allowed && !errors.Is(err, ErrRequestPolicyDenied) {
			t.Errorf("a request with permission for %s: %v", section, err)
		}
	}
}

// Eight services bound one policy, counting its rules and what it encrypts. The policies of a
// chain have no total, so a key adds its own to an organization's eight.
func TestServicesBoundEachPolicy(t *testing.T) {
	services := make([]map[string]string, screeningconfig.MaxServices)
	for i := range services {
		services[i] = map[string]string{"url": fmt.Sprintf("https://check.example/%d", i)}
	}
	screening := map[string]any{"screening": map[string]any{"services": services}}
	const other = `{"plugins":{"screening":{"services":[{"url":"https://other.example/"}]}}}`
	source := func(document map[string]any) []byte { raw, _ := json.Marshal(document); return raw }
	full := ruleSource(t, string(source(map[string]any{"plugins": screening})))
	combined, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: full}, {Scope: KeyScope, Value: ruleSource(t, other)}})
	if err != nil {
		t.Fatal(err)
	}
	if services, err := combined.ScreeningConfig(); err != nil || len(services.Services) != 9 {
		t.Fatalf("policies within their own bounds combine to %v, %v", services, err)
	}
	var sections *SectionsError
	if _, err := CompileSource(source(map[string]any{"plugins": screening, "rules": map[string]any{"more": json.RawMessage(other)}})); !errors.As(err, &sections) || !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("a policy and its rule asked nine services: %v", err)
	}
	// The same service in a rule is one check.
	same := map[string]any{"plugins": map[string]any{"screening": map[string]any{"services": services[:1]}}}
	if _, err := CompileSource(source(map[string]any{"plugins": screening, "rules": map[string]any{"same": same}})); err != nil {
		t.Fatalf("a repeated service counted twice: %v", err)
	}
	// Only a gateway reads what a policy encrypts, so it counts that when a request opens it.
	opened := &Processing{Screening: &screeningconfig.Config{Services: []screeningconfig.Service{{URL: "https://sealed.example/"}}}}
	combined.ActiveEncryptedSections = []EncryptedSections{{origin: Origin{Source: 1}}}
	active, err := combined.WithOpened([]*Processing{opened})
	if err != nil {
		t.Fatalf("the key's policy kept to its own services: %v", err)
	}
	if services, err := active.ScreeningConfig(); err != nil || len(services.Services) != 10 {
		t.Fatalf("an opened service was lost: %v, %v", services, err)
	}
	combined.ActiveEncryptedSections = []EncryptedSections{{origin: Origin{Source: 0}}}
	if _, err := combined.WithOpened([]*Processing{opened}); !errors.As(err, &sections) || sections.Scope != OrganizationScope {
		t.Fatalf("the organization's policy opened a ninth service: %v", err)
	}
}
