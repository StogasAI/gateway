package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/processing/exporter/exportconfig"
)

// Each file lists what a plugin that names receivers takes and refuses, for every implementation
// that checks a policy.
func TestReceiverSourceContracts(t *testing.T) {
	for _, section := range []string{"export", "screening"} {
		raw, err := os.ReadFile("testdata/" + section + "-policies.json")
		if err != nil {
			t.Fatal(err)
		}
		var rows []struct {
			Name   string
			Source json.RawMessage
			Valid  bool
		}
		if err = json.Unmarshal(raw, &rows); err != nil {
			t.Fatal(err)
		}
		for _, row := range rows {
			t.Run(section+"/"+row.Name, func(t *testing.T) {
				_, err := CompileSource(row.Source)
				if (err == nil) != row.Valid {
					t.Fatalf("valid=%v error=%v", row.Valid, err)
				}
			})
		}
	}
}

func TestExportCompositionRulesAndInspection(t *testing.T) {
	const dest = `{"url":"https://collector.example/v1/traces"}`
	const section = `{"export":{"destinations":[` + dest + `]}}`
	const withoutContent = `{"export":{"destinations":[{"url":"https://collector.example/v1/traces","content":false}]}}`
	for _, tc := range []struct {
		name, org, key, provider string
		want                     int
		withoutContent           bool
	}{
		{"required survives neutral", `{"plugins":` + section + `}`, `{"plugins":{"export":{"destinations":[]}}}`, "openai", 1, false},
		{"exact duplicate", `{"plugins":` + section + `}`, `{"plugins":` + section + `}`, "openai", 1, false},
		{"distinct auth", `{"plugins":` + section + `}`, `{"plugins":{"export":{"destinations":[{"url":"https://collector.example/v1/traces","headers":{"Authorization":"Bearer different"}}]}}}`, "openai", 2, false},
		{"without content", `{"plugins":` + withoutContent + `}`, `{}`, "openai", 1, true},
		{"one record per receiver, with content", `{"plugins":` + withoutContent + `}`, `{"plugins":` + section + `}`, "openai", 1, false},
		{"inherited content stays", `{"plugins":` + section + `}`, `{"plugins":` + withoutContent + `}`, "openai", 1, false},
		{"default", `{"rules":{"export":{"mode":"default","plugins":` + section + `}}}`, `{}`, "openai", 1, false},
		{"neutral replaces default", `{"rules":{"export":{"mode":"default","plugins":` + section + `}}}`, `{"plugins":{"export":{"destinations":[]}}}`, "openai", 0, false},
		{"conditional applies", `{"rules":{"export":{"when":"provider.id == 'openai'","plugins":` + section + `}}}`, `{}`, "openai", 1, false},
		{"conditional skips", `{"rules":{"export":{"when":"provider.id == 'openai'","plugins":` + section + `}}}`, `{}`, "anthropic", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: ruleSource(t, tc.org)}, {Scope: KeyScope, Value: ruleSource(t, tc.key)}})
			if err != nil {
				t.Fatal(err)
			}
			active, err := base.Activate(ruleValues{"provider.id": {Type: "string", String: tc.provider}})
			if err != nil {
				t.Fatal(err)
			}
			exports, err := active.ExportConfig()
			if err != nil {
				t.Fatal(err)
			}
			n := 0
			if exports != nil {
				n = len(exports.Destinations)
				for _, d := range exports.Destinations {
					if (d.ContentReach() > 0) == tc.withoutContent {
						t.Fatalf("destination %s sends content: %v", d.URL, d.ContentReach() > 0)
					}
				}
			}
			if n != tc.want {
				t.Fatalf("destinations=%d want=%d", n, tc.want)
			}
			exported, err := shownProcessing(t, active).ExportConfig()
			if err != nil {
				t.Fatal(err)
			}
			n = 0
			if exported != nil {
				n = len(exported.Destinations)
			}
			if n != tc.want {
				t.Fatalf("inspection destinations=%d", n)
			}
		})
	}
	request, err := CompileRequest([]byte(`{"plugins":`+section+`}`), "org", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, section := range []string{"plugins.redaction", "plugins.export", "plugins"} {
		base, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: ruleSource(t, `{"delegation":{"requests":{"allow":["`+section+`"]}}}`)}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = ApplyRequest(base, request)
		if section == "plugins.redaction" {
			if !errors.Is(err, ErrRequestPolicyDenied) {
				t.Fatalf("export permission bypass: %v", err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
	}
}

// Eight destinations bound one policy, counting its rules. The policies of a
// chain have no total, so a key adds its own to an organization's eight.
func TestExportDestinationsBoundEachPolicy(t *testing.T) {
	destinations := make([]map[string]string, 8)
	for i := range destinations {
		destinations[i] = map[string]string{"url": fmt.Sprintf("https://collector.example/%d", i)}
	}
	export := map[string]any{"export": map[string]any{"destinations": destinations}}
	raw, _ := json.Marshal(map[string]any{"plugins": export})
	source := ruleSource(t, string(raw))
	const other = `{"plugins":{"export":{"destinations":[{"url":"https://other.example/"}]}}}`
	combined, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: source}, {Scope: KeyScope, Value: ruleSource(t, other)}})
	if err == nil {
		combined, err = combined.Activate(ruleValues{})
	}
	if err != nil {
		t.Fatalf("policies within their own bounds did not combine: %v", err)
	}
	if exports, err := combined.ExportConfig(); err != nil || len(exports.Destinations) != 9 {
		t.Fatalf("combined destinations = %v, %v", exports, err)
	}
	// A rule can match with its policy's own plugins, so they count together.
	raw, _ = json.Marshal(map[string]any{"plugins": export, "rules": map[string]any{"more": json.RawMessage(other)}})
	var sections *SectionsError
	if _, err := CompileSource(raw); !errors.As(err, &sections) || !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("a policy and its rule exported to nine destinations: %v", err)
	}
	// The same destination in a rule is one receiver.
	raw, _ = json.Marshal(map[string]any{"plugins": export, "rules": map[string]any{"same": map[string]any{"plugins": map[string]any{"export": map[string]any{"destinations": destinations[:1]}}}}})
	if _, err := CompileSource(raw); err != nil {
		t.Fatalf("a repeated destination counted twice: %v", err)
	}
}

// The redaction of each destination compiles a matcher of its own, as the exceptions of a redaction do, so
// what they look for counts with everything else that one policy redacts.
func TestTheRedactionsOfDestinationsCountWithTheirPolicy(t *testing.T) {
	literals := func(prefix string, count int) map[string]any {
		values := make([]string, count)
		for i := range values {
			values[i] = fmt.Sprintf("%s-%04d", prefix, i)
		}
		return map[string]any{"literals": []map[string]any{{"values": values}}}
	}
	patterns := func(prefix string, count int) (redactions []any) {
		for i := range count {
			redactions = append(redactions, map[string]any{"customPattern": fmt.Sprintf("%s%d[0-9]+", prefix, i)})
		}
		return redactions
	}
	export := func(redactions ...any) map[string]any {
		destinations := make([]map[string]any, len(redactions))
		for i, selected := range redactions {
			destinations[i] = map[string]any{"url": fmt.Sprintf("https://collector.example/%d", i), "redaction": selected}
		}
		return map[string]any{"export": map[string]any{"destinations": destinations}}
	}
	rules := func(processing ...map[string]any) map[string]any {
		named := map[string]any{}
		for i, own := range processing {
			named[fmt.Sprintf("rule-%d", i)] = map[string]any{"plugins": own}
		}
		return named
	}
	excepting := func(redaction any, exceptions map[string]any) map[string]any {
		own := maps.Clone(redaction.(map[string]any))
		own["exceptions"] = exceptions
		return own
	}
	both := export(literals("a", 600))
	both["redaction"] = literals("b", 600)
	var redacting []map[string]any
	for _, own := range patterns("b", 9) {
		redacting = append(redacting, map[string]any{"redaction": own})
	}
	const tooManyLiterals = "a policy holds at most 1000 redaction literals in 65536 bytes, counting its rules"
	const tooManyPatterns = "a policy has at most 16 custom patterns, counting its rules"
	for _, tc := range []struct {
		name   string
		source map[string]any
		want   string
	}{
		{"one destination", map[string]any{"plugins": export(literals("a", 1000))}, ""},
		{"two destinations", map[string]any{"plugins": export(literals("a", 600), literals("b", 400))}, ""},
		{"too many in two destinations", map[string]any{"plugins": export(literals("a", 600), literals("b", 401))}, tooManyLiterals},
		{"too many with the policy's own redaction", map[string]any{"plugins": both}, tooManyLiterals},
		{"too many with a rule", map[string]any{"plugins": export(literals("a", 600)), "rules": rules(export(literals("b", 600)))}, tooManyLiterals},
		{"eight patterns", map[string]any{"plugins": export(patterns("a", 8)...)}, ""},
		{"one pattern in every rule", map[string]any{"rules": rules(export(patterns("a", 1)...), export(patterns("a", 1)...))}, ""},
		{"too many patterns", map[string]any{"plugins": export(patterns("a", 8)...), "rules": rules(redacting...)}, tooManyPatterns},
		{"as many as one policy compiles", map[string]any{"plugins": export(patterns("a", 8)...), "rules": rules(redacting[1:]...)}, ""},
		{"as many with exceptions", map[string]any{"plugins": map[string]any{"redaction": excepting(literals("a", 600), literals("b", 400))}}, ""},
		{"too many with exceptions", map[string]any{"plugins": map[string]any{"redaction": excepting(literals("a", 600), literals("b", 401))}}, tooManyLiterals},
		{"too many with the exceptions of a destination", map[string]any{"plugins": export(literals("a", 300), excepting(literals("c", 1), literals("b", 700)))}, tooManyLiterals},
		{"a pattern and an exception", map[string]any{"plugins": map[string]any{"redaction": excepting(patterns("a", 1)[0], patterns("a", 1)[0].(map[string]any))}}, ""},
		{"a pattern that matches a rule's placeholder", map[string]any{"plugins": map[string]any{"redaction": map[string]any{"customPattern": "PROJECT_[A-Z]+"}}, "rules": rules(map[string]any{
			"redaction": map[string]any{"customPattern": "P-[0-9]+", "placeholder": "PROJECT_CODE"},
		})}, "a custom pattern can match a placeholder such as <PROJECT_CODE>"},
		{"too many patterns with an exception", map[string]any{"plugins": export(patterns("a", 8)...), "rules": rules(append(redacting[2:], map[string]any{
			"redaction": excepting(redacting[1]["redaction"], patterns("c", 1)[0].(map[string]any)),
		})...)}, tooManyPatterns},
	} {
		raw, err := json.Marshal(tc.source)
		if err != nil {
			t.Fatal(err)
		}
		_, err = CompileSource(raw)
		var sections *SectionsError
		if tc.want == "" && err != nil || tc.want != "" && (!errors.As(err, &sections) || !errors.Is(err, ErrInvalidConfig) || err.Error() != tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
	}
}

// Only a gateway reads an encrypted plugin, so it counts what a request opens
// with the other plugins of the same policy, and names that policy.
func TestOpenedSectionsCountWithTheirOwnPolicy(t *testing.T) {
	export := func(prefix string, count int) *Processing {
		config := &exportconfig.Config{}
		for i := range count {
			config.Destinations = append(config.Destinations, exportconfig.Destination{URL: fmt.Sprintf("https://%s-%d.example/", prefix, i)})
		}
		return &Processing{Export: config}
	}
	destinations := make([]map[string]string, 8)
	for i := range destinations {
		destinations[i] = map[string]string{"url": fmt.Sprintf("https://collector.example/%d", i)}
	}
	raw, _ := json.Marshal(map[string]any{"plugins": map[string]any{"export": map[string]any{"destinations": destinations}}})
	config, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: ruleSource(t, string(raw))}, {Scope: KeyScope, Value: ruleSource(t, `{}`)}})
	if err != nil {
		t.Fatal(err)
	}
	// The key's policy opens eight destinations of its own beside the
	// organization's eight.
	config.ActiveEncryptedSections = []EncryptedSections{{origin: Origin{Source: 1}}}
	active, err := config.WithOpened([]*Processing{export("key", 8)})
	if err != nil {
		t.Fatalf("each policy kept to its own destinations: %v", err)
	}
	if exports, err := active.ExportConfig(); err != nil || len(exports.Destinations) != 16 || len(config.ProcessingSources) != 1 {
		t.Fatalf("opened destinations were lost or changed the cached policy: %v %v", exports, err)
	}
	// One more destination in the organization's own encrypted rule passes
	// the organization's bound.
	config.ActiveEncryptedSections = []EncryptedSections{{origin: Origin{Source: 0}}}
	var sections *SectionsError
	if _, err := config.WithOpened([]*Processing{export("organization", 1)}); !errors.As(err, &sections) || sections.Scope != OrganizationScope || sections.Origin.Source != 0 {
		t.Fatalf("a policy opened a ninth destination: %v", err)
	}
}

// Policies that name one receiver send it one record whenever any of them
// would, so a policy below can add records and never take one away. A request
// policy and a rule widen the sample the same way.
func TestExportSamplesWidenAcrossPolicies(t *testing.T) {
	destination := func(sample string) string {
		if sample != "" {
			sample = `,"sample":` + sample
		}
		return `{"plugins":{"export":{"destinations":[{"url":"https://collector.example/v1/traces"` + sample + `}]}}}`
	}
	for _, tc := range []struct{ name, org, key, request, want string }{
		{"failures, then a tenth of successes", destination(`{"failed":1,"rejected":1}`), destination(`{"success":0.1}`), "", `{"failed":1,"rejected":1,"success":0.1}`},
		{"the higher rate", destination(`0.1`), destination(`0.5`), "", `0.5`},
		{"a lower rate below changes nothing", destination(`0.5`), destination(`0.01`), "", `0.5`},
		{"a narrower list below changes nothing", destination(`0.5`), destination(`{"failed":0.25}`), "", `0.5`},
		{"every record wins over a sample", destination(``), destination(`0.01`), "", ``},
		{"a sample cannot narrow every record", destination(`{"failed":1}`), destination(``), "", ``},
		{"a request adds to its key's sample", destination(`{"failed":1}`), `{}`, destination(`{"success":0.25}`), `{"failed":1,"success":0.25}`},
		{"a request cannot narrow its key's sample", destination(`0.5`), `{}`, destination(`{"unknown":0.001}`), `0.5`},
		{"the outcomes fill up to every record", destination(`{"success":1,"failed":1}`), destination(`{"cancelled":1,"rejected":1,"unknown":1}`), "", ``},
		{"a rule widens", `{"rules":{"audit":{"when":"provider.id == 'openai'","plugins":{"export":{"destinations":[{"url":"https://collector.example/v1/traces","sample":{"failed":1}}]}}}}}`, destination(`{"success":0.1}`), "", `{"failed":1,"success":0.1}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			org := tc.org
			if tc.request != "" {
				org = `{"delegation":{"requests":{"allow":["plugins.export"]}},` + org[1:]
			}
			base, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: ruleSource(t, org)}, {Scope: KeyScope, Value: ruleSource(t, tc.key)}})
			if err != nil {
				t.Fatal(err)
			}
			if tc.request != "" {
				request, err := CompileRequest([]byte(tc.request), "org", nil)
				if err != nil {
					t.Fatal(err)
				}
				if base, err = ApplyRequest(base, request); err != nil {
					t.Fatal(err)
				}
			}
			active, err := base.Activate(ruleValues{"provider.id": {Type: "string", String: "openai"}})
			if err != nil {
				t.Fatal(err)
			}
			exports, err := active.ExportConfig()
			if err != nil {
				t.Fatal(err)
			}
			inspected, err := inspectionProcessing(active.ProcessingSources)
			if err != nil {
				t.Fatal(err)
			}
			want := `{"destinations":[{"url":"https://collector.example/v1/traces"}]}`
			if tc.want != "" {
				want = `{"destinations":[{"url":"https://collector.example/v1/traces","sample":` + tc.want + `}]}`
			}
			for name, config := range map[string]any{"effective": exports, "inspected": inspected.Export} {
				encoded, err := json.Marshal(config)
				if err != nil {
					t.Fatal(err)
				}
				if string(encoded) != want {
					t.Fatalf("%s export = %s, want %s", name, encoded, want)
				}
			}
		})
	}
}

// The host of a destination leaves the gateway to say that records do not arrive there, but not one that a
// customer key encrypts or that only a request names.
func TestDestinationsKnowWhetherTheirURLIsPrivate(t *testing.T) {
	root := make([]byte, 32)
	keys := sealTestKeys(t, map[string][]byte{"root": root})
	const at = "plugins/export"
	seal := func(purpose, plaintext string) string { return sealTest(t, root, "org", purpose, plaintext) }
	const open, hidden = `{"url":"https://open.example/"}`, `{"url":"https://hidden.example/"}`
	export := func(destinations string) string {
		return `"plugins":{"export":{"destinations":[` + destinations + `]}}`
	}
	for name, tc := range map[string]struct {
		saved, request string
		want           map[string]bool
	}{
		"a readable policy":                              {`{` + export(open) + `}`, ``, map[string]bool{"open": false}},
		"an encrypted plugin":                            {`{"plugins":{"export":` + seal(at, `{"destinations":[`+hidden+`]}`) + `}}`, ``, map[string]bool{"hidden": true}},
		"an encrypted list":                              {`{"plugins":{"export":{"destinations":` + seal(at+"/destinations", `[`+hidden+`]`) + `}}}`, ``, map[string]bool{"hidden": true}},
		"an encrypted destination beside a readable one": {`{` + export(open+`,`+seal(at+"/destinations", hidden)) + `}`, ``, map[string]bool{"open": false, "hidden": true}},
		"an encrypted URL":                               {`{` + export(`{"url":`+seal(at+"/destinations/url", `"https://hidden.example/"`)+`},`+open) + `}`, ``, map[string]bool{"hidden": true, "open": false}},
		"an encrypted secret beside a readable URL":      {`{` + export(`{"url":"https://open.example/","signingSecret":`+seal(at+"/destinations/signingSecret", `"whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"`)+`}`) + `}`, ``, map[string]bool{"open": false}},
		"an encrypted plugin of another kind":            {`{"plugins":{"export":{"destinations":[` + open + `]},"redaction":` + seal("plugins/redaction", `{"presets":["email_address"]}`) + `}}`, ``, map[string]bool{"open": false}},
		"an encrypted rule beside a readable policy":     {`{` + export(open) + `,"rules":{"all":{"when":"true","plugins":{"export":` + seal(at, `{"destinations":[`+hidden+`]}`) + `}}}}`, ``, map[string]bool{"open": false, "hidden": true}},
		"a request's own policy":                         {`{` + export(open) + `}`, `{` + export(hidden) + `}`, map[string]bool{"open": false, "hidden": true}},
		"a rule of a request's own policy":               {`{}`, `{"rules":{"all":{"when":"true",` + export(hidden) + `}}}`, map[string]bool{"hidden": true}},
		"a request's own encrypted policy":               {`{}`, `{"plugins":{"export":` + seal(at, `{"destinations":[`+hidden+`]}`) + `}}`, map[string]bool{"hidden": true}},
		// What a saved policy states openly is no secret of a request or of an encrypted value.
		"a request that names a readable destination": {`{` + export(open) + `}`, `{` + export(open) + `}`, map[string]bool{"open": false}},
		"an encrypted copy of a readable destination": {`{` + export(seal(at+"/destinations", open)) + `,"rules":{"all":{"when":"true",` + export(open) + `}}}`, ``, map[string]bool{"open": false}},
	} {
		t.Run(name, func(t *testing.T) {
			document, err := ParseSourceDocument([]byte(tc.saved))
			if err != nil {
				t.Fatal(err)
			}
			saved, err := document.RoutingSource()
			if err != nil {
				t.Fatal(err)
			}
			config, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: ruleSource(t, `{"delegation":{"requests":{"allow":["plugins"]}}}`)}, {Scope: KeyScope, Value: saved}})
			if err != nil {
				t.Fatal(err)
			}
			if tc.request != "" {
				request, err := CompileRequest([]byte(tc.request), "org", keys)
				if err != nil {
					t.Fatal(err)
				}
				if config, err = ApplyRequest(config, request); err != nil {
					t.Fatal(err)
				}
			}
			if config, err = config.Activate(ruleValues{}); err != nil {
				t.Fatal(err)
			}
			var opened []*Processing
			for _, encrypted := range config.ActiveEncryptedSections {
				source, err := encrypted.Document.OpenSections("org", keys, encrypted.Units)
				if err != nil {
					t.Fatal(err)
				}
				opened = append(opened, source.Config.Processing)
			}
			if config, err = config.WithOpened(opened); err != nil {
				t.Fatal(err)
			}
			exports, err := config.ExportConfig()
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]bool{}
			for _, d := range exports.Destinations {
				got[strings.TrimSuffix(strings.TrimPrefix(d.URL, "https://"), ".example/")] = d.Private
			}
			if !maps.Equal(got, tc.want) {
				t.Fatalf("private destinations %v, want %v", got, tc.want)
			}
			// The compiled policies are shared, so nothing marks them.
			if again, err := config.ExportConfig(); err != nil || len(again.Destinations) != len(exports.Destinations) {
				t.Fatal(again, err)
			}
		})
	}
}
