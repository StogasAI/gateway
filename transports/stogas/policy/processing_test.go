package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/inputfiles/filetype"
	"github.com/maximhq/bifrost/transports/stogas/processing/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction/redactionconfig"
)

func TestTextExtractionRequirementsAndDefaults(t *testing.T) {
	const (
		docx = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
		xlsx = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
		off  = TextExtractionOff
		auto = TextExtractionAuto
		all  = TextExtractionAlways
	)
	// modes are the modes of a plain text file, a CSV file, a Word file and an Excel file.
	type modes [4]string
	files := [4]filetype.Type{{Family: filetype.Text, MediaType: "text/plain"}, {Family: filetype.Text, MediaType: "text/csv"}, {Family: filetype.Office, MediaType: docx}, {Family: filetype.Office, MediaType: xlsx}}
	of := func(extraction TextExtraction) (got modes) {
		for i, file := range files {
			got[i] = extraction.Mode(file)
		}
		return got
	}
	text := func(mode string) modes { return modes{mode, mode, off, off} }
	required := func(extraction string) string { return `{"textExtraction":` + extraction + `}` }
	byDefault := func(extraction string) string {
		return `{"rules":{"extract":{"mode":"default","textExtraction":` + extraction + `}}}`
	}
	for _, tc := range []struct {
		name    string
		sources []string
		want    modes
	}{
		// The gateway changes no file unless a policy says so.
		{"omitted", []string{`{}`}, text(off)},
		{"off where nothing is stronger", []string{`{}`, required(`{"text":"off"}`)}, text(off)},
		{"the strongest requirement", []string{required(`{"text":"always"}`), required(`{"text":"off"}`)}, text(all)},
		{"auto over off", []string{required(`{"text":"off"}`), required(`{"text":"auto"}`)}, text(auto)},
		{"always over auto", []string{required(`{"text":"auto"}`), required(`{"text":"always"}`)}, text(all)},
		{"default", []string{byDefault(`{"text":"auto"}`)}, text(auto)},
		{"a requirement replaces the default", []string{byDefault(`{"text":"always"}`), required(`{"text":"off"}`)}, text(off)},
		{"another section's requirement", []string{byDefault(`{"text":"always"}`), `{"redaction":{}}`}, text(all)},
		// Each family combines on its own.
		{"families of two policies", []string{required(`{"text":"auto"}`), required(`{"office":"always"}`)}, modes{auto, auto, all, all}},
		{"the strongest of each family", []string{required(`{"text":"always","office":"auto"}`), required(`{"text":"auto","office":"off"}`)}, modes{all, all, auto, auto}},
		{"a requirement replaces the default of its family alone", []string{byDefault(`{"text":"auto","office":"auto"}`), required(`{"office":"off"}`)}, modes{auto, auto, off, off}},
		// A media type decides for its files in place of the family of the same policy, and never
		// weakens what another policy sets.
		{"a media type alone", []string{required(`{"text/csv":"auto","` + xlsx + `":"always"}`)}, modes{off, auto, off, all}},
		{"a media type above its family", []string{required(`{"text":"auto","text/csv":"always"}`)}, modes{auto, all, off, off}},
		{"a media type below its family", []string{required(`{"office":"always","` + xlsx + `":"off"}`)}, modes{off, off, all, off}},
		{"another policy's family over a media type", []string{required(`{"office":"always","` + xlsx + `":"off"}`), required(`{"office":"auto"}`)}, modes{off, off, all, auto}},
		{"another policy's media type over a family", []string{required(`{"text":"auto"}`), required(`{"text/csv":"always"}`)}, modes{auto, all, off, off}},
		{"off for a media type against another policy", []string{required(`{"text":"always"}`), required(`{"text/csv":"off"}`)}, text(all)},
		{"the strongest of a media type", []string{required(`{"text/csv":"auto"}`), required(`{"text/csv":"always"}`), required(`{"text/csv":"off"}`)}, modes{off, all, off, off}},
		// A media type is a setting of its family, so it replaces the family's defaults.
		{"a required media type replaces the default of its family", []string{byDefault(`{"text":"auto","office":"auto"}`), required(`{"text/csv":"always"}`)}, modes{off, all, auto, auto}},
		{"a required family replaces a default media type", []string{byDefault(`{"text/csv":"always","` + xlsx + `":"always"}`), required(`{"text":"auto"}`)}, modes{auto, auto, off, all}},
		{"a default media type beside a default family of one policy", []string{
			`{"rules":{"csv":{"mode":"default","textExtraction":{"text/csv":"always"}},"text":{"mode":"default","textExtraction":{"text":"auto"}}}}`}, modes{auto, all, off, off}},
		{"a nearer default media type replaces the default of its family", []string{byDefault(`{"text":"auto","office":"auto"}`), byDefault(`{"text/csv":"always"}`)}, modes{off, all, auto, auto}},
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
			if got := of(active.TextExtraction()); got != tc.want {
				t.Fatalf("extraction = %v, want %v", got, tc.want)
			}
			if _, err := CompileRedaction(active); err != nil {
				t.Fatal(err)
			}
			if got := of(shownProcessing(t, active).TextExtraction()); got != tc.want {
				t.Fatalf("inspection gives %v, and execution %v", got, tc.want)
			}
		})
	}
}

func TestTextExtractionTakesOnlyItsFilesAndModes(t *testing.T) {
	for _, value := range []string{
		`true`, `"auto"`, `null`, `{}`, `[]`, `{"text":"yes"}`, `{"text":"Always"}`, `{"text":""}`, `{"text":true}`, `{"text":null}`,
		`{"PDF":"auto"}`, `{"text":"auto","pdfs":"auto"}`, `{"Text":"auto"}`,
		// A media type must be one that a family holds, in full and in lowercase.
		`{"application/x-pdf":"auto"}`, `{"image/png":"auto"}`, `{"application/zip":"auto"}`, `{"application/msword":"auto"}`,
		`{"text/*":"auto"}`, `{"*/*":"auto"}`, `{"Text/CSV":"auto"}`, `{"text/csv; charset=utf-8":"auto"}`, `{"csv":"auto"}`, `{".csv":"auto"}`,
		`{"text/csv":"yes"}`, `{"text":"auto","text/csv":null}`,
	} {
		if _, err := CompileSource([]byte(`{"textExtraction":` + value + `}`)); err == nil {
			t.Errorf("accepted %s", value)
		}
	}
	for _, value := range []string{
		`{"text":"auto"}`, `{"office":"off"}`, `{"pdf":"auto"}`, `{"pdf":"always","application/pdf":"off"}`, `{"text/csv":"always"}`, `{"text/x-python":"auto"}`, `{"application/json":"off"}`,
		`{"application/ld+json":"auto"}`, `{"image/svg+xml":"auto"}`, `{"application/vnd.oasis.opendocument.spreadsheet":"always"}`,
		`{"text":"auto","text/csv":"always","office":"off","application/vnd.ms-excel.sheet.macroenabled.12":"auto"}`,
	} {
		if _, err := CompileSource([]byte(`{"textExtraction":` + value + `}`)); err != nil {
			t.Errorf("refused %s: %v", value, err)
		}
	}
}

func TestTextExtractionRequiresItsOwnRequestPermission(t *testing.T) {
	request, err := CompileRequest([]byte(`{"textExtraction":{"text":"always"}}`), "org", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, section := range []string{"redaction", "textExtraction.text", "textExtraction"} {
		source := ruleSource(t, `{"delegation":{"requests":{"allow":["`+section+`"]}}}`)
		base, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: source}})
		if err != nil {
			t.Fatal(err)
		}
		_, err = ApplyRequest(base, request)
		if section == "redaction" {
			if !errors.Is(err, ErrRequestPolicyDenied) {
				t.Fatalf("redaction permission granted extraction: %v", err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
	}
}

// The strongest mode wins, so the combined policy names the first policy that sets it, not every
// policy that sets a mode.
func TestInspectionNamesThePolicyWhoseTextExtractionModeWins(t *testing.T) {
	result, err := InspectSources([]InspectionSource{
		{Scope: OrganizationScope, Config: json.RawMessage(`{"textExtraction":{"text":"auto"}}`)},
		{Scope: RoleScope, ID: "role", Config: json.RawMessage(`{"textExtraction":{"text":"always"}}`)},
		{Scope: KeyScope, ID: "key", Config: json.RawMessage(`{"textExtraction":{"text":"always"}}`)},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var setBy []string
	entries, _ := result.Effective["setBy"].([]map[string]any)
	for _, entry := range entries {
		if entry["setting"] == "textExtraction.text" {
			setBy = append(setBy, fmt.Sprint(entry["policy"]))
		}
	}
	if len(setBy) != 1 || !strings.Contains(setBy[0], "role") {
		t.Fatalf("textExtraction.text set by %v", setBy)
	}
}

// A media type takes its family's mode from a policy that sets no mode for the type, so the
// combined policy states the mode that its files get, and the family names each policy that
// gives one of its modes.
func TestInspectionCombinesMediaTypesWithTheirFamilies(t *testing.T) {
	const xlsx = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
	result, err := InspectSources([]InspectionSource{
		{Scope: OrganizationScope, Config: json.RawMessage(`{"textExtraction":{"office":"always","` + xlsx + `":"off"}}`)},
		{Scope: RoleScope, ID: "role", Config: json.RawMessage(`{"textExtraction":{"office":"auto"}}`)},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(result.Effective)
	if err != nil {
		t.Fatal(err)
	}
	var effective struct {
		TextExtraction map[string]string
		SetBy          []struct {
			Setting string
			Policy  struct{ Scope, ID string }
		} `json:"setBy"`
	}
	if err := json.Unmarshal(raw, &effective); err != nil {
		t.Fatal(err)
	}
	if got := effective.TextExtraction; len(got) != 2 || got["office"] != "always" || got[xlsx] != "auto" {
		t.Fatalf("combined text extraction %v", got)
	}
	// The organization gives Word files their mode, and the role gives Excel files theirs.
	var setBy []string
	for _, entry := range effective.SetBy {
		setBy = append(setBy, entry.Setting+" "+string(entry.Policy.Scope)+entry.Policy.ID)
	}
	if want := []string{"textExtraction.office " + string(OrganizationScope), "textExtraction.office " + string(RoleScope) + "role"}; !slices.Equal(setBy, want) {
		t.Fatalf("set by %v, want %v", setBy, want)
	}
}

// A default's media types are part of its family's setting, so a requirement for the family, or
// for another of its media types, replaces them as one.
func TestInspectionNamesAReplacedMediaTypeByItsFamily(t *testing.T) {
	key := `{"rules":{"d":{"mode":"default","textExtraction":{"text":"auto","text/csv":"always","office":"auto"}}}}`
	inspection, err := InspectSources([]InspectionSource{
		{Scope: OrganizationScope, Config: json.RawMessage(`{"textExtraction":{"application/json":"off"}}`)},
		{Scope: KeyScope, ID: "key", Config: json.RawMessage(key)},
	}, &InspectionEdit{Scope: KeyScope, ID: "key", Previous: json.RawMessage(key)})
	if err != nil {
		t.Fatal(err)
	}
	rules, _ := inspection.Effective["rules"].([]map[string]any)
	want := []map[string]any{{"setting": "textExtraction.text", "policy": map[string]any{"scope": OrganizationScope}}}
	if len(rules) != 1 || !reflect.DeepEqual(rules[0]["replaced"], want) {
		t.Fatalf("rules: %+v", rules)
	}
	if notes := []InspectionNote{{Kind: "replaced", Scope: OrganizationScope, Sections: []string{"textExtraction.text"}}}; !reflect.DeepEqual(inspection.Notes, notes) {
		t.Fatalf("notes: %+v", inspection.Notes)
	}
}

// Routing decides, before any section is opened, whether a pair's policy refuses an attachment that
// stays opaque, and the pair's preparation refuses it under the same name: the setting that reads
// all input text. An encrypted redaction counts whatever it holds, and an empty one reads nothing.
func TestInputCheckNamesTheSettingThatReadsAllInputText(t *testing.T) {
	fixture, _ := loadWebcryptoFixture(t)
	envelope, err := json.Marshal(fixture.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	encrypted := `"redaction":{"encrypted":` + string(envelope) + `}`
	for _, tc := range []struct{ name, source, want string }{
		{"nothing", `{}`, ""},
		{"text extraction", `{"textExtraction":{"text":"always"}}`, ""},
		{"empty redaction", `{"redaction":{}}`, ""},
		{"ASCII input", `{"input":{"asciiOnly":true}}`, "input.asciiOnly"},
		{"redaction", `{"redaction":{"presets":["email_address"]}}`, "redaction"},
		{"redaction of one request part", `{"redaction":{"presets":["email_address"],"parts":["tool_results"],"action":"refuse"}}`, "redaction"},
		{"redaction of responses", `{"redaction":{"presets":["email_address"],"parts":["response"]}}`, ""},
		{"encrypted redaction", `{` + encrypted + `}`, "redaction"},
		{"encrypted redaction of a matched rule", `{"rules":{"private":{"when":"provider.id == 'openai'",` + encrypted + `}}}`, "redaction"},
		{"encrypted redaction of an unmatched rule", `{"rules":{"private":{"when":"provider.id == 'azure'",` + encrypted + `}}}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The gateway compiles a source for routing without opening its ciphertext.
			document, err := ParseSourceDocument([]byte(tc.source))
			if err != nil {
				t.Fatal(err)
			}
			source, err := document.RoutingSource()
			if err != nil {
				t.Fatal(err)
			}
			combined, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: source}})
			if err != nil {
				t.Fatal(err)
			}
			active, err := combined.Activate(ruleValues{"provider.id": {Type: "string", String: "openai"}})
			if err != nil {
				t.Fatal(err)
			}
			if got := active.InputCheck(); got != tc.want {
				t.Fatalf("input check %q, want %q", got, tc.want)
			}
		})
	}
}

// A refused request passes over the other pairs under the policy or the rule that refused it, so each one that can
// refuse a request for what it says is located, and no other.
func TestRequestChecksLocateWhatCanRefuseARequest(t *testing.T) {
	fixture, _ := loadWebcryptoFixture(t)
	envelope, err := json.Marshal(fixture.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	encrypted := `{"encrypted":` + string(envelope) + `}`
	const ascii, mail, service = `"input":{"asciiOnly":true}`, `"redaction":{"presets":["email_address"]`, `"screening":{"services":[{"url":"https://check.example/","checks":[`
	rule := func(when, settings string) string {
		return `"rules":{"r":{"when":"provider.id == '` + when + `'",` + settings + `}}`
	}
	for _, test := range []struct {
		name, organization, key string
		want                    []Origin
	}{
		{"settings that refuse nothing", `"textExtraction":{"text":"always"},"redaction":{}`, `"promptCaching":"5m","input":{"asciiOnly":false}`, nil},
		{"ASCII input", ascii, "", []Origin{{}}},
		{"ASCII input of a matched rule", "", rule("openai", ascii), []Origin{{Source: 1, Rule: "r"}}},
		{"ASCII input of another rule", "", rule("azure", ascii), nil},
		{"a default that a requirement replaces", `"rules":{"r":{"mode":"default",` + ascii + `}}`, `"input":{"asciiOnly":false}`, nil},
		{"media types", "", `"input":{"mediaTypes":{"deny":["image/*"]}}`, []Origin{{Source: 1}}},
		{"redaction of requests", mail + `}`, rule("openai", mail+`,"action":"refuse"}`), []Origin{{}, {Source: 1, Rule: "r"}}},
		{"redaction of responses", mail + `,"parts":["response"]}`, "", []Origin{{}}},
		{"redaction that only records", mail + `,"action":"record"}`, "", nil},
		{"screening of requests", "", service + `"request","response"]}]}`, []Origin{{Source: 1}}},
		{"screening of responses", "", service + `"response"]}]}`, nil},
		{"encrypted sections", `"screening":` + encrypted, rule("openai", `"instructions":`+encrypted), []Origin{{}, {Source: 1, Rule: "r"}}},
	} {
		var sources []ScopedSource
		for i, settings := range []string{test.organization, test.key} {
			document, err := ParseSourceDocument([]byte("{" + settings + "}"))
			if err != nil {
				t.Fatalf("%s: %v", test.name, err)
			}
			source, err := document.RoutingSource()
			if err != nil {
				t.Fatalf("%s: %v", test.name, err)
			}
			sources = append(sources, ScopedSource{Scope: []Scope{OrganizationScope, KeyScope}[i], Value: source})
		}
		combined, err := ComposeSources(sources)
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		active, err := combined.Activate(ruleValues{"provider.id": {Type: "string", String: "openai"}})
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		if got := active.RequestChecks(); !slices.Equal(got, test.want) {
			t.Errorf("%s: %+v, want %+v", test.name, got, test.want)
		}
	}
}

// The gateway keeps one value for the equal sections of several policies, which joins a
// request once. The first of these policies stands for it, whether a rule holds its section or not.
func TestSharedProcessingNamesTheFirstPolicy(t *testing.T) {
	const section = `"redaction":{"presets":["email_address"],"action":"refuse"}`
	for _, tc := range []struct {
		name, organization, key string
		want                    Origin
	}{
		{"two policies", `{` + section + `}`, `{` + section + `}`, Origin{}},
		{"a rule and a policy below it", `{"rules":{"mail":{` + section + `}}}`, `{` + section + `}`, Origin{Rule: "mail"}},
		{"a policy and a rule below it", `{` + section + `}`, `{"rules":{"mail":{` + section + `}}}`, Origin{}},
		{"a policy and its own rule", `{}`, `{` + section + `,"rules":{"mail":{` + section + `}}}`, Origin{Source: 1}},
		{"two rules", `{"rules":{"a":{` + section + `},"b":{` + section + `}}}`, `{}`, Origin{Rule: "a"}},
	} {
		sources := []ScopedSource{{Scope: OrganizationScope, Value: ruleSource(t, tc.organization)}, {Scope: KeyScope, Value: ruleSource(t, tc.key)}}
		var shared *Processing
		share := func(config *Config) {
			if config.Processing == nil {
				return
			}
			if shared == nil {
				shared = config.Processing
			}
			config.Processing = shared
		}
		for _, source := range sources {
			share(source.Value.Config)
			for _, rule := range source.Value.Rules {
				share(rule.Value.Config)
			}
		}
		combined, err := ComposeSources(sources)
		if err != nil {
			t.Fatal(err)
		}
		active, err := combined.Activate(ruleValues{})
		if err != nil {
			t.Fatal(err)
		}
		if got := active.RefusingSettings(); len(active.ProcessingSources) != 1 || len(got) != 1 || got[0].Origin != tc.want {
			t.Errorf("%s: %+v of %d sections, want %+v", tc.name, got, len(active.ProcessingSources), tc.want)
		}
	}
}

// A custom pattern compiles with its policy, wherever the policy holds it and whoever sends it, so that no
// request meets one that does not. The reason never quotes the pattern, and one that is encrypted gets none.
func TestAPatternThatDoesNotCompileIsRefusedWithItsPolicy(t *testing.T) {
	compile := map[string]func(raw string) error{
		"saved":   func(raw string) error { _, err := InspectSource([]byte(raw)); return err },
		"stored":  func(raw string) error { _, err := InspectStored([]byte(raw)); return err },
		"request": func(raw string) error { _, err := CompileRequest([]byte(raw), "org", nil); return err },
	}
	places := map[string]string{
		"redaction":                       `{"redaction":%s}`,
		"rules.mail.redaction":            `{"rules":{"mail":{"redaction":%s}}}`,
		"export.destinations.0.redaction": `{"export":{"destinations":[{"url":"https://collector.example/","redaction":%s}]}}`,
	}
	const syntax = "This regular expression does not work in RE2: "
	const empty = "This also matches empty text. Make it match at least one character"
	for pattern, want := range map[string]string{
		`EMP-[0-9]{6}`: "",
		`SECRET-(`:     syntax + "missing closing )",
		`(?=SECRET)`:   syntax + "invalid or unsupported Perl syntax",
		`SECRET{1001}`: syntax + "invalid repeat count",
		`(SECRET)*`:    empty,
		`<SECRET|.+`:   "This also matches placeholders such as <EMAIL_ADDRESS>. Make it more specific",
		`PROJECT_\w+`:  "This also matches placeholders such as <PROJECT_CODE>. Make it more specific",
	} {
		setting, _ := json.Marshal(map[string]string{"customPattern": pattern, "placeholder": "PROJECT_CODE"})
		for place, source := range places {
			raw := fmt.Sprintf(source, setting)
			for name, compile := range compile {
				err := compile(raw)
				if want == "" && err != nil || want != "" && (!errors.Is(err, ErrInvalidConfig) || err.Error() != place+".customPattern: "+want) {
					t.Errorf("%s in %s of a %s policy: %v, want %q", pattern, place, name, err, want)
				}
			}
		}
	}
	// The pattern of an exception reads only values that were found, so it may match a placeholder.
	for pattern, want := range map[string]string{`[A-Z_]+`: "", `<SECRET|.+`: "", `SECRET-(`: syntax + "missing closing )", `.*`: empty} {
		setting, _ := json.Marshal(map[string]any{"presets": []string{"api_keys_and_secrets"}, "exceptions": map[string]string{"customPattern": pattern}})
		for place, source := range places {
			for name, compile := range compile {
				err := compile(fmt.Sprintf(source, setting))
				if want == "" && err != nil || want != "" && (!errors.Is(err, ErrInvalidConfig) || err.Error() != place+".exceptions.customPattern: "+want) {
					t.Errorf("exception %s in %s of a %s policy: %v, want %q", pattern, place, name, err, want)
				}
			}
		}
	}
	root := make([]byte, 32)
	keys := sealTestKeys(t, map[string][]byte{"root": root})
	for purpose, place := range map[string]string{"policy/redaction": "redaction", "policy/export/destinations/redaction": "export.destinations.0.redaction"} {
		document, err := ParseSourceDocument([]byte(fmt.Sprintf(places[place], sealTest(t, root, "org", purpose, `{"customPattern":"SECRET-("}`))))
		if err != nil {
			t.Fatal(err)
		}
		section, _, _ := strings.Cut(place, ".")
		want := section + ": An encrypted value does not hold what its setting takes"
		if _, err := document.Open("org", keys); !errors.Is(err, ErrInvalidConfig) || err.Error() != want {
			t.Errorf("%s opened: %v, want %q", purpose, err, want)
		}
		if _, err := document.OpenSections("org", keys, processingUnits); !errors.Is(err, ErrInvalidConfig) || err.Error() != want {
			t.Errorf("%s opened for a request: %v, want %q", purpose, err, want)
		}
	}
}

// A redaction names the parts that it reads and what a match does. Equal settings have one
// spelling, so that equal redactions share a matcher, and redactions that differ in either
// stay apart when the policies of a request combine.
func TestRedactionPartsAndActions(t *testing.T) {
	for source, want := range map[string]string{
		`{"presets":["email_address"]}`:                                                              `{"presets":["email_address"]}`,
		`{"presets":["email_address"],"parts":["request"],"action":"replace"}`:                       `{"presets":["email_address"]}`,
		`{"presets":["email_address"],"parts":["tools","user","system","tool_results","assistant"]}`: `{"presets":["email_address"]}`,
		`{"presets":["email_address"],"parts":["response","request"]}`:                               `{"presets":["email_address"],"parts":["request","response"]}`,
		`{"presets":["email_address"],"parts":["response","user","system"],"action":"refuse"}`:       `{"presets":["email_address"],"parts":["system","user","response"],"action":"refuse"}`,
		`{"customPattern":"x+","parts":["tool_results"],"action":"restore"}`:                         `{"customPatterns":["x+"],"presets":[],"parts":["tool_results"],"action":"restore"}`,
		`{"customPattern":"x+","placeholder":"EMPLOYEE_ID","action":"restore"}`:                      `{"customPatterns":["x+"],"presets":[],"action":"restore","placeholder":"EMPLOYEE_ID"}`,
	} {
		compiled, err := compileProcessing([]byte(`{"redaction":` + source + `}`))
		if err != nil {
			t.Fatalf("%s: %v", source, err)
		}
		got, _ := json.Marshal(compiled.Redaction)
		if string(got) != want {
			t.Errorf("%s compiles to %s, want %s", source, got, want)
		}
	}
	for _, source := range []string{
		`{"presets":["email_address"],"parts":[]}`,
		`{"presets":["email_address"],"parts":["body"]}`,
		`{"presets":["email_address"],"parts":["user","user"]}`,
		`{"presets":["email_address"],"parts":["request","user"]}`,
		`{"presets":["email_address"],"action":"mask"}`,
		`{"presets":["email_address"],"action":"restore","parts":["request","response"]}`,
		`{"parts":["user"]}`,
		`{"action":"refuse"}`,
		`{"presets":["email_address"],"placeholder":"MAIL"}`,
		`{"customPattern":"x+","placeholder":"ID_1"}`,
	} {
		if _, err := compileProcessing([]byte(`{"redaction":` + source + `}`)); err == nil {
			t.Errorf("%s compiled", source)
		}
	}

	org := ruleSource(t, `{"redaction":{"presets":["email_address"],"action":"restore"},"rules":{"tools":{"redaction":{"presets":["credit_card_number"],"parts":["tool_results"],"action":"refuse"}}}}`)
	key := ruleSource(t, `{"redaction":{"presets":["phone_number"],"action":"restore"},"rules":{"replies":{"redaction":{"literals":[{"values":["Project Kestrel"]}],"parts":["response"]}}}}`)
	combined, err := ComposeSources([]ScopedSource{{Scope: OrganizationScope, Value: org}, {Scope: KeyScope, Value: key}})
	if err != nil {
		t.Fatal(err)
	}
	active, err := combined.Activate(ruleValues{})
	if err != nil {
		t.Fatal(err)
	}
	matcher, err := CompileRedaction(active)
	if err != nil {
		t.Fatal(err)
	}
	if !matcher.ChangesRequest() || !matcher.ReadsResponse() || !matcher.Restores() || active.InputCheck() != "redaction" {
		t.Fatalf("request=%t response=%t restores=%t check=%q", matcher.ChangesRequest(), matcher.ReadsResponse(), matcher.Restores(), active.InputCheck())
	}
	inspected := map[string]any{}
	if err := inspectProcessing(active.ProcessingSources, inspected); err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(inspected)
	want := `{"redactions":[` +
		`{"presets":["email_address","phone_number"],"action":"restore"},` +
		`{"presets":[],"literals":[{"text":"Project Kestrel","ignoreCase":false,"wholeWord":true,"fuzzy":false}],"parts":["response"]},` +
		`{"presets":["credit_card_number"],"parts":["tool_results"],"action":"refuse"}]}`
	if string(got) != want {
		t.Fatalf("effective settings\n got %s\nwant %s", got, want)
	}
}

// A placeholder and the exceptions of a redaction hold for what it finds itself. So a value stays only when
// every policy whose redaction finds it leaves it, and the combined policy shows redactions apart that differ
// in either.
func TestAPlaceholderAndExceptionsStayWithTheirRedaction(t *testing.T) {
	const support = `"exceptions":{"literals":[{"values":["support@contoso.com"]}]}`
	const text = "support@contoso.com and ana@contoso.com, +44 20 7946 0958"
	for _, tc := range []struct {
		name, organization, key string
		redacted, shown         string
	}{
		{"one policy", `{"presets":["email_address"],` + support + `}`, `{"presets":["phone_number"]}`,
			"support@contoso.com and <EMAIL_ADDRESS>, <PHONE_NUMBER>",
			`[{"presets":["phone_number"]},{"presets":["email_address"],"exceptions":{"literals":[{"text":"support@contoso.com","ignoreCase":false,"wholeWord":true,"fuzzy":false}]}}]`},
		{"a key that leaves what its organization does not", `{"presets":["email_address"]}`, `{"presets":["email_address"],` + support + `}`,
			"<EMAIL_ADDRESS> and <EMAIL_ADDRESS>, +44 20 7946 0958",
			`[{"presets":["email_address"]},{"presets":["email_address"],"exceptions":{"literals":[{"text":"support@contoso.com","ignoreCase":false,"wholeWord":true,"fuzzy":false}]}}]`},
		{"another name", `{"presets":["email_address"],"customPattern":"ana","placeholder":"PERSON"}`, `{"customPattern":"support"}`,
			"<EMAIL_ADDRESS> and <EMAIL_ADDRESS>, +44 20 7946 0958",
			`[{"customPatterns":["support"],"presets":[]},{"customPatterns":["ana"],"presets":["email_address"],"placeholder":"PERSON"}]`},
		{"one name", `{"customPattern":"ana@","placeholder":"PERSON"}`, `{"literals":[{"values":["support"]}],"placeholder":"PERSON"}`,
			"<PERSON>@contoso.com and <PERSON>contoso.com, +44 20 7946 0958",
			`[{"customPatterns":["ana@"],"presets":[],"literals":[{"text":"support","ignoreCase":false,"wholeWord":true,"fuzzy":false}],"placeholder":"PERSON"}]`},
		{"the same exceptions", `{"presets":["email_address"],` + support + `}`, `{"presets":["phone_number","email_address"],` + support + `}`,
			"support@contoso.com and <EMAIL_ADDRESS>, <PHONE_NUMBER>",
			`[{"presets":["email_address","phone_number"],"exceptions":{"literals":[{"text":"support@contoso.com","ignoreCase":false,"wholeWord":true,"fuzzy":false}]}}]`},
	} {
		combined, err := ComposeSources([]ScopedSource{
			{Scope: OrganizationScope, Value: ruleSource(t, `{"redaction":`+tc.organization+`}`)},
			{Scope: KeyScope, Value: ruleSource(t, `{"redaction":`+tc.key+`}`)},
		})
		if err != nil {
			t.Fatal(err)
		}
		active, err := combined.Activate(ruleValues{})
		if err != nil {
			t.Fatal(err)
		}
		matcher, err := CompileRedaction(active)
		if err != nil {
			t.Fatal(err)
		}
		fields := map[string]json.RawMessage{"messages": json.RawMessage(`[{"role":"user","content":"` + text + `"}]`)}
		if err := redaction.NewWithPolicy(matcher).RedactRequestFields(fields, redaction.SurfaceChat, nil); err != nil {
			t.Fatal(err)
		}
		var messages []struct{ Content string }
		if err := json.Unmarshal(fields["messages"], &messages); err != nil || messages[0].Content != tc.redacted {
			t.Errorf("%s: %s, want %s", tc.name, messages[0].Content, tc.redacted)
		}
		inspected := map[string]any{}
		if err := inspectProcessing(active.ProcessingSources, inspected); err != nil {
			t.Fatal(err)
		}
		if got, _ := json.Marshal(inspected["redactions"]); string(got) != tc.shown {
			t.Errorf("%s shows\n got %s\nwant %s", tc.name, got, tc.shown)
		}
	}
}

// A sealed value can stand as deep as the exceptions of a destination's redaction do, and its purpose names
// the members down to it.
func TestSealedExceptionsOpenWithTheirPolicy(t *testing.T) {
	root := make([]byte, 32)
	keys := sealTestKeys(t, map[string][]byte{"root": root})
	seal := func(purpose, plaintext string) string { return sealTest(t, root, "org", purpose, plaintext) }
	const own, destination = "policy/redaction/exceptions", "policy/export/destinations/redaction/exceptions"
	for name, source := range map[string]string{
		"the exceptions": `{"redaction":{"presets":["email_address"],"exceptions":` + seal(own, `{"customPattern":".+@contoso[.]com"}`) + `}}`,
		"a pattern":      `{"redaction":{"presets":["email_address"],"exceptions":{"customPattern":` + seal(own+"/customPattern", `".+@contoso[.]com"`) + `}}}`,
		"one value":      `{"redaction":{"presets":["email_address"],"exceptions":{"literals":[{"values":["ana@contoso.com",` + seal(own+"/literals/values", `"bo@contoso.com"`) + `]}]}}}`,
		"a value of a destination": `{"export":{"destinations":[{"url":"https://collector.example/","redaction":{"presets":["email_address"],"exceptions":{"literals":[{"values":[` +
			seal(destination+"/literals/values", `"ana@contoso.com"`) + `]}]}}}]}}`,
	} {
		document, err := ParseSourceDocument([]byte(source))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		opened, err := document.Open("org", keys)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var redactions []*redactionconfig.Config
		for _, selected := range opened.Config.Processing.redactions() {
			redactions = append(redactions, selected)
		}
		if len(redactions) != 1 || redactions[0].Exceptions == nil {
			t.Fatalf("%s: %+v", name, redactions)
		}
		compiled, err := redactions[0].Compile()
		if err != nil {
			t.Fatal(err)
		}
		fields := map[string]json.RawMessage{"messages": json.RawMessage(`[{"role":"user","content":"ana@contoso.com eve@fabrikam.com"}]`)}
		if err := redaction.NewWithPolicy(compiled).RedactRequestFields(fields, redaction.SurfaceChat, nil); err != nil || !strings.Contains(string(fields["messages"]), `"ana@contoso.com <EMAIL_ADDRESS>"`) {
			t.Errorf("%s: %s %v", name, fields["messages"], err)
		}
	}
}

// shownProcessing is the configuration that the combined policy shows of a request's sections.
func shownProcessing(t *testing.T, active *Config) *Config {
	t.Helper()
	shown := map[string]any{}
	if err := inspectProcessing(active.ProcessingSources, shown); err != nil {
		t.Fatal(err)
	}
	processing := &Processing{}
	processing.TextExtraction, _ = shown["textExtraction"].(TextExtraction)
	processing.Classification, _ = shown["classification"].([]string)
	processing.PromptCaching, _ = shown["promptCaching"].(string)
	processing.Padding, _ = shown["padding"].(string)
	processing.Export, _ = shown["export"].(*exportconfig.Config)
	return &Config{Processing: processing}
}
