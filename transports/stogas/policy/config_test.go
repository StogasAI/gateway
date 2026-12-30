package policy

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"testing"
	"time"
)

func TestDenyPeriodsUseTheSourceBudgetAndShareTimeZones(t *testing.T) {
	windows := make([]Window, 1000)
	for i := range windows {
		windows[i] = Window{Days: []string{"mon"}, TimeZone: "America/New_York",
			Start: fmt.Sprintf("%02d:%02d", i/60, i%60), End: fmt.Sprintf("%02d:%02d", (i+1)/60, (i+1)%60)}
	}
	raw := mustRawJSON(map[string]any{"access": &Access{Schedule: &Schedule{Deny: windows}}})
	source, err := CompileSource(raw)
	if err != nil {
		t.Fatal(err)
	}
	if source.Config.Access.Schedule.Deny[0].location != source.Config.Access.Schedule.Deny[999].location {
		t.Fatal("repeated time zones were parsed repeatedly")
	}
	lastMinute := time.Date(2026, 6, 1, 20, 39, 0, 0, time.UTC)
	if !source.Config.DeniedAt(lastMinute) || source.Config.DeniedAt(lastMinute.Add(time.Minute)) {
		t.Fatal("last deny period or its exclusive endpoint was lost")
	}
}

func validCompiledConfig() Config {
	return Config{Schema: "stogas.key-config.compiled.v1", CompilerVersion: CompilerVersion, Routing: Routing{Fallbacks: DefaultFallbacks}}
}
func parseCompiledConfig(t *testing.T, config Config) *Config {
	t.Helper()
	if err := config.validate(); err != nil {
		t.Fatal(err)
	}
	return &config
}
func mustRawJSON(value any) json.RawMessage {
	raw, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return raw
}

type testValues map[string]Value

func (v testValues) PolicyValue(path string) (Value, bool) { value, ok := v[path]; return value, ok }
func (v testValues) PolicyContext() *Context               { return &Context{} }

// PolicyTokenPrice reads a long prompt price from deployment.pricing.<meter>.<promptTokens>.
func (v testValues) PolicyTokenPrice(meter string, promptTokens int64) (Value, bool) {
	if value, ok := v[fmt.Sprintf("deployment.pricing.%s.%d", meter, promptTokens)]; ok {
		return value, true
	}
	return v.PolicyValue("deployment.pricing." + meter + ".per_1m_tokens")
}

func TestDenyWindowsAreTimeZoneAwareAndHalfOpen(t *testing.T) {
	config := validCompiledConfig()
	config.Access = &Access{Schedule: &Schedule{Deny: []Window{{
		Days:     []string{"mon"},
		Start:    "09:00",
		End:      "10:00",
		TimeZone: "America/New_York",
	}}}}
	parsed := parseCompiledConfig(t, config)
	for _, test := range []struct {
		at   string
		want bool
	}{
		{at: "2026-06-01T12:59:59Z"},
		{at: "2026-06-01T13:00:00Z", want: true},
		{at: "2026-06-01T13:59:59Z", want: true},
		{at: "2026-06-01T14:00:00Z"},
		{at: "2026-06-02T13:30:00Z"},
	} {
		at, err := time.Parse(time.RFC3339, test.at)
		if err != nil {
			t.Fatal(err)
		}
		if got := parsed.DeniedAt(at); got != test.want {
			t.Errorf("DeniedAt(%s) = %t, want %t", test.at, got, test.want)
		}
	}
	if (&Config{}).DeniedAt(time.Now()) {
		t.Fatal("config without access policy denied a request")
	}
}

func TestDenyWindowCanEndAtMidnight(t *testing.T) {
	config := validCompiledConfig()
	config.Access = &Access{Schedule: &Schedule{Deny: []Window{{
		Days:     []string{"mon"},
		Start:    "20:00",
		End:      "24:00",
		TimeZone: "UTC",
	}}}}
	parsed := parseCompiledConfig(t, config)
	for _, test := range []struct {
		at   string
		want bool
	}{
		{at: "2026-06-01T19:59:59Z"},
		{at: "2026-06-01T20:00:00Z", want: true},
		{at: "2026-06-01T23:59:59Z", want: true},
		{at: "2026-06-02T00:00:00Z"},
	} {
		at, err := time.Parse(time.RFC3339, test.at)
		if err != nil {
			t.Fatal(err)
		}
		if got := parsed.DeniedAt(at); got != test.want {
			t.Errorf("DeniedAt(%s) = %t, want %t", test.at, got, test.want)
		}
	}
}

func TestDenyWindowsTakeOnlyTheContractsTimeZones(t *testing.T) {
	for zone, valid := range map[string]bool{
		"UTC":                            true,
		"America/New_York":               true,
		"America/Argentina/Buenos_Aires": true,
		"Etc/GMT+5":                      true,
		// Go would read these, but the contract and Postgres do not, or not the same way.
		"":                 false,
		"Local":            false,
		"CET":              false,
		"EST":              false,
		"utc":              false,
		"+05:00":           false,
		"America/new_york": false,
		"Mars/Olympus":     false,
	} {
		config := validCompiledConfig()
		config.Access = &Access{Schedule: &Schedule{Deny: []Window{{
			Days: []string{"mon"}, Start: "09:00", End: "17:00", TimeZone: zone,
		}}}}
		if err := config.validate(); (err == nil) != valid {
			t.Errorf("time zone %q: validate() = %v, want valid %t", zone, err, valid)
		}
	}
}

// A caller timeout ends only the wait, so a default output idle limit would
// cut long silent reasoning that the provider still finishes and bills.
func TestOutputIdleDefaultsToTheTotalLimit(t *testing.T) {
	var none *Timeouts
	if none.OutputIdle() != none.Total() || (&Timeouts{}).OutputIdle() != MaxRequestTimeout {
		t.Fatalf("output idle default = %s, want the total %s", none.OutputIdle(), none.Total())
	}
	total := 900
	if idle := (&Timeouts{TotalSeconds: &total}).OutputIdle(); idle < 900*time.Second {
		t.Fatalf("a total of 900 seconds set an output idle limit of %s", idle)
	}
}

// A section that sets nothing is a mistake, which nothing else would show. Only three say something
// when they are empty: that nothing is redacted, told or paced, whatever a default says.
func TestASectionSetsSomething(t *testing.T) {
	neutral := []string{"instructions", "pacing", "redaction"}
	for section := range sourceFields {
		if section == "$schema" {
			continue
		}
		_, err := CompileSource([]byte(`{"` + section + `":{}}`))
		if want := slices.Contains(neutral, section); (err == nil) != want {
			t.Errorf("an empty %s compiles: %v, want %v (%v)", section, err == nil, want, err)
		}
		if !inRules(section) {
			continue
		}
		_, err = CompileSource([]byte(`{"rules":{"r":{"` + section + `":{}}}}`))
		if want := slices.Contains(neutral, section); (err == nil) != want {
			t.Errorf("a rule with an empty %s compiles: %v, want %v (%v)", section, err == nil, want, err)
		}
	}
	for _, neutral := range []string{`{"input":{"asciiOnly":false}}`, `{"input":{"mediaTypes":{"deny":[]}}}`, `{"timeouts":{"totalSeconds":3600}}`} {
		if _, err := CompileSource([]byte(neutral)); err != nil {
			t.Errorf("%s: %v", neutral, err)
		}
	}
}

func TestPolicyFieldRegistryIsClosed(t *testing.T) {
	paths := FieldPaths()
	for _, path := range paths {
		if fieldType, ok := FieldType(path); !ok || fieldType == "" {
			t.Fatalf("registered field %q did not resolve", path)
		}
	}
	for _, path := range []string{
		"pricing.input_tokens.per_1m_tokens",
		"deployment.pricing.output_tokens.per_1m_tokens_context_gt_272k",
		"deployment.pricing.input_tokens.per_1k_calls",
		"deployment.pricing.unknown.per_1m_tokens",
		"deployment.pricing.anthropic_web_search_calls.per_1m_tokens",
		"deployment.pricing.anthropic_web_search_calls.per_1k_calls",
		"deployment.pricing.openai_chat_completion_search_preview_model_calls.per_1k_search_context_high_calls",
		"deployment.__proto__",
	} {
		if fieldType, ok := FieldType(path); ok || fieldType != "" {
			t.Fatalf("unregistered field %q resolved as %q", path, fieldType)
		}
	}
}

// testdata/fields.json gives other implementations the registry as data.
func TestPolicyRegistriesMatchTestdata(t *testing.T) {
	matchTestdata(t, "testdata/fields.json", exactFieldTypes)
	matchTestdata(t, "testdata/params.json", RequestParams)
}

func matchTestdata[Value comparable](t *testing.T, path string, registry map[string]Value) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]Value
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(got, registry) {
		expected, _ := json.MarshalIndent(registry, "", "\t")
		t.Errorf("%s differs from the registry; want:\n%s", path, expected)
	}
}

func FuzzCompileSourceNeverPanics(f *testing.F) {
	for _, seed := range [][]byte{nil, []byte(`{}`), []byte(`null`), []byte(`{}`), []byte(`{"routing":{"filter":"model.id == 'model-a'"}}`), {0xff}} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw []byte) { _, _ = CompileSource(raw) })
}

func TestAllowPeriodsAdmitOnlyTheirTimes(t *testing.T) {
	office := `{"access":{"schedule":{"allow":[{"days":["mon","tue","wed","thu","fri"],"start":"09:00","end":"17:00","timeZone":"Europe/Paris"}]}}}`
	config := ruleSource(t, office).Config
	monday := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) // 02:00 in Paris
	for hour, denied := range map[int]bool{6: true, 7: false, 14: false, 15: true} {
		if got := config.DeniedAt(monday.Add(time.Duration(hour) * time.Hour)); got != denied {
			t.Errorf("Monday %02d:00 UTC: denied %t, want %t", hour, got, denied)
		}
	}
	if !config.DeniedAt(monday.Add(-12 * time.Hour)) {
		t.Fatal("a Sunday passed a weekday allow list")
	}

	// A request must fall in a period of every policy's allow list and in no
	// deny period, and the origin names the policy that refuses it.
	key := `{"access":{"schedule":{"allow":[{"days":["mon"],"start":"10:00","end":"20:00","timeZone":"UTC"}],"deny":[{"days":["mon"],"start":"12:00","end":"13:00","timeZone":"UTC"}]}}}`
	composed, err := ComposeSources([]ScopedSource{
		{Scope: OrganizationScope, Value: ruleSource(t, office)},
		{Scope: KeyScope, Value: ruleSource(t, key)},
	})
	if err != nil {
		t.Fatal(err)
	}
	for hour, want := range map[int]string{8: "1 true", 10: "", 12: "1 true", 14: "", 15: "0 true"} {
		origin, denied := composed.DenyOrigin(monday.Add(time.Duration(hour) * time.Hour))
		got := ""
		if denied {
			got = fmt.Sprint(origin.Source, " ", denied)
		}
		if got != want || composed.DeniedAt(monday.Add(time.Duration(hour)*time.Hour)) != denied {
			t.Errorf("Monday %02d:00 UTC: %q, want %q", hour, got, want)
		}
	}
	raw, err := json.Marshal(composed.Access.Schedule.Effective())
	want := `{"allow":[[{"days":["mon","tue","wed","thu","fri"],"end":"17:00","start":"09:00","timeZone":"Europe/Paris"}],[{"days":["mon"],"end":"20:00","start":"10:00","timeZone":"UTC"}]],"deny":[{"days":["mon"],"end":"13:00","start":"12:00","timeZone":"UTC"}]}`
	if err != nil || string(raw) != want {
		t.Fatalf("effective schedule %s %v", raw, err)
	}
}
