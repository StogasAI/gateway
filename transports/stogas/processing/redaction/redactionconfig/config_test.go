package redactionconfig

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
)

func read[T any](t *testing.T, raw string) *T {
	t.Helper()
	value := new(T)
	if err := json.Unmarshal([]byte(raw), value); err != nil {
		t.Fatalf("%s: %v", raw, err)
	}
	return value
}

// Equal redactions have one spelling and one digest, in whatever order and with whatever defaults a policy
// writes them, and redactions that find, read or do something else have another.
func TestEqualRedactionsHaveOneSpelling(t *testing.T) {
	for _, tc := range []struct {
		name    string
		sources []string
		want    string
	}{
		{"presets", []string{
			`{"presets":["phone_number","email_address"]}`,
			`{"presets":["email_address","phone_number"],"parts":["request"],"action":"replace"}`,
			`{"presets":["email_address","phone_number"],"parts":["tools","user","system","tool_results","assistant"]}`,
		}, `{"presets":["email_address","phone_number"]}`},
		{"parts", []string{
			`{"customPattern":"x+","parts":["response","request"]}`,
			`{"customPattern":"x+","parts":["response","system","user","assistant","tool_results","tools"]}`,
		}, `{"customPatterns":["x+"],"presets":[],"parts":["request","response"]}`},
		{"literals", []string{
			`{"literals":[{"values":["Kestrel","Aurora"]}]}`,
			`{"literals":[{"values":["Aurora"],"wholeWord":true},{"values":["Kestrel"],"ignoreCase":false}]}`,
			`{"literals":[{"values":["Aurora","Kestrel"],"fuzzy":false}]}`,
		}, `{"presets":[],"literals":[{"text":"Aurora","ignoreCase":false,"wholeWord":true,"fuzzy":false},{"text":"Kestrel","ignoreCase":false,"wholeWord":true,"fuzzy":false}]}`},
		{"exceptions", []string{
			`{"presets":["email_address"],"exceptions":{"customPattern":".+@contoso[.]com","literals":[{"values":["b@x.io","a@x.io"]}]}}`,
			`{"exceptions":{"literals":[{"values":["a@x.io"],"wholeWord":true},{"values":["b@x.io"]}],"customPattern":".+@contoso[.]com"},"presets":["email_address"],"action":"replace"}`,
		}, `{"presets":["email_address"],"exceptions":{"customPatterns":[".+@contoso[.]com"],"literals":[{"text":"a@x.io","ignoreCase":false,"wholeWord":true,"fuzzy":false},{"text":"b@x.io","ignoreCase":false,"wholeWord":true,"fuzzy":false}]}}`},
		{"placeholder", []string{
			`{"customPattern":"x+","placeholder":"EMPLOYEE_ID"}`,
			`{"placeholder":"EMPLOYEE_ID","customPattern":"x+","action":"replace"}`,
		}, `{"customPatterns":["x+"],"presets":[],"placeholder":"EMPLOYEE_ID"}`},
		{"nothing", []string{`{}`}, `{"presets":[]}`},
	} {
		var digest [64]byte
		for i, source := range tc.sources {
			config, err := read[Source](t, source).Config()
			if err != nil {
				t.Fatalf("%s: %v", source, err)
			}
			if raw, _ := json.Marshal(config); string(raw) != tc.want {
				t.Errorf("%s: %s became %s, want %s", tc.name, source, raw, tc.want)
			}
			if i > 0 && config.Digest() != digest {
				t.Errorf("%s: %s has another digest", tc.name, source)
			}
			digest = config.Digest()
		}
	}
	digests := map[[64]byte]string{}
	for _, source := range []string{
		`{}`,
		`{"presets":["email_address"]}`,
		`{"presets":["email_address"],"action":"refuse"}`,
		`{"presets":["email_address"],"action":"restore"}`,
		`{"presets":["email_address"],"parts":["response"]}`,
		`{"presets":["email_address"],"customPattern":"x+"}`,
		`{"presets":["email_address"],"customPattern":"x+","placeholder":"EMPLOYEE_ID"}`,
		`{"presets":["email_address"],"customPattern":"x+","placeholder":"STAFF"}`,
		`{"literals":[{"values":["Aurora"]}]}`,
		`{"literals":[{"values":["Aurora"],"ignoreCase":true}]}`,
		`{"literals":[{"values":["Aurora"],"wholeWord":false}]}`,
		`{"presets":["email_address"],"exceptions":{"customPattern":"x+"}}`,
		`{"presets":["email_address"],"exceptions":{"literals":[{"values":["Aurora"]}]}}`,
		`{"presets":["email_address"],"exceptions":{"customPattern":"x+","literals":[{"values":["Aurora"]}]}}`,
	} {
		config, err := read[Source](t, source).Config()
		if err != nil {
			t.Fatalf("%s: %v", source, err)
		}
		if other, taken := digests[config.Digest()]; taken {
			t.Errorf("%s and %s have one digest", source, other)
		}
		digests[config.Digest()] = source
	}
}

func TestAMistakeInARedactionIsRefused(t *testing.T) {
	for source, want := range map[string]string{
		`{"presets":[]}`:                                "redaction presets require at least one preset",
		`{"presets":["email"]}`:                         `unknown redaction preset "email"`,
		`{"presets":["email_address","email_address"]}`: `duplicate redaction preset "email_address"`,
		`{"customPattern":"` + strings.Repeat("x", MaxCustomPatternBytes+1) + `"}`: "a custom pattern has 1 to 512 bytes",
		`{"customPattern":""}`:         "a custom pattern has 1 to 512 bytes",
		`{"literals":[]}`:              "invalid literal groups",
		`{"literals":[{"values":[]}]}`: "literal groups require 1–1,000 values in total",
		`{"literals":[{"values":["` + strings.Repeat(`x","`, redaction.MaxLiterals) + `x"]}]}`: "literal groups require 1–1,000 values in total",
		`{"presets":["email_address"],"parts":[]}`:                                             "redaction parts require at least one part",
		`{"presets":["email_address"],"parts":["reply"]}`:                                      `unknown redaction part "reply"`,
		`{"presets":["email_address"],"parts":["user","user"]}`:                                `redaction part "user" is named twice`,
		`{"presets":["email_address"],"parts":["request","user"]}`:                             `redaction part "user" is named twice`,
		`{"presets":["email_address"],"action":"hide"}`:                                        `unknown redaction action "hide"`,
		`{"presets":["email_address"],"parts":["request","response"],"action":"restore"}`:      "a redaction that restores values reads only request parts",
		`{"customPattern":"x+","placeholder":""}`:                                              "a redaction placeholder names what a custom pattern or literals find",
		`{"presets":["email_address"],"placeholder":"EMAIL"}`:                                  "a redaction placeholder names what a custom pattern or literals find",
		`{"customPattern":"x+","placeholder":"employee"}`:                                      `a placeholder has up to 32 capital letters, with "_" between words, such as EMPLOYEE_ID`,
		`{"action":"refuse"}`:                                                                          "redaction parts, action and exceptions need a preset, a custom pattern or literals",
		`{"parts":["user"]}`:                                                                           "redaction parts, action and exceptions need a preset, a custom pattern or literals",
		`{"exceptions":{"customPattern":"x+"}}`:                                                        "redaction parts, action and exceptions need a preset, a custom pattern or literals",
		`{"presets":["email_address"],"exceptions":{}}`:                                                "redaction exceptions need a custom pattern or literals",
		`{"presets":["email_address"],"exceptions":{"customPattern":""}}`:                              "a custom pattern has 1 to 512 bytes",
		`{"presets":["email_address"],"exceptions":{"literals":[]}}`:                                   "invalid literal groups",
		`{"presets":["email_address"],"exceptions":{"literals":[{"values":[" "]}]}}`:                   "literal text requires a visible character",
		`{"presets":["email_address"],"exceptions":{"literals":[{"values":[]}],"customPattern":"x+"}}`: "literal groups require 1–1,000 values in total",
	} {
		config, err := read[Source](t, source).Config()
		if err == nil || err.Error() != want || config != nil {
			t.Errorf("%.120s: %v, want %q", source, err, want)
		}
	}
	if err := (&Config{}).Validate(); err == nil {
		t.Error("a redaction without its presets was accepted")
	}
	if err := (*Config)(nil).Validate(); err != nil {
		t.Errorf("no redaction: %v", err)
	}
}

// Routing asks what a redaction does before any matcher is built.
func TestWhatARedactionChangesAndRefuses(t *testing.T) {
	for source, want := range map[string]struct{ request, response, refuses bool }{
		`{}`:                            {},
		`{"presets":["email_address"]}`: {request: true},
		`{"presets":["email_address"],"parts":["tools"],"action":"restore"}`:             {request: true},
		`{"presets":["email_address"],"parts":["response"]}`:                             {response: true},
		`{"presets":["email_address"],"parts":["request","response"],"action":"refuse"}`: {request: true, response: true, refuses: true},
		`{"presets":["email_address"],"parts":["request","response"],"action":"record"}`: {},
	} {
		config, err := read[Source](t, source).Config()
		if err != nil {
			t.Fatalf("%s: %v", source, err)
		}
		if got := config.Changes(redaction.RequestParts); got != want.request {
			t.Errorf("%s changes the request: %v", source, got)
		}
		if got := config.Changes(redaction.PartsOf(redaction.PartResponse)); got != want.response {
			t.Errorf("%s changes the response: %v", source, got)
		}
		if config.Refuses() != want.refuses {
			t.Errorf("%s refuses: %v", source, config.Refuses())
		}
	}
	if none := (*Config)(nil); none.Changes(redaction.RequestParts) || none.Refuses() {
		t.Error("no redaction changes or refuses something")
	}
}

// The detectors of an export destination read the request and the response of a record and replace what they
// find, whatever the policies' own redactions do.
func TestTheRedactionOfRecordsReadsAndReplacesEverything(t *testing.T) {
	const source = `{"presets":["phone_number","email_address"],"literals":[{"values":["Aurora"]}],"customPattern":"EMP-[0-9]+","placeholder":"SUBJECT","exceptions":{"literals":[{"values":["EMP-0"]}]}}`
	detectors := read[Detectors](t, source)
	config, err := detectors.ForRecords()
	if err != nil {
		t.Fatal(err)
	}
	want, err := read[Source](t, strings.TrimSuffix(source, "}")+`,"parts":["request","response"]}`).Config()
	if err != nil {
		t.Fatal(err)
	}
	if config.Digest() != want.Digest() || detectors.Digest() != want.Digest() || !slices.Equal(config.Parts, []string{"request", "response"}) || config.Action != "" {
		t.Fatalf("the redaction of the records is %+v", config)
	}
	if again, _ := detectors.ForRecords(); again != config {
		t.Fatal("the redaction of the records was made twice")
	}
	if raw, _ := json.Marshal(detectors); string(raw) != `{"presets":["phone_number","email_address"],"customPattern":"EMP-[0-9]+","literals":[{"values":["Aurora"]}],"placeholder":"SUBJECT","exceptions":{"literals":[{"values":["EMP-0"]}]}}` {
		t.Fatalf("a policy reads back as %s", raw)
	}
	for raw, want := range map[string]string{
		`{}`:                                    "the redaction of a destination needs a preset, a custom pattern or literals",
		`{"exceptions":{"customPattern":"x+"}}`: "the redaction of a destination needs a preset, a custom pattern or literals",
		`{"presets":[]}`:                        "redaction presets require at least one preset",
		`{"literals":[]}`:                       "invalid literal groups",
		`{"presets":["email"]}`:                 `unknown redaction preset "email"`,
	} {
		broken := read[Detectors](t, raw)
		if _, err := broken.ForRecords(); err == nil || err.Error() != want {
			t.Errorf("%s: %v, want %q", raw, err, want)
		}
		if matcher, err := broken.Matcher(); err == nil || matcher != nil {
			t.Errorf("%s has a matcher", raw)
		}
	}
}

// A gateway shares one matcher among equal redactions. Detectors that share none build their own.
func TestDetectorsUseTheMatcherThatTheyShare(t *testing.T) {
	detectors := read[Detectors](t, `{"presets":["email_address"],"exceptions":{"literals":[{"values":["a@x.io"]}]}}`)
	own, err := detectors.Matcher()
	if err != nil || !own.Enabled() {
		t.Fatalf("own matcher: %v", err)
	}
	if other, _ := detectors.Matcher(); other == own {
		t.Fatal("a matcher that nobody shares was kept")
	}
	sharing := detectors.Sharing(func() (*redaction.Policy, error) { return own, nil })
	if got, err := sharing.Matcher(); err != nil || got != own {
		t.Fatalf("shared matcher: %v", err)
	}
	if sharing.Digest() != detectors.Digest() {
		t.Fatal("sharing a matcher made another redaction")
	}
	failed := errors.New("no room")
	if got, err := detectors.Sharing(func() (*redaction.Policy, error) { return nil, failed }).Matcher(); !errors.Is(err, failed) || got != nil {
		t.Fatalf("a matcher that failed: %v", err)
	}
}
