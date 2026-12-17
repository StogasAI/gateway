package redaction

import (
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func TestIdentifiersBecomePseudonyms(t *testing.T) {
	t.Parallel()
	const key = "org_1"
	ana, li := Pseudonym("ana@contoso.com", key), Pseudonym("li@contoso.com", key)
	if ana == li || ana == Pseudonym("ana@contoso.com", "org_2") || ana != Pseudonym("ana@contoso.com", key) {
		t.Fatal("a pseudonym must stand for one value of one organization")
	}
	// Google Cloud takes these characters in a label's name and value, and at most 63 of them.
	if !regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`).MatchString(ana) {
		t.Fatalf("%s fits no label", ana)
	}
	// The customer finds its user behind one: openssl dgst -sha512 -hmac org_1.
	if want := "redacted_695fe3c027cfa105107d2808ae75b2fe"; ana != want {
		t.Fatalf("pseudonym %s, want %s", ana, want)
	}

	emails := func(action Action, parts ...Part) Options {
		return Options{Patterns: []Pattern{PatternEmailAddress}, Action: action, Parts: PartsOf(parts...)}
	}
	const request = `{"user":"ana@contoso.com","safety_identifier":"user-17","prompt_cache_key":"chat li@contoso.com",
		"labels":{"team":"search","owner":"li@contoso.com","ana@contoso.com":"x","gone":null},"metadata":{"to":"ana@contoso.com"},"session_id":"ana@contoso.com"}`
	replaced := map[string]string{
		"user": ana, "safety_identifier": "user-17", "prompt_cache_key": Pseudonym("chat li@contoso.com", key),
		"labels": `{"owner":"` + li + `","team":"search","` + ana + `":"x"}`,
	}
	for _, test := range []struct {
		name               string
		policy             Options
		want               map[string]string
		replaced, recorded uint32
	}{
		{name: "replace", policy: emails(ActionReplace), want: replaced, replaced: 4},
		// No placeholder of an identifier can come back in a reply.
		{name: "restore", policy: emails(ActionRestore), want: replaced, replaced: 4},
		{name: "record", policy: emails(ActionRecord), recorded: 4},
		{name: "the user's text", policy: emails(ActionReplace, PartUser), want: replaced, replaced: 4},
		{name: "other parts", policy: emails(ActionReplace, PartSystem, PartAssistant, PartToolResults, PartTools, PartResponse)},
		{name: "another detector", policy: Options{Patterns: []Pattern{PatternPhoneNumber}}},
	} {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(request), &fields); err != nil {
			t.Fatal(err)
		}
		redactor := NewWithPolicy(mustCompilePolicy(t, test.policy))
		if err := redactor.RedactIdentifiers(fields, key); err != nil {
			t.Fatal(err)
		}
		var want map[string]json.RawMessage
		if err := json.Unmarshal([]byte(request), &want); err != nil {
			t.Fatal(err)
		}
		for field, value := range test.want {
			if !strings.HasPrefix(value, "{") {
				value = `"` + value + `"`
			}
			want[field] = json.RawMessage(value)
		}
		for field := range want {
			var got, expected any
			if json.Unmarshal(fields[field], &got) != nil || json.Unmarshal(want[field], &expected) != nil || !reflect.DeepEqual(got, expected) {
				t.Errorf("%s: %s = %s, want %s", test.name, field, fields[field], want[field])
			}
		}
		if summary := redactor.Summary(); summary.ItemsRedacted != test.replaced || summary.ItemsRecorded != test.recorded || summary.ItemsRestored != 0 {
			t.Errorf("%s: %+v", test.name, summary)
		}
		if redactor.InputTextBytes() != 0 || redactor.Restorer() != nil {
			t.Errorf("%s: an identifier counts as text", test.name)
		}
	}
}

func TestRefusedIdentifiersNameTheirField(t *testing.T) {
	t.Parallel()
	policy := mustCompilePolicy(t, Options{Patterns: []Pattern{PatternEmailAddress}, Action: ActionRefuse})
	for _, field := range []string{"user", "safety_identifier", "prompt_cache_key", "labels"} {
		value := `"ana@contoso.com"`
		if field == "labels" {
			value = `{"owner":"ana@contoso.com"}`
		}
		fields := map[string]json.RawMessage{field: json.RawMessage(value)}
		err := NewWithPolicy(policy).RedactIdentifiers(fields, "org_1")
		var refused *RefusedError
		if !errors.As(err, &refused) || refused.Field != field || refused.Placeholder() != "<EMAIL_ADDRESS>" || string(fields[field]) != value {
			t.Errorf("%s: %v, %s", field, err, fields[field])
		}
	}
	// A request without these fields, or with a value of another type, which its own checks refuse.
	for _, value := range []string{``, `null`, `""`, `17`, `["ana@contoso.com"]`, `{"owner":17}`} {
		fields := map[string]json.RawMessage{}
		for _, field := range []string{"user", "safety_identifier", "prompt_cache_key", "labels"} {
			if value != "" {
				fields[field] = json.RawMessage(value)
			}
		}
		if err := NewWithPolicy(policy).RedactIdentifiers(fields, "org_1"); err != nil {
			t.Errorf("%s: %v", value, err)
		}
	}
	if err := (*Redactor)(nil).RedactIdentifiers(map[string]json.RawMessage{"user": json.RawMessage(`"ana@contoso.com"`)}, ""); err != nil {
		t.Error(err)
	}
}
