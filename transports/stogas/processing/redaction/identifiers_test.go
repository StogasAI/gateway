package redaction

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

func TestMatchedIdentifiersAreLeftOut(t *testing.T) {
	t.Parallel()
	emails := func(action Action, parts ...Part) Options {
		return Options{Patterns: []Pattern{PatternEmailAddress}, Action: action, Parts: PartsOf(parts...)}
	}
	const (
		request = `{"user":"ana@contoso.com","safety_identifier":"user-17","prompt_cache_key":"chat of ana@contoso.com and li@contoso.com",
			"labels":{"team":"search","owner":"li@contoso.com","ana@contoso.com":"li@contoso.com","gone":null},"metadata":{"to":"ana@contoso.com"},"session_id":"ana@contoso.com"}`
		left = `{"safety_identifier":"user-17","labels":{"team":"search"},"metadata":{"to":"ana@contoso.com"},"session_id":"ana@contoso.com"}`
	)
	for _, test := range []struct {
		name               string
		policy             Options
		want               string
		replaced, recorded uint32
	}{
		{name: "replace", policy: emails(ActionReplace), want: left, replaced: 6},
		{name: "restore", policy: emails(ActionRestore), want: left, replaced: 6},
		// A count is what replacing would add.
		{name: "record", policy: emails(ActionRecord), want: request, recorded: 6},
		{name: "the user's text", policy: emails(ActionReplace, PartUser), want: left, replaced: 6},
		{name: "other parts", policy: emails(ActionReplace, PartSystem, PartAssistant, PartToolResults, PartTools, PartResponse), want: request},
		{name: "another detector", policy: Options{Patterns: []Pattern{PatternPhoneNumber}}, want: request},
	} {
		var fields map[string]json.RawMessage
		if err := json.Unmarshal([]byte(request), &fields); err != nil {
			t.Fatal(err)
		}
		redactor := NewWithPolicy(mustCompilePolicy(t, test.policy))
		if err := redactor.RedactIdentifiers(fields); err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		var got, want any
		if json.Unmarshal(encoded, &got) != nil || json.Unmarshal([]byte(test.want), &want) != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %s, want %s", test.name, encoded, test.want)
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
		err := NewWithPolicy(policy).RedactIdentifiers(fields)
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
		if err := NewWithPolicy(policy).RedactIdentifiers(fields); err != nil {
			t.Errorf("%s: %v", value, err)
		}
		if value != "" && string(fields["user"]) != value {
			t.Errorf("%s became %s", value, fields["user"])
		}
	}
	if err := (*Redactor)(nil).RedactIdentifiers(map[string]json.RawMessage{"user": json.RawMessage(`"ana@contoso.com"`)}); err != nil {
		t.Error(err)
	}
}
