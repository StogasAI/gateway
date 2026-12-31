package redaction

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
)

// A redaction can name what its own patterns and terms find. Its presets keep their placeholders, and
// each name numbers the values that come back on its own.
func TestARedactionNamesItsPlaceholder(t *testing.T) {
	t.Parallel()
	employees := func(name string, action Action) Options {
		return Options{Patterns: emails, CustomPatterns: []CustomPattern{{Expression: `EMP-\d{4}`}}, Placeholder: name, Action: action}
	}
	projects := func(name string, action Action) Options {
		return Options{Literals: []Literal{{Text: "Nightjar"}, {Text: "Tern"}}, Placeholder: name, Action: action}
	}
	for _, test := range []struct {
		name       string
		redactions []Options
		text, want string
		// back is what the client gets when the model repeats the text that it got.
		back string
	}{
		{"a pattern", []Options{employees("EMPLOYEE_ID", ActionReplace)},
			"EMP-0042 is ana@contoso.com", "<EMPLOYEE_ID> is <EMAIL_ADDRESS>", "<EMPLOYEE_ID> is <EMAIL_ADDRESS>"},
		{"terms", []Options{projects("PROJECT", ActionReplace)},
			"Nightjar after Tern", "<PROJECT> after <PROJECT>", "<PROJECT> after <PROJECT>"},
		{"two redactions", []Options{employees("EMPLOYEE_ID", ActionReplace), projects("PROJECT", ActionReplace)},
			"EMP-0042 runs Nightjar", "<EMPLOYEE_ID> runs <PROJECT>", "<EMPLOYEE_ID> runs <PROJECT>"},
		{"beside one without a name", []Options{employees("EMPLOYEE_ID", ActionReplace), projects("", ActionReplace)},
			"EMP-0042 runs Nightjar", "<EMPLOYEE_ID> runs <CUSTOM_PII>", "<EMPLOYEE_ID> runs <CUSTOM_PII>"},
		{"one pattern with two names", []Options{employees("EMPLOYEE_ID", ActionReplace), employees("STAFF", ActionReplace)},
			"EMP-0042", "<EMPLOYEE_ID>", "<EMPLOYEE_ID>"},
		{"values that come back", []Options{employees("EMPLOYEE_ID", ActionRestore), projects("PROJECT", ActionRestore)},
			"EMP-0042 and EMP-0043, then EMP-0042, run Tern for ana@contoso.com",
			"<EMPLOYEE_ID_1> and <EMPLOYEE_ID_2>, then <EMPLOYEE_ID_1>, run <PROJECT_1> for <EMAIL_ADDRESS_1>",
			"EMP-0042 and EMP-0043, then EMP-0042, run Tern for ana@contoso.com"},
		// Two kinds with one name share its numbers, so no value takes the place of another.
		{"the name of a preset", []Options{employees("EMAIL_ADDRESS", ActionRestore)},
			"EMP-0042 is ana@contoso.com", "<EMAIL_ADDRESS_1> is <EMAIL_ADDRESS_2>", "EMP-0042 is ana@contoso.com"},
		{"one name in two redactions", []Options{employees("SUBJECT", ActionRestore), projects("SUBJECT", ActionRestore)},
			"EMP-0042 runs Tern", "<SUBJECT_1> runs <SUBJECT_2>", "EMP-0042 runs Tern"},
		{"a value that another redaction replaces", []Options{employees("STAFF", ActionRestore), employees("EMPLOYEE_ID", ActionReplace)},
			"EMP-0042", "<EMPLOYEE_ID>", "<EMPLOYEE_ID>"},
	} {
		body, err := json.Marshal(map[string]any{"messages": []any{map[string]string{"role": "user", "name": "EMP-0042", "content": test.text}}})
		if err != nil {
			t.Fatal(err)
		}
		fields, redactor, err := redactFields(t, partsPolicy(t, test.redactions...), SurfaceChat, string(body))
		if err != nil {
			t.Fatal(err)
		}
		var messages []struct{ Name, Content string }
		if err := json.Unmarshal(fields["messages"], &messages); err != nil {
			t.Fatal(err)
		}
		if messages[0].Content != test.want {
			t.Errorf("%s: %s, want %s", test.name, messages[0].Content, test.want)
		}
		// A provider takes no angle bracket in a message's name, and what stood there comes back too.
		for text, back := range map[string]string{messages[0].Content: test.back, "Ask " + messages[0].Name: ""} {
			got, err := wholeText(t, NewReply(nil, redactor.Restorer()), text, TextKind{})
			if back == "" {
				back = text
				if test.back == test.text {
					back = "Ask EMP-0042"
				}
			}
			if err != nil || got != back {
				t.Errorf("%s: %q comes back as %q, want %q: %v", test.name, text, got, back, err)
			}
		}
	}
}

// A reply gets the name whether it arrives whole or in pieces, and so does the error of a refusal.
func TestAReplyAndARefusalNameThePlaceholder(t *testing.T) {
	t.Parallel()
	options := Options{CustomPatterns: []CustomPattern{{Expression: `EMP-\d{4}`}}, Literals: []Literal{{Text: "Nightjar"}}, Placeholder: "SUBJECT", Parts: everyPart}
	policy := mustCompilePolicy(t, options)
	const text = "EMP-0042 runs Nightjar with EMP-0043."
	if got, items := wholeReplyText(t, policy, text); got != "<SUBJECT> runs <SUBJECT> with <SUBJECT>." || items != 3 {
		t.Errorf("%s with %d items", got, items)
	}
	requireStreamEqualsWhole(t, policy, text+" "+streamAfter, 1, len(text)+40)

	options.Action = ActionRefuse
	other := options
	other.Placeholder = "STAFF"
	var refused *RefusedError
	_, _, err := redactFields(t, partsPolicy(t, options, other), SurfaceChat, `{"messages":[{"role":"user","content":"EMP-0042"}]}`)
	if !errors.As(err, &refused) || refused.Placeholder() != "<SUBJECT>" || !strings.HasSuffix(err.Error(), "<SUBJECT>") {
		t.Errorf("refused with %v", err)
	}
}

// A name leaves room for the number of a value that comes back, and none of the policy's own patterns
// finds it, because the next turn repeats the placeholders that the model wrote.
func TestPlaceholderNamesAreChecked(t *testing.T) {
	t.Parallel()
	pattern := []CustomPattern{{Expression: `EMP-\d{4}`}}
	for _, name := range []string{"", "A", "EMPLOYEE_ID", "A_B_C", strings.Repeat("A", maxPlaceholderName)} {
		if _, err := CompilePolicy(Options{CustomPatterns: pattern, Placeholder: name}); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
	for _, name := range []string{" ", "employee_id", "Employee", "EMPLOYEE ID", "<EMPLOYEE_ID>", "_ID", "ID_", "A__B", "ID_1", "ID2", "ÜBER", "ID\n", strings.Repeat("A", maxPlaceholderName+1)} {
		if _, err := CompilePolicy(Options{CustomPatterns: pattern, Placeholder: name}); !errors.Is(err, setting.ErrInvalid) {
			t.Errorf("%q: %v", name, err)
		}
	}
	const want = "This also matches placeholders such as <EMPLOYEE_ID>. Make it more specific"
	touching := []CustomPattern{{Expression: `EMPLOYEE_[A-Z]+`}}
	if _, err := CompilePolicy(Options{CustomPatterns: touching, Placeholder: "EMPLOYEE_ID"}); err == nil || err.Error() != want {
		t.Errorf("its own name: %v", err)
	}
	if err := ValidateCustomPatterns(slices.Concat(pattern, touching), nil, []string{"PROJECT", "EMPLOYEE_ID"}); err == nil || err.Error() != want {
		t.Errorf("a name beside it: %v", err)
	}
	// What an exception matches was found before, so it may match a placeholder.
	if err := ValidateCustomPatterns(pattern, touching, []string{"EMPLOYEE_ID"}); err != nil {
		t.Errorf("an exception: %v", err)
	}
}
