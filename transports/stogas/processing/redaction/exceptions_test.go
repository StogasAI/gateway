package redaction

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
)

func exceptPatterns(expressions ...string) (exceptions Exceptions) {
	for _, expression := range expressions {
		exceptions.CustomPatterns = append(exceptions.CustomPatterns, CustomPattern{Expression: expression})
	}
	return exceptions
}

func exceptTerms(texts ...string) (exceptions Exceptions) {
	for _, text := range texts {
		exceptions.Literals = append(exceptions.Literals, Literal{Text: text})
	}
	return exceptions
}

// An exception covers what a detector found only as a whole, whatever the redaction does with the rest.
func TestExceptionsLeaveWholeValues(t *testing.T) {
	t.Parallel()
	part := false
	for _, test := range []struct {
		name    string
		options Options
		// text marks each value that stays with «» and every other one with ‹›.
		text string
	}{
		{"one address", Options{Patterns: emails, Exceptions: exceptTerms("support@contoso.com")},
			"Write to «support@contoso.com» or ‹ana@contoso.com›."},
		{"a longer address", Options{Patterns: emails, Exceptions: exceptTerms("support@contoso.com")},
			"Not ‹support@contoso.com.fabrikam.net›, ‹it.support@contoso.com› or ‹support@contoso.co›"},
		{"another case", Options{Patterns: emails, Exceptions: exceptTerms("support@contoso.com")},
			"‹Support@Contoso.com› and «support@contoso.com»"},
		{"either case", Options{Patterns: emails, Exceptions: Exceptions{Literals: []Literal{{Text: "support@contoso.com", IgnoreCase: true}}}},
			"«Support@Contoso.com» and «support@contoso.com»"},
		{"another way to write it", Options{Patterns: emails, Exceptions: exceptTerms("support@contoso.com")},
			"«ｓｕｐｐｏｒｔ@contoso.com» and ‹ｓａｌｅｓ@contoso.com›"},
		{"a domain", Options{Patterns: emails, Exceptions: exceptPatterns(`[^\s@]+@contoso\.com`)},
			"«ana@contoso.com», «bo.li+news@contoso.com», ‹eve@fabrikam.com› and ‹ana@contoso.com.fabrikam.net›"},
		{"an anchored pattern", Options{Patterns: emails, Exceptions: exceptPatterns(`^\w+@contoso\.com$`)},
			"«ana@contoso.com» and ‹bo.li@contoso.com›"},
		{"a pattern that reaches as far as it can", Options{Patterns: emails, Exceptions: exceptPatterns(`(?s).*@contoso\.com`)},
			"‹eve@fabrikam.com›, «ana@contoso.com»"},
		{"a part of the value", Options{Patterns: emails, Exceptions: Exceptions{
			CustomPatterns: []CustomPattern{{Expression: `contoso\.com`}, {Expression: `ana@`}}, Literals: []Literal{{Text: "contoso", WholeWord: &part}},
		}}, "‹ana@contoso.com›"},
		{"one of several", Options{Patterns: emails, Exceptions: Exceptions{
			CustomPatterns: []CustomPattern{{Expression: `.+@fabrikam\.(net|org)`}, {Expression: `noreply@.+`}}, Literals: []Literal{{Text: "help@contoso.com"}},
		}}, "«eve@fabrikam.org» «noreply@fabrikam.com» «help@contoso.com» ‹ana@contoso.com›"},
		{"a published phone number", Options{Patterns: []Pattern{PatternPhoneNumber}, Exceptions: exceptTerms("+44 20 7946 0958")},
			"Call «+44 20 7946 0958» or ‹+44 20 7946 0959›"},
		{"private networks", Options{Patterns: []Pattern{PatternIPAddress}, Exceptions: exceptPatterns(`10(\.\d+){3}`)},
			"«10.0.0.1» ‹110.0.0.1› ‹192.0.2.7›"},
		{"a key of our own tests", Options{Patterns: []Pattern{PatternAPIKeysAndSecrets}, Exceptions: exceptTerms("AKIAZ3MWX2KPLNB5TQ7R")},
			"«AKIAZ3MWX2KPLNB5TQ7R» and ‹AKIAQ7RZ3MWX2KPLNB5T›"},
		{"names of variables", Options{Patterns: []Pattern{PatternAPIKeysAndSecrets}, Exceptions: exceptPatterns(`[A-Z_]+`)},
			"PASSWORD=«SECRET_FROM_VAULT» TOKEN=‹AbCdEf0123456789GhIjKlMn›"},
		{"a card of our own tests", Options{Patterns: []Pattern{PatternCreditCardNumber}, Exceptions: exceptTerms("4556 7375 8689 9855")},
			"card «4556 7375 8689 9855», card ‹4532 0151 1283 0366›"},
		{"values of a pattern", Options{CustomPatterns: []CustomPattern{{Expression: `EMP-[0-9]{6}`}}, Exceptions: exceptTerms("EMP-000000")},
			"‹EMP-004417› and «EMP-000000»"},
		{"ways to write a term", Options{Literals: []Literal{{Text: "Zephyr", IgnoreCase: true}}, Exceptions: exceptTerms("zephyr")},
			"‹Zephyr› was a «zephyr»"},
		{"what two detectors found", Options{Patterns: emails, CustomPatterns: []CustomPattern{{Expression: `[\w.]+@[\w.]+\w`}}, Exceptions: exceptTerms("support@contoso.com")},
			"«support@contoso.com» and ‹ana@contoso.com›"},
		{"what one of two detectors found", Options{Patterns: emails, CustomPatterns: []CustomPattern{{Expression: `<[\w.]+@[\w.]+>`}}, Exceptions: exceptTerms("support@contoso.com")},
			"«support@contoso.com» and ‹<support@contoso.com>›"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			var kept, hidden []string
			for rest := test.text; ; {
				open := strings.IndexAny(rest, "«‹")
				if open < 0 {
					break
				}
				marker := rest[open : open+len("«")]
				if marker != "«" {
					marker = "‹"
				}
				end := map[string]string{"«": "»", "‹": "›"}[marker]
				value := rest[open+len(marker) : open+strings.Index(rest[open:], end)]
				if marker == "«" {
					kept = append(kept, value)
				} else {
					hidden = append(hidden, value)
				}
				rest = rest[open+len(marker)+len(value)+len(end):]
			}
			text := strings.NewReplacer("«", "", "»", "", "‹", "", "›", "").Replace(test.text)
			without := test.options
			without.Exceptions = Exceptions{}
			if _, items := wholeReplyText(t, mustCompilePolicy(t, everywhere(without)), text); int(items) != len(kept)+len(hidden) {
				t.Fatalf("the detectors find %d values, and the text marks %d", items, len(kept)+len(hidden))
			}
			for _, action := range []Action{ActionReplace, ActionRestore, ActionRecord, ActionRefuse} {
				options := test.options
				options.Action = action
				redactor := NewWithPolicy(mustCompilePolicy(t, options))
				out, _, err := redactor.redactBytes([]byte(text))
				var refused *RefusedError
				switch {
				case action == ActionRefuse:
					if errors.As(err, &refused) != (len(hidden) > 0) {
						t.Errorf("refusing: %v", err)
					}
					continue
				case err != nil:
					t.Fatal(err)
				case int(redactor.items+redactor.recorded) != len(hidden):
					t.Errorf("action %d: %d replaced and %d recorded, want %d: %s", action, redactor.items, redactor.recorded, len(hidden), out)
				}
				for _, value := range kept {
					if !strings.Contains(string(out), value) {
						t.Errorf("action %d: %q is gone from %s", action, value, out)
					}
				}
				if action == ActionRecord {
					if string(out) != text {
						t.Errorf("recording changed the text to %s", out)
					}
					continue
				}
				want := test.text
				for _, value := range hidden {
					want = strings.Replace(want, "‹"+value+"›", "‹›", 1)
				}
				pieces := strings.Split(strings.NewReplacer("«", "", "»", "").Replace(want), "‹›")
				for _, piece := range pieces {
					if !strings.Contains(string(out), piece) {
						t.Errorf("action %d: %q is gone from %s", action, piece, out)
					}
				}
			}
			requireStreamEqualsWhole(t, mustCompilePolicy(t, everywhere(test.options)), text+" "+streamAfter, 1, len(text)+40)
			requireOpenIsFinal(t, mustCompilePolicy(t, test.options), text)
		})
	}
}

// everywhere has the options read a request and its response.
func everywhere(options Options) Options {
	options.Parts = everyPart
	return options
}

// An exception belongs to the redaction that has it. A value stays only when every redaction that finds it
// leaves it, so none weakens another.
func TestExceptionsHoldForTheirOwnRedaction(t *testing.T) {
	t.Parallel()
	const support, ana = "support@contoso.com", "ana@contoso.com"
	settings := func(options Options, number byte) Options { options.Settings = [64]byte{number}; return options }
	leaving := func(action Action, texts ...string) Options {
		return Options{Patterns: emails, Action: action, Exceptions: exceptTerms(texts...)}
	}
	for _, test := range []struct {
		name       string
		redactions []Options
		want       string
		refusedBy  [][64]byte
	}{
		{"one redaction", []Options{leaving(ActionReplace, support)}, support + " <EMAIL_ADDRESS>", nil},
		{"two that leave it", []Options{leaving(ActionReplace, support), leaving(ActionReplace, support, ana)}, support + " <EMAIL_ADDRESS>", nil},
		{"two that leave different values", []Options{leaving(ActionReplace, support), leaving(ActionReplace, ana)}, "<EMAIL_ADDRESS> <EMAIL_ADDRESS>", nil},
		{"beside one without exceptions", []Options{leaving(ActionReplace, support), {Patterns: emails}}, "<EMAIL_ADDRESS> <EMAIL_ADDRESS>", nil},
		{"beside one that finds other values", []Options{leaving(ActionReplace, support), {Patterns: []Pattern{PatternPhoneNumber}}}, support + " <EMAIL_ADDRESS>", nil},
		{"beside one of another part", []Options{leaving(ActionReplace, support), {Patterns: emails, Parts: PartsOf(PartResponse)}}, support + " <EMAIL_ADDRESS>", nil},
		{"replacing what another restores", []Options{leaving(ActionReplace, support), {Patterns: emails, Action: ActionRestore}}, "<EMAIL_ADDRESS_1> <EMAIL_ADDRESS>", nil},
		{"restoring what another replaces", []Options{leaving(ActionRestore, support), {Patterns: emails, Exceptions: exceptTerms(ana)}}, "<EMAIL_ADDRESS> <EMAIL_ADDRESS_1>", nil},
		{"refusing all but one value", []Options{settings(leaving(ActionRefuse, support, ana), 1), leaving(ActionReplace, support)}, support + " <EMAIL_ADDRESS>", nil},
		{"the redaction that refuses", []Options{settings(leaving(ActionRefuse, support), 1), settings(leaving(ActionRefuse, support, ana), 2), settings(leaving(ActionRefuse), 3)}, "", [][64]byte{{3}}},
		{"the redactions that refuse the first value", []Options{settings(leaving(ActionRefuse, support), 1), settings(leaving(ActionRefuse, support), 2)}, "", [][64]byte{{1}, {2}}},
	} {
		fields, _, err := redactFields(t, partsPolicy(t, test.redactions...), SurfaceChat, `{"messages":[{"role":"user","content":"`+support+` `+ana+`"}]}`)
		if test.refusedBy != nil {
			var refused *RefusedError
			if !errors.As(err, &refused) || !slices.Equal(refused.Settings, test.refusedBy) {
				t.Errorf("%s: %v names %v, want %v", test.name, err, refused.Settings, test.refusedBy)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", test.name, err)
		}
		var messages []struct{ Content string }
		if err := json.Unmarshal(fields["messages"], &messages); err != nil {
			t.Fatal(err)
		}
		if messages[0].Content != test.want {
			t.Errorf("%s: %s, want %s", test.name, messages[0].Content, test.want)
		}
	}
}

// Every place that a redaction reads leaves the exceptions: a document, whose escapes stay as they are,
// what identifies a user, a message's name, a reply and what an export keeps.
func TestExceptionsHoldWhereverARedactionReads(t *testing.T) {
	t.Parallel()
	options := everywhere(Options{Patterns: emails, Exceptions: Exceptions{
		CustomPatterns: []CustomPattern{{Expression: `^[^"\s]+@contoso\.com$`}}, Literals: []Literal{{Text: "jürgen@example.com"}},
	}})
	policy := mustCompilePolicy(t, options)
	document := `{"to":"support\u0040contoso.com","cc":["J@x.org","j\u00fcrgen@example.com"],"inner":"{\"from\":\"ana@contoso.com\",\"by\":\"eve@fabrikam.com\"}"}`
	want := `{"to":"support\u0040contoso.com","cc":["<EMAIL_ADDRESS>","j\u00fcrgen@example.com"],"inner":"{\"from\":\"ana@contoso.com\",\"by\":\"<EMAIL_ADDRESS>\"}"}`
	encode := func(text string) string {
		raw, err := json.Marshal(text)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	body := func(arguments string) string {
		return `{"choices":[{"index":0,"message":{"role":"assistant","content":"Ask ana@contoso.com","tool_calls":[{"id":"c","type":"function","function":{"name":"mail","arguments":` + encode(arguments) + `}}]}}]}`
	}
	reply, err := NewReply(policy, nil).RedactReply([]byte(body(document)), ReplyChat, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got, wanted any
	if json.Unmarshal(reply, &got) != nil || json.Unmarshal([]byte(body(want)), &wanted) != nil {
		t.Fatalf("no JSON: %s", reply)
	}
	if gotText, _ := json.Marshal(got); !slices.Equal(gotText, must(json.Marshal(wanted))) {
		t.Errorf("reply\n  got %s\n want %s", reply, body(want))
	}
	export := redactExchange(t, Exchange{Response: []byte(body(document)), Format: ReplyChat}, false, options)
	if string(export.Response) != string(reply) {
		t.Errorf("export\n  got %s\n want %s", export.Response, reply)
	}

	raw := map[string]json.RawMessage{
		"user": json.RawMessage(`"ana@contoso.com"`), "safety_identifier": json.RawMessage(`"eve@fabrikam.com"`),
		"labels": json.RawMessage(`{"owner":"ana@contoso.com","buyer":"eve@fabrikam.com"}`),
	}
	if err := NewWithPolicy(policy).RedactIdentifiers(raw); err != nil {
		t.Fatal(err)
	}
	if string(raw["user"]) != `"ana@contoso.com"` || raw["safety_identifier"] != nil || string(raw["labels"]) != `{"owner":"ana@contoso.com"}` {
		t.Errorf("identifiers = %s", must(json.Marshal(raw)))
	}
	fields, _, err := redactFields(t, policy, SurfaceChat, `{"messages":[{"role":"user","name":"ana@contoso.com","content":"hi"},{"role":"user","name":"eve@fabrikam.com","content":"hi"}]}`)
	if names := string(fields["messages"]); err != nil || !strings.Contains(names, `"name":"ana@contoso.com"`) || !strings.Contains(names, `"name":"EMAIL_ADDRESS"`) {
		t.Errorf("names = %s %v", names, err)
	}
}

func must[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

// Exceptions keep the bounds and the rules of a redaction's own patterns and terms.
func TestExceptionsAreChecked(t *testing.T) {
	t.Parallel()
	many := Exceptions{Literals: make([]Literal, MaxLiterals+1)}
	for i := range many.Literals {
		many.Literals[i].Text = "a"
	}
	for name, exceptions := range map[string]Exceptions{
		"no pattern":             exceptPatterns(""),
		"invalid syntax":         exceptPatterns("("),
		"empty text":             exceptPatterns(".*"),
		"a long pattern":         exceptPatterns(strings.Repeat("a", maxCustomPatternBytes+1)),
		"too many patterns":      exceptPatterns(slices.Repeat([]string{"a"}, maxCustomPatterns+1)...),
		"a term of spaces":       exceptTerms(" "),
		"a long term":            exceptTerms(strings.Repeat("a", MaxLiteralBytes+1)),
		"too many terms":         many,
		"a fuzzy term too short": {Literals: []Literal{{Text: "Ana", Fuzzy: true}}},
	} {
		if _, err := CompilePolicy(Options{Patterns: emails, Exceptions: exceptions}); !errors.Is(err, setting.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	plain := mustCompilePolicy(t, Options{Patterns: emails})
	if excepting := mustCompilePolicy(t, Options{Patterns: emails, Exceptions: exceptTerms("support@contoso.com")}); excepting.MemoryBytes() <= plain.MemoryBytes() {
		t.Errorf("the exceptions take no memory: %d", excepting.MemoryBytes())
	}
	if mustCompilePolicy(t, Options{Exceptions: exceptTerms("support@contoso.com")}).Enabled() {
		t.Error("exceptions alone read text")
	}
}
