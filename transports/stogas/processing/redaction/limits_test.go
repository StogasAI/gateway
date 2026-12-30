package redaction

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/text/unicode/norm"
)

// Texts that once made a detector read the same bytes again and again, so that the time grew with the
// square of their length: a quarter of a megabyte of most of them took 10 seconds or more.
var repeatedStarts = []string{
	":1", "1", "1 ", "1-", "1.", "4111-", "123-45-6789 ", "+1 2 3 4 5 6 7 8 9 0 1 2 3 ", "(1", "+",
	"::1 ", "::", "a:", "1.1.1.1:", "fe80::1%", "a@", "a@b.", "@", "%40",
	"eyJ", "-eyJ", "eyJ.", ".eyJhbGciOiJIUzI1NiJ9", "glpat-", "sk-", "github_pat_", "https://hooks.slack.com/services/",
	"http://", "postgres://a:b", "postgres://a:b@c", "password=", "password=\"", "password: '", "bearer ", "basic ",
	"-----BEGIN PRIVATE KEY-----", "-----BEGIN ", "-----END PRIVATE KEY-----",
	"\\", "\\\\\"", "\\u0041", "\\u003c", "<", "<<", "\\<", "<CUSTOM_PII", "<CUSTOM_PII_", "<CUSTOM_PII_1", "<CUSTOM_PII_1>",
	"\"", "{", "[", "{\"a\":", "[\"", "{\"a\":\"{", "\"a\",", "```", "\n", " ", "GB82 ", "A", "Ａ", "２", "é", "​", "​a", "\xff",
	// Tables, labels and the words between a label and its value.
	",", "a,b\n", "|", "a|b\n|-|-|\n", "password,", "phone\n1\n", "phone,\n1,\n", "\t", " 1", "tel 1 ", "password is ", "password for the ", "密码", "密码是",
	"<a", "<td>", "<password>", "&nbsp;", "name: password value: ", "\"name\":\"password\",\"value\":\"", "$", "$2b$", "{SSHA}", "base64:", "&sig=", "A_KEY=",
	"curl ", "curl -u ", "curl -u a:b ", "curl \\\n", "cookie: a=b; ",
	// The starts and the middles of tokens.
	"sk-ant-", "xoxb-", "AKIA", "ghs_a.", "ghs_", "1/1", "12345:A", "Q~", "AzSe", "JQQJ9", "+ASt", "NRAL", "_mmk", ".atlasv1.", "-us1", "hooks.slack.com/services/T",
	"A3-", "MT", "s.", "sk_", "secret-token:", "access_token$production$",
	// Values that a label names, and values that a format or a checksum tells.
	"passport ", "passport 1", "passport 1 ", "passport 1-", "passport 12 34 ", "passport A1 ", "a/c 1", "acct 123456, ", "TIN: 1/",
	"plate A1 ", "rego A ", "MRN 12-", "HRB 1", "1A", "1A ", "bc1q", "0x", "0xA", "4A", "0a:", "0a-", "0a0a.", "0a:0a:0a:0a:0a:0a ",
	"27AAPFU0939F1ZV ", "MORGA753116SM9IJ ",
}

// TestRepeatedStartsStayLinear gives each of these texts to every place that reads one. The time limit
// is 30 times what the slowest takes. The scans of a stream read its text up to 65 times by design (ReplyText), so
// its case has one detector and shows what the stream itself does with the text.
func TestRepeatedStartsStayLinear(t *testing.T) {
	t.Parallel()
	const size, most = 256 << 10, 5 * time.Second
	reserve := func(int) error { return nil }
	all := mustCompilePolicy(t, Options{Patterns: supportedPatterns[:]})
	word := false
	restoring := mustCompilePolicy(t, Options{
		Patterns: []Pattern{PatternEmailAddress}, Literals: []Literal{{Text: "a", WholeWord: &word}, {Text: "\"", WholeWord: &word}}, Action: ActionRestore,
	})
	streamed := mustCompilePolicy(t, Options{Patterns: []Pattern{PatternEmailAddress}, Parts: PartsOf(PartResponse)})
	encode := func(value any) json.RawMessage {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	request := func(policy *Policy, messages ...any) (*Redactor, error) {
		redactor := NewWithPolicy(policy)
		return redactor, redactor.RedactRequestFields(map[string]json.RawMessage{"messages": encode(messages)}, SurfaceChat, reserve)
	}
	restorer := func() *Restorer {
		redactor, err := request(restoring, map[string]any{"role": "user", "content": `ana@contoso.com a "`})
		if err != nil || redactor.Restorer() == nil {
			t.Fatalf("no value to restore: %v", err)
		}
		return redactor.Restorer()
	}
	arguments := func(text string) []any {
		return []any{map[string]any{"id": "a", "type": "function", "function": map[string]any{"name": "f", "arguments": text}}}
	}
	for name, read := range map[string]func(text string) error{
		"text": func(text string) error {
			_, err := request(all, map[string]any{"role": "user", "content": text})
			return err
		},
		"arguments": func(text string) error {
			_, err := request(all, map[string]any{"role": "assistant", "tool_calls": arguments(text)})
			return err
		},
		"document": func(text string) error {
			inner := encode(map[string]any{"a": text, "b": string(encode([]string{text}))})
			_, err := request(all, map[string]any{"role": "tool", "tool_call_id": "a", "content": string(inner)})
			return err
		},
		"messages": func(text string) error {
			var messages []any
			for start := 0; start < len(text); start += 64 {
				piece := text[start:min(len(text), start+64)]
				messages = append(messages, map[string]any{"role": "user", "name": piece, "content": piece})
			}
			_, err := request(all, messages...)
			return err
		},
		"reply": func(text string) error {
			_, err := NewReply(all, restorer()).RedactReply(encode(map[string]any{"choices": []any{map[string]any{
				"message": map[string]any{"role": "assistant", "content": text, "tool_calls": arguments(text)},
			}}}), ReplyChat, reserve)
			return err
		},
		"stream": func(text string) error {
			_, _, err := streamedText(t, NewReply(streamed, restorer()), piecesOf(text, 97), TextKind{})
			return err
		},
		"streamed arguments": func(text string) error {
			_, _, err := streamedText(t, NewReply(nil, restorer()), piecesOf(text, 97), TextKind{JSON: true})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, period := range repeatedStarts {
				text := strings.Repeat(period, size/len(period))
				startedAt := time.Now()
				err := read(text)
				if took := time.Since(startedAt); took > most {
					t.Errorf("%q repeated to %d bytes took %s", period, len(text), took)
				}
				if err != nil && !errors.Is(err, ErrWorkLimit) && !errors.Is(err, ErrNestingLimit) {
					t.Errorf("%q: %v", period, err)
				}
			}
		})
	}
}

// TestWorkBudget gives 3 MiB of text, past the length from which the budget grows with the text, to the
// rules that match most of it, and to as many lists of terms and patterns as a chain of policies has at
// most, on text of several scripts and forms.
func TestWorkBudget(t *testing.T) {
	const longest, policies = 3 << 20, 39
	no := false
	letter := func(text string) Options { return Options{Literals: []Literal{{Text: text, WholeWord: &no}}} }
	lists := make([]Options, policies)
	for i := range lists {
		// A list whose terms are all longer than the text's words would not read it.
		lists[i] = Options{
			Literals:       []Literal{{Text: fmt.Sprintf("code%02d", i)}},
			CustomPatterns: []CustomPattern{{Expression: fmt.Sprintf("EMP%02d-[0-9]{6}", i)}},
		}
	}
	for _, test := range []struct {
		name, period string
		matches      int
		policies     []Options
		stops        bool
	}{
		{"a list of addresses", "10.0.0.1 ", 1, []Options{{Patterns: []Pattern{PatternIPAddress}}}, false},
		{"a list of addresses that all stay", "10.0.0.1 ", 0, []Options{{Patterns: []Pattern{PatternIPAddress}, Exceptions: Exceptions{
			CustomPatterns: []CustomPattern{{Expression: `192\.168(\.\d+){2}`}, {Expression: `10(\.\d+){3}`}}, Literals: []Literal{{Text: "127.0.0.1"}},
		}}}, false},
		{"a term of one letter", "the sea is near here ", 5, []Options{letter("e")}, false},
		{"a pattern of one letter", "the sea is near here ", 5, []Options{{CustomPatterns: []CustomPattern{{Expression: "e"}}}}, false},
		{"a term of every second character", "e ", 1, []Options{letter("e")}, false},
		{"a list of terms and a pattern in each policy", strings.Repeat("a plain sentence ", 40) + "about code07 ", 1, lists, false},
		{"the same on curly quotes and dashes", strings.Repeat("\u201cYes,\u201d she said \u2014 \u2018fine\u2019. ", 25) + "about code07 ", 1, lists, false},
		{"the same on web addresses", strings.Repeat("https://example.com/search?q=the+quick+brown+fox&page=2 ", 12) + "about code07 ", 1, lists, false},
		{"the same on decomposed Vietnamese", strings.Repeat(norm.NFD.String("Tiếng Việt là ngôn ngữ chính thức của Việt Nam. "), 12) + "about code07 ", 1, lists, false},
		{"the same on decomposed Korean", strings.Repeat(norm.NFD.String("한국어는 대한민국의 공용어이다. "), 12) + "about code07 ", 1, lists, false},
		{"the same on Greek capitals", strings.Repeat("ΣΊΣΥΦΟΣ ΚΑΙ ΑΘΗΝΑ ", 30) + "about code07 ", 1, lists, false},
		{"the same on escapes of JSON", strings.Repeat(`{"name":"M\u00fcller"} `, 25) + "about code07 ", 1, lists, false},
		{"a text that only repeats a term", "e", 1, []Options{letter("e")}, false},
		{"a term of one letter in each policy", "the sea is near here ", 5, slices.Repeat([]Options{letter("e")}, policies), true},
		{"a text that only repeats a pattern", "e", 1, []Options{{CustomPatterns: []CustomPattern{{Expression: "e"}}}}, false},
		{"a pattern that reads the rest of the text for each match", "a", 1, []Options{{CustomPatterns: []CustomPattern{{Expression: "a.*z|a"}}}}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			text := []byte(strings.Repeat(test.period, longest/len(test.period)))
			for _, action := range []Action{ActionReplace, ActionRestore, ActionRecord} {
				var parts []*Policy
				for _, options := range test.policies {
					options.Action = action
					parts = append(parts, mustCompilePolicy(t, options))
				}
				policy, err := CombinePolicies(parts)
				if err != nil {
					t.Fatal(err)
				}
				redactor := NewWithPolicy(policy)
				startedAt := time.Now()
				_, _, err = redactor.redactBytes(text)
				if took := time.Since(startedAt); took > 30*time.Second {
					t.Errorf("action %d took %s", action, took)
				}
				switch want := longest / len(test.period) * test.matches; {
				case test.stops:
					if !errors.Is(err, ErrWorkLimit) {
						t.Errorf("action %d: error = %v, want ErrWorkLimit", action, err)
					}
				case err != nil || int(redactor.items+redactor.recorded) != want:
					t.Errorf("action %d: %d items, %d recorded, want %d, %v", action, redactor.items, redactor.recorded, want, err)
				}
			}
		})
	}
}

// TestWorkBudgetGrowsWithTheText shares one budget between the texts of a request, which grows as the
// detectors read them.
func TestWorkBudgetGrowsWithTheText(t *testing.T) {
	t.Parallel()
	redactor := newTestRedactor()
	redactor.scanWork = minScanWork - matchWork
	if _, _, err := redactor.redactBytes([]byte("ana@corp.io")); err != nil || redactor.scanWork != minScanWork {
		t.Fatalf("work = %d, %v", redactor.scanWork, err)
	}
	if _, _, err := redactor.redactBytes([]byte("bob@corp.io")); !errors.Is(err, ErrWorkLimit) {
		t.Fatalf("error = %v, want ErrWorkLimit", err)
	}
	if _, _, err := redactor.redactBytes(append(bytes.Repeat([]byte("plain words "), 200_000), "bob@corp.io"...)); err != nil || redactor.items != 2 {
		t.Fatalf("%d items, %v", redactor.items, err)
	}
}

// TestMatchesReserveTheirMemory admits the list of a text's matches before it grows, beside the shorter
// list that it replaces, and once for texts that follow each other.
func TestMatchesReserveTheirMemory(t *testing.T) {
	t.Parallel()
	addresses := mustCompilePolicy(t, Options{Patterns: []Pattern{PatternIPAddress}})
	text := []byte(strings.Repeat("192.168.100.200 ", 1000))
	least := 1000 * int(unsafe.Sizeof(match{}))
	redactor := NewWithPolicy(addresses)
	reserved := 0
	redactor.reserveExpansion = func(total int) error {
		reserved = total
		return nil
	}
	for range 3 {
		if _, _, err := redactor.redactBytes(text); err != nil {
			t.Fatal(err)
		}
		if reserved < least || reserved > 3*least {
			t.Fatalf("reserved %d bytes for a list of at least %d", reserved, least)
		}
	}
	full := errors.New("full")
	redactor = NewWithPolicy(addresses)
	redactor.reserveExpansion = func(total int) error {
		if total > least/2 {
			return full
		}
		return nil
	}
	if _, _, err := redactor.redactBytes(text); !errors.Is(err, full) || redactor.items != 0 {
		t.Fatalf("%d items, error = %v", redactor.items, err)
	}
}
