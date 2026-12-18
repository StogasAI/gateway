package redaction

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"regexp"
	"strings"
	"testing"
)

func TestCustomMatcherPreservesRE2Semantics(t *testing.T) {
	patterns := []string{
		`a.*z|a`, `a|ab`, `a.*?b`, `a[^z]{1,8}`, `(?:a|b){1,3}`,
		`\Aa`, `a\z`, `^a`, `a$`, `(?m)^a`, `(?m)a$`, `(?s)a.b`,
		`\ba\b`, `\Ba\B`, `(?:\b|\B)a`, `a(?:\b|\B)`,
		`(?i)élise`, `客户-\p{Han}{2}`, `(?i)k-id`, `a\x{FFFD}`,
		`aba[0-9]`, `\x{FFFD}id`, `(?:ab|ac)d?`,
		`.[0-9]{2}`, `(?s:.)Z-ID`,
		`\Qabc`, `\Qabc\E`, `\Qabc\\E`, `\\Qabc`, `(?P<id>a+)`,
	}
	inputs := []string{"", "a", "aa", "aba ab", "abababa1", "\xffid \uFFFDid", "a\na\nz", " a a ", "baab", "abc", "abc\\", "\\Qabc", "a\xffa", "éaélise ÉLISE", "客户-张三客户-李四", "k-id K-ID K-id", "\na\na\n", "a12 é34 \nZ-ID xZ-ID"}
	// Long inputs pass from attempts at each start to searches for the next
	// match, which must find the same matches.
	for _, input := range inputs[1:] {
		inputs = append(inputs, strings.Repeat(input, 40), strings.Repeat("b", 64)+input+strings.Repeat(" a\n", 16)+input)
	}
	for _, pattern := range patterns {
		t.Run(pattern, func(t *testing.T) {
			policy := mustCompilePolicy(t, Options{CustomPatterns: []CustomPattern{{Expression: pattern}}})
			oracle := regexp.MustCompile(pattern)
			oracle.Longest()
			for _, input := range inputs {
				out, _, err := NewWithPolicy(policy).redactBytes([]byte(input))
				want := oracle.ReplaceAllLiteral([]byte(input), []byte("<CUSTOM_PII>"))
				if err != nil || !bytes.Equal(out, want) {
					t.Fatalf("input %q: got %q, %v; want %q", input, out, err, want)
				}
			}
		})
	}
}

// Random texts over a small alphabet reach many states of each program. The
// matcher must redact them as regexp's leftmost-longest search does, and each
// start of a text must leave open what the rest of it can change.
func TestCustomMatcherMatchesRegexpOnRandomTexts(t *testing.T) {
	patterns := []string{
		`a+b`, `(?:ab)+`, `a.*z|a`, `abcd|bc`, `a|ab|abc`, `b+|ab+a`, `[ab]+1`, `(?:a|ab)(?:c|bcd)`, `a{2,3}b?`,
		`\ba+\b`, `\Bb\B`, `^a+`, `b+$`, `(?m)^ab?$`, `(?s)a.+b`, `a[^b]*b`, `(?i)ZB+`, `é+a`, `.é`, `(?:\b|-)a`,
		`a(?:\n|-)b`, `[a-z]+-[0-9]`, `a(?:b|\z)`, `(?:a+b+)+z`, `b(?:a|\b)1`,
	}
	alphabet := []string{"a", "a", "b", "b", "z", "1", " ", "-", "\n", "é", "\xff", "Z", "B", "c", "d"}
	rng := rand.New(rand.NewPCG(5, 9))
	for _, pattern := range patterns {
		policy := mustCompilePolicy(t, Options{CustomPatterns: []CustomPattern{{Expression: pattern}}})
		oracle := regexp.MustCompile(pattern)
		oracle.Longest()
		for index := range 2000 {
			var text []byte
			for range rng.IntN(48) {
				text = append(text, alphabet[rng.IntN(len(alphabet))]...)
			}
			if index%4 == 0 {
				requireOpenIsFinal(t, policy, string(text))
			}
			out, _, err := NewWithPolicy(policy).redactBytes(text)
			if out == nil {
				out = text
			}
			if want := oracle.ReplaceAllLiteral(text, []byte("<CUSTOM_PII>")); err != nil || !bytes.Equal(out, want) {
				t.Fatalf("%s on %q: got %q, %v; want %q", pattern, text, out, err, want)
			}
		}
	}
}

func TestCustomBudgetExactBoundary(t *testing.T) {
	policy := mustCompilePolicy(t, Options{CustomPatterns: []CustomPattern{{Expression: "abc"}}})
	first := NewWithPolicy(policy)
	if _, _, err := first.redactBytes([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	for _, deficit := range []uint64{0, 1} {
		redactor := NewWithPolicy(policy)
		redactor.scanWork = minScanWork - first.scanWork + deficit
		out, changed, err := redactor.redactBytes([]byte("abc"))
		if deficit == 0 {
			if err != nil || !changed || string(out) != "<CUSTOM_PII>" {
				t.Fatalf("exact budget: %q, %v", out, err)
			}
		} else if !errors.Is(err, ErrWorkLimit) || changed || out != nil {
			t.Fatalf("insufficient budget: %q, %v", out, err)
		}
	}
}

func TestCustomWorkBudgetStopsAdversarialScans(t *testing.T) {
	for _, pattern := range []string{`a.*z|a`, `[ab]{1000}c`, `a.{0,1000}z|a`, `(?:a{1,500}){1,2}z`} {
		t.Run(pattern, func(t *testing.T) {
			policy := mustCompilePolicy(t, Options{CustomPatterns: []CustomPattern{{Expression: pattern}}})
			redactor := NewWithPolicy(policy)
			out, changed, err := redactor.redactBytes(bytes.Repeat([]byte("a"), 32768))
			if !errors.Is(err, ErrWorkLimit) || out != nil || changed || redactor.items != 0 || redactor.scanWork != minScanWork {
				t.Fatalf("changed=%t error=%v items=%d work=%d", changed, err, redactor.items, redactor.scanWork)
			}
		})
	}
}

func TestCustomBudgetNeverTreatsExhaustionAsRealEOF(t *testing.T) {
	policy := mustCompilePolicy(t, Options{CustomPatterns: []CustomPattern{{Expression: `a+$`}}})
	redactor := NewWithPolicy(policy)
	// The work runs out inside the run of a, where an end of the text would match.
	redactor.scanWork = minScanWork - 12
	out, changed, err := redactor.redactBytes([]byte("aaaaaaaaaz"))
	if !errors.Is(err, ErrWorkLimit) || out != nil || changed {
		t.Fatalf("got %q, changed=%t, error=%v", out, changed, err)
	}
}

func TestCustomBudgetSharedAcrossFieldsAndPatterns(t *testing.T) {
	policy := mustCompilePolicy(t, Options{CustomPatterns: []CustomPattern{{Expression: `EMP-[0-9]+`}, {Expression: `OTHER-[0-9]+`}}})
	redactor := NewWithPolicy(policy)
	redactor.scanWork = minScanWork - 300
	input := map[string]json.RawMessage{
		"input":        json.RawMessage(`"EMP-123"`),
		"instructions": json.RawMessage(`"OTHER-` + strings.Repeat("1", 300) + `"`),
	}
	err := redactor.RedactRequestFields(input, SurfaceResponses, nil)
	if !errors.Is(err, ErrWorkLimit) || string(input["input"]) != `"EMP-123"` || redactor.items != 0 {
		t.Fatalf("error=%v input=%s items=%d", err, input["input"], redactor.items)
	}
	// Failure does not reset the work budget and let a caller retry for free.
	if _, _, err := redactor.redactBytes([]byte("EMP-456")); !errors.Is(err, ErrWorkLimit) {
		t.Fatalf("expected persistent work exhaustion, got %v", err)
	}
}

func TestCustomSparseLargeInput(t *testing.T) {
	policy := mustCompilePolicy(t, Options{CustomPatterns: []CustomPattern{{Expression: `EMP-[0-9]{6}\b`}}})
	for _, phrase := range []string{"ordinary text ", "普通文本文档 "} {
		input := append(bytes.Repeat([]byte(phrase), 1_000_000), []byte("EMP-123456")...)
		out, changed, err := NewWithPolicy(policy).redactBytes(input)
		if err != nil || !changed || !bytes.HasSuffix(out, []byte("<CUSTOM_PII>")) {
			t.Fatalf("changed=%t error=%v", changed, err)
		}
	}
}

// The search for a pattern's literal prefix costs one unit for four bytes, once,
// and only the text that can start a match also spends lookahead.
func TestCustomPrefixSkipsImpossibleMatchesWithoutSpendingLookaheadBudget(t *testing.T) {
	policy := mustCompilePolicy(t, Options{CustomPatterns: []CustomPattern{{Expression: `客户-[0-9]{6}\b`}}})
	redactor := NewWithPolicy(policy)
	input := append(bytes.Repeat([]byte("ordinary 客 text "), 100_000), []byte("é客户-123456 end")...)
	redactor.scanWork = scanWorkPerByte*uint64(len(input)) - skipWork(len(input)) - 1000
	out, changed, err := redactor.redactBytes(input)
	if err != nil || !changed || !bytes.HasSuffix(out, []byte("é<CUSTOM_PII> end")) || redactor.items != 1 {
		t.Fatalf("changed=%t error=%v items=%d", changed, err, redactor.items)
	}
}

func BenchmarkCustomAdversarial(b *testing.B) {
	for _, expression := range []string{`a.*z|a`, `[ab]{1000}c`} {
		policy, err := CompilePolicy(Options{CustomPatterns: []CustomPattern{{Expression: expression}}})
		if err != nil {
			b.Fatal(err)
		}
		input := bytes.Repeat([]byte("a"), 32768)
		b.Run(expression, func(b *testing.B) {
			for b.Loop() {
				if _, _, err := NewWithPolicy(policy).redactBytes(input); !errors.Is(err, ErrWorkLimit) {
					b.Fatal(err)
				}
			}
		})
	}
}

// A pattern that begins with a repeated class reads a word once and not once
// for each of its letters, so ordinary text and a long unbroken run both cost
// a few units a byte, whatever the size of the pattern's program.
func TestCustomRepeatedClassCostsLinearWork(t *testing.T) {
	words := bytes.Repeat([]byte("Ordinary lowercase identifiers and words, 2026. "), 21_846) // about 1 MiB
	run := append(bytes.Repeat([]byte("0123456789abcdef"), 4096), []byte(" api_secret@corp.example.com jane.doe@corp.example.com ")...)
	for _, pattern := range []string{`[a-z0-9]+_secret`, `[A-Za-z0-9._%+-]+@corp\.example\.com`, `\b[a-z]+\.[a-z]+@corp\.example\.com\b`} {
		policy := mustCompilePolicy(t, Options{CustomPatterns: []CustomPattern{{Expression: pattern}}})
		for name, input := range map[string][]byte{"words": append(words, []byte("the api_secret@corp.example.com and jane.doe@corp.example.com")...), "run": run} {
			redactor := NewWithPolicy(policy)
			_, changed, err := redactor.redactBytes(input)
			if err != nil || !changed || redactor.scanWork > 16*uint64(len(input)) {
				t.Fatalf("%s on %s: changed=%t error=%v work=%d for %d bytes", pattern, name, changed, err, redactor.scanWork, len(input))
			}
		}
	}
}
