package meteredregexp

import (
	"math"
	"regexp"
	"regexp/syntax"
	"strings"
	"testing"
)

func compile(t testing.TB, pattern string) *Program {
	t.Helper()
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		t.Skip(err)
	}
	program, err := syntax.Compile(parsed.Simplify())
	if err != nil {
		t.Skip(err)
	}
	return NewProgram(program)
}

var matchPatterns = []string{
	``, `a`, `^a`, `a$`, `^$`, `^a*$`, `exec|shell|bash`, `^(?:mcp__|exec_)`, `(?i)shell`, `^[a-z0-9_-]{1,64}$`,
	`\bcat\b`, `\Bcat`, `(?m)^b$`, `(?s)a.b`, `a.b`, `[^a]`, `\pL+\d`, `(a|ab)(c|bcd)(d*)`, `(?:a?){5}a{5}`,
	`x*`, `(?:)`, `$a`, `a^`, `é$`, `[α-ω]+$`, `.`, `\z`, `\A\z`, `(?U)a+?b`,
}

var matchTexts = []string{
	"", "a", "b", "ab", "ba", "aaaaa", "aaaaaaaaaa", "exec_shell", "mcp__files", "SHELL", "a\nb", "a\nb\n", "\nb\n",
	"cat", "concat", "a cat sat", "tool-name_1", "Tool Name", "abcd", "é", "café", "λόγος", "x1", "\xff", "a\xffb",
	strings.Repeat("a", 65), strings.Repeat("ab", 40),
}

// Match gives regexp's answer for every pattern and text.
func TestMatchAgreesWithRegexp(t *testing.T) {
	var machine Machine
	for _, pattern := range matchPatterns {
		program, expected := compile(t, pattern), regexp.MustCompile(pattern)
		for _, text := range matchTexts {
			if got, want := machine.Match(program, text, math.MaxUint64), expected.MatchString(text); got != want {
				t.Errorf("%q on %q: got %v, want %v", pattern, text, got, want)
			}
		}
	}
}

func FuzzMatchAgreesWithRegexp(f *testing.F) {
	for index, pattern := range matchPatterns {
		f.Add(pattern, matchTexts[index%len(matchTexts)])
	}
	var machine Machine
	f.Fuzz(func(t *testing.T, pattern, text string) {
		expected, err := regexp.Compile(pattern)
		if err != nil {
			t.Skip(err)
		}
		if got, want := machine.Match(compile(t, pattern), text, math.MaxUint64), expected.MatchString(text); got != want {
			t.Fatalf("%q on %q: got %v, want %v", pattern, text, got, want)
		}
	})
}

// A pattern that keeps a thread for each of its instructions alive does work
// in proportion to its size on every rune, and Match stops within one rune's
// work of the limit.
func TestMatchStopsAtItsLimit(t *testing.T) {
	program := compile(t, `(?:a?){1000}b`)
	text := strings.Repeat("a", 1<<20)
	var machine Machine
	for _, limit := range []uint64{0, 1_000, 1_000_000} {
		if machine.Match(program, text, limit) {
			t.Fatalf("limit %d: matched", limit)
		}
		if step := uint64(len(program.Inst)) * 8; machine.Work <= limit || machine.Work > limit+step {
			t.Fatalf("limit %d: work %d", limit, machine.Work)
		}
	}
	// A pattern that can start only where the text starts stops when its one
	// attempt ends.
	if machine.Match(compile(t, `^exec_`), text, math.MaxUint64) || machine.Work > 16 {
		t.Fatalf("an anchored pattern read on: work %d", machine.Work)
	}
}
