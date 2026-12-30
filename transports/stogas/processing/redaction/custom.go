package redaction

import (
	"bytes"
	"math/bits"
	"regexp"
	"regexp/syntax"
	"unicode/utf8"

	"github.com/maximhq/bifrost/transports/stogas/meteredregexp"
)

// customMatcher runs a custom pattern's compiled program itself, so that the
// request's work meter counts the instructions that a scan runs.
type customMatcher struct {
	expression, placeholder string
	*meteredregexp.Program
	prefix      []byte
	firstASCII  [utf8.RuneSelf]bool
	first       []syntax.Inst
	firstWeight uint64
	// readsQuotes is set for a pattern that names a quote, such as "ssn":\s*"[^"]*". It is written
	// for JSON, so it reads a document as a whole.
	readsQuotes bool
	memoryBytes int64
}

func newCustomMatcher(expression, placeholder string, program *syntax.Prog) *customMatcher {
	matcher := &customMatcher{expression: expression, placeholder: placeholder, Program: meteredregexp.NewProgram(program), firstWeight: 1}
	prefix, _ := program.Prefix()
	matcher.prefix = []byte(prefix)
	matcher.memoryBytes = 512 + int64(len(expression)) + int64(len(matcher.prefix)) + int64(len(program.Inst))*48
	for _, instruction := range program.Inst {
		matcher.memoryBytes += int64(cap(instruction.Rune)) * 4
		matcher.readsQuotes = matcher.readsQuotes || namesQuote(&instruction)
	}
	pending := []uint32{uint32(program.Start)}
	seen := make([]bool, len(program.Inst))
	for len(pending) > 0 {
		pc := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if seen[pc] {
			continue
		}
		seen[pc] = true
		instruction := program.Inst[pc]
		switch instruction.Op {
		case syntax.InstAlt, syntax.InstAltMatch:
			pending = append(pending, instruction.Out, instruction.Arg)
		case syntax.InstCapture, syntax.InstEmptyWidth, syntax.InstNop:
			pending = append(pending, instruction.Out)
		case syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
			matcher.first = append(matcher.first, instruction)
			matcher.firstWeight += 1 + uint64(bits.Len(uint(len(instruction.Rune))))
		}
	}
	for character := range rune(utf8.RuneSelf) {
		matcher.firstASCII[character] = matcher.canStart(character)
	}
	return matcher
}

// namesQuote reports whether a pattern names a quote here, by itself or in a class such as ["'].
// A class that only holds it among others, such as [^,] or \S, names none.
func namesQuote(instruction *syntax.Inst) bool {
	switch instruction.Op {
	case syntax.InstRune1:
		return instruction.Rune[0] == '"'
	case syntax.InstRune:
		if len(instruction.Rune) == 1 {
			return instruction.Rune[0] == '"'
		}
		for i := 0; i+1 < len(instruction.Rune); i += 2 {
			if instruction.Rune[i] == '"' && instruction.Rune[i+1] == '"' {
				return true
			}
		}
	}
	return false
}

func (m *customMatcher) canStart(character rune) bool {
	for _, instruction := range m.first {
		if meteredregexp.MatchesRune(&instruction, character) {
			return true
		}
	}
	return false
}

// valueScanWork is what a pattern spends to start on one value of a document.
const valueScanWork = 16

// scanCustomValues has a pattern read each string and number of the current document as a text of its
// own, so that ^, $ and an open end such as \S+ stop where the value does.
func (r *Redactor) scanCustomValues(found *matchList, expression *customMatcher) error {
	text := r.view.text
	if len(expression.prefix) > 0 {
		if !r.chargeScanWork(skipWork(len(text))) {
			return ErrWorkLimit
		}
		if !bytes.Contains(text, expression.prefix) {
			return nil
		}
	}
	for start, end := range r.view.values() {
		if !r.chargeScanWork(valueScanWork) {
			return ErrWorkLimit
		}
		first := len(found.all)
		if err := r.scanCustomPatterns(text[start:end], found, expression); err != nil {
			return err
		}
		found.shift(first, start)
	}
	return nil
}

// scanCustomPatterns finds the pattern's matches as regexp's leftmost-longest
// search does: the earliest start, then the longest match from it, then the
// next match after its end. It reads the text once while attempts are alive
// and skips to the next possible start when none is. A pattern whose match
// can end far after it is found, such as a.*z|a, reads the rest of the text
// for each match, which the meter stops.
func (r *Redactor) scanCustomPatterns(text []byte, found *matchList, expression *customMatcher) error {
	if r.scanWork == r.scanBudget() {
		return ErrWorkLimit
	}
	// The search for a literal prefix reads the text once. The number of
	// patterns in a request has no bound of its own, so every pass must charge
	// its work.
	if len(expression.prefix) > 0 && !r.chargeScanWork(skipWork(len(text))) {
		return ErrWorkLimit
	}
	// A request's patterns scan one after another, so they share the machine.
	scan := &r.custom
	scan.Reset(expression.Program)
	current, next := scan.Current, scan.Next
	before, position := rune(-1), 0
	runeAt := func(position int) (rune, int) {
		if position >= len(text) {
			return -1, 0
		}
		if character := text[position]; character < utf8.RuneSelf {
			return rune(character), 1
		}
		return utf8.DecodeRune(text[position:])
	}
	for {
		if position >= len(text) {
			current.Dense = current.Dense[:0]
		}
		if len(current.Dense) == 0 {
			if scan.Start >= 0 {
				if found.add(scan.Start, scan.End, entityCustom, 64); found.err != nil {
					return found.err
				}
				// A match holds at least one rune.
				position, scan.Start = scan.End, -1
				before, _ = utf8.DecodeLastRune(text[:position])
			}
			// No attempt is alive, so skip the text that cannot start a match.
			if len(expression.prefix) > 0 {
				// A required literal prefix proves that skipped text cannot
				// start a match. This byte search is linear and charged above.
				skipped := bytes.Index(text[position:], expression.prefix)
				if skipped < 0 {
					found.mayStart(len(text) - partialPrefix(text[position:], expression.prefix))
					break
				}
				if skipped > 0 {
					position += skipped
					before, _ = utf8.DecodeLastRune(text[:position])
				}
			} else {
				from := position
				for position < len(text) {
					if character := text[position]; character < utf8.RuneSelf {
						if expression.firstASCII[character] {
							break
						}
						position++
						continue
					}
					character, width := utf8.DecodeRune(text[position:])
					scan.Work += expression.firstWeight
					if expression.canStart(character) {
						break
					}
					position += width
				}
				if position > from {
					before, _ = utf8.DecodeLastRune(text[:position])
				}
				scan.Work += skipWork(position - from)
				if !r.chargeScanWork(scan.Work) {
					return ErrWorkLimit
				}
				scan.Work = 0
			}
			if position >= len(text) {
				break
			}
		}
		character, width := runeAt(position)
		after, _ := runeAt(position + width)
		// Until a match exists, an attempt starts wherever the text can start
		// one. A later start cannot give an earlier match.
		if scan.Start < 0 {
			starts := false
			if character < utf8.RuneSelf {
				starts = expression.firstASCII[character]
			} else {
				scan.Work += expression.firstWeight
				starts = expression.canStart(character)
			}
			if starts {
				scan.Follow(current, uint32(expression.Start), position, position, before, character)
			}
		}
		for _, thread := range current.Dense {
			if scan.Start >= 0 && thread.Start > scan.Start {
				// The attempts that started after the match cannot replace it.
				break
			}
			instruction := &expression.Inst[thread.PC]
			scan.Work += expression.Cost(thread.PC)
			if meteredregexp.MatchesRune(instruction, character) {
				if position+width == len(text) {
					found.mayStart(thread.Start)
				}
				scan.Follow(next, instruction.Out, thread.Start, position+width, character, after)
			}
		}
		if !r.chargeScanWork(scan.Work) {
			return ErrWorkLimit
		}
		scan.Work = 0
		current, next = next, current
		next.Dense = next.Dense[:0]
		before, position = character, position+width
	}
	return nil
}

// partialPrefix returns how many of the last bytes of text start prefix without ending it.
func partialPrefix(text, prefix []byte) int {
	for length := min(len(text), len(prefix)-1); length > 0; length-- {
		if bytes.HasPrefix(prefix, text[len(text)-length:]) {
			return length
		}
	}
	return 0
}

// touchedPlaceholder returns a placeholder that the expression can match, of the built-in ones and
// those that a policy names, or nothing.
func touchedPlaceholder(expression *regexp.Regexp, named []string) string {
	corpus := make([]byte, 0, 4_096)
	for entity := EntityEmail; entity <= lastBuiltInEntity; entity++ {
		value := placeholder(entity)
		if expression.MatchString(value) {
			return value
		}
		corpus = append(corpus, value...)
	}
	custom := placeholder(entityCustom)
	for _, value := range append([]string{custom, custom, "<REDACTED>"}, named...) {
		if expression.MatchString(value) {
			return value
		}
		corpus = append(corpus, value...)
	}
	if expression.Match(corpus) {
		return placeholder(EntityEmail)
	}
	return ""
}
