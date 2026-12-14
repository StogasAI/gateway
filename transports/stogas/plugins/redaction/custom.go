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
	expression string
	*meteredregexp.Program
	prefix      []byte
	firstASCII  [utf8.RuneSelf]bool
	first       []syntax.Inst
	firstWeight uint64
	memoryBytes int64
}

func newCustomMatcher(expression string, program *syntax.Prog) *customMatcher {
	matcher := &customMatcher{expression: expression, Program: meteredregexp.NewProgram(program), firstWeight: 1}
	prefix, _ := program.Prefix()
	matcher.prefix = []byte(prefix)
	matcher.memoryBytes = 512 + int64(len(expression)) + int64(len(matcher.prefix)) + int64(len(program.Inst))*48
	for _, instruction := range program.Inst {
		matcher.memoryBytes += int64(cap(instruction.Rune)) * 4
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
	for character := rune(0); character < utf8.RuneSelf; character++ {
		matcher.firstASCII[character] = matcher.canStart(character)
	}
	return matcher
}

func (m *customMatcher) canStart(character rune) bool {
	for _, instruction := range m.first {
		if meteredregexp.MatchesRune(&instruction, character) {
			return true
		}
	}
	return false
}

// scanCustomPatterns finds the pattern's matches as regexp's leftmost-longest
// search does: the earliest start, then the longest match from it, then the
// next match after its end. It reads the text once while attempts are alive
// and skips to the next possible start when none is. A pattern whose match
// can end far after it is found, such as a.*z|a, reads the rest of the text
// for each match, which the meter stops.
func (r *Redactor) scanCustomPatterns(text []byte, matches []match, expression *customMatcher) ([]match, error) {
	if r.scanWork == maxScanWork {
		return nil, ErrWorkLimit
	}
	// The search for a literal prefix reads the text once, at about a unit a
	// byte on text that often starts the prefix, as a literal pass does. The
	// number of patterns in a request has no bound of its own, so every pass
	// must charge its work.
	if len(expression.prefix) > 0 && !r.chargeScanWork(uint64(len(text))) {
		return nil, ErrWorkLimit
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
				var err error
				matches, err = appendMatch(matches, scan.Start, scan.End, entityCustom, 64)
				if err != nil {
					return nil, err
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
					break
				}
				if skipped > 0 {
					position += skipped
					before, _ = utf8.DecodeLastRune(text[:position])
				}
			} else {
				for position < len(text) {
					character, width := runeAt(position)
					if character < utf8.RuneSelf {
						scan.Work++
						if expression.firstASCII[character] {
							break
						}
					} else {
						scan.Work += expression.firstWeight
						if expression.canStart(character) {
							break
						}
					}
					before, position = character, position+width
				}
				if !r.chargeScanWork(scan.Work) {
					return nil, ErrWorkLimit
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
				scan.Follow(next, instruction.Out, thread.Start, position+width, character, after)
			}
		}
		if !r.chargeScanWork(scan.Work) {
			return nil, ErrWorkLimit
		}
		scan.Work = 0
		current, next = next, current
		next.Dense = next.Dense[:0]
		before, position = character, position+width
	}
	return matches, nil
}

func customPatternTouchesPlaceholder(expression *regexp.Regexp) bool {
	corpus := make([]byte, 0, 4_096)
	for entity := EntityEmail; entity <= lastBuiltInEntity; entity++ {
		value := placeholder(entity)
		if expression.MatchString(value) {
			return true
		}
		corpus = append(corpus, value...)
	}
	for _, value := range []string{placeholder(entityCustom), placeholder(entityCustom), "<REDACTED>"} {
		if expression.MatchString(value) {
			return true
		}
		corpus = append(corpus, value...)
	}
	return expression.Match(corpus)
}
