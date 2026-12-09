package redaction

import (
	"bytes"
	"math/bits"
	"regexp"
	"regexp/syntax"
	"unicode/utf8"
)

// customMatcher runs a custom pattern's compiled program itself, so that the
// request's work meter counts the instructions that a scan runs. Go's regexp
// reports no work, and its worst case for each rune, the size of the program,
// is far above what an ordinary pattern spends.
type customMatcher struct {
	expression string
	program    *syntax.Prog
	// cost is the work of one visit to each instruction.
	cost []uint8
	// assertions is set when the program reads the runes around a position,
	// as ^, $ and \b do.
	assertions  bool
	prefix      []byte
	firstASCII  [utf8.RuneSelf]bool
	first       []syntax.Inst
	firstWeight uint64
	memoryBytes int64
}

func newCustomMatcher(expression string, program *syntax.Prog) *customMatcher {
	matcher := &customMatcher{expression: expression, program: program, cost: make([]uint8, len(program.Inst)), firstWeight: 1}
	prefix, _ := program.Prefix()
	matcher.prefix = []byte(prefix)
	matcher.memoryBytes = 512 + int64(len(expression)) + int64(len(matcher.prefix)) + int64(len(program.Inst))*48
	for pc, instruction := range program.Inst {
		matcher.memoryBytes += int64(cap(instruction.Rune)) * 4
		// MatchRune binary-searches large Unicode classes. Include their cost.
		matcher.cost[pc] = uint8(1 + bits.Len(uint(len(instruction.Rune))))
		matcher.assertions = matcher.assertions || instruction.Op == syntax.InstEmptyWidth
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
		if matchesRune(&instruction, character) {
			return true
		}
	}
	return false
}

func matchesRune(instruction *syntax.Inst, character rune) bool {
	switch instruction.Op {
	case syntax.InstRune1:
		return character == instruction.Rune[0]
	case syntax.InstRune:
		return instruction.MatchRune(character)
	case syntax.InstRuneAny:
		return true
	case syntax.InstRuneAnyNotNL:
		return character != '\n'
	}
	return false
}

// customThread is a position in the program that a match attempt reached,
// with the text position where the attempt started.
type customThread struct {
	pc    uint32
	start int
}

// customThreads holds each program position once, for the attempt that
// reached it first. Attempts are added in the order of their starts, so that
// is the leftmost one.
type customThreads struct {
	sparse []uint32
	dense  []customThread
}

func (t *customThreads) add(pc uint32, start int) bool {
	if index := t.sparse[pc]; int(index) < len(t.dense) && t.dense[index].pc == pc {
		return false
	}
	t.sparse[pc] = uint32(len(t.dense))
	t.dense = append(t.dense, customThread{pc: pc, start: start})
	return true
}

// customScan is the state of one pattern's scan of one text.
type customScan struct {
	matcher       *customMatcher
	current, next *customThreads
	stack         []uint32
	// start and end are the leftmost match that the live attempts have found,
	// at its longest so far; start is negative without one.
	start, end int
	work       uint64
}

// follow adds the program positions that an attempt reaches from pc without
// reading text, at the boundary before text position at, between the runes
// before and after. It records a match that the attempt completes there.
func (s *customScan) follow(threads *customThreads, pc uint32, start, at int, before, after rune) {
	program := s.matcher.program
	s.stack = append(s.stack[:0], pc)
	for len(s.stack) > 0 {
		pc := s.stack[len(s.stack)-1]
		s.stack = s.stack[:len(s.stack)-1]
		if !threads.add(pc, start) {
			continue
		}
		s.work++
		instruction := &program.Inst[pc]
		switch instruction.Op {
		case syntax.InstMatch:
			// Attempts run in the order of their starts and end at the first
			// later start once a match exists, so this one starts no later
			// than the recorded match and ends no earlier.
			s.start, s.end = start, at
		case syntax.InstAlt, syntax.InstAltMatch:
			// Arg is pushed first so that Out is followed first, as regexp does.
			s.stack = append(s.stack, instruction.Arg, instruction.Out)
		case syntax.InstCapture, syntax.InstNop:
			s.stack = append(s.stack, instruction.Out)
		case syntax.InstEmptyWidth:
			if syntax.EmptyOp(instruction.Arg)&^syntax.EmptyOpContext(before, after) == 0 {
				s.stack = append(s.stack, instruction.Out)
			}
		}
	}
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
	scan := r.customScan(expression)
	current, next := scan.current, scan.next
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
			current.dense = current.dense[:0]
		}
		if len(current.dense) == 0 {
			if scan.start >= 0 {
				var err error
				matches, err = appendMatch(matches, scan.start, scan.end, entityCustom, 64)
				if err != nil {
					return nil, err
				}
				// A match holds at least one rune.
				position, scan.start = scan.end, -1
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
						scan.work++
						if expression.firstASCII[character] {
							break
						}
					} else {
						scan.work += expression.firstWeight
						if expression.canStart(character) {
							break
						}
					}
					before, position = character, position+width
				}
				if !r.chargeScanWork(scan.work) {
					return nil, ErrWorkLimit
				}
				scan.work = 0
			}
			if position >= len(text) {
				break
			}
		}
		character, width := runeAt(position)
		after, _ := runeAt(position + width)
		// Until a match exists, an attempt starts wherever the text can start
		// one. A later start cannot give an earlier match.
		if scan.start < 0 {
			starts := false
			if character < utf8.RuneSelf {
				starts = expression.firstASCII[character]
			} else {
				scan.work += expression.firstWeight
				starts = expression.canStart(character)
			}
			if starts {
				scan.follow(current, uint32(expression.program.Start), position, position, before, character)
			}
		}
		for _, thread := range current.dense {
			if scan.start >= 0 && thread.start > scan.start {
				// The attempts that started after the match cannot replace it.
				break
			}
			instruction := &expression.program.Inst[thread.pc]
			scan.work += uint64(expression.cost[thread.pc])
			if matchesRune(instruction, character) {
				scan.follow(next, instruction.Out, thread.start, position+width, character, after)
			}
		}
		if !r.chargeScanWork(scan.work) {
			return nil, ErrWorkLimit
		}
		scan.work = 0
		current, next = next, current
		next.dense = next.dense[:0]
		before, position = character, position+width
	}
	return matches, nil
}

// customScan returns the scan state for a pattern. A request's patterns scan
// one after another, so they share it.
func (r *Redactor) customScan(expression *customMatcher) *customScan {
	scan := &r.custom
	size := len(expression.program.Inst)
	for _, threads := range []**customThreads{&scan.current, &scan.next} {
		if *threads == nil || len((*threads).sparse) < size {
			*threads = &customThreads{sparse: make([]uint32, size), dense: make([]customThread, 0, size)}
		}
		(*threads).dense = (*threads).dense[:0]
	}
	scan.matcher, scan.start, scan.work = expression, -1, 0
	return scan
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
