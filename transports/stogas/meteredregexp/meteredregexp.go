// Package meteredregexp runs a compiled regular expression itself, so that
// the caller can charge a pattern for the instructions that it ran and stop
// it. Go's regexp reports no work and cannot be stopped, and its worst case
// for each rune, the size of the program, is far above what an ordinary
// pattern spends.
package meteredregexp

import (
	"math/bits"
	"regexp/syntax"
	"unicode/utf8"
)

// Program is a compiled pattern with the work of each of its instructions.
type Program struct {
	*syntax.Prog
	// cost is the work of one visit to each instruction.
	cost []uint8
	// anchored is set when a match can start only where the text starts.
	anchored bool
}

func NewProgram(program *syntax.Prog) *Program {
	out := &Program{Prog: program, cost: make([]uint8, len(program.Inst)), anchored: program.StartCond()&syntax.EmptyBeginText != 0}
	for pc, instruction := range program.Inst {
		// MatchRune binary-searches large Unicode classes. Include their cost.
		out.cost[pc] = uint8(1 + bits.Len(uint(len(instruction.Rune))))
	}
	return out
}

// Cost is the work of one visit to the instruction at pc.
func (p *Program) Cost(pc uint32) uint64 { return uint64(p.cost[pc]) }

// MatchesRune reports whether an instruction that reads a rune takes character.
func MatchesRune(instruction *syntax.Inst, character rune) bool {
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

// Thread is a position in the program that a match attempt reached, with the
// text position where the attempt started.
type Thread struct {
	PC    uint32
	Start int
}

// Threads holds each program position once, for the attempt that reached it
// first. Attempts are added in the order of their starts, so that is the
// leftmost one.
type Threads struct {
	sparse []uint32
	Dense  []Thread
}

func (t *Threads) add(pc uint32, start int) bool {
	if index := t.sparse[pc]; int(index) < len(t.Dense) && t.Dense[index].PC == pc {
		return false
	}
	t.sparse[pc] = uint32(len(t.Dense))
	t.Dense = append(t.Dense, Thread{PC: pc, Start: start})
	return true
}

// Machine is the state of one program's run over one text. It keeps its
// memory between runs, so one serves every pattern that runs after another.
type Machine struct {
	program       *Program
	Current, Next *Threads
	stack         []uint32
	// Start and End are the match that Follow recorded last; Start is negative
	// without one.
	Start, End int
	// Work counts the instructions that the run visited, at their cost.
	Work uint64
}

// Reset prepares the machine to run program from the start of a text.
func (m *Machine) Reset(program *Program) {
	size := len(program.Inst)
	for _, threads := range []**Threads{&m.Current, &m.Next} {
		if *threads == nil || len((*threads).sparse) < size {
			*threads = &Threads{sparse: make([]uint32, size), Dense: make([]Thread, 0, size)}
		}
		(*threads).Dense = (*threads).Dense[:0]
	}
	m.program, m.Start, m.Work = program, -1, 0
}

// Follow adds the program positions that an attempt reaches from pc without
// reading text, at the boundary before text position at, between the runes
// before and after. It records a match that the attempt completes there.
func (m *Machine) Follow(threads *Threads, pc uint32, start, at int, before, after rune) {
	m.stack = append(m.stack[:0], pc)
	for len(m.stack) > 0 {
		pc := m.stack[len(m.stack)-1]
		m.stack = m.stack[:len(m.stack)-1]
		if !threads.add(pc, start) {
			continue
		}
		m.Work++
		instruction := &m.program.Inst[pc]
		switch instruction.Op {
		case syntax.InstMatch:
			m.Start, m.End = start, at
		case syntax.InstAlt, syntax.InstAltMatch:
			// Arg is pushed first so that Out is followed first, as regexp does.
			m.stack = append(m.stack, instruction.Arg, instruction.Out)
		case syntax.InstCapture, syntax.InstNop:
			m.stack = append(m.stack, instruction.Out)
		case syntax.InstEmptyWidth:
			if syntax.EmptyOp(instruction.Arg)&^syntax.EmptyOpContext(before, after) == 0 {
				m.stack = append(m.stack, instruction.Out)
			}
		}
	}
}

// Match reports whether program matches anywhere in text, as regexp's
// MatchString does. It gives up once its work passes limit and then reports
// no match, so the caller compares Work with limit.
func (m *Machine) Match(program *Program, text string, limit uint64) bool {
	m.Reset(program)
	runeAt := func(position int) (rune, int) {
		if position >= len(text) {
			return -1, 0
		}
		if character := text[position]; character < utf8.RuneSelf {
			return rune(character), 1
		}
		return utf8.DecodeRuneInString(text[position:])
	}
	before, position := rune(-1), 0
	character, width := runeAt(0)
	for {
		// An attempt starts at every position, since a match can start anywhere.
		if position == 0 || !program.anchored {
			m.Follow(m.Current, uint32(program.Start), position, position, before, character)
		}
		if m.Start >= 0 {
			return true
		}
		if width == 0 || program.anchored && len(m.Current.Dense) == 0 {
			return false
		}
		after, afterWidth := runeAt(position + width)
		for _, thread := range m.Current.Dense {
			instruction := &program.Inst[thread.PC]
			m.Work += program.Cost(thread.PC)
			if MatchesRune(instruction, character) {
				m.Follow(m.Next, instruction.Out, thread.Start, position+width, character, after)
			}
		}
		if m.Start >= 0 {
			return true
		}
		if m.Work > limit {
			return false
		}
		m.Current, m.Next = m.Next, m.Current
		m.Next.Dense = m.Next.Dense[:0]
		before, position, character, width = character, position+width, after, afterWidth
	}
}
