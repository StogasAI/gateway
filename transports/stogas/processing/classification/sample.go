package classification

import (
	"strings"
	"unicode/utf8"
)

// SampleBytes is the most text that language detection reads: the start of a text. On the
// paragraphs of WiLI-2018 in the languages that the detector knows, 512 bytes name the language
// of 97.2% and the wrong one of 0.74%, 1,024 bytes of 98.4% and 0.32%, and 2,048 bytes of no more.
const SampleBytes = 1024

// Sample keeps the first SampleBytes of prose written to it. It leaves out fenced code blocks,
// whose keywords would read as English, and the white space before the prose and after other
// white space, which would fill it without a word. Write takes text in order, in any pieces, so a
// reply's sample is taken as the reply streams.
type Sample struct {
	text []byte
	// line holds the start of a line until it shows whether the line opens or closes a fence:
	// up to three spaces, then a run of backticks or tildes.
	line      []byte
	state     lineState
	run       int
	runByte   byte
	fenced    bool
	fenceByte byte
	fenceRun  int
}

type lineState uint8

const (
	lineIndent lineState = iota
	lineFence
	lineProse
	lineSkip
	// lineClose is a line that closes the fence unless more than white space follows its run.
	lineClose
)

// Full reports whether the sample holds SampleBytes, after which Write ignores text.
func (s *Sample) Full() bool {
	return len(s.text) >= SampleBytes
}

// Text is the sample, ending on a character boundary.
func (s *Sample) Text() string {
	text := s.text
	for i := len(text) - 1; i >= 0 && i >= len(text)-utf8.UTFMax; i-- {
		if utf8.RuneStart(text[i]) {
			if !utf8.FullRune(text[i:]) {
				text = text[:i]
			}
			break
		}
	}
	return string(text)
}

// Write reads the next piece of text. It finds the end of a skipped line as fast as memory
// reads, so code before the prose costs little.
func (s *Sample) Write(text string) {
	for len(text) > 0 && !s.Full() {
		if s.state == lineSkip {
			i := strings.IndexByte(text, '\n')
			if i < 0 {
				return
			}
			text = text[i:]
		}
		s.read(text[0])
		text = text[1:]
	}
}

// Break ends a text, as between two parts of one message. A fence that the text left open ends
// with it.
func (s *Sample) Break() {
	if !s.Full() {
		s.read('\n')
		s.fenced = false
	}
}

// Language returns the language of the sample (DetectLanguage), or "" when it holds nothing but
// white space.
func (s *Sample) Language() string {
	text := withoutPlaceholders(s.Text())
	if strings.TrimSpace(text) == "" {
		return ""
	}
	return DetectLanguage(text)
}

func (s *Sample) read(b byte) {
	if b == '\n' {
		switch {
		case s.state == lineClose:
			s.fenced = false
		case s.state == lineFence && !s.decideFence(b), s.state == lineIndent:
			s.startLine(b)
		case s.state == lineProse:
			s.keep([]byte{b})
		}
		s.line, s.state, s.run = s.line[:0], lineIndent, 0
		return
	}
	switch s.state {
	case lineIndent:
		switch {
		case b == ' ' && len(s.line) < 3:
			s.line = append(s.line, b)
		case b == '`' || b == '~':
			s.line = append(s.line, b)
			s.state, s.run, s.runByte = lineFence, 1, b
		default:
			s.startLine(b)
		}
	case lineFence:
		if b == s.runByte {
			// A run of three opens or closes a fence, whose line is skipped, so the line keeps
			// only a shorter run, however long a run the text holds.
			if s.run < 2 {
				s.line = append(s.line, b)
			}
			s.run++
			return
		}
		if !s.decideFence(b) {
			s.startLine(b)
		}
	case lineClose:
		if b != ' ' && b != '\t' && b != '\r' {
			s.state = lineSkip
		}
	case lineProse:
		s.keep([]byte{b})
	}
}

// decideFence ends a run of backticks or tildes at the start of a line, before the byte next. A
// run of three or more opens a fence, and the rest of its line is skipped. In a fence, a run of
// its character at least as long closes it when only white space follows on the line, as in
// CommonMark; any other line of the fence is code.
func (s *Sample) decideFence(next byte) bool {
	if s.run < 3 {
		return false
	}
	s.state = lineSkip
	switch {
	case !s.fenced:
		s.fenced, s.fenceByte, s.fenceRun = true, s.runByte, s.run
	case s.runByte != s.fenceByte || s.run < s.fenceRun:
	case next == '\n':
		s.fenced = false
	case next == ' ' || next == '\t' || next == '\r':
		s.state = lineClose
	}
	return true
}

func (s *Sample) startLine(b byte) {
	if s.fenced {
		s.state = lineSkip
		return
	}
	s.state = lineProse
	s.keep(s.line)
	s.keep([]byte{b})
}

func (s *Sample) keep(bytes []byte) {
	for _, b := range bytes {
		if len(s.text) >= SampleBytes {
			return
		}
		if b == ' ' || b == '\t' || b == '\n' || b == '\r' {
			if last := len(s.text) - 1; last < 0 || s.text[last] == ' ' || s.text[last] == '\n' {
				continue
			}
			if b != '\n' {
				b = ' '
			}
		}
		s.text = append(s.text, b)
	}
}

// withoutPlaceholders leaves out the words in capitals between angle brackets, such as
// <EMAIL_ADDRESS_1>, which stand for a value in every language.
func withoutPlaceholders(text string) string {
	var out strings.Builder
	for {
		open := strings.IndexByte(text, '<')
		if open < 0 {
			break
		}
		end := open + 1
		for end < len(text) && (text[end] >= 'A' && text[end] <= 'Z' || text[end] >= '0' && text[end] <= '9' || text[end] == '_') {
			end++
		}
		if end < len(text) && text[end] == '>' && end > open+1 {
			out.WriteString(text[:open])
			end++
		} else {
			out.WriteString(text[:end])
		}
		text = text[end:]
	}
	if out.Len() == 0 {
		return text
	}
	out.WriteString(text)
	return out.String()
}
