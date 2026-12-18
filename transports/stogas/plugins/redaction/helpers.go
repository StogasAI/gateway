package redaction

import (
	"iter"
	"unicode/utf8"
)

func isASCIILetter(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z'
}

func isASCIIDigit(value byte) bool {
	return value >= '0' && value <= '9'
}

func isASCIIUpper(value byte) bool {
	return value >= 'A' && value <= 'Z'
}

func isASCIIAlphanumeric(value byte) bool {
	return isASCIILetter(value) || isASCIIDigit(value)
}

func anyASCIIDigit(value []byte) bool {
	for _, character := range value {
		if isASCIIDigit(character) {
			return true
		}
	}
	return false
}

func allASCIIAlphanumeric(value []byte) bool {
	if len(value) == 0 {
		return false
	}
	for _, character := range value {
		if !isASCIIAlphanumeric(character) {
			return false
		}
	}
	return true
}

func isIdentifierByte(value byte) bool {
	return isASCIIAlphanumeric(value) || value == '_'
}

func lowerASCII(value byte) byte {
	if value >= 'A' && value <= 'Z' {
		return value + ('a' - 'A')
	}
	return value
}

func upperASCII(value byte) byte {
	if value >= 'a' && value <= 'z' {
		return value - ('a' - 'A')
	}
	return value
}

func equalFoldASCII(value []byte, expected string) bool {
	if len(value) != len(expected) {
		return false
	}
	for index := range value {
		if lowerASCII(value[index]) != lowerASCII(expected[index]) {
			return false
		}
	}
	return true
}

func hasPrefixFoldASCII(value []byte, prefix string) bool {
	return len(value) >= len(prefix) && equalFoldASCII(value[:len(prefix)], prefix)
}

// wordBytes are the characters of a word, and wordOrUnderscoreBytes those of an identifier in source code
// and of a token, which an underscore does not end.
var (
	wordBytes             = byteSet(isASCIIAlphanumeric)
	wordOrUnderscoreBytes = byteSet(isIdentifierByte)
)

func byteSet(has func(byte) bool) *[256]bool {
	var set [256]bool
	for value := range set {
		set[value] = has(byte(value))
	}
	return &set
}

// wordBoundaryBefore reports whether an identifier or a token can start at start: after a character
// that belongs to none, or after an escape, whose last letters are no part of the word after it.
func wordBoundaryBefore(text []byte, start int) bool {
	return start == 0 || !isIdentifierByte(text[start-1]) || afterEscape(text, start)
}

// wordStarts yields every position of text at which a word of the given characters can start.
func wordStarts(text []byte, word *[256]bool) iter.Seq[int] {
	return func(yield func(int) bool) {
		for position := 0; position < len(text); position++ {
			if !word[text[position]] {
				continue
			}
			if !yield(position) {
				return
			}
			if end := escapeEnd(text, position); end > position && end < len(text) && word[text[end]] && !yield(end) {
				return
			}
			for position+1 < len(text) && word[text[position+1]] {
				position++
			}
		}
	}
}

// valueStarts and valueEnds report whether a value of ASCII letters and digits can start or end at
// position. A letter or a digit beside it makes it a part of something longer, such as a hash or the
// version of a program. An underscore does not, as in call_+447700900123_2024.wav, and no letter
// of another script does, because Chinese, Japanese and Thai write a value and the word beside it
// without a space.
func valueStarts(text []byte, position int) bool {
	return position == 0 || !isASCIIAlphanumeric(text[position-1]) || afterEscape(text, position)
}

func valueEnds(text []byte, position int) bool {
	return position >= len(text) || !isASCIIAlphanumeric(text[position])
}

// afterEscape reports whether an escape ends at position.
func afterEscape(text []byte, position int) bool {
	word := position
	for word > 0 && position-word < maxEscapeWord && isIdentifierByte(text[word-1]) {
		word--
	}
	return word < position && escapeEnd(text, word) == position
}

// maxEscapeWord is the length of the longest part of an escape that can belong to a word: u003c.
const maxEscapeWord = 5

// escapeEnd returns where the escape ends whose last part starts at word, or word when there is none.
// Text that is not JSON as a whole holds the escapes of the JSON, the source code, the web address or
// the terminal that it quotes: \n, \u003c, \x3c, %20, and the m of the color ESC[1;32m.
func escapeEnd(text []byte, word int) int {
	if word == 0 || word >= len(text) {
		return word
	}
	rest := text[word:]
	switch text[word-1] {
	case '\\':
		switch {
		case rest[0] == 'u' && hexDigits(rest[1:], 4):
			return word + 5
		case rest[0] == 'x' && hexDigits(rest[1:], 2):
			return word + 3
		case containsByte([]byte("nrtbfv0"), rest[0]):
			return word + 1
		}
	case '%':
		if hexDigits(rest, 2) {
			return word + 2
		}
	case '[', ';':
		start := word - 1
		for start > 0 && word-start < 16 && (isASCIIDigit(text[start]) || text[start] == ';') {
			start--
		}
		end := word
		for end < len(text) && end-word < maxEscapeWord && isASCIIDigit(text[end]) {
			end++
		}
		if start > 0 && text[start] == '[' && text[start-1] == 0x1b && end < len(text) && isASCIILetter(text[end]) {
			return end + 1
		}
	}
	return word
}

// lastWordStart returns where the visible ASCII characters start that end a text, or where a run of them
// that a value can end starts, whichever is later. A value of such characters is no longer than that.
func lastWordStart(text []byte) int {
	start := len(text)
	for start > max(0, len(text)-longestToken) && text[start-1] > ' ' && text[start-1] < utf8.RuneSelf {
		start--
	}
	return start
}

func hexDigits(text []byte, count int) bool {
	if len(text) < count {
		return false
	}
	for _, digit := range text[:count] {
		if !isJSONHex(digit) {
			return false
		}
	}
	return true
}

func allEqual(value []byte) bool {
	if len(value) < 2 {
		return true
	}
	for index := 1; index < len(value); index++ {
		if value[index] != value[0] {
			return false
		}
	}
	return true
}
