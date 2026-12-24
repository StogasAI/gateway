package redaction

import (
	"bytes"
	"iter"
	"strconv"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// A text can be JSON itself: the arguments of a tool call, what a tool returned, or a reply that the
// request asked for in JSON. Detectors that read such a text as it is written take the letter of an
// escape such as \n into a match, miss a word that the writer escaped, such as M\u00fcller, and
// replace a number or a quote, after which the text is JSON no more. So they read one view of it,
// the document with the contents of its strings decoded. A match is replaced only inside the strings
// and numbers that hold it, and what it changed is encoded again, so the document stays valid.
//
// Detectors read the whole view at once, because the key before a value says what the value is, as
// in {"ssn":"123-45-6789"}. A custom pattern reads each string and number by itself, unless it names
// a quote, so that \S+ and .* end where their value ends (scanCustomValues).

const (
	// maxJSONNesting bounds the objects and arrays of one document that hold each other.
	maxJSONNesting = 128
	// maxNestedDocuments bounds the documents that stand in a string of one another, as the message
	// of a queue stands in what a tool returned. A deeper one is read as text.
	maxNestedDocuments = 4
)

// documentView is what the detectors read of a document. A string that holds a document of its own
// stands in it as that document, without the quotes around it.
type documentView struct {
	text []byte
	// quotes has one bit for each byte of text, set for a quote that a string holds. Every other
	// quote starts or ends a string. It is as long as the last such quote needs.
	quotes []uint64
	// plain says that no string has an escape or holds a document or is sealed, so that text is the
	// source.
	plain bool
	// sealed reports a string that the detectors read as empty (Redactor.LeaveSealed), or is nil.
	sealed func(text []byte) bool
}

func viewDocument(source []byte, sealed func(text []byte) bool) *documentView {
	view := &documentView{plain: true, sealed: sealed}
	for start, end := range jsonStrings(source) {
		content := source[start+1 : end-1]
		if bytes.IndexByte(content, '\\') >= 0 || isDocument(content) || sealed != nil && sealed(content) {
			view.plain = false
			break
		}
	}
	if view.plain {
		view.text = source
		return view
	}
	view.text = make([]byte, 0, len(source))
	view.add(source, 1)
	return view
}

func (v *documentView) add(source []byte, depth int) {
	copied := 0
	for start, end := range jsonStrings(source) {
		v.text = append(v.text, source[copied:start]...)
		copied = end
		content, nested := v.content(source[start+1:end-1], depth)
		if nested {
			v.add(content, depth+1)
			continue
		}
		v.text = append(v.text, '"')
		for quote := bytes.IndexByte(content, '"'); quote >= 0 && quote < len(content); quote++ {
			if content[quote] == '"' {
				v.mark(len(v.text) + quote)
			}
		}
		v.text = append(append(v.text, content...), '"')
	}
	v.text = append(v.text, source[copied:]...)
}

// content is stringContent for a string as the view reads it.
func (v *documentView) content(encoded []byte, depth int) (content []byte, nested bool) {
	if v.sealed != nil && v.sealed(encoded) {
		return nil, false
	}
	return stringContent(encoded, depth)
}

func (v *documentView) mark(position int) {
	if word := position / 64; word >= len(v.quotes) {
		v.quotes = append(v.quotes, make([]uint64, word+1-len(v.quotes))...)
	}
	v.quotes[position/64] |= 1 << (position % 64)
}

// stringEnd returns the position of the quote that ends the string whose text holds position.
func (v *documentView) stringEnd(position int) int {
	for ; position < len(v.text); position++ {
		next := bytes.IndexByte(v.text[position:], '"')
		if next < 0 {
			break
		}
		position += next
		if v.structural(position) {
			return position
		}
	}
	return len(v.text)
}

// structural reports whether the quote at position starts or ends a string.
func (v *documentView) structural(position int) bool {
	word := position / 64
	return word >= len(v.quotes) || v.quotes[word]>>(position%64)&1 == 0
}

// values gives the start and the end of each string's text and of each number, true, false and null.
func (v *documentView) values() iter.Seq2[int, int] {
	return func(yield func(int, int) bool) {
		for position := 0; position < len(v.text); {
			start, end, next := position, 0, 0
			switch {
			case v.text[position] == '"':
				start++
				end = v.stringEnd(start)
				next = end + 1
			case jsonPunctuation(v.text[position]):
				position++
				continue
			default:
				end = jsonScalarEnd(v.text, position)
				next = end
			}
			if !yield(start, end) {
				return
			}
			position = next
		}
	}
}

// redactDocument is redactBytes for a document. It also returns the view that it read.
func (r *Redactor) redactDocument(source []byte) (redacted, view []byte, changed bool, err error) {
	// The built-in detectors skip the white space before a text. The view starts with the document,
	// so that its positions are theirs.
	lead := skipJSONSpace(source, 0)
	document := viewDocument(source[lead:], r.sealed)
	r.view = document
	matches, err := r.find(document.text)
	r.view = nil
	if err != nil || len(matches) == 0 {
		return source, document.text, false, err
	}
	edit := documentEdit{redactor: r, view: document, matches: matches}
	out, err := edit.write(source[lead:], 1)
	if err != nil || out == nil {
		return source, document.text, false, err
	}
	if lead > 0 {
		out = append(source[:lead:lead], out...)
	}
	return out, document.text, true, r.reserveGrowth(len(out) - len(source))
}

// documentEdit writes a document again with its matches replaced.
type documentEdit struct {
	redactor *Redactor
	view     *documentView
	// matches are those that the walk has not passed, and position is where it is in the view.
	matches  []match
	position int
}

// write returns the document with its matches replaced, or nil when none is in a value. depth counts
// it and the documents around it.
func (e *documentEdit) write(source []byte, depth int) ([]byte, error) {
	var out []byte
	copied := 0
	// names has an entry for each object and array that the walk is in. Once a key has changed, the walk
	// reads the keys up to the end.
	var names []keyNames
	renamed := false
	for position := 0; position < len(source) && (len(e.matches) > 0 || renamed); {
		start, changed := position, []byte(nil)
		var err error
		switch {
		case source[start] == '"':
			position, _, _ = jsonStringEnd(source, start)
			content, nested := source[start+1:position-1], false
			if !e.view.plain {
				content, nested = e.view.content(content, depth)
			}
			if nested {
				changed, err = e.write(content, depth+1)
			} else {
				e.position++
				changed, err = e.value(len(content))
				e.position++
			}
			// Only a key that holds a placeholder can have the name that another key gets.
			if err == nil && (changed != nil || bytes.IndexByte(content, '>') >= 0) {
				if next := skipJSONSpace(source, position); next < len(source) && source[next] == ':' {
					renamed = renamed || changed != nil
					changed, err = names[len(names)-1].apart(e.redactor, content, changed)
				}
			}
		case jsonPunctuation(source[start]):
			switch source[start] {
			case '{', '[':
				names = append(names, nil)
			case '}', ']':
				names = names[:len(names)-1]
			}
			position++
			e.position++
		default:
			// A number that a match reaches becomes a string.
			position = jsonScalarEnd(source, start)
			changed, err = e.value(position - start)
		}
		if err != nil {
			return nil, err
		}
		if changed != nil {
			out = append(append(out, source[copied:start]...), encodeJSONString(changed)...)
			copied = position
		}
	}
	if out == nil {
		return nil, nil
	}
	return append(out, source[copied:]...), nil
}

// keyNames holds the names of the keys of one object that a placeholder is in.
type keyNames map[string]keyName

// keyName is the key that has a name, and the number that the next other key with that name gets.
type keyName struct {
	key  string
	next int
}

// keyNameBytes is what the name of one key costs beside its own bytes.
const keyNameBytes = 128

// apart returns the new name of a key, or nil when the key stays as it is. name is the key with its
// matches replaced, or nil when it has none. All values of one kind have the same placeholder, so keys
// that held different values would become one key: a reader of the document would lose all entries but
// one, and a provider can refuse the document. The second one is <EMAIL_ADDRESS>_2 instead.
func (n *keyNames) apart(r *Redactor, key, name []byte) ([]byte, error) {
	written := key
	if name != nil {
		written = name
	}
	if other, taken := (*n)[string(written)]; taken {
		if other.key == string(key) {
			return name, nil
		}
		base := string(written)
		for taken {
			written = strconv.AppendInt(append([]byte(base), '_'), int64(other.next), 10)
			other.next++
			_, taken = (*n)[string(written)]
		}
		(*n)[base] = other
		name = written
	}
	if err := r.reserveGrowth(len(key) + len(written) + keyNameBytes); err != nil {
		return nil, err
	}
	if *n == nil {
		*n = keyNames{}
	}
	(*n)[string(written)] = keyName{key: string(key), next: 2}
	return name, nil
}

// value passes the next value of the view, and returns its text with its matches replaced, or nil
// when no match reaches it.
func (e *documentEdit) value(length int) ([]byte, error) {
	start, end := e.position, e.position+length
	e.position = end
	for len(e.matches) > 0 && e.matches[0].end <= start {
		e.matches = e.matches[1:]
	}
	if length == 0 || len(e.matches) == 0 || e.matches[0].start >= end {
		return nil, nil
	}
	return e.redactor.fill(nil, e.view.text, start, end, e.matches)
}

// stringContent returns the text of a string of a document, and whether it is a document that the
// view reads as one. depth counts the documents around the string.
func stringContent(encoded []byte, depth int) (content []byte, nested bool) {
	content = encoded
	if bytes.IndexByte(encoded, '\\') >= 0 {
		content = appendDecoded(make([]byte, 0, len(encoded)), encoded)
	}
	return content, depth < maxNestedDocuments && isDocument(content)
}

// isDocument reports whether a text is JSON as a whole: an object or an array, or several of them one
// after another, as in JSON Lines.
func isDocument(text []byte) bool {
	position := skipJSONSpace(text, 0)
	if position == len(text) {
		return false
	}
	for position < len(text) {
		if text[position] != '{' && text[position] != '[' {
			return false
		}
		end, ok := jsonValueEnd(text, position, 0)
		if !ok {
			return false
		}
		position = skipJSONSpace(text, end)
	}
	return true
}

// jsonValueEnd returns the position after the value at position. It fails for a value that is not
// valid JSON or holds more than maxJSONNesting objects and arrays in one another.
func jsonValueEnd(source []byte, position, depth int) (int, bool) {
	if position >= len(source) || depth > maxJSONNesting {
		return position, false
	}
	opening := source[position]
	switch opening {
	case '"':
		end, _, err := jsonStringEnd(source, position)
		return end, err == nil
	case '{', '[':
	default:
		end := jsonScalarEnd(source, position)
		return end, validJSONPrimitive(source[position:end])
	}
	closing := byte('}')
	if opening == '[' {
		closing = ']'
	}
	position = skipJSONSpace(source, position+1)
	if position < len(source) && source[position] == closing {
		return position + 1, true
	}
	for {
		if opening == '{' {
			end, _, err := jsonStringEnd(source, position)
			if err != nil {
				return position, false
			}
			if position = skipJSONSpace(source, end); position >= len(source) || source[position] != ':' {
				return position, false
			}
			position = skipJSONSpace(source, position+1)
		}
		end, ok := jsonValueEnd(source, position, depth+1)
		if !ok {
			return end, false
		}
		if position = skipJSONSpace(source, end); position >= len(source) {
			return position, false
		}
		switch source[position] {
		case closing:
			return position + 1, true
		case ',':
			position = skipJSONSpace(source, position+1)
		default:
			return position, false
		}
	}
}

// jsonStrings gives the start and the end of each string of a valid document, its quotes included.
func jsonStrings(source []byte) iter.Seq2[int, int] {
	return func(yield func(int, int) bool) {
		for position := 0; position < len(source); {
			next := bytes.IndexByte(source[position:], '"')
			if next < 0 {
				return
			}
			start := position + next
			end, _, _ := jsonStringEnd(source, start)
			if !yield(start, end) {
				return
			}
			position = end
		}
	}
}

// jsonPunctuation reports whether a byte outside a string belongs to no value.
func jsonPunctuation(value byte) bool {
	switch value {
	case '{', '}', '[', ']', ':', ',', ' ', '\t', '\r', '\n':
		return true
	}
	return false
}

// jsonScalarEnd returns the position after the number, true, false or null at position.
func jsonScalarEnd(source []byte, position int) int {
	for position < len(source) && source[position] != '"' && !jsonPunctuation(source[position]) {
		position++
	}
	return position
}

// appendDecoded appends the text that the inside of a valid JSON string stands for, as encoding/json
// reads it.
func appendDecoded(out, encoded []byte) []byte {
	for {
		escape := bytes.IndexByte(encoded, '\\')
		if escape < 0 {
			return append(out, encoded...)
		}
		out = append(out, encoded[:escape]...)
		letter := encoded[escape+1]
		encoded = encoded[escape+2:]
		if letter != 'u' {
			if index := bytes.IndexByte([]byte("bfnrt"), letter); index >= 0 {
				letter = "\b\f\n\r\t"[index]
			}
			out = append(out, letter)
			continue
		}
		character := hexNumber(encoded[:4])
		encoded = encoded[4:]
		if utf16.IsSurrogate(character) {
			// Two escapes make one character, and half of a pair stands for none.
			pair := rune(unicode.ReplacementChar)
			if bytes.HasPrefix(encoded, []byte(`\u`)) {
				pair = utf16.DecodeRune(character, hexNumber(encoded[2:6]))
			}
			if pair != unicode.ReplacementChar {
				encoded = encoded[6:]
			}
			character = pair
		}
		out = utf8.AppendRune(out, character)
	}
}

// hexNumber reads hexadecimal digits.
func hexNumber(digits []byte) rune {
	number := rune(0)
	for _, digit := range digits {
		number <<= 4
		if isASCIIDigit(digit) {
			number |= rune(digit - '0')
		} else {
			number |= rune(lowerASCII(digit)-'a') + 10
		}
	}
	return number
}
