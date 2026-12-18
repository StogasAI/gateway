package redaction

import (
	"bytes"
	"html"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/maximhq/bifrost/transports/stogas/plugins/classification"
)

// A term matches each text that a reader takes for it, however the text writes it. So terms and texts are
// compared in one form, in which
//
//   - a letter and its accent are one character (NFC), and no letter has a case where the term ignores it,
//   - letters in another style, such as full width, bold or a ligature, are plain letters (NFKC),
//   - characters without a width, such as a soft hyphen, are left out,
//   - any white space, such as a line break and the indent after it, is one space, and
//   - the escapes of JSON, source code, web addresses and HTML are the characters that they stand for.
//
// Look-alike letters of two alphabets stay different, as in the Unicode standard.
type termText struct {
	// text is the source itself while each of its bytes stays. Its ASCII letters keep their case and any
	// single character of white space its own byte: termBytes and exactBytes give their form.
	source, text []byte
	// places say where text stands for another part of the source than the bytes before it do.
	places []textPlace
	// settled is how much of text stays as it is when more source follows.
	settled int
	// work is what reading the source took.
	work uint64
}

// textPlace says that text[at:] stands for a part of the source. Up to the next place each byte stands for
// one byte, or with whole all of them together stand for the source up to there.
type textPlace struct {
	at int32
	// source is where that part starts, or with whole its complement.
	source int32
}

func (p textPlace) whole() bool { return p.source < 0 }

func (p textPlace) start() int { return int(max(p.source, ^p.source)) }

const (
	// maxAccentBytes bounds the accents of one letter. The stream-safe format of Unicode allows 30 of them.
	maxAccentBytes = 128
	// An escape has a backslash for each time that it was escaped again, and takes most bytes as the four
	// of a character: \\\\xf0\\\\x9f\\\\x98\\\\x80.
	maxEscapeSlashes = 4
	maxEscapeBytes   = utf8.UTFMax * (maxEscapeSlashes + len("xf0"))
	// maxReferenceBytes is the longest reference of HTML that stands for a letter, such as &ccedil; and
	// &#x1F600;.
	maxReferenceBytes = 10
	// maxQueryBytes is how far before a plus sign the query of a web address can start.
	maxQueryBytes = 256
	// The work of looking for an escape, of a character whose form differs from it, of an accent that joins its
	// letter, of decoding a reference of HTML, and of an accent that Unicode's package composes or a rare
	// character whose form it finds, at about 4 ns a unit. An accent that joins its letter takes about 100 ns,
	// the html package allocates for a reference, and Unicode's package takes about 175 ns for an accent.
	escapeWork    = 8
	changeWork    = 8
	joinWork      = 16
	referenceWork = 40
	composeWork   = 50
)

// The kinds of bytes of a source.
const (
	// plainByte is a character that stands for itself wherever it is.
	plainByte = iota
	blankByte
	// escapeByte can start an escape.
	escapeByte
	// longByte is a part of a character of several bytes.
	longByte
)

// termBytes holds the form of each ASCII character where letters have no case, and exactBytes that where
// they keep it.
var termByteKinds, termBytes, exactBytes = func() (kinds, folded, exact [256]byte) {
	for index := range kinds {
		value := byte(index)
		exact[value] = value
		switch {
		case value == ' ' || value >= '\t' && value <= '\r':
			kinds[value], exact[value] = blankByte, ' '
		case value >= utf8.RuneSelf:
			kinds[value] = longByte
		case strings.IndexByte(`\%&+`, value) >= 0:
			kinds[value] = escapeByte
		}
		folded[value] = lowerASCII(exact[value])
	}
	return kinds, folded, exact
}()

// termForm is the form of one character. A character without a width has an empty one.
type termForm struct {
	text string
	// joins marks an accent, or another character that can become one with the character before it.
	joins bool
}

// termForms gives the forms of characters, where letters have no case or where they keep it.
type termForms struct {
	fold bool
	// bytes holds the forms of the ASCII characters.
	bytes *[256]byte
	// index finds the forms of the characters below firstRareCharacter in a table, which only texts have.
	index []uint16
	table []termForm
}

// firstRareCharacter is where the rare ideographs start.
const firstRareCharacter = 0x20000

var foldedForms, exactForms = &termForms{fold: true, bytes: &termBytes}, &termForms{bytes: &exactBytes}

// textForms are foldedForms with a table, which makes a long text ten times as fast to read. The table
// takes 5 ms to build.
var textForms = sync.OnceValue(func() *termForms {
	f := &termForms{fold: true, bytes: &termBytes, index: make([]uint16, firstRareCharacter), table: make([]termForm, 1, 6000)}
	for character := range rune(firstRareCharacter) {
		if form, changes := formOf(character, true); changes {
			f.index[character] = uint16(len(f.table))
			f.table = append(f.table, form)
		}
	}
	return f
})

// of returns the form of a character, and false when the character stays as it is.
func (f *termForms) of(character rune) (form termForm, changes bool) {
	if int(character) < len(f.index) {
		index := f.index[character]
		return f.table[index], index > 0
	}
	return formOf(character, f.fold)
}

// ofTerm returns the bytes of a term that a text in the same form is compared with.
func (f *termForms) ofTerm(term string) []byte {
	read, _ := readTerms([]byte(term), f, nil)
	form := bytes.Clone(read.text)
	for i, b := range form {
		form[i] = f.bytes[b]
	}
	return form
}

func formOf(character rune, fold bool) (form termForm, changes bool) {
	switch {
	case character >= 0x3400 && character < 0xA490, character >= 0xAC00 && character < 0xD7A4:
		// Ideographs and the syllables of Yi and Korean are their own form.
		return termForm{}, false
	case unicode.IsSpace(character):
		return termForm{text: " "}, true
	case classification.DefaultIgnorable(character):
		return termForm{text: ""}, true
	}
	text := string(character)
	form.text = text
	if norm.NFKC.PropertiesString(text).Decomposition() != nil {
		// The plain form of a sign, such as TM for a trademark, is another word.
		normal := norm.NFC
		if unicode.In(character, unicode.L, unicode.M, unicode.Nd) || character >= '！' && character <= '･' {
			normal = norm.NFKC
		}
		form.text = normal.String(text)
	}
	form.text = strings.Map(keyboardSign, form.text)
	if fold {
		form.text = withoutCase(form.text)
	}
	form.joins = !norm.NFC.PropertiesString(form.text).BoundaryBefore()
	return form, form.joins || form.text != text
}

// keyboardSign returns the sign of a keyboard for one that word processors and models write in its place.
func keyboardSign(character rune) rune {
	switch character {
	case '‘', '’', 'ʼ', '´':
		return '\''
	case '“', '”', '„':
		return '"'
	case '‐', '‑', '‒', '–', '−':
		return '-'
	}
	return character
}

// withoutCase returns letters in the form where they have no case.
func withoutCase(text string) string {
	folded := strings.Map(func(letter rune) rune {
		small := unicode.ToLower(unicode.ToUpper(letter))
		if small != letter && unicode.IsMark(letter) {
			// The iota below a Greek letter is a letter of its own only in capitals.
			return letter
		}
		return small
	}, text)
	if folded == "ß" {
		return "ss"
	}
	return folded
}

// start and end return the part of the source that text[start:end] stands for.
func (t *termText) start(position int) int {
	index := t.place(position)
	if index < 0 {
		return position
	}
	place := t.places[index]
	if place.whole() {
		return place.start()
	}
	return place.start() + position - int(place.at)
}

func (t *termText) end(position int) int {
	index := t.place(position - 1)
	switch {
	case index < 0:
		return position
	case !t.places[index].whole():
		return t.places[index].start() + position - int(t.places[index].at)
	case index+1 < len(t.places):
		return t.places[index+1].start()
	}
	return len(t.source)
}

// place returns the index of the place that holds position, or -1 when text is the source. Reading asks for
// the last place.
func (t *termText) place(position int) int {
	if last := len(t.places) - 1; last < 0 || int(t.places[last].at) <= position {
		return last
	}
	low, high := 0, len(t.places)
	for low < high {
		middle := int(uint(low+high) / 2)
		if int(t.places[middle].at) <= position {
			low = middle + 1
		} else {
			high = middle
		}
	}
	return low - 1
}

// termReader writes the form of a text in which terms are compared.
type termReader struct {
	termText
	forms *termForms
	// reserve admits memory, and err is its refusal.
	reserve func(int) error
	err     error
	// letter is where the last character of text starts, joined says that an accent follows it there, and
	// blank that the character is white space.
	letter        int
	joined, blank bool
	// open is how much of text an escape at the end of the source leaves settled, or -1.
	open int
	// letters is the memory in which compose works, and iter composes what composedLetter does not.
	letters []byte
	iter    *norm.Iter
	query   webQuery
}

// webQuery follows the query of a web address, such as /search?q=project, in which a plus sign stands for a
// space, through the source up to read: ended is where the last space or quote ends any query, asked is the
// last question mark, and valued the last question mark that an equals sign followed.
type webQuery struct{ read, ended, asked, valued int }

// readTerms returns the form of source. reserve admits memory.
func readTerms(source []byte, forms *termForms, reserve func(int) error) (termText, error) {
	r := termReader{termText: termText{source: source, work: uint64(len(source))}, forms: forms, reserve: reserve, open: -1, query: webQuery{ended: -1, asked: -1, valued: -1}}
	for position := 0; position < len(source) && r.err == nil; {
		if end, letter, blank := r.same(position); end > position {
			r.keep(position, end, letter)
			position, r.blank = end, blank
			continue
		}
		character, end, escaped := r.read(position)
		r.add(character, position, end, escaped)
		position = end
	}
	r.settled = r.stays()
	if r.open >= 0 {
		r.settled = r.open
	}
	r.compose()
	return r.termText, r.err
}

// same returns the end of the characters from position on that stay as they are, where the last of them
// starts and whether it is white space.
func (r *termReader) same(position int) (end, letter int, blank bool) {
	source := r.source
	end, blank = position, r.blank
	for end < len(source) {
		width := 1
		switch termByteKinds[source[end]] {
		case plainByte:
			blank = false
		case blankByte:
			if blank {
				return end, letter, blank
			}
			blank = true
		case longByte:
			var character rune
			character, width = utf8.DecodeRune(source[end:])
			if r.forms.index == nil {
				r.work += composeWork
			}
			if _, changes := r.forms.of(character); changes {
				return end, letter, blank
			}
			blank = false
		default:
			return end, letter, blank
		}
		letter = end
		end += width
	}
	return end, letter, blank
}

// stays returns how much of text stays as it is when more source follows. An accent can still join the last
// character, unless that is white space.
func (r *termReader) stays() int {
	if r.blank {
		return len(r.text)
	}
	return r.letter
}

// read returns the character at a position of the source, where it ends and whether it is an escape.
func (r *termReader) read(position int) (character rune, end int, escaped bool) {
	rest := r.source[position:]
	character, width := utf8.DecodeRune(rest)
	switch character {
	case '\\', '%', '&':
		if len(rest) < maxEscapeBytes && r.open < 0 {
			// More source can make this another escape.
			r.open = r.stays()
		}
		r.work += escapeWork
		if character == '&' && referenceEnd(rest) > 0 {
			r.work += referenceWork
		}
		if escape, length := escapedCharacter(rest); length > 0 {
			return escape, position + length, true
		}
	case '+':
		r.work += escapeWork
		if r.inQuery(position) {
			return ' ', position + 1, true
		}
	}
	return character, position + width, false
}

// add writes the form of the character that source[start:end] stands for.
func (r *termReader) add(character rune, start, end int, escaped bool) {
	form, changes := r.forms.of(character)
	if !changes {
		if !escaped {
			r.keep(start, end, start)
			r.blank = false
			return
		}
		form.text = string(character)
	}
	r.work += changeWork
	blank := form.text == " "
	switch {
	case form.text == "", blank && r.blank:
		r.copy()
		return
	case form.joins && len(r.text) > 0 && !r.blank && len(r.text)-r.letter < maxAccentBytes:
		r.join(form.text)
		return
	}
	r.compose()
	r.copy()
	if !escaped && len(form.text) == end-start && utf8.RuneCountInString(form.text) == 1 {
		r.follow(start)
	} else {
		r.move(^start)
	}
	r.letter, r.blank = len(r.text), blank
	r.write(form.text)
}

// keep writes source[start:end] as it is. letter is where its last character starts.
func (r *termReader) keep(start, end, letter int) {
	r.compose()
	if r.places == nil {
		r.text = r.source[:end:end]
	} else {
		r.follow(start)
		r.room(end - start)
		r.text = append(r.text, r.source[start:end]...)
	}
	r.letter = len(r.text) - (end - letter)
}

// join adds an accent to the last character.
func (r *termReader) join(accent string) {
	if !r.joined {
		r.copy()
		source, length := r.start(r.letter), len(r.text)
		r.text = r.text[:r.letter]
		r.move(^source)
		r.text = r.text[:length]
		r.joined = true
	}
	r.work += joinWork
	r.write(accent)
}

// compose makes one character of a letter and the accents that joined it.
func (r *termReader) compose() {
	if !r.joined {
		return
	}
	r.joined = false
	joined := r.text[r.letter:]
	var character rune
	ok := false
	if r.forms.index != nil {
		// A text, which has the table of forms, also composes letters from a table.
		character, ok = composedLetter(joined)
	}
	if ok {
		r.letters = utf8.AppendRune(r.letters[:0], character)
	} else {
		r.work += composeWork * uint64(utf8.RuneCount(joined)-1)
		if r.iter == nil {
			r.iter = new(norm.Iter)
		}
		r.letters = r.letters[:0]
		for r.iter.Init(norm.NFC, joined); !r.iter.Done(); {
			r.letters = append(r.letters, r.iter.Next()...)
		}
		if r.forms.fold && bytes.HasPrefix(r.letters, []byte("i\u0307")) {
			// Software that does not know Turkish writes the small letter of İ with a second dot.
			r.letters = append(r.letters[:1], r.letters[len("i\u0307"):]...)
		}
	}
	r.text = r.text[:r.letter]
	for rest := r.letters; len(rest) > 0; {
		character, width := utf8.DecodeRune(rest)
		if form, changes := r.forms.of(character); changes {
			r.write(form.text)
		} else {
			r.write(string(rest[:width]))
		}
		rest = rest[width:]
	}
}

// composedLetter returns the character that a letter and the accents after it make, as Unicode composes
// them, and false when a table does not hold each step, which Unicode's package then composes in about
// 175 ns an accent instead of 10. Each step gives a character that is canonically equivalent to the letter
// and the accents so far, so the steps give what Unicode gives in any order of the accents. A syllable of
// Korean follows from its letters.
func composedLetter(text []byte) (rune, bool) {
	const (
		firstLead, firstVowel, firstTail, firstSyllable = 0x1100, 0x1161, 0x11A7, 0xAC00
		leads, vowels, tails                            = 19, 21, 28
	)
	letter, width := utf8.DecodeRune(text)
	if width == len(text) {
		return 0, false
	}
	for rest := text[width:]; len(rest) > 0; {
		accent, size := utf8.DecodeRune(rest)
		rest = rest[size:]
		lead, vowel, syllable, tail := letter-firstLead, accent-firstVowel, letter-firstSyllable, accent-firstTail
		switch {
		case lead >= 0 && lead < leads && vowel >= 0 && vowel < vowels:
			letter = firstSyllable + (lead*vowels+vowel)*tails
		case syllable >= 0 && syllable < leads*vowels*tails && syllable%tails == 0 && tail > 0 && tail < tails:
			letter += tail
		default:
			composed, ok := composedLetters()[[2]rune{letter, accent}]
			if !ok {
				return 0, false
			}
			letter = composed
		}
	}
	return letter, true
}

// composedLetters holds the characters below firstRareCharacter that Unicode composes of a letter and one
// accent, by the letter and the accent. The letter can have accents of its own: ề is ê and a grave accent,
// and ệ is both ê and a dot below and ẹ and a circumflex.
var composedLetters = sync.OnceValue(func() map[[2]rune]rune {
	composed := map[[2]rune]rune{}
	var encoded [utf8.UTFMax]byte
	for character := range rune(firstRareCharacter) {
		decomposed := []rune(string(norm.NFD.Properties(encoded[:utf8.EncodeRune(encoded[:], character)]).Decomposition()))
		for accent := 1; accent < len(decomposed); accent++ {
			letter := []rune(norm.NFC.String(string(slices.Delete(slices.Clone(decomposed), accent, accent+1))))
			if len(letter) == 1 && norm.NFC.String(string([]rune{letter[0], decomposed[accent]})) == string(character) {
				composed[[2]rune{letter[0], decomposed[accent]}] = character
			}
		}
	}
	return composed
})

// copy gives text its own memory before it first differs from the source.
func (r *termReader) copy() {
	if r.places == nil && r.err == nil && r.admit(len(r.source)) {
		r.text = append(make([]byte, 0, len(r.source)), r.text...)
		r.places = make([]textPlace, 1, minRoom)
	}
}

// follow adds a place when text does not stand for the source right before start.
func (r *termReader) follow(start int) {
	if r.places == nil {
		return
	}
	if last := r.places[len(r.places)-1]; last.whole() || last.start()+len(r.text)-int(last.at) != start {
		r.move(start)
	}
}

// move adds a place at the end of text, for a start in the source or the complement of one.
func (r *termReader) move(source int) {
	if r.places == nil {
		return
	}
	place := textPlace{at: int32(len(r.text)), source: int32(source)}
	if last := len(r.places) - 1; r.places[last].at == place.at {
		r.places[last] = place
		return
	}
	if len(r.places) == cap(r.places) {
		if r.places, r.err = withRoom(r.places, 1, r.reserve); r.err != nil {
			return
		}
	}
	r.places = append(r.places, place)
}

func (r *termReader) write(form string) {
	r.room(len(form))
	r.text = append(r.text, form...)
}

// room admits the memory of more text, which can be longer than the source.
func (r *termReader) room(bytes int) {
	if r.err == nil && r.places != nil && len(r.text)+bytes > cap(r.text) {
		r.text, r.err = withRoom(r.text, bytes, r.reserve)
	}
}

func (r *termReader) admit(bytes int) bool {
	if r.reserve != nil {
		r.err = r.reserve(bytes)
	}
	return r.err == nil
}

// escapedCharacter returns the character that an escape at the start of text stands for and the length of the
// escape, which is 0 when there is none: \u00fc and \xfc of JSON and source code, %C3%BC of a web address, and
// &uuml; and &#252; of HTML. It leaves an escape such as \n, because C:\new reads the same.
func escapedCharacter(text []byte) (character rune, length int) {
	switch text[0] {
	case '&':
		end := referenceEnd(text)
		if end == 0 {
			return 0, 0
		}
		decoded := html.UnescapeString(string(text[:end]))
		if character, length = utf8.DecodeRuneInString(decoded); length == len(decoded) {
			return character, end
		}
		return 0, 0
	case '%':
		return encodedCharacter(text, 1)
	}
	slashes := 1
	for slashes < min(len(text), maxEscapeSlashes) && text[slashes] == '\\' {
		slashes++
	}
	if slashes == len(text) {
		return 0, 0
	}
	switch prefix := slashes + 1; text[slashes] {
	case 'u':
		if !hexDigits(text[prefix:], 4) {
			return 0, 0
		}
		length = prefix + 4
		character = hexNumber(text[prefix:length])
		if !utf16.IsSurrogate(character) {
			return character, length
		}
		if next := text[length:]; bytes.HasPrefix(next, text[:prefix]) && hexDigits(next[prefix:], 4) {
			if character = utf16.DecodeRune(character, hexNumber(next[prefix:length])); character != utf8.RuneError {
				return character, 2 * length
			}
		}
	case 'x':
		if character, length = encodedCharacter(text, prefix); length == 0 && hexDigits(text[prefix:], 2) {
			// Python writes a character up to U+00FF so.
			return hexNumber(text[prefix : prefix+2]), prefix + 2
		}
		return character, length
	}
	return 0, 0
}

// referenceEnd returns where a reference of HTML at the start of text can end, or 0 when there is none.
func referenceEnd(text []byte) int {
	if end := bytes.IndexByte(text[:min(len(text), maxReferenceBytes)], ';') + 1; end >= len("&lt;") {
		return end
	}
	return 0
}

// encodedCharacter reads the bytes of one character, each as two hexadecimal digits after the first bytes of text.
func encodedCharacter(text []byte, prefix int) (character rune, length int) {
	var encoded [utf8.UTFMax]byte
	count, size := 0, prefix+2
	for rest := text; count < len(encoded) && bytes.HasPrefix(rest, text[:prefix]) && hexDigits(rest[prefix:], 2); rest = rest[size:] {
		encoded[count] = byte(hexNumber(rest[prefix:size]))
		count++
	}
	character, width := utf8.DecodeRune(encoded[:count])
	if character == utf8.RuneError {
		return 0, 0
	}
	return character, width * size
}

// inQuery reports whether a plus sign at position is in the query of a web address, which starts at most
// maxQueryBytes before it. It reads each byte of the source once.
func (r *termReader) inQuery(position int) bool {
	q := &r.query
	if from := position - maxQueryBytes; from > q.read {
		// No query starts before from.
		*q = webQuery{read: from, ended: from - 1, asked: -1, valued: -1}
	}
	for index, b := range r.source[q.read:position] {
		switch at := q.read + index; {
		case b == '?':
			q.asked = at
		case b == '=':
			if q.asked > q.ended {
				q.valued = q.asked
			}
		case b <= ' ' || b == '"' || b == '<' || b == '>' || b == '`':
			q.ended = at
		}
	}
	q.read = position
	return q.valued > q.ended && q.valued >= position-maxQueryBytes
}
