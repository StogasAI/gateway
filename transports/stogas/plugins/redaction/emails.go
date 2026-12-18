package redaction

import (
	"bytes"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/publicsuffix"
)

const (
	maxEmailName   = 64
	maxEmailDomain = 253
)

// scanEmails finds addresses by their sign. What touches an address often belongs to the text around
// it: the quotes of source code, the cells of a table, the name of a file, a footnote's number, or in
// Chinese and Japanese the words beside it.
func scanEmails(text []byte, found *matchList) {
	// An address starts after the one before it ends.
	from := 0
	for at := 0; at < len(text); at++ {
		sign := emailSign(text, at)
		if sign == 0 {
			continue
		}
		if found.growing && emailDomainEnd(text, at+sign) == len(text) {
			// The domain can go on.
			found.mayStart(emailStart(text, from, at))
		}
		end := emailEnd(text, at+sign)
		if end == 0 {
			continue
		}
		start := emailStart(text, from, at)
		if start == at || notMailbox(text[start:at]) {
			continue
		}
		found.add(start, end, EntityEmail, 80)
		from = end
	}
	if found.growing {
		// The text can end in the part of an address before its sign.
		start := len(text)
		for start > from && len(text)-start < maxEmailName+len("%40") {
			character, width := utf8.DecodeLastRune(text[:start])
			if !isEmailCharacter(character, true) {
				break
			}
			start -= width
		}
		found.mayStart(start)
	}
}

// emailDomainEnd returns where the characters that a domain can have end, after start.
func emailDomainEnd(text []byte, start int) int {
	end := start
	for end < len(text) && end-start <= maxEmailDomain {
		character, width := utf8.DecodeRune(text[end:])
		if !isEmailCharacter(character, false) {
			break
		}
		end += width
	}
	return end
}

// notMailbox reports whether the part of an address before its sign names no mailbox: the service of a
// repository, as in git@host.io:team/app.git, or a class of Kotlin, as in this@MainActivity.finish().
func notMailbox(name []byte) bool {
	return string(name) == "git" || string(name) == "this" || string(name) == "super"
}

// emailSign returns the length of the at sign at position, or 0. A web address and a form write it as
// %40, and Japanese text can hold the full-width one.
func emailSign(text []byte, position int) int {
	switch text[position] {
	case '@':
		return 1
	case '%':
		if position+2 < len(text) && text[position+1] == '4' && text[position+2] == '0' {
			return 3
		}
	case 0xef:
		if bytes.HasPrefix(text[position:], []byte("＠")) {
			return 3
		}
	}
	return 0
}

// emailStart returns where the part of an address before its sign at at starts, which is at when there
// is none.
func emailStart(text []byte, from, at int) int {
	start, whole := at, true
	// latin is set once the letter next to the sign is one.
	latin, letters := false, false
	for next := at; next > from; {
		character, width := utf8.DecodeLastRune(text[:next])
		if !isEmailCharacter(character, true) {
			break
		}
		if unicode.IsLetter(character) {
			if !letters {
				latin, letters = isLatin(character), true
			} else if latin && !isLatin(character) {
				// Text of another script ends before the address.
				break
			}
		}
		if at-next+width > maxEmailName {
			whole = false
			break
		}
		next -= width
		if !unicode.IsMark(character) {
			// A mark belongs to the letter before it.
			start = next
		}
	}
	if escape := escapeEnd(text, start); escape > start && whole {
		start = escape
	}
	first := start
	for position := start; position < at; position++ {
		switch character := text[position]; character {
		case '/', '|', '?', '`', '{', '}', '*', '^', '~', '!', '$':
			// Mailboxes can have these, and do not.
			first = position + 1
		case '#':
			// Microsoft names a guest user ana_contoso.com#EXT#@tenant.onmicrosoft.com.
			if hasPrefixFoldASCII(text[position:at], "#EXT#") {
				position += len("#EXT")
				continue
			}
			first = position + 1
		case '&':
			// Between the fields of a form, and in sales&marketing@contoso.com.
			if bytes.IndexByte(text[start:at], '=') >= 0 {
				first = position + 1
			}
		case '=':
			// After the name of a value. A bounce address, such as news-ana=contoso.com@mail.io, has
			// another address before its own sign.
			if !publicDomain(text[position+1 : at]) {
				first = position + 1
			}
		case '%':
			if hexDigits(text[position+1:at], 2) {
				if !emailEscape(text[position+1 : position+3]) {
					first = position + 3
				}
				position += 2
			}
		}
	}
	if !whole && first == start {
		return at
	}
	for first < at && text[first] < utf8.RuneSelf && !isASCIIAlphanumeric(text[first]) {
		first++
	}
	return first
}

// emailEscape reports whether the two digits of a web address's escape stand for a character that an
// address holds, such as %2B for the plus sign.
func emailEscape(digits []byte) bool {
	for _, escape := range []string{"2b", "2d", "2e", "5f", "27"} {
		if equalFoldASCII(digits, escape) {
			return true
		}
	}
	return false
}

// emailEnd returns where the domain that starts at start ends, or 0 when there is none. A domain ends
// with the characters that it can have, unless those make no domain: then at the last top-level domain
// that something else follows, as in contoso.com_2024.csv and contoso.com1.
func emailEnd(text []byte, start int) int {
	end := emailDomainEnd(text, start)
	goesOn := end-start > maxEmailDomain || end < len(text) && text[end] == '_'
	for end > start && (text[end-1] == '.' || text[end-1] == '-') {
		end--
	}
	last, cut, before := start, 0, 0
	for {
		dot := bytes.IndexByte(text[last:end], '.')
		if dot < 0 {
			break
		}
		last += dot + 1
		before = cut
		top := topLevelEnd(text, last, end)
		if top == 0 {
			continue
		}
		if top < end && text[top] >= utf8.RuneSelf {
			// No label starts with a top-level domain and goes on in another script.
			return publicEnd(text, start, top)
		}
		cut = top
	}
	if goesOn || !emailDomainValid(text[start:end]) {
		return publicEnd(text, start, cut)
	}
	switch own := topLevelEnd(text, last, end); {
	case own > 0:
		// The whole label, or com in contoso.comPhone.
		end = own
	case before == last-1 && (isASCIIUpper(text[last]) && !isASCIIUpper(text[last-2]) || nameEndings[strings.ToLower(string(text[last:end]))]):
		// The next sentence starts without a space, as in contoso.com.Please, or the address names a file.
		end = before
	default:
		end = latinEnd(text, last, end)
	}
	return publicEnd(text, start, end)
}

// latinEnd returns where another script starts in a label that starts with Latin letters, or end.
func latinEnd(text []byte, label, end int) int {
	for position := label; position < end; {
		character, width := utf8.DecodeRune(text[position:])
		if unicode.IsLetter(character) && !isLatin(character) {
			if position == label {
				return end
			}
			return position
		}
		position += width
	}
	return end
}

// publicEnd returns end when text[start:end] is a domain that can belong to someone, and 0 otherwise.
func publicEnd(text []byte, start, end int) int {
	if end <= start || !emailDomainValid(text[start:end]) || reservedEmailDomain(text[start:end]) || notDomain(text[start:end]) {
		return 0
	}
	return end
}

// nameEndings are the last parts of names that have an at sign and are no addresses: files such as
// icon@2x.png, and the units of systemd, such as getty@tty1.service. None is a top-level domain.
var nameEndings = wordSet(`avif bmp css csv cts doc docx gif gz htm html ico java jpeg jpg js json jsx kt lock log map mjs mts pdf php plist png rb
	scss svelte svg tar tgz toml ts tsx txt vue wasm webp xls xlsx xml yaml yml device mount path scope service slice socket swap target timer`)

// notDomain reports whether what follows an at sign is the end of another name: of a file, a unit, a
// property of OData such as manager@odata.bind, or an algorithm of SSH such as aes256-gcm@openssh.com.
func notDomain(domain []byte) bool {
	for _, name := range []string{"openssh.com", "libssh.org"} {
		if equalFoldASCII(domain, name) {
			return true
		}
	}
	return hasPrefixFoldASCII(domain, "odata.") && !equalFoldASCII(domain, "odata.org") ||
		nameEndings[strings.ToLower(string(domain[bytes.LastIndexByte(domain, '.')+1:]))]
}

// topLevelEnd returns where the top-level domain ends that the label at label starts with, or 0 when
// it starts with none. A capital after a small letter starts another word.
func topLevelEnd(text []byte, label, end int) int {
	position := label
	for position < end && isASCIILetter(text[position]) && !(position > label && isASCIIUpper(text[position]) && !isASCIIUpper(text[position-1])) {
		position++
	}
	if !topLevelDomain(text[label:position]) {
		return 0
	}
	return position
}

// topLevelDomain reports whether a label is a top-level domain of the root zone.
func topLevelDomain(label []byte) bool {
	const longest = 18
	if len(label) < 2 || len(label) > longest {
		return false
	}
	// Some country domains are in the list only with any label before them.
	_, known := publicsuffix.PublicSuffix("-." + strings.ToLower(string(label)))
	return known
}

// publicDomain reports whether text is a domain under a top-level domain of the root zone.
func publicDomain(text []byte) bool {
	dot := bytes.LastIndexByte(text, '.')
	return dot > 0 && emailDomainValid(text) && topLevelDomain(text[dot+1:])
}

func isLatin(letter rune) bool {
	return letter < utf8.RuneSelf || unicode.Is(unicode.Latin, letter)
}

func isEmailLocalByte(value byte) bool {
	if isASCIIAlphanumeric(value) {
		return true
	}
	switch value {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '/', '=', '?', '^', '_', '`', '{', '|', '}', '~', '.':
		return true
	default:
		return false
	}
}

func isEmailDomainByte(value byte) bool {
	return isASCIIAlphanumeric(value) || value == '-' || value == '.'
}

func isEmailCharacter(character rune, local bool) bool {
	if character < utf8.RuneSelf {
		if local {
			return isEmailLocalByte(byte(character))
		}
		return isEmailDomainByte(byte(character))
	}
	return unicode.IsLetter(character) || unicode.IsDigit(character) || unicode.IsMark(character)
}

// emailDomainValid reports whether a domain has labels of a valid length and form, the last of letters.
func emailDomainValid(domain []byte) bool {
	labelStart := 0
	for index, character := range domain {
		if character != '.' {
			continue
		}
		if index == labelStart || index-labelStart > 63 || domain[labelStart] == '-' || domain[index-1] == '-' {
			return false
		}
		labelStart = index + 1
	}
	top := domain[labelStart:]
	if labelStart == 0 || len(top) < 2 || len(top) > 63 || top[0] == '-' || top[len(top)-1] == '-' {
		return false
	}
	if hasPrefixFoldASCII(top, "xn--") {
		return true
	}
	for _, character := range string(top) {
		if !unicode.IsLetter(character) && !unicode.IsMark(character) {
			return false
		}
	}
	return true
}

func reservedEmailDomain(domain []byte) bool {
	for _, reserved := range []string{"example.com", "example.net", "example.org", "example.edu", "example.invalid", "localhost"} {
		if equalFoldASCII(domain, reserved) {
			return true
		}
	}
	for _, suffix := range []string{".example.com", ".example.net", ".example.org", ".example.edu", ".example", ".invalid", ".localhost", ".test"} {
		if len(domain) >= len(suffix) && equalFoldASCII(domain[len(domain)-len(suffix):], suffix) {
			return true
		}
	}
	return false
}
