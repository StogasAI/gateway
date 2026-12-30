package redaction

import "bytes"

// scanMACAddresses finds the hardware addresses of network devices as IEEE 802 writes them: six groups of
// two hexadecimal digits that one colon or one hyphen separates, as in 00:1A:2B:3C:4D:5E and
// 00-1a-2b-3c-4d-5e, or three groups of four that dots separate, as in 001a.2b3c.4d5e. A longer run of such
// groups, such as an IPv6 address or a fingerprint, holds none. The digits must hold a letter, because twelve
// decimal digits in these groups are more often a time, a date or a serial number, and only about 1 address
// in 280 has none. The broadcast address FF:FF:FF:FF:FF:FF names no device.
func scanMACAddresses(text []byte, found *matchList) {
	const shortest = len("0000.0000.0000")
	for start := 0; start+shortest <= len(text); start++ {
		if !macBytes[text[start+shortest-1]] {
			// No address holds that character, so none starts in the shortest length before it.
			start += shortest - 1
			continue
		}
		// The first separator follows the first group.
		if separator := text[start+2]; separator != ':' && separator != '-' && text[start+4] != '.' ||
			!isJSONHex(text[start]) || start > 0 && !macRunStarts(text, start) {
			continue
		}
		end := macAddressEnd(text, start)
		if end < 0 {
			continue
		}
		letter, broadcast := false, true
		for _, character := range text[start:end] {
			if isJSONHex(character) {
				letter = letter || !isASCIIDigit(character)
				broadcast = broadcast && character|0x20 == 'f'
			}
		}
		if !letter || broadcast {
			continue
		}
		found.add(start, end, EntityMACAddress, 84)
		start = end - 1
	}
	if found.growing {
		// The groups of an address and what can still make their run longer are one run of visible characters.
		found.mayStart(lastWordStart(text))
	}
}

// macBytes are the characters of an address.
var macBytes = byteSet(func(character byte) bool {
	return isJSONHex(character) || character == ':' || character == '-' || character == '.'
})

// macRunStarts reports whether the groups of an address can start at start: no letter, digit or
// underscore stands right before it, and a separator there follows a word with a letter that is no
// hexadecimal digit, as in hwaddr:00:1a:2b:3c:4d:5e, and no group of a longer run.
func macRunStarts(text []byte, start int) bool {
	before := text[start-1]
	if isIdentifierByte(before) {
		return false
	}
	if before != ':' && before != '-' && before != '.' {
		return true
	}
	word := start - 1
	for word > 0 && isIdentifierByte(text[word-1]) {
		word--
	}
	return bytes.ContainsFunc(text[word:start-1], func(character rune) bool { return !isJSONHex(byte(character)) })
}

// macAddressEnd returns where the address that starts at start ends, or -1 when none does. The caller has
// checked that the text holds the shortest address from start.
func macAddressEnd(text []byte, start int) int {
	end := -1
	if separator := text[start+2]; separator == ':' || separator == '-' {
		end = macGroupsEnd(text, start, 2, 6, separator)
	} else if text[start+4] == '.' {
		end = macGroupsEnd(text, start, 4, 3, '.')
	}
	if end < 0 || end < len(text) && isIdentifierByte(text[end]) {
		return -1
	}
	// A separator after the last group continues the run, as in 00:1a:2b:3c:4d:5e:6f, unless it ends a
	// sentence or a key. A placeholder there stands for what continued it before.
	if end+1 < len(text) && (text[end] == ':' || text[end] == '-' || text[end] == '.') && (isIdentifierByte(text[end+1]) || text[end+1] == '<') {
		return -1
	}
	return end
}

// macGroupsEnd returns where count groups of size hexadecimal digits that separator joins end, or -1.
func macGroupsEnd(text []byte, start, size, count int, separator byte) int {
	position := start
	for group := range count {
		if group > 0 {
			if position >= len(text) || text[position] != separator {
				return -1
			}
			position++
		}
		if !hexDigits(text[position:], size) {
			return -1
		}
		position += size
	}
	return position
}
