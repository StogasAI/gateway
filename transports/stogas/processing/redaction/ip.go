package redaction

import (
	"bytes"
	"net/netip"
	"strings"
	"unicode"
)

const maxIPAddressBytes = 128

func scanIPAddresses(text []byte, found *matchList) {
	first := len(found.all)
	scanIPv4Addresses(text, found)
	scanIPv6Addresses(text, found, found.all[first:])
	if found.growing {
		// An address and its zone are one run of visible characters.
		found.mayStart(lastWordStart(text))
	}
}

func scanIPv4Addresses(text []byte, found *matchList) {
	version := -2 // where the last version ended
	for start := 0; start < len(text); start++ {
		if !isASCIIDigit(text[start]) || !ipv4BoundaryBefore(text, start) {
			continue
		}
		end := start
		for end < len(text) && end-start < maxIPAddressBytes {
			if isASCIIDigit(text[end]) {
				end++
				continue
			}
			if text[end] == '.' {
				end++
				continue
			}
			break
		}
		if end < len(text) && (isASCIIDigit(text[end]) || text[end] == '.') {
			continue
		}
		scannedEnd := end
		for end > start && text[end-1] == '.' {
			end--
		}
		if end-start > 15 || ipv4DotCount(text[start:end]) != 3 || !ipv4BoundaryAfter(text, end, scannedEnd) {
			continue
		}
		address, parseErr := netip.ParseAddr(string(text[start:end]))
		if parseErr != nil || !address.Is4() || address.Zone() != "" {
			continue
		}
		// The second of a range follows the first, as in oldVersion="0.0.0.0-4.5.0.0".
		if start == version+1 || numbersVersion(text, start, end) {
			version = end
			continue
		}
		found.add(start, end, EntityIPAddress, 84)
		start = end - 1
	}
}

// versionLabels are the words right before four numbers that are the version of a program or the number of
// a section, as in Chrome/119.0.0.0, Version=4.0.0.0 and section 4.2.1.6. versionEndings follow one, as in
// 1.2.3.4-rc1.
var (
	versionLabels = wordSet(`version ver v rv release build revision rev tag firmware driver kernel section sections sec clause chapter appendix paragraph oid
		chrome headlesschrome chromium crios edg edga edgios edge opr opera firefox fxios safari samsungbrowser yabrowser vivaldi electron brave whale gsa`)
	versionEndings = wordSet(`alpha beta rc pre preview dev snapshot release final node nightly canary build stable ga sp patch hotfix r p deb el ubuntu bpo`)
)

// numbersVersion reports whether the words beside the four numbers in text[start:end] say that they are no
// address.
func numbersVersion(text []byte, start, end int) bool {
	const longestWord, mostBetween = 24, 4
	if end+1 < len(text) && (text[end] == '-' || text[end] == '+' || text[end] == '~' || text[end] == '_') {
		word := end + 1
		for word < len(text) && word-end <= longestWord && isASCIILetter(text[word]) {
			word++
		}
		if name := strings.ToLower(string(text[end+1 : word])); versionEndings[name] || text[end] == '+' && name != "" {
			return true
		}
	}
	last := start
	for last > 0 && start-last < mostBetween && strings.IndexByte(" .:#-_=\"'`(>/[", text[last-1]) >= 0 {
		last--
	}
	if bytes.HasSuffix(text[:last], []byte("§")) {
		return true
	}
	first := last
	for first > 0 && last-first <= longestWord && isASCIILetter(text[first-1]) {
		first--
	}
	name := strings.ToLower(string(text[first:last]))
	return versionLabels[name] || strings.HasSuffix(name, "version")
}

// scanIPv6Addresses matches IPv6 addresses in each maximal run of IPv6
// characters. ipv4 holds the IPv4 matches in order.
//
// A later pass over the redacted text must find nothing more, so no candidate
// is rejected for a byte that a match replaces. Placeholders split a run that
// is not one address at its IPv4 matches; a zone, which a colon may end, and
// the run after it are matched independently.
func scanIPv6Addresses(text []byte, found *matchList, ipv4 []match) {
	scanner := ipv6Scanner{text: text, found: found, matchEnd: -1}
	next := 0
	for position := 0; position < len(text); {
		if !ipv6CoreByte(text[position]) {
			position++
			continue
		}
		runEnd := position
		for runEnd < len(text) && ipv6CoreByte(text[runEnd]) {
			runEnd++
		}
		// A zone can take an IPv4 address after a hyphen; that run is done.
		for next < len(ipv4) && ipv4[next].end <= position {
			next++
		}
		first := next
		for next < len(ipv4) && ipv4[next].start < runEnd {
			next++
		}
		position = scanner.run(position, runEnd, ipv4[first:next])
	}
}

type ipv6Scanner struct {
	text  []byte
	found *matchList
	// matchEnd is where the last IPv6 match ended. A run that starts there
	// borders its placeholder rather than its zone.
	matchEnd int
}

// run scans text[runStart:runEnd] and returns where scanning resumes. A run
// that holds IPv4 matches but is not one address, as ::ffff:192.0.2.128 is,
// is scanned as the parts between them.
func (s *ipv6Scanner) run(runStart, runEnd int, ipv4 []match) int {
	if len(ipv4) > 0 && runEnd-runStart <= maxIPAddressBytes {
		if start, end, resume, ok := s.candidate(runStart, runEnd, runStart == s.matchEnd, false); ok {
			s.add(start, end)
			return resume
		}
	}
	partStart, afterIPv4 := runStart, false
	for _, address := range ipv4 {
		s.part(partStart, address.start, afterIPv4, true)
		partStart, afterIPv4 = address.end, true
	}
	return s.part(partStart, runEnd, afterIPv4, false)
}

// part scans text[partStart:partEnd], whose edges may border redacted IPv4
// addresses. A part longer than an address is scanned in windows; only the
// window that ends it can match.
func (s *ipv6Scanner) part(partStart, partEnd int, afterIPv4, beforeIPv4 bool) int {
	position := partStart
	for position < partEnd {
		tokenEnd := min(partEnd, position+maxIPAddressBytes)
		if tokenEnd < partEnd {
			position = tokenEnd
			continue
		}
		openBefore := position == s.matchEnd || afterIPv4 && position == partStart
		start, end, resume, ok := s.candidate(position, tokenEnd, openBefore, beforeIPv4)
		position = resume
		if ok {
			s.add(start, end)
		}
	}
	return max(position, partEnd)
}

func (s *ipv6Scanner) add(start, end int) {
	s.found.add(start, end, EntityIPAddress, 84)
	s.matchEnd = end
}

// candidate reports the address in text[tokenStart:tokenEnd], with any zone
// after it, and where scanning resumes. An open edge borders a placeholder.
func (s *ipv6Scanner) candidate(tokenStart, tokenEnd int, openBefore, openAfter bool) (int, int, int, bool) {
	text := s.text
	start := tokenStart
	end := tokenEnd
	for start < end && text[start] == '.' {
		start++
	}
	for end > start && text[end-1] == '.' {
		end--
	}
	// Without a colon the token is no address, and it must not take a zone: the
	// dots left after a placeholder would take one that they do not take here.
	if bytes.IndexByte(text[start:end], ':') < 0 {
		return 0, 0, tokenEnd, false
	}
	zoned := false
	if !openAfter && end < len(text) && text[end] == '%' {
		zoneEnd := end + 1
		for zoneEnd < len(text) && zoneEnd-start < maxIPAddressBytes && ipv6ZoneByte(text[zoneEnd]) {
			zoneEnd++
		}
		trimmedZoneEnd := zoneEnd
		for trimmedZoneEnd > end+1 && text[trimmedZoneEnd-1] == '.' {
			trimmedZoneEnd--
		}
		if trimmedZoneEnd > end+1 {
			end = trimmedZoneEnd
			tokenEnd = zoneEnd
			zoned = true
		}
	}
	if !(openBefore && start == tokenStart || ipv6BoundaryBefore(text, start)) ||
		!(openAfter && end == tokenEnd || ipv6BoundaryAfter(text, end, zoned)) {
		return 0, 0, tokenEnd, false
	}
	address, err := netip.ParseAddr(string(text[start:end]))
	if err != nil || !address.Is6() || scopeOperator(text[start:end]) {
		return 0, 0, tokenEnd, false
	}
	return start, end, tokenEnd, true
}

// scopeOperator reports whether value is source code and no address: the two colons of C++, Rust and
// Haskell, alone or between names of the letters a to f, as in A::B.
func scopeOperator(value []byte) bool {
	return bytes.Count(value, []byte(":")) == 2 && bytes.IndexFunc(value, unicode.IsDigit) < 0
}

func ipv6CoreByte(value byte) bool {
	return isASCIIDigit(value) || value >= 'a' && value <= 'f' || value >= 'A' && value <= 'F' || value == ':' || value == '.'
}

func ipv6ZoneByte(value byte) bool {
	return isASCIIAlphanumeric(value) || value == '_' || value == '-' || value == '.'
}

// An IPv4 address after a colon stays a candidate even inside an IPv6-like run:
// normalizeMatches unions it with a valid IPv6 match that ends in it, and an
// invalid run must not hide it, since redacting the run's other addresses
// would then expose it on the next pass.
func ipv4BoundaryBefore(text []byte, start int) bool {
	return valueStarts(text, start) && (start == 0 || text[start-1] != '.' && text[start-1] != '%')
}

func ipv4BoundaryAfter(text []byte, end, scannedEnd int) bool {
	if scannedEnd > end {
		// A small letter goes on as the name of a file or a host, such as 1.2.3.4.tar.gz. A capital
		// starts the next sentence.
		return valueEnds(text, scannedEnd) || isASCIIUpper(text[scannedEnd])
	}
	// A percent sign starts a zone, or the escape of a web address.
	return valueEnds(text, end) && (end == len(text) || text[end] != '%' || hexDigits(text[end+1:], 2))
}

func ipv4DotCount(value []byte) int {
	count := 0
	for _, character := range value {
		if character == '.' {
			count++
		}
	}
	return count
}

func ipv6BoundaryBefore(text []byte, start int) bool {
	return valueStarts(text, start) && (start == 0 || text[start-1] != ':' && text[start-1] != '%')
}

// A colon after a zone starts the next run, which a match may replace.
func ipv6BoundaryAfter(text []byte, end int, zoned bool) bool {
	return valueEnds(text, end) && (end == len(text) || (zoned || text[end] != ':') && text[end] != '%')
}
