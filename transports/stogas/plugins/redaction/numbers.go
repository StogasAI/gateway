package redaction

import (
	"bytes"
	"math/bits"
	"strings"
	"unicode"
	"unicode/utf8"
)

// numberFormat is one way to write a number. In its text, 0 is a digit, _ a space or a hyphen that is
// the same throughout, ~ either of them, and any other character itself. clear holds the kinds of number
// that the format tells by itself, and named those that need a word near the number that names them.
type numberFormat struct {
	text         string
	clear, named entityMask
}

var (
	numbersOf9  = maskOf(EntityUSSSN, EntityUSITIN, EntityUSRoutingNumber, EntityCanadaSIN, EntityAustraliaTFN, EntityAustraliaACN, EntityIsraelNationalID)
	numbersOf10 = maskOf(EntityUKNHS, EntityAustraliaMedicare, EntityUSNPI, EntityKoreaBusinessNumber, EntitySwedenPersonalID, EntityUKUTR)
	numbersOf11 = maskOf(EntityAustraliaABN, EntityBrazilCPF, EntityPolandPESEL, EntityTurkeyNationalID, EntityGermanyTaxID, EntityItalyVAT, EntityNigeriaNIN)
	numbersOf12 = maskOf(EntityIndiaAadhaar, EntitySwedenPersonalID)
	numbersOf13 = maskOf(EntityKoreaRRN, EntityThailandNationalID, EntitySouthAfricaID, EntityPaymentCard)
	numbersOf14 = maskOf(EntityBrazilCNPJ, EntityPaymentCard)
	cards       = maskOf(EntityPaymentCard)
	phones      = maskOf(EntityPhone)
)

// numberFormats holds every format as a path through a tree, so that a number is read once for all of
// them and no further than one of them goes.
var numberFormats = func() []numberNode {
	nodes := []numberNode{{}}
	var add func(node uint16, text string, format numberFormat)
	add = func(node uint16, text string, format numberFormat) {
		for i := range len(text) {
			if text[i] == '~' {
				add(node, " "+text[i+1:], format)
				add(node, "-"+text[i+1:], format)
				return
			}
			class := numberClasses[text[i]]
			if nodes[node].next[class] == 0 {
				nodes[node].next[class] = uint16(len(nodes))
				nodes = append(nodes, numberNode{})
			}
			node = nodes[node].next[class]
		}
		nodes[node].clear |= format.clear
		nodes[node].named |= format.named
	}
	for _, format := range []numberFormat{
		{text: "000000000", named: numbersOf9},
		{text: "0000000000", named: numbersOf10},
		{text: "00000000000", named: numbersOf11},
		{text: "000000000000", named: numbersOf12},
		{text: "0000000000000", named: numbersOf13},
		{text: "00000000000000", named: numbersOf14},
		{text: "000000000000000", named: cards},
		{text: "0000000000000000", named: cards},
		{text: "00000000000000000", named: cards},
		{text: "000000000000000000", named: cards},
		{text: "0000000000000000000", named: cards},

		{text: "0000_0000_0000_0", clear: cards},
		{text: "0000_0000_00000", clear: cards},
		{text: "0000_000000_0000", clear: cards},
		{text: "0000_000000_00000", clear: cards},
		{text: "0000_00000_000000", clear: cards},
		{text: "0000_0000_0000_0000", clear: cards},
		{text: "0000_0000_0000_00000", clear: cards},
		{text: "0000_0000_0000_000000", clear: cards},
		{text: "0000_0000_0000_0000000", clear: cards},

		{text: "000_000_0000", clear: phones, named: maskOf(EntityUKNHS)},
		{text: "000.000.0000", clear: phones},
		{text: "(000)000-0000", clear: phones},
		{text: "(000)~000-0000", clear: phones},
		{text: "0~000_000_0000", clear: phones},
		{text: "0~000.000.0000", clear: phones},
		{text: "0~(000)000-0000", clear: phones},
		{text: "0~(000)~000-0000", clear: phones},

		{text: "000-00-0000", clear: maskOf(EntityUSSSN, EntityUSITIN)},
		{text: "000 00 0000", named: maskOf(EntityUSSSN, EntityUSITIN)},
		{text: "000.00.0000", named: maskOf(EntityUSSSN, EntityUSITIN)},
		{text: "00000-0000", named: maskOf(EntityUSSSN, EntityUSITIN)},
		{text: "000-000000", named: maskOf(EntityUSSSN, EntityUSITIN)},
		{text: "0000-0000-0", named: maskOf(EntityUSRoutingNumber)},
		{text: "0000_000_000", named: maskOf(EntityUSNPI)},
		{text: "000_000_000", named: maskOf(EntityCanadaSIN, EntityAustraliaTFN, EntityAustraliaACN)},
		{text: "0000_00000_0", named: maskOf(EntityAustraliaMedicare)},
		{text: "00_000_000_000", named: maskOf(EntityAustraliaABN, EntityGermanyTaxID)},
		{text: "0000_0000_0000", named: maskOf(EntityIndiaAadhaar)},
		{text: "0000:0000:0000", named: maskOf(EntityIndiaAadhaar)},
		{text: "000.000.000-00", clear: maskOf(EntityBrazilCPF)},
		{text: "00.000.000/0000-00", clear: maskOf(EntityBrazilCNPJ)},
		{text: "000_00_00000", named: maskOf(EntityKoreaBusinessNumber)},
		{text: "000000-0000000", clear: maskOf(EntityKoreaRRN), named: maskOf(EntityKoreaRRN)},
		{text: "000000 0000000", named: maskOf(EntityKoreaRRN)},
		{text: "000000 - 0000000", named: maskOf(EntityKoreaRRN)},
		{text: "0-0000-00000-00-0", clear: maskOf(EntityThailandNationalID)},
		{text: "0 0000 00000 00 0", named: maskOf(EntityThailandNationalID)},
		{text: "000000_0000_000", named: maskOf(EntitySouthAfricaID)},
		{text: "000000-0000", named: maskOf(EntitySwedenPersonalID)},
		{text: "000000+0000", named: maskOf(EntitySwedenPersonalID)},
		{text: "00000000-0000", named: maskOf(EntitySwedenPersonalID)},
		{text: "00000000+0000", named: maskOf(EntitySwedenPersonalID)},
		{text: "00000_00000", named: maskOf(EntityUKUTR)},
	} {
		for _, separator := range []string{" ", "-"} {
			add(0, strings.ReplaceAll(format.text, "_", separator), format)
		}
	}
	return nodes
}()

// numberNode is what a number can be after the characters that lead to it, and where each character
// leads from there. No character leads to node 0.
type numberNode struct {
	next         [10]uint16
	clear, named entityMask
}

// numberClasses numbers the characters of a number: every digit is one class, and 0 is any character
// that no number holds.
var numberClasses = func() (classes [256]uint8) {
	for digit := '0'; digit <= '9'; digit++ {
		classes[digit] = 1
	}
	for index, character := range []byte(" -./:()+") {
		classes[character] = uint8(index) + 2
	}
	return classes
}()

// numberChecks holds what each kind of number requires of its digits. near is what it requires instead
// when a word near it names it, where that differs, and alone what it requires when no word does and
// its format does not tell it, where that is enough.
var numberChecks = [entityCustom]struct {
	valid, near, alone func(digits []byte) bool
	priority           uint8
}{
	EntityPhone:               {valid: northAmericanPhoneValid, priority: 72},
	EntityPaymentCard:         {valid: cardToRedact, alone: cardWithoutLabel, priority: 86},
	EntityUSSSN:               {valid: usSSNValid, priority: 78},
	EntityUSITIN:              {valid: usITINValid, priority: 79},
	EntityUSRoutingNumber:     {valid: abaRoutingValid, priority: 77},
	EntityUSNPI:               {valid: usNPIValid, priority: 78},
	EntityCanadaSIN:           {valid: canadaSINValid, priority: 77},
	EntityUKNHS:               {valid: nhsNumberValid, priority: 77},
	EntityAustraliaTFN:        {valid: australiaTFNValid, priority: 77},
	EntityAustraliaABN:        {valid: australiaABNValid, priority: 77},
	EntityAustraliaACN:        {valid: australiaACNValid, priority: 77},
	EntityAustraliaMedicare:   {valid: australiaMedicareValid, priority: 77},
	EntityIndiaAadhaar:        {valid: aadhaarValid, priority: 77},
	EntityBrazilCPF:           {valid: brazilCPFValid, priority: 79},
	EntityBrazilCNPJ:          {valid: brazilCNPJValid, priority: 79},
	EntityPolandPESEL:         {valid: peselValid, priority: 77},
	EntityIsraelNationalID:    {valid: israelIDValid, priority: 77},
	EntitySouthAfricaID:       {valid: southAfricaIDValid, priority: 77},
	EntityTurkeyNationalID:    {valid: turkeyNationalIDValid, priority: 78},
	EntityGermanyTaxID:        {valid: germanyTaxIDValid, priority: 78},
	EntitySwedenPersonalID:    {valid: swedenPersonalIDValid, priority: 78},
	EntityKoreaBusinessNumber: {valid: koreaBusinessNumberValid, priority: 78},
	EntityItalyVAT:            {valid: italyVATValid, priority: 78},
	EntityNigeriaNIN:          {valid: nigeriaNINValid, priority: 78},
	EntityThailandNationalID:  {valid: thailandIDValid, priority: 78},
	EntityUKUTR:               {valid: ukUTRValid, priority: 77},
	// The numbers that Korea has issued since October 2020 have no check digit.
	EntityKoreaRRN: {valid: koreaRRNValid, near: koreaRegistrationStructureValid, priority: 79},
}

// numberStartByte reports whether a number can start at a byte of a text: a digit, a plus sign, an opening
// parenthesis, or the first byte of a character that is not ASCII, such as a digit of another script.
func numberStartByte(character byte) bool {
	return isASCIIDigit(character) || character == '+' || character == '(' || character >= utf8.RuneSelf && utf8.RuneStart(character)
}

// numberScanner finds numbers by their format, their check digits and the words near them. A space or a
// hyphen can end one number and can also stand between the groups of another, so each place where a format
// ends is read by itself: adjacent numbers stay apart, and a number after a date is found.
type numberScanner struct {
	// digits holds the digits of the number that is read. Match offsets refer to the text as it is, and only
	// the digits are normalized.
	digits []byte
}

// at finds the numbers that start at start, where numberStartByte has found that one can.
func (s *numberScanner) at(text []byte, start int, near *numberContext, found *matchList, enabled entityMask) {
	first, _ := structuredNumberCharacter(text[start:])
	if first == '+' {
		if enabled.has(EntityPhone) && !digitBefore(text, start) {
			if end := scanInternationalPhone(text, start, found); end > 0 {
				near.phone(start, end)
			} else {
				scanLabeledPhone(text, start, near, found)
			}
		}
		return
	}
	if !isASCIIDigit(first) && first != '(' || !numberStarts(text, start) {
		return
	}
	s.digits = s.digits[:0]
	node, phone := &numberFormats[0], false
	end := start
	for end < len(text) {
		character, width := structuredNumberCharacter(text[end:])
		next := node.next[numberClasses[character]]
		if next == 0 {
			break
		}
		node = &numberFormats[next]
		end += width
		if isASCIIDigit(character) {
			s.digits = append(s.digits, character)
		}
		kinds := (node.clear | node.named) & enabled
		if kinds == 0 {
			continue
		}
		if len(text)-end < utf8.UTFMax {
			// The character after the number says whether it ends here or is a part of a decimal number.
			found.mayStart(start)
		}
		if !numberEnds(text, end) {
			if kinds &= phones; kinds == 0 || phoneExtensionEnd(text, start, end, found) == end {
				continue
			}
		}
		for ; kinds != 0; kinds &= kinds - 1 {
			entity := Entity(bits.TrailingZeros64(uint64(kinds)) + 1)
			check := &numberChecks[entity]
			if !(node.clear.has(entity) && check.valid(s.digits)) {
				valid := check.near
				if valid == nil {
					valid = check.valid
				}
				if !node.named.has(entity) || !valid(s.digits) ||
					!(check.alone != nil && check.alone(s.digits) && !inDecimal(text, start, end)) && !near.names(entity, start, end) {
					continue
				}
			}
			matchEnd := end
			if entity == EntityPhone {
				phone, matchEnd = true, phoneExtensionEnd(text, start, end, found)
				near.phone(start, matchEnd)
			}
			found.add(start, matchEnd, entity, check.priority)
		}
	}
	if end == len(text) {
		// The number can go on.
		found.mayStart(start)
	}
	if enabled.has(EntityPhone) && !phone {
		scanLabeledPhone(text, start, near, found)
	}
	if enabled&labeledDigitsMask != 0 {
		scanLabeledDigits(text, start, near, found, enabled)
	}
}

// labeledDigitsMask holds the kinds of number that scanLabeledDigits finds.
var labeledDigitsMask = maskOf(EntityBankAccount, EntityCardSecurityCode)

// scanLabeledDigits finds the bank account number or the card security code at start that the label right
// before it names, as in "Acct # 12345678" and "CVV: 123". Each bank writes its own account numbers, so only
// the count of their digits tells one: a card security code has 3 or 4 in one group, and an account number
// 6 to 18, in groups that one space or hyphen separates.
func scanLabeledDigits(text []byte, start int, near *numberContext, found *matchList, enabled entityMask) {
	if digitsRunIntoWord(text, start) {
		return
	}
	labeled := near.labelCandidates(enabled&labeledDigitsMask, start)
	if labeled == 0 {
		return
	}
	var buffer [longestDocumentNumber]byte
	digits := buffer[:0]
	groups, position := 1, start
	for position < len(text) {
		character, width := structuredNumberCharacter(text[position:])
		if isASCIIDigit(character) {
			if len(digits) == len(buffer) {
				return
			}
			digits = append(digits, character)
			position += width
			continue
		}
		if character != ' ' && character != '-' || len(digits) == 0 {
			break
		}
		if position+width == len(text) {
			// Another group can follow.
			found.mayStart(start)
			break
		}
		if next, _ := structuredNumberCharacter(text[position+width:]); !isASCIIDigit(next) {
			break
		}
		groups++
		position += width
	}
	if len(text)-position < utf8.UTFMax {
		// More digits can follow, or what follows can make it a part of a decimal number.
		found.mayStart(start)
	}
	if len(digits) < 3 || !numberEnds(text, position) || allEqual(digits) || inDecimal(text, start, position) || holdsDate(text[start:position]) {
		return
	}
	entity := EntityBankAccount
	if len(digits) <= 4 && groups == 1 {
		entity = EntityCardSecurityCode
	} else if len(digits) < shortestDocumentNumber {
		return
	}
	if !labeled.has(entity) || !near.labels(entity, start) {
		return
	}
	near.record(entity, position)
	found.add(start, position, entity, labeledPriority)
}

// inDecimal reports whether text[start:end] is a part of a decimal number, such as the fraction of
// 0.4532015112830366.
func inDecimal(text []byte, start, end int) bool {
	return start > 1 && text[start-1] == '.' && isASCIIDigit(text[start-2]) ||
		end+1 < len(text) && text[end] == '.' && isASCIIDigit(text[end+1])
}

// mostPhoneSeparators is how many characters stand between two digits of a phone number, as in +44 (0) 20.
const mostPhoneSeparators = 3

// scanLabeledPhone finds the phone number at start that a word such as "Tel." names. Each country groups
// its own numbers in its own way, so only the count of their digits tells one.
func scanLabeledPhone(text []byte, start int, near *numberContext, found *matchList) {
	if digitsRunIntoWord(text, start) || near.labelCandidates(maskOf(EntityPhone), start) == 0 {
		return
	}
	const most, mostWithPrefix = 13, 17
	var buffer [mostWithPrefix]byte
	digits, longest := buffer[:0], most
	end, count, groups, between := 0, 0, 0, 1
	position := start
	defer func() {
		if position == len(text) {
			// More digits can follow.
			found.mayStart(start)
		}
	}()
	for position < len(text) && position-start < maxPhoneText {
		character, width := structuredNumberCharacter(text[position:])
		if !isASCIIDigit(character) {
			if between++; between > mostPhoneSeparators || numberClasses[character] == 0 || character == ':' || character == '+' && position > start {
				break
			}
			position += width
			continue
		}
		if between > 0 {
			groups, between = groups+1, 0
		}
		if len(digits) == longest {
			break
		}
		if digits = append(digits, character); len(digits) == 2 && string(digits) == "00" {
			// The prefix of an international number, with its country code after it.
			longest = mostWithPrefix
		}
		position += width
		if numberEnds(text, position) {
			end, count = position, len(digits)
		}
	}
	digits = digits[:count]
	if count < fewestPhoneDigits(text, start, groups > 1 || count > 0 && digits[0] == '0') || allEqual(digits) ||
		reservedNorthAmericanPhone(digits) || holdsDate(text[start:end]) ||
		groups == 4 && ipv4DotCount(text[start:end]) == 3 || !near.labelsPhone(start) {
		return
	}
	end = phoneExtensionEnd(text, start, end, found)
	near.record(EntityPhone, end)
	found.add(start, end, EntityPhone, numberChecks[EntityPhone].priority)
}

// fewestPhoneDigits returns how many digits a labeled phone number has at least. The national numbers of
// Iceland and Estonia have 7. Without a space, a hyphen or a first 0 a number of 7 can also be a count,
// and so can a longer one that JSON holds as a number, as in {"desktop":23456789,"mobile":12345678}.
func fewestPhoneDigits(text []byte, start int, written bool) int {
	const fewest, fewestPlain, fewestInJSON = 7, 8, 10
	switch {
	case bytes.HasSuffix(bytes.TrimRight(text[:start], " \t\r\n"), []byte(`":`)):
		return fewestInJSON
	case !written:
		return fewestPlain
	}
	return fewest
}

// holdsDate reports whether one of the groups of digits in text starts a date, as in 0.18.14 (2026-12-15).
func holdsDate(text []byte) bool {
	for start := range text {
		if isASCIIDigit(text[start]) && (start == 0 || !isASCIIDigit(text[start-1])) && startsWithDate(text[start:]) {
			return true
		}
	}
	return false
}

// startsWithDate reports whether text starts with a date in digits: 2026-12-15, 15.12.2026, or 20261215
// alone.
func startsWithDate(text []byte) bool {
	if len(text) == 8 {
		return validYYYYMMDD(text)
	}
	if len(text) < 10 {
		return false
	}
	date := make([]byte, 0, 8)
	if text[4] == text[7] && !isASCIIDigit(text[4]) {
		return validYYYYMMDD(append(append(append(date, text[:4]...), text[5:7]...), text[8:10]...))
	}
	if text[2] != text[5] || isASCIIDigit(text[2]) {
		return false
	}
	year, first, second := text[6:10], text[:2], text[3:5]
	return validYYYYMMDD(append(append(append(date, year...), second...), first...)) ||
		validYYYYMMDD(append(append(append(date, year...), first...), second...))
}

// maxPhoneText is how many characters of a phone number are read, with what groups its digits.
const maxPhoneText = 48

// scanInternationalPhone finds the phone number whose country code follows the plus sign at start, and
// returns where it ends. Such a number has no format that all countries share. The sign and ten digits set
// it apart from the letters beside it, as in Tel+447700900123, also in base64.
func scanInternationalPhone(text []byte, start int, found *matchList) (phoneEnd int) {
	var written [maxPhoneText]byte
	raw := written[:0]
	var buffer [15]byte
	digits := buffer[:0]
	end, between := start, 0
	defer func() {
		if end == len(text) {
			// More digits can follow.
			found.mayStart(start)
		}
	}()
	for end < len(text) && len(raw) < cap(raw) {
		character, width := structuredNumberCharacter(text[end:])
		if numberClasses[character] == 0 || character == ':' || character == '+' && end > start || between > mostPhoneSeparators {
			break
		}
		end += width
		raw = append(raw, character)
		if between++; !isASCIIDigit(character) {
			continue
		}
		between = 0
		if len(digits) == cap(digits) {
			break
		}
		digits = append(digits, character)
		if len(digits) < 10 || digitAt(text, end) || !internationalPhoneValid(raw, digits) {
			continue
		}
		phoneEnd = phoneExtensionEnd(text, start, end, found)
		found.add(start, phoneEnd, EntityPhone, numberChecks[EntityPhone].priority)
	}
	return phoneEnd
}

// structuredNumberCharacter returns the ASCII character that the first character of text stands for in
// a number, such as 2 for a full-width 2, or 0 when it belongs to no number, and its width in text.
func structuredNumberCharacter(text []byte) (byte, int) {
	if len(text) == 0 {
		return 0, 0
	}
	if text[0] < utf8.RuneSelf {
		return text[0], 1
	}
	character, width := utf8.DecodeRune(text)
	// Full-width ASCII punctuation and digits have a fixed Unicode mapping.
	if character >= 0xff01 && character <= 0xff5e {
		return byte(character - 0xfee0), width
	}
	if unicode.Is(unicode.Zs, character) {
		return ' ', width
	}
	// The hyphens and dashes of typeset text, as libphonenumber reads them.
	if character >= '\u2010' && character <= '\u2015' || character == '\u2212' {
		return '-', width
	}
	if !unicode.IsDigit(character) {
		return 0, width
	}
	for _, interval := range unicode.Digit.R16 {
		if character >= rune(interval.Lo) && character <= rune(interval.Hi) && (character-rune(interval.Lo))%rune(interval.Stride) == 0 {
			return '0' + byte((character-rune(interval.Lo))/rune(interval.Stride)%10), width
		}
	}
	for _, interval := range unicode.Digit.R32 {
		if character >= rune(interval.Lo) && character <= rune(interval.Hi) && (character-rune(interval.Lo))%rune(interval.Stride) == 0 {
			return '0' + byte((character-rune(interval.Lo))/rune(interval.Stride)%10), width
		}
	}
	return 0, width
}

// numberStarts and numberEnds are valueStarts and valueEnds for a number, which a digit of any script
// continues.
// digitsRunIntoWord reports whether the digits at start run into a letter, as in 3D and 7KQ2, so that no
// number that a label names starts there.
func digitsRunIntoWord(text []byte, start int) bool {
	end := start
	for end < len(text) && isASCIIDigit(text[end]) {
		end++
	}
	return end > start && end < len(text) && isASCIILetter(text[end])
}

func numberStarts(text []byte, position int) bool {
	return valueStarts(text, position) && !digitBefore(text, position)
}

func numberEnds(text []byte, position int) bool {
	return valueEnds(text, position) && !digitAt(text, position)
}

func digitBefore(text []byte, position int) bool {
	character, _ := utf8.DecodeLastRune(text[:position])
	return unicode.IsDigit(character) && !afterEscape(text, position)
}

func digitAt(text []byte, position int) bool {
	character, _ := utf8.DecodeRune(text[position:])
	return unicode.IsDigit(character)
}

// phoneExtensionEnd returns where the phone number that starts at start and ends at end ends with the
// extension that a marker gives it, as in "ext. 204". It takes no number without a marker. When more text
// can change that, it says so to found.
func phoneExtensionEnd(text []byte, start, end int, found *matchList) int {
	const longest = 64
	extended, read := extensionEnd(text, end, min(len(text), end+longest))
	if read == len(text) && len(text) < end+longest {
		found.mayStart(start)
	}
	return extended
}

// extensionEnd returns where the extension after end ends, or end, and where the reading stopped. It reads
// no further than limit.
func extensionEnd(text []byte, end, limit int) (extended, read int) {
	position := end
	for position < limit && (text[position] == ' ' || text[position] == '\t') {
		position++
	}
	markerEnd := position
	for _, marker := range []string{";ext=", "extension", "extn", "ext", "x", "#"} {
		if hasPrefixFoldASCII(text[position:limit], marker) {
			markerEnd += len(marker)
			break
		}
		if rest := text[position:limit]; len(rest) < len(marker) && equalFoldASCII(rest, marker[:len(rest)]) {
			// This marker, or a longer one, can still follow.
			return end, limit
		}
	}
	if markerEnd == position {
		return end, position
	}
	position = markerEnd
	if position < limit && (text[position] == '.' || text[position] == ':') {
		position++
	}
	for position < limit && (text[position] == ' ' || text[position] == '\t') {
		position++
	}
	digits := 0
	for position < limit && digits < 10 {
		character, width := structuredNumberCharacter(text[position:limit])
		if !isASCIIDigit(character) {
			break
		}
		position += width
		digits++
	}
	if digits == 0 || !numberEnds(text, position) {
		return end, position
	}
	return position, position
}

func northAmericanPhoneValid(digits []byte) bool {
	if len(digits) == 11 {
		return digits[0] == '1' && northAmericanDigitsValid(digits[1:])
	}
	return northAmericanDigitsValid(digits)
}

func cardToRedact(digits []byte) bool {
	// A round number is a test card, or an amount of time such as 2592000000000000 nanoseconds.
	return paymentCardValid(digits) && !knownTestPaymentCard(digits) && !bytes.HasSuffix(digits, []byte("00000000"))
}

// cardWithoutLabel reports whether digits are a card of a network and a length that other numbers are so
// seldom that no word has to name it: Visa, Mastercard, Mir, Discover, JCB and UnionPay with 16 digits,
// and American Express. Of random numbers of 16 digits, one in forty passes.
func cardWithoutLabel(digits []byte) bool {
	network := decimalPrefix(digits, 2)
	switch len(digits) {
	case 15:
		return (network == 34 || network == 37) && cardToRedact(digits)
	case 16:
		return (digits[0] == '2' || digits[0] == '4' || network == 35 || network >= 51 && network <= 55 || network == 60 || network == 62 ||
			network == 64 || network == 65) && cardToRedact(digits)
	}
	return false
}

func knownTestPaymentCard(digits []byte) bool {
	for _, value := range []string{
		"4111111111111111", "4242424242424242", "4000056655665556", "5555555555554444",
		"378282246310005", "6011111111111117", "30569309025904", "3566002020360505",
		"4012888888881881", "371449635398431", "5019717010103742", "6759649826438453", "122000000000003",
	} {
		if equalFoldASCII(digits, value) {
			return true
		}
	}
	return false
}

func northAmericanDigitsValid(digits []byte) bool {
	return len(digits) == 10 && !allEqual(digits) && digits[0] >= '2' && digits[3] >= '2' &&
		!(digits[1] == '1' && digits[2] == '1') && !(digits[4] == '1' && digits[5] == '1') && !reservedNorthAmericanPhone(digits)
}

// reservedNorthAmericanPhone reports whether digits are one of the numbers for examples, such as 212-555-0123.
func reservedNorthAmericanPhone(digits []byte) bool {
	if len(digits) == 11 && digits[0] == '1' {
		digits = digits[1:]
	}
	return len(digits) == 10 && string(digits[3:8]) == "55501"
}

func digitsAtAllOtherPositions(value []byte, separators ...int) bool {
	next := 0
	for index, character := range value {
		if next < len(separators) && index == separators[next] {
			next++
			continue
		}
		if !isASCIIDigit(character) {
			return false
		}
	}
	return next == len(separators)
}

func internationalPhoneValid(raw, digits []byte) bool {
	if len(raw) < 2 || raw[0] != '+' || !isASCIIDigit(raw[1]) || len(digits) < 10 || len(digits) > 15 || digits[0] == '0' || allEqual(digits) ||
		!validCallingCode(digits) || signedISODatePrefix(raw) {
		return false
	}
	if digits[0] == '1' && (len(digits) != 11 || !northAmericanDigitsValid(digits[1:])) {
		return false
	}
	separators := 0
	parentheses := 0
	parenthesisPairs := 0
	digitCount := 0
	parenthesisDigitStart := 0
	for _, character := range raw[1:] {
		switch {
		case isASCIIDigit(character):
			digitCount++
		case character == ' ' || character == '-' || character == '.' || character == '/':
			if parentheses != 0 {
				return false
			}
			separators++
		case character == '(':
			parentheses++
			parenthesisPairs++
			parenthesisDigitStart = digitCount
			if parentheses > 1 || parenthesisPairs > 1 || digitCount == 0 {
				return false
			}
		case character == ')':
			if parentheses != 1 || digitCount-parenthesisDigitStart < 1 || digitCount-parenthesisDigitStart > 5 {
				return false
			}
			parentheses--
		default:
			return false
		}
	}
	return parentheses == 0 && (separators > 0 || parenthesisPairs == 1 || len(raw) == len(digits)+1)
}

func signedISODatePrefix(raw []byte) bool {
	return len(raw) >= 11 && raw[0] == '+' && raw[5] == '-' && raw[8] == '-' &&
		digitsAtAllOtherPositions(raw[:11], 0, 5, 8)
}

func validCallingCode(digits []byte) bool {
	limit := 3
	if len(digits) < limit {
		limit = len(digits)
	}
	value := 0
	for index := 0; index < limit; index++ {
		value = value*10 + int(digits[index]-'0')
		if callingCodeValid(value) {
			return true
		}
	}
	return false
}

func callingCodeValid(value int) bool {
	switch value {
	case 1, 7, 20, 27, 30, 31, 32, 33, 34, 36, 39, 40, 41, 43, 44, 45, 46, 47, 48, 49,
		51, 52, 53, 54, 55, 56, 57, 58, 60, 61, 62, 63, 64, 65, 66, 81, 82, 84, 86, 90, 91, 92, 93, 94, 95, 98,
		211, 212, 213, 216, 218, 220, 221, 222, 223, 224, 225, 226, 227, 228, 229, 230, 231, 232, 233, 234, 235, 236, 237, 238, 239,
		240, 241, 242, 243, 244, 245, 246, 247, 248, 249, 250, 251, 252, 253, 254, 255, 256, 257, 258, 260, 261, 262, 263, 264, 265, 266, 267, 268, 269,
		290, 291, 297, 298, 299, 350, 351, 352, 353, 354, 355, 356, 357, 358, 359, 370, 371, 372, 373, 374, 375, 376, 377, 378, 380, 381, 382, 383, 385, 386, 387, 389,
		420, 421, 423, 500, 501, 502, 503, 504, 505, 506, 507, 508, 509, 590, 591, 592, 593, 594, 595, 596, 597, 598, 599,
		670, 672, 673, 674, 675, 676, 677, 678, 679, 680, 681, 682, 683, 685, 686, 687, 688, 689, 690, 691, 692,
		800, 808, 850, 852, 853, 855, 856, 870, 878, 880, 881, 882, 883, 886, 888,
		960, 961, 962, 963, 964, 965, 966, 967, 968, 970, 971, 972, 973, 974, 975, 976, 977, 979, 992, 993, 994, 995, 996, 998:
		return true
	default:
		return false
	}
}
