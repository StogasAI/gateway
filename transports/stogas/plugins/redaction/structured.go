package redaction

import (
	"bytes"
	"unicode"
)

// scanStructured finds the numbers and the identifiers that have a format of their own in one pass over the
// text, so that the words that name them and the headings of its columns are read once.
func scanStructured(text []byte, found *matchList, enabled entityMask) {
	near := newNumberContext(text, found)
	identifiers, numbers := enabled&structuredIdentifierEntityMask != 0, enabled&structuredNumberEntityMask != 0
	var scanner numberScanner
	// wordEnd is where the last word ends, and escape where an escape at its start ends, as in \nX1234567,
	// where the identifier starts too.
	wordEnd, escape := 0, 0
	for start := range len(text) {
		if identifiers {
			if start >= wordEnd && wordBytes[text[start]] {
				wordEnd = start + 1
				for wordEnd < len(text) && wordBytes[text[wordEnd]] {
					wordEnd++
				}
				escape = escapeEnd(text, start)
				scanIdentifiersAt(text, near, start, wordEnd, found, enabled)
			} else if start == escape && start < wordEnd {
				scanIdentifiersAt(text, near, start, wordEnd, found, enabled)
			}
		}
		if numbers && numberStartByte(text[start]) {
			scanner.at(text, start, near, found, enabled)
		}
	}
}

// scanIdentifiersAt runs the detectors of the identifiers that start at start, where a word that ends at end
// starts or an escape at its start ends.
func scanIdentifiersAt(text []byte, near *numberContext, start, end int, found *matchList, enabled entityMask) {
	if found.growing && identifierGoesOn(text[start:]) {
		found.mayStart(start)
	}
	first := text[start]
	if isASCIILetter(first) {
		if enabled.has(EntityIBAN) {
			detectIBANAt(text, start, found)
		}
		if enabled.has(EntityUKNINO) {
			detectNINOAt(text, near, start, found)
		}
		if enabled.has(EntitySpainDNI) {
			detectNIEAt(text, near, start, found)
		}
		if enabled.has(EntityItalyFiscalCode) {
			detectItalyFiscalCodeAt(text, start, found)
		}
		if enabled.has(EntitySingaporeNationalID) {
			detectSingaporeIDAt(text, near, start, found)
		}
		if enabled.has(EntityGermanyHealthInsurance) {
			detectGermanyHealthInsuranceAt(text, near, start, found)
		}
		if first == 'H' && enabled.has(EntityCompanyRegistrationNumber) {
			detectCommercialRegisterAt(text, start, end, found)
		}
	}
	if isASCIIDigit(first) {
		if enabled.has(EntityUSMedicareID) {
			detectUSMedicareIDAt(text, near, start, found)
		}
		if enabled.has(EntityGermanySocialSecurity) {
			detectGermanySocialSecurityAt(text, near, start, found)
		}
		if enabled.has(EntitySpainDNI) {
			detectDNIAt(text, near, start, found)
		}
		if enabled.has(EntityFinlandPersonalID) {
			detectFinlandIDAt(text, near, start, found)
		}
		if enabled.has(EntityChinaResidentID) {
			detectChinaIDAt(text, start, found)
		}
	}
	// The values that are one whole word, from start to end, have 8 characters or more, and each detector
	// rejects the other lengths first.
	if end-start >= 8 {
		detectWholeWordAt(text, near, start, end, found, enabled)
	}
	if end-start <= longestDocumentNumber {
		// A document number starts with a group that has a digit, and a license plate too or with capitals.
		digit := anyASCIIDigit(text[start:end])
		if digit && enabled&documentEntityMask != 0 {
			detectDocumentNumberAt(text, near, start, found, enabled)
		}
		if enabled.has(EntityLicensePlate) && plateStarts(text[start:end], digit) {
			detectLicensePlateAt(text, near, start, found)
		}
	}
}

// detectWholeWordAt runs the detectors of values that are the whole word from start to end.
func detectWholeWordAt(text []byte, near *numberContext, start, end int, found *matchList, enabled entityMask) {
	if isASCIILetter(text[start]) {
		if enabled.has(EntityIndiaPAN) {
			detectIndiaPANAt(text, near, start, end, found)
		}
		if enabled.has(EntityIndiaVoterID) {
			detectIndiaVoterIDAt(text, near, start, end, found)
		}
		if enabled.has(EntityUSDEA) {
			detectUSDEAAt(text, near, start, end, found)
		}
		if enabled.has(EntityDriverLicense) {
			detectUKDrivingLicenceAt(text, start, end, found)
		}
	} else if enabled.has(EntityTaxNumber) {
		detectIndiaGSTINAt(text, near, start, end, found)
	}
	if enabled.has(EntitySingaporeUEN) {
		detectSingaporeUENAt(text, near, start, end, found)
	}
	if enabled.has(EntitySWIFTCode) {
		detectSWIFTCodeAt(text, near, start, end, found)
	}
	if enabled.has(EntityCryptoAddress) {
		detectCryptoAddressAt(text, start, end, found)
	}
}

// identifierGoesOn reports whether more text can make an identifier of the end of a text: one word of letters
// and digits, the groups of an IBAN, or groups in which each but the first has a digit, is one letter, as in
// QQ 12 34 56 C, or is up to 4 capitals, as in the license plate B-MW 1234. The last group can still grow, so
// it needs none of that.
func identifierGoesOn(rest []byte) bool {
	const longest = maxNINOText
	if len(rest) > longest {
		return false
	}
	iban := len(rest) >= 4 && isASCIILetter(rest[0]) && isASCIILetter(rest[1]) && isASCIIDigit(rest[2]) && isASCIIDigit(rest[3])
	separator := func(character rune) bool {
		return character == ' ' || character == '-' || character == '+' || character == '/'
	}
	last := bytes.LastIndexFunc(rest, separator) + 1
	groups := 0
	for group := range bytes.FieldsFuncSeq(rest[:last], separator) {
		if !allASCIIAlphanumeric(group) {
			return false
		}
		if groups++; groups > 1 && !iban && len(group) > 1 && bytes.IndexFunc(group, unicode.IsDigit) < 0 &&
			(len(group) > mostPlateLetters || bytes.IndexFunc(group, unicode.IsLower) >= 0) {
			return false
		}
	}
	return last == len(rest) || allASCIIAlphanumeric(rest[last:])
}

func detectIBANAt(text []byte, start int, found *matchList) {
	if start+4 > len(text) || !isASCIILetter(text[start+1]) || !isASCIIDigit(text[start+2]) || !isASCIIDigit(text[start+3]) {
		return
	}
	first, second := text[start], text[start+1]
	if first >= 'a' {
		first -= 'a' - 'A'
	}
	if second >= 'a' {
		second -= 'a' - 'A'
	}
	expected := ibanCountryLength(first, second)
	if expected == 0 {
		return
	}
	end, ok := compactAlphanumericEnd(text, start, expected, true)
	if !ok || !valueEnds(text, end) || !ibanPresentationValid(text[start:end]) || !ibanValid(text[start:end]) {
		return
	}
	found.add(start, end, EntityIBAN, 87)
}

func ibanPresentationValid(value []byte) bool {
	previousSpace := false
	for index, character := range value {
		if character != ' ' {
			previousSpace = false
			continue
		}
		// The country and check digits remain contiguous. Registered print
		// formats after them are not uniformly grouped in blocks of four.
		if index < 4 || index == len(value)-1 || previousSpace {
			return false
		}
		previousSpace = true
	}
	return true
}

func compactAlphanumericEnd(text []byte, start, count int, allowSpaces bool) (int, bool) {
	seen := 0
	end := start
	for end < len(text) && seen < count {
		character := text[end]
		if isASCIIAlphanumeric(character) {
			seen++
			end++
			continue
		}
		if allowSpaces && character == ' ' && seen > 0 {
			end++
			continue
		}
		return end, false
	}
	for end > start && text[end-1] == ' ' {
		end--
	}
	if seen != count || end < len(text) && isASCIIAlphanumeric(text[end]) {
		return end, false
	}
	return end, true
}

func detectNINOAt(text []byte, near *numberContext, start int, found *matchList) {
	var compact [9]byte
	end, ok := compactNINO(text, start, &compact)
	if !ok || !ninoValid(compact[:]) || !valueEnds(text, end) || !near.names(EntityUKNINO, start, end) {
		return
	}
	found.add(start, end, EntityUKNINO, 78)
}

// maxNINOText is how many characters of a National Insurance number are read, with what groups them.
const maxNINOText = 48

func compactNINO(text []byte, start int, output *[9]byte) (int, bool) {
	index := start
	written := 0
	// Spaces can stand between its groups.
	text = text[:min(len(text), start+maxNINOText)]
	for index < len(text) && written < len(output) {
		character := text[index]
		if isASCIIAlphanumeric(character) {
			// Reject a non-digit as soon as it reaches a numeric position.
			// Most ordinary words fail here without scanning their neighbors.
			if (written >= 2 && written < 8) != isASCIIDigit(character) {
				return index, false
			}
			if character >= 'a' && character <= 'z' {
				character -= 'a' - 'A'
			}
			output[written] = character
			written++
			index++
			continue
		}
		if character == ' ' && written > 0 {
			index++
			continue
		}
		return index, false
	}
	return index, written == len(output)
}

func ninoValid(value []byte) bool {
	if len(value) != 9 || !isASCIILetter(value[0]) || !isASCIILetter(value[1]) {
		return false
	}
	if containsByte([]byte("DFIQUV"), value[0]) || containsByte([]byte("DFIOQUV"), value[1]) {
		return false
	}
	for _, invalid := range []string{"BG", "GB", "NK", "KN", "TN", "NT", "ZZ"} {
		if string(value[:2]) == invalid {
			return false
		}
	}
	for _, digit := range value[2:8] {
		if !isASCIIDigit(digit) {
			return false
		}
	}
	return value[8] >= 'A' && value[8] <= 'D'
}

func containsByte(value []byte, target byte) bool {
	for _, item := range value {
		if item == target {
			return true
		}
	}
	return false
}

func detectDNIAt(text []byte, near *numberContext, start int, found *matchList) {
	const checks = "TRWAGMYFPDXBNJZSQVHLCKE"
	for _, digitCount := range [...]int{8, 7} {
		digitEnd := start + digitCount
		if digitEnd >= len(text) || !allASCIIDigits(text[start:digitEnd]) {
			continue
		}
		letterAt := digitEnd
		if text[letterAt] == '-' {
			letterAt++
		}
		end := letterAt + 1
		if end > len(text) || !valueEnds(text, end) {
			continue
		}
		letter := text[letterAt]
		if letter >= 'a' && letter <= 'z' {
			letter -= 'a' - 'A'
		}
		if isASCIILetter(letter) && checks[decimalPrefix(text[start:digitEnd], digitCount)%23] == letter && near.names(EntitySpainDNI, start, end) {
			found.add(start, end, EntitySpainDNI, 78)
			return
		}
	}
}

func detectNIEAt(text []byte, near *numberContext, start int, found *matchList) {
	first := text[start]
	if first >= 'a' {
		first -= 'a' - 'A'
	}
	if first != 'X' && first != 'Y' && first != 'Z' {
		return
	}
	digitEnd := start + 8
	if digitEnd >= len(text) || !allASCIIDigits(text[start+1:digitEnd]) {
		return
	}
	letterAt := digitEnd
	if text[letterAt] == '-' {
		letterAt++
	}
	end := letterAt + 1
	if end > len(text) || !valueEnds(text, end) {
		return
	}
	number := int(first-'X')*10_000_000 + decimalPrefix(text[start+1:digitEnd], 7)
	letter := text[letterAt]
	if letter >= 'a' && letter <= 'z' {
		letter -= 'a' - 'A'
	}
	const checks = "TRWAGMYFPDXBNJZSQVHLCKE"
	if !isASCIILetter(letter) || checks[number%23] != letter || !near.names(EntitySpainDNI, start, end) {
		return
	}
	found.add(start, end, EntitySpainDNI, 78)
}

func detectItalyFiscalCodeAt(text []byte, start int, found *matchList) {
	if start+16 > len(text) || !valueEnds(text, start+16) {
		return
	}
	var code [16]byte
	copy(code[:], text[start:start+16])
	for index, character := range code {
		if character >= 'a' && character <= 'z' {
			code[index] = character - ('a' - 'A')
		}
	}
	if !italyFiscalCodeValid(code[:]) {
		return
	}
	found.add(start, start+16, EntityItalyFiscalCode, 78)
}

func italyFiscalCodeValid(value []byte) bool {
	if len(value) != 16 {
		return false
	}
	for index, character := range value[:15] {
		letterExpected := index < 6 || index == 8 || index == 11
		if (letterExpected && !isASCIILetter(character)) || (!letterExpected && !italyFiscalDigit(character)) {
			return false
		}
	}
	if !isASCIILetter(value[15]) || !containsByte([]byte("ABCDEHLMPRST"), value[8]) {
		return false
	}
	month := italyFiscalMonth(value[8])
	day, ok := italyFiscalNumber(value[9:11])
	if !ok {
		return false
	}
	if day > 40 {
		day -= 40
	}
	yearSuffix, ok := italyFiscalNumber(value[6:8])
	if !ok || (!validCalendarMonthDay(1900+yearSuffix, month, day) && !validCalendarMonthDay(2000+yearSuffix, month, day)) {
		return false
	}
	const oddLetters = "BAKPLCQDREVOSFTGUHMINJWZYX"
	oddDigits := [...]int{1, 0, 5, 7, 9, 13, 15, 17, 19, 21}
	sum := 0
	for index, character := range value[:15] {
		if index%2 == 1 {
			if isASCIIDigit(character) {
				sum += int(character - '0')
			} else {
				sum += int(character - 'A')
			}
			continue
		}
		if isASCIIDigit(character) {
			sum += oddDigits[character-'0']
			continue
		}
		position := 0
		for oddLetters[position] != character {
			position++
		}
		sum += position
	}
	return byte('A'+sum%26) == value[15]
}

func italyFiscalDigit(character byte) bool {
	return isASCIIDigit(character) || containsByte([]byte("LMNPQRSTUV"), character)
}

func italyFiscalNumber(value []byte) (int, bool) {
	result := 0
	for _, character := range value {
		digit := -1
		if isASCIIDigit(character) {
			digit = int(character - '0')
		} else {
			for index, substitution := range []byte("LMNPQRSTUV") {
				if character == substitution {
					digit = index
					break
				}
			}
		}
		if digit < 0 {
			return 0, false
		}
		result = result*10 + digit
	}
	return result, true
}

func italyFiscalMonth(character byte) int {
	for index, code := range []byte("ABCDEHLMPRST") {
		if character == code {
			return index + 1
		}
	}
	return 0
}

func detectSingaporeIDAt(text []byte, near *numberContext, start int, found *matchList) {
	first := text[start]
	if first >= 'a' && first <= 'z' {
		first -= 'a' - 'A'
	}
	if !containsByte([]byte("STFGM"), first) || start+9 > len(text) || !valueEnds(text, start+9) {
		return
	}
	var value [9]byte
	copy(value[:], text[start:start+9])
	for index, character := range value {
		if character >= 'a' && character <= 'z' {
			value[index] = character - ('a' - 'A')
		}
	}
	if !singaporeIDValid(value[:]) || !near.names(EntitySingaporeNationalID, start, start+9) {
		return
	}
	found.add(start, start+9, EntitySingaporeNationalID, 78)
}

func detectGermanyHealthInsuranceAt(text []byte, near *numberContext, start int, found *matchList) {
	const length = 10
	if start+length > len(text) || !valueEnds(text, start+length) {
		return
	}
	value := text[start : start+length]
	if !germanyHealthInsuranceValid(value) || !near.names(EntityGermanyHealthInsurance, start, start+length) {
		return
	}
	found.add(start, start+length, EntityGermanyHealthInsurance, 79)
}

func detectUSMedicareIDAt(text []byte, near *numberContext, start int, found *matchList) {
	for _, length := range [...]int{13, 11} {
		if start+length > len(text) || !valueEnds(text, start+length) {
			continue
		}
		value := text[start : start+length]
		if usMedicareIDValid(value) && near.names(EntityUSMedicareID, start, start+length) {
			found.add(start, start+length, EntityUSMedicareID, 79)
			return
		}
	}
}

// germanySocialSecurityTexts are how the number is written: without spaces, and as a social security card
// prints it, 15 070649 C 103.
var germanySocialSecurityTexts = [...]string{"00000000A000", "00 000000 A 000"}

func detectGermanySocialSecurityAt(text []byte, near *numberContext, start int, found *matchList) {
	var compact [12]byte
	for _, pattern := range germanySocialSecurityTexts {
		end := start + len(pattern)
		if end > len(text) || !valueEnds(text, end) {
			continue
		}
		value := compact[:0]
		for index := range len(pattern) {
			if character := text[start+index]; pattern[index] != ' ' {
				value = append(value, character)
			} else if character != ' ' {
				break
			}
		}
		if germanySocialSecurityValid(value) && near.names(EntityGermanySocialSecurity, start, end) {
			found.add(start, end, EntityGermanySocialSecurity, 79)
			return
		}
	}
}

func singaporeIDValid(value []byte) bool {
	if len(value) != 9 || !containsByte([]byte("STFGM"), value[0]) || !isASCIILetter(value[8]) {
		return false
	}
	weights := [...]int{2, 7, 6, 5, 4, 3, 2}
	sum := 0
	for index, weight := range weights {
		if !isASCIIDigit(value[index+1]) {
			return false
		}
		sum += int(value[index+1]-'0') * weight
	}
	var checks string
	switch value[0] {
	case 'S':
		checks = "JZIHGFEDCBA"
	case 'T':
		sum += 4
		checks = "JZIHGFEDCBA"
	case 'F':
		checks = "XWUTRQPNMLK"
	case 'G':
		sum += 4
		checks = "XWUTRQPNMLK"
	case 'M':
		sum += 3
		checks = "KLJNPQRTUWX"
	}
	return checks[sum%11] == value[8]
}

func detectFinlandIDAt(text []byte, near *numberContext, start int, found *matchList) {
	if start+11 > len(text) || !valueEnds(text, start+11) {
		return
	}
	value := text[start : start+11]
	// Digits alone can also be a date and a counter.
	if !finlandIDValid(value) || !isASCIILetter(value[6]) && !isASCIILetter(value[10]) && !near.names(EntityFinlandPersonalID, start, start+11) {
		return
	}
	found.add(start, start+11, EntityFinlandPersonalID, 78)
}

func finlandIDValid(value []byte) bool {
	if len(value) != 11 {
		return false
	}
	var normalized [11]byte
	copy(normalized[:], value)
	for index, character := range normalized {
		if character >= 'a' && character <= 'z' {
			normalized[index] = character - ('a' - 'A')
		}
	}
	value = normalized[:]
	century := 0
	switch value[6] {
	case '+':
		century = 1800
	case '-', 'Y', 'X', 'W', 'V', 'U':
		century = 1900
	case 'A', 'B', 'C', 'D', 'E', 'F':
		century = 2000
	default:
		return false
	}
	for index := 0; index < 10; index++ {
		if index != 6 && !isASCIIDigit(value[index]) {
			return false
		}
	}
	year := century + decimalPrefix(value[4:6], 2)
	month := decimalPrefix(value[2:4], 2)
	day := decimalPrefix(value[:2], 2)
	if !validCalendarMonthDay(year, month, day) {
		return false
	}
	number := decimalPrefix(value[:6], 6)*1000 + decimalPrefix(value[7:10], 3)
	check := value[10]
	if check >= 'a' {
		check -= 'a' - 'A'
	}
	const checks = "0123456789ABCDEFHJKLMNPRSTUVWXY"
	return checks[number%31] == check
}

func detectChinaIDAt(text []byte, start int, found *matchList) {
	if start+18 > len(text) || !valueEnds(text, start+18) {
		return
	}
	value := text[start : start+18]
	if !chinaResidentIDValid(value) {
		return
	}
	found.add(start, start+18, EntityChinaResidentID, 78)
}
