package redaction

import (
	"slices"
)

// Each country, and each kind of document in it, writes the numbers of passports, driver's licenses, identity
// cards, tax and company registrations, vehicles and health records its own way, and each bank its account
// numbers, so only the label right before such a value tells it: "Passport No.: C01X00T47",
// {"drivers_license":"S530-460-53-140-0"}, "VAT number: GB123456789" and "Acct # 12345678". A word near it
// is not enough, because these labels also start the names of other fields, such as "passport expiry", and
// stand beside other values, such as the date of issue.

const (
	// A value of fewer than 6 characters after such a label is more often a year, a count or a postal
	// code, and the longest numbers in use, such as the CLABE of a Mexican bank account and the CURP of a
	// Mexican citizen, have 18.
	shortestDocumentNumber = 6
	longestDocumentNumber  = 18
	// A slash joins the groups of a number of 10 digits or more, such as the German tax number
	// 181/815/08155, and the groups of dates, years and fractions, which have fewer.
	fewestSlashedDigits = 10
	// labeledPriority ranks the values that only a label tells below every value that its format tells.
	labeledPriority = 70
)

// documentEntities are the kinds whose numbers detectDocumentNumberAt finds, in the order in which one label
// wins over another before the same value, as in "passport or ID card number:".
var (
	documentEntities = [...]Entity{EntityPassport, EntityDriverLicense, EntityIDCard, EntityTaxNumber,
		EntityCompanyRegistrationNumber, EntityVehicleIdentificationNumber, EntityHealthRecordNumber,
		EntityGermanyPhysicianNumber, EntityGermanyPracticeNumber}
	documentEntityMask = maskOf(documentEntities[:]...)
)

// detectDocumentNumberAt finds the number at start of a document, a registration or a record that the label
// right before it names.
func detectDocumentNumberAt(text []byte, near *numberContext, start int, found *matchList, enabled entityMask) {
	labeled := near.labelCandidates(enabled&documentEntityMask, start)
	if labeled == 0 {
		return
	}
	end, ok := documentNumberEnd(text, start)
	if !ok {
		return
	}
	if found.growing && len(text)-end <= 1 {
		// A digit after a point or a comma makes it an amount.
		found.mayStart(start)
	}
	for _, entity := range documentEntities {
		if labeled.has(entity) && near.labels(entity, start) {
			near.record(entity, end)
			found.add(start, end, entity, labeledPriority)
			return
		}
	}
}

// documentNumberEnd returns where the number of a document that starts at start ends: letters and digits in
// one case, at least 2 of them digits, in groups that one space, hyphen or slash separates, each with a digit
// or, after the first, of one letter, as in 12345678 Z. A group of letters after it, as in "X1234567 expires",
// is no part of it, and a value that is too long for a number, such as a UUID, or that is an amount, such as
// 123456.78, is none.
func documentNumberEnd(text []byte, start int) (int, bool) {
	var compact [longestDocumentNumber]byte
	count, digits, end := 0, 0, start
	lower, upper, slashes := false, false, false
	for position := start; ; position++ {
		group := readNumberGroup(text, position, len(compact))
		size := group.end - position
		if group.digits == 0 && (position == start || size > 1) || group.lower && (upper || group.upper) || group.upper && lower {
			if position == start {
				return 0, false
			}
			break
		}
		if count+size > len(compact) {
			return 0, false
		}
		copy(compact[count:], text[position:group.end])
		count, digits, end = count+size, digits+group.digits, group.end
		lower, upper = lower || group.lower, upper || group.upper
		position = group.end
		if position+1 >= len(text) || !groupSeparator(text[position]) || !isASCIIAlphanumeric(text[position+1]) {
			break
		}
		slashes = slashes || text[position] == '/'
	}
	value := text[start:end]
	if count < shortestDocumentNumber || digits < 2 || slashes && digits < fewestSlashedDigits || !valueEnds(text, end) ||
		amountEnds(text, end) || allEqual(compact[:count]) || (len(value) == 8 || len(value) == 10) && startsWithDate(value) {
		return 0, false
	}
	return end, true
}

// numberGroup is one group of letters and digits in a number.
type numberGroup struct {
	end, digits  int
	lower, upper bool
}

// readNumberGroup reads the group that starts at start, and one longer than longest no further than
// one character past that.
func readNumberGroup(text []byte, start, longest int) numberGroup {
	group := numberGroup{end: start}
	for ; group.end < len(text) && group.end-start <= longest && isASCIIAlphanumeric(text[group.end]); group.end++ {
		switch character := text[group.end]; {
		case isASCIIDigit(character):
			group.digits++
		case isASCIIUpper(character):
			group.upper = true
		default:
			group.lower = true
		}
	}
	return group
}

// groupSeparator reports whether character separates two groups of a number.
func groupSeparator(character byte) bool {
	return character == ' ' || character == '-' || character == '/'
}

// amountEnds reports whether the digits before position go on after a point or a comma, as in 123456.78.
func amountEnds(text []byte, position int) bool {
	return position+1 < len(text) && (text[position] == '.' || text[position] == ',') && isASCIIDigit(text[position+1])
}

// The shortest and the longest license plate, without spaces and hyphens, and the most letters in one group of
// one.
const (
	shortestLicensePlate = 5
	longestLicensePlate  = 10
	mostPlateLetters     = 4
)

// detectLicensePlateAt finds the license plate at start that the label right before it names.
func detectLicensePlateAt(text []byte, near *numberContext, start int, found *matchList) {
	if near.labelCandidates(maskOf(EntityLicensePlate), start) == 0 {
		return
	}
	end, ok := licensePlateEnd(text, start)
	if !ok {
		return
	}
	if found.growing && len(text)-end <= 1 {
		found.mayStart(start)
	}
	if near.labels(EntityLicensePlate, start) {
		near.record(EntityLicensePlate, end)
		found.add(start, end, EntityLicensePlate, labeledPriority)
	}
}

// plateStarts reports whether word, which has a digit when digit is true, can be the first group of a license
// plate: it has a digit, or it is up to 4 capitals.
func plateStarts(word []byte, digit bool) bool {
	if len(word) > longestLicensePlate {
		return false
	}
	if digit {
		return true
	}
	if len(word) > mostPlateLetters {
		return false
	}
	for _, character := range word {
		if !isASCIIUpper(character) {
			return false
		}
	}
	return true
}

// licensePlateEnd returns where the license plate that starts at start ends: 5 to 10 letters and digits in
// one case, at least one a digit, in groups that one space or hyphen separates, as in AB12 CDE, B-MW 1234 and
// MH 12 AB 1234. A group of letters alone has at most 4 capitals, so a word after the plate is no part of it.
func licensePlateEnd(text []byte, start int) (int, bool) {
	count, digits, end := 0, 0, start
	lower, upper := false, false
	for position := start; ; position++ {
		group := readNumberGroup(text, position, longestLicensePlate)
		size := group.end - position
		if group.digits == 0 && (group.lower || size > mostPlateLetters) || group.lower && (upper || group.upper) || group.upper && lower {
			if position == start {
				return 0, false
			}
			break
		}
		if count+size > longestLicensePlate {
			return 0, false
		}
		count, digits, end = count+size, digits+group.digits, group.end
		lower, upper = lower || group.lower, upper || group.upper
		position = group.end
		if position+1 >= len(text) || text[position] != ' ' && text[position] != '-' || !isASCIIAlphanumeric(text[position+1]) {
			break
		}
	}
	value := text[start:end]
	if count < shortestLicensePlate || digits == 0 || !valueEnds(text, end) || amountEnds(text, end) ||
		(len(value) == 8 || len(value) == 10) && startsWithDate(value) {
		return 0, false
	}
	return end, true
}

// detectIndiaGSTINAt finds the Indian GST identification number that is the word from start to end, as in
// 27AAPFU0939F1ZV. Its letters are in one case, and in capitals, as it is issued, it needs no word near it that
// names it.
func detectIndiaGSTINAt(text []byte, near *numberContext, start, end int, found *matchList) {
	if end-start != 15 {
		return
	}
	var value [15]byte
	upper, lower := false, false
	for index, character := range text[start:end] {
		upper = upper || isASCIIUpper(character)
		lower = lower || isASCIILetter(character) && !isASCIIUpper(character)
		value[index] = upperASCII(character)
	}
	if upper && lower || !indiaGSTINValid(value[:]) || lower && !near.names(EntityTaxNumber, start, end) {
		return
	}
	found.add(start, end, EntityTaxNumber, 78)
}

// detectUKDrivingLicenceAt finds the number of a British driving licence that is the word from start to end,
// as in MORGA753116SM9IJ. Its structure tells it without a label.
func detectUKDrivingLicenceAt(text []byte, start, end int, found *matchList) {
	if end-start == 16 && ukDrivingLicenceValid(text[start:end]) {
		found.add(start, end, EntityDriverLicense, 78)
	}
}

// detectCommercialRegisterAt finds the number of an entry in a German commercial register that the word from
// start to end begins, as in "HRB 12345" and HRA98765: HRA for a sole trader or a partnership, HRB for a
// company, and up to 6 digits.
func detectCommercialRegisterAt(text []byte, start, end int, found *matchList) {
	if end-start < 3 || text[start] != 'H' || text[start+1] != 'R' || text[start+2] != 'A' && text[start+2] != 'B' {
		return
	}
	number := start + 3
	if number == end {
		if number+1 >= len(text) || text[number] != ' ' {
			return
		}
		number++
	}
	numberEnd := number
	for numberEnd < len(text) && numberEnd-number < 6 && isASCIIDigit(text[numberEnd]) {
		numberEnd++
	}
	if numberEnd == number || !valueEnds(text, numberEnd) || amountEnds(text, numberEnd) {
		return
	}
	if found.growing && len(text)-numberEnd <= 1 {
		found.mayStart(start)
	}
	found.add(start, numberEnd, EntityCompanyRegistrationNumber, labeledPriority)
}

// detectSWIFTCodeAt finds the business identifier code (BIC) of a bank that is the word from start to end
// and that the label right before it names, as in "SWIFT: DEUTDEFF500": in capitals, a prefix of 4 letters or
// digits, the country, a location of 2 and an optional branch of 3 (ISO 9362).
func detectSWIFTCodeAt(text []byte, near *numberContext, start, end int, found *matchList) {
	if length := end - start; length != 8 && length != 11 {
		return
	}
	for _, character := range text[start:end] {
		if !isASCIIUpper(character) && !isASCIIDigit(character) {
			return
		}
	}
	if !isoCountry(text[start+4:start+6]) || !near.labels(EntitySWIFTCode, start) {
		return
	}
	near.record(EntitySWIFTCode, end)
	found.add(start, end, EntitySWIFTCode, labeledPriority)
}

// detectIndiaPANAt finds the Indian permanent account number that is the word from start to end: 5 letters,
// 4 digits and a letter, of which the fourth tells the kind of holder, as in ABCPE1234F. In capitals, as the
// card prints it, it needs no word near it that names it.
func detectIndiaPANAt(text []byte, near *numberContext, start, end int, found *matchList) {
	if end-start != 10 {
		return
	}
	value := text[start:end]
	upper := isASCIIUpper(value[0])
	for index, character := range value {
		if letter := index < 5 || index == 9; letter && (!isASCIILetter(character) || isASCIIUpper(character) != upper) ||
			!letter && !isASCIIDigit(character) {
			return
		}
	}
	if !slices.Contains([]byte("ABCFGHJKLPT"), upperASCII(value[3])) || string(value[5:9]) == "0000" || !upper && !near.names(EntityIndiaPAN, start, end) {
		return
	}
	found.add(start, end, EntityIndiaPAN, 78)
}

// detectIndiaVoterIDAt finds the number of an Indian voter card (EPIC) that is the word from start to end: 3
// letters and 7 digits in one case, near a word that names it.
func detectIndiaVoterIDAt(text []byte, near *numberContext, start, end int, found *matchList) {
	if end-start != 10 {
		return
	}
	value := text[start:end]
	upper := isASCIIUpper(value[0])
	for _, character := range value[:3] {
		if !isASCIILetter(character) || isASCIIUpper(character) != upper {
			return
		}
	}
	if !allASCIIDigits(value[3:]) || allEqual(value[3:]) || !near.names(EntityIndiaVoterID, start, end) {
		return
	}
	found.add(start, end, EntityIndiaVoterID, 78)
}

// detectSingaporeUENAt finds the unique entity number of a Singapore business, company or other entity that
// is the word from start to end, near a word that names it.
func detectSingaporeUENAt(text []byte, near *numberContext, start, end int, found *matchList) {
	length := end - start
	if length != 9 && length != 10 || !isASCIIDigit(text[start+1]) {
		return
	}
	var value [10]byte
	for index, character := range text[start:end] {
		value[index] = upperASCII(character)
	}
	if !singaporeUENValid(value[:length]) || !near.names(EntitySingaporeUEN, start, end) {
		return
	}
	found.add(start, end, EntitySingaporeUEN, 78)
}

// detectUSDEAAt finds the registration number that the US Drug Enforcement Administration gives a
// prescriber, which is the word from start to end, near a word that names it.
func detectUSDEAAt(text []byte, near *numberContext, start, end int, found *matchList) {
	if end-start != 9 || !isASCIIDigit(text[start+2]) {
		return
	}
	var value [9]byte
	for index, character := range text[start:end] {
		value[index] = upperASCII(character)
	}
	if !usDEAValid(value[:]) || !near.names(EntityUSDEA, start, end) {
		return
	}
	found.add(start, end, EntityUSDEA, 78)
}
