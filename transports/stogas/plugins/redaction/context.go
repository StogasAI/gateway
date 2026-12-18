package redaction

import (
	"bytes"
	"iter"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Many numbers look alike, so most are read as personal data only near a word that names them, such as
// "ssn". contextBefore and contextAfter are how many bytes before and after a number that word can be.
const (
	contextBefore = 72
	contextAfter  = 40
)

// contextTerms holds the words that name each kind of number, in the languages of the people who have it.
var contextTerms = newWordTable(map[Entity][]string{
	EntityPhone: {"phone", "telephone", "cellphone", "smartphone", "landline", "tel", "mobile", "mob", "fax", "gsm", "sms", "whatsapp", "wa.me",
		"téléphone", "tél", "telefon", "telefonnummer", "mobilnummer", "handy", "handynummer", "rufnummer", "teléfono", "telefono", "móvil",
		"movil", "celular", "telefone", "telemóvel", "cellulare", "telefoon", "telefoonnummer", "mobiel", "puhelin", "matkapuhelin", "tlf", "telefonnr",
		"komórka", "komórkowy", "телефон", "тел", "моб", "мобильный", "τηλέφωνο", "κινητό", "điện thoại", "telepon", "ponsel",
		"电话", "电话号码", "手机", "手机号", "電話", "電話番号", "電話號碼", "手機", "携帯", "전화", "전화번호", "휴대폰", "휴대전화", "핸드폰",
		"โทร", "โทรศัพท์", "เบอร์โทร", "เบอร์", "มือถือ", "هاتف", "الهاتف", "جوال", "موبايل", "טלפון", "נייד", "फ़ोन", "फोन", "मोबाइल"},
	EntityPaymentCard: {"card", "creditcard", "pan", "visa", "mastercard", "amex", "discover", "jcb", "diners", "maestro", "unionpay",
		"tarjeta", "carte", "karte", "kreditkarte", "kartennummer", "kreditkartennummer", "carta di credito", "cartão", "cartao", "kaart", "kort",
		"kortnummer", "karta", "карта", "карты", "kart", "卡号", "卡號", "银行卡", "信用卡", "カード", "카드", "บัตร"},
	EntityUSSSN:                  {"ssn", "social security", "seguro social"},
	EntityUSITIN:                 {"itin", "taxpayer identification"},
	EntityUSRoutingNumber:        {"aba", "routing number", "routing transit", "routing no", "rtn"},
	EntityUSNPI:                  {"npi", "provider identifier"},
	EntityUSMedicareID:           {"medicare", "mbi", "beneficiary", "cms", "medicaid", "hicn"},
	EntityCanadaSIN:              {"sin", "social insurance", "nas", "assurance sociale"},
	EntityUKNHS:                  {"nhs", "national health service"},
	EntityUKNINO:                 {"nino", "national insurance", "ni number", "ni no"},
	EntityAustraliaTFN:           {"tfn", "tax file number"},
	EntityAustraliaABN:           {"abn", "australian business number"},
	EntityAustraliaACN:           {"acn", "australian company number"},
	EntityAustraliaMedicare:      {"medicare"},
	EntityIndiaAadhaar:           {"aadhaar", "aadhar", "adhaar", "uidai", "आधार"},
	EntityBrazilCPF:              {"cpf", "cadastro de pessoas"},
	EntityBrazilCNPJ:             {"cnpj", "cadastro nacional"},
	EntitySpainDNI:               {"dni", "nif", "nie", "extranjero", "spanish national id", "documento nacional de identidad", "identificación"},
	EntityItalyVAT:               {"partita iva", "piva", "p.iva", "p. iva", "italian vat"},
	EntityPolandPESEL:            {"pesel"},
	EntityKoreaRRN:               {"rrn", "resident registration", "주민등록번호", "주민번호", "frn", "foreigner registration", "외국인등록번호"},
	EntityKoreaBusinessNumber:    {"korean brn", "business registration number", "사업자등록번호", "사업자번호"},
	EntityThailandNationalID:     {"tnin", "thai national id", "เลขประจำตัวประชาชน", "เลขบัตรประชาชน", "รหัสปชช", "บัตรประชาชน"},
	EntitySingaporeNationalID:    {"nric", "fin", "singapore id"},
	EntityIsraelNationalID:       {"israeli id", "identity number", "teudat zehut", "תעודת זהות", "מספר זהות"},
	EntitySouthAfricaID:          {"south african id", "rsa id", "za id", "identity number", "permanent resident number", "refugee id"},
	EntityTurkeyNationalID:       {"tckn", "tc kimlik", "t.c. kimlik", "kimlik no", "kimlik numarası", "turkish id", "türk kimlik"},
	EntityGermanyTaxID:           {"steueridentifikationsnummer", "steuerliche identifikationsnummer", "steuer-identifikationsnummer", "steuer-id", "steuerid", "idnr", "id-nr", "german tax id"},
	EntityGermanyHealthInsurance: {"kvnr", "krankenversicherungsnummer", "krankenversichertennummer", "versichertennummer", "krankenkasse", "gesundheitskarte", "gkv", "egk"},
	EntityFinlandPersonalID:      {"hetu", "henkilötunnus", "henkilotunnus", "personbeteckning", "finnish personal id"},
	EntityGermanySocialSecurity: {"rentenversicherungsnummer", "sozialversicherungsnummer", "rvnr", "svnr", "sv-nummer",
		"deutsche rentenversicherung", "sozialversicherungsausweis", "german social security"},
	EntitySwedenPersonalID: {"personnummer", "personnr", "svensk id", "swedish personal id", "samordningsnummer"},
	EntityNigeriaNIN:       {"nigerian nin", "nigeria nin", "nimc", "nigeria id", "nigerian identification", "nigerian national identification number"},
})

// wordTable holds words that name something, by their first byte in either case. A space or a hyphen in
// one stands for any run of spaces, tabs, hyphens and underscores.
type wordTable [256][]labelWord

type labelWord struct {
	text   string
	entity Entity
}

func newWordTable(words map[Entity][]string) *wordTable {
	var table wordTable
	for entity, texts := range words {
		for _, text := range texts {
			first, _ := utf8.DecodeRuneInString(text)
			lower, upper := string(first)[0], string(unicode.ToUpper(first))[0]
			table[lower] = append(table[lower], labelWord{text, entity})
			if upper != lower && first >= utf8.RuneSelf {
				table[upper] = append(table[upper], labelWord{text, entity})
			}
		}
	}
	return &table
}

// numberContext finds what names the numbers of one text. A detector asks about numbers in the order in
// which they start, so the text is read once, however many numbers it holds.
type numberContext struct {
	text    []byte
	matches *matchList
	next    int
	// found holds the words that the surroundings of the current or a later number can hold.
	found []foundTerm
	// start, end and named keep the last answer: the kinds that the words near text[start:end] name. unsure
	// are those that only words name that a placeholder can still hold.
	start, end    int
	named, unsure entityMask
	// last is where the last named number of each kind ended, and headed whether the heading of its column
	// named the last phone number.
	last   [entityCustom + 1]int
	headed bool
	tables tables
}

func newNumberContext(text []byte, matches *matchList) *numberContext {
	return &numberContext{text: text, matches: matches, tables: tables{names: numberHeading}}
}

// heading reports whether the heading of the column of the number at start names entity.
func (c *numberContext) heading(entity Entity, start int) bool {
	return entityMask(c.tables.heading(c.text, start).named).has(entity)
}

// numberHeading returns the kinds that the words of a heading name.
func numberHeading(heading []byte) uint64 {
	named := entityMask(0)
	for position := range heading {
		for entity, end := range contextTerms.at(heading, position) {
			if entity != EntityPhone || !namesOtherNumber(heading[end:]) {
				named |= maskOf(entity)
			}
		}
	}
	return uint64(named)
}

type foundTerm struct {
	start, end int
	entity     Entity
	// open says that the text ends in what can still become a placeholder that holds the word.
	open bool
}

// names reports whether a word near text[start:end] names entity, or the heading of its column, or the
// number before it that has such a name is near. The caller has checked everything else about the number.
func (c *numberContext) names(entity Entity, start, end int) bool {
	if c.start != start || c.end != end {
		c.start, c.end = start, end
		c.named, c.unsure = c.near(max(0, start-contextBefore), min(len(c.text), end+contextAfter))
	}
	if c.unsure.has(entity) {
		c.matches.mayStart(start)
	}
	if !c.named.has(entity) && (c.last[entity] == 0 || start-c.last[entity] > contextBefore) && !c.heading(entity, start) {
		if end+contextAfter+utf8.UTFMax >= len(c.text) {
			// The word can still follow.
			c.matches.mayStart(start)
		}
		return false
	}
	c.last[entity] = end
	return true
}

// labelsPhone reports whether a word right before the number at start names a phone number, as in "Tel.: ",
// "phone_number=" and {"phones":[{"value":", or the heading of its column does. The next number of a list,
// as in "Tel. 020 7946 0123 or 07700 900123", has the same label.
func (c *numberContext) labelsPhone(start int) bool {
	if last := c.last[EntityPhone]; last > 0 {
		between := c.text[min(last, start):start]
		if start < last {
			return false
		}
		// A heading names one cell and not the next.
		if len(between) <= longestLabelGap && listSeparator(between) && !(c.headed && bytes.ContainsAny(between, columnDelimiters+"\n")) {
			return true
		}
	}
	c.near(max(0, start-contextBefore), start)
	for _, term := range c.found {
		if term.entity == EntityPhone && term.end <= start && labelReaches(c.text[term.end:start]) {
			c.headed = false
			return true
		}
	}
	c.headed = c.heading(EntityPhone, start)
	return c.headed
}

// phone records that the number from start to end is a phone number, for the next one of a list.
func (c *numberContext) phone(start, end int) {
	if c.labelsPhone(start) {
		c.last[EntityPhone] = end
	}
}

// longestLabelGap is how many characters, without spaces, can stand between a label and its number.
const longestLabelGap = 24

// labelReaches reports whether the number after gap is the one that the label before gap names: no other
// value and no word that says otherwise stands between them.
func labelReaches(gap []byte) bool {
	// In {"type":"mobile","number":" the next member has the number.
	if comma := bytes.IndexByte(gap, ','); comma >= 0 {
		if key := bytes.Trim(gap[comma+1:], " \t\r\n\":"); string(bytes.Trim(gap[:comma], " \"")) != "" || string(key) != "number" && string(key) != "value" {
			return false
		}
		gap = gap[comma+1:]
	}
	length, words, lines, last := 0, false, 0, byte(0)
	for _, character := range gap {
		switch {
		case isASCIIDigit(character) || bytes.IndexByte([]byte(",;}]"), character) >= 0:
			return false
		case character == '\n':
			if lines++; lines > 1 && words && last != ':' {
				// An empty line after a sentence starts another subject.
				return false
			}
		case !unicode.IsSpace(rune(character)):
			length++
			words, lines, last = words || isASCIILetter(character) || character >= utf8.RuneSelf, 0, character
		}
	}
	return length <= longestLabelGap && !namesOtherNumber(gap)
}

// listSeparator reports whether text holds only what stands between two items of a list.
func listSeparator(text []byte) bool {
	word := bytes.TrimFunc(text, func(character rune) bool { return !unicode.IsLetter(character) && !unicode.IsNumber(character) })
	if len(word) == 0 {
		return true
	}
	switch strings.ToLower(string(word)) {
	case "or", "and", "ou", "et", "e", "oder", "und", "o", "y", "u", "of", "en", "eller", "och", "og", "tai", "ja", "lub", "i", "или", "и",
		"veya", "ve", "または", "と", "或", "和", "또는", "및", "หรือ", "และ", "أو", "و", "या", "और":
		return true
	}
	return false
}

// namesOtherNumber reports whether the last word after a label says that it names something else, as in
// phone_id, phoneVerifiedAt, {"phone":{"id": and "mobile users".
func namesOtherNumber(text []byte) bool {
	text = bytes.TrimRightFunc(text, func(character rune) bool { return !unicode.IsLetter(character) })
	start := len(text)
	for start > 0 && isASCIILetter(text[start-1]) && (start == len(text) || sameWord(text, start)) {
		start--
	}
	switch strings.ToLower(string(text[start:])) {
	case "id", "ids", "code", "count", "total", "users", "visits", "sales", "revenue", "orders", "calls", "version", "date", "time", "timestamp":
		return true
	case "at":
		// The end of a key, and not of "call my phone at".
		return start > 0 && (text[start-1] == '_' || isASCIILetter(text[start-1]))
	}
	return false
}

// near returns the kinds that the words in text[from:to] name.
func (c *numberContext) near(from, to int) (named, unsure entityMask) {
	kept := c.found[:0]
	for _, term := range c.found {
		if term.start >= from {
			kept = append(kept, term)
		}
	}
	c.found = kept
	for c.next = max(c.next, from); c.next < to; c.next++ {
		c.read(c.next)
	}
	sure := entityMask(0)
	for _, term := range c.found {
		if term.end <= to {
			named |= maskOf(term.entity)
			if !term.open {
				sure |= maskOf(term.entity)
			}
		}
	}
	return named, named &^ sure
}

// read adds the terms that start at position.
func (c *numberContext) read(position int) {
	for entity, end := range contextTerms.at(c.text, position) {
		inside, open := contextInsidePlaceholder(c.text, position)
		if inside {
			return
		}
		c.found = append(c.found, foundTerm{start: position, end: end, entity: entity, open: open})
	}
}

// at yields what the words that start at position name, and where they end.
func (t *wordTable) at(text []byte, position int) iter.Seq2[Entity, int] {
	return func(yield func(Entity, int) bool) {
		words := t[lowerASCII(text[position])]
		if len(words) == 0 || sameWord(text, position) && !afterEscape(text, position) {
			return
		}
		for _, term := range words {
			end, ok := contextTermEnd(text, position, term.text)
			if ok && end < len(text) && lowerASCII(text[end]) == 's' && !sameWord(text, end+1) {
				// Several of them.
				end++
			}
			if ok && !sameWord(text, end) && !yield(term.entity, end) {
				return
			}
		}
	}
}

// sameWord reports whether the characters before and at position are in one word. A key joins its words
// without a space, as in creditCardNumber and SSNValue, and a name such as iPhone is one word.
func sameWord(text []byte, position int) bool {
	if position == 0 || position >= len(text) || !isASCIIAlphanumeric(text[position-1]) || !isASCIIAlphanumeric(text[position]) {
		return false
	}
	if !isASCIIUpper(text[position]) || isASCIIDigit(text[position-1]) {
		return true
	}
	if isASCIIUpper(text[position-1]) {
		return position+1 == len(text) || !isASCIILetter(text[position+1]) || isASCIIUpper(text[position+1])
	}
	return position == 1 || !isASCIILetter(text[position-2])
}

// contextInsidePlaceholder reports whether a placeholder holds position, and whether the text ends in what
// can still become one that does. A placeholder describes an earlier match and is no word of the source.
// This affects context only: what is around it is still redacted.
func contextInsidePlaceholder(text []byte, position int) (inside, open bool) {
	for start := position; start >= max(0, position-64); start-- {
		if text[start] == '>' {
			return false, false
		}
		if text[start] != '<' {
			continue
		}
		for entity := EntityEmail; entity <= entityCustom; entity++ {
			value := placeholder(entity)
			if rest := text[start:]; len(rest) >= len(value) {
				if string(rest[:len(value)]) == value {
					return true, false
				}
			} else if string(rest) == value[:len(rest)] {
				open = true
			}
		}
		return false, open
	}
	return false, false
}

// contextTermEnd returns where the term that text holds at start ends, in any case of its letters.
func contextTermEnd(text []byte, start int, term string) (int, bool) {
	position := start
	for index := 0; index < len(term); {
		if contextSeparator(term[index]) {
			for index < len(term) && contextSeparator(term[index]) {
				index++
			}
			if position >= len(text) || !contextSeparator(text[position]) {
				return start, false
			}
			for position < len(text) && contextSeparator(text[position]) {
				position++
			}
			continue
		}
		if position >= len(text) {
			return start, false
		}
		if term[index] < utf8.RuneSelf {
			if lowerASCII(text[position]) != term[index] {
				return start, false
			}
			position++
			index++
			continue
		}
		want, wantWidth := utf8.DecodeRuneInString(term[index:])
		character, width := utf8.DecodeRune(text[position:])
		if character != want && unicode.ToLower(character) != want {
			return start, false
		}
		position += width
		index += wantWidth
	}
	return position, true
}

func contextSeparator(value byte) bool {
	return value == ' ' || value == '\t' || value == '_' || value == '-'
}
