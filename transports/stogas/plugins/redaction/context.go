package redaction

import (
	"bytes"
	"cmp"
	"iter"
	"slices"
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
	EntityUKUTR:            {"utr", "unique taxpayer reference", "taxpayer reference", "self assessment", "hmrc reference"},
	EntityUSDEA:            {"dea", "drug enforcement administration", "prescriber"},
	EntitySingaporeUEN:     {"uen", "unique entity number", "acra", "business registration"},
	EntityIndiaPAN:         {"pan", "permanent account number", "पैन", "स्थायी खाता संख्या"},
	EntityIndiaVoterID:     {"voter id", "voter card", "voter", "epic", "electoral photo identity card", "elector's photo identity card", "मतदाता पहचान पत्र", "वोटर आईडी"},
	// The words of a value that only the label right before it names (labels).
	EntityPassport: {"passport", "pasaporte", "passeport", "reisepass", "passnummer", "passaporto", "passaporte", "paspoort", "paszport",
		"passi", "паспорт", "pasaport", "paspor", "hộ chiếu", "護照", "护照", "旅券", "パスポート", "여권", "หนังสือเดินทาง", "جواز السفر",
		"جواز سفر", "דרכון", "पासपोर्ट"},
	EntityDriverLicense: {"driver's license", "driver’s license", "drivers license", "driver license", "driver's licence", "driver’s licence",
		"drivers licence", "driver licence", "driving licence", "driving license", "dl", "dln", "führerschein", "führerscheinnummer",
		"permis de conduire", "licencia de conducir", "licencia de manejo", "permiso de conducir", "carnet de conducir", "patente di guida",
		"carteira de motorista", "carteira de habilitação", "cnh", "carta de condução", "rijbewijs", "rijbewijsnummer", "prawo jazdy",
		"körkort", "kørekort", "førerkort", "ajokortti", "водительское удостоверение", "водительские права", "ehliyet", "sürücü belgesi",
		"運転免許証", "運転免許", "免許証", "운전면허증", "운전면허", "驾驶证", "驾照", "駕照", "駕駛執照", "ใบขับขี่", "giấy phép lái xe",
		"bằng lái", "رخصة القيادة", "רישיון נהיגה", "ड्राइविंग लाइसेंस"},
	EntityIDCard: {"id card", "identity card", "identity document", "personalausweis", "ausweis", "ausweisnummer", "carte d'identité",
		"carte nationale d'identité", "carta d'identità", "carta di identità", "cédula de identidad", "cédula", "identiteitskaart",
		"identiteitsbewijs", "dowód osobisty", "cartão de cidadão", "občanský průkaz", "henkilökortti", "személyi igazolvány", "kimlik kartı",
		"удостоверение личности", "身分證", "身份證", "身分証", "신분증", "บัตรประจำตัว", "بطاقة الهوية", "national id",
		"national identity number", "national identification number", "identity number", "citizen id", "burgerservicenummer", "bsn",
		"curp", "nir", "numéro de sécurité sociale", "マイナンバー", "個人番号", "umid", "unified multi-purpose id", "traffic register number"},
	EntityBankAccount: {"bank account", "account number", "account no", "acct", "a/c", "checking account", "savings account", "current account",
		"kontonummer", "konto", "numéro de compte", "n° de compte", "número de cuenta", "cuenta bancaria", "numero di conto", "conto corrente",
		"número da conta", "conta bancária", "rekeningnummer", "bankrekening", "numer konta", "номер счета", "номер счёта", "расчетный счет",
		"расчётный счёт", "hesap numarası", "口座番号", "銀行口座", "계좌번호", "银行账号", "银行账户", "账号", "帳號", "เลขที่บัญชี", "رقم الحساب",
		"מספר חשבון", "खाता संख्या"},
	EntitySWIFTCode: {"swift", "bic", "bank identifier code", "código swift", "código bic", "code swift", "code bic", "codice swift",
		"codice bic", "kod swift", "код swift"},
	EntityCardSecurityCode: {"cvv", "cvv2", "cvc", "cvc2", "csc", "cvn", "security code", "card verification", "código de seguridad",
		"code de sécurité", "cryptogramme", "kartenprüfnummer", "prüfnummer", "sicherheitscode", "codice di sicurezza", "código de segurança",
		"beveiligingscode", "セキュリティコード", "보안코드", "安全码", "安全碼"},
	EntityTaxNumber: {"tax id", "tax identification number", "taxpayer identification number", "taxpayer id", "tax number", "tax no",
		"tax reference", "tax reference number", "tax registration number", "tax file number", "tin", "ein", "fein",
		"employer identification number", "vat number", "vat no", "vat id", "vat registration number", "vat reg no", "gstin", "gst number",
		"gst no", "gst registration number", "income tax number", "steuernummer", "steuer-nr", "st-nr", "ust-idnr", "ust-id",
		"umsatzsteuer-identifikationsnummer", "numéro fiscal", "numéro de tva", "n° tva", "numéro d'identification fiscale",
		"número de identificación fiscal", "nif", "rfc", "cuit", "cuil", "rut", "ruc", "nit", "btw-nummer", "btw-id", "fiscaal nummer", "nip",
		"inn", "инн", "vergi numarası", "vergi kimlik numarası", "npwp", "mã số thuế", "税号", "纳税人识别号", "納稅識別號", "납세자번호",
		"เลขประจำตัวผู้เสียภาษี", "الرقم الضريبي", "מספר עוסק"},
	EntityCompanyRegistrationNumber: {"company number", "company no", "company registration number", "company registration no",
		"company reg no", "registered number", "organisationsnummer", "organisationsnr", "org.nr", "orgnr", "org nr", "organisation number",
		"organization number", "handelsregisternummer", "registernummer", "firmenbuchnummer", "kvk", "kvk-nummer", "siren", "siret", "rcs",
		"registro mercantil", "numero rea", "krs", "regon", "огрн", "cvr", "cvr-nummer", "y-tunnus", "法人番号", "统一社会信用代码",
		"cipc", "enterprise number"},
	EntityLicensePlate: {"license plate", "licence plate", "number plate", "plate number", "plate no", "registration plate",
		"vehicle registration number", "vehicle registration", "car registration", "rego", "kennzeichen", "kfz-kennzeichen",
		"nummernschild", "plaque d'immatriculation", "numéro d'immatriculation", "immatriculation", "matrícula", "número de placa",
		"placa del vehículo", "targa", "numero di targa", "kenteken", "numer rejestracyjny", "tablica rejestracyjna", "номерной знак",
		"госномер", "plaka", "车牌", "车牌号", "車牌", "ナンバープレート", "번호판", "차량번호", "ป้ายทะเบียน", "biển số xe", "nomor polisi",
		"plat nomor", "رقم اللوحة", "מספר רישוי", "वाहन नंबर"},
	EntityVehicleIdentificationNumber: {"vin", "vehicle identification number", "chassis number", "chassis no", "frame number",
		"fahrgestellnummer", "fahrzeug-identifizierungsnummer", "numéro de châssis", "número de bastidor", "número de chasis",
		"numero di telaio", "chassisnummer", "numer nadwozia", "номер кузова", "şasi numarası", "車台番号", "车架号", "車身號碼", "차대번호",
		"เลขตัวถัง", "số khung"},
	EntityHealthRecordNumber: {"mrn", "medical record number", "medical record no", "medical record", "patient id", "patient number",
		"patient no", "chart number", "member id", "member number", "member no", "subscriber id", "subscriber number", "insurance id",
		"insurance number", "policy number", "policy no", "health plan id", "claim number", "claim no", "claim id", "rx", "rx number",
		"prescription number", "prescription no", "prior authorization", "prior authorization number", "prior auth", "authorization number",
		"referral number", "health card number", "health card", "health number", "personal health number", "phn", "ohip", "ramq",
		"patientennummer", "patienten-id", "fallnummer", "versicherungsnummer", "mitgliedsnummer", "numéro de patient", "numéro de dossier",
		"numéro d'assuré", "número de paciente", "historia clínica", "número de afiliado", "número de póliza", "numero di cartella clinica",
		"patiëntnummer", "numer pacjenta", "номер полиса", "診察券番号", "病历号", "病歷號", "환자번호"},
	EntityGermanyPhysicianNumber: {"lanr", "lebenslange arztnummer", "arztnummer", "arzt-nr"},
	EntityGermanyPracticeNumber:  {"bsnr", "betriebsstättennummer", "betriebsstätten-nr", "praxisnummer"},
})

// wordTable holds words that name something, by their first byte in either case and then in the order of
// the byte after it, as followingByte returns it. A space or a hyphen in one stands for any run of spaces,
// tabs, hyphens and underscores.
type wordTable struct {
	words [256][]labelWord
	// spans holds, for each first byte that starts a word, where the words with each byte after it start
	// in words, and where the last ones end.
	spans [256]*[257]uint16
}

type labelWord struct {
	text   string
	entity Entity
	// next is the byte after the first in the text that the word can match there.
	next byte
}

func newWordTable(words map[Entity][]string) *wordTable {
	var table wordTable
	add := func(word labelWord, first, next byte) {
		word.next = next
		if words := table.words[first]; len(words) == 0 || words[len(words)-1] != word {
			table.words[first] = append(words, word)
		}
	}
	for entity, texts := range words {
		for _, text := range texts {
			word := labelWord{text: text, entity: entity}
			first, size := utf8.DecodeRuneInString(text)
			if first >= utf8.RuneSelf {
				// The text holds the word's first character in any case, with its own bytes.
				for _, variant := range caseVariants(first) {
					written := string(variant)
					add(word, written[0], written[1])
				}
				continue
			}
			second, _ := utf8.DecodeRuneInString(text[size:])
			if second < utf8.RuneSelf {
				add(word, byte(first), followingByte(byte(second)))
				continue
			}
			for _, variant := range caseVariants(second) {
				add(word, byte(first), string(variant)[0])
			}
		}
	}
	for first, words := range table.words {
		if len(words) == 0 {
			continue
		}
		slices.SortStableFunc(words, func(a, b labelWord) int { return cmp.Compare(a.next, b.next) })
		spans := new([257]uint16)
		for _, word := range words {
			spans[int(word.next)+1]++
		}
		for next := range 256 {
			spans[next+1] += spans[next]
		}
		table.spans[first] = spans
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
	// last is where the last named number of each kind ended, recorded holds the kinds that have one, and
	// headed those whose last value the heading of its column named.
	last             [entityCustom + 1]int
	recorded, headed entityMask
	tables           tables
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
			if labelNames(entity, heading[end:]) {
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
	c.record(entity, end)
	return true
}

// labels reports whether a word right before the value at start names entity, as in "Tel.: ",
// "phone_number=" and {"phones":[{"value":", or the heading of its column does. The next value of a list,
// as in "Tel. 020 7946 0123 or 07700 900123", has the same label, once record has noted the value before it.
func (c *numberContext) labels(entity Entity, start int) bool {
	if last := c.last[entity]; last > 0 {
		between := c.text[min(last, start):start]
		if start < last {
			return false
		}
		// A heading names one cell and not the next.
		if len(between) <= longestLabelGap && listSeparator(between) && !(c.headed.has(entity) && bytes.ContainsAny(between, columnDelimiters+"\n")) {
			return true
		}
	}
	c.near(max(0, start-contextBefore), start)
	for _, term := range c.found {
		if term.entity == entity && term.end <= start && labelReaches(entity, c.text[term.end:start]) &&
			(!commonWordLabels[strings.ToLower(string(c.text[term.start:term.end]))] || bytes.ContainsAny(c.text[term.end:start], `:=#"`)) {
			c.headed = c.headed.without(entity)
			return true
		}
	}
	if !c.heading(entity, start) {
		c.headed = c.headed.without(entity)
		return false
	}
	c.headed = c.headed.with(entity)
	return true
}

// labelCandidates returns the kinds in mask that labels can name at start: those that a word before it names,
// that a value before it has, or that the heading of its column names. They depend only on the text before
// start, so a value that none of them can name needs no more of the text.
func (c *numberContext) labelCandidates(mask entityMask, start int) entityMask {
	named, _ := c.near(max(0, start-contextBefore), start)
	return mask & (named | c.recorded | entityMask(c.tables.heading(c.text, start).named))
}

// record notes that a value of entity that labels named ends at end, for the next one of a list.
func (c *numberContext) record(entity Entity, end int) {
	c.last[entity] = end
	c.recorded = c.recorded.with(entity)
}

// labelsPhone reports whether labels names a phone number at start.
func (c *numberContext) labelsPhone(start int) bool { return c.labels(EntityPhone, start) }

// phone records that the number from start to end is a phone number, for the next one of a list.
func (c *numberContext) phone(start, end int) {
	if c.labelsPhone(start) {
		c.record(EntityPhone, end)
	}
}

// commonWordLabels are labels that are also common words, such as the German "ein" and the English "tin", so
// they name the value after them only with a colon, an equals sign, a number sign or a quote between them, as in
// EIN: 12-3456789 and {"tin":"123-456-789"}.
var commonWordLabels = wordSet("ein tin inn rut nit nip")

// longestLabelGap is how many characters, without spaces, can stand between a label and its number.
const longestLabelGap = 24

// labelReaches reports whether the value after gap is the one that the label of entity before gap names:
// no other value and no word that says otherwise stands between them.
func labelReaches(entity Entity, gap []byte) bool {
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
	return length <= longestLabelGap && labelNames(entity, gap)
}

// labelNames reports whether a label of entity names the value after what follows the label, up to the value
// or to the end of a heading. A word there can say that the label names something else, as in phone_id,
// passport_expiry and "account balance".
func labelNames(entity Entity, after []byte) bool {
	switch {
	case entity == EntityPhone:
		return !namesOtherNumber(after)
	case fieldEntityMask.has(entity):
		return fieldLabelNames(entity, after)
	}
	return true
}

// fieldEntityMask holds the kinds that are one field of a document, a card, an account or a record, whose
// label can also start the name of another field of it.
var fieldEntityMask = maskOf(EntityPassport, EntityDriverLicense, EntityIDCard, EntityBankAccount, EntitySWIFTCode,
	EntityCardSecurityCode, EntityTaxNumber, EntityCompanyRegistrationNumber, EntityLicensePlate, EntityVehicleIdentificationNumber,
	EntityHealthRecordNumber, EntityGermanyPhysicianNumber, EntityGermanyPracticeNumber)

// otherFields are the words that name another field of a document, a card or an account, whose value can
// look like its number: a date, an address, a phone number, an amount, another number of a bank account,
// a file, or a count or time of a record.
var otherFields = func() map[string]bool {
	words := map[string]bool{}
	for _, word := range strings.Fields(`expiry expires expired expiration exp issued issue issuing date dated valid validity until
		dob birth born birthday renewal renewed application appointment address street zip postal postcode phone mobile fax email
		office fee fees price cost amount balance limit total count version time timestamp routing sort transit iban branch pin
		photo picture image scan copy file url link name holder holders owner`) {
		words[word] = true
	}
	return words
}()

// fieldLabelNames reports whether a label of a document, a card or an account names the value after what
// follows it: no address stands there, as in /passport/12345678, and no word that names another field, as
// in passport_expiry: 2031-05-01, passportIssueDate and "account balance". The ID of a bank account is a
// record of it, such as bank_account_id, and its code is a ledger account.
func fieldLabelNames(entity Entity, after []byte) bool {
	if bytes.ContainsAny(after, "/@") {
		return false
	}
	for start := 0; start < len(after); {
		if !isASCIILetter(after[start]) {
			start++
			continue
		}
		end := start + 1
		for end < len(after) && isASCIILetter(after[end]) && !(isASCIIUpper(after[end]) && !isASCIIUpper(after[end-1])) {
			end++
		}
		word := strings.ToLower(string(after[start:end]))
		// The end of a key, such as passport_verified_at, and not of "account number at".
		key := start > 0 && (after[start-1] == '_' || isASCIILetter(after[start-1]))
		if otherFields[word] || key && word == "at" || entity == EntityBankAccount && (word == "id" || word == "ids" || word == "code") {
			return false
		}
		start = end
	}
	return true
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
	// The terms are in the order in which they start.
	gone := 0
	for gone < len(c.found) && c.found[gone].start < from {
		gone++
	}
	if gone > 0 {
		c.found = c.found[:copy(c.found, c.found[gone:])]
	}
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
		// Every word has two bytes at least.
		if position+1 >= len(text) {
			return
		}
		first, next := lowerASCII(text[position]), followingByte(text[position+1])
		spans := t.spans[first]
		if spans == nil || spans[next] == spans[int(next)+1] || sameWord(text, position) && !afterEscape(text, position) {
			return
		}
		for _, term := range t.words[first][spans[next]:spans[int(next)+1]] {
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

// caseVariants returns the characters that match the character of a word in a text: itself, and those
// whose small letter it is.
func caseVariants(character rune) []rune {
	variants := []rune{character}
	for other := unicode.SimpleFold(character); other != character; other = unicode.SimpleFold(other) {
		if unicode.ToLower(other) == character {
			variants = append(variants, other)
		}
	}
	return variants
}

// followingByte returns the byte after the first of a word as the word table compares it: in small letters,
// and a space for every separator.
func followingByte(value byte) byte {
	if contextSeparator(value) {
		return ' '
	}
	return lowerASCII(value)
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
