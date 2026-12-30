package redaction

import (
	"bytes"
	"math/bits"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A credential without a known format is found by the word that names it, as in "password: hunter2",
// API_KEY=… and "Bearer …". Source code and documents use the same words for variables, types and
// descriptions, as in "password: string", so most of this file tells a value from what only refers to one.

type credentialKind uint8

const (
	credentialNone credentialKind = iota
	// credentialPassword names a value that a person can choose, so it can be a word. The words of
	// credentialPass and credentialSQL have other meanings too, so more has to show that a value follows.
	credentialPassword
	credentialPass
	credentialSQL
	// credentialSecret, credentialToken and credentialKey name a random value. A token and a key can also be
	// an identifier, which a UUID is, and a key can be the name of one.
	credentialSecret
	credentialToken
	credentialKey
	// credentialBearer and credentialBasic are the schemes of an Authorization header.
	credentialBearer
	credentialBasic
	// credentialCookies names a list of values.
	credentialCookies
)

// credentialLabels holds what a whole word names, and credentialSuffixes what the last part of a longer
// word does, as in DB_PASSWORD, clientSecret and x-auth-token. Both hold the letters of the word alone.
var (
	credentialLabels = func() map[string]credentialKind {
		labels := map[string]credentialKind{}
		for kind, words := range map[credentialKind][]string{
			credentialPassword: {"password", "passwd", "pwd", "passphrase", "passcode", "passwordhash", "pgpassword", "sshpass", "storepass", "keypass",
				"passwort", "kennwort", "wachtwoord", "contrasena", "senha", "heslo", "haslo", "jelszo", "parola", "salasana", "passord", "losenord",
				"adgangskode", "kodeord", "sifre", "lozinka"},
			credentialSecret: {"secret", "secretkey", "apikey", "serviceapikey", "apitoken", "accesskey", "accesstoken", "authtoken", "clientsecret",
				"privatekey", "credential", "credentials", "databaseurl", "dburl", "connectionstring", "awssecretaccesskey", "awssessiontoken", "sastoken",
				"auth", "authorization", "xapikey", "accountkey", "xamzsignature", "xgoogsignature"},
			// SSWS is the scheme of Okta.
			credentialPass: {"pass"}, credentialToken: {"token"}, credentialBearer: {"bearer", "ssws"}, credentialBasic: {"basic"}, credentialCookies: {"cookie", "setcookie"},
		} {
			for _, word := range words {
				labels[word] = kind
			}
		}
		return labels
	}()
	credentialSuffixes = []struct {
		text string
		kind credentialKind
	}{
		{"password", credentialPassword}, {"passwd", credentialPassword}, {"pwd", credentialPassword}, {"pass", credentialPassword},
		{"passphrase", credentialPassword}, {"passwort", credentialPassword},
		{"secret", credentialSecret}, {"apikey", credentialSecret}, {"accesskey", credentialSecret}, {"secretkey", credentialSecret},
		{"privatekey", credentialSecret}, {"accountkey", credentialSecret}, {"encryptionkey", credentialSecret}, {"signingkey", credentialSecret},
		{"masterkey", credentialSecret}, {"servicekey", credentialSecret}, {"servicerolekey", credentialSecret}, {"subscriptionkey", credentialSecret},
		{"licensekey", credentialSecret}, {"adminkey", credentialSecret}, {"storagekey", credentialSecret}, {"sharedkey", credentialSecret},
		{"hmackey", credentialSecret}, {"token", credentialToken},
	}
	// openKeys are the keys that are no secrets: those that a service gives to everyone, and those that name
	// a record or a request.
	openKeys = []string{"public", "publishable", "anon", "site", "cache", "partition", "sort", "primary", "foreign", "idempotency", "routing", "row", "object", "hash", "range"}
	// passwordTerms holds the labels that are more than one word of ASCII letters.
	passwordTerms = newWordTable(map[Entity][]string{EntityCredential: {"contraseña", "mot de passe", "hasło", "jelszó", "lösenord", "şifre", "mật khẩu",
		"kata sandi", "пароль", "пароля", "паролем", "κωδικός πρόσβασης", "συνθηματικό", "密码", "密碼", "口令", "パスワード", "暗証番号", "비밀번호", "암호", "패스워드",
		"รหัสผ่าน", "पासवर्ड", "كلمة المرور", "كلمة السر", "סיסמה", "סיסמא"},
		// The words before a password in SQL.
		EntityDatabaseCredential: {"identified by", "with password"}})
)

// credentialDescriptions are the words that stand in the place of a password in source code, schemas and
// documents: types, states and the first word of a sentence. Shorter words are no passwords either.
var credentialDescriptions = wordSet(`
	string number boolean object buffer varchar nvarchar integer double symbol bigint binary unknown nullable optional readonly undefined function
	uint8array bytearray base64 sha256 sha512 argon2 argon2i argon2id pbkdf2 bcrypt scrypt charfield
	required missing invalid incorrect expired changed unchanged updated disabled enabled hidden masked encrypted hashed protected private
	public default random generated strong secure simple stored plaintext cleartext sensitive redacted removed omitted provided supplied entered
	uint16 uint32 uint64 float32 float64 struct interface continue
	return typeof import export select update delete create insert change confirm choose please verify forgot prompt manager policy length
	strength minimum maximum contains should cannot before always`)

// credentialCopulas are the words between a label and its value in a sentence, as in "my password is
// hunter2", and credentialPrepositions start the words between a label and one of them, or a colon, as
// in "the password for the server is hunter2".
var (
	credentialCopulas = wordSet("is was are to now es est ist war lautet é è är er on jest to это 是 为 為 は が を 는 은 이 가 를 을 คือ là adalah هي هو היא")

	credentialPrepositions = wordSet("for of on at in from für von fürs pour de du del para do da per di voor для от к")
)

func wordSet(words string) map[string]bool {
	set := map[string]bool{}
	for word := range strings.FieldsSeq(words) {
		set[word] = true
	}
	return set
}

// credentialValue is what stands after a label.
type credentialValue struct {
	start, end int
	// quote ends a value in quotes, and delimiter the cell of a table or an element of XML. Both are 0 where
	// there is none.
	quote, delimiter byte
	// assigned reports an equals sign, a colon or an arrow before the value, or the flag of a command.
	// setting reports a label in capitals with the equals sign right after it, a parameter of a web
	// address, an element or the column of a table: a value follows, and no source code.
	assigned, setting bool
	// alone reports that no other word follows the value on its line.
	alone bool
	// open reports that more text can change where the value ends or what follows it.
	open bool
}

// scanCredentials finds the values that a word before them or the heading of their column names.
func (r *Redactor) scanCredentials(text []byte, found *matchList) error {
	cells := tables{names: func(heading []byte) uint64 {
		kind := credentialLabelOf(bytes.Trim(heading, " \t\r*\"'`"))
		if kind == credentialNone {
			return 0
		}
		return 1 << kind
	}}
	wordEnd := 0
	for start := range wordStarts(text, wordOrUnderscoreBytes) {
		// The parts of a word with hyphens are no words of their own, and the letters of an escape are no
		// part of the word after it.
		if start < wordEnd || escapeEnd(text, start) > start {
			continue
		}
		wordEnd = start + 1
		for wordEnd < len(text) && (isIdentifierByte(text[wordEnd]) || text[wordEnd] == '-') {
			wordEnd++
		}
		kind := credentialLabel(text[start:wordEnd])
		if word := text[start:wordEnd]; kind == credentialNone && start > 0 && (text[start-1] == '&' || text[start-1] == '?') &&
			(equalFoldASCII(word, "sig") || equalFoldASCII(word, "signature")) {
			// What signs a web address lets anyone use it, as in a shared access signature.
			kind = credentialKey
		}
		if kind != credentialNone {
			if err := r.scanLabeledCredential(text, start, wordEnd, kind, found); err != nil {
				return err
			}
		}
	}
	for start := range text {
		if start > 0 && (text[start-1] == '\n' || strings.IndexByte(columnDelimiters, text[start-1]) >= 0) {
			if err := r.scanCell(text, start, cells.heading(text, start), found); err != nil {
				return err
			}
		}
		for entity, end := range passwordTerms.at(text, start) {
			kind := credentialPassword
			if entity != EntityCredential {
				kind = credentialSQL
			}
			if err := r.scanLabeledCredential(text, start, end, kind, found); err != nil {
				return err
			}
		}
	}
	return nil
}

// scanLabeledCredential adds the value that the label in text[label:labelEnd] names.
func (r *Redactor) scanLabeledCredential(text []byte, label, labelEnd int, kind credentialKind, found *matchList) error {
	value, ok, open := r.credentialAfter(text, label, labelEnd)
	if found.growing && open {
		found.mayStart(labelEnd)
	}
	switch {
	case !ok:
		return nil
	case kind == credentialCookies:
		return r.scanCookies(text, value.start, found)
	case kind == credentialPass:
		// Not the verb, as in "pass `true`".
		if !value.setting && (!value.assigned || value.quote != '"' && value.quote != '\'') {
			return nil
		}
	case kind == credentialSQL:
		if value.quote != '\'' && (value.quote != '"' || hasLower(text[label:labelEnd])) {
			return nil
		}
		value.assigned = true
	}
	return r.addCredential(text, value, kind, found)
}

func hasLower(text []byte) bool {
	return bytes.IndexFunc(text, unicode.IsLower) >= 0
}

// scanCell adds the credential in the cell at start when the heading of its column names one.
func (r *Redactor) scanCell(text []byte, start int, column heading, found *matchList) error {
	if column.named == 0 || text[start-1] != '\n' && text[start-1] != column.delimiter {
		return nil
	}
	kind := credentialKind(bits.TrailingZeros64(column.named))
	value := credentialValue{start: start, delimiter: column.delimiter, setting: true}
	// The lines of a Markdown table without its rule can be rows, which have no heading, and those of a list
	// with spaces can be source code.
	value.assigned = kind != credentialPass && (column.ruled || column.delimiter != '|' && start < len(text) && text[start] != ' ')
	for value.start < len(text) && text[value.start] == ' ' {
		value.start++
	}
	if value.start < len(text) && strings.IndexByte("\"'`", text[value.start]) >= 0 {
		value.quote = text[value.start]
		value.start++
	}
	return r.addCredential(text, value, kind, found)
}

func (r *Redactor) addCredential(text []byte, value credentialValue, kind credentialKind, found *matchList) error {
	if err := r.endCredential(text, &value); err != nil {
		return err
	}
	if found.growing && value.open {
		found.mayStart(value.start)
	}
	if kind == credentialBearer || kind == credentialBasic {
		// The credentials of an HTTP scheme have an alphabet of their own (RFC 9110, token68).
		length := bytes.IndexFunc(text[value.start:value.end], func(character rune) bool {
			return character >= utf8.RuneSelf || !isASCIIAlphanumeric(byte(character)) && !strings.ContainsRune("-._~+/=", character)
		})
		if length >= 0 {
			value.end = value.start + length
		}
	}
	// Laravel says how its key is written.
	if bytes.HasPrefix(text[value.start:value.end], []byte("base64:")) {
		value.start += len("base64:")
	}
	if value.end <= value.start {
		return nil
	}
	// Validators make a bounded number of passes over a candidate.
	if !r.chargeScanWork(uint64(value.end-value.start) * 16) {
		return ErrWorkLimit
	}
	if value.holds(text, kind) {
		found.add(value.start, value.end, EntityCredential, 90)
	}
	return nil
}

// scanCommandUsers finds the password that a curl command gives with the name of its user, as in
// curl -u ana:hunter2.
func scanCommandUsers(text []byte, found *matchList) {
	const command, longestCommand = "curl ", 1024
	blank := func(character byte) bool { return character == ' ' || character == '\t' || character == '\n' }
	for at := 0; ; {
		next := bytes.Index(text[at:], []byte(command))
		if next < 0 {
			return
		}
		start := at + next
		at = start + len(command)
		if !wordBoundaryBefore(text, start) {
			continue
		}
		// A backslash continues the command on the next line.
		end := at
		for end < len(text) && end-at < longestCommand && (text[end] != '\n' || text[end-1] == '\\') {
			end++
		}
		for at < end {
			for at < end && (blank(text[at]) || text[at] == '\\') {
				at++
			}
			option := at
			for at < end && !blank(text[at]) {
				at++
			}
			value := option + len("-u")
			switch written := string(text[option:at]); {
			case written == "-u" || written == "-U" || written == "--user" || written == "--proxy-user":
				for at < end && text[at] == ' ' {
					at++
				}
				value = at
			case !strings.HasPrefix(written, "-u"):
				continue
			}
			// The quote around it, which the string of other source code escapes.
			quote := byte(' ')
			if value < end && text[value] == '\\' {
				value++
			}
			if value < end && (text[value] == '"' || text[value] == '\'') {
				quote = text[value]
				value++
			}
			at = value
			for at < end && text[at] != quote && text[at] != '\n' {
				at++
			}
			if at == len(text) {
				// The value can go on.
				found.mayStart(value)
			}
			password := bytes.TrimRight(text[value:at], "\\")
			if colon := bytes.IndexByte(password, ':'); colon > 0 {
				password = password[colon+1:]
				if !placeholderValue(password) && !maskedValue(password) {
					found.add(value+colon+1, value+colon+1+len(password), EntityCredential, 90)
				}
			}
		}
	}
}

// passwordHashes are the algorithms whose hashes have their names between two dollar signs.
var passwordHashes = wordSet(`1 2 2a 2b 2x 2y 5 6 7 y gy apr1 md5 sha1 H P S argon2i argon2d argon2id scrypt bcrypt-sha256 pbkdf2 pbkdf2-sha1 pbkdf2-sha256 pbkdf2-sha512`)

// hashSchemes are the names that a directory puts before the hash of a password.
var hashSchemes = wordSet(`sha ssha sha256 ssha256 sha512 ssha512 md5 smd5 crypt argon2 bcrypt scrypt pbkdf2 pbkdf2-sha256 pbkdf2-sha512`)

// hashScheme returns where the scheme ends that value starts with, as in {SSHA}…, or 0.
func hashScheme(value []byte) int {
	const longestScheme = 16
	if len(value) == 0 || value[0] != '{' {
		return 0
	}
	end := bytes.IndexByte(value[:min(len(value), longestScheme)], '}')
	if end < 0 || !hashSchemes[strings.ToLower(string(value[1:end]))] {
		return 0
	}
	return end + 1
}

// scanPasswordHashes finds the hashes of passwords that say how they were made, as in a line of
// /etc/shadow: $6$salt$hash, $2b$12$… and $argon2id$v=19$m=65536,t=3,p=4$salt$hash.
func scanPasswordHashes(text []byte, found *matchList) {
	const longestName, fewestBytes = 16, 23
	for start := 0; start < len(text); {
		next := bytes.IndexByte(text[start:], '$')
		if next < 0 {
			return
		}
		start += next
		name := start + 1
		end := name
		for end < len(text) && end-name <= longestName && (isASCIIAlphanumeric(text[end]) || text[end] == '-') {
			end++
		}
		if end == len(text) || text[end] != '$' || !passwordHashes[string(text[name:end])] {
			start = end
			continue
		}
		hash := end
		for end < len(text) && (isASCIIAlphanumeric(text[end]) || strings.IndexByte("./$=,+-", text[end]) >= 0) {
			end++
		}
		if hasSecretDiversity(text[hash+1:end], fewestBytes) {
			found.add(start, end, EntityCredential, 92)
		}
		start = end
	}
}

// scanCookies finds the random values in the list of a Cookie header, which keep a person signed in.
func (r *Redactor) scanCookies(text []byte, start int, found *matchList) error {
	for at := start; at < len(text); {
		name := at
		for at < len(text) && text[at] > ' ' && bytes.IndexByte([]byte("=;,\"'"), text[at]) < 0 {
			at++
		}
		if at == len(text) {
			// The name, its value or the list can go on.
			found.mayStart(name)
		}
		if at == name || at == len(text) || text[at] != '=' {
			return nil
		}
		value := at + 1
		for at = value; at < len(text) && text[at] > ' ' && bytes.IndexByte([]byte(";,\"'"), text[at]) < 0; at++ {
		}
		if at == len(text) {
			found.mayStart(name)
		}
		if !r.chargeScanWork(uint64(at-name) * 16) {
			return ErrWorkLimit
		}
		if randomValue(text[value:at]) {
			found.add(value, at, EntityCredential, 90)
		}
		for at < len(text) && (text[at] == ';' || text[at] == ' ') {
			at++
		}
	}
	return nil
}

// labelEndings holds the last two letters of each label, which most words do not end in.
var labelEndings = func() *[26 * 26]bool {
	var endings [26 * 26]bool
	add := func(label string) { endings[labelEnding(label[len(label)-2], label[len(label)-1])] = true }
	for label := range credentialLabels {
		add(label)
	}
	for _, suffix := range credentialSuffixes {
		add(suffix.text)
	}
	add("key")
	return &endings
}()

// labelEnding returns the place of two lowercase letters in labelEndings.
func labelEnding(first, second byte) int { return int(first-'a')*26 + int(second-'a') }

// credentialLabel returns what a word of ASCII letters, digits, underscores and hyphens names.
func credentialLabel(word []byte) credentialKind {
	var letters [2]byte
	found := len(letters)
	for at := len(word) - 1; at >= 0 && found > 0; at-- {
		if word[at] != '_' && word[at] != '-' {
			found--
			letters[found] = lowerASCII(word[at])
		}
	}
	if found > 0 || !isASCIILetter(letters[0]) || !isASCIILetter(letters[1]) || !labelEndings[labelEnding(letters[0], letters[1])] {
		return credentialNone
	}
	// A longer word can still end with a label.
	var normalized [18]byte // the longest whole label: awssecretaccesskey
	length := 0
	for _, character := range word {
		if character == '_' || character == '-' {
			continue
		}
		if length == len(normalized) {
			length++
			break
		}
		normalized[length] = lowerASCII(character)
		length++
	}
	if length <= len(normalized) {
		if kind := credentialLabels[string(normalized[:length])]; kind != credentialNone {
			return kind
		}
	}
	for _, suffix := range credentialSuffixes {
		start := delimitedSuffix(word, suffix.text)
		if start < 0 || suffix.kind == credentialToken && pageToken(word[:start]) {
			continue
		}
		return suffix.kind
	}
	// A setting in capitals, as in APP_KEY and SENTRY_KEY, with a name that a shell accepts: it starts with a
	// capital or an underscore.
	if start := delimitedSuffix(word, "key"); start > 1 && word[start-1] == '_' && (isASCIIUpper(word[0]) || word[0] == '_') && !hasLower(word) {
		for part := range bytes.SplitSeq(word[:start-1], []byte("_")) {
			if slices.ContainsFunc(openKeys, func(open string) bool { return equalFoldASCII(part, open) }) {
				return credentialNone
			}
		}
		return credentialKey
	}
	return credentialNone
}

// pageToken reports whether a token with this name before it marks a place in a list, or in the text of a
// model. It is no secret, and a tool needs it back.
func pageToken(name []byte) bool {
	for _, word := range []string{"page", "next", "previous", "prev", "continuation", "pagination", "sync", "resume", "pad", "eos", "bos", "unk", "stop", "special"} {
		if delimitedSuffix(name, word) >= 0 {
			return true
		}
	}
	return false
}

// delimitedSuffix returns where the last part of word starts when its letters are those of suffix, as in
// DB_PASSWORD and dbPassword, or -1.
func delimitedSuffix(word []byte, suffix string) int {
	index, start := len(suffix), len(word)
	for at := len(word) - 1; at >= 0 && index > 0; at-- {
		if word[at] == '_' || word[at] == '-' {
			continue
		}
		index--
		if lowerASCII(word[at]) != suffix[index] {
			return -1
		}
		start = at
	}
	if index > 0 || start == len(word) || start > 0 && word[start-1] != '_' && word[start-1] != '-' && !capitalStartsWord(word, start) {
		return -1
	}
	return start
}

// capitalStartsWord reports whether a word joined by capitals goes on with another word at position, as in
// dbPassword and DBPassword.
func capitalStartsWord(word []byte, position int) bool {
	return isASCIIUpper(word[position]) && (!isASCIIUpper(word[position-1]) || position+1 < len(word) && word[position+1] >= 'a' && word[position+1] <= 'z')
}

// credentialLabelOf returns what text names when a label is all of it.
func credentialLabelOf(text []byte) credentialKind {
	if len(text) == 0 {
		return credentialNone
	}
	for _, end := range passwordTerms.at(text, 0) {
		if end == len(text) {
			return credentialPassword
		}
	}
	for _, character := range text {
		if !isIdentifierByte(character) && character != '-' {
			return credentialNone
		}
	}
	return credentialLabel(text)
}

// credentialAfter finds where the value of the label in text[label:labelEnd] starts. Between them stand an
// equals sign, a colon, an arrow, a tag or the line of a table, or words as in "my password for the server
// is". open reports that more text can change what it finds.
func (r *Redactor) credentialAfter(text []byte, label, labelEnd int) (value credentialValue, ok, open bool) {
	const longestGap, longestTag = 64, 256
	if startsElement(text, label) {
		// <password>hunter2</password>
		tag := bytes.IndexByte(text[labelEnd:min(len(text), labelEnd+longestTag)], '>')
		if tag < 0 {
			return value, false, len(text) < labelEnd+longestTag
		}
		return credentialValue{start: labelEnd + tag + 1, delimiter: '<', assigned: true, setting: true}, true, false
	}
	before := byte(' ')
	if label > 0 {
		before = text[label-1]
	}
	value.assigned = before == '-'
	// Chinese, Japanese and Thai put no space after the label.
	separated := text[labelEnd-1] >= utf8.RuneSelf
	at, gapEnd, said, tagged, lines := labelEnd, labelEnd+longestGap, false, false, 0
	limit := min(len(text), gapEnd)
	// A search that reaches the end of the text before the end of the gap can go on.
	cut := func() bool { return limit == len(text) && limit < gapEnd }
	// The end of a key in quotes, which needs an assignment after it.
	key := at < limit && strings.IndexByte("\"'`", text[at]) >= 0
	if key {
		at++
	}
	next, read := valueMember(text[labelEnd:limit])
	open = read && cut()
	if next > 0 {
		at, key, separated, value.assigned = labelEnd+next, true, true, true
	}
	for at < limit {
		character, width := utf8.DecodeRune(text[at:])
		// The character after this one can be the space after a dash, and the five after it can make a space
		// of an ampersand.
		open = open || len(text)-at < len("&nbsp;")
		tagEnd := at
		if character == '<' {
			tagEnd, read = htmlTagEnd(text, at)
			open = open || read
		}
		switch {
		case character == '\n':
			if lines++; !value.assigned && !said && !tagged || before == '-' || lines > 2 {
				return value, false, open
			}
			separated = true
		case character == ' ' || character == '\t' || character == '\r' || unicode.Is(unicode.Zs, character):
			separated = true
		case character == ':' && before == '$':
			// The value of a variable and no name, as in "$PWD:/app".
			return value, false, open
		case character == '=' || character == ':' || character == '：' || character == '＝' || character == '→':
			value.setting = value.setting || character == '=' && at == labelEnd &&
				(before == '&' || before == '?' || !hasLower(text[label:labelEnd]))
			value.assigned, separated = true, true
		case character == '>' && (text[at-1] == '=' || text[at-1] == '-'):
			value.assigned = true
		case character == '|' && (!key || text[labelEnd] == '`') && startsLine(text, label):
			value.delimiter, separated = '|', true
		case character == '*' || separated && (character == '-' || character == '–' || character == '—') && at+width < limit && text[at+width] == ' ':
			// The end of bold text, and a dash between two parts of a line.
		case tagEnd > at:
			width, gapEnd = tagEnd-at, tagEnd+longestGap
			limit = min(len(text), gapEnd)
			separated, tagged, lines = true, true, 0
		case bytes.HasPrefix(text[at:], []byte("&nbsp;")):
			separated, width = true, len("&nbsp;")
		case !separated || key && !value.assigned:
			return value, false, open
		case character == '"' || character == '\'' || character == '`':
			if !key && (r.view != nil && character == '"' && r.view.structural(at) || closesString(text[:label], byte(character))) {
				return value, false, open
			}
			value.start, value.quote = at+width, byte(character)
			return value, true, open
		case unicode.Is(unicode.Pi, character) || character >= utf8.RuneSelf && unicode.Is(unicode.Ps, character):
			// A typographic quote. The closing one ends the value like any punctuation of another script.
		default:
			next, read := sayingEnd(text[at:limit])
			if open = open || read && cut(); next > 0 && !said && !value.assigned {
				at += next
				said = true
				continue
			}
			value.start = at
			return value, true, open
		}
		at += width
	}
	return value, false, open || cut()
}

// valueMember returns where the value starts when another member holds it, as in
// {"name":"DB_PASSWORD","value":"hunter2"}, key="password" value="hunter2" and <name>password</name>
// <value>hunter2</value>, or 0. The text starts after the label. read reports that the search reached the
// end of text.
func valueMember(text []byte) (start int, read bool) {
	for at := 0; at < len(text); {
		if !isASCIILetter(text[at]) {
			if strings.IndexByte(" \t\r\n\"',</>", text[at]) < 0 {
				return 0, false
			}
			at++
			continue
		}
		end := at
		for end < len(text) && isIdentifierByte(text[end]) {
			end++
		}
		word := strings.ToLower(string(text[at:end]))
		switch {
		case word == "name" || word == "key":
			// The end of the element that holds the label.
			at = end
			continue
		case strings.HasSuffix(word, "value") || word == "string":
			for end < len(text) && strings.IndexByte("\"' ", text[end]) >= 0 {
				end++
			}
			if end < len(text) && strings.IndexByte(":=>", text[end]) >= 0 {
				return end + 1, false
			}
		}
		return 0, end == len(text)
	}
	return 0, true
}

// startsElement reports whether the name at label starts an element of XML, as in <password> and
// <wsse:Password>.
func startsElement(text []byte, label int) bool {
	const longestPrefix = 16
	at := label
	if at > 0 && text[at-1] == ':' {
		for at--; at > 0 && label-at < longestPrefix && isASCIIAlphanumeric(text[at-1]); at-- {
		}
	}
	return at > 0 && text[at-1] == '<'
}

// htmlTags are the elements of HTML that stand around a label or its value.
var htmlTags = wordSet(`a b i p u br dd dl dt em h1 h2 h3 h4 h5 h6 hr li ol td th tr ul div kbd pre code font span label small tbody table strong`)

// htmlTagEnd returns where the tag at start ends, as in </b> and <td class="name">, or start when there is
// none. read reports that the search reached the end of text.
func htmlTagEnd(text []byte, start int) (int, bool) {
	const longestName, longestTag = 6, 512
	name := start + 1
	if name < len(text) && text[name] == '/' {
		name++
	}
	end := name
	for end < len(text) && end-name <= longestName && isASCIIAlphanumeric(text[end]) {
		end++
	}
	if end == len(text) {
		return start, true
	}
	if !htmlTags[strings.ToLower(string(text[name:end]))] {
		return start, false
	}
	closing := bytes.IndexByte(text[end:min(len(text), end+longestTag)], '>')
	if closing < 0 {
		return start, len(text) < end+longestTag
	}
	return end + closing + 1, false
}

// closesString reports whether a quote after a label ends the string that the label is in, as in
// input("Enter the password: ") and Printf("Enter %s passphrase: ", role). The text ends where the label
// starts. The last quote before the label starts that string when text follows it and none stands before it.
func closesString(text []byte, quote byte) bool {
	text = text[max(0, len(text)-longestHeading):]
	open := bytes.LastIndexByte(text, quote)
	return open >= 0 && bytes.IndexByte(text[open:], '\n') < 0 && (open == 0 || !isASCIIAlphanumeric(text[open-1])) &&
		(open+1 == len(text) || strings.IndexByte(" ,;:)]}=>.", text[open+1]) < 0)
}

// startsLine reports whether the label is the first text of its line, as in | Password | hunter2 |.
func startsLine(text []byte, label int) bool {
	before := bytes.TrimRight(text[:label], " \t*`|")
	return len(before) == 0 || before[len(before)-1] == '\n'
}

// sayingEnd returns where the words end that a sentence puts between a label and its value, or 0 when
// text does not start with such words: "is", or "for the server is". read reports that a word reached the
// end of text.
func sayingEnd(text []byte) (saying int, read bool) {
	for word, at := 0, 0; word < 8; word++ {
		end := at
		for end < len(text) {
			character, width := utf8.DecodeRune(text[end:])
			if !unicode.IsLetter(character) && !unicode.IsMark(character) && !unicode.IsDigit(character) {
				break
			}
			end += width
			if word == 0 && unspaced(character) && credentialCopulas[string(text[at:end])] {
				// Chinese, Japanese and Thai put no space after it.
				return end, false
			}
		}
		read = end == len(text)
		written := bytes.ToLower(text[at:end])
		if credentialCopulas[string(written)] {
			return end, read
		}
		if word == 0 && !credentialPrepositions[string(written)] || read || end == at {
			return 0, read
		}
		if text[end] == ':' {
			return end, false
		}
		if text[end] != ' ' {
			return 0, false
		}
		at = end + 1
	}
	return 0, false
}

// endCredential finds where the value ends: at its closing quote or the end of its cell, and otherwise at
// a space or a character that a list, source code or the text of another script puts after a value.
func (r *Redactor) endCredential(text []byte, value *credentialValue) error {
	// whole marks a value that is a whole string of a document, so a quote inside it does not end it.
	whole := r.view != nil && value.quote == '"' && r.view.structural(value.start-1)
	latin := value.start < len(text) && text[value.start] < utf8.RuneSelf
	end := value.start + hashScheme(text[value.start:])
scan:
	for end < len(text) {
		if !r.chargeScanWork(2) {
			return ErrWorkLimit
		}
		character, width := rune(text[end]), 1
		if character >= utf8.RuneSelf {
			character, width = utf8.DecodeRune(text[end:])
		}
		switch {
		case character == '\n' || character == '\r', r.view != nil && character == '"' && r.view.structural(end):
			// The string of a document ends the value that it holds, and a line one whose quote it does not close.
			if !whole || character == '"' {
				break scan
			}
		case value.quote != 0:
			if character == rune(value.quote) && !whole && !escapedByteAt(text, value.start, end) {
				if value.delimiter == 0 || end+1 == len(text) || text[end+1] != value.quote {
					break scan
				}
				// A cell doubles a quote that it holds.
				width++
			}
		case value.delimiter != 0:
			if character == rune(value.delimiter) || character == '"' {
				break scan
			}
		case character >= utf8.RuneSelf:
			if !unicode.IsLetter(character) && !unicode.IsMark(character) && !unicode.IsDigit(character) || latin && unicode.IsLetter(character) && !isLatin(character) {
				break scan
			}
		case strings.IndexByte(" \t,;&}]\"'`", byte(character)) >= 0:
			break scan
		case character == '\\' && end+1 < len(text) && strings.IndexByte("nrt\"'", text[end+1]) >= 0:
			break scan
		case character == '<' && end > value.start:
			tagEnd, read := htmlTagEnd(text, end)
			value.open = value.open || read
			if bytes.HasPrefix(text[end:], []byte("</")) || tagEnd > end {
				break scan
			}
		}
		end += width
	}
	if value.delimiter != 0 && value.quote == 0 {
		end = value.start + len(bytes.TrimRight(text[value.start:end], " \t"))
	}
	value.end = end
	for end < len(text) && text[end] == ' ' {
		end++
	}
	next, _ := utf8.DecodeRune(text[end:])
	value.alone = end == value.end || !unicode.IsLetter(next)
	// More text can go on with the value, double the quote that ends a cell, close the element that holds
	// it, or say what follows it.
	value.open = value.open || end == len(text) || value.quote != 0 && value.delimiter != 0 && value.end+1 == len(text) ||
		value.delimiter == '<' && len(text)-value.end < len("</")
	return nil
}

// holds reports whether the value is a credential of this kind, and not a placeholder, a description or
// source code.
func (v *credentialValue) holds(text []byte, kind credentialKind) bool {
	value := text[v.start:v.end]
	if knownPublicSecret(value) || placeholderValue(value) || maskedValue(value) || describesCredential(value) ||
		v.delimiter == '<' && !bytes.HasPrefix(text[v.end:], []byte("</")) {
		return false
	}
	switch kind {
	case credentialBasic:
		return basicCredentialValid(value)
	case credentialBearer:
		return jwtValid(value) || randomValue(value) && !madeOfWords(value)
	case credentialSecret, credentialToken, credentialKey:
		return randomValue(value) && !sourceCode(value) && (kind != credentialKey && (v.quote != 0 || v.setting) || !madeOfWords(value)) &&
			!(kind != credentialSecret && (canonicalUUID(value) || walletAddress(value) || numberLiteral(value)))
	}
	if v.quote == 0 {
		// A key on the next line ends with a colon.
		key := bytes.HasSuffix(bytes.TrimRight(value, "*"), []byte(":"))
		value = bytes.TrimRight(value, ".,:;!?)*")
		if key || sourceCode(value) {
			return false
		}
	}
	if len(value) < fewestPasswordBytes || locator(value) || numberLiteral(value) {
		return false
	}
	letters := bytes.IndexFunc(value, func(character rune) bool { return !unicode.IsLetter(character) && character != '_' }) < 0
	switch {
	case !v.assigned:
		// Only a sentence stands before it, so it has to look like a password, and not like OAuth2Client.
		return passwordLike(value) && !(allASCIIAlphanumeric(value) && joinedWords(value) && madeOfWords(value))
	case v.quote != 0:
		// A sentence, such as the text of a form.
		return !(bytes.IndexByte(value, ' ') >= 0 && isASCIIUpper(value[0]))
	case letters && !v.setting:
		// The name of a variable or a type, or the first word of a sentence.
		return v.alone && bytes.IndexByte(value, '_') < 0 && !joinedWords(value)
	case v.delimiter != 0:
		return bytes.IndexByte(value, ' ') < 0
	}
	return true
}

const fewestPasswordBytes = 6

// passwordLike reports whether value has the characters that passwords have and words do not: digits or
// signs among letters.
func passwordLike(value []byte) bool {
	letter, digit, sign := false, false, false
	for _, character := range string(value) {
		switch {
		case unicode.IsLetter(character):
			letter = true
		case unicode.IsDigit(character):
			digit = true
		case strings.ContainsRune("!@#$%^&*+?~", character):
			sign = true
		case character == '=' || character == ' ':
			return false
		}
	}
	return letter && (digit || sign)
}

// randomValue reports whether value is long and varied enough to be generated. Without a digit it is a
// name: one value of 32 random letters and digits in 250 has none.
func randomValue(value []byte) bool {
	return looksRandomSecret(value, 16) && bytes.ContainsAny(value, "0123456789") && bytes.IndexFunc(value, unicode.IsLetter) >= 0 &&
		!bytes.ContainsAny(value, "\"'`,;<>{}|\\") && !locator(value)
}

// placeholderValue reports whether value stands for a credential that the reader has to fill in: the name
// of a variable, a template or a word such as "changeme".
func placeholderValue(value []byte) bool {
	if len(value) == 0 {
		return true
	}
	switch value[0] {
	case '<', '(', '[', '`':
		return true
	case '{':
		return hashScheme(value) == 0
	case '$':
		// The hash of a password starts with the name of its algorithm, as in $2b$10$….
		const longestAlgorithm = 16
		algorithm := bytes.IndexFunc(value[1:], func(character rune) bool {
			return character >= utf8.RuneSelf || !isASCIIAlphanumeric(byte(character)) && character != '-'
		})
		return algorithm < 1 || algorithm > longestAlgorithm || value[1+algorithm] != '$'
	case '!':
		// A tag of YAML, such as !Ref.
		return len(value) > 1 && bytes.IndexFunc(value[1:], func(character rune) bool { return !unicode.IsLetter(character) }) < 0
	case '%':
		return len(value) <= 2 || value[1] == '(' || value[len(value)-1] == '%'
	case '#':
		return len(value) > 1 && value[1] == '{'
	case '/', '^':
		// A pattern that a value has to match.
		return value[0] == '^' || len(value) > 1 && value[1] == '^'
	}
	written := bytes.Trim(value, " *[]<>_-")
	for _, placeholder := range []string{
		"password", "passwd", "pass", "secret", "token", "changeme", "change_me", "example", "dummy", "test", "testing",
		"todo", "null", "none", "redacted", "undefined", "placeholder", "replace_me", "insert_here",
	} {
		if equalFoldASCII(written, placeholder) {
			return true
		}
	}
	for _, owner := range []string{"your", "my"} {
		if hasPrefixFoldASCII(value, owner) && len(value) > len(owner) && (value[len(owner)] == '_' || value[len(owner)] == '-' || value[len(owner)] == ' ') {
			return true
		}
	}
	return false
}

// maskedValue reports whether one sign or the letter x hides the value.
func maskedValue(value []byte) bool {
	first, width := utf8.DecodeRune(value)
	return len(value) > width && len(value)%width == 0 && bytes.Count(value, value[:width])*width == len(value) &&
		(first == 'x' || first == 'X' || !unicode.IsLetter(first) && !unicode.IsDigit(first))
}

// describesCredential reports whether value says what a credential is instead of being one: the name of a
// type, a state, another label as in AWS_SECRET_ACCESS_KEY, or a sentence about a password.
func describesCredential(value []byte) bool {
	const longestDescription = 16
	first := value
	if end := bytes.IndexFunc(value, func(character rune) bool { return !unicode.IsLetter(character) && !unicode.IsDigit(character) }); end >= 0 {
		first = value[:end]
		if strings.IndexByte(" |:,;=(<[?)>", value[end]) < 0 {
			first = nil
		}
	}
	if len(first) > 0 && len(first) <= longestDescription && credentialDescriptions[strings.ToLower(string(first))] {
		return true
	}
	if bytes.ContainsAny(value, "0123456789") || len(value) > longestHeading {
		return false
	}
	if bytes.IndexByte(value, ' ') < 0 {
		// Also a parameter, a reference or the path of a secret, as in @password, *db_password and
		// prod/db/password.
		return credentialLabelOf(bytes.TrimLeft(value[bytes.LastIndexByte(value, '/')+1:], "@:&*#")) != credentialNone
	}
	for start := range wordStarts(value, wordOrUnderscoreBytes) {
		end := start
		for end < len(value) && isIdentifierByte(value[end]) {
			end++
		}
		if credentialLabel(value[start:end]) != credentialNone {
			return true
		}
	}
	for start := range value {
		for range passwordTerms.at(value, start) {
			return true
		}
	}
	return false
}

// sourceCode reports whether a value without quotes is an expression: names joined by dots, as in
// process.env.DB_PASSWORD, a call, an index or a type argument after a name, the end of one, or a command
// such as Get-Credential.
func sourceCode(value []byte) bool {
	if bracket := bytes.IndexAny(value, "([<>{"); bracket > 0 && !isASCIIDigit(value[0]) &&
		bytes.IndexFunc(value[:bracket], func(character rune) bool {
			return character >= utf8.RuneSelf || !isIdentifierByte(byte(character)) && !strings.ContainsRune(".$#?!:", character)
		}) < 0 {
		return value[bracket] != '>' || bracket+1 == len(value)
	}
	names, at := 0, 0
	for at < len(value) {
		start := at
		for at < len(value) && (isIdentifierByte(value[at]) || value[at] == '$' || value[at] == '#') {
			at++
		}
		if at == start || isASCIIDigit(value[start]) {
			return false
		}
		name := value[start:at]
		if len(name) > 1 && isASCIIDigit(name[len(name)-1]) {
			// One number at the end, as in meta.Item2.
			name = name[:len(name)-1]
		}
		if !wordRuns(name) || isASCIIDigit(name[len(name)-1]) {
			return false
		}
		names++
		joined := at
		for at < len(value) && strings.IndexByte(".?!:>-", value[at]) >= 0 {
			at++
		}
		if at == joined && at < len(value) || at-joined > 2 ||
			at > joined && value[at-1] == '-' && (at == len(value) || !isASCIIUpper(value[at]) || !isASCIIUpper(name[0])) {
			return false
		}
	}
	return names > 1
}

// wordRuns reports whether letters of three and more in a row make most of value, with few numbers between
// them. Random letters change their case or meet a digit sooner.
func wordRuns(value []byte) bool {
	letters, inWords, digits, numbers, word := 0, 0, 0, 0, 0
	endWord := func() {
		if word >= 3 {
			inWords += word
		}
		word = 0
	}
	for at, character := range value {
		switch {
		case isASCIILetter(character):
			if word > 0 && isASCIIUpper(character) && !isASCIIUpper(value[at-1]) {
				endWord()
			}
			letters++
			word++
		case isASCIIDigit(character):
			if endWord(); at == 0 || !isASCIIDigit(value[at-1]) {
				numbers++
			}
			digits++
		default:
			endWord()
		}
	}
	endWord()
	return inWords*4 >= letters*3 && numbers*8 <= letters+digits || letters <= 4 && digits == 0
}

// joinedWords reports whether value joins words by capitals, as in hashedPassword and KDFInput.
func joinedWords(value []byte) bool {
	return len(value) > 0 && bytes.IndexFunc(value[1:], unicode.IsUpper) >= 0 && bytes.IndexFunc(value, unicode.IsLower) >= 0
}

// locator reports whether value says where something is: a web address, a URN, or the path of a file, as in
// PWD=/home/ana and key: ./certs/key1.pem.
func locator(value []byte) bool {
	if bytes.Contains(value, []byte("://")) || bytes.HasPrefix(value, []byte("urn:")) {
		return true
	}
	rest := bytes.TrimLeft(value, "~.")
	if len(rest) == 0 || rest[0] != '/' {
		return len(value) > 2 && isASCIILetter(value[0]) && value[1] == ':' && value[2] == '\\'
	}
	folder := rest[1:]
	if end := bytes.IndexAny(folder, "/:"); end >= 0 {
		folder = folder[:end]
	}
	folder = bytes.TrimRight(folder, "0123456789")
	return len(folder) > 1 && bytes.IndexFunc(folder[1:], func(character rune) bool { return !unicode.IsLower(character) && character != '-' && character != '.' }) < 0
}

// numberLiteral reports whether value is the version of a program, an address, an object identifier such as
// 1.2.840.113549.1.9.7, or a number of source code such as 0x0B96.
func numberLiteral(value []byte) bool {
	if bytes.HasPrefix(value, []byte("0x")) {
		return len(value) <= 2+16 && hexDigits(value[2:], len(value)-2)
	}
	return bytes.Count(value, []byte(".")) > 1 && bytes.IndexFunc(value, func(character rune) bool { return character != '.' && !unicode.IsDigit(character) }) < 0
}

// walletAddress reports whether value is the address of an account or a contract on Ethereum, which is public.
func walletAddress(value []byte) bool {
	return len(value) == 42 && value[0] == '0' && value[1] == 'x' && hexDigits(value[2:], 40)
}
