package redaction

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
)

func (r *Redactor) scanSecrets(text []byte, found *matchList, enabled entityMask) error {
	if found.growing {
		// Tokens, hashes and web addresses are runs of visible characters.
		found.mayStart(lastWordStart(text))
	}
	if enabled.has(EntityPrivateKey) {
		scanPrivateKeys(text, found)
	}
	if enabled.has(EntityVendorToken) {
		scanVendorTokens(text, found)
	}
	if enabled.has(EntityJSONWebToken) {
		scanJWTs(text, found)
	}
	if enabled.has(EntityCredential) || enabled.has(EntityDatabaseCredential) {
		scanDatabaseCredentials(text, found, enabled)
	}
	if enabled.has(EntityCredential) {
		scanPasswordHashes(text, found)
		scanCommandUsers(text, found)
		return r.scanCredentials(text, found)
	}
	return nil
}

// privateKeyKinds holds the labels of the private keys in PEM, OpenSSH and PGP files.
var privateKeyKinds = [...]string{
	"PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "DSA PRIVATE KEY", "OPENSSH PRIVATE KEY", "PGP PRIVATE KEY BLOCK",
}

func scanPrivateKeys(text []byte, found *matchList) {
	const (
		begin, end, dashes = "-----BEGIN ", "-----END ", "-----"
		maxPrivateKeyBytes = 1 << 20
	)
	// ends holds where the next key of each kind ends, so that a text which names many keys without
	// their ends is searched once for each kind.
	var ends [len(privateKeyKinds)]int
	if found.growing {
		found.mayStart(len(text) - partialPrefix(text, []byte(begin)))
	}
	for position := 0; ; {
		next := bytes.Index(text[position:], []byte(begin))
		if next < 0 {
			return
		}
		start := position + next
		position = start + len(begin)
		for kind, label := range privateKeyKinds {
			if found.growing && len(text)-position < len(label+dashes) && bytes.HasPrefix([]byte(label+dashes), text[position:]) {
				// The label goes on.
				found.mayStart(start)
			}
			if !bytes.HasPrefix(text[position:], []byte(label+dashes)) {
				continue
			}
			body := position + len(label) + len(dashes)
			if ends[kind] < body {
				marker := []byte(end + label + dashes)
				if next := bytes.Index(text[body:], marker); next >= 0 {
					ends[kind] = body + next + len(marker)
				} else {
					ends[kind] = len(text) + maxPrivateKeyBytes
				}
			}
			if ends[kind]-body <= maxPrivateKeyBytes && ends[kind] <= len(text) {
				found.add(start, ends[kind], EntityPrivateKey, 100)
				position = ends[kind]
			} else if len(text)-body <= maxPrivateKeyBytes {
				// Its end can follow.
				found.mayStart(start)
			}
			break
		}
	}
}

func knownPublicSecret(value []byte) bool {
	switch string(value) {
	case "AKIAIOSFODNN7EXAMPLE",
		"AIzaSyabcdefghijklmnopqrstuvwxyz1234567",
		"AIzaSyAnLA7NfeLquW1tJFpx_eQCxoX-oo6YyIs",
		"AIzaSyCkEhVjf3pduRDt6d1yKOMitrUEke8agEM",
		"AIzaSyDMAScliyLx7F0NPDEJi1QmyCgHIAODrlU",
		"AIzaSyD3asb-2pEZVqMkmL6M9N6nHZRR_znhrh0",
		"AIzayDNSXIbFmlXbIE6mCzDLQAqITYefhixbX4A",
		"AIzaSyAdOS2zB6NCsk1pCdZ4-P6GBdi_UUPwX7c",
		"AIzaSyASWm6HmTMdYWpgMnjRBjxcQ9CKctWmLd4",
		"AIzaSyANUvH9H9BsUccjsu2pCmEkOPjjaXeDQgY",
		"AIzaSyA5_iVawFQ8ABuTZNUdcwERLJv_a_p4wtM",
		"AIzaSyA4UrcGxgwQFTfaI3no3t7Lt1sjmdnP5sQ",
		"AIzaSyDSb51JiIcB6OJpwwMicseKRhhrOq1cS7g",
		"AIzaSyBF2RrAIm4a0mO64EShQfqfd2AFnzAvvuU",
		"AIzaSyBcE-OOIbhjyR83gm4r2MFCu4MJmprNXsw",
		"AIzaSyB8qGxt4ec15vitgn44duC5ucxaOi4FmqE",
		"AIzaSyA8vmApnrHNFE0bApF4hoZ11srVL_n0nvY":
		return true
	default:
		return false
	}
}

// scanJWTs finds JSON web tokens, which start with the base64 of {" and hold two dots.
func scanJWTs(text []byte, found *matchList) {
	const (
		prefix    = "eyJ"
		maxHeader = 512
		maxToken  = 8192
	)
	runEnd := 0
	for start := 0; ; {
		next := bytes.Index(text[start:], []byte(prefix))
		if next < 0 {
			return
		}
		start += next
		token := start
		start += len(prefix)
		if !wordBoundaryBefore(text, token) {
			continue
		}
		// The tokens in one run of their characters end where it does at the latest, so its end is
		// looked for once.
		for runEnd = max(runEnd, token); runEnd < len(text) && (isJWTCharacter(text[runEnd]) || text[runEnd] == '.'); {
			runEnd++
		}
		window := text[token:min(runEnd, token+maxToken+1)]
		header := bytes.IndexByte(window[:min(len(window), maxHeader+1)], '.')
		if header < 0 {
			continue
		}
		payload := bytes.IndexByte(window[header+1:], '.')
		if payload < 0 {
			continue
		}
		signature := header + 1 + payload + 1
		end := len(window)
		if dot := bytes.IndexByte(window[signature:], '.'); dot >= 0 {
			// A third dot before another part is no full stop, so this is the start of a longer value.
			end = signature + dot
			if token+end+1 < len(text) && isJWTCharacter(text[token+end+1]) {
				continue
			}
		}
		if end > maxToken || !jwtValid(window[:end]) {
			continue
		}
		found.add(token, token+end, EntityJSONWebToken, 98)
		start = token + end
	}
}

func isJWTCharacter(value byte) bool {
	return isASCIIAlphanumeric(value) || value == '_' || value == '-'
}

func jwtValid(value []byte) bool {
	first := bytes.IndexByte(value, '.')
	last := bytes.LastIndexByte(value, '.')
	if first < 4 || last <= first+2 || last+9 > len(value) || first > 512 {
		return false
	}
	header, ok := decodeJWTPart(value[:first], 512)
	if !ok {
		return false
	}
	var parsed struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}
	if json.Unmarshal(header, &parsed) != nil || parsed.Alg == "" {
		return false
	}
	payload, ok := decodeJWTPart(value[first+1:last], 8192)
	if !ok {
		return false
	}
	var claims map[string]json.RawMessage
	if json.Unmarshal(payload, &claims) != nil {
		return false
	}
	signature, ok := decodeJWTPart(value[last+1:], 8192)
	return ok && len(signature) >= 6
}

func decodeJWTPart(value []byte, maximum int) ([]byte, bool) {
	if len(value) == 0 || len(value)%4 == 1 {
		return nil, false
	}
	decoded := make([]byte, base64.RawURLEncoding.DecodedLen(len(value)))
	written, err := base64.RawURLEncoding.Strict().Decode(decoded, value)
	if err != nil || written == 0 || written > maximum {
		return nil, false
	}
	return decoded[:written], true
}

func scanDatabaseCredentials(text []byte, found *matchList, enabled entityMask) {
	type credentialScheme struct {
		name             string
		entity           Entity
		emptyUserIsValid bool
	}
	schemes := [...]credentialScheme{
		{name: "postgres", entity: EntityDatabaseCredential}, {name: "postgresql", entity: EntityDatabaseCredential},
		{name: "cockroachdb", entity: EntityDatabaseCredential}, {name: "mysql", entity: EntityDatabaseCredential},
		{name: "mariadb", entity: EntityDatabaseCredential}, {name: "mongodb", entity: EntityDatabaseCredential},
		{name: "mongodb+srv", entity: EntityDatabaseCredential}, {name: "mssql", entity: EntityDatabaseCredential},
		{name: "redis", entity: EntityDatabaseCredential, emptyUserIsValid: true},
		{name: "rediss", entity: EntityDatabaseCredential, emptyUserIsValid: true},
		{name: "amqp", entity: EntityDatabaseCredential}, {name: "amqps", entity: EntityDatabaseCredential},
		{name: "http", entity: EntityCredential}, {name: "https", entity: EntityCredential},
		{name: "ftp", entity: EntityCredential}, {name: "ftps", entity: EntityCredential}, {name: "sftp", entity: EntityCredential},
	}
	position, runEnd := 0, 0
	for position < len(text) {
		relative := bytes.IndexByte(text[position:], ':')
		if relative < 0 {
			break
		}
		colon := position + relative
		position = colon + 1
		if colon+2 >= len(text) || text[colon+1] != '/' || text[colon+2] != '/' {
			continue
		}
		for _, scheme := range schemes {
			if !enabled.has(scheme.entity) {
				continue
			}
			start := colon - len(scheme.name)
			if start < 0 || !equalFoldASCII(text[start:colon], scheme.name) || !wordBoundaryBefore(text, start) {
				continue
			}
			// The addresses in one run of text end where it does, so its end is looked for once.
			for runEnd = max(runEnd, colon+3); runEnd < len(text) && !databaseURLTerminator(text[runEnd]); {
				runEnd++
			}
			end := runEnd
			if end-start > 4096 {
				continue
			}
			if end == len(text) {
				// The address can go on.
				found.mayStart(start)
			}
			userinfoStart := colon + 3
			at := bytes.IndexByte(text[userinfoStart:end], '@')
			if at < 1 {
				continue
			}
			// A password can hold a backslash, and the rest of an address ends before one, which starts
			// the escape of what follows in the JSON or the source code around it.
			if backslash := bytes.IndexByte(text[userinfoStart+at:end], '\\'); backslash >= 0 {
				end = userinfoStart + at + backslash
			}
			userinfo := text[userinfoStart : userinfoStart+at]
			passwordSeparator := bytes.IndexByte(userinfo, ':')
			emptyUsernameAllowed := scheme.emptyUserIsValid && passwordSeparator == 0
			// The path of an address can hold both signs too, as in css2?family=Inter:wght@400.
			if (passwordSeparator < 1 && !emptyUsernameAllowed) || passwordSeparator == len(userinfo)-1 ||
				bytes.IndexAny(userinfo[:passwordSeparator], "/?#") >= 0 || !databasePasswordValid(userinfo[passwordSeparator+1:]) || portAndPath(userinfo[passwordSeparator+1:]) {
				continue
			}
			found.add(start, end, scheme.entity, 99)
		}
	}
}

func databaseURLTerminator(value byte) bool {
	switch value {
	case ' ', '\t', '\r', '\n', '"', '\'', '<', '>', '`', ')', ']', '}', ',', ';':
		return true
	default:
		return false
	}
}

// portAndPath reports whether what follows the colon of a web address is the port of its host, as in
// http://localhost:4873/@scope/name, where a later part holds the at sign.
func portAndPath(value []byte) bool {
	path := bytes.IndexAny(value, "/?#")
	return path > 0 && bytes.IndexFunc(value[:path], func(character rune) bool { return character < '0' || character > '9' }) < 0
}

func databasePasswordValid(value []byte) bool {
	return len(value) > 0 && !placeholderValue(value) && !maskedValue(value)
}

func escapedByteAt(text []byte, start, position int) bool {
	backslashes := 0
	for index := position - 1; index >= start && text[index] == '\\'; index-- {
		backslashes++
	}
	return backslashes%2 == 1
}

func basicCredentialValid(value []byte) bool {
	if len(value) < 8 || len(value) > 4096 {
		return false
	}
	encoded := string(value)
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || base64.StdEncoding.EncodeToString(decoded) != encoded {
		decoded, err = base64.RawStdEncoding.Strict().DecodeString(encoded)
		if err != nil || base64.RawStdEncoding.EncodeToString(decoded) != encoded {
			return false
		}
	}
	if len(decoded) < 3 {
		return false
	}
	colon := bytes.IndexByte(decoded, ':')
	if colon <= 0 || colon == len(decoded)-1 || maskedBasicValue(decoded[colon+1:]) {
		return false
	}
	for _, character := range decoded {
		if character < 0x20 || character == 0x7f {
			return false
		}
	}
	return true
}

func maskedBasicValue(value []byte) bool {
	if len(value) < 4 || !allEqual(value) {
		return false
	}
	return value[0] == 'x' || value[0] == 'X' || value[0] == '*'
}

func looksRandomSecret(value []byte, minimum int) bool {
	if !hasSecretDiversity(value, minimum) {
		return false
	}
	var lower, upper, digit, symbol bool
	for _, character := range value {
		switch {
		case character >= 'a' && character <= 'z':
			lower = true
		case character >= 'A' && character <= 'Z':
			upper = true
		case isASCIIDigit(character):
			digit = true
		default:
			symbol = true
		}
	}
	classes := 0
	for _, present := range []bool{lower, upper, digit, symbol} {
		if present {
			classes++
		}
	}
	return (digit || symbol) && classes >= 2
}

func hasSecretDiversity(value []byte, minimum int) bool {
	if len(value) < minimum || placeholderValue(value) || allEqual(value) {
		return false
	}
	var counts [256]int
	unique := 0
	mostFrequent := 0
	for _, character := range value {
		if character < 0x21 || character > 0x7e {
			return false
		}
		if counts[character] == 0 {
			unique++
		}
		counts[character]++
		if counts[character] > mostFrequent {
			mostFrequent = counts[character]
		}
	}
	return unique >= 8 && mostFrequent*5 < len(value)*3
}

func canonicalUUID(value []byte) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for index, character := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		if !isJSONHex(character) {
			return false
		}
	}
	return true
}
