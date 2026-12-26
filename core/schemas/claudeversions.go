package schemas

import "strings"

// ClaudeSince reports whether a model's name states a version of a Claude family at major.minor or
// later. A version that was released after this build counts, because Anthropic gives a newer model
// of a family the request surface of the one before it.
func ClaudeSince(model, family string, major, minor int) bool {
	_, version, named := strings.Cut(strings.ToLower(model), family+"-")
	if !named {
		return false
	}
	hasMajor, rest := versionNumber(version)
	hasMinor := 0
	if rest != "" && (rest[0] == '-' || rest[0] == '.') {
		hasMinor, _ = versionNumber(rest[1:])
	}
	return hasMajor > major || hasMajor == major && hasMinor >= minor
}

// versionNumber reads the one or two digits of a version's part. More digits are a date.
func versionNumber(text string) (int, string) {
	number, length := 0, 0
	for length < len(text) && text[length] >= '0' && text[length] <= '9' {
		if length == 2 {
			return 0, text
		}
		number = number*10 + int(text[length]-'0')
		length++
	}
	return number, text[length:]
}
