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

// GPTSince is ClaudeSince for OpenAI's GPT models. The version is the first part of the name after gpt- that
// starts with a digit, as in gpt-6.2-sol and gpt-daybreak-blue-6-sol. The open models state a size there, and
// Azure calls GPT-3.5 gpt-35.
func GPTSince(model string, major, minor int) bool {
	_, name, named := strings.Cut(strings.ToLower(model), "gpt-")
	for named && (name == "" || name[0] < '0' || name[0] > '9') {
		_, name, named = strings.Cut(name, "-")
	}
	if !named {
		return false
	}
	hasMajor, rest := versionNumber(name)
	hasMinor := 0
	if strings.HasPrefix(rest, ".") {
		hasMinor, rest = versionNumber(rest[1:])
	}
	if hasMajor == 35 || rest != "" && strings.IndexByte("-@:", rest[0]) < 0 {
		return false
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
