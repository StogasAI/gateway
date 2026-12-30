package redaction

import (
	"bytes"
	"encoding/json"
)

func jsonStringEnd(source []byte, start int) (int, bool, error) {
	if start >= len(source) || source[start] != '"' {
		return start, false, errInvalidJSON
	}
	escaped := false
	hadEscape := false
	for position := start + 1; position < len(source); position++ {
		if escaped {
			escaped = false
			switch source[position] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
			case 'u':
				if position+4 >= len(source) {
					return position, hadEscape, errInvalidJSON
				}
				for _, character := range source[position+1 : position+5] {
					if !isJSONHex(character) {
						return position, hadEscape, errInvalidJSON
					}
				}
				position += 4
			default:
				return position, hadEscape, errInvalidJSON
			}
			continue
		}
		if source[position] < 0x20 {
			return position, hadEscape, errInvalidJSON
		}
		switch source[position] {
		case '\\':
			escaped = true
			hadEscape = true
		case '"':
			return position + 1, hadEscape, nil
		}
	}
	return len(source), hadEscape, errInvalidJSON
}

// jsonStringHasText reports whether the value at position is a string that is not empty.
func jsonStringHasText(source []byte, position int) (bool, error) {
	if source[position] != '"' {
		return false, nil
	}
	end, _, err := jsonStringEnd(source, position)
	return end > position+2, err
}

func isJSONHex(value byte) bool {
	return isASCIIDigit(value) || value >= 'a' && value <= 'f' || value >= 'A' && value <= 'F'
}

func validJSONPrimitive(value []byte) bool {
	if bytes.Equal(value, []byte("true")) || bytes.Equal(value, []byte("false")) || bytes.Equal(value, []byte("null")) {
		return true
	}
	position := 0
	if position < len(value) && value[position] == '-' {
		position++
	}
	if position >= len(value) {
		return false
	}
	if value[position] == '0' {
		position++
		if position < len(value) && isASCIIDigit(value[position]) {
			return false
		}
	} else {
		if value[position] < '1' || value[position] > '9' {
			return false
		}
		for position < len(value) && isASCIIDigit(value[position]) {
			position++
		}
	}
	if position < len(value) && value[position] == '.' {
		position++
		fractionStart := position
		for position < len(value) && isASCIIDigit(value[position]) {
			position++
		}
		if position == fractionStart {
			return false
		}
	}
	if position < len(value) && (value[position] == 'e' || value[position] == 'E') {
		position++
		if position < len(value) && (value[position] == '+' || value[position] == '-') {
			position++
		}
		exponentStart := position
		for position < len(value) && isASCIIDigit(value[position]) {
			position++
		}
		if position == exponentStart {
			return false
		}
	}
	return position == len(value)
}

func decodeJSONString(encoded []byte) (string, error) {
	var decoded string
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		return "", err
	}
	return decoded, nil
}

func skipJSONSpace(source []byte, position int) int {
	for position < len(source) {
		switch source[position] {
		case ' ', '\t', '\r', '\n':
			position++
		default:
			return position
		}
	}
	return position
}
