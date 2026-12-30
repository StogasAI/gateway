package redaction

import (
	"strings"
)

// requestFieldPart is the part of a request that one of its top-level text fields belongs to.
// Messages and input items each say their own.
func requestFieldPart(field string, value []byte) Part {
	switch field {
	case "messages":
		return partUnknown
	case "input":
		// An input that is one string is the user's message.
		if position := skipJSONSpace(value, 0); position < len(value) && value[position] == '"' {
			return PartUser
		}
		return partUnknown
	case "instructions", "context_management", "safeguards":
		return PartSystem
	case "prediction":
		return PartUser
	}
	return PartTools
}

// sealedPart returns the type of the object at start when it is a part of a message that holds
// ciphertext as its encrypted_content: a message to an agent, or Claude's compaction, which carries a
// task budget there beside its summary.
func sealedPart(source []byte, start int, context jsonValueContext) string {
	_, kind, _ := objectRoleAndType(source, start)
	if context != jsonContextContentBlock || kind != "encrypted_content" && kind != "compaction" {
		return ""
	}
	return kind
}

// objectPart is the part of a request that a message, or an item of a Responses input, belongs
// to. An object that does not say, or says twice, is read as every part, so no redaction of
// the request passes it by.
func objectPart(source []byte, position int, context jsonValueContext) Part {
	role, itemType, ok := objectRoleAndType(source, position)
	if !ok {
		return partUnknown
	}
	if context == jsonContextResponsesInput && itemType != "" && itemType != "message" {
		// The model makes a call and the client returns its output.
		switch {
		case role != "":
			return partUnknown
		case itemType == "mcp_approval_response", itemType == "mcp_list_tools", strings.HasSuffix(itemType, "_output"):
			return PartToolResults
		case itemType == "reasoning", itemType == "compaction", itemType == "mcp_approval_request", itemType == "program", strings.HasSuffix(itemType, "_call"):
			return PartAssistant
		}
		return partUnknown
	}
	switch role {
	case "system", "developer":
		return PartSystem
	case "user":
		return PartUser
	case "assistant":
		return PartAssistant
	case "tool", "function":
		return PartToolResults
	}
	return partUnknown
}

// objectRoleAndType reads the role and the type of the object at position without walking its
// values. It fails for a value that is no object, for malformed JSON, and for an object that
// holds either key twice or with a value that is no string, since readers disagree on which of
// two keys counts.
func objectRoleAndType(source []byte, position int) (role, itemType string, ok bool) {
	if position >= len(source) || source[position] != '{' {
		return "", "", false
	}
	position = skipJSONSpace(source, position+1)
	if position < len(source) && source[position] == '}' {
		return "", "", true
	}
	seenRole, seenType := false, false
	for {
		keyEnd, keyEscaped, err := jsonStringEnd(source, position)
		if err != nil {
			return "", "", false
		}
		key := string(source[position+1 : keyEnd-1])
		if keyEscaped {
			if key, err = decodeJSONString(source[position:keyEnd]); err != nil {
				return "", "", false
			}
		}
		position = skipJSONSpace(source, keyEnd)
		if position >= len(source) || source[position] != ':' {
			return "", "", false
		}
		position = skipJSONSpace(source, position+1)
		if key == "role" || key == "type" {
			valueEnd, _, err := jsonStringEnd(source, position)
			if err != nil {
				return "", "", false
			}
			value, err := decodeJSONString(source[position:valueEnd])
			if err != nil {
				return "", "", false
			}
			if key == "role" {
				if seenRole {
					return "", "", false
				}
				role, seenRole = value, true
			} else {
				if seenType {
					return "", "", false
				}
				itemType, seenType = value, true
			}
			position = valueEnd
		} else if position, ok = jsonValueEnd(source, position, 0); !ok {
			return "", "", false
		}
		position = skipJSONSpace(source, position)
		if position >= len(source) {
			return "", "", false
		}
		switch source[position] {
		case ',':
			position = skipJSONSpace(source, position+1)
		case '}':
			return role, itemType, true
		default:
			return "", "", false
		}
	}
}
