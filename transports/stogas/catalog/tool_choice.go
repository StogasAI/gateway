package catalog

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// SelectsHostedTool reports whether a tool_choice entry of this type selects a tool that the
// provider runs. A shell is hosted where the request lists one that runs in a container, and a tool
// search where it lists one that the client does not run.
func SelectsHostedTool(rawBody map[string]json.RawMessage, rawType string) bool {
	switch CanonicalResponsesToolType(rawType) {
	case schemas.ResponsesToolTypeWebSearch, schemas.ResponsesToolTypeWebSearchPreview, schemas.ResponsesToolTypeWebFetch,
		schemas.ResponsesToolTypeMCP, schemas.ResponsesToolTypeFileSearch, schemas.ResponsesToolTypeCodeInterpreter,
		schemas.ResponsesToolTypeImageGeneration, ResponsesToolTypeEnterpriseWebSearch, ResponsesToolTypeGoogleMaps,
		ResponsesToolTypeVertexAISearch, schemas.ResponsesToolTypeProgrammaticToolCalling:
		return true
	case schemas.ResponsesToolTypeShell, schemas.ResponsesToolTypeToolSearch:
		tools, _ := rawjson.Array(rawBody["tools"])
		for _, rawTool := range tools {
			if tool, ok := rawObjectValue(rawTool); ok && CanonicalResponsesToolType(rawStringValue(tool["type"])) == CanonicalResponsesToolType(rawType) {
				if _, hosted := HostedToolOf(tool); hosted {
					return true
				}
			}
		}
	}
	return false
}

// LimitingToolChoice returns a request's tool_choice as it limits the calls of the reply. A choice
// of a tool that the provider runs binds only the first call: the model goes on after its result
// and can call every other tool (captures anthropic/tool-choice and openai/named-tool-choice), so
// it limits the reply as required does.
func LimitingToolChoice(rawBody map[string]json.RawMessage) json.RawMessage {
	choice := rawBody["tool_choice"]
	if object, ok := rawObjectValue(choice); ok && SelectsHostedTool(rawBody, rawStringValue(object["type"])) {
		return json.RawMessage(`"required"`)
	}
	return choice
}

// AllowedTools is a tool_choice of type allowed_tools: the tools that the model may call, and
// whether it must call one of them, which is the mode required.
type AllowedTools struct {
	Mode  string
	Tools []map[string]json.RawMessage
}

// ReadAllowedTools reads a tool_choice of type allowed_tools, and returns nil for any other. Its
// members stand in the choice on Responses, and in an object of the choice's own name on Chat
// Completions. A list that is missing or malformed, which a request's checks refuse, reads as nil.
func ReadAllowedTools(choice map[string]json.RawMessage) *AllowedTools {
	if rawStringValue(choice["type"]) != string(schemas.ResponsesToolChoiceTypeAllowedTools) {
		return nil
	}
	if members, ok := rawObjectValue(choice[string(schemas.ChatToolChoiceTypeAllowedTools)]); ok && members != nil {
		choice = members
	}
	allowed := &AllowedTools{Mode: rawStringValue(choice["mode"])}
	entries, err := rawjson.Array(choice["tools"])
	if err != nil {
		return allowed
	}
	allowed.Tools = make([]map[string]json.RawMessage, len(entries))
	for index, entry := range entries {
		allowed.Tools[index], _ = rawObjectValue(entry)
	}
	return allowed
}

// ForcesToolCall reports whether a tool_choice makes the model call a tool: required, a named tool,
// and a list of allowed tools only under the mode required.
func ForcesToolCall(choice json.RawMessage) bool {
	object, ok := rawObjectValue(choice)
	if !ok {
		return rawStringValue(choice) == string(schemas.ResponsesToolChoiceTypeRequired)
	}
	if allowed := ReadAllowedTools(object); allowed != nil {
		return allowed.Mode == string(schemas.ResponsesToolChoiceTypeRequired)
	}
	return object != nil
}

// EffectiveToolTypes lists the declared tool types that tool_choice leaves callable: none for
// "none", those that allowed_tools or a forced client tool names, and otherwise all of them.
func EffectiveToolTypes(rawBody map[string]json.RawMessage, declared []string) []string {
	choiceRaw := LimitingToolChoice(rawBody)
	if !rawJSONValueSet(choiceRaw) {
		return declared
	}
	trimmed := strings.TrimSpace(string(choiceRaw))
	if trimmed == "" {
		return declared
	}
	if trimmed[0] == '"' {
		if rawStringValue(choiceRaw) == "none" {
			return nil
		}
		return declared
	}
	choice, ok := rawObjectValue(choiceRaw)
	if !ok {
		return declared
	}
	if allowed := ReadAllowedTools(choice); allowed != nil {
		if allowed.Tools == nil {
			return declared
		}
		types := make([]schemas.ResponsesToolType, 0, len(allowed.Tools))
		for _, tool := range allowed.Tools {
			types = append(types, CanonicalResponsesToolType(rawStringValue(tool["type"])))
		}
		// A program calls the tools that allow it, whether the list names them or not (capture
		// openai/programmatic-tool-calling).
		if slices.Contains(types, schemas.ResponsesToolTypeProgrammaticToolCalling) {
			return declared
		}
		return matchingDeclaredResponsesToolTypes(declared, types)
	}
	return matchingDeclaredResponsesToolTypes(declared, []schemas.ResponsesToolType{CanonicalResponsesToolType(rawStringValue(choice["type"]))})
}

func matchingDeclaredResponsesToolTypes(declared []string, allowed []schemas.ResponsesToolType) []string {
	if len(allowed) == 0 {
		return nil
	}
	matches := []string{}
	seen := map[schemas.ResponsesToolType]bool{}
	for _, allowedType := range allowed {
		if allowedType == "" || seen[allowedType] {
			continue
		}
		seen[allowedType] = true
		for _, declaredType := range declared {
			if CanonicalResponsesToolType(declaredType) == allowedType {
				matches = append(matches, string(allowedType))
				break
			}
		}
	}
	return matches
}
