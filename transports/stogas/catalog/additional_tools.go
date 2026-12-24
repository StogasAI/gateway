package catalog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"

	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// addDeclaredTools adds the tools of a Responses request's additional_tools input items to the
// top-level tools, the form that every check, policy, hold and provider reads. Codex declares its
// tools in such an item instead of in tools for the models whose metadata selects OpenAI's Responses
// Lite, such as GPT-6.1 Sol, and adds another item when its tools change during a conversation. Tools
// merge as Bifrost core merges them (core/responsestools.go): a later declaration of a function or
// custom tool replaces the earlier one in its place, a namespace declared again gains the new
// members, and the members of the functions namespace are top-level tools. A namespace whose
// members all replaced earlier tools is left out, since it declares nothing of its own.
//
// It returns where the client wrote each tool of the merged list, for refusals to name.
func addDeclaredTools(rawData map[string]json.RawMessage, declared []declaredTool) ([]toolSource, error) {
	if len(declared) == 0 {
		return nil, nil
	}
	var top []json.RawMessage
	if rawTools, ok := rawData["tools"]; ok && !rawJSONNull(rawTools) {
		var err error
		if top, err = rawjson.Array(rawTools); err != nil {
			return nil, invalidInputItem("tools", "tools must be an array")
		}
	}
	merged, sources, err := mergeToolDeclarations(top, declared)
	if err != nil {
		return nil, err
	}
	if len(merged) > 0 {
		rawData["tools"] = joinRawArray(merged)
	}
	return sources, nil
}

// declaredTool is a tool and where the client wrote it.
type declaredTool struct {
	raw   json.RawMessage
	place toolPlace
}

// toolPlace is where a client wrote a tool: its index in the tools of the input item, or of the
// request where item is -1, and its index among the members of that namespace, or -1.
type toolPlace struct{ item, index, member int }

func (p toolPlace) path() string {
	path := "tools[" + strconv.Itoa(p.index) + "]"
	if p.item >= 0 {
		path = "input[" + strconv.Itoa(p.item) + "]." + path
	}
	if p.member >= 0 {
		path += ".tools[" + strconv.Itoa(p.member) + "]"
	}
	return path
}

// toolSource is where a client wrote a tool of the merged list and, for a namespace, its members.
type toolSource struct {
	toolPlace
	members []toolPlace
}

// additionalToolsOf checks an additional_tools item and returns its tools. Its role, which
// OpenAI requires to be developer, selects nothing once the tools are top-level ones.
func additionalToolsOf(item map[string]json.RawMessage, path string) ([]json.RawMessage, error) {
	if err := checkInputItem(item, path, []string{"type", "id", "role"}, "tools"); err != nil {
		return nil, err
	}
	tools, err := rawjson.Array(item["tools"])
	if err != nil {
		return nil, invalidInputItem(path+".tools", path+".tools must be an array")
	}
	for index, tool := range tools {
		if _, err := rawjson.Object(tool); err != nil {
			field := fmt.Sprintf("%s.tools[%d]", path, index)
			return nil, invalidInputItem(field, field+" must be an object")
		}
	}
	return tools, nil
}

// checkInputItem refuses an input item with members other than its strings and its others. Null is
// no value.
func checkInputItem(item map[string]json.RawMessage, path string, strings []string, others ...string) error {
	for name, value := range item {
		switch {
		case rawJSONNull(value) || slices.Contains(others, name):
		case !slices.Contains(strings, name):
			return invalidInputItem(path+"."+name, path+"."+name+" is not supported")
		case !bytes.HasPrefix(bytes.TrimSpace(value), []byte(`"`)):
			return invalidInputItem(path+"."+name, path+"."+name+" must be a string")
		}
	}
	return nil
}

func invalidInputItem(param, message string) error {
	return APIError{StatusCode: http.StatusBadRequest, Type: ErrorTypeInvalidRequest, Message: message, Param: param}
}

// toolSlot is where a declared tool sits in the merged list: its index there, and its index among
// that namespace's members, or -1 for a top-level tool.
type toolSlot struct{ index, member int }

type mergedNamespace struct {
	object  map[string]json.RawMessage
	members []declaredTool
	// declaredOnly marks a namespace that only additional_tools items declare.
	declaredOnly bool
}

// mergeToolDeclarations combines the top-level tools with the declared ones, in order. A tool
// that is not an object, or a namespace without a member list, stays as it is for the tool checks
// to name.
func mergeToolDeclarations(top []json.RawMessage, declared []declaredTool) ([]json.RawMessage, []toolSource, error) {
	merged := make([]declaredTool, 0, len(top)+len(declared))
	namespaces := make(map[string]int)
	entries := make(map[int]*mergedNamespace)
	slots := make(map[[2]string]toolSlot)
	put := func(key [2]string, tool declaredTool, add func() toolSlot) {
		slot, seen := slots[key]
		switch {
		case !seen:
			slots[key] = add()
		case slot.member < 0:
			merged[slot.index] = tool
		default:
			entries[slot.index].members[slot.member] = tool
		}
	}
	add := func(declaration declaredTool, declaredOnly bool) {
		tool, err := rawjson.Object(declaration.raw)
		if err != nil {
			merged = append(merged, declaration)
			return
		}
		kind, name := rawStringValue(tool["type"]), rawStringValue(tool["name"])
		switch {
		case kind == "namespace" && name != "":
			members, err := rawjson.Array(tool["tools"])
			if err != nil {
				merged = append(merged, declaration)
				return
			}
			index, seen := namespaces[name]
			if !seen {
				index = len(merged)
				namespaces[name] = index
				entries[index] = &mergedNamespace{object: tool, declaredOnly: declaredOnly}
				merged = append(merged, declaredTool{place: declaration.place})
			} else if !declaredOnly {
				entries[index].declaredOnly = false
			}
			namespace := name
			if name == providerutils.DefaultToolNamespace {
				namespace = ""
			}
			entry := entries[index]
			for position, raw := range members {
				member := declaredTool{raw: raw, place: declaration.place}
				member.place.member = position
				appendMember := func() toolSlot {
					entry.members = append(entry.members, member)
					return toolSlot{index: index, member: len(entry.members) - 1}
				}
				object, err := rawjson.Object(raw)
				memberName := ""
				if err == nil {
					memberName = rawStringValue(object["name"])
				}
				if memberName == "" {
					appendMember()
					continue
				}
				put([2]string{namespace, memberName}, member, appendMember)
			}
		case (kind == "function" || kind == "custom") && name != "":
			put([2]string{"", name}, declaration, func() toolSlot {
				merged = append(merged, declaration)
				return toolSlot{index: len(merged) - 1, member: -1}
			})
		default:
			merged = append(merged, declaration)
		}
	}
	for index, raw := range top {
		add(declaredTool{raw: raw, place: toolPlace{item: -1, index: index, member: -1}}, false)
	}
	for _, tool := range declared {
		add(tool, true)
	}
	result, sources := make([]json.RawMessage, 0, len(merged)), make([]toolSource, 0, len(merged))
	for index, tool := range merged {
		source := toolSource{toolPlace: tool.place}
		entry := entries[index]
		if entry == nil {
			result, sources = append(result, tool.raw), append(sources, source)
			continue
		}
		if len(entry.members) == 0 && entry.declaredOnly {
			continue
		}
		members := make([]json.RawMessage, len(entry.members))
		source.members = make([]toolPlace, len(entry.members))
		for position, member := range entry.members {
			members[position], source.members[position] = member.raw, member.place
		}
		entry.object["tools"] = joinRawArray(members)
		var encoded bytes.Buffer
		encoder := json.NewEncoder(&encoded)
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(entry.object); err != nil {
			return nil, nil, ErrInvalidJSON
		}
		result, sources = append(result, bytes.TrimSuffix(encoded.Bytes(), []byte("\n"))), append(sources, source)
	}
	return result, sources, nil
}

// joinRawArray encodes values as a JSON array without decoding them again.
func joinRawArray(values []json.RawMessage) json.RawMessage {
	size := 2
	for _, value := range values {
		size += len(value) + 1
	}
	joined := make([]byte, 0, size)
	joined = append(joined, '[')
	for index, value := range values {
		if index > 0 {
			joined = append(joined, ',')
		}
		joined = append(joined, value...)
	}
	return append(joined, ']')
}
