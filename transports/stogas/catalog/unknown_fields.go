package catalog

import (
	"encoding/json"
	"maps"
	"slices"

	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// The fields of a request are known at every depth (shape), and a request may hold others: one that a provider
// adds and the next version of a client sends, one of another gateway, or a misspelled one. No provider gets
// such a field. The request goes on without it, so that a client's new version keeps working, and its record
// names it (ResolvedRequest.DroppedParams), so that a policy can refuse the request instead. TensorZero offers
// the same choice as deny_unknown_fields.
//
// Two things are refused still. A value that no shape lists, such as another type of message part or tool, is content
// that the model would miss. And a name that reads like no field of an API could be content, which no record holds
// (plainName).

// maxUnknownBytes is how much the paths of these fields may take of a record, which repeats them for every provider
// call. About 30 usual names fit.
const maxUnknownBytes = 800

// goWithout adds fields that the request goes on without, and returns the first that its record would not hold.
func (input *RequestInput) goWithout(names []string) (refused string) {
	input.UnknownFields = slices.Sorted(slices.Values(slices.Concat(input.UnknownFields, names)))
	size := 0
	for _, name := range input.UnknownFields {
		if size += len(name) + len(`"",`); size > maxUnknownBytes {
			return name
		}
	}
	return ""
}

// plainName reports whether a name reads like a field of an API: letters, digits, underscores and hyphens.
func plainName(name string) bool {
	for index := range len(name) {
		switch letter := name[index]; {
		case 'a' <= letter|0x20 && letter|0x20 <= 'z', '0' <= letter && letter <= '9', letter == '_', letter == '-':
		default:
			return false
		}
	}
	return name != "" && len(name) <= 64
}

// unknownFields are the paths of the fields that a request goes on without, such as messages.content.priority. A
// path holds no index, because a list repeats a field in each of its elements, and no name that the client chose.
type unknownFields map[string]struct{}

// take holds a request to its shape. It removes the names that no shape lists from the request and returns their
// paths in order, or the first place where the request differs from the shape.
func (f fields) take(members map[string]json.RawMessage, kinds bool) ([]string, *misfit) {
	unknown := false
	if found := f.decoded(members, pass{kinds: kinds, unknown: &unknown}); found != nil || !unknown {
		return nil, found
	}
	names := unknownFields{}
	for name, value := range members {
		member, known := f[name]
		if !known {
			names.add(name, value)
			delete(members, name)
			continue
		}
		members[name], _ = names.without(member, value, name)
	}
	return slices.Sorted(maps.Keys(names)), nil
}

func (n unknownFields) add(path string, value json.RawMessage) {
	if !rawJSONNull(value) {
		n[path] = struct{}{}
	}
}

// without returns a value of a shape without the names that the shape does not list, and whether it had any.
// The shapes that it passes over hold no names, or are refused with one.
func (n unknownFields) without(value shape, raw json.RawMessage, path string) (json.RawMessage, bool) {
	switch value := value.(type) {
	case exact:
		return n.without(value.shape, raw, path)
	case fields:
		return n.withoutMembers(value, raw, path)
	case listShape:
		return n.withoutItems(value.item, raw, path)
	case mapShape:
		return eachMember(raw, func(_ string, member json.RawMessage) (json.RawMessage, bool) {
			return n.without(value.value, member, path)
		})
	case fileFilter:
		return n.withoutMembers(value.of(raw), raw, path)
	case eitherShape:
		if rawjson.Kind(raw) == '[' {
			return n.withoutItems(value.list.item, raw, path)
		}
		return n.withoutMembers(value.object, raw, path)
	case textOrObject:
		return n.without(value.object, raw, path)
	case taggedShape:
		_, object, _ := value.choose(raw, pass{})
		return n.withoutMembers(object, raw, path)
	case contentShape:
		if rawjson.Kind(raw) == '[' {
			return n.withoutItems(value.taggedShape, raw, path)
		}
		return n.without(value.taggedShape, raw, path)
	}
	return raw, false
}

func (n unknownFields) withoutMembers(object fields, raw json.RawMessage, path string) (json.RawMessage, bool) {
	if object == nil {
		return raw, false
	}
	return eachMember(raw, func(name string, value json.RawMessage) (json.RawMessage, bool) {
		at := path + "." + name
		if member, known := object[name]; known {
			return n.without(member, value, at)
		}
		n.add(at, value)
		return nil, true
	})
}

// eachMember returns an object with what take makes of each member, where nil leaves one out, and whether any changed.
func eachMember(raw json.RawMessage, take func(name string, value json.RawMessage) (json.RawMessage, bool)) (json.RawMessage, bool) {
	kept, changed := []byte{'{'}, false
	for name, value := range rawjson.Fields(raw) {
		value, other := take(name, value)
		changed = changed || other
		if value == nil {
			continue
		}
		if len(kept) > 1 {
			kept = append(kept, ',')
		}
		quoted, _ := json.Marshal(name)
		kept = append(append(append(kept, quoted...), ':'), value...)
	}
	if !changed {
		return raw, false
	}
	return append(kept, '}'), true
}

func (n unknownFields) withoutItems(item shape, raw json.RawMessage, path string) (json.RawMessage, bool) {
	var items []json.RawMessage
	changed := false
	for _, value := range rawjson.Items(raw) {
		value, shorter := n.without(item, value, path)
		items, changed = append(items, value), changed || shorter
	}
	if !changed {
		return raw, false
	}
	return joinRawArray(items), true
}
