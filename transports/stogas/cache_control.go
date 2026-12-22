package stogas

import (
	"bytes"
	"encoding/json"

	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/rawjson"
)

// cacheControl is a mark in Claude's format, which asks for a cache entry that ends there.
type cacheControl struct {
	path  string
	value json.RawMessage
}

// cacheControls lists the marks of a request in Claude's format: its own, those of its tools and
// those on its conversation.
func cacheControls(route catalog.Route, raw map[string]json.RawMessage) []cacheControl {
	marks := appendCacheControl(nil, "cache_control", raw)
	for _, tool := range cacheControlHolders(raw["tools"]) {
		marks = appendCacheControl(marks, "tools[].cache_control", tool)
	}
	return append(marks, contentCacheControls(route, raw)...)
}

// contentCacheControls lists those on a request's conversation, on an item or on a block of its
// content.
func contentCacheControls(route catalog.Route, raw map[string]json.RawMessage) []cacheControl {
	name := "input[]"
	if route == catalog.RouteChat {
		name = "messages[]"
	}
	var marks []cacheControl
	for _, item := range cacheControlHolders(rawPromptContent(route, raw)) {
		marks = appendCacheControl(marks, name+".cache_control", item)
		for _, block := range cacheControlHolders(item["content"]) {
			marks = appendCacheControl(marks, name+".content[].cache_control", block)
		}
	}
	return marks
}

// cacheControlHolders returns the objects of a list that name a mark, on themselves or deeper, so
// that a list without one costs only the search of its text.
func cacheControlHolders(raw json.RawMessage) []map[string]json.RawMessage {
	named := func(raw json.RawMessage) bool { return bytes.Contains(raw, []byte("cache_control")) }
	if !named(raw) {
		return nil
	}
	var holders []map[string]json.RawMessage
	elements, _ := rawjson.Array(raw)
	for _, element := range elements {
		if !named(element) {
			continue
		}
		if object, err := rawjson.Object(element); err == nil {
			holders = append(holders, object)
		}
	}
	return holders
}

// appendCacheControl adds an object's own mark, where null marks nothing.
func appendCacheControl(marks []cacheControl, path string, object map[string]json.RawMessage) []cacheControl {
	if value := object["cache_control"]; rawJSONValueSet(value) {
		return append(marks, cacheControl{path, value})
	}
	return marks
}

// validateCacheControls keeps the lifetimes of a request's marks to the ones that the catalog
// prices. Input validation owns which blocks may carry one.
func validateCacheControls(route catalog.Route, raw map[string]json.RawMessage) error {
	for _, mark := range cacheControls(route, raw) {
		fields, ok := rawObject(mark.value)
		if !ok {
			return invalidRequest(mark.path + " must be an object")
		}
		if !onlyRawKeysOptional(fields, "type", "ttl") {
			return invalidRequest(mark.path + " supports only type and ttl")
		}
		if rawString(fields["type"]) != "ephemeral" {
			return invalidRequest(mark.path + ".type must be ephemeral")
		}
		if ttl, ok := fields["ttl"]; ok && !stringInSet(rawString(ttl), "5m", "1h") {
			return invalidRequest(mark.path + ".ttl must be 5m or 1h")
		}
	}
	return nil
}

// lastsAnHour reports whether the mark asks for an entry of an hour instead of five minutes.
func (c cacheControl) lastsAnHour() bool {
	fields, _ := rawObject(c.value)
	return rawString(fields["ttl"]) == "1h"
}
