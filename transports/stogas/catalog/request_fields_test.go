package catalog

import (
	"encoding/json"
	"maps"
	"os"
	"path"
	"slices"
	"strings"
	"testing"
)

// TestEveryRequestFieldHasARequest compares testdata/request_fields.json with the tables of the interfaces: each name
// that one takes, and each word that it knows, is in one of those requests, which TestEveryRequestFieldReachesEachProvider
// sends to every provider. A name counts once for each type of object that holds it, or for the member that holds an
// object without a type. The names that have a test of their own stand in elsewhere.
func TestEveryRequestFieldHasARequest(t *testing.T) {
	const (
		// The gateway's own fields.
		own        = ".policy .encryption_keys .provider .labels .session_id .models .fallbacks fallbacks.model "
		processing = ".plugins plugins.id plugins.enabled "
		// The words that select a deployment or one of its settings.
		words = "service_tier=* effort=* mode=* ttl=* "
	)
	elsewhere := map[string]string{
		"/v1/messages": own + "fallbacks=default .model service_tier=standard_only",
		// Ciphertext goes back only to the account that it came from.
		"/v1/responses": own + processing + words + "reasoning.effort=* " +
			"reasoning.encrypted_content reasoning.signature agent_message.* encrypted_content.* function_call.encrypted_function_args " +
			"compaction.encrypted_content compaction.id compaction.created_by",
		// A reply on Chat Completions has no place for the summary of a compaction.
		"/v1/chat/completions": own + processing + words + "reasoning_effort=* reasoning.encrypted.* reasoning.text.signature compact_20260112.*",
	}
	data, err := os.ReadFile("../testdata/request_fields.json")
	if err != nil {
		t.Fatal(err)
	}
	var requests map[string]map[string]any
	if err := json.Unmarshal(data, &requests); err != nil {
		t.Fatal(err)
	}
	for api, body := range map[string]fields{"/v1/chat/completions": chatBody, "/v1/responses": responsesBody, "/v1/messages": messagesBody} {
		names, held, used := map[string]bool{}, map[string]bool{}, map[string]bool{}
		namesIn(body, "", everyName{}, names)
		for _, request := range requests[api] {
			namesIn(body, "", request, held)
		}
		for _, name := range slices.Sorted(maps.Keys(names)) {
			if held[name] {
				continue
			}
			known := false
			for pattern := range strings.FieldsSeq(elsewhere[api]) {
				if matches, _ := path.Match(pattern, name); matches {
					known, used[pattern] = true, true
				}
			}
			if !known {
				t.Errorf("no request of %s holds %s", api, name)
			}
		}
		for pattern := range strings.FieldsSeq(elsewhere[api]) {
			if !used[pattern] {
				t.Errorf("%s needs no test of %s elsewhere", api, pattern)
			}
		}
	}
}

// everyName stands for a value that holds every name of its shape.
type everyName struct{}

// namesIn adds the names of a shape that a value holds.
func namesIn(s shape, in string, value any, found map[string]bool) {
	object, _ := value.(map[string]any)
	list, _ := value.([]any)
	_, every := value.(everyName)
	if every {
		list = []any{value}
	}
	switch s := s.(type) {
	case fields:
		for name, member := range s {
			inner, held := object[name]
			if every {
				_, refused := member.(refusedShape)
				inner, held = value, !refused
			}
			if held {
				found[in+"."+name] = true
				namesIn(member, name, inner, found)
			}
		}
	case exact:
		namesIn(s.shape, in, value, found)
	case listShape:
		for _, item := range list {
			namesIn(s.item, in, item, found)
		}
	case mapShape:
		for _, inner := range object {
			namesIn(s.value, in, inner, found)
		}
		for range list {
			namesIn(s.value, in, value, found)
		}
	case eitherShape:
		namesIn(s.list, in, value, found)
		namesIn(s.object, in, value, found)
	case textOrObject:
		namesIn(s.words, in, value, found)
		namesIn(s.object, in, value, found)
	case contentShape:
		if object != nil {
			list = []any{value}
		}
		namesIn(listShape{s.taggedShape}, in, list, found)
	case toolShape:
		namesIn(s.taggedShape, in, value, found)
	case nativeWords:
		namesIn(s.oneOf, in, value, found)
	case taggedShape:
		shapes := joinShapes(s.shapes)
		if s.open != nil {
			shapes["*"] = s.open
		}
		tag, tagged := object[s.tag].(string)
		if !tagged {
			tag = s.untagged
		}
		if _, known := shapes[tag]; !known {
			tag = "*"
		}
		for name, shape := range shapes {
			if every || object != nil && name == tag {
				// The versions of one of Claude's tools share its fields.
				name = strings.TrimSuffix(strings.TrimSuffix(name, ClaudeToolDate(name)), "_")
				namesIn(shape, name, value, found)
			}
		}
	case oneOf:
		words := []string(s)
		if !every {
			word, _ := value.(string)
			words = []string{word}
		}
		for _, word := range words {
			found[in+"="+word] = true
		}
	case fileFilter:
		if !every || !found["and.filters"] { // Filters hold filters.
			namesIn(fileFilters, in, value, found)
		}
	}
}
