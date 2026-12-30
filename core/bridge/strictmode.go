package bridge

import (
	"strings"

	"github.com/tidwall/gjson"
)

// What OpenAI's strict mode refuses of a JSON schema: these words, any string format but these, more properties, and more
// objects inside each other. The last limit only bounds the work of reading a schema. Strict mode ignores a word that it
// does not know.
var (
	notStrict = map[string]bool{
		"allOf": true, "oneOf": true, "not": true, "if": true, "then": true, "else": true, "dependentRequired": true, "dependentSchemas": true,
		"minProperties": true, "maxProperties": true, "propertyNames": true, "unevaluatedProperties": true, "unevaluatedItems": true,
		"uniqueItems": true, "contains": true, "minContains": true, "maxContains": true,
	}
	strictFormats = map[string]bool{
		"date-time": true, "date": true, "time": true, "duration": true, "email": true, "hostname": true, "ipv4": true, "ipv6": true,
		"uuid": true, "int32": true,
	}
)

const (
	strictProperties = 5000
	strictObjects    = 10
	strictDepth      = 64
)

// FitsStrictMode reports whether OpenAI's strict mode takes a JSON schema (capture openai/strict-schemas). Without strict
// mode OpenAI takes every schema of an object, which then guides the model and does not hold it.
func FitsStrictMode(schema gjson.Result) bool {
	words := schema.Map()
	strict := strictSchema{defined: map[string]bool{"#": true}}
	for _, group := range []string{"$defs", "definitions"} {
		words[group].ForEach(func(name, _ gjson.Result) bool {
			strict.defined["#/"+group+"/"+name.Str] = true
			return true
		})
	}
	return words["enum"].Raw == "" && words["anyOf"].Raw == "" && strict.takes(schema, 0, 1)
}

type strictSchema struct {
	defined    map[string]bool
	properties int
}

func (s *strictSchema) takes(schema gjson.Result, objects, depth int) bool {
	if !schema.IsObject() || depth > strictDepth {
		return false
	}
	words := schema.Map()
	is := func(kind string) bool { return strings.Contains(words["type"].Raw, `"`+kind+`"`) }
	if is("object") {
		objects++
	}
	// Each part must fit, and strict mode wants every property of an object in required.
	required := map[string]bool{}
	for _, name := range words["required"].Array() {
		required[name.Str] = true
	}
	parts := func(list gjson.Result, objects int, named map[string]bool) (count int, fit bool) {
		fit = true
		list.ForEach(func(name, part gjson.Result) bool {
			count++
			fit = (named == nil || named[name.Str]) && s.takes(part, objects, depth+1)
			return fit
		})
		return count, fit
	}
	typed := words["type"].Exists()
	fits := objects <= strictObjects && (typed || words["enum"].Exists() || words["anyOf"].Exists() || words["$ref"].Exists())
	for word, value := range words {
		switch word {
		case "$ref":
			fits = fits && s.defined[value.Str]
			for beside := range words {
				fits = fits && (beside == "$ref" || beside == "$defs" || beside == "definitions" || beside == "$schema")
			}
		case "$defs", "definitions":
			_, fit := parts(value, 0, nil)
			fits = fits && fit
		case "properties":
			count, fit := parts(value, objects, required)
			s.properties += count
			fits = fits && fit && count == len(required) && s.properties <= strictProperties
		case "anyOf", "prefixItems":
			_, fit := parts(value, objects, nil)
			fits = fits && fit
		case "items":
			fits = fits && s.takes(value, objects, depth+1)
		case "enum":
			for _, option := range value.Array() {
				fits = fits && (!typed || is(kindOf(option)) || option.Type == gjson.Number && is("integer"))
			}
		case "const":
			fits = fits && typed && (is(kindOf(value)) || value.Type == gjson.Number && is("integer"))
		case "format":
			fits = fits && strictFormats[value.Str]
		case "pattern":
			fits = fits && !strings.Contains(value.Str, "(?=") && !strings.Contains(value.Str, "(?!") && !strings.Contains(value.Str, "(?<")
		default:
			fits = fits && !notStrict[word]
		}
		if !fits {
			return false
		}
	}
	return fits && (!is("object") || words["properties"].Exists() && words["additionalProperties"].Type == gjson.False) &&
		(!is("array") || words["items"].Exists())
}

// kindOf is the type that a JSON schema gives a plain value. A list and an object have none, because strict mode takes
// neither as a constant.
func kindOf(value gjson.Result) string {
	switch value.Type {
	case gjson.String:
		return "string"
	case gjson.Number:
		return "number"
	case gjson.True, gjson.False:
		return "boolean"
	case gjson.Null:
		return "null"
	}
	return ""
}
