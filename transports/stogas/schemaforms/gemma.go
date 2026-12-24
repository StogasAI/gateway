package schemaforms

import (
	"slices"

	"github.com/tidwall/gjson"
)

// gemmaRefuses are the keywords for which Bedrock refuses a whole request to Gemma 4 with "The task request was
// rejected by the target", while its other models take them, as LiteLLM found for each one
// (https://github.com/BerriAI/litellm/pull/54214).
var gemmaRefuses = map[string]bool{
	"$dynamicAnchor": true, "$dynamicRef": true, "$recursiveAnchor": true, "$recursiveRef": true,
	"contains": true, "dependencies": true, "dependentRequired": true, "dependentSchemas": true,
	"else": true, "if": true, "maxContains": true, "maxProperties": true, "minContains": true,
	"minProperties": true, "propertyNames": true, "then": true, "unevaluatedItems": true,
	"unevaluatedProperties": true, "uniqueItems": true,
}

// ForGemma returns the body of a Responses request with the schemas of its functions as Gemma 4 on Bedrock takes
// them, without the keywords that it refuses. The model then learns less about the arguments, which the client
// that runs the function reads and can refuse. No answer has a schema there, because Bedrock gives Gemma no
// structured outputs.
func ForGemma(body []byte) []byte {
	var text []byte
	from := 0
	gjson.GetBytes(body, "tools").ForEach(func(_, tool gjson.Result) bool {
		schema := tool.Get("parameters")
		written := parse(schema)
		if next := forGemma(written); next != written {
			text = next.append(append(text, body[from:schema.Index]...))
			from = schema.Index + len(schema.Raw)
		}
		return true
	})
	if from == 0 {
		return body
	}
	return append(text, body[from:]...)
}

// forGemma returns a schema, or a list of them, without the keywords that Gemma refuses.
func forGemma(n *node) *node {
	next := &node{kind: n.kind}
	for _, item := range n.items {
		next.items = append(next.items, forGemma(item))
	}
	for _, member := range n.members {
		if gemmaRefuses[member.name] {
			continue
		}
		switch member.name {
		case "$defs", "definitions", "patternProperties", "properties":
			member.value = eachForGemma(member.value)
		case "additionalItems", "additionalProperties", "allOf", "anyOf", "items", "not", "oneOf", "prefixItems":
			member.value = forGemma(member.value)
		}
		next.members = append(next.members, member)
	}
	if slices.Equal(next.members, n.members) && slices.Equal(next.items, n.items) {
		return n
	}
	return next
}

// eachForGemma returns the schemas that the client has named, which can have the name of a keyword.
func eachForGemma(named *node) *node {
	next := &node{kind: named.kind}
	for _, member := range named.members {
		member.value = forGemma(member.value)
		next.members = append(next.members, member)
	}
	if slices.Equal(next.members, named.members) {
		return named
	}
	return next
}
