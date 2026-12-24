package schemaforms

import (
	"slices"
	"strconv"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// Beside functions, many models give no answer in JSON, or never call one. Some of Gemini's models call a function
// where their answer is due, and another after its result, so that an agent never reaches its end, and Google takes
// no JSON format at all where a request forces a call (capture google-cloud/generate-content-answers-beside-functions).
// The servers of most open models hold all that the model writes to the format, so that it can never call a
// function, and others drop the format (capture openai/json-answers-beside-functions). So these models give such an
// answer by a function that only the gateway knows, and have to call that one or another. A request that has the
// model call one of the client's functions gets no answer, so there the format only goes.

// answerProperty is the only property of a function that takes the answer in one. Where a request has no schema for
// it, Gemini's small models write plain text into a property of another name.
const answerProperty = "json"

// answerFunction returns the name of that function, which no other of the request has.
func answerFunction(name string, declared map[string]bool) string {
	free := name
	for number := 2; declared[free]; number++ {
		free = name + "_" + strconv.Itoa(number)
	}
	return free
}

const answerDescription = "Gives the final answer to the user. Call it as soon as no other function has to be called first."

// answerAsCall returns a request in which Gemini gives its answer in JSON by a function, and the name of that.
// Google holds the call to the schema of the answer.
func answerAsCall(body []byte) ([]byte, string) {
	const format, mode = "generationConfig.responseMimeType", "toolConfig.functionCallingConfig.mode"
	calls := gjson.GetBytes(body, mode).Str
	if gjson.GetBytes(body, format).Str != "application/json" || calls == "NONE" {
		return body, ""
	}
	functions, declared, index := "", map[string]bool{}, 0
	gjson.GetBytes(body, "tools").ForEach(func(_, tool gjson.Result) bool {
		tool.Get("functionDeclarations").ForEach(func(_, function gjson.Result) bool {
			functions, declared[function.Get("name").Str] = "tools."+strconv.Itoa(index)+".functionDeclarations", true
			return true
		})
		index++
		return true
	})
	if functions == "" {
		return body, ""
	}
	schema := gjson.GetBytes(body, "generationConfig.responseJsonSchema").Raw
	next, err := sjson.DeleteBytes(body, format)
	if err == nil {
		next, err = sjson.DeleteBytes(next, "generationConfig.responseJsonSchema")
	}
	name := ""
	if err == nil && calls != "ANY" {
		if schema == "" {
			schema = `{"type":"object"}`
		}
		name = answerFunction("final_answer", declared)
		next, err = sjson.SetRawBytes(next, functions+".-1", []byte(`{"name":"`+name+`","description":"`+answerDescription+`","parametersJsonSchema":`+schema+`}`))
		if err == nil {
			next, err = sjson.SetBytes(next, mode, "ANY")
		}
	}
	if err != nil {
		return body, "" // The body is no JSON.
	}
	return next, name
}

// numbered returns the schema of an answer that Gemini gives by a function, with a number in front of the name of
// each property that would come too early: Gemini writes the arguments of a call by their names in the alphabet,
// and an answer in the order of its schema, in which many schemas have the reasons come before the result. It
// reports whether it could number them.
func numbered(root *node) (*node, bool) {
	w, whole := writer{root: root, numbers: map[*node]map[string]string{}}, true
	var number, write func(*node) *node
	number = func(schema *node) *node {
		// The references in a schema with an address of its own start there.
		whole = whole && (schema == root || !schema.hasOwnReferences())
		if properties := schema.members.get("properties"); properties.isObject() {
			w.numbers[properties] = numbersOf(properties.members)
		}
		schema.within(number)
		return schema
	}
	if number(root); !whole {
		return root, false
	}
	write = func(n *node) *node {
		next := n.each(write)
		names, properties := w.numbers[n], w.numbers[n.members.get("properties")]
		members := slices.Clone(next.members)
		for index := range members {
			switch member := &members[index]; {
			case names[member.name] != "":
				member.key, member.name = `"`+names[member.name]+member.key[1:], names[member.name]+member.name
			case member.name == "required" && len(properties) > 0:
				member.value = member.value.each(func(name *node) *node {
					if number := properties[name.value().Str]; number != "" {
						return &node{text: `"` + number + name.text[1:]}
					}
					return name
				})
			case member.isPath():
				// Google also checks the references in keywords that it ignores.
				if target, path := w.follow(*member); target != nil && path != member.value.text {
					member.value = &node{text: path}
				}
			}
		}
		if slices.Equal(members, next.members) {
			return next
		}
		return objectOf(members...)
	}
	return write(root), true
}

// numbersOf returns what the names of properties get in front so that they come in their order. The last ones that
// are in the order of the alphabet keep their names. A name that starts with a digit, or with what comes before
// those, always gets a number, so that the reader can tell both apart.
func numbersOf(properties object) map[string]string {
	kept := len(properties)
	for kept > 0 && properties[kept-1].name >= ":" && (kept == len(properties) || properties[kept-1].name < properties[kept].name) {
		kept--
	}
	numbers, digits := make(map[string]string, kept), len(strconv.Itoa(kept))
	for index, property := range properties[:kept] {
		number := strconv.Itoa(index + 1)
		for len(number) < digits {
			number = "0" + number
		}
		numbers[property.name] = number + "_"
	}
	return numbers
}
