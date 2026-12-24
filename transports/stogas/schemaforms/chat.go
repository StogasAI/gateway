package schemaforms

import (
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// chatAnswerDescription describes the function by which an open model gives its answer. With the words that Gemini
// gets, some of these models answer a greeting in plain text where their server can't have them call a function.
const chatAnswerDescription = "Gives the final answer to the user. Always answer by calling it, never in plain text, as soon as no other function has to be called first."

// An Answer is the function by which an open model gives its answer in JSON.
type Answer struct {
	Function string // Its name, or nothing where the model answers in the client's format.
	InText   bool   // Whether it takes the answer as a text (inText).
}

// ForChat returns the body of a Chat Completions request to an open model in which that gives its answer in JSON
// beside functions by one of the gateway's. forces reports whether the server has the model call a function when a
// request says so.
func ForChat(body []byte, forces bool) ([]byte, Answer) {
	format, choice := gjson.GetBytes(body, "response_format"), gjson.GetBytes(body, "tool_choice")
	if kind := format.Get("type").Str; kind != "json_schema" && kind != "json_object" || choice.Str == "none" {
		return body, Answer{}
	}
	declared := map[string]bool{}
	gjson.GetBytes(body, "tools").ForEach(func(_, tool gjson.Result) bool {
		declared[tool.Get("function.name").Str] = true
		return true
	})
	if len(declared) == 0 {
		return body, Answer{}
	}
	next, err := sjson.DeleteBytes(body, "response_format")
	answer := Answer{}
	if err == nil && (!choice.Exists() || choice.Str == "auto") {
		var function []byte
		function, answer = answerTool(format.Get("json_schema"), answerFunction(declared))
		next, err = sjson.SetRawBytes(next, "tools.-1", function)
		if err == nil && forces {
			next, err = sjson.SetBytes(next, "tool_choice", "required")
		}
	}
	if err != nil {
		return body, Answer{} // The body is no JSON.
	}
	return next, answer
}

// answerTool returns the tool that takes an answer in a client's format.
func answerTool(format gjson.Result, name string) ([]byte, Answer) {
	description, schema := chatAnswerDescription, parse(format.Get("schema"))
	if own := format.Get("description").Str; own != "" {
		description += "\n" + own
	}
	function := object{keyword("name", quoted(name)), keyword("description", quoted(description))}
	answer := Answer{Function: name, InText: !schema.describesArguments()}
	if answer.InText {
		function = append(function, keyword("parameters", inText(schema)))
	} else {
		function = append(function, keyword("parameters", schema))
		if format.Get("strict").Bool() {
			function = append(function, keyword("strict", &node{text: "true"}))
		}
	}
	return objectOf(keyword("type", quoted("function")), keyword("function", objectOf(function...))).append(nil), answer
}

// describesArguments reports whether a schema describes an object by the names of its properties, as the parameters
// of a function do.
func (n *node) describesArguments() bool {
	properties := n.members.get("properties")
	return n.members.get("type").value().Str == "object" && properties != nil && len(properties.members) > 0
}

// inText returns the parameters of a function that takes a value as a text. Open models call a function that names no
// property without any arguments, and many write a list or a choice in a property in another form, because the
// templates that show them their functions leave such a schema out (capture openai/json-answers-beside-functions).
func inText(schema *node) *node {
	description := textRule
	if len(schema.members) > 0 {
		description = quoted("A string that holds the answer in JSON by this schema: " + string(schema.append(nil)))
	}
	return objectOf(
		keyword("type", quoted("object")),
		keyword("properties", objectOf(keyword(answerProperty, objectOf(keyword("type", quoted("string")), keyword("description", description))))),
		keyword("required", listOf(quoted(answerProperty))),
	)
}

// Read returns the answer that the arguments of a call hold. A model can also write it as the arguments themselves.
func (a Answer) Read(arguments string) string {
	if !a.InText || !gjson.Valid(arguments) {
		return arguments
	}
	written := gjson.Parse(arguments).Map()
	value := written[answerProperty]
	if len(written) != 1 || !value.Exists() {
		return arguments
	}
	if value.Type != gjson.String {
		return value.Raw
	}
	if held := heldValue(value.Str); held != nil {
		return string(held)
	}
	return value.Str
}
