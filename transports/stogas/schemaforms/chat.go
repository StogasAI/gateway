package schemaforms

import (
	"strings"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// The function by which an open model gives its answer. Under the name that Gemini gets, Gemma 4 calls one of the
// client's for some questions that need none, and with Gemini's words some models answer a greeting in plain text.
const (
	chatAnswerName        = "answer_user"
	chatAnswerDescription = "Gives the final answer to the user. Always answer by calling it, never in plain text, as soon as no other function has to be called first."
)

// An Answer is the function by which an open model gives its answer in JSON.
type Answer struct {
	Function string // Its name, or nothing where the model answers in the client's format.
	InText   bool   // Whether it takes the answer as a text (inText).
}

// ForChat returns the body of a Chat Completions request to an open model in which that gives its answer in JSON
// beside functions by one of the gateway's. forces reports whether the server takes a request that requires a call,
// and holds whether it holds the arguments of a call to a schema.
func ForChat(body []byte, forces, holds bool) ([]byte, Answer) {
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
		function, answer = answerTool(format.Get("json_schema"), answerFunction(chatAnswerName, declared), holds)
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
func answerTool(format gjson.Result, name string, holds bool) ([]byte, Answer) {
	description, schema := chatAnswerDescription, parse(format.Get("schema"))
	if own := format.Get("description").Str; own != "" {
		description += "\n" + own
	}
	answer, strict := Answer{Function: name, InText: !schema.describesArguments()}, format.Get("strict").Bool()
	if answer.InText {
		schema, strict = inText(schema), holds
	}
	function := object{keyword("name", quoted(name)), keyword("description", quoted(description)), keyword("parameters", schema)}
	if strict {
		function = append(function, keyword("strict", &node{text: "true"}))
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
		description = quoted("The answer as a JSON text. This JSON Schema describes it, and is no part of it: " + string(schema.append(nil)))
	}
	return objectOf(
		keyword("type", quoted("object")),
		keyword("properties", objectOf(keyword(answerProperty, objectOf(keyword("type", quoted("string")), keyword("description", description))))),
		keyword("required", listOf(quoted(answerProperty))),
		keyword("additionalProperties", noValue()),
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

// ReadText returns the answer that a model wrote as its text in place of a call. gpt-oss at times writes the
// arguments there, or the token that ends a call behind its answer (capture
// google-cloud/chat-completions-answers-in-text).
func (a Answer) ReadText(text string) string {
	if answer := a.Read(strings.TrimSuffix(text, "<|call|>")); gjson.Valid(answer) {
		return answer
	}
	return text
}
