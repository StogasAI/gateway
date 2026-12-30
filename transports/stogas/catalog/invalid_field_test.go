package catalog

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// A body of valid JSON that holds a value of the wrong type gets an error that names the field, the types that it
// takes and the one that it got, and a body that is not JSON keeps the error for that.
func TestRequestNamesTheFieldOfTheWrongType(t *testing.T) {
	const responses, chat = "/v1/responses", "/v1/chat/completions"
	for _, test := range []struct{ path, fields, param, problem string }{
		{responses, `"input":"hi","stream":"yes"`, "stream", "expected a boolean, but got a string"},
		{responses, `"input":"hi","temperature":"hot"`, "temperature", "expected a number, but got a string"},
		{responses, `"input":"hi","top_k":1.5`, "top_k", "expected an integer, but got a decimal number"},
		{responses, `"input":"hi","service_tier":3`, "service_tier", "expected a string, but got an integer"},
		{responses, `"input":"hi","reasoning":{"mode":1}`, "reasoning.mode", "expected a string, but got an integer"},
		{responses, `"input":"hi","tools":3`, "tools", "expected an array, but got an integer"},
		{responses, `"input":"hi","tools":["find"]`, "tools[0]", "expected an object, but got a string"},
		{responses, `"input":"hi","tools":[null]`, "tools[0]", "expected an object, but got null"},
		{responses, `"input":"hi","tools":[{"type":"function","name":"find"},{"type":"web_search","search_context_size":3}]`, "tools[1].search_context_size", "expected a string, but got an integer"},
		{responses, `"input":"hi","tools":[{"type":"web_search","user_location":3}]`, "tools[0].user_location", "expected an object, but got an integer"},
		{responses, `"input":"hi","tools":[{"type":"web_search","image_settings":{"caption":"short","max_results":3}}]`, "tools[0].image_settings.caption", "expected a boolean, but got a string"},
		{responses, `"input":"hi","tools":[{"type":3}]`, "tools[0].type", "expected a string, but got an integer"},
		{responses, `"input":"hi","text":{"format":3}`, "text.format", "expected an object, but got an integer"},
		{responses, `"input":[{"role":"user","content":"hi"},{"role":"user","content":3}]`, "input[1].content", "expected a string or an array, but got an integer"},
		{responses, `"input":[{"role":"user","content":[{"type":"input_text","text":"hi"},{"type":"input_text","text":3}]}]`, "input[0].content[1].text", "expected a string, but got an integer"},
		{responses, `"input":3`, "input", "expected a string or an array, but got an integer"},
		{chat, `"messages":[{"role":"user","content":"hi"}],"stream":"yes"`, "stream", "expected a boolean, but got a string"},
		{chat, `"messages":[{"role":"user","content":[{"type":"text","text":3}]}]`, "messages[0].content[0].text", "expected a string, but got an integer"},
		{chat, `"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":3}}]`, "tools[0].function.name", "expected a string, but got an integer"},
		{chat, `"messages":[{"role":"user","content":"hi"}],"temperature":"hot"`, "temperature", "expected a number, but got a string"},
		{responses, `"model":3,"input":"hi"`, "model", "expected a string, but got an integer"},
	} {
		body := `{` + test.fields + `}`
		if !strings.HasPrefix(test.fields, `"model"`) {
			body = `{"model":"provider:openai gpt-5.6-sol",` + test.fields + `}`
		}
		_, err := ResolveRequest(RequestInput{Method: "POST", Path: test.path, Body: []byte(body), Policy: policyConfig(3)})
		var refusal APIError
		if want := "Invalid type for '" + test.param + "': " + test.problem + " instead."; !errors.As(err, &refusal) || refusal.Message != want || refusal.Param != test.param {
			t.Errorf("%s %s: error = %#v, want %s", test.path, test.fields, err, want)
		}
	}

	if _, err := ResolveRequest(RequestInput{Method: "POST", Path: responses, Body: []byte(`{"model":"gpt-5.6-sol","input":"hi"`), Policy: policyConfig(3)}); !errors.Is(err, ErrInvalidJSON) {
		t.Errorf("truncated body: error = %v, want invalid JSON", err)
	}
}

// The search for an invalid value decodes an object once for each of its members, so without a bound a request of
// 1 MB with a wide object would keep a processor busy for minutes.
func TestTheSearchForAnInvalidValueIsBounded(t *testing.T) {
	object := func(members int) json.RawMessage {
		var text strings.Builder
		text.WriteString(`{"last":3`)
		for i := range members {
			fmt.Fprintf(&text, `,"label_%d":"value"`, i)
		}
		return json.RawMessage(text.String() + "}")
	}
	for _, test := range []struct {
		name, param string
		value       json.RawMessage
	}{
		{"a small object", "labels.last", object(100)},
		{"a wide object", "labels", object(100_000)},
		{"a long list", "labels[50000]", json.RawMessage("[" + strings.Repeat("{},", 50_000) + "3]")},
		{"a field past the bound", "labels.last", json.RawMessage(`{"last":3,"text":"` + strings.Repeat("a", maxLocatedBytes) + `"}`)},
	} {
		decoded := 0
		refusal := invalidTypedField(map[string]json.RawMessage{"labels": test.value}, func(part map[string]json.RawMessage) error {
			decoded += len(part["labels"])
			if test.value[0] == '[' {
				return json.Unmarshal(part["labels"], new([]map[string]string))
			}
			return json.Unmarshal(part["labels"], new(map[string]string))
		})
		if refusal.Param != test.param || refusal.StatusCode != 400 {
			t.Errorf("%s: the error names %q, want %q", test.name, refusal.Param, test.param)
		}
		if limit := maxLocatedBytes + 3*len(test.value); decoded > limit {
			t.Errorf("%s: the search decoded %d bytes, more than %d", test.name, decoded, limit)
		}
	}
}
