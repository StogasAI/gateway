package catalog

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// A body of valid JSON that holds a value of the wrong type gets an error that names the field,
// and a body that is not JSON keeps the error for that.
func TestRequestNamesTheFieldOfTheWrongType(t *testing.T) {
	const responses, chat = "/v1/responses", "/v1/chat/completions"
	for _, test := range []struct{ path, fields, param string }{
		{responses, `"input":"hi","stream":"yes"`, "stream"},
		{responses, `"input":"hi","temperature":"hot"`, "temperature"},
		{responses, `"input":"hi","service_tier":3`, "service_tier"},
		{responses, `"input":"hi","reasoning":{"mode":1}`, "reasoning.mode"},
		{responses, `"input":"hi","tools":3`, "tools"},
		{responses, `"input":"hi","tools":[{"type":"function","name":"find"},{"type":"web_search","search_context_size":3}]`, "tools[1].search_context_size"},
		{responses, `"input":"hi","tools":[{"type":"web_search","user_location":3}]`, "tools[0].user_location"},
		{responses, `"input":"hi","tools":[{"type":"web_search","image_settings":{"caption":"short","max_results":3}}]`, "tools[0].image_settings.caption"},
		{responses, `"input":"hi","tools":[{"type":3}]`, "tools[0]"},
		{responses, `"input":"hi","text":{"format":3}`, "text.format"},
		{responses, `"input":[{"role":"user","content":"hi"},{"role":"user","content":3}]`, "input[1].content"},
		{responses, `"input":[{"role":"user","content":[{"type":"input_text","text":"hi"},{"type":"input_text","text":3}]}]`, "input[0].content[1].text"},
		{responses, `"input":3`, "input"},
		{chat, `"messages":[{"role":"user","content":"hi"}],"stream":"yes"`, "stream"},
		{chat, `"messages":[{"role":"user","content":[{"type":"text","text":3}]}]`, "messages[0].content[0].text"},
		{chat, `"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":3}}]`, "tools[0].function.name"},
		{chat, `"messages":[{"role":"user","content":"hi"}],"temperature":"hot"`, "temperature"},
	} {
		body := `{"model":"provider:openai gpt-5.6-sol",` + test.fields + `}`
		_, err := ResolveRequest(RequestInput{Method: "POST", Path: test.path, Body: []byte(body), Policy: policyConfig(3)})
		var refusal APIError
		if !errors.As(err, &refusal) || refusal != invalidField(test.param) {
			t.Errorf("%s %s: error = %#v, want %s named", test.path, test.fields, err, test.param)
		}
	}

	if _, err := ResolveRequest(RequestInput{Method: "POST", Path: responses, Body: []byte(`{"model":3,"input":"hi"}`), Policy: policyConfig(3)}); !errors.Is(err, invalidField("model")) {
		t.Errorf("model that is a number: error = %v", err)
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
		{"a field past the bound", "", json.RawMessage(`{"last":3,"text":"` + strings.Repeat("a", maxLocatedBytes) + `"}`)},
	} {
		decoded := 0
		refusal := invalidTypedField(map[string]json.RawMessage{"labels": test.value}, func(part map[string]json.RawMessage) bool {
			decoded += len(part["labels"])
			if test.value[0] == '[' {
				return json.Unmarshal(part["labels"], new([]map[string]string)) == nil
			}
			return json.Unmarshal(part["labels"], new(map[string]string)) == nil
		})
		if refusal.Param != test.param || refusal.StatusCode != 400 {
			t.Errorf("%s: the error names %q, want %q", test.name, refusal.Param, test.param)
		}
		if limit := maxLocatedBytes + len(test.value); decoded > limit {
			t.Errorf("%s: the search decoded %d bytes, more than %d", test.name, decoded, limit)
		}
	}
}
