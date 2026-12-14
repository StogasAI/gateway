package catalog

import (
	"errors"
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

	// The search for the field decodes the body again, so a large body gets no name.
	large := `{"model":"provider:openai gpt-5.6-sol","input":"` + strings.Repeat("a", maxLocatedRequestBytes) + `","temperature":"hot"}`
	_, err := ResolveRequest(RequestInput{Method: "POST", Path: responses, Body: []byte(large), Policy: policyConfig(3)})
	var refusal APIError
	if !errors.As(err, &refusal) || refusal.StatusCode != 400 || refusal.Param != "" || refusal.Message != "A request field has an invalid type or value" {
		t.Errorf("large body: error = %#v", err)
	}

	if _, err := ResolveRequest(RequestInput{Method: "POST", Path: responses, Body: []byte(`{"model":3,"input":"hi"}`), Policy: policyConfig(3)}); !errors.Is(err, invalidField("model")) {
		t.Errorf("model that is a number: error = %v", err)
	}
	if _, err := ResolveRequest(RequestInput{Method: "POST", Path: responses, Body: []byte(`{"model":"gpt-5.6-sol","input":"hi"`), Policy: policyConfig(3)}); !errors.Is(err, ErrInvalidJSON) {
		t.Errorf("truncated body: error = %v, want invalid JSON", err)
	}
}
