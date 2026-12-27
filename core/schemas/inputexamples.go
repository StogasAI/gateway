package schemas

import (
	"bytes"
	"encoding/json"
)

// Anthropic takes each of a tool's input_examples as the input itself, an object that follows the tool's
// schema. ChatToolInputExample names an input and a description inside the example instead, which would
// write {"input":null} for every example of Anthropic's form, so an example keeps the client's own JSON.

func (e *ChatToolInputExample) UnmarshalJSON(data []byte) error {
	type named ChatToolInputExample
	var read named
	if err := json.Unmarshal(data, &read); err != nil {
		// The input's own description, or another value of that name, is no text.
		read = named{}
	}
	read.Raw = bytes.Clone(data)
	*e = ChatToolInputExample(read)
	return nil
}

func (e ChatToolInputExample) MarshalJSON() ([]byte, error) {
	if e.Raw != nil {
		return e.Raw, nil
	}
	type named ChatToolInputExample
	return json.Marshal(named(e))
}
