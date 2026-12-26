package utils

import (
	"bytes"
	"encoding/json"
	"strings"
)

// ObjectArguments returns the arguments of an earlier call as the JSON object that Claude and Gemini hold where
// OpenAI's formats hold a text, with its keys in their order, which a prompt cache needs. A model does not always
// write an object, or the output limit cuts it, and the client keeps the call beside the error that it answered.
// Such a text goes whole under the key that Anthropic's documentation gives invalid JSON
// (https://platform.claude.com/docs/en/agents-and-tools/tool-use/fine-grained-tool-streaming), so that the model
// reads what it wrote.
func ObjectArguments(text string) json.RawMessage {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || trimmed == "null" {
		return json.RawMessage("{}")
	}
	var object bytes.Buffer
	if trimmed[0] == '{' && json.Compact(&object, []byte(trimmed)) == nil {
		return object.Bytes()
	}
	invalid, _ := json.Marshal(map[string]string{"INVALID_JSON": text}) // A text always encodes.
	return invalid
}
