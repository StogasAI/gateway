package schemas

import (
	"encoding/json"

	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

// OpenAI's programmatic tool calling: a program that the model wrote to call the request's tools, and what it wrote. Both
// are carried verbatim (see isRawPreservedItem), because OpenAI takes a program back only as it was.
const (
	ResponsesMessageTypeProgram       ResponsesMessageType = "program"        // call_id, code, fingerprint
	ResponsesMessageTypeProgramOutput ResponsesMessageType = "program_output" // call_id, result, status
)

func isProgramItem(t string) bool {
	return t == string(ResponsesMessageTypeProgram) || t == string(ResponsesMessageTypeProgramOutput)
}

// surfaceProgram decodes the code of a program, and the result of its output as the output of a call, beside the
// preserved bytes.
func (m *ResponsesMessage) surfaceProgram(data []byte) error {
	var program struct {
		Code   *string `json:"code"`
		Result *string `json:"result"`
	}
	if err := Unmarshal(data, &program); err != nil {
		return err
	}
	if m.ResponsesToolMessage == nil {
		m.ResponsesToolMessage = &ResponsesToolMessage{}
	}
	if program.Code != nil {
		m.ResponsesCodeInterpreterToolCall = &ResponsesCodeInterpreterToolCall{Code: program.Code}
	}
	if program.Result != nil {
		m.ResponsesToolMessage.Output = &ResponsesToolMessageOutputStruct{ResponsesToolCallOutputStr: program.Result}
	}
	return nil
}

// ProgramFingerprint is the state that OpenAI goes on with a program from, or "" for any other item. Only the account
// that ran the program reads it.
func (m *ResponsesMessage) ProgramFingerprint() string {
	if m.Type == nil || *m.Type != ResponsesMessageTypeProgram {
		return ""
	}
	return gjson.GetBytes(m.rawPreserved, "fingerprint").String()
}

// WithSearchedTools returns the output of a tool search with other tools, such as those that a model without programs
// takes. m is not modified.
func (m ResponsesMessage) WithSearchedTools(tools json.RawMessage) ResponsesMessage {
	if changed, err := sjson.SetRawBytes(append([]byte(nil), m.rawPreserved...), "tools", tools); err == nil {
		m.ToolSearchOutputTools, m.rawPreserved = tools, changed
	}
	return m
}

// WithProgramFingerprint returns a program with another fingerprint. m is not modified.
func (m ResponsesMessage) WithProgramFingerprint(fingerprint string) ResponsesMessage {
	if changed, err := sjson.SetBytes(append([]byte(nil), m.rawPreserved...), "fingerprint", fingerprint); err == nil {
		m.rawPreserved = changed
	}
	return m
}
