package schemas

import (
	"encoding/json"
	"strings"
	"testing"
)

// OpenAI takes a program back only as it was, with its fingerprint, so both items keep their bytes. Their code and
// result are decoded beside them.
func TestProgramItemsGoBackWhole(t *testing.T) {
	program := `{"id":"cm_1","type":"program","call_id":"call_1","code":"text(1 + 2);\n","fingerprint":"gAAAAA=="}`
	output := `{"id":"cmo_1","type":"program_output","status":"completed","call_id":"call_1","result":"{\"A1\":7}"}`
	for _, item := range []string{program, output} {
		var message ResponsesMessage
		if err := Unmarshal([]byte(item), &message); err != nil {
			t.Fatal(err)
		}
		copied := DeepCopyResponsesMessage(message)
		for _, kept := range []ResponsesMessage{message, copied} {
			written, err := MarshalSorted(kept)
			if err != nil || string(written) != item {
				t.Errorf("wrote %s (%v), want %s", written, err, item)
			}
			if *kept.CallID != "call_1" {
				t.Errorf("the call of %s is %q", item, *kept.CallID)
			}
		}
	}

	var message ResponsesMessage
	if err := Unmarshal([]byte(program), &message); err != nil {
		t.Fatal(err)
	}
	if code := message.ResponsesCodeInterpreterToolCall.Code; *code != "text(1 + 2);\n" || message.ProgramFingerprint() != "gAAAAA==" {
		t.Errorf("read the code %q and the fingerprint %q", *code, message.ProgramFingerprint())
	}
	bound := message.WithProgramFingerprint("bound:gAAAAA==")
	written, err := MarshalSorted(bound)
	want := `{"id":"cm_1","type":"program","call_id":"call_1","code":"text(1 + 2);\n","fingerprint":"bound:gAAAAA=="}`
	if err != nil || string(written) != want || message.ProgramFingerprint() != "gAAAAA==" {
		t.Errorf("wrote %s (%v), want %s, and left %q", written, err, want, message.ProgramFingerprint())
	}
	if err := Unmarshal([]byte(output), &message); err != nil {
		t.Fatal(err)
	}
	if result := message.ResponsesToolMessage.Output.ResponsesToolCallOutputStr; *result != `{"A1":7}` || message.ProgramFingerprint() != "" {
		t.Errorf("read the result %q and the fingerprint %q", *result, message.ProgramFingerprint())
	}
	if err := Unmarshal([]byte(`{"type":"program","call_id":"call_1","code":7}`), &message); err == nil {
		t.Error("a program whose code is a number decodes")
	}
}

// The output of a tool search gets other tools in its decoded field and in the bytes that go on.
func TestASearchsOutputTakesOtherTools(t *testing.T) {
	const loaded = `{"type":"tool_search_output","call_id":null,"execution":"server","status":"completed","tools":%s}`
	message := ResponsesMessage{}
	if err := Unmarshal([]byte(strings.Replace(loaded, "%s", `[{"type":"function","name":"a"}]`, 1)), &message); err != nil {
		t.Fatal(err)
	}
	other := `[{"type":"function","name":"b"}]`
	changed := message.WithSearchedTools(json.RawMessage(other))
	written, err := MarshalSorted(changed)
	if want := strings.Replace(loaded, "%s", other, 1); err != nil || string(written) != want || string(changed.ToolSearchOutputTools) != other {
		t.Errorf("wrote %s (%v), want %s", written, err, want)
	}
	if string(message.ToolSearchOutputTools) != `[{"type":"function","name":"a"}]` {
		t.Errorf("the item that it was copied from holds %s", message.ToolSearchOutputTools)
	}
}
