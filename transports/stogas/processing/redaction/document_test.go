package redaction

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// Values of one kind have the same placeholder, so the keys that held them need a number to stay two
// entries for whoever reads the document.
func TestKeysOfADocumentStayApart(t *testing.T) {
	t.Parallel()
	policies := map[Action]*Policy{
		ActionReplace: mustCompilePolicy(t, Options{Patterns: []Pattern{PatternEmailAddress}}),
		ActionRestore: mustCompilePolicy(t, Options{Patterns: []Pattern{PatternEmailAddress}, Action: ActionRestore}),
	}
	for _, test := range []struct {
		name         string
		action       Action
		source, want string
	}{
		{"two values", ActionReplace, `{"ana@corp.io":1,"bob@corp.io":2}`, `{"<EMAIL_ADDRESS>":1,"<EMAIL_ADDRESS>_2":2}`},
		{"three values", ActionReplace, `{"ana@corp.io":1, "bob@corp.io" : 2, "li@corp.io":{}}`,
			`{"<EMAIL_ADDRESS>":1, "<EMAIL_ADDRESS>_2" : 2, "<EMAIL_ADDRESS>_3":{}}`},
		{"one value twice", ActionReplace, `{"ana@corp.io":1,"ana@corp.io":2}`, `{"<EMAIL_ADDRESS>":1,"<EMAIL_ADDRESS>":2}`},
		{"other text in the key", ActionReplace, `{"to ana@corp.io":1,"cc ana@corp.io":2,"to bob@corp.io":3}`,
			`{"to <EMAIL_ADDRESS>":1,"cc <EMAIL_ADDRESS>":2,"to <EMAIL_ADDRESS>_2":3}`},
		{"two objects", ActionReplace, `[{"ana@corp.io":1},{"bob@corp.io":2}]`, `[{"<EMAIL_ADDRESS>":1},{"<EMAIL_ADDRESS>":2}]`},
		{"an object inside another", ActionReplace, `{"ana@corp.io":{"bob@corp.io":[{"li@corp.io":1}]},"eva@corp.io":2}`,
			`{"<EMAIL_ADDRESS>":{"<EMAIL_ADDRESS>":[{"<EMAIL_ADDRESS>":1}]},"<EMAIL_ADDRESS>_2":2}`},
		{"values", ActionReplace, `{"a":"ana@corp.io","b":["bob@corp.io","li@corp.io"]}`,
			`{"a":"<EMAIL_ADDRESS>","b":["<EMAIL_ADDRESS>","<EMAIL_ADDRESS>"]}`},
		// A client can send a placeholder back beside a value.
		{"a placeholder before", ActionReplace, `{"<EMAIL_ADDRESS>":1,"bob@corp.io":2}`, `{"<EMAIL_ADDRESS>":1,"<EMAIL_ADDRESS>_2":2}`},
		{"a placeholder after", ActionReplace, `{"bob@corp.io":2,"<EMAIL_ADDRESS>":1}`, `{"<EMAIL_ADDRESS>":2,"<EMAIL_ADDRESS>_2":1}`},
		{"a number that is taken", ActionReplace, `{"ana@corp.io":1,"<EMAIL_ADDRESS>_2":2,"bob@corp.io":3}`,
			`{"<EMAIL_ADDRESS>":1,"<EMAIL_ADDRESS>_2":2,"<EMAIL_ADDRESS>_3":3}`},
		{"a number that is taken later", ActionReplace, `{"ana@corp.io":1,"bob@corp.io":3,"<EMAIL_ADDRESS>_2":2}`,
			`{"<EMAIL_ADDRESS>":1,"<EMAIL_ADDRESS>_2":3,"<EMAIL_ADDRESS>_2_2":2}`},
		{"a placeholder twice", ActionReplace, `{"<EMAIL_ADDRESS>":1,"<EMAIL_ADDRESS>":2,"to":"ana@corp.io"}`,
			`{"<EMAIL_ADDRESS>":1,"<EMAIL_ADDRESS>":2,"to":"<EMAIL_ADDRESS>"}`},
		{"escapes", ActionReplace, `{"\u0061na@corp.io":1,"\"bob@corp.io\"":2,"\"li@corp.io\"":3}`,
			`{"<EMAIL_ADDRESS>":1,"\"<EMAIL_ADDRESS>\"":2,"\"<EMAIL_ADDRESS>\"_2":3}`},
		{"a document in a string", ActionReplace, `{"body":"{\"ana@corp.io\":1,\"bob@corp.io\":2}","li@corp.io":0}`,
			`{"body":"{\"<EMAIL_ADDRESS>\":1,\"<EMAIL_ADDRESS>_2\":2}","<EMAIL_ADDRESS>":0}`},
		{"several documents", ActionReplace, "{\"ana@corp.io\":1}\n{\"bob@corp.io\":2}", "{\"<EMAIL_ADDRESS>\":1}\n{\"<EMAIL_ADDRESS>\":2}"},
		// The numbers of restored values tell them apart already.
		{"restored values", ActionRestore, `{"ana@corp.io":1,"bob@corp.io":2,"ana@corp.io":3}`,
			`{"<EMAIL_ADDRESS_1>":1,"<EMAIL_ADDRESS_2>":2,"<EMAIL_ADDRESS_1>":3}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			for where, source := range map[string]string{
				"arguments": `[{"role":"assistant","tool_calls":[{"type":"function","function":{"name":"f","arguments":` + string(encodeJSONString([]byte(test.source))) + `}}]}]`,
				"content":   `[{"role":"tool","content":` + string(encodeJSONString([]byte(test.source))) + `}]`,
			} {
				raw := map[string]json.RawMessage{"messages": json.RawMessage(source)}
				if err := NewWithPolicy(policies[test.action]).RedactRequestFields(raw, SurfaceChat, nil); err != nil {
					t.Fatal(err)
				}
				want := strings.Replace(source, string(encodeJSONString([]byte(test.source))), string(encodeJSONString([]byte(test.want))), 1)
				if got := string(raw["messages"]); got != want {
					t.Errorf("%s: got %s\nwant %s", where, got, want)
				}
			}
			if test.action != ActionReplace {
				return
			}
			// A reply's arguments, whole and in pieces.
			policy := mustCompilePolicy(t, Options{Patterns: []Pattern{PatternEmailAddress}, Parts: PartsOf(PartResponse)})
			text, _, err := streamedText(t, NewReply(policy, nil), piecesOf(test.source, 3), TextKind{JSON: true})
			if err != nil || text != test.want {
				t.Errorf("stream: got %s, %v\nwant %s", text, err, test.want)
			}
		})
	}
}

// Many keys with one placeholder take time and memory that grow with their number alone, also when the
// client has taken the numbers that they would get.
func TestManyKeysWithOnePlaceholder(t *testing.T) {
	t.Parallel()
	const count = 20_000
	policy := mustCompilePolicy(t, Options{Patterns: []Pattern{PatternEmailAddress}})
	var source strings.Builder
	source.WriteString(`{"first@corp.io":0`)
	for i := range count {
		fmt.Fprintf(&source, `,"<EMAIL_ADDRESS>_%d":0,"user%d@corp.io":0`, i*2+2, i)
	}
	source.WriteByte('}')
	reserved := 0
	redactor := NewWithPolicy(policy)
	redactor.reserveExpansion = func(bytes int) error { reserved = bytes; return nil }
	out, _, _, err := redactor.redactDocument([]byte(source.String()))
	if err != nil {
		t.Fatal(err)
	}
	entries := map[string]int{}
	if err := json.Unmarshal(out, &entries); err != nil || len(entries) != 2*count+1 {
		t.Fatalf("%d entries, %v, want %d", len(entries), err, 2*count+1)
	}
	if least := 2 * count * keyNameBytes; reserved < least {
		t.Errorf("reserved %d bytes, want %d at least", reserved, least)
	}
	full := errors.New("full")
	redactor = NewWithPolicy(policy)
	redactor.reserveExpansion = func(bytes int) error {
		if bytes > 1<<20 {
			return full
		}
		return nil
	}
	if _, _, _, err := redactor.redactDocument([]byte(source.String())); !errors.Is(err, full) {
		t.Errorf("got %v, want the refusal of the memory", err)
	}
}
