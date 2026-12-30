package redaction

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

const testCiphertext = "gAAAAABrTzVh8dQ2mX0aLr5tYk3nWc7bUe9pSg1fHj4oKi6lMq_ZvNxBwDyCsRuTgEhFaJ-PbQcOdIeAtGrKsLm=="

// longTokens is a pattern that customers write for keys of their own, which ciphertext matches too.
var longTokens = CustomPattern{Expression: `[A-Za-z0-9_=-]{40,}`}

// Only its provider reads the ciphertext in a message, and refuses it changed. The same key anywhere
// else is text like any other, so that a redaction cannot miss a value under it.
func TestCiphertextInAMessageStays(t *testing.T) {
	t.Parallel()
	policy := partsPolicy(t, Options{CustomPatterns: []CustomPattern{longTokens}})
	const found = "<CUSTOM_PII>"
	for name, test := range map[string]struct{ item, want string }{
		"a message to an agent": {`{"type":"agent_message","author":"/root","recipient":"/root/a","content":[{"type":"input_text","text":"Task: SECRET"},{"type":"encrypted_content","encrypted_content":"SECRET"}]}`, found + " SECRET"},
		"the type last":         {`{"content":[{"encrypted_content":"SECRET","type":"encrypted_content"}],"type":"agent_message"}`, "SECRET"},
		"an escaped type":       {`{"type":"agent_message","content":[{"type":"encrypted\u005fcontent","encrypted_content":"SECRET"}]}`, "SECRET"},
		"Claude's compaction":   {`{"role":"assistant","content":[{"type":"compaction","summary":"Key SECRET","encrypted_content":"SECRET"}]}`, found + " SECRET"},
		"a text part":           {`{"role":"user","content":[{"type":"input_text","text":"hi","encrypted_content":"SECRET"}]}`, found},
		"no type":               {`{"role":"user","content":[{"encrypted_content":"SECRET"}]}`, found},
		"two types":             {`{"role":"user","content":[{"type":"encrypted_content","encrypted_content":"SECRET","type":"input_text"}]}`, found},
		"a list":                {`{"role":"user","content":[{"type":"encrypted_content","encrypted_content":["SECRET"]}]}`, found},
		"a tool's arguments":    {`{"type":"function_call","call_id":"c","name":"f","arguments":"{\"type\":\"encrypted_content\",\"encrypted_content\":\"SECRET\"}"}`, found},
	} {
		fields, _, err := redactFields(t, policy, SurfaceResponses, `{"input":[`+strings.ReplaceAll(test.item, "SECRET", testCiphertext)+`]}`)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got := regexp.MustCompile(`<CUSTOM_PII>|`+testCiphertext).FindAllString(strings.NewReplacer(`\u003c`, "<", `\u003e`, ">").Replace(string(fields["input"])), -1)
		if want := strings.ReplaceAll(test.want, "SECRET", testCiphertext); strings.Join(got, " ") != want {
			t.Errorf("%s: input = %s, want %s", name, fields["input"], want)
		}
	}
}

// numbersOf returns the placeholders of the emails in a request's fields, by email.
func numbersOf(t *testing.T, body string) map[string]string {
	t.Helper()
	_, redactor, err := redactFields(t, partsPolicy(t, Options{Patterns: emails, Action: ActionRestore}), SurfaceResponses, body)
	if err != nil {
		t.Fatal(err)
	}
	numbers := map[string]string{}
	if restorer := redactor.Restorer(); restorer != nil {
		for name, value := range restorer.values {
			numbers[value.value] = strings.TrimPrefix(name, "EMAIL_ADDRESS_")
		}
	}
	return numbers
}

func userText(text string) string {
	return `{"role":"user","content":[{"type":"input_text","text":"` + text + `"}]}`
}

func agentMessage(ciphertext string) string {
	return `{"type":"agent_message","author":"/root","recipient":"/root/a","content":[{"type":"input_text","text":"Task of root@corp.io"},{"type":"encrypted_content","encrypted_content":"` + ciphertext + `"}]}`
}

// A value keeps its number on every turn of its conversation, wherever the request holds it: the model's
// reasoning, which only its provider reads, names the number of the turn that wrote it.
func TestNumbersStayWhileAConversationGrows(t *testing.T) {
	t.Parallel()
	const fixed = `"instructions":"Escalate to help@corp.io","tools":[{"type":"function","name":"mail","description":"Asks ops@corp.io"}],`
	first := numbersOf(t, `{`+fixed+`"input":[`+userText("I am ana@corp.io")+`]}`)
	later := numbersOf(t, `{"input":[`+userText("I am ana@corp.io")+`,{"role":"assistant","content":[{"type":"output_text","text":"Hi"}]},`+userText("and bob@corp.io")+`],`+fixed[:len(fixed)-1]+`}`)
	for email, want := range map[string]string{"help@corp.io": "1", "ops@corp.io": "2", "ana@corp.io": "3"} {
		if first[email] != want || later[email] != want {
			t.Errorf("%s has the numbers %q and %q, want %s", email, first[email], later[email], want)
		}
	}
	if later["bob@corp.io"] != "4" {
		t.Errorf("a new value has the number %q", later["bob@corp.io"])
	}

	policy := partsPolicy(t, Options{Patterns: emails, Action: ActionRestore})
	numbers := func(body string) map[string]json.RawMessage {
		fields, _, err := redactFields(t, policy, SurfaceChat, body)
		if err != nil {
			t.Fatal(err)
		}
		return fields
	}
	const tool = `"tools":[{"type":"function","function":{"name":"mail","description":"Asks ops@corp.io"}}]`
	one := numbers(`{"messages":[{"role":"system","content":"Escalate to help@corp.io"},{"role":"user","content":"I am ana@corp.io"}],` + tool + `}`)
	two := numbers(`{"messages":[{"role":"system","content":"Escalate to help@corp.io"},{"role":"user","content":"I am ana@corp.io"},{"role":"assistant","content":"Hi"},{"role":"user","content":"and bob@corp.io"}],` +
		`"prediction":{"type":"content","content":"To eve@corp.io"},` + tool + `}`)
	if string(one["tools"]) != string(two["tools"]) || !strings.HasPrefix(string(two["messages"]), strings.TrimSuffix(string(one["messages"]), "]")) {
		t.Errorf("the second turn sends %s and %s after %s and %s", two["tools"], two["messages"], one["tools"], one["messages"])
	}
}

// Ciphertext can name the numbers of the conversation that wrote it. A value that this conversation did
// not share gets a number that no other has, so a reply that repeats the ciphertext's placeholder gives
// nobody else's value back, and the numbers are the same on every turn.
func TestNumbersApartFromACiphertextsOwn(t *testing.T) {
	t.Parallel()
	const answer = `{"role":"assistant","content":[{"type":"output_text","text":"Asking an agent"}]}`
	apart := func(number string) bool { return len(number) >= 5 && len(number) <= 6 }
	low := func(number string) bool { return len(number) == 1 }
	for name, test := range map[string]struct {
		body string
		// own are the values that keep the numbers of the conversation, and other those that must not.
		own, other []string
	}{
		"a message in the middle": {`{"instructions":"Ask help@corp.io","input":[` + userText("I am ana@corp.io") + `,` + answer + `,` + agentMessage(testCiphertext) + `,` + userText("and bob@corp.io, not ana@corp.io") + `]}`,
			[]string{"help@corp.io", "ana@corp.io", "root@corp.io"}, []string{"bob@corp.io"}},
		"an agent that starts with one": {`{"instructions":"Ask help@corp.io","input":[{"type":"message","role":"developer","content":"Obey dev@corp.io"},` + userText("I am ana@corp.io") + `,` + agentMessage(testCiphertext) + `,` + answer + `,` + userText("and bob@corp.io") + `]}`,
			nil, []string{"help@corp.io", "dev@corp.io", "ana@corp.io", "root@corp.io", "bob@corp.io"}},
		"a message in text": {`{"input":[` + strings.Replace(agentMessage("SECRET"), `,{"type":"encrypted_content","encrypted_content":"SECRET"}`, "", 1) + `,` + userText("I am ana@corp.io") + `]}`,
			[]string{"root@corp.io", "ana@corp.io"}, nil},
		"a compaction": {`{"instructions":"Ask help@corp.io","input":[` + userText("I am ana@corp.io") + `,{"type":"compaction","encrypted_content":"` + testCiphertext + `"},` + userText("and bob@corp.io") + `]}`,
			nil, []string{"help@corp.io", "ana@corp.io", "bob@corp.io"}},
		"a text input": {`{"instructions":"Ask help@corp.io","input":"I am ana@corp.io"}`, []string{"help@corp.io", "ana@corp.io"}, nil},
	} {
		numbers := numbersOf(t, test.body)
		if len(numbers) != len(test.own)+len(test.other) {
			t.Fatalf("%s: numbers = %v", name, numbers)
		}
		for _, email := range test.own {
			if !low(numbers[email]) {
				t.Errorf("%s: %s has the number %s", name, email, numbers[email])
			}
		}
		for _, email := range test.other {
			if !apart(numbers[email]) {
				t.Errorf("%s: %s has the number %s", name, email, numbers[email])
			}
		}
		// Another turn adds an item, and another conversation has another ciphertext.
		if items, isList := strings.CutSuffix(test.body, "]}"); isList {
			later := numbersOf(t, items+","+userText("new@corp.io")+"]}")
			for email, number := range numbers {
				if later[email] != number {
					t.Errorf("%s: %s has the number %s and later %s", name, email, number, later[email])
				}
			}
		}
		if len(test.other) > 0 {
			elsewhere := numbersOf(t, strings.ReplaceAll(test.body, testCiphertext, strings.ToLower(testCiphertext)))
			for _, email := range test.other {
				if elsewhere[email] == numbers[email] {
					t.Errorf("%s: %s has the number %s behind two ciphertexts", name, email, numbers[email])
				}
			}
		}
	}
}

// Two messages can hold the same ciphertext, after which the numbers start at the same one. No number
// stands for two values.
func TestNumbersBehindTwoCiphertextsDiffer(t *testing.T) {
	t.Parallel()
	numbers := numbersOf(t, `{"input":[`+strings.Join([]string{userText("ana@corp.io"), `{"role":"assistant","content":"ok"}`,
		agentMessage(testCiphertext), userText("bob@corp.io, cid@corp.io"),
		agentMessage(testCiphertext), userText("dan@corp.io, bob@corp.io, eve@corp.io"),
		agentMessage(strings.ToUpper(testCiphertext)), userText("fay@corp.io, ana@corp.io")}, ",")+`]}`)
	seen := map[string]string{}
	for email, number := range numbers {
		if other := seen[number]; other != "" {
			t.Errorf("%s and %s have the number %s", email, other, number)
		}
		seen[number] = email
	}
	if len(seen) != 7 || numbers["ana@corp.io"] != "1" || numbers["root@corp.io"] != "2" {
		t.Errorf("numbers = %v", numbers)
	}
}

// A reply gives back the values of this conversation and leaves the placeholders of another, which the
// client returns to the conversation that knows them.
func TestAReplyLeavesAnotherConversationsPlaceholders(t *testing.T) {
	t.Parallel()
	policy := partsPolicy(t, Options{Patterns: emails, Action: ActionRestore})
	_, redactor, err := redactFields(t, policy, SurfaceResponses, `{"input":[{"role":"developer","content":"Obey dev@corp.io"},`+agentMessage(testCiphertext)+`]}`)
	if err != nil {
		t.Fatal(err)
	}
	own := redactor.Restorer().placeholders[restoredValue{placeholder(EntityEmail), "dev@corp.io"}]
	text, _, err := streamedText(t, NewReply(policy, redactor.Restorer()), piecesOf("Wrote to <EMAIL_ADDRESS_1> and "+own+".", 7), TextKind{})
	if err != nil || text != "Wrote to <EMAIL_ADDRESS_1> and dev@corp.io." {
		t.Errorf("reply = %q, %v", text, err)
	}
}

// Sealed strings of a call's arguments stay as they are in a whole reply, in an event and in a stream,
// and every other string is read as before.
func TestSealedArgumentsOfAReplyStay(t *testing.T) {
	t.Parallel()
	policy := partsPolicy(t, Options{CustomPatterns: []CustomPattern{longTokens}, Parts: PartsOf(PartResponse)}, Options{Patterns: emails, Action: ActionRestore})
	_, request, err := redactFields(t, policy, SurfaceResponses, `{"input":"I am ana@corp.io"}`)
	if err != nil {
		t.Fatal(err)
	}
	const sealed = "openai:acct-of-16-chars:" + testCiphertext
	other := strings.ToLower(testCiphertext)
	arguments := `{"task_name":"find","message":"` + sealed + `","token":"` + other + `","list":["` + sealed + `",{"to":"<EMAIL_ADDRESS_1>"}],"nested":"{\"message\":\"` + sealed + `\",\"token\":\"` + other + `\"}"}`
	want := strings.NewReplacer(other, "<CUSTOM_PII>", "<EMAIL_ADDRESS_1>", "ana@corp.io").Replace(arguments)
	reply := func(seals bool) *Redactor {
		redactor := NewReply(policy, request.Restorer())
		if seals {
			redactor.LeaveSealed(func(text []byte) bool { return string(text) == sealed })
		}
		return redactor
	}
	quoted := func(text string) string {
		encoded, _ := json.Marshal(text)
		return strings.NewReplacer(`\u003c`, "<", `\u003e`, ">").Replace(string(encoded))
	}
	whole := func(arguments string) string {
		return `{"id":"resp_1","output":[{"type":"function_call","call_id":"c","name":"spawn_agent","arguments":` + quoted(arguments) + `}]}`
	}
	event := func(arguments string) string {
		return `{"type":"response.function_call_arguments.done","output_index":0,"arguments":` + quoted(arguments) + `}`
	}
	readable := strings.NewReplacer(`\u003c`, "<", `\u003e`, ">")
	if out, err := reply(true).RedactReply([]byte(whole(arguments)), ReplyResponses, nil); err != nil || readable.Replace(string(out)) != whole(want) {
		t.Errorf("reply = %s, %v\nwant %s", out, err, whole(want))
	}
	if out, err := reply(true).RedactReply([]byte(event(arguments)), ReplyResponsesEvent, nil); err != nil || readable.Replace(string(out)) != event(want) {
		t.Errorf("event = %s, %v\nwant %s", out, err, event(want))
	}
	if text, _, err := streamedText(t, reply(true), piecesOf(arguments, 11), TextKind{JSON: true}); err != nil || text != want {
		t.Errorf("stream = %s, %v\nwant %s", text, err, want)
	}
	// Nothing that only looks sealed is left out.
	if out, err := reply(false).RedactReply([]byte(whole(arguments)), ReplyResponses, nil); err != nil || strings.Contains(string(out), testCiphertext) {
		t.Errorf("reply = %s, %v", out, err)
	}
	if out, err := reply(true).RedactReply([]byte(`{"output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"`+other+`","annotations":[]}]}]}`), ReplyResponses, nil); err != nil || strings.Contains(string(out), other) {
		t.Errorf("reply = %s, %v", out, err)
	}
}
