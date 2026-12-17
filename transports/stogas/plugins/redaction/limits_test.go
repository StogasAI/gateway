package redaction

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// Texts that once made a detector read the same bytes again and again, so that the time grew with the
// square of their length: a quarter of a megabyte of most of them took 10 seconds or more.
var repeatedStarts = []string{
	":1", "1", "1 ", "1-", "1.", "4111-", "123-45-6789 ", "+1 2 3 4 5 6 7 8 9 0 1 2 3 ", "(1", "+",
	"::1 ", "::", "a:", "1.1.1.1:", "fe80::1%", "a@", "a@b.", "@", "%40",
	"eyJ", "-eyJ", "eyJ.", ".eyJhbGciOiJIUzI1NiJ9", "glpat-", "sk-", "github_pat_", "https://hooks.slack.com/services/",
	"http://", "postgres://a:b", "postgres://a:b@c", "password=", "password=\"", "password: '", "bearer ", "basic ",
	"-----BEGIN PRIVATE KEY-----", "-----BEGIN ", "-----END PRIVATE KEY-----",
	"\\", "\\\\\"", "\\u0041", "\\u003c", "<", "<<", "\\<", "<CUSTOM_PII", "<CUSTOM_PII_", "<CUSTOM_PII_1", "<CUSTOM_PII_1>",
	"\"", "{", "[", "{\"a\":", "[\"", "{\"a\":\"{", "\"a\",", "```", "\n", " ", "GB82 ", "A", "Ａ", "２", "é", "​", "​a", "\xff",
	// Tables, labels and the words between a label and its value.
	",", "a,b\n", "|", "a|b\n|-|-|\n", "password,", "phone\n1\n", "phone,\n1,\n", "\t", " 1", "tel 1 ", "password is ", "password for the ", "密码", "密码是",
	"<a", "<td>", "<password>", "&nbsp;", "name: password value: ", "\"name\":\"password\",\"value\":\"", "$", "$2b$", "{SSHA}", "base64:", "&sig=", "A_KEY=",
	"curl ", "curl -u ", "curl -u a:b ", "curl \\\n", "cookie: a=b; ",
	// The starts and the middles of tokens.
	"sk-ant-", "xoxb-", "AKIA", "ghs_a.", "ghs_", "1/1", "12345:A", "Q~", "AzSe", "JQQJ9", "+ASt", "NRAL", "_mmk", ".atlasv1.", "-us1", "hooks.slack.com/services/T",
	"A3-", "MT", "s.", "sk_", "secret-token:", "access_token$production$",
}

// TestRepeatedStartsStayLinear gives each of these texts to every place that reads one. The time limit
// is 30 times what the slowest takes. A stream scans its text up to 64 times by design (ReplyText), so
// its case has one detector and shows what the stream itself does with the text.
func TestRepeatedStartsStayLinear(t *testing.T) {
	t.Parallel()
	const size, most = 256 << 10, 5 * time.Second
	reserve := func(int) error { return nil }
	all := mustCompilePolicy(t, Options{Patterns: supportedPatterns[:]})
	word := false
	restoring := mustCompilePolicy(t, Options{
		Patterns: []Pattern{PatternEmailAddress}, Literals: []Literal{{Text: "a", WholeWord: &word}, {Text: "\"", WholeWord: &word}}, Action: ActionRestore,
	})
	streamed := mustCompilePolicy(t, Options{Patterns: []Pattern{PatternEmailAddress}, Parts: PartsOf(PartResponse)})
	encode := func(value any) json.RawMessage {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	request := func(policy *Policy, messages ...any) (*Redactor, error) {
		redactor := NewWithPolicy(policy)
		return redactor, redactor.RedactRequestFields(map[string]json.RawMessage{"messages": encode(messages)}, SurfaceChat, reserve)
	}
	restorer := func() *Restorer {
		redactor, err := request(restoring, map[string]any{"role": "user", "content": `ana@contoso.com a "`})
		if err != nil || redactor.Restorer() == nil {
			t.Fatalf("no value to restore: %v", err)
		}
		return redactor.Restorer()
	}
	arguments := func(text string) []any {
		return []any{map[string]any{"id": "a", "type": "function", "function": map[string]any{"name": "f", "arguments": text}}}
	}
	for name, read := range map[string]func(text string) error{
		"text": func(text string) error {
			_, err := request(all, map[string]any{"role": "user", "content": text})
			return err
		},
		"arguments": func(text string) error {
			_, err := request(all, map[string]any{"role": "assistant", "tool_calls": arguments(text)})
			return err
		},
		"document": func(text string) error {
			inner := encode(map[string]any{"a": text, "b": string(encode([]string{text}))})
			_, err := request(all, map[string]any{"role": "tool", "tool_call_id": "a", "content": string(inner)})
			return err
		},
		"messages": func(text string) error {
			var messages []any
			for start := 0; start < len(text); start += 64 {
				piece := text[start:min(len(text), start+64)]
				messages = append(messages, map[string]any{"role": "user", "name": piece, "content": piece})
			}
			_, err := request(all, messages...)
			return err
		},
		"reply": func(text string) error {
			_, err := NewReply(all, restorer()).RedactReply(encode(map[string]any{"choices": []any{map[string]any{
				"message": map[string]any{"role": "assistant", "content": text, "tool_calls": arguments(text)},
			}}}), ReplyChat, reserve)
			return err
		},
		"stream": func(text string) error {
			_, _, err := streamedText(t, NewReply(streamed, restorer()), piecesOf(text, 97), TextKind{})
			return err
		},
		"streamed arguments": func(text string) error {
			_, _, err := streamedText(t, NewReply(nil, restorer()), piecesOf(text, 97), TextKind{JSON: true})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for _, period := range repeatedStarts {
				text := strings.Repeat(period, size/len(period))
				startedAt := time.Now()
				err := read(text)
				if took := time.Since(startedAt); took > most {
					t.Errorf("%q repeated to %d bytes took %s", period, len(text), took)
				}
				if err != nil && !errors.Is(err, ErrWorkLimit) && !errors.Is(err, ErrMatchLimit) && !errors.Is(err, ErrNestingLimit) {
					t.Errorf("%q: %v", period, err)
				}
			}
		})
	}
}

func TestMatchLimits(t *testing.T) {
	t.Parallel()
	no := false
	addresses := Options{Patterns: []Pattern{PatternIPAddress}}
	for _, test := range []struct {
		name, period string
		count        int
		policy       Options
		limit        bool
	}{
		{"a list of addresses", "10.0.0.1 ", 4 * minTextMatches, addresses, false},
		{"a short text of nothing but values", "::1 ", minTextMatches, addresses, false},
		{"a longer text of nothing but values", "::1 ", minTextMatches + 1, addresses, true},
		{"a term of one character in prose", "the sea ", 2 * minTextMatches, Options{Literals: []Literal{{Text: "t", WholeWord: &no}}}, false},
		{"a text that repeats a term of one character", "e", minTextMatches + 1, Options{Literals: []Literal{{Text: "e", WholeWord: &no}}}, true},
		{"a text that repeats a pattern of one character", "e", minTextMatches + 1, Options{CustomPatterns: []CustomPattern{{Expression: "e"}}}, true},
	} {
		for _, action := range []Action{ActionReplace, ActionRestore, ActionRecord} {
			options := test.policy
			options.Action = action
			redactor := NewWithPolicy(mustCompilePolicy(t, options))
			_, _, err := redactor.redactBytes([]byte(strings.Repeat(test.period, test.count)))
			if test.limit && !errors.Is(err, ErrMatchLimit) || !test.limit && (err != nil || int(redactor.items+redactor.recorded) != test.count) {
				t.Errorf("%s, action %d: %d items, %d recorded, %v", test.name, action, redactor.items, redactor.recorded, err)
			}
		}
	}
	// The texts of one request share its total.
	redactor := newTestRedactor()
	redactor.items = maxMatches - 1
	if _, _, err := redactor.redactBytes([]byte("ana@corp.io")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := redactor.redactBytes([]byte("bob@corp.io")); !errors.Is(err, ErrMatchLimit) {
		t.Fatalf("error = %v, want ErrMatchLimit", err)
	}
}
