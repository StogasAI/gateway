package redaction

import (
	"errors"
	"strings"
	"testing"
)

var everyPart = RequestParts | PartsOf(PartResponse)

// redactExchange redacts what an export keeps under the options and returns it.
func redactExchange(t *testing.T, x Exchange, request bool, options ...Options) Exchange {
	t.Helper()
	if err := x.Redact(partsPolicy(t, options...).ForExports(), request, noReserve, noPause); err != nil {
		t.Fatal(err)
	}
	return x
}

func noReserve(int) error { return nil }
func noPause() error      { return nil }

// An export holds no value that the provider or the client did not get, so every redaction but a recording
// one replaces for good. A placeholder that the provider got stays, with its number.
func TestExportsReplaceWhatEveryRedactionHides(t *testing.T) {
	t.Parallel()
	response := `{"choices":[{"index":0,"message":{"role":"assistant","content":"<EMAIL_ADDRESS_1> or a@corp.io"}}]}`
	for name, test := range map[string]struct {
		options []Options
		want    string
	}{
		"replace":                 {[]Options{{Patterns: emails, Parts: everyPart}}, "<EMAIL_ADDRESS_1> or <EMAIL_ADDRESS>"},
		"refuse":                  {[]Options{{Patterns: emails, Parts: everyPart, Action: ActionRefuse}}, "<EMAIL_ADDRESS_1> or <EMAIL_ADDRESS>"},
		"record":                  {[]Options{{Patterns: emails, Parts: everyPart, Action: ActionRecord}}, "<EMAIL_ADDRESS_1> or a@corp.io"},
		"restore reads requests":  {[]Options{{Patterns: emails, Action: ActionRestore}}, "<EMAIL_ADDRESS_1> or a@corp.io"},
		"record beside a replace": {[]Options{{Patterns: emails, Parts: everyPart, Action: ActionRecord}, {CustomPatterns: []CustomPattern{{Expression: "corp"}}, Parts: everyPart}}, "<EMAIL_ADDRESS_1> or a@<CUSTOM_PII>.io"},
	} {
		x := redactExchange(t, Exchange{Response: []byte(response), Format: ReplyChat}, false, test.options...)
		if want := strings.Replace(response, "<EMAIL_ADDRESS_1> or a@corp.io", test.want, 1); string(x.Response) != want {
			t.Errorf("%s: %s, want %s", name, x.Response, want)
		}
	}
	for name, policy := range map[string]*Policy{"no policy": nil, "a policy that records": partsPolicy(t, Options{Patterns: emails, Action: ActionRecord})} {
		if policy.ForExports() != nil {
			t.Errorf("%s redacts exports", name)
		}
	}
}

// An export keeps a value where every redaction that finds it there lets it: the client's request as it was, and the
// reply with the values back that its client gets. Any other value stays the placeholder that the provider got, with
// its number. The names of messages, identifiers and labels follow the same rule.
func TestExportsKeepWhatEveryRedactionLetsThem(t *testing.T) {
	t.Parallel()
	const request = `{"model":"m","user":"a@corp.io","messages":[{"role":"system","content":"Answer b@corp.io"},` +
		`{"role":"user","name":"a@corp.io","content":"I am a@corp.io, +44 20 7123 4567. Ask b@corp.io"}],"labels":{"team":"a@corp.io","line":"blue"}}`
	const reply = `{"choices":[{"index":0,"message":{"role":"assistant","content":"<EMAIL_ADDRESS_1>, <EMAIL_ADDRESS_2>, <PHONE_NUMBER_1>, c@corp.io"}}]}`
	hidden := strings.NewReplacer(`"user":"a@corp.io",`, "", `"team":"a@corp.io",`, "", `"name":"a@corp.io"`, `"name":"EMAIL_ADDRESS_2"`,
		"a@corp.io", "<EMAIL_ADDRESS_2>", "b@corp.io", "<EMAIL_ADDRESS_1>")
	phones := []Pattern{PatternPhoneNumber}
	for name, test := range map[string]struct {
		options        []Options
		request, reply string
	}{
		"kept and restored": {[]Options{{Patterns: emails, Action: ActionRestore, ExportsKeep: true}}, request,
			strings.NewReplacer("<EMAIL_ADDRESS_1>", "b@corp.io", "<EMAIL_ADDRESS_2>", "a@corp.io").Replace(reply)},
		"kept and replaced in both": {[]Options{{Patterns: emails, Parts: everyPart, ExportsKeep: true}}, request, reply},
		"one kept beside one hidden": {[]Options{{Patterns: emails, Action: ActionRestore, ExportsKeep: true}, {Patterns: phones, Action: ActionRestore}},
			strings.Replace(request, "+44 20 7123 4567", "<PHONE_NUMBER_1>", 1),
			strings.NewReplacer("<EMAIL_ADDRESS_1>", "b@corp.io", "<EMAIL_ADDRESS_2>", "a@corp.io").Replace(reply)},
		"two that find the same values": {[]Options{{Patterns: emails, Action: ActionRestore, ExportsKeep: true}, {Patterns: emails, Action: ActionRestore}},
			hidden.Replace(request), reply},
		"a part of a hidden value": {[]Options{{CustomPatterns: []CustomPattern{{Expression: "7123"}}, ExportsKeep: true}, {Patterns: phones}},
			strings.Replace(request, "+44 20 7123 4567", "<PHONE_NUMBER>", 1), reply},
		// The provider got b@corp.io as one placeholder without a number, so the first number is the other address.
		"a hidden part of a kept value": {[]Options{{Patterns: emails, Action: ActionRestore, ExportsKeep: true}, {CustomPatterns: []CustomPattern{{Expression: "b@"}}}},
			strings.ReplaceAll(request, "b@corp.io", "<CUSTOM_PII>corp.io"), strings.Replace(reply, "<EMAIL_ADDRESS_1>", "a@corp.io", 1)},
		// The one that hides reads only the system prompt, so the user's text keeps the value, and the reply, which
		// could repeat either, does not get it back.
		"a hidden value of another part": {[]Options{{Patterns: emails, Action: ActionRestore, ExportsKeep: true}, {Patterns: emails, Action: ActionRestore, Parts: PartsOf(PartSystem)}},
			strings.Replace(request, "Answer b@corp.io", "Answer <EMAIL_ADDRESS_1>", 1), strings.Replace(reply, "<EMAIL_ADDRESS_2>", "a@corp.io", 1)},
		"a response that hides what comes back": {[]Options{{Patterns: emails, Action: ActionRestore, ExportsKeep: true}, {Patterns: emails, Parts: PartsOf(PartResponse)}}, request,
			strings.NewReplacer("<EMAIL_ADDRESS_1>", "<EMAIL_ADDRESS>", "<EMAIL_ADDRESS_2>", "<EMAIL_ADDRESS>", "c@corp.io", "<EMAIL_ADDRESS>").Replace(reply)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			policy := partsPolicy(t, test.options...)
			if !policy.ExportsKeep() {
				t.Fatal("no export keeps a value")
			}
			_, redactor, err := redactFields(t, policy, SurfaceChat, request)
			if err != nil {
				t.Fatal(err)
			}
			x := Exchange{Request: []byte(request), Response: []byte(reply), Format: ReplyChat, Values: redactor.Restorer().ForExports()}
			if x = redactExchange(t, x, true, test.options...); string(x.Request) != test.request {
				t.Errorf("request  %s\nwant     %s", x.Request, test.request)
			}
			if string(x.Response) != test.reply {
				t.Errorf("reply  %s\nwant   %s", x.Response, test.reply)
			}
		})
	}
}

// Its own redaction has read a request before the provider got it, so an export reads it again only for the
// matches that had to stay there: in signed reasoning, in the settings of a hosted tool, and in encrypted
// values, which only their provider can read and an export keeps.
func TestExportsRedactWhatTheProviderHadToGet(t *testing.T) {
	t.Parallel()
	request := `{"model":"m","user":"a@corp.io","input":[` +
		`{"type":"reasoning","encrypted_content":"a@corp.io","summary":[{"type":"summary_text","text":"think a@corp.io"}]},` +
		`{"role":"user","content":"I am <EMAIL_ADDRESS_1>"}],` +
		`"tools":[{"type":"mcp","server_label":"crm","server_url":"https://a@corp.io/mcp","headers":{"X":"a@corp.io"}}]}`
	want := `{"model":"m","input":[` +
		`{"type":"reasoning","encrypted_content":"a@corp.io","summary":[{"type":"summary_text","text":"think <EMAIL_ADDRESS>"}]},` +
		`{"role":"user","content":"I am <EMAIL_ADDRESS_1>"}],` +
		`"tools":[{"type":"mcp","server_label":"crm","server_url":"https://<EMAIL_ADDRESS>/mcp","headers":{"X":"<EMAIL_ADDRESS>"}}]}`
	options := Options{Patterns: emails, Action: ActionRestore}
	if x := redactExchange(t, Exchange{Request: []byte(request), Format: ReplyResponses}, true, options); string(x.Request) != want {
		t.Errorf("request = %s\nwant %s", x.Request, want)
	}
	if x := redactExchange(t, Exchange{Request: []byte(request), Format: ReplyResponses}, false, options); string(x.Request) != request {
		t.Errorf("a request that holds no match any more was read again: %s", x.Request)
	}

	// Claude signs its reasoning, which a Chat Completions request gives back as it was.
	chat := `{"messages":[{"role":"assistant","content":"hi","reasoning_details":[{"type":"reasoning.text","text":"a@corp.io","signature":"sig"}]}]}`
	if x := redactExchange(t, Exchange{Request: []byte(chat), Format: ReplyChat}, true, options); string(x.Request) != strings.Replace(chat, "a@corp.io", "<EMAIL_ADDRESS>", 1) {
		t.Errorf("signed reasoning = %s", x.Request)
	}
}

// Kept says when that second reading has something to find.
func TestARequestSaysWhetherAMatchStayed(t *testing.T) {
	t.Parallel()
	policy := partsPolicy(t, Options{Patterns: emails, Action: ActionRestore})
	for name, test := range map[string]struct {
		surface Surface
		body    string
		kept    bool
	}{
		"plain text":        {SurfaceResponses, `{"input":"I am a@corp.io"}`, false},
		"no match":          {SurfaceChat, `{"messages":[{"role":"assistant","content":"hi","reasoning_details":[{"type":"reasoning.text","text":"hello","signature":"sig"}]}]}`, false},
		"signed reasoning":  {SurfaceChat, `{"messages":[{"role":"assistant","content":"hi","reasoning_details":[{"type":"reasoning.text","text":"a@corp.io","signature":"sig"}]}]}`, true},
		"beside signed":     {SurfaceChat, `{"messages":[{"role":"assistant","content":"hi","reasoning":"a@corp.io","reasoning_details":[{"type":"reasoning.text","text":"a@corp.io","signature":"sig"}]}]}`, true},
		"encrypted history": {SurfaceResponses, `{"input":[{"type":"reasoning","encrypted_content":"x","summary":[{"type":"summary_text","text":"a@corp.io"}]}]}`, true},
		"tool settings":     {SurfaceResponses, `{"input":"hi","tools":[{"type":"mcp","server_label":"crm","headers":{"X":"a@corp.io"}}]}`, true},
	} {
		if _, redactor, err := redactFields(t, policy, test.surface, test.body); err != nil || redactor.Kept() != test.kept {
			t.Errorf("%s: kept %t, %v, want %t", name, redactor.Kept(), err, test.kept)
		}
	}
	if (*Redactor)(nil).Kept() {
		t.Error("a request without a redaction kept a match")
	}
}

// A Responses reply repeats the settings of its request, which a redaction of requests reads there too.
func TestExportsRedactTheSettingsThatAReplyRepeats(t *testing.T) {
	t.Parallel()
	response := `{"id":"resp_1","object":"response","status":"completed","instructions":"Write to a@corp.io","user":"a@corp.io","safety_identifier":"u1",` +
		`"text":{"format":{"type":"json_schema","name":"n","schema":{"type":"object","description":"for a@corp.io"}}},` +
		`"tools":[{"type":"function","name":"f","description":"mails a@corp.io"}],"output":[]}`
	want := strings.NewReplacer(`"user":"a@corp.io",`, "", "a@corp.io", "<EMAIL_ADDRESS>").Replace(response)
	options := Options{Patterns: emails}
	if x := redactExchange(t, Exchange{Response: []byte(response), Format: ReplyResponses}, false, options); string(x.Response) != want {
		t.Errorf("response = %s\nwant %s", x.Response, want)
	}
}

// The error of a failure can quote the request or the reply, so an export reads it as both, beside what came
// before it. The texts that the failure cut off end where more text could still have made them a match, and those
// that had ended stay whole.
func TestExportsOfFailures(t *testing.T) {
	t.Parallel()
	const failure = `"error":{"message":"cannot read a@corp.io or +44 20 7123 4567","type":"upstream_error"}}`
	const redacted = `"error":{"message":"cannot read <EMAIL_ADDRESS> or <PHONE_NUMBER>","type":"upstream_error"}}`
	options := []Options{{Patterns: emails, Action: ActionRestore}, {Patterns: []Pattern{PatternPhoneNumber}, Parts: PartsOf(PartResponse)}}
	for name, test := range map[string]struct {
		format         ReplyShape
		json           bool
		response, want string
		unfinished     []string
	}{
		"only an error":   {ReplyChat, false, `{` + failure, `{` + redacted, nil},
		"Claude's error":  {ReplyMessages, false, `{"type":"error",` + failure, `{"type":"error",` + redacted, nil},
		"an error's text": {ReplyChat, false, `{"error":"no route to a@corp.io"}`, `{"error":"no route to <EMAIL_ADDRESS>"}`, nil},
		"texts of a message": {ReplyChat, false,
			`{"choices":[{"index":0,"message":{"role":"assistant","reasoning":"I dial +44 20 7123 4567, then +44 20 71","content":"Call +44 20 7123 4567 or +44 20 7123"}},{"index":1,"message":{"content":"Dial +44 20 7123"},"finish_reason":"stop"}],` + failure,
			`{"choices":[{"index":0,"message":{"role":"assistant","reasoning":"I dial <PHONE_NUMBER>, then ","content":"Call <PHONE_NUMBER> or "}},{"index":1,"message":{"content":"Dial +44 20 7123"},"finish_reason":"stop"}],` + redacted,
			[]string{"choices.0.message.reasoning", "choices.0.message.content"}},
		"items": {ReplyResponses, false,
			`{"output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Dial +44 20 7123"}]},{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Dial +44 20 7123"}]}],"status":"failed",` + failure,
			`{"output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Dial +44 20 7123"}]},{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Dial "}]}],"status":"failed",` + redacted,
			[]string{"output.1.content.0.text"}},
		// JSON is read as a whole, which this one never was.
		"the input of a tool": {ReplyMessages, false,
			`{"type":"message","content":[{"type":"tool_use","id":"t_1","name":"dial","input":{"to":"+44 20 7123 4567"}},{"type":"tool_use","id":"t_2","name":"dial","input":"{\"to\":\"+44 20 7123 45"}],` + failure,
			`{"type":"message","content":[{"type":"tool_use","id":"t_1","name":"dial","input":{"to":"<PHONE_NUMBER>"}},{"type":"tool_use","id":"t_2","name":"dial","input":""}],` + redacted,
			[]string{"content.1.input"}},
		"arguments, and the text of a tool of its own": {ReplyChat, false,
			`{"choices":[{"index":0,"message":{"tool_calls":[{"index":0,"function":{"name":"dial","arguments":"{\"to\":1"}},{"index":1,"custom":{"name":"note","input":"to +44 20 7123"}}]}}],` + failure,
			`{"choices":[{"index":0,"message":{"tool_calls":[{"index":0,"function":{"name":"dial","arguments":""}},{"index":1,"custom":{"name":"note","input":"to "}}]}}],` + redacted,
			[]string{"choices.0.message.tool_calls.0.function.arguments", "choices.0.message.tool_calls.1.custom.input"}},
		"a reply that is JSON": {ReplyChat, true,
			`{"choices":[{"index":0,"message":{"content":"{\"a\":1"}}],` + failure, `{"choices":[{"index":0,"message":{"content":""}}],` + redacted,
			[]string{"choices.0.message.content"}},
	} {
		x := redactExchange(t, Exchange{Response: []byte(test.response), Format: test.format, JSONOutput: test.json, Unfinished: test.unfinished}, false, options...)
		if string(x.Response) != test.want {
			t.Errorf("%s: %s\nwant %s", name, x.Response, test.want)
		}
	}

	// A redaction that reads no replies cuts nothing off.
	reply := `{"choices":[{"index":0,"message":{"content":"Dial +44 20 7123"}}],"error":{"message":"No"}}`
	if x := redactExchange(t, Exchange{Response: []byte(reply), Format: ReplyChat, Unfinished: []string{"choices.0.message.content"}}, false, options[0]); string(x.Response) != reply {
		t.Errorf("a reply that no redaction reads = %s", x.Response)
	}
	// The response that ends a failed Responses stream states the error beside the settings.
	failed := `{"status":"failed","instructions":"for a@corp.io","error":{"code":"server_error","message":"no route to a@corp.io"},"output":[]}`
	if x := redactExchange(t, Exchange{Response: []byte(failed), Format: ReplyResponses}, false, options...); string(x.Response) != strings.ReplaceAll(failed, "a@corp.io", "<EMAIL_ADDRESS>") {
		t.Errorf("a failed response = %s", x.Response)
	}
}

// The log probabilities of a text spell it, so a text that a redaction changes goes without them.
func TestExportsLeaveOutLogProbabilities(t *testing.T) {
	t.Parallel()
	options := Options{Patterns: []Pattern{PatternPhoneNumber}, Parts: PartsOf(PartResponse)}
	for format, texts := range map[ReplyShape][2]string{
		ReplyChat: {`{"choices":[{"index":0,"message":{"content":"+44 20 7123 4567"},"logprobs":{"content":[{"token":"+44 20 7123 4567","logprob":0}]}}]}`,
			`{"choices":[{"index":0,"message":{"content":"<PHONE_NUMBER>"},"logprobs":null}]}`},
		ReplyResponses: {`{"output":[{"type":"message","content":[{"type":"output_text","text":"+44 20 7123 4567","logprobs":[{"token":"+44 20 7123 4567"}]}]}]}`,
			`{"output":[{"type":"message","content":[{"type":"output_text","text":"<PHONE_NUMBER>","logprobs":[]}]}]}`},
	} {
		if x := redactExchange(t, Exchange{Format: format, Response: []byte(texts[0])}, false, options); string(x.Response) != texts[1] {
			t.Errorf("%s, want %s", x.Response, texts[1])
		}
	}
}

// The work of a redaction, the depth of its JSON and the memory that it takes are bounded for an export too,
// and whoever runs it can stop it between two steps. Each of these ends it with its own error, because what
// is left can hold a match.
func TestExportsThatCannotBeRedacted(t *testing.T) {
	t.Parallel()
	refused, stopped := errors.New("no memory"), errors.New("stopped")
	phones := Options{Patterns: []Pattern{PatternPhoneNumber}, Parts: everyPart}
	reply := func() Exchange {
		return Exchange{Format: ReplyChat, Response: []byte(`{"choices":[{"index":0,"message":{"content":"+44 20 7123 4567 or +44"}}],"error":{"message":"No"}}`), Unfinished: []string{"choices.0.message.content"}}
	}
	deep := strings.Repeat(`{"a":`, maxJSONNesting+1) + `1` + strings.Repeat(`}`, maxJSONNesting+1)
	// Every match of this pattern reads on to the end of the text.
	greedy := Options{CustomPatterns: []CustomPattern{{Expression: `a.*z|a`}}, Parts: everyPart}
	endless := `{"choices":[{"index":0,"message":{"role":"assistant","content":"` + strings.Repeat("a", 32768) + `"}}]}`
	calls := 0
	for name, test := range map[string]struct {
		exchange Exchange
		options  Options
		reserve  func(int) error
		pause    func() error
		want     error
	}{
		"memory for a text":    {reply(), phones, func(int) error { return refused }, noPause, refused},
		"memory for an answer": {Exchange{Format: ReplyChat, Response: []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"` + strings.Repeat("::1 ", 50) + `"}}]}`)}, Options{Patterns: []Pattern{PatternIPAddress}, Parts: everyPart}, func(int) error { return refused }, noPause, refused},
		"a stop at once":       {reply(), phones, noReserve, func() error { return stopped }, stopped},
		"a stop in the middle": {reply(), phones, noReserve, func() error {
			if calls++; calls > 1 {
				return stopped
			}
			return nil
		}, stopped},
		"nesting of a request":        {Exchange{Format: ReplyResponses, Request: []byte(`{"input":[` + deep + `]}`)}, phones, noReserve, noPause, errInvalidJSON},
		"nesting of a reply":          {Exchange{Format: ReplyChat, Response: []byte(`{"choices":[{"index":0,"message":{"role":"assistant","future":` + deep + `}}]}`)}, phones, noReserve, noPause, ErrNestingLimit},
		"work":                        {Exchange{Format: ReplyChat, Response: []byte(endless)}, greedy, noReserve, noPause, ErrWorkLimit},
		"a request that is no object": {Exchange{Format: ReplyChat, Request: []byte(`[]`)}, phones, noReserve, noPause, errInvalidJSON},
	} {
		if err := test.exchange.Redact(partsPolicy(t, test.options).ForExports(), true, test.reserve, test.pause); !errors.Is(err, test.want) {
			t.Errorf("%s: err = %v, want %v", name, err, test.want)
		}
	}
}

// An exchange without a reply, or without a policy, needs no work.
func TestAnExchangeWithoutContent(t *testing.T) {
	t.Parallel()
	unexpected := func() error { t.Error("work without content"); return nil }
	x := Exchange{Format: ReplyChat}
	if err := x.Redact(partsPolicy(t, Options{Patterns: emails, Parts: everyPart}).ForExports(), true, func(int) error { return unexpected() }, unexpected); err != nil || x.Response != nil {
		t.Errorf("%+v, %v", x, err)
	}
	x = Exchange{Format: ReplyChat, Request: []byte(`{"messages":[]}`), Response: []byte(`not JSON`)}
	if err := x.Redact(nil, true, func(int) error { return unexpected() }, unexpected); err != nil || string(x.Response) != "not JSON" {
		t.Errorf("%+v, %v", x, err)
	}
}
