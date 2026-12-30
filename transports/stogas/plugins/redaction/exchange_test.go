package redaction

import (
	"errors"
	"slices"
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

// requireEvents compares a stream with the one that is wanted, event by event.
func requireEvents(t *testing.T, name string, got [][]byte, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: %d events, want %d: %s", name, len(got), len(want), got)
	}
	for index, event := range got {
		if string(event) != want[index] {
			t.Errorf("%s: event %d\n  got %s\n want %s", name, index, event, want[index])
		}
	}
}

func streamOf(events ...string) (stream [][]byte) {
	for _, event := range events {
		stream = append(stream, []byte(event))
	}
	return stream
}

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

// A Responses reply repeats the settings of its request, and so do the events that hold it.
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
	stream := redactExchange(t, Exchange{Events: streamOf(
		`{"type":"response.created","sequence_number":0,"response":`+response+`}`,
		`{"type":"response.output_text.delta","output_index":0,"content_index":0,"delta":"a@corp.io"}`,
		`{"type":"response.completed","sequence_number":9,"response":`+response+`}`,
	), Format: ReplyResponses}, false, options)
	requireEvents(t, "settings", stream.Events,
		`{"type":"response.created","sequence_number":0,"response":`+want+`}`,
		// This redaction reads no replies.
		`{"type":"response.output_text.delta","output_index":0,"content_index":0,"delta":"a@corp.io"}`,
		`{"type":"response.completed","sequence_number":9,"response":`+want+`}`,
	)
}

// The error of a failure can quote the request or the reply, so an export reads it as both. The texts that
// the failure cut off end where more text could still have made them a match, and those that had ended stay
// whole.
func TestExportsOfFailures(t *testing.T) {
	t.Parallel()
	const failure = `{"type":"error","error":{"message":"cannot read a@corp.io or +44 20 7123 4567","type":"upstream_error"}}`
	const redacted = `{"type":"error","error":{"message":"cannot read <EMAIL_ADDRESS> or <PHONE_NUMBER>","type":"upstream_error"}}`
	options := []Options{{Patterns: emails, Action: ActionRestore}, {Patterns: []Pattern{PatternPhoneNumber}, Parts: PartsOf(PartResponse)}}
	if x := redactExchange(t, Exchange{Response: []byte(failure), Format: ReplyChat, Failed: true}, false, options...); string(x.Response) != redacted {
		t.Errorf("error = %s", x.Response)
	}

	chat := redactExchange(t, Exchange{Format: ReplyChat, Failed: true, Events: streamOf(
		`{"choices":[{"index":0,"delta":{"role":"assistant","content":"Call +44 20 7123 "}}]}`,
		`{"choices":[{"index":0,"delta":{"content":"4567 or +44 20 71"}}]}`,
		`{"choices":[{"index":0,"delta":{"content":"23"}}]}`,
		failure,
	)}, false, options...)
	requireEvents(t, "chat", chat.Events,
		`{"choices":[{"index":0,"delta":{"role":"assistant","content":"Call <PHONE_NUMBER>"}}]}`,
		`{"choices":[{"index":0,"delta":{"content":" or "}}]}`,
		`{"choices":[{"index":0,"delta":{"content":""}}]}`,
		redacted,
	)

	responses := redactExchange(t, Exchange{Format: ReplyResponses, Failed: true, Events: streamOf(
		`{"type":"response.output_text.delta","output_index":0,"content_index":0,"delta":"Dial +44 20 7123"}`,
		`{"type":"response.output_item.done","output_index":0,"item":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Dial +44 20 7123"}]}}`,
		`{"type":"response.output_text.delta","output_index":1,"content_index":0,"delta":"Dial +44 20 7123"}`,
		failure,
	)}, false, options...)
	requireEvents(t, "responses", responses.Events,
		`{"type":"response.output_text.delta","output_index":0,"content_index":0,"delta":"Dial +44 20 7123"}`,
		`{"type":"response.output_item.done","output_index":0,"item":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Dial +44 20 7123"}]}}`,
		`{"type":"response.output_text.delta","output_index":1,"content_index":0,"delta":"Dial "}`,
		redacted,
	)

	messages := redactExchange(t, Exchange{Format: ReplyMessages, Failed: true, Events: streamOf(
		`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Dial +44 20 7123"}}`,
		`{"type":"content_block_stop","index":0}`,
		`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"to\":\"+44 20 7123 45"}}`,
		failure,
	)}, false, options...)
	requireEvents(t, "messages", messages.Events,
		`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Dial +44 20 7123"}}`,
		`{"type":"content_block_stop","index":0}`,
		// JSON is read as a whole, which this one never was.
		`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":""}}`,
		redacted,
	)

	// The response that ends a failed Responses stream states the error beside the settings.
	failed := redactExchange(t, Exchange{Format: ReplyResponses, Events: streamOf(
		`{"type":"response.failed","response":{"status":"failed","instructions":"for a@corp.io","error":{"code":"server_error","message":"no route to a@corp.io"},"output":[]}}`,
	)}, false, options...)
	requireEvents(t, "response.failed", failed.Events,
		`{"type":"response.failed","response":{"status":"failed","instructions":"for <EMAIL_ADDRESS>","error":{"code":"server_error","message":"no route to <EMAIL_ADDRESS>"},"output":[]}}`)
}

// The log probabilities of a text spell it, so a text that a redaction reads goes without them, streamed too.
func TestExportsLeaveOutLogProbabilities(t *testing.T) {
	t.Parallel()
	options := Options{Patterns: []Pattern{PatternPhoneNumber}, Parts: PartsOf(PartResponse)}
	x := redactExchange(t, Exchange{Format: ReplyChat, Events: streamOf(
		`{"choices":[{"index":0,"delta":{"content":"+44 20 7123 4567"},"logprobs":{"content":[{"token":"+44 20 7123 4567","logprob":0}]}}]}`,
	)}, false, options)
	requireEvents(t, "chat", x.Events, `{"choices":[{"index":0,"delta":{"content":"<PHONE_NUMBER>"},"logprobs":null}]}`)
	x = redactExchange(t, Exchange{Format: ReplyResponses, Events: streamOf(
		`{"type":"response.output_text.delta","output_index":0,"content_index":0,"delta":"+44 20 7123 4567","logprobs":[{"token":"+44 20 7123 4567"}]}`,
	)}, false, options)
	requireEvents(t, "responses", x.Events, `{"type":"response.output_text.delta","output_index":0,"content_index":0,"delta":"<PHONE_NUMBER>","logprobs":[]}`)
}

// Where an event of an unknown kind holds text, and whether its next one goes on with it, nobody can say.
// A redaction that reads replies leaves it out, as it does for the client, and any other keeps it.
func TestExportsLeaveOutUnknownEventsOfClaude(t *testing.T) {
	t.Parallel()
	events := []string{
		`{"type":"message_start","message":{"id":"msg_1","content":[]}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"future_delta","future":"+44 20 7123"}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"sig"}}`,
		`{"type":"future_event","text":"4567"}`,
		`{"type":"message_stop"}`,
	}
	x := redactExchange(t, Exchange{Format: ReplyMessages, Events: streamOf(events...)}, false, Options{Patterns: []Pattern{PatternPhoneNumber}, Parts: PartsOf(PartResponse)})
	requireEvents(t, "a redaction of replies", x.Events, events[0], events[2], events[4])
	failure := `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`
	x = redactExchange(t, Exchange{Format: ReplyMessages, Events: streamOf(append(slices.Clone(events[:2]), failure)...), Failed: true}, false,
		Options{Patterns: []Pattern{PatternPhoneNumber}, Parts: PartsOf(PartResponse)})
	requireEvents(t, "before a failure", x.Events, events[0], failure)
	x = redactExchange(t, Exchange{Format: ReplyMessages, Events: streamOf(events...)}, false, Options{Patterns: []Pattern{PatternPhoneNumber}})
	requireEvents(t, "a redaction of requests", x.Events, events...)
}

// The work of a redaction, the depth of its JSON and the memory that it takes are bounded for an export too,
// and whoever runs it can stop it between two steps. Each of these ends it with its own error, because what
// is left can hold a match.
func TestExportsThatCannotBeRedacted(t *testing.T) {
	t.Parallel()
	refused, stopped := errors.New("no memory"), errors.New("stopped")
	phones := Options{Patterns: []Pattern{PatternPhoneNumber}, Parts: everyPart}
	stream := func() [][]byte {
		return streamOf(`{"choices":[{"index":0,"delta":{"content":"+44 20 "}}]}`, `{"choices":[{"index":0,"delta":{"content":"7123 4567"}}]}`)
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
		"memory for a stream":  {Exchange{Format: ReplyChat, Events: stream()}, phones, func(int) error { return refused }, noPause, refused},
		"memory for an answer": {Exchange{Format: ReplyChat, Response: []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"` + strings.Repeat("::1 ", 50) + `"}}]}`)}, Options{Patterns: []Pattern{PatternIPAddress}, Parts: everyPart}, func(int) error { return refused }, noPause, refused},
		"a stop at once":       {Exchange{Format: ReplyChat, Events: stream()}, phones, noReserve, func() error { return stopped }, stopped},
		"a stop in the middle": {Exchange{Format: ReplyChat, Events: stream()}, phones, noReserve, func() error {
			if calls++; calls > 3 {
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
	if err := x.Redact(partsPolicy(t, Options{Patterns: emails, Parts: everyPart}).ForExports(), true, func(int) error { return unexpected() }, unexpected); err != nil || x.Events != nil || x.Response != nil {
		t.Errorf("%+v, %v", x, err)
	}
	x = Exchange{Format: ReplyChat, Request: []byte(`{"messages":[]}`), Response: []byte(`not JSON`)}
	if err := x.Redact(nil, true, func(int) error { return unexpected() }, unexpected); err != nil || string(x.Response) != "not JSON" {
		t.Errorf("%+v, %v", x, err)
	}
}
