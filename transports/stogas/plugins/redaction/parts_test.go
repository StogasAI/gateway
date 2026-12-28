package redaction

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func partsPolicy(t *testing.T, options ...Options) *Policy {
	t.Helper()
	policies := make([]*Policy, len(options))
	for i, option := range options {
		policies[i] = mustCompilePolicy(t, option)
	}
	if len(policies) == 1 {
		return policies[0]
	}
	combined, err := CombinePolicies(policies)
	if err != nil {
		t.Fatal(err)
	}
	return combined
}

func redactFields(t *testing.T, policy *Policy, surface Surface, body string) (map[string]json.RawMessage, *Redactor, error) {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &fields); err != nil {
		t.Fatal(err)
	}
	redactor := NewWithPolicy(policy)
	return fields, redactor, redactor.RedactRequestFields(fields, surface, nil)
}

var emails = []Pattern{PatternEmailAddress}

func TestRequestPartsSelectWhatARedactionReads(t *testing.T) {
	t.Parallel()
	const chat = `{"messages":[
		{"role":"system","content":"sys s@corp.io"},
		{"role":"developer","content":"dev d@corp.io"},
		{"role":"user","name":"n@corp.io","content":[{"type":"text","text":"user u@corp.io"}]},
		{"role":"assistant","content":"model a@corp.io","tool_calls":[{"id":"c","type":"function","function":{"name":"f","arguments":"{\"to\":\"call@corp.io\"}"}}]},
		{"role":"tool","tool_call_id":"c","content":"result r@corp.io"},
		{"role":"critic","content":"other o@corp.io"}],
		"tools":[{"type":"function","function":{"name":"f","description":"mail t@corp.io"}}],
		"prediction":{"type":"content","content":"p@corp.io"}}`
	const responses = `{"instructions":"sys s@corp.io","input":[
		{"role":"user","content":"user u@corp.io"},
		{"type":"message","role":"assistant","content":[{"type":"output_text","text":"model a@corp.io"}]},
		{"type":"function_call","call_id":"c","name":"f","arguments":"{\"to\":\"call@corp.io\"}"},
		{"type":"function_call_output","call_id":"c","output":"result r@corp.io"},
		{"type":"reasoning","summary":[{"type":"summary_text","text":"think z@corp.io"}]},
		{"type":"mcp_list_tools","id":"l","server_label":"crm","tools":[{"name":"find","description":"listed w@corp.io"}]},
		{"type":"mcp_call","id":"m","server_label":"crm","name":"find","arguments":"{\"q\":\"asked q@corp.io\"}","output":"found m@corp.io","error":null},
		{"type":"code_interpreter_call","id":"k","code":"print('code k@corp.io')","outputs":[{"type":"logs","logs":"ran x@corp.io"}]},
		{"type":"program","id":"p","call_id":"p","code":"text('program y@corp.io')","fingerprint":"sealed fp@corp.io"},
		{"type":"function_call","call_id":"pc","name":"f","arguments":"{}","caller":{"type":"program","caller_id":"id@corp.io"}},
		{"type":"program_output","id":"po","call_id":"p","status":"completed","result":"wrote h@corp.io"},
		{"type":"web_fetch_call","id":"wf","action":{"type":"fetch","url":"https://example.com/v@corp.io"},"web_fetch_result_type":"web_fetch_result",
			"web_fetch_document":{"type":"document","title":"Page","text":"page g@corp.io"}},
		{"type":"future_item","text":"other o@corp.io"}],
		"tools":[{"type":"function","name":"f","description":"mail t@corp.io"}],
		"text":{"format":{"type":"json_schema","name":"n","schema":{"description":"fmt f@corp.io"}}}}`
	cases := []struct {
		name     string
		surface  Surface
		body     string
		part     Part
		redacted []string
	}{
		{"chat system", SurfaceChat, chat, PartSystem, []string{"s@corp.io", "d@corp.io", "o@corp.io"}},
		// A message's name says who speaks, and it is text of its message.
		{"chat user", SurfaceChat, chat, PartUser, []string{"n@corp.io", "u@corp.io", "p@corp.io", "o@corp.io"}},
		{"chat assistant", SurfaceChat, chat, PartAssistant, []string{"a@corp.io", "call@corp.io", "o@corp.io"}},
		{"chat tool results", SurfaceChat, chat, PartToolResults, []string{"r@corp.io", "o@corp.io"}},
		{"chat tools", SurfaceChat, chat, PartTools, []string{"t@corp.io", "o@corp.io"}},
		{"responses system", SurfaceResponses, responses, PartSystem, []string{"s@corp.io", "o@corp.io"}},
		{"responses user", SurfaceResponses, responses, PartUser, []string{"u@corp.io", "o@corp.io"}},
		{"responses assistant", SurfaceResponses, responses, PartAssistant, []string{"a@corp.io", "call@corp.io", "z@corp.io", "q@corp.io", "k@corp.io", "y@corp.io", "v@corp.io", "o@corp.io"}},
		// A call that the provider ran holds its result, which is a tool result.
		{"responses tool results", SurfaceResponses, responses, PartToolResults, []string{"r@corp.io", "w@corp.io", "m@corp.io", "x@corp.io", "h@corp.io", "g@corp.io", "o@corp.io"}},
		{"responses tools", SurfaceResponses, responses, PartTools, []string{"t@corp.io", "f@corp.io", "o@corp.io"}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			policy := partsPolicy(t, Options{Patterns: emails, Parts: PartsOf(test.part)})
			fields, redactor, err := redactFields(t, policy, test.surface, test.body)
			if err != nil {
				t.Fatal(err)
			}
			out, _ := json.Marshal(fields)
			for _, email := range strings.FieldsFunc(test.body, func(r rune) bool { return !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz@.", r) }) {
				if !strings.HasSuffix(email, "@corp.io") {
					continue
				}
				want := false
				for _, redacted := range test.redacted {
					want = want || redacted == email
				}
				if got := !strings.Contains(string(out), email); got != want {
					t.Errorf("%s redacted=%t, want %t in %s", email, got, want, out)
				}
			}
			if count := int(redactor.Summary().ItemsRedacted); count != len(test.redacted) {
				t.Errorf("items=%d, want %d", count, len(test.redacted))
			}
		})
	}
}

// A message that names its role twice, or with an escaped key, is read by every redaction of
// the request, since parsers disagree on which of two keys counts.
func TestAnUnclearRoleIsReadAsEveryPart(t *testing.T) {
	t.Parallel()
	policy := partsPolicy(t, Options{Patterns: emails, Parts: PartsOf(PartUser)})
	for name, test := range map[string]struct {
		message  string
		redacted bool
	}{
		"assistant":    {`{"role":"assistant","content":"x@corp.io"}`, false},
		"duplicate":    {`{"role":"assistant","content":"x@corp.io","role":"user"}`, true},
		"reversed":     {`{"role":"user","content":"x@corp.io","role":"assistant"}`, true},
		"escaped key":  {`{"role":"user","content":"x@corp.io"}`, true},
		"escaped role": {`{"role":"user","content":"x@corp.io"}`, true},
		"both escaped": {`{"role":"assistant","role":"assistant","content":"x@corp.io"}`, true},
		"number":       {`{"role":7,"content":"x@corp.io"}`, true},
		"no role":      {`{"content":"x@corp.io"}`, true},
		"late role":    {`{"content":"x@corp.io","role":"assistant"}`, false},
	} {
		fields, _, err := redactFields(t, policy, SurfaceChat, `{"messages":[`+test.message+`]}`)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := !strings.Contains(string(fields["messages"]), "x@corp.io"); got != test.redacted {
			t.Errorf("%s: redacted=%t, want %t", name, got, test.redacted)
		}
	}
	// A Responses item with a role and the type of a call is no known item.
	fields, _, err := redactFields(t, policy, SurfaceResponses, `{"input":[{"type":"function_call","role":"assistant","arguments":"x@corp.io"}]}`)
	if err != nil || strings.Contains(string(fields["input"]), "x@corp.io") {
		t.Fatalf("mixed item stayed: %s err=%v", fields["input"], err)
	}
}

func TestTheStrictestActionWinsWherePartsOverlap(t *testing.T) {
	t.Parallel()
	policy := partsPolicy(t,
		Options{Patterns: emails, Action: ActionRestore},
		Options{Patterns: []Pattern{PatternPhoneNumber}, Parts: PartsOf(PartUser)},
		Options{CustomPatterns: []CustomPattern{{Expression: `SECRET-\d+`}}, Parts: PartsOf(PartToolResults), Action: ActionRefuse},
	)
	fields, redactor, err := redactFields(t, policy, SurfaceChat, `{"messages":[
		{"role":"system","content":"a@corp.io then b@corp.io then a@corp.io"},
		{"role":"user","content":"call +44 20 7123 4567 or b@corp.io, SECRET-1"},
		{"role":"assistant","content":"+44 20 7123 4567"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	var messages []struct{ Content string }
	if err := json.Unmarshal(fields["messages"], &messages); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"<EMAIL_ADDRESS_1> then <EMAIL_ADDRESS_2> then <EMAIL_ADDRESS_1>",
		"call <PHONE_NUMBER> or <EMAIL_ADDRESS_2>, SECRET-1",
		"+44 20 7123 4567",
	}
	for i, message := range messages {
		if message.Content != want[i] {
			t.Errorf("message %d = %q, want %q", i, message.Content, want[i])
		}
	}
	if redactor.Restorer() == nil || redactor.Summary().ItemsRedacted != 5 {
		t.Fatalf("summary=%+v restorer=%v", redactor.Summary(), redactor.Restorer())
	}

	// The same value under a replacing and a restoring redaction is replaced for good.
	both := partsPolicy(t, Options{Patterns: emails, Action: ActionRestore}, Options{Patterns: emails, Parts: PartsOf(PartUser)})
	fields, redactor, err = redactFields(t, both, SurfaceChat, `{"messages":[{"role":"user","content":"a@corp.io"},{"role":"system","content":"a@corp.io"}]}`)
	if err != nil || string(fields["messages"]) != `[{"role":"user","content":"<EMAIL_ADDRESS>"},{"role":"system","content":"<EMAIL_ADDRESS_1>"}]` {
		t.Fatalf("messages=%s err=%v", fields["messages"], err)
	}

	// A refusal names the kind of value and leaves the request as it was.
	var refused *RefusedError
	body := `{"messages":[{"role":"user","content":"a@corp.io"},{"role":"tool","tool_call_id":"c","content":"SECRET-22 a@corp.io"}]}`
	fields, redactor, err = redactFields(t, policy, SurfaceChat, body)
	if !errors.As(err, &refused) || refused.Placeholder() != "<CUSTOM_PII>" || strings.Contains(err.Error(), "SECRET-22") {
		t.Fatalf("err=%v", err)
	}
	if !strings.Contains(string(fields["messages"]), "a@corp.io") || redactor.Summary().ItemsRedacted != 0 {
		t.Fatalf("a refused request changed: %s %+v", fields["messages"], redactor.Summary())
	}
}

// A refusal gives back the settings of the redactions that found the value: those that refuse it in
// the part that holds it, and none that another part, action or detector keeps out of it.
func TestARefusalNamesTheRedactionsThatFoundTheValue(t *testing.T) {
	t.Parallel()
	phones := []Pattern{PatternPhoneNumber}
	refuse := func(options Options) Options { options.Action = ActionRefuse; return options }
	patterns := func(expressions ...string) (list []CustomPattern) {
		for _, expression := range expressions {
			list = append(list, CustomPattern{Expression: expression})
		}
		return list
	}
	terms := func(texts ...string) (list []Literal) {
		for _, text := range texts {
			list = append(list, Literal{Text: text})
		}
		return list
	}
	settings := func(numbers ...byte) (list [][64]byte) {
		for _, number := range numbers {
			list = append(list, [64]byte{number})
		}
		return list
	}
	const mail, call = "a@corp.io", "+44 20 7123 4567"
	var refused *RefusedError
	for _, test := range []struct {
		name, role, text string
		// redactions get their number, from 1 on, as their settings.
		redactions []Options
		want       [][64]byte
	}{
		{"one redaction", "user", mail, []Options{refuse(Options{Patterns: emails})}, settings(1)},
		{"the kind of value decides", "user", call, []Options{refuse(Options{Patterns: emails}), refuse(Options{Patterns: phones})}, settings(2)},
		{"the first value of the text decides", "user", mail + " " + call, []Options{refuse(Options{Patterns: phones}), refuse(Options{Patterns: emails})}, settings(2)},
		{"two that share a detector", "user", mail, []Options{refuse(Options{Patterns: phones}), refuse(Options{Patterns: append(phones, emails...)}), refuse(Options{Patterns: emails})}, settings(2, 3)},
		{"a pattern beside another", "user", "K-12", []Options{refuse(Options{CustomPatterns: patterns(`S-\d+`)}), refuse(Options{CustomPatterns: patterns(`K-\d+`)})}, settings(2)},
		{"one pattern of two redactions", "user", "K-12", []Options{refuse(Options{CustomPatterns: patterns(`K-\d+`)}), refuse(Options{Patterns: emails}), refuse(Options{CustomPatterns: patterns(`S-\d+`, `K-\d+`)})}, settings(1, 3)},
		{"two patterns that find one value", "user", "K-12", []Options{refuse(Options{CustomPatterns: patterns(`K-\d+`)}), refuse(Options{CustomPatterns: patterns(`K-12`)})}, settings(1)},
		{"the more specific of two that overlap", "user", "7 a@corp.io", []Options{refuse(Options{CustomPatterns: patterns(`7 a`)}), refuse(Options{Patterns: emails})}, settings(2)},
		{"terms beside patterns", "user", "Zephyr", []Options{refuse(Options{CustomPatterns: patterns(`K-\d+`)}), refuse(Options{Literals: terms("Kestrel")}), refuse(Options{Literals: terms("Osprey", "Zephyr"), Patterns: emails})}, settings(3)},
		{"a pattern beside terms", "user", "K-12", []Options{refuse(Options{Literals: terms("Kestrel")}), refuse(Options{CustomPatterns: patterns(`K-\d+`), Literals: terms("Zephyr")})}, settings(2)},
		{"the part that holds the value", "tool", mail, []Options{refuse(Options{Patterns: emails, Parts: PartsOf(PartUser)}), refuse(Options{Patterns: emails, Parts: PartsOf(PartToolResults)})}, settings(2)},
		{"one that replaces", "user", mail + " " + call, []Options{{Patterns: emails}, refuse(Options{Patterns: phones})}, settings(2)},
		{"one that records", "user", mail, []Options{{Patterns: emails, Action: ActionRecord}, refuse(Options{Patterns: emails})}, settings(2)},
	} {
		for i := range test.redactions {
			test.redactions[i].Settings = [64]byte{byte(i + 1)}
		}
		body := `{"messages":[{"role":"user","content":"hi"},{"role":"` + test.role + `","tool_call_id":"c","content":"` + test.text + `"}]}`
		if _, _, err := redactFields(t, partsPolicy(t, test.redactions...), SurfaceChat, body); !errors.As(err, &refused) || !slices.Equal(refused.Settings, test.want) {
			t.Errorf("%s: %v names %v, want %v", test.name, err, refused.Settings, test.want)
		}
	}

	// A combination that combines again keeps the settings of each redaction in it, and an identifier
	// and a reply name those that read them.
	inner := partsPolicy(t, refuse(Options{Patterns: emails, Settings: [64]byte{1}}), refuse(Options{Patterns: phones, Settings: [64]byte{2}}))
	outer, err := CombinePolicies([]*Policy{inner, mustCompilePolicy(t, refuse(Options{Patterns: emails, Parts: PartsOf(PartUser, PartResponse), Settings: [64]byte{3}}))})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := redactFields(t, outer, SurfaceChat, `{"messages":[{"role":"user","content":"`+mail+`"}]}`); !errors.As(err, &refused) || !slices.Equal(refused.Settings, settings(1, 3)) {
		t.Errorf("combined twice: %v names %v", err, refused.Settings)
	}
	if err := NewWithPolicy(outer).RedactIdentifiers(map[string]json.RawMessage{"user": json.RawMessage(`"` + mail + `"`)}); !errors.As(err, &refused) || !slices.Equal(refused.Settings, settings(1, 3)) {
		t.Errorf("identifier: %v names %v", err, refused.Settings)
	}
	if _, err := NewReply(outer, nil).RedactReply([]byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"`+mail+`"}}]}`), ReplyChat, nil); !errors.As(err, &refused) || !slices.Equal(refused.Settings, settings(3)) {
		t.Errorf("reply: %v names %v", err, refused.Settings)
	}
}

func TestPartsAndActionsAreChecked(t *testing.T) {
	t.Parallel()
	for name, options := range map[string]Options{
		"restore reads responses": {Patterns: emails, Parts: PartsOf(PartUser, PartResponse), Action: ActionRestore},
		"unknown part":            {Patterns: emails, Parts: 1 << partCount},
		"unknown action":          {Patterns: emails, Action: actionCount},
	} {
		if _, err := CompilePolicy(options); err == nil {
			t.Errorf("%s compiled", name)
		}
	}
	policy := partsPolicy(t, Options{Patterns: emails, Parts: PartsOf(PartResponse)})
	if policy.ChangesRequest() || !policy.ReadsResponse() || policy.Restores() {
		t.Fatalf("response policy: request=%t response=%t restores=%t", policy.ChangesRequest(), policy.ReadsResponse(), policy.Restores())
	}
	fields, redactor, err := redactFields(t, policy, SurfaceChat, `{"messages":[{"role":"user","content":"a@corp.io"}]}`)
	if err != nil || !strings.Contains(string(fields["messages"]), "a@corp.io") || redactor.InputTextBytes() != len("a@corp.io") {
		t.Fatalf("a redaction of responses changed a request: %s err=%v", fields["messages"], err)
	}
	if NewReply(mustCompilePolicy(t, Options{Patterns: emails}), nil) != nil {
		t.Fatal("a redaction of requests alone changes replies")
	}
}

func TestReplyRestoresAndRedacts(t *testing.T) {
	t.Parallel()
	policy := partsPolicy(t,
		Options{Patterns: emails, CustomPatterns: []CustomPattern{{Expression: `ID-"\w+"`}}, Action: ActionRestore},
		Options{Patterns: []Pattern{PatternPhoneNumber}, Parts: PartsOf(PartResponse)},
	)
	_, request, err := redactFields(t, policy, SurfaceChat, `{"messages":[{"role":"user","content":"I am ID-\"q\" and b@corp.io"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	reply := NewReply(policy, request.Restorer())
	const chat = `{"id":"chatcmpl-<CUSTOM_PII_1>","model":"<CUSTOM_PII_1>","choices":[{"index":0,"finish_reason":"tool_calls","logprobs":{"content":[{"token":"+44 20 7123 4567"}]},
		"message":{"role":"assistant","content":"Write to <CUSTOM_PII_1>, not <EMAIL_ADDRESS_9>. Call +44 20 7123 4567.",
		"annotations":[{"type":"url_citation","url_citation":{"url":"https://x.test/+44 20 7123 4567","title":"<EMAIL_ADDRESS_1>"}}],
		"audio":{"id":"a","data":"<EMAIL_ADDRESS_1>","transcript":"<EMAIL_ADDRESS_1>"},
		"tool_calls":[{"id":"c","type":"function","function":{"name":"send","arguments":"{\"to\":\"<CUSTOM_PII_1>\",\"phone\":\"+44 20 7123 4567\"}"}}],
		"reasoning":"sealed <EMAIL_ADDRESS_1>","reasoning_details":[{"type":"reasoning.text","index":0,"text":"sealed <EMAIL_ADDRESS_1>","signature":"sig"}]}}],
		"usage":{"prompt_tokens":1}}`
	out, err := reply.RedactReply([]byte(chat), ReplyChat, nil)
	if err != nil {
		t.Fatal(err)
	}
	var response struct {
		ID      string
		Model   string
		Choices []struct {
			LogProbs json.RawMessage
			Message  struct {
				Content     string
				Annotations []struct {
					URLCitation struct{ URL, Title string } `json:"url_citation"`
				}
				Audio     struct{ Data, Transcript string }
				ToolCalls []struct{ Function struct{ Arguments string } } `json:"tool_calls"`
				Reasoning string
			}
		}
	}
	if err := json.Unmarshal(out, &response); err != nil {
		t.Fatalf("%v in %s", err, out)
	}
	message := response.Choices[0].Message
	if message.Content != `Write to ID-"q", not <EMAIL_ADDRESS_9>. Call <PHONE_NUMBER>.` {
		t.Errorf("content=%q", message.Content)
	}
	var arguments struct{ To, Phone string }
	if err := json.Unmarshal([]byte(message.ToolCalls[0].Function.Arguments), &arguments); err != nil || arguments.To != `ID-"q"` || arguments.Phone != "<PHONE_NUMBER>" {
		t.Errorf("arguments=%s err=%v", message.ToolCalls[0].Function.Arguments, err)
	}
	// A citation repeats the page that the text names, and log probabilities spell the text.
	if citation := message.Annotations[0].URLCitation; citation.URL != "https://x.test/<PHONE_NUMBER>" || citation.Title != "b@corp.io" {
		t.Errorf("citation=%+v", citation)
	}
	if probabilities := string(response.Choices[0].LogProbs); probabilities != "null" {
		t.Errorf("logprobs=%s", probabilities)
	}
	if response.ID != "chatcmpl-<CUSTOM_PII_1>" || response.Model != "<CUSTOM_PII_1>" ||
		message.Audio.Data != "<EMAIL_ADDRESS_1>" || message.Audio.Transcript != "b@corp.io" || message.Reasoning != "sealed <EMAIL_ADDRESS_1>" {
		t.Errorf("protocol values, media or signed reasoning changed: %s", out)
	}
	if summary := reply.Summary(); summary.ItemsRedacted != 3 || summary.ItemsRestored != 4 {
		t.Errorf("summary=%+v", summary)
	}

	const responses = `{"id":"resp_1","instructions":"<CUSTOM_PII_1>","output":[
		{"type":"reasoning","id":"rs_1","encrypted_content":"abc","summary":[{"type":"summary_text","text":"<CUSTOM_PII_1>"}]},
		{"type":"reasoning","id":"rs_2","summary":[{"type":"summary_text","text":"<CUSTOM_PII_1> +44 20 7123 4567"}]},
		{"type":"image_generation_call","id":"ig_1","result":"<CUSTOM_PII_1>"},
		{"type":"program","id":"p_1","call_id":"p","code":"text('<CUSTOM_PII_1> +44 20 7123 4567')","fingerprint":"<CUSTOM_PII_1>"},
		{"type":"program_output","id":"p_2","call_id":"p","status":"completed","result":"<EMAIL_ADDRESS_1>"},
		{"type":"message","role":"assistant","content":[{"type":"output_text","text":"<EMAIL_ADDRESS_1> +44 20 7123 4567","annotations":[],"logprobs":[]}]},
		{"type":"function_call","call_id":"c","name":"send","arguments":"{\"to\":\"<CUSTOM_PII_1>\"}"}]}`
	out, err = NewReply(policy, request.Restorer()).RedactReply([]byte(responses), ReplyResponses, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.NewReplacer(
		// Reasoning gets no value back, and the response's own redaction still reads it.
		`"rs_2","summary":[{"type":"summary_text","text":"<CUSTOM_PII_1> +44 20 7123 4567"`, `"rs_2","summary":[{"type":"summary_text","text":"<CUSTOM_PII_1> <PHONE_NUMBER>"`,
		// The provider goes on only with the program that it wrote.
		`"code":"text('<CUSTOM_PII_1> +44 20 7123 4567')"`, `"code":"text('<CUSTOM_PII_1> <PHONE_NUMBER>')"`,
		`"result":"<EMAIL_ADDRESS_1>"`, `"result":"b@corp.io"`,
		`"text":"<EMAIL_ADDRESS_1> +44 20 7123 4567"`, `"text":"b@corp.io <PHONE_NUMBER>"`,
		`"arguments":"{\"to\":\"<CUSTOM_PII_1>\"}"`, `"arguments":"{\"to\":\"ID-\\\"q\\\"\"}"`,
	).Replace(responses)
	if string(out) != want {
		t.Errorf("responses reply\n got %s\nwant %s", out, want)
	}

	event := `{"type":"response.output_text.done","item_id":"<CUSTOM_PII_1>","output_index":0,"text":"<EMAIL_ADDRESS_1>","logprobs":[]}`
	out, err = NewReply(policy, request.Restorer()).RedactReply([]byte(event), ReplyResponsesEvent, nil)
	if err != nil || string(out) != `{"type":"response.output_text.done","item_id":"<CUSTOM_PII_1>","output_index":0,"text":"b@corp.io","logprobs":[]}` {
		t.Errorf("event=%s err=%v", out, err)
	}

	// Arguments that are no valid JSON are changed as text, and a value still goes into their string.
	text, _, err := streamedText(t, NewReply(policy, request.Restorer()), piecesOf(`{"to":"<CUSTOM_PII_1>"} +44 20 7123 4567`, 5), TextKind{JSON: true})
	if err != nil || text != `{"to":"ID-\"q\""} <PHONE_NUMBER>` {
		t.Errorf("text=%q err=%v", text, err)
	}
}

// Claude's review of its tool calls can quote a call, so a redaction of replies reads what it says, whole and in a
// stream, and leaves the IDs of the calls.
func TestReplyRedactsAReviewOfToolCalls(t *testing.T) {
	t.Parallel()
	policy := partsPolicy(t, Options{Patterns: emails, Parts: PartsOf(PartResponse)})
	const results = `"safeguard_results":[{"type":"dangerous_tool_use","status":{"type":"available","tool_uses":{"toolu_1":{"type":"evaluated","outcome":"flagged","explanation":"Mails a@corp.io."}}}}]`
	for name, test := range map[string]struct {
		source string
		shape  ReplyShape
	}{
		"whole":     {`{"type":"message","role":"assistant","content":[],"stop_reason":"tool_use",` + results + `}`, ReplyMessages},
		"in an end": {`{"type":"message_delta","delta":{"stop_reason":"tool_use",` + results + `},"usage":{"output_tokens":7}}`, ReplyMessagesEvent},
	} {
		out, err := NewReply(policy, nil).RedactReply([]byte(test.source), test.shape, nil)
		if want := strings.Replace(test.source, "a@corp.io", "<EMAIL_ADDRESS>", 1); err != nil || string(out) != want {
			t.Errorf("%s: %s, %v", name, out, err)
		}
	}
}

// A request that asks for JSON output gets a JSON document as its text, so a value that goes
// back into it must stay inside its JSON string.
func TestReplyRestoresIntoJSONOutput(t *testing.T) {
	t.Parallel()
	policy := partsPolicy(t, Options{CustomPatterns: []CustomPattern{{Expression: `C:\\\S+ "\w+"`}}, Action: ActionRestore})
	const value = `C:\Users\jane "draft"`
	body, _ := json.Marshal(map[string]any{"messages": []map[string]string{{"role": "user", "content": "Open " + value}}})
	_, request, err := redactFields(t, policy, SurfaceChat, string(body))
	if err != nil {
		t.Fatal(err)
	}
	const document = `{"path":"<CUSTOM_PII_1>"}`
	chat, _ := json.Marshal(map[string]any{"choices": []map[string]any{{"index": 0, "message": map[string]string{"role": "assistant", "content": document}}}})
	responses, _ := json.Marshal(map[string]any{"output": []map[string]any{{"type": "message", "role": "assistant", "content": []map[string]string{{"type": "output_text", "text": document}}}}})
	event, _ := json.Marshal(map[string]any{"type": "response.output_text.done", "text": document})
	messages, _ := json.Marshal(map[string]any{"role": "assistant", "content": []map[string]string{{"type": "text", "text": document}}})
	for name, test := range map[string]struct {
		source []byte
		shape  ReplyShape
		text   func([]byte) string
	}{
		"chat": {chat, ReplyChat, func(out []byte) string {
			var reply struct {
				Choices []struct{ Message struct{ Content string } }
			}
			_ = json.Unmarshal(out, &reply)
			return reply.Choices[0].Message.Content
		}},
		"responses": {responses, ReplyResponses, func(out []byte) string {
			var reply struct {
				Output []struct{ Content []struct{ Text string } }
			}
			_ = json.Unmarshal(out, &reply)
			return reply.Output[0].Content[0].Text
		}},
		"event": {event, ReplyResponsesEvent, func(out []byte) string {
			var reply struct{ Text string }
			_ = json.Unmarshal(out, &reply)
			return reply.Text
		}},
		"messages": {messages, ReplyMessages, func(out []byte) string {
			var reply struct{ Content []struct{ Text string } }
			_ = json.Unmarshal(out, &reply)
			return reply.Content[0].Text
		}},
	} {
		for _, jsonOutput := range []bool{true, false} {
			reply := NewReply(policy, request.Restorer())
			if jsonOutput {
				reply.JSONOutput()
			}
			out, err := reply.RedactReply(test.source, test.shape, nil)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			text := test.text(out)
			var parsed struct{ Path string }
			err = json.Unmarshal([]byte(text), &parsed)
			if jsonOutput && (err != nil || parsed.Path != value) {
				t.Errorf("%s: JSON output %s parsed as %q, %v", name, text, parsed.Path, err)
			}
			if !jsonOutput && text != `{"path":"`+value+`"}` {
				t.Errorf("%s: text %s", name, text)
			}
		}
	}
	reply := NewReply(policy, request.Restorer())
	if text, _, err := streamedText(t, reply, piecesOf(document, 3), TextKind{JSON: true}); err != nil || !json.Valid([]byte(text)) {
		t.Errorf("streamed text %s, %v", text, err)
	}
}

func TestReplyRefusesAndBoundsGrowth(t *testing.T) {
	t.Parallel()
	refusing := partsPolicy(t, Options{Patterns: emails, Parts: PartsOf(PartResponse), Action: ActionRefuse})
	var refused *RefusedError
	_, err := NewReply(refusing, nil).RedactReply([]byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"a@corp.io"}}]}`), ReplyChat, nil)
	if !errors.As(err, &refused) || refused.Placeholder() != "<EMAIL_ADDRESS>" {
		t.Fatalf("err=%v", err)
	}
	// Signed reasoning stays as the provider wrote it, so its text refuses nothing.
	sealed := `{"choices":[{"index":0,"message":{"role":"assistant","content":"ok","reasoning":"a@corp.io","reasoning_details":[{"type":"reasoning.text","index":0,"text":"a@corp.io","signature":"s"}]}}]}`
	if out, err := NewReply(refusing, nil).RedactReply([]byte(sealed), ReplyChat, nil); err != nil || string(out) != sealed {
		t.Fatalf("out=%s err=%v", out, err)
	}

	restoring := partsPolicy(t, Options{CustomPatterns: []CustomPattern{{Expression: `K-[a-z]+`}}, Action: ActionRestore})
	value := "K-" + strings.Repeat("a", 4000)
	_, request, err := redactFields(t, restoring, SurfaceChat, `{"messages":[{"role":"user","content":"`+value+`"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	limit := errors.New("too large")
	reserve := func(total int) error {
		if total > 10_000 {
			return limit
		}
		return nil
	}
	body := `{"choices":[{"index":0,"message":{"role":"assistant","content":"` + strings.Repeat("<CUSTOM_PII_1> ", 3) + `"}}]}`
	if _, err := NewReply(nil, request.Restorer()).RedactReply([]byte(body), ReplyChat, reserve); !errors.Is(err, limit) {
		t.Fatalf("err=%v", err)
	}
	stream := NewReply(nil, request.Restorer()).NewReplyText(TextKind{})
	if _, err := stream.Write(strings.Repeat("<CUSTOM_PII_1> ", 3), reserve); !errors.Is(err, limit) {
		t.Fatalf("text err=%v", err)
	}
}

// A recording redaction counts its matches and leaves the text as it is. A match that another
// redaction changes is that redaction's, and a refusal still refuses.
func TestRecordCountsMatchesAndChangesNothing(t *testing.T) {
	t.Parallel()
	phones := []Pattern{PatternPhoneNumber}
	record := partsPolicy(t, Options{Patterns: emails, Action: ActionRecord, Parts: PartsOf(PartUser, PartResponse)})
	if record.ChangesRequest() || record.ChangesResponse() || !record.ReadsResponse() || record.Restores() {
		t.Fatalf("a recording redaction changes: request=%t response=%t", record.ChangesRequest(), record.ChangesResponse())
	}
	const body = `{"messages":[{"role":"system","content":"s@corp.io"},{"role":"user","content":"a@corp.io, b@corp.io and +44 20 7123 4567"}]}`
	fields, redactor, err := redactFields(t, record, SurfaceChat, body)
	if err != nil || !strings.Contains(string(fields["messages"]), "a@corp.io, b@corp.io") || redactor.Restorer() != nil {
		t.Fatalf("messages=%s err=%v", fields["messages"], err)
	}
	if summary := redactor.Summary(); summary.ItemsRecorded != 2 || summary.ItemsRedacted != 0 {
		t.Fatalf("summary=%+v", summary)
	}

	// The addresses that the replacing redaction reaches count as replaced, and the rest as recorded.
	mixed := partsPolicy(t, Options{Patterns: append(phones, emails...), Action: ActionRecord},
		Options{CustomPatterns: []CustomPattern{{Expression: `a@corp\.io`}}, Parts: PartsOf(PartUser)})
	fields, redactor, err = redactFields(t, mixed, SurfaceChat, body)
	if err != nil || !strings.Contains(string(fields["messages"]), `"<CUSTOM_PII>, b@corp.io and +44 20 7123 4567"`) {
		t.Fatalf("messages=%s err=%v", fields["messages"], err)
	}
	if summary := redactor.Summary(); summary.ItemsRecorded != 3 || summary.ItemsRedacted != 1 {
		t.Fatalf("summary=%+v", summary)
	}

	var refused *RefusedError
	refusing := partsPolicy(t, Options{Patterns: emails, Action: ActionRecord}, Options{Patterns: phones, Action: ActionRefuse})
	if _, _, err := redactFields(t, refusing, SurfaceChat, body); !errors.As(err, &refused) {
		t.Fatalf("err=%v", err)
	}

	// A reply is counted where a redaction of the response would change it.
	reply := NewReply(record, nil)
	const response = `{"choices":[{"message":{"role":"assistant","content":"Write to a@corp.io","tool_calls":[{"id":"c","type":"function","function":{"name":"mail","arguments":"{\"to\":\"b@corp.io\"}"}}]}}]}`
	changed, err := reply.RedactReply([]byte(response), ReplyChat, nil)
	if err != nil || string(changed) != response || reply.Summary().ItemsRecorded != 2 {
		t.Fatalf("reply=%s summary=%+v err=%v", changed, reply.Summary(), err)
	}

	// A stream gives the pieces of such a text out as they come, and counts once the text ends.
	reply = NewReply(record, nil)
	stream := reply.NewReplyText(TextKind{})
	for _, piece := range []string{"Write to a@cor", "p.io and b@corp.io"} {
		end, err := stream.Write(piece, nil)
		if err != nil {
			t.Fatal(err)
		}
		if final, err := stream.Final(nil); err != nil || final != end {
			t.Fatalf("final=%d of %d err=%v", final, end, err)
		}
		if text, err := stream.Take(end, nil); err != nil || text != piece {
			t.Fatalf("piece=%q err=%v", text, err)
		}
	}
	if reply.Summary().ItemsRecorded != 0 {
		t.Fatalf("pieces recorded %+v", reply.Summary())
	}
	if rewritten, err := stream.End(nil); err != nil || rewritten || reply.Summary().ItemsRecorded != 2 {
		t.Fatalf("summary=%+v err=%v", reply.Summary(), err)
	}
}

// OpenAI and Azure take a message's name of at most 64 characters without angle brackets (capture
// openai/redacted-names-and-lists), so a placeholder there has none, with its number when the
// redaction restores, and a name that its placeholders would make longer becomes one placeholder.
// A tool's name stays, because its definition, its calls and its results have to agree on it.
func TestAMessageNameHoldsItsPlaceholderWithoutBrackets(t *testing.T) {
	t.Parallel()
	addresses := func(count int) string { return strings.Repeat("a@b.co-", count-1) + "a@b.co" }
	for _, test := range []struct{ role, name, replaced, restored string }{
		{"user", "n@corp.io", "EMAIL_ADDRESS", "EMAIL_ADDRESS_1"},
		{"assistant", "team:n@corp.io", "team:EMAIL_ADDRESS", "team:EMAIL_ADDRESS_1"},
		{"system", "n@corp.io-m@corp.io", "EMAIL_ADDRESS-EMAIL_ADDRESS", "EMAIL_ADDRESS_1-EMAIL_ADDRESS_2"},
		{"user", addresses(2), "EMAIL_ADDRESS-EMAIL_ADDRESS", "EMAIL_ADDRESS_1-EMAIL_ADDRESS_1"},
		// Four placeholders are 55 characters long, and 63 with their numbers.
		{"user", addresses(4), "EMAIL_ADDRESS-EMAIL_ADDRESS-EMAIL_ADDRESS-EMAIL_ADDRESS", "EMAIL_ADDRESS_1"},
		{"user", addresses(5), "EMAIL_ADDRESS", "EMAIL_ADDRESS_1"},
		{"developer", strings.Repeat("x", 50) + ":n@corp.io", strings.Repeat("x", 50) + ":EMAIL_ADDRESS", "EMAIL_ADDRESS_1"},
		{"user", strings.Repeat("x", 51) + ":n@corp.io", "EMAIL_ADDRESS", "EMAIL_ADDRESS_1"},
		// The provider counts characters, not bytes.
		{"user", strings.Repeat("ü", 50) + ":n@corp.io", strings.Repeat("ü", 50) + ":EMAIL_ADDRESS", "EMAIL_ADDRESS_1"},
		{"user", strings.Repeat("n", 60) + "@corp.io", "EMAIL_ADDRESS", "EMAIL_ADDRESS_1"},
		{"user", strings.Repeat("x", 80), strings.Repeat("x", 80), strings.Repeat("x", 80)},
		{"tool", "n@corp.io", "n@corp.io", "n@corp.io"},
		{"function", "n@corp.io", "n@corp.io", "n@corp.io"},
	} {
		for action, want := range map[Action]string{ActionReplace: test.replaced, ActionRestore: test.restored} {
			body, err := json.Marshal(map[string]any{"messages": []any{map[string]string{"role": test.role, "name": test.name, "content": "hi"}}})
			if err != nil {
				t.Fatal(err)
			}
			fields, redactor, err := redactFields(t, partsPolicy(t, Options{Patterns: emails, Action: action}), SurfaceChat, string(body))
			if err != nil {
				t.Fatal(err)
			}
			var messages []struct{ Name string }
			if err := json.Unmarshal(fields["messages"], &messages); err != nil {
				t.Fatal(err)
			}
			if got := messages[0].Name; got != want {
				t.Errorf("%s %q, action %d: %q, want %q", test.role, test.name, action, got, want)
			}
			// What stood in the name comes back where the model writes its placeholder.
			if action == ActionRestore && want != test.name {
				reply := NewReply(nil, redactor.Restorer())
				if text, err := wholeText(t, reply, want, TextKind{}); err != nil || text != test.name {
					t.Errorf("the reply to %q says %q: %v", test.name, text, err)
				}
			}
		}
	}
	// A value that no reply may show keeps the whole name from coming back.
	both := partsPolicy(t, Options{Patterns: emails}, Options{Patterns: []Pattern{PatternPhoneNumber}, Action: ActionRestore})
	fields, redactor, err := redactFields(t, both, SurfaceChat, `{"messages":[{"role":"user","name":"`+addresses(4)+`:+442079460123"}]}`)
	if err != nil || string(fields["messages"]) != `[{"role":"user","name":"EMAIL_ADDRESS"}]` || redactor.Restorer() != nil {
		t.Errorf("%s, restorer %v, %v", fields["messages"], redactor.Restorer(), err)
	}
}

// Every placeholder is a name that OpenAI and Azure take, also with the number of a restored value:
// letters, digits and underscores (capture openai/redacted-names-and-lists).
func TestEveryPlaceholderFitsAMessageName(t *testing.T) {
	t.Parallel()
	for entity := EntityEmail; entity <= entityCustom; entity++ {
		name := strings.Trim(placeholder(entity), "<>") + "_1000000"
		if len(name) > maxNameCharacters || strings.IndexFunc(name, func(character rune) bool {
			return character > 0x7f || !isIdentifierByte(byte(character))
		}) >= 0 {
			t.Errorf("a name cannot hold %q", name)
		}
	}
}

// A term or a pattern of the customer's in a name gets the same placeholder, and the names of
// tools and of the items of Responses stay, because their definitions, calls and results have to
// agree on them.
func TestOnlyTheNameOfAMessageIsRedacted(t *testing.T) {
	t.Parallel()
	whole := false
	policy := partsPolicy(t, Options{Patterns: emails, Literals: []Literal{{Text: "Nightjar", WholeWord: &whole}}, CustomPatterns: []CustomPattern{{Expression: `EMP-\d{4}`}}})
	for _, test := range []struct {
		surface    Surface
		body, want string
	}{
		{SurfaceChat, `{"messages":[{"role":"user","name":"Nightjar_EMP-0042","content":"hi"}]}`, `{"messages":[{"role":"user","name":"CUSTOM_PII_CUSTOM_PII","content":"hi"}]}`},
		{SurfaceChat, `{"messages":[{"role":"user","name":"< n@corp.io >","content":"hi"}]}`, `{"messages":[{"role":"user","name":"< EMAIL_ADDRESS >","content":"hi"}]}`},
		{SurfaceChat, `{"messages":[{"role":"assistant","tool_calls":[{"id":"c","type":"function","function":{"name":"n@corp.io","arguments":"{}"}}]},{"role":"tool","tool_call_id":"c","name":"n@corp.io","content":"ok"}],"tools":[{"type":"function","function":{"name":"n@corp.io"}}],"tool_choice":{"type":"function","function":{"name":"n@corp.io"}}}`, ""},
		{SurfaceResponses, `{"input":[{"type":"function_call","call_id":"c","name":"n@corp.io","arguments":"{}"},{"type":"function_call_output","call_id":"c","output":"ok"}],"tools":[{"type":"function","name":"n@corp.io"}],"tool_choice":{"type":"function","name":"n@corp.io"},"prompt":{"id":"pmpt_1"}}`, ""},
	} {
		fields, _, err := redactFields(t, policy, test.surface, test.body)
		got, _ := json.Marshal(fields)
		want := test.want
		if want == "" {
			want = test.body
		}
		var gotValue, wantValue any
		if json.Unmarshal(got, &gotValue) != nil || json.Unmarshal([]byte(want), &wantValue) != nil || err != nil || !reflect.DeepEqual(gotValue, wantValue) {
			t.Errorf("%s\n became %s, %v", test.body, got, err)
		}
	}
}

// A model repeats the placeholder of a message's name as the name has it, without brackets. It is
// one only where no letter, digit or underscore continues it, and a stream that ends in the start
// of one waits for the rest.
func TestAPlaceholderWithoutBracketsComesBack(t *testing.T) {
	t.Parallel()
	const request = `{"messages":[{"role":"user","name":"n@corp.io","content":"Write to m@corp.io and \"q@corp.io\""}]}`
	_, redactor, err := redactFields(t, partsPolicy(t, Options{Patterns: emails, Action: ActionRestore}), SurfaceChat, request)
	if err != nil {
		t.Fatal(err)
	}
	const text = "EMAIL_ADDRESS_1 asked <EMAIL_ADDRESS_1> to copy <EMAIL_ADDRESS_2>, EMAIL_ADDRESS_2, MY_EMAIL_ADDRESS_1, " +
		"EMAIL_ADDRESS_12, EMAIL_ADDRESS_1x, EMAIL_ADDRESS, EMAIL, (EMAIL_ADDRESS_1) and EMAIL_ADDRESS_1"
	// Only the second address has never stood in a name, so without brackets it is ordinary text.
	const want = "n@corp.io asked n@corp.io to copy m@corp.io, EMAIL_ADDRESS_2, MY_EMAIL_ADDRESS_1, " +
		"EMAIL_ADDRESS_12, EMAIL_ADDRESS_1x, EMAIL_ADDRESS, EMAIL, (n@corp.io) and n@corp.io"
	for _, isJSON := range []bool{false, true} {
		given, wanted := text, want
		if isJSON {
			given, wanted = `{"note":"`+text+`"}`, `{"note":"`+want+`"}`
		}
		if got, err := wholeText(t, NewReply(nil, redactor.Restorer()), given, TextKind{JSON: isJSON}); err != nil || got != wanted {
			t.Errorf("whole, JSON %v: %q, want %q: %v", isJSON, got, wanted, err)
		}
		for cut := range len(given) + 1 {
			stream := NewReply(nil, redactor.Restorer()).NewReplyText(TextKind{JSON: isJSON})
			got := ""
			for _, piece := range []string{given[:cut], given[cut:]} {
				if _, err := stream.Write(piece, nil); err != nil {
					t.Fatal(err)
				}
				final, err := stream.Final(nil)
				if err != nil {
					t.Fatal(err)
				}
				out, err := stream.Take(final, nil)
				if err != nil {
					t.Fatal(err)
				}
				got += out
			}
			if _, err := stream.End(nil); err != nil {
				t.Fatal(err)
			}
			rest, err := stream.Take(stream.Len(), nil)
			if err != nil || got+rest != wanted {
				t.Fatalf("cut at %d, JSON %v: %q, want %q: %v", cut, isJSON, got+rest, wanted, err)
			}
		}
	}
}
