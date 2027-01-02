package exporter

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/processing/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
	"github.com/maximhq/bifrost/transports/stogas/processing/redaction/redactionconfig"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient/webhooktest"
)

// exportRedaction replaces what the options match, as the export of a request under them does.
func exportRedaction(t *testing.T, format redaction.ReplyShape, options redaction.Options) Redaction {
	t.Helper()
	policy, err := redaction.CompilePolicy(options)
	if err != nil {
		t.Fatal(err)
	}
	return Redaction{Policy: policy.ForExports(), Kept: true, Format: format}
}

var (
	replacePhones = redaction.Options{Patterns: []redaction.Pattern{redaction.PatternPhoneNumber}, Parts: redaction.RequestParts | redaction.PartsOf(redaction.PartResponse)}
	// endlessWork reads the rest of a text for each of its letters.
	endlessWork = redaction.Options{CustomPatterns: []redaction.CustomPattern{{Expression: `a.*z|a`}}, Parts: replacePhones.Parts}
)

// Content leaves redacted in every format of a record, and so does the reply that the events of a stream make.
// The rest of the record and a destination without content are the same as ever.
func TestContentLeavesRedacted(t *testing.T) {
	server, got := receiver(t, func(int) int { return 200 })
	e := New(context.Background(), testOptions())
	defer e.Close()
	config := &exportconfig.Config{Destinations: []exportconfig.Destination{
		{URL: server.URL + "/json"},
		{URL: server.URL + "/v1/traces", Format: exportconfig.FormatOTLPGenAI141},
		{URL: server.URL + "/bare", Content: &exportconfig.Content{}},
	}}
	bodies := map[string]string{}
	for _, streamed := range []bool{false, true} {
		c := e.Start(config, "organization", "req_trace", "", Trace{Model: "gpt-5.6-sol"}).Redacted(exportRedaction(t, redaction.ReplyChat, replacePhones))
		c.Input(map[string]json.RawMessage{"messages": json.RawMessage(`[{"role":"user","content":"I am on +44 20 7123 4567"}]`)}, false)
		if streamed {
			c.Event([]byte(`{"choices":[{"index":0,"delta":{"role":"assistant","content":"Dial +44 20 "}}]}`))
			c.Event([]byte(`{"choices":[{"index":0,"finish_reason":"stop","delta":{"content":"7123 4567."}}]}`))
		} else {
			c.Response([]byte(`{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"Dial +44 20 7123 4567."}}]}`))
		}
		c.Finish("req_trace", "success", traceEvent())
		await(t, func() bool { return e.Diagnostics().PendingDeliveries == 0 })
	}
	for _, sent := range got() {
		if strings.Contains(string(sent.body), "7123") {
			t.Errorf("%s got the phone number: %s", sent.path, sent.body)
		}
		if strings.HasSuffix(sent.path, "/traces") {
			trace := decodeTrace(t, sent.body)
			expectMessages(t, trace, "gen_ai.input.messages", `[{"role":"user","parts":[{"type":"text","content":"I am on <PHONE_NUMBER>"}]}]`)
			expectMessages(t, trace, "gen_ai.output.messages", `[{"role":"assistant","finish_reason":"stop","parts":[{"type":"text","content":"Dial <PHONE_NUMBER>."}]}]`)
			continue
		}
		bodies[sent.path] += string(sent.body)
	}
	if !strings.Contains(bodies["/json"], `"response":{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"Dial <PHONE_NUMBER>."}}]}`) ||
		!strings.Contains(bodies["/json"], `"response":{"choices":[{"index":0,"message":{"role":"assistant","content":"Dial <PHONE_NUMBER>."},"finish_reason":"stop"}],"object":"chat.completion"}`) ||
		strings.Count(bodies["/json"], `"content":"I am on <PHONE_NUMBER>"`) != 2 || strings.Contains(bodies["/json"], "content_error") {
		t.Errorf("records = %s", bodies["/json"])
	}
	if bodies["/bare"] == "" || strings.Contains(bodies["/bare"], "PHONE_NUMBER") || strings.Contains(bodies["/bare"], `"request":`) {
		t.Errorf("a destination without content got %s", bodies["/bare"])
	}
	if d := e.Diagnostics(); d.Delivered != 6 || d.ReservedBytes != 0 {
		t.Errorf("diagnostics: %+v", d)
	}
}

// Where exports keep what a redaction restores, its values go back into the reply of a record, whole or from a
// stream, and a destination's own redaction reads them there. Until the record is made, they count for its memory.
func TestARecordGetsTheValuesBackThatItsRequestKept(t *testing.T) {
	server, got := receiver(t, func(int) int { return 200 })
	e := New(context.Background(), testOptions())
	defer e.Close()
	const phone = "+44 20 7123 4567"
	request := json.RawMessage(`[{"role":"user","content":"I am on ` + phone + `"}]`)
	policy, err := redaction.CompilePolicy(redaction.Options{Patterns: replacePhones.Patterns, Action: redaction.ActionRestore, ExportsKeep: true})
	if err != nil {
		t.Fatal(err)
	}
	provider := redaction.NewWithPolicy(policy)
	if err := provider.RedactRequestFields(map[string]json.RawMessage{"messages": request}, redaction.SurfaceChat, nil); err != nil {
		t.Fatal(err)
	}
	kept := Redaction{Policy: policy.ForExports(), Kept: true, Values: provider.Restorer().ForExports(), Format: redaction.ReplyChat}
	config := &exportconfig.Config{Destinations: []exportconfig.Destination{
		{URL: server.URL + "/kept"},
		{URL: server.URL + "/hidden", Redaction: &redactionconfig.Detectors{Presets: []string{"phone_number"}}},
		{URL: server.URL + "/v1/traces", Format: exportconfig.FormatOTLPGenAI141},
	}}
	for _, streamed := range []bool{false, true} {
		c := e.Start(config, "organization", "req_trace", "", Trace{Model: "gpt-5.6-sol"}).Redacted(kept)
		before := e.Diagnostics().ReservedBytes
		c.Input(map[string]json.RawMessage{"messages": request}, false)
		if held := e.Diagnostics().ReservedBytes - before; held < int64(len(request)+kept.Values.Bytes()) {
			t.Errorf("a record with %d bytes of values holds %d bytes", kept.Values.Bytes(), held)
		}
		if streamed {
			c.Event([]byte(`{"choices":[{"index":0,"delta":{"role":"assistant","content":"Dial <PHONE_"}}]}`))
			c.Event([]byte(`{"choices":[{"index":0,"finish_reason":"stop","delta":{"content":"NUMBER_1>, not <PHONE_NUMBER_2>."}}]}`))
		} else {
			c.Response([]byte(`{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"Dial <PHONE_NUMBER_1>, not <PHONE_NUMBER_2>."}}]}`))
		}
		c.Finish("req_trace", "success", traceEvent())
		await(t, func() bool { return e.Diagnostics().PendingDeliveries == 0 })
	}
	for _, sent := range got() {
		want := phone
		switch sent.path {
		case "/v1/traces":
			trace := decodeTrace(t, sent.body)
			expectMessages(t, trace, "gen_ai.input.messages", `[{"role":"user","parts":[{"type":"text","content":"I am on `+phone+`"}]}]`)
			expectMessages(t, trace, "gen_ai.output.messages", `[{"role":"assistant","finish_reason":"stop","parts":[{"type":"text","content":"Dial `+phone+`, not <PHONE_NUMBER_2>."}]}]`)
			continue
		case "/hidden":
			want = "<PHONE_NUMBER>"
		}
		if body := string(sent.body); !strings.Contains(body, `"I am on `+want+`"`) || !strings.Contains(body, `"Dial `+want+`, not <PHONE_NUMBER_2>."`) {
			t.Errorf("%s got %s", sent.path, body)
		}
	}
	if d := e.Diagnostics(); d.Delivered != 6 || d.ReservedBytes != 0 {
		t.Errorf("diagnostics: %+v", d)
	}
}

// Content that its redaction cannot read, because that takes too much work, stays in the gateway. The record
// goes without it and says so to a destination that takes content. Without such a destination, nothing reads
// the content at all.
func TestContentThatCannotBeRedactedStaysInTheGateway(t *testing.T) {
	server, got := receiver(t, func(int) int { return 200 })
	e := New(context.Background(), testOptions())
	defer e.Close()
	config := &exportconfig.Config{Destinations: []exportconfig.Destination{
		{URL: server.URL + "/json"},
		{URL: server.URL + "/v1/traces", Format: exportconfig.FormatOTLPGenAI141},
		{URL: server.URL + "/bare", Content: &exportconfig.Content{}},
	}}
	export := func(config *exportconfig.Config) {
		c := e.Start(config, "organization", "req_trace", "", Trace{}).Redacted(exportRedaction(t, redaction.ReplyChat, endlessWork))
		c.Input(map[string]json.RawMessage{"messages": json.RawMessage(`[{"role":"user","content":"hello"}]`)}, false)
		c.Response([]byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"` + strings.Repeat("a", 32768) + `"}}]}`))
		c.Finish("req_trace", "success", traceEvent())
		await(t, func() bool { return e.Diagnostics().PendingDeliveries == 0 })
	}
	export(config)
	for _, sent := range got() {
		switch sent.path {
		case "/json":
			var record map[string]json.RawMessage
			if err := json.Unmarshal(sent.body, &record); err != nil {
				t.Fatal(err)
			}
			if string(record["request"]) != "null" || string(record["response"]) != "null" || string(record["content_error"]) != `"redaction_failed"` || string(record["request_id"]) != `"req_trace"` {
				t.Errorf("record = %s", sent.body)
			}
		case "/v1/traces":
			root := decodeTrace(t, sent.body).spans[0]
			if root.attributes["stogas.content_error"] != "redaction_failed" || root.attributes["gen_ai.input.messages"] != nil || root.attributes["gen_ai.output.messages"] != nil {
				t.Errorf("trace = %v", root.attributes)
			}
		case "/bare":
			if strings.Contains(string(sent.body), "content_error") {
				t.Errorf("a destination without content got %s", sent.body)
			}
		}
	}
	if len(got()) != 3 {
		t.Fatalf("%d records", len(got()))
	}
	export(&exportconfig.Config{Destinations: config.Destinations[2:]})
	if d := e.Diagnostics(); d.Delivered != 4 || d.Dropped != 0 || d.Failed != 0 || d.ReservedBytes != 0 {
		t.Errorf("diagnostics: %+v", d)
	}
}

// An export that waits for its record, such as a rejection, is redacted when it leaves.
func TestAHeldExportLeavesRedacted(t *testing.T) {
	server, got := receiver(t, func(int) int { return 200 })
	e := New(context.Background(), testOptions())
	defer e.Close()
	c := e.Start(testConfig(server.URL), "organization", "record", "", Trace{}).Redacted(exportRedaction(t, redaction.ReplyChat, replacePhones))
	c.Error([]byte(`{"error":{"message":"No model answers +44 20 7123 4567."}}`))
	c.Hold().Finish("record", "rejected", testRecord("record"))
	await(t, func() bool { return e.Diagnostics().Delivered == 1 })
	if body := string(got()[0].body); !strings.Contains(body, `"response":{"error":{"message":"No model answers <PHONE_NUMBER>."}}`) {
		t.Errorf("record = %s", body)
	}
}

// A reply that its client did not get stays with the error that the client got instead, whole or as far as a stream
// came. A stream ends with its first error, after which an export takes no event, and a text that a failure cut off
// ends before what could become a match. A reply that a redaction refused leaves nothing but that error.
func TestAnErrorEndsWhatAnExportKeeps(t *testing.T) {
	server, got := receiver(t, func(int) int { return 200 })
	e := New(context.Background(), testOptions())
	defer e.Close()
	const piece = `{"choices":[{"index":0,"delta":{"content":"Dial +44 20 71"}}]}`
	for name, test := range map[string]struct {
		capture func(c *Capture)
		want    string
	}{
		"an error alone": {func(c *Capture) { c.Error([]byte(`{"error":{"message":"No"}}`)) }, `{"error":{"message":"No"}}`},
		"an error in place of a response": {func(c *Capture) {
			c.Response([]byte(`{"choices":[{"index":0,"message":{"content":"Dial +44 20 7123 4567"}}]}`))
			c.Error([]byte(`{"error":{"message":"No"}}`))
		}, `{"choices":[{"index":0,"message":{"content":"Dial <PHONE_NUMBER>"}}],"error":{"message":"No"}}`},
		"events after the error": {func(c *Capture) {
			c.Event([]byte(piece))
			c.ErrorEvent([]byte(`{"error":{"message":"No"}}`))
			c.Event([]byte(piece))
			c.ErrorEvent([]byte(`{"error":{"message":"Again"}}`))
		}, `{"choices":[{"index":0,"message":{"content":"Dial "}}],"object":"chat.completion","error":{"message":"No"}}`},
		"a stream that ended": {func(c *Capture) { c.Event([]byte(piece)) }, `{"choices":[{"index":0,"message":{"content":"Dial +44 20 71"}}],"object":"chat.completion"}`},
		"a refused stream": {func(c *Capture) {
			c.Event([]byte(piece))
			c.Refused()
			c.ErrorEvent([]byte(`{"error":{"message":"No"}}`))
		}, `{"error":{"message":"No"}}`},
		"a refused response": {func(c *Capture) { c.Response([]byte(`{"a":1}`)); c.Refused() }, `null`},
		"a refused response with its error": {func(c *Capture) {
			c.Response([]byte(`{"a":1}`))
			c.Refused()
			c.Error([]byte(`{"error":{"message":"No"}}`))
		}, `{"error":{"message":"No"}}`},
	} {
		before := len(got())
		c := e.Start(testConfig(server.URL), "organization", "record", "", Trace{}).Redacted(exportRedaction(t, redaction.ReplyChat, replacePhones))
		test.capture(c)
		c.Finish("record", "success", testRecord("record"))
		await(t, func() bool { return len(got()) > before && e.Diagnostics().PendingDeliveries == 0 })
		var record map[string]json.RawMessage
		if err := json.Unmarshal(got()[before].body, &record); err != nil {
			t.Fatal(err)
		}
		if string(record["response"]) != test.want || record["events"] != nil {
			t.Errorf("%s: %s, want %s", name, record["response"], test.want)
		}
	}
	// A capture that ended, or that no destination asked for, takes no call.
	var none *Capture
	none.Refused()
	none.Error(nil)
	none.ErrorEvent(nil)
	if none.Redacted(Redaction{}) != nil {
		t.Error("a request without an export has a capture")
	}
}

// A gateway that stops ends a redaction between two of its steps.
func TestAStoppedGatewayEndsARedaction(t *testing.T) {
	stopped := errors.New("stopped")
	e := New(context.Background(), testOptions())
	defer e.Close()
	c := e.Start(testConfig("http://127.0.0.1:1"), "organization", "record", "", Trace{}).Redacted(exportRedaction(t, redaction.ReplyChat, replacePhones))
	c.Response([]byte(`{"choices":[{"index":0,"message":{"content":"+44 20 7123 4567"}}]}`))
	c.take("success")
	if err := c.redact(func() error { return stopped }); !errors.Is(err, stopped) || c.withheld {
		t.Errorf("err = %v, withheld %t", err, c.withheld)
	}
	c.Discard()
	if d := e.Diagnostics(); d.ReservedBytes != 0 {
		t.Errorf("diagnostics: %+v", d)
	}
}

// holdsAll is a text with a phone number, an email address and a card number.
const holdsAll = `"Call +44 20 7123 4567, mail ana@contoso.com or charge 4532 0151 1283 0366."`

func finds(presets ...string) *redactionconfig.Detectors {
	return &redactionconfig.Detectors{Presets: presets}
}

// Each destination gets the content with what its own redaction finds replaced, beside what the policies
// replace for all of them. The order of its settings makes no other redaction, and destinations that redact
// alike share the work.
func TestEachDestinationRedactsItsOwnRecords(t *testing.T) {
	server, got := receiver(t, func(int) int { return 200 })
	e := New(context.Background(), testOptions())
	defer e.Close()
	config := &exportconfig.Config{Destinations: []exportconfig.Destination{
		{URL: server.URL + "/bare", Content: &exportconfig.Content{}},
		{URL: server.URL + "/phones", Redaction: finds("phone_number")},
		{URL: server.URL + "/all"},
		{URL: server.URL + "/both", Redaction: finds("phone_number", "email_address")},
		{URL: server.URL + "/names", Redaction: &redactionconfig.Detectors{CustomPattern: new(`Call|Say`), Literals: []redactionconfig.LiteralGroup{{Values: []string{"CONTOSO.com"}, IgnoreCase: true}}}},
		{URL: server.URL + "/v1/traces", Format: exportconfig.FormatOTLPGenAI141, Redaction: finds("email_address", "phone_number")},
	}}
	if err := config.Validate(); err != nil {
		t.Fatal(err)
	}
	cards := redaction.Options{Patterns: []redaction.Pattern{redaction.PatternCreditCardNumber}, Parts: replacePhones.Parts}
	want := map[string]string{
		"/phones": `"Call <PHONE_NUMBER>, mail ana@contoso.com or charge <PAYMENT_CARD>."`,
		"/all":    `"Call +44 20 7123 4567, mail ana@contoso.com or charge <PAYMENT_CARD>."`,
		"/both":   `"Call <PHONE_NUMBER>, mail <EMAIL_ADDRESS> or charge <PAYMENT_CARD>."`,
		"/names":  `"<CUSTOM_PII> +44 20 7123 4567, mail ana@<CUSTOM_PII> or charge <PAYMENT_CARD>."`,
	}
	for _, streamed := range []bool{false, true} {
		before := len(got())
		c := e.Start(config, "organization", "req_trace", "", Trace{Model: "gpt-5.6-sol"}).Redacted(exportRedaction(t, redaction.ReplyChat, cards))
		c.Input(map[string]json.RawMessage{"messages": json.RawMessage(`[{"role":"user","content":` + holdsAll + `}]`)}, false)
		if streamed {
			c.Event([]byte(`{"choices":[{"index":0,"finish_reason":"stop","delta":{"role":"assistant","content":` + holdsAll + `}}]}`))
		} else {
			c.Response([]byte(`{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":` + holdsAll + `}}]}`))
		}
		c.Metadata([]byte(`{"billed_cost_usd":"0.001"}`))
		c.Finish("req_trace", "success", traceEvent())
		await(t, func() bool {
			return len(got()) == before+len(config.Destinations) && e.Diagnostics().ReservedBytes == 0
		})
		for _, sent := range got()[before:] {
			switch sent.path {
			case "/bare":
				if strings.Contains(string(sent.body), "Call") || !strings.Contains(string(sent.body), `"stogas":{"billed_cost_usd":"0.001"}`) {
					t.Errorf("a destination without content got %s", sent.body)
				}
			case "/v1/traces":
				trace := decodeTrace(t, sent.body)
				expectMessages(t, trace, "gen_ai.input.messages", `[{"role":"user","parts":[{"type":"text","content":`+want["/both"]+`}]}]`)
				expectMessages(t, trace, "gen_ai.output.messages", `[{"role":"assistant","finish_reason":"stop","parts":[{"type":"text","content":`+want["/both"]+`}]}]`)
			default:
				var record struct {
					Request struct {
						Messages []struct{ Content json.RawMessage }
					}
					Stogas json.RawMessage
				}
				if err := json.Unmarshal(sent.body, &record); err != nil {
					t.Fatal(err)
				}
				reply := `"message":{"role":"assistant","content":` + want[sent.path] + `}`
				if len(record.Request.Messages) != 1 || string(record.Request.Messages[0].Content) != want[sent.path] || !strings.Contains(string(sent.body), reply) || string(record.Stogas) != `{"billed_cost_usd":"0.001"}` {
					t.Errorf("%s got %s, want %s", sent.path, sent.body, want[sent.path])
				}
			}
		}
	}
	if d := e.Diagnostics(); d.Delivered != 12 || d.Failed != 0 || d.Dropped != 0 {
		t.Errorf("diagnostics: %+v", d)
	}
}

// A redaction that needs more work than it may take withholds the content from its destination, and costs the
// others nothing. Its text is made beside the captured one, and counts for the organization for as long.
func TestTheRedactionOfADestinationFailsAlone(t *testing.T) {
	server, got := receiver(t, func(int) int { return 200 })
	response := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"` + strings.Repeat("a", 32768) + `"}}]}`)
	options, counted := testOptions().counted()
	e := New(context.Background(), options)
	defer e.Close()
	config := &exportconfig.Config{Destinations: []exportconfig.Destination{
		{URL: server.URL + "/redacted", Redaction: &redactionconfig.Detectors{CustomPattern: new(`a.*z|a`)}}, {URL: server.URL + "/whole"},
	}}
	c := e.Start(config, "organization", "record", "", Trace{})
	c.Response(response)
	c.Finish("record", "success", testRecord("record"))
	await(t, func() bool { return e.Diagnostics().PendingDeliveries == 0 })
	if len(got()) != 2 {
		t.Fatalf("%d records arrived", len(got()))
	}
	for _, sent := range got() {
		if withheld := strings.Contains(string(sent.body), "redaction_failed"); withheld != (sent.path == "/redacted") || withheld == strings.Contains(string(sent.body), "aaaa") {
			t.Errorf("%s got %.200s", sent.path, sent.body)
		}
	}
	if d := e.Diagnostics(); d.Failed != 0 || d.Dropped != 0 || d.Delivered != 2 || d.ReservedBytes != 0 {
		t.Errorf("diagnostics: %+v", d)
	}
	counted.mu.Lock()
	defer counted.mu.Unlock()
	if most := counted.most["organization"]; most < 3*len(response) || len(counted.held) != 0 {
		t.Errorf("the organization held at most %d bytes for two copies and a redaction of %d, and %v at the end", most, len(response), counted.held)
	}
}

// interrupted is a gateway that stops after some pauses of its first work, or before it. The work can also panic then.
type interrupted struct {
	webhooktest.Gateway
	pauses int
	panics bool
	worked atomic.Bool
}

type interruptedPlace struct {
	webhookclient.Place
	*interrupted
}

var errInterrupted = errors.New("the gateway stops")

func (g *interrupted) Work(ctx context.Context, organization string, bytes int, do func(webhookclient.Place) error) error {
	switch {
	case g.worked.Swap(true):
		return g.Gateway.Work(ctx, organization, bytes, do)
	case g.pauses < 0:
		return errInterrupted
	}
	return g.Gateway.Work(ctx, organization, bytes, func(place webhookclient.Place) error { return do(interruptedPlace{place, g}) })
}

func (p interruptedPlace) Pause() error {
	if p.pauses--; p.pauses < 0 {
		if p.panics {
			panic("what a customer wrote")
		}
		return errInterrupted
	}
	return nil
}

// Every destination that gets no record counts once, at whichever step the work on the record ends or panics. Those
// that redact alike get theirs together. The next record is exported as any other.
func TestInterruptedWorkCountsEveryDestination(t *testing.T) {
	server, _ := receiver(t, nil)
	for _, panics := range []bool{false, true} {
		seen := map[uint64]bool{}
		for pauses := -1; !seen[3]; pauses++ {
			options, counted := testOptions().counted()
			options.through(&interrupted{pauses: pauses, panics: panics})
			var panicked atomic.Int32
			options.Panicked = func() { panicked.Add(1) }
			reported := reportsOf(&options)
			e := New(context.Background(), options)
			config := &exportconfig.Config{Destinations: []exportconfig.Destination{
				{URL: server.URL + "/1", Redaction: finds("phone_number")}, {URL: server.URL + "/2", Redaction: finds("email_address")}, {URL: server.URL + "/3", Redaction: finds("email_address")},
			}}
			finish := func() (d Diagnostics) {
				before := e.Diagnostics()
				c := e.Start(config, "organization", "record", "", Trace{})
				c.Event([]byte(`{"choices":[{"index":0,"delta":{"content":` + holdsAll + `}}]}`))
				c.Finish("record", "success", testRecord("record"))
				await(t, func() bool {
					d = e.Diagnostics()
					return d.PendingDeliveries == 0 && d.ReservedBytes == 0 && d.Delivered+d.Failed == before.Delivered+before.Failed+3
				})
				return d
			}
			first := finish()
			if next := finish(); next.Delivered != first.Delivered+3 {
				t.Fatalf("the next record after %d pauses: %+v, %+v", pauses, first, next)
			}
			e.Close()
			if d := e.Diagnostics(); d.Dropped != 0 || len(counted.held) != 0 {
				t.Fatalf("after %d pauses: %+v, %v", pauses, d, counted.held)
			}
			why, panicking := "gateway_stopped", int32(0)
			if panics && pauses >= 0 {
				why, panicking = "gateway_error", 1
			}
			if first.Failed == 0 {
				panicking = 0
			} else if got := reported.failures(); !slices.Equal(got, []Failure{{Organization: "organization", Reason: why, Records: int64(first.Failed)}}) {
				t.Errorf("after %d pauses: reported %+v", pauses, got)
			}
			if panicked.Load() != panicking {
				t.Errorf("after %d pauses: %d panics", pauses, panicked.Load())
			}
			seen[first.Delivered] = true
		}
		if len(seen) != 3 || !seen[0] || !seen[1] {
			t.Errorf("the work ended after %v records", seen)
		}
	}
}
