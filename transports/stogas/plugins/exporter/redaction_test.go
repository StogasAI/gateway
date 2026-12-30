package exporter

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/plugins/exporter/exportconfig"
	"github.com/maximhq/bifrost/transports/stogas/plugins/redaction"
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

// Content leaves redacted in every format of a record: whole, as the events of a stream, and as a trace.
// The rest of the record and a destination without content are the same as ever.
func TestContentLeavesRedacted(t *testing.T) {
	server, got := receiver(t, func(int) int { return 200 })
	e := New(context.Background(), testOptions(1<<20))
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
		!strings.Contains(bodies["/json"], `"events":[{"choices":[{"index":0,"delta":{"role":"assistant","content":"Dial <PHONE_NUMBER>"}}]},{"choices":[{"index":0,"finish_reason":"stop","delta":{"content":"."}}]}]`) ||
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

// Content that its redaction cannot read, because that takes too much work, stays in the gateway. The record
// goes without it and says so to a destination that takes content. Without such a destination, nothing reads
// the content at all.
func TestContentThatCannotBeRedactedStaysInTheGateway(t *testing.T) {
	server, got := receiver(t, func(int) int { return 200 })
	e := New(context.Background(), testOptions(8<<20))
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

// The redaction makes its text beside the captured one. A gateway without room for both drops the export, as
// it does without room for the content.
func TestARedactionWithoutRoomDropsTheExport(t *testing.T) {
	server, got := receiver(t, func(int) int { return 200 })
	e := New(context.Background(), testOptions(600<<10))
	defer e.Close()
	response := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"` + strings.Repeat("Dial +44 20 7123 4567. ", 11<<10) + `"}}]}`)
	for _, redaction := range []Redaction{{}, exportRedaction(t, redaction.ReplyChat, replacePhones)} {
		c := e.Start(testConfig(server.URL), "organization", "record", "", Trace{}).Redacted(redaction)
		c.Response(response)
		c.Finish("record", "success", testRecord("record"))
		await(t, func() bool { d := e.Diagnostics(); return d.PendingDeliveries == 0 && d.ReservedBytes == 0 })
	}
	if d := e.Diagnostics(); d.Delivered != 1 || d.Dropped != 1 || d.Failed != 0 || len(got()) != 1 || !strings.Contains(string(got()[0].body), "7123") {
		t.Errorf("diagnostics: %+v with %d records", d, len(got()))
	}
}

// An export that waits for its record, such as a rejection, is redacted when it leaves.
func TestAHeldExportLeavesRedacted(t *testing.T) {
	server, got := receiver(t, func(int) int { return 200 })
	e := New(context.Background(), testOptions(1<<20))
	defer e.Close()
	c := e.Start(testConfig(server.URL), "organization", "record", "", Trace{}).Redacted(exportRedaction(t, redaction.ReplyChat, replacePhones))
	c.Error([]byte(`{"error":{"message":"No model answers +44 20 7123 4567."}}`))
	c.Hold().Finish("record", "rejected", testRecord("record"))
	await(t, func() bool { return e.Diagnostics().Delivered == 1 })
	if body := string(got()[0].body); !strings.Contains(body, `"response":{"error":{"message":"No model answers <PHONE_NUMBER>."}}`) {
		t.Errorf("record = %s", body)
	}
}

// A stream ends with its first error, after which an export takes no event. A reply that a redaction refused
// leaves nothing but that error.
func TestAnErrorEndsWhatAnExportKeeps(t *testing.T) {
	server, got := receiver(t, func(int) int { return 200 })
	e := New(context.Background(), testOptions(1<<20))
	defer e.Close()
	record := func(capture func(c *Capture)) string {
		t.Helper()
		before := len(got())
		c := e.Start(testConfig(server.URL), "organization", "record", "", Trace{})
		capture(c)
		c.Finish("record", "success", testRecord("record"))
		await(t, func() bool { return len(got()) > before && e.Diagnostics().PendingDeliveries == 0 })
		var record map[string]json.RawMessage
		if err := json.Unmarshal(got()[before].body, &record); err != nil {
			t.Fatal(err)
		}
		return string(record["response"]) + string(record["events"])
	}
	for name, test := range map[string]struct {
		capture func(c *Capture)
		want    string
	}{
		"an error in place of a response": {func(c *Capture) { c.Response([]byte(`{"a":1}`)); c.Error([]byte(`{"error":1}`)) }, `{"error":1}`},
		"events after the error": {func(c *Capture) {
			c.Event([]byte(`{"a":1}`))
			c.ErrorEvent([]byte(`{"error":1}`))
			c.Event([]byte(`{"b":1}`))
			c.ErrorEvent([]byte(`{"error":2}`))
		}, `[{"a":1},{"error":1}]`},
		"a refused stream":   {func(c *Capture) { c.Event([]byte(`{"a":1}`)); c.Refused(); c.ErrorEvent([]byte(`{"error":1}`)) }, `[{"error":1}]`},
		"a refused response": {func(c *Capture) { c.Response([]byte(`{"a":1}`)); c.Refused() }, `null`},
	} {
		if got := record(test.capture); got != test.want {
			t.Errorf("%s: %s, want %s", name, got, test.want)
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
	e := New(context.Background(), testOptions(1<<20))
	defer e.Close()
	c := e.Start(testConfig("http://127.0.0.1:1"), "organization", "record", "", Trace{}).Redacted(exportRedaction(t, redaction.ReplyChat, replacePhones))
	c.Event([]byte(`{"choices":[{"index":0,"delta":{"content":"+44 20 7123 4567"}}]}`))
	c.take("success")
	if err := c.redact(func() error { return stopped }); !errors.Is(err, stopped) || c.withheld {
		t.Errorf("err = %v, withheld %t", err, c.withheld)
	}
	c.Discard()
	if d := e.Diagnostics(); d.ReservedBytes != 0 {
		t.Errorf("diagnostics: %+v", d)
	}
}
