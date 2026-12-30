package exporter

import (
	"context"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/processing/redaction"
	"github.com/tidwall/gjson"
)

// An export describes the files of a reply, as it does those of a request (inputfiles.DescribeReply). A file that
// is no base64 discards the capture, which no destination then gets.
func TestCapturedRepliesDescribeTheirFiles(t *testing.T) {
	const call = `{"type":"image_generation_call","result":"aGVsbG8="}`
	for name, test := range map[string]struct {
		capture     func(c *Capture, body []byte)
		before, end string
	}{
		"response": {(*Capture).Response, `{"output":[`, `]}`},
		"event":    {(*Capture).Event, `{"type":"response.output_item.done","output_index":0,"item":`, `}`},
	} {
		e := New(context.Background(), testOptions(16<<20))
		c := e.Start(testConfig("https://example.com/webhook"), "organization", "id", "", Trace{}).Redacted(Redaction{Format: redaction.ReplyResponses})
		test.capture(c, []byte(test.before+call+test.end))
		c.join()
		if result := gjson.GetBytes(c.response, "output.0.result"); result.Get("size").Int() != 5 || len(result.Get("sha512").Str) != 128 {
			t.Errorf("%s: captured %s", name, c.response)
		}
		test.capture(c, []byte(test.before+strings.Replace(call, "aGVsbG8=", "@@@@", 1)+test.end))
		if d := e.Diagnostics(); c.Active() || d.Failed != 1 || d.ReservedBytes != 0 {
			t.Errorf("%s: capture active %v, diagnostics %+v", name, c.Active(), d)
		}
		e.Close()
	}
}
