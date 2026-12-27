package utils

import (
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

// drainSSEDataReader reads payloads until EOF, failing the test on any other error.
func drainSSEDataReader(t *testing.T, r SSEDataReader) []string {
	t.Helper()
	var payloads []string
	for {
		data, err := r.ReadDataLine()
		if err == io.EOF {
			return payloads
		}
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		payloads = append(payloads, string(data))
	}
}

func TestSSEDataReader_DataLinesAndDone(t *testing.T) {
	stream := "data: {\"a\":1}\n" +
		": comment\n" +
		"\n" +
		"data: {\"b\":2}\n" +
		"data: [DONE]\n"
	payloads := drainSSEDataReader(t, newDefaultSSEDataReader(nil, strings.NewReader(stream)))
	if len(payloads) != 2 || payloads[0] != `{"a":1}` || payloads[1] != `{"b":2}` {
		t.Errorf("unexpected payloads: %#v", payloads)
	}
}

// A Responses stream ends with response.completed, which repeats every output item, so one event
// holds every image that the reply generated, in base64, and several images pass 10 MiB.
func TestSSEDataReader_ReadsAnEventWithSeveralImages(t *testing.T) {
	event := `{"type":"response.completed","response":{"output":[{"type":"image_generation_call","result":"` +
		strings.Repeat("A", 12<<20) + `"}]}}`
	payloads := drainSSEDataReader(t, newDefaultSSEDataReader(nil, strings.NewReader("data: "+event+"\n\ndata: [DONE]\n")))
	if len(payloads) != 1 || payloads[0] != event {
		t.Fatalf("read %d payloads", len(payloads))
	}
}

// [DONE] and a bare body EOF both surface as io.EOF from ReadDataLine, so the
// reader must record which one it was — that flag is the only way a provider
// loop can tell a finished stream from a dead upstream connection.
func TestSSEDataReader_SawDoneMarkerOnDone(t *testing.T) {
	reader := newDefaultSSEDataReader(nil, strings.NewReader("data: {\"a\":1}\n\ndata: [DONE]\n\n"))
	drainSSEDataReader(t, reader)
	if !reader.SawDoneMarker() {
		t.Error("expected SawDoneMarker to be true after reading [DONE]")
	}
	if !SSEStreamEndedOnMarker(reader) {
		t.Error("expected SSEStreamEndedOnMarker to be true after reading [DONE]")
	}
}

// A stream that just stops (upstream connection died on a chunk boundary) ends
// with the same io.EOF but no marker.
func TestSSEDataReader_SawDoneMarkerAbsentOnBareEOF(t *testing.T) {
	reader := newDefaultSSEDataReader(nil, strings.NewReader("data: {\"a\":1}\n\n"))
	drainSSEDataReader(t, reader)
	if reader.SawDoneMarker() {
		t.Error("expected SawDoneMarker to be false when the body ended without [DONE]")
	}
	if SSEStreamEndedOnMarker(reader) {
		t.Error("expected SSEStreamEndedOnMarker to be false when the body ended without [DONE]")
	}
}

// A reader with no bytes at all (upstream died before its first byte) must also
// report no marker.
func TestSSEDataReader_SawDoneMarkerAbsentOnEmptyStream(t *testing.T) {
	reader := newDefaultSSEDataReader(nil, strings.NewReader(""))
	drainSSEDataReader(t, reader)
	if SSEStreamEndedOnMarker(reader) {
		t.Error("expected SSEStreamEndedOnMarker to be false for an empty stream")
	}
}

// stubSSEDataReader stands in for an enterprise-injected reader that predates
// SSEStreamTerminator.
type stubSSEDataReader struct{}

func (stubSSEDataReader) ReadDataLine() ([]byte, error) { return nil, io.EOF }

// Readers that cannot report a marker must be assumed to have terminated
// normally: reporting them as truncated would fail every enterprise stream.
func TestSSEStreamEndedOnMarker_UnknownReaderDefaultsTrue(t *testing.T) {
	if !SSEStreamEndedOnMarker(stubSSEDataReader{}) {
		t.Error("expected SSEStreamEndedOnMarker to default to true for readers without SSEStreamTerminator")
	}
}

// https://github.com/maximhq/bifrost/issues/6784: an upstream that omits [DONE] and
// parks the connection can only heartbeat. Once the caller has seen a finish_reason,
// the next comment is proof nothing further is coming, so it ends the stream.
func TestSSEDataReader_ArmedReaderEndsOnComment(t *testing.T) {
	reader := newDefaultSSEDataReader(nil, strings.NewReader("data: {\"a\":1}\n\n: ping\n\n: ping\n\n"))
	if _, err := reader.ReadDataLine(); err != nil {
		t.Fatalf("unexpected error on the first data line: %v", err)
	}
	reader.EndOnCommentAfterFinish()
	if _, err := reader.ReadDataLine(); err != io.EOF {
		t.Fatalf("expected io.EOF on the heartbeat, got %v", err)
	}
	if !reader.EndedOnComment() {
		t.Error("expected EndedOnComment to be true after stopping on a heartbeat")
	}
	if reader.SawDoneMarker() {
		t.Error("expected SawDoneMarker to stay false: the stream never sent [DONE]")
	}
}

// The trailing usage chunk is sent back to back with finish_reason, before any
// heartbeat exists to stop on, so arming must not cost the caller its usage. The
// blank lines separating SSE frames must not be mistaken for comments either.
func TestSSEDataReader_ArmedReaderKeepsTrailingUsageChunk(t *testing.T) {
	stream := "data: {\"choices\":[{\"finish_reason\":\"tool_calls\"}]}\n" +
		"\n" +
		"data: {\"choices\":[],\"usage\":{\"total_tokens\":1100}}\n" +
		"\n" +
		": ping\n" +
		"\n" +
		": ping\n" +
		"\n"
	reader := newDefaultSSEDataReader(nil, strings.NewReader(stream))
	if _, err := reader.ReadDataLine(); err != nil {
		t.Fatalf("unexpected error on the finish_reason line: %v", err)
	}
	reader.EndOnCommentAfterFinish()
	usage, err := reader.ReadDataLine()
	if err != nil {
		t.Fatalf("expected the trailing usage chunk, got error %v", err)
	}
	if !strings.Contains(string(usage), "total_tokens") {
		t.Errorf("expected the usage chunk to survive arming, got %q", usage)
	}
	if _, err := reader.ReadDataLine(); err != io.EOF {
		t.Fatalf("expected io.EOF on the heartbeat after usage, got %v", err)
	}
	if !reader.EndedOnComment() {
		t.Error("expected EndedOnComment to be true after stopping on a heartbeat")
	}
}

// A compliant provider sends [DONE] before any heartbeat, so arming must leave the
// normal termination path — and its truncation reporting — exactly as it was.
func TestSSEDataReader_ArmedReaderStillEndsOnDoneMarker(t *testing.T) {
	reader := newDefaultSSEDataReader(nil, strings.NewReader("data: {\"a\":1}\n\ndata: [DONE]\n\n"))
	if _, err := reader.ReadDataLine(); err != nil {
		t.Fatalf("unexpected error on the first data line: %v", err)
	}
	reader.EndOnCommentAfterFinish()
	if _, err := reader.ReadDataLine(); err != io.EOF {
		t.Fatalf("expected io.EOF on [DONE], got %v", err)
	}
	if !reader.SawDoneMarker() {
		t.Error("expected SawDoneMarker to be true: the stream ended on [DONE]")
	}
	if reader.EndedOnComment() {
		t.Error("expected EndedOnComment to be false: the stream ended on [DONE], not a heartbeat")
	}
}

// An unarmed reader must keep skipping comments, so a provider that heartbeats
// mid-generation is unaffected.
func TestSSEDataReader_UnarmedReaderSkipsComments(t *testing.T) {
	reader := newDefaultSSEDataReader(nil, strings.NewReader("data: {\"a\":1}\n\n: ping\n\ndata: {\"b\":2}\n\n"))
	payloads := drainSSEDataReader(t, reader)
	if len(payloads) != 2 {
		t.Fatalf("expected both data lines across the heartbeat, got %v", payloads)
	}
	if reader.EndedOnComment() {
		t.Error("expected EndedOnComment to be false for a reader that was never armed")
	}
}

// A proxy injecting keepalives on a timer can land one between finish_reason and
// the trailing usage chunk. One comment must therefore never end the stream: the
// usage chunk resets the count, and the provider's [DONE] still terminates.
func TestSSEDataReader_ArmedReaderIgnoresSingleStraddlingComment(t *testing.T) {
	stream := "data: {\"choices\":[{\"finish_reason\":\"stop\"}]}\n" +
		"\n" +
		": OPENROUTER PROCESSING\n" +
		"\n" +
		"data: {\"choices\":[],\"usage\":{\"total_tokens\":1100}}\n" +
		"\n" +
		"data: [DONE]\n" +
		"\n"
	reader := newDefaultSSEDataReader(nil, strings.NewReader(stream))
	if _, err := reader.ReadDataLine(); err != nil {
		t.Fatalf("unexpected error on the finish_reason line: %v", err)
	}
	reader.EndOnCommentAfterFinish()
	usage, err := reader.ReadDataLine()
	if err != nil {
		t.Fatalf("expected the usage chunk to survive a straddling keepalive, got error %v", err)
	}
	if !strings.Contains(string(usage), "total_tokens") {
		t.Errorf("expected the usage chunk after the keepalive, got %q", usage)
	}
	if _, err := reader.ReadDataLine(); err != io.EOF {
		t.Fatalf("expected io.EOF on [DONE], got %v", err)
	}
	if !reader.SawDoneMarker() {
		t.Error("expected SawDoneMarker to be true: the stream ended on [DONE]")
	}
	if reader.EndedOnComment() {
		t.Error("expected EndedOnComment to be false: a single keepalive must not end the stream")
	}
}

// Arming a reader that cannot honour it must be a no-op, and such a reader must
// never be reported as having parked: cleanup would abandon a healthy connection.
func TestSSEEndedOnComment_UnknownReaderDefaultsFalse(t *testing.T) {
	SSEEndOnCommentAfterFinish(stubSSEDataReader{})
	if SSEEndedOnComment(stubSSEDataReader{}) {
		t.Error("expected SSEEndedOnComment to default to false for readers without SSEPostFinishTerminator")
	}
}

func TestSSEDataReader_SingleLineRawJSONFallback(t *testing.T) {
	stream := `{"error": {"code": 429, "status": "RESOURCE_EXHAUSTED"}}` + "\n"
	payloads := drainSSEDataReader(t, newDefaultSSEDataReader(nil, strings.NewReader(stream)))
	if len(payloads) != 1 || payloads[0] != `{"error": {"code": 429, "status": "RESOURCE_EXHAUSTED"}}` {
		t.Errorf("unexpected payloads: %#v", payloads)
	}
}

// Vertex aborts streams (e.g. mid-stream 429s) with a pretty-printed error
// body outside SSE framing; the reader must reassemble it into one payload.
func TestSSEDataReader_MultilineErrorReassembly(t *testing.T) {
	stream := "data: {\"candidates\":[{}]}\n" +
		"{\n" +
		"  \"error\": {\n" +
		"    \"code\": 429,\n" +
		"    \"message\": \"Resource exhausted. Please try again later.\",\n" +
		"    \"status\": \"RESOURCE_EXHAUSTED\"\n" +
		"  }\n" +
		"}\n"
	payloads := drainSSEDataReader(t, newDefaultSSEDataReader(nil, strings.NewReader(stream)))
	if len(payloads) != 2 {
		t.Fatalf("expected 2 payloads, got %d: %#v", len(payloads), payloads)
	}
	if payloads[0] != `{"candidates":[{}]}` {
		t.Errorf("unexpected data payload: %q", payloads[0])
	}
	want := "{\n  \"error\": {\n    \"code\": 429,\n    \"message\": \"Resource exhausted. Please try again later.\",\n    \"status\": \"RESOURCE_EXHAUSTED\"\n  }\n}"
	if payloads[1] != want {
		t.Errorf("unexpected reassembled payload: %q", payloads[1])
	}
}

// A data: line arriving mid-accumulation aborts reassembly and is delivered
// on the next read, so a live stream can never be swallowed.
func TestSSEDataReader_AccumulationAbortedByDataLine(t *testing.T) {
	stream := "{\n" +
		"data: {\"b\":2}\n"
	payloads := drainSSEDataReader(t, newDefaultSSEDataReader(nil, strings.NewReader(stream)))
	if len(payloads) != 2 || payloads[0] != "{" || payloads[1] != `{"b":2}` {
		t.Errorf("unexpected payloads: %#v", payloads)
	}
}

// An opening line indented with whitespace must still enter reassembly.
func TestSSEDataReader_MultilineReassemblyWithLeadingWhitespace(t *testing.T) {
	stream := "  {\n" +
		"    \"error\": {\"code\": 429}\n" +
		"  }\n"
	payloads := drainSSEDataReader(t, newDefaultSSEDataReader(nil, strings.NewReader(stream)))
	want := "  {\n    \"error\": {\"code\": 429}\n  }"
	if len(payloads) != 1 || payloads[0] != want {
		t.Errorf("unexpected payloads: %#v", payloads)
	}
}

// A stream ending mid-object returns the partial buffer as-is for the caller
// to surface (warn + skip), matching the previous per-line behavior.
func TestSSEDataReader_PartialObjectAtEOF(t *testing.T) {
	stream := "{\n" +
		"  \"error\": {\n"
	payloads := drainSSEDataReader(t, newDefaultSSEDataReader(nil, strings.NewReader(stream)))
	if len(payloads) != 1 || payloads[0] != "{\n  \"error\": {" {
		t.Errorf("unexpected payloads: %#v", payloads)
	}
}

// A body that fails can end in the middle of a line. That rest is no event, so a reader returns the
// failure and not half an event, which would read as one that the provider wrote wrong. A body that
// ends by itself needs no last line break.
func TestSSEReaders_DropWhatAFailureCutOff(t *testing.T) {
	broken := errors.New("connection reset")
	readData := func(body io.Reader) func() (string, error) {
		reader := newDefaultSSEDataReader(nil, body)
		return func() (string, error) {
			data, err := reader.ReadDataLine()
			return string(data), err
		}
	}
	readEvents := func(body io.Reader) func() (string, error) {
		reader := newDefaultSSEEventReader(body)
		return func() (string, error) {
			kind, data, err := reader.ReadEvent()
			return kind + " " + string(data), err
		}
	}
	for _, test := range []struct {
		name, body string
		read       func(io.Reader) func() (string, error)
		end        error
		want       []string
	}{
		{"half a line", "data: {\"a\":1}\n\ndata: {\"b\":", readData, broken, []string{`{"a":1}`}},
		{"whole lines", "data: {\"a\":1}\n\ndata: {\"b\":2}\n", readData, broken, []string{`{"a":1}`, `{"b":2}`}},
		{"no last line break", "data: {\"a\":1}\n\ndata: {\"b\":2}", readData, io.EOF, []string{`{"a":1}`, `{"b":2}`}},
		{"half an error in lines", "{\n  \"error\": {\n    \"code\": 429,\n", readData, broken, nil},
		{"an error in lines", "{\n  \"error\": {}\n}\n", readData, broken, []string{"{\n  \"error\": {}\n}"}},
		{"half a line of an event", "event: a\ndata: 1\n\nevent: b\ndata: {\"c\":", readEvents, broken, []string{"a 1"}},
		{"an event before its empty line", "event: a\ndata: 1\n\nevent: b\ndata: 2\n", readEvents, broken, []string{"a 1"}},
		{"no last empty line", "event: a\ndata: 1\n\nevent: b\ndata: 2", readEvents, io.EOF, []string{"a 1", "b 2"}},
	} {
		// The end comes in a read of its own, or with the last bytes.
		for _, arrives := range []func(io.Reader) io.Reader{func(body io.Reader) io.Reader { return body }, iotest.DataErrReader} {
			read := test.read(arrives(io.MultiReader(strings.NewReader(test.body), iotest.ErrReader(test.end))))
			var got []string
			event, err := read()
			for ; err == nil; event, err = read() {
				got = append(got, event)
			}
			if !slices.Equal(got, test.want) || err != test.end {
				t.Errorf("%s: read %q and %v, want %q and %v", test.name, got, err, test.want, test.end)
			}
		}
	}
}
