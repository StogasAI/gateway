package stogashttp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Every length gives whole blocks, and a reader that follows JSON or the event stream format
// gets what an unpadded reply gives.
func TestPaddingCompletesBlocksAndReadersSkipIt(t *testing.T) {
	for length := range 3 * paddingBlockBytes {
		// A JSON document of each length.
		document := []byte(`{"text":"` + strings.Repeat("a", length) + `"}`)
		sent := padded(slices.Clone(document), false)
		var got, want any
		if len(sent)%paddingBlockBytes != 0 || len(sent)-len(document) >= paddingBlockBytes || json.Unmarshal(sent, &got) != nil ||
			json.Unmarshal(document, &want) != nil || fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("JSON of %d bytes became %d", len(document), len(sent))
		}
		// An event of each length, whose padding is one comment after it.
		event := []byte("event: delta\ndata: " + strings.Repeat("a", length) + "\n\n")
		sent = padded(slices.Clone(event), true)
		comment, isPadded := bytes.CutPrefix(sent, event)
		if len(sent)%paddingBlockBytes != 0 || !isPadded || len(comment) >= paddingBlockBytes+3 {
			t.Fatalf("event of %d bytes became %d", len(event), len(sent))
		}
		if len(comment) != 0 && (comment[0] != ':' || !bytes.HasSuffix(comment, []byte("\n\n")) ||
			strings.Trim(string(comment[1:len(comment)-2]), " ") != "") {
			t.Fatalf("event of %d bytes got padding %q", len(event), comment)
		}
		if events := streamEvents(t, bytes.NewReader(sent)); !slices.Equal(events, []string{"event: delta\ndata: " + strings.Repeat("a", length)}) {
			t.Fatalf("event of %d bytes reads as %d events", len(event), len(events))
		}
	}
}

// streamEvents reads an event stream as the WHATWG rules do: a block of lines ends at an empty
// line, lines that begin with a colon are comments, and a block without a field is no event.
func streamEvents(t *testing.T, stream io.Reader) []string {
	t.Helper()
	var events, fields []string
	lines := bufio.NewScanner(stream)
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		switch line := lines.Text(); {
		case line == "":
			if len(fields) != 0 {
				events = append(events, strings.Join(fields, "\n"))
			}
			fields = nil
		case !strings.HasPrefix(line, ":"):
			fields = append(fields, line)
		}
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	return events
}

// recordedListener records the size of each write of its connections, which under TLS is the
// size of each record that an observer of the network sees.
type recordedListener struct {
	net.Listener
	mu     sync.Mutex
	writes []int
}

func (l *recordedListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &recordedConn{Conn: conn, listener: l}, nil
}

type recordedConn struct {
	net.Conn
	listener *recordedListener
}

func (c *recordedConn) Write(data []byte) (int, error) {
	c.listener.mu.Lock()
	c.listener.writes = append(c.listener.writes, len(data))
	c.listener.mu.Unlock()
	return c.Conn.Write(data)
}

// What the network shows of a padded stream does not depend on the length of any token, over
// HTTP/1.1 and HTTP/2, and an unpadded stream shows each one. The reader takes each event
// before the next is written, as a client does that reads faster than a model writes.
func TestPaddedStreamShowsNoTokenLength(t *testing.T) {
	answers := [][]string{
		{"a", "b", "c", "d", "e", "f"},
		{"a", " considerably", " longer", " and", " internationalization", "."},
	}
	for _, protocol := range []string{"HTTP/1.1", "HTTP/2"} {
		t.Run(protocol, func(t *testing.T) {
			observed := func(pads bool, tokens []string) (records []int, events []string) {
				read := make(chan struct{})
				listener := &recordedListener{}
				count := func() int {
					listener.mu.Lock()
					defer listener.mu.Unlock()
					return len(listener.writes)
				}
				var first, last int
				server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/event-stream")
					w.WriteHeader(http.StatusOK)
					if err := http.NewResponseController(w).Flush(); err != nil {
						t.Error(err)
					}
					<-read
					// The records from here to the last event are those of the events alone.
					first = count()
					writer := &responseWriter{writer: w, control: http.NewResponseController(w), idle: time.Minute, pads: pads, stream: true}
					for _, token := range tokens {
						event, _ := json.Marshal(map[string]any{"type": "content_block_delta", "delta": map[string]string{"text": token}})
						if _, err := writer.Write([]byte("data: " + string(event) + "\n\n")); err != nil {
							t.Error(err)
							return
						}
						<-read
					}
					last = count()
				}))
				listener.Listener = server.Listener
				server.Listener = listener
				server.EnableHTTP2 = protocol == "HTTP/2"
				server.StartTLS()
				defer server.Close()
				response, err := server.Client().Get(server.URL)
				if err != nil {
					t.Fatal(err)
				}
				defer response.Body.Close()
				if response.Proto[:6] != protocol[:6] {
					t.Fatalf("spoke %s", response.Proto)
				}
				// The headers arrived, and the client has nothing left to answer them with.
				time.Sleep(50 * time.Millisecond)
				read <- struct{}{}
				lines := bufio.NewReader(response.Body)
				for range tokens {
					var event string
					for {
						line, err := lines.ReadString('\n')
						if err != nil {
							t.Fatal(err)
						}
						if line == "\n" && event != "" {
							break
						}
						if !strings.HasPrefix(line, ":") && line != "\n" {
							event += line
						}
					}
					events = append(events, strings.TrimSuffix(event, "\n"))
					read <- struct{}{}
				}
				if _, err := io.Copy(io.Discard, lines); err != nil {
					t.Fatal(err)
				}
				listener.mu.Lock()
				defer listener.mu.Unlock()
				return slices.Clone(listener.writes[first:last]), events
			}
			var padded, plain [][]int
			for _, tokens := range answers {
				records, events := observed(true, tokens)
				padded = append(padded, records)
				// The padding changes no event.
				_, unpaddedEvents := observed(false, tokens)
				if !slices.Equal(events, unpaddedEvents) || len(events) != len(tokens) {
					t.Fatalf("padded events %q, unpadded %q", events, unpaddedEvents)
				}
				records, _ = observed(false, tokens)
				plain = append(plain, records)
			}
			// One record for each event, all of one size.
			if !slices.Equal(padded[0], padded[1]) || len(padded[0]) != len(answers[0]) || len(slices.Compact(slices.Clone(padded[0]))) != 1 {
				t.Fatalf("padded answers differ on the network:\n%v\n%v", padded[0], padded[1])
			}
			if slices.Equal(plain[0], plain[1]) {
				t.Fatalf("the unpadded answers do not differ, so the test observes nothing: %v", plain[0])
			}
		})
	}
}

// An interval sends what arrived in it together at its end: three events that arrive at once
// leave in one write, an interval without an event sends nothing, and a later event waits for
// the next tick. The reader then holds the bytes that padding added.
func TestStreamIntervalSendsEventsTogether(t *testing.T) {
	reader := newSSEStreamReader(nil)
	tick := make(chan time.Time)
	type result struct {
		batch string
		err   error
	}
	collected := make(chan result)
	collect := func() {
		go func() {
			batch, err := reader.collect(nil, tick)
			collected <- result{string(batch), err}
		}()
	}
	collect()
	for _, event := range []string{"data: a\n\n", "data: b\n\n", "data: c\n\n"} {
		if sent, _ := reader.send(t.Context(), []byte(event)); !sent {
			t.Fatal("the reader refused an event")
		}
	}
	select {
	case got := <-collected:
		t.Fatalf("events left before the tick: %q", got.batch)
	case <-time.After(20 * time.Millisecond):
	}
	tick <- time.Now()
	if got := <-collected; got.batch != "data: a\n\ndata: b\n\ndata: c\n\n" || got.err != nil {
		t.Fatalf("first interval gave %q, %v", got.batch, got.err)
	}
	collect()
	tick <- time.Now() // An interval without an event.
	if sent, _ := reader.send(t.Context(), []byte("data: d\n\n")); !sent {
		t.Fatal("the reader refused an event")
	}
	select {
	case got := <-collected:
		t.Fatalf("an event left before its tick: %q", got.batch)
	case <-time.After(20 * time.Millisecond):
	}
	tick <- time.Now()
	if got := <-collected; got.batch != "data: d\n\n" || got.err != nil {
		t.Fatalf("second interval gave %q, %v", got.batch, got.err)
	}
	// The end of the stream sends what is left without waiting for a tick.
	collect()
	if sent, _ := reader.send(t.Context(), []byte("data: [DONE]\n\n")); !sent {
		t.Fatal("the reader refused an event")
	}
	reader.done()
	if got := <-collected; got.batch != "data: [DONE]\n\n" || got.err != io.EOF {
		t.Fatalf("the end gave %q, %v", got.batch, got.err)
	}
	// A full batch leaves at once, in whole blocks, so no write ends inside an event unpadded.
	full := newSSEStreamReader(nil)
	go func() {
		for range 3 {
			full.send(t.Context(), bytes.Repeat([]byte{'x'}, streamBatchBytes/2))
		}
	}()
	batch, err := full.collect(nil, nil)
	if err != nil || len(batch) != streamBatchBytes {
		t.Fatalf("a full batch held %d bytes, %v", len(batch), err)
	}
}

// A stream with an interval and padding gives a client every event, in writes of whole
// blocks, and counts the padding of those writes for the request's record, with the end of
// the write that sent the first token.
func TestIntervalStreamReachesTheClientPadded(t *testing.T) {
	events := []string{"data: {\"text\":\"a\"}\n\n", "data: {\"text\":\" considerably longer\"}\n\n", "data: [DONE]\n\n"}
	reader := newSSEStreamReader(nil)
	listener := &recordedListener{}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		ctx := &requestContext{request: r, writer: w}
		ctx.padding.Response, ctx.padding.IntervalMilliseconds = true, 50
		(&Server{}).writeStream(ctx, reader)
	}))
	listener.Listener = server.Listener
	server.Listener = listener
	server.Start()
	defer server.Close()
	tokenPassed := make(chan time.Time, 1)
	go func() {
		for index, event := range events {
			if index == 1 {
				tokenPassed <- time.Now()
			}
			reader.sendEvent(t.Context(), []byte(event), index == 1)
		}
		reader.done()
	}()
	response, err := server.Client().Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	got := streamEvents(t, response.Body)
	want := []string{`data: {"text":"a"}`, `data: {"text":" considerably longer"}`, "data: [DONE]"}
	if !slices.Equal(got, want) {
		t.Fatalf("the client read %q", got)
	}
	<-reader.sent
	length := 0
	for _, event := range events {
		length += len(event)
	}
	if reader.paddedBytes <= 0 || (int64(length)+reader.paddedBytes)%paddingBlockBytes != 0 {
		t.Fatalf("%d bytes of events got %d bytes of padding", length, reader.paddedBytes)
	}
	if passed := <-tokenPassed; reader.firstTokenWrittenAt.Before(passed) {
		t.Fatalf("the first token's write ended at %v, before the gateway passed it on at %v", reader.firstTokenWrittenAt, passed)
	}
}
