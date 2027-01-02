package stogashttp

import (
	"bufio"
	"bytes"
	"context"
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
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/confidential/channel"
)

// sentParts keeps the parts that a reply went out in, each with a flush of its own.
type sentParts struct {
	http.ResponseWriter
	parts [][]byte
}

func (w *sentParts) Write(data []byte) (int, error) {
	w.parts = append(w.parts, slices.Clone(data))
	return len(data), nil
}
func (w *sentParts) FlushError() error                { return nil }
func (w *sentParts) SetWriteDeadline(time.Time) error { return nil }

func (w *sentParts) lengths() (lengths []int) {
	for _, part := range w.parts {
		lengths = append(lengths, len(part))
	}
	return lengths
}

// sentWith returns what a reply with these writes sends, before and after its end.
func sentWith(t *testing.T, padding responsePadding, writes ...[]byte) (*sentParts, []byte) {
	t.Helper()
	sent := &sentParts{}
	writer := &responseWriter{writer: sent, control: http.NewResponseController(sent), idle: time.Minute, padding: padding, block: responseBlockBytes}
	for _, data := range writes {
		original := slices.Clone(data)
		if n, err := writer.Write(data); n != len(data) || err != nil {
			t.Fatalf("wrote %d of %d bytes: %v", n, len(data), err)
		}
		if !bytes.Equal(data, original) {
			t.Fatal("a write changed its data")
		}
	}
	return sent, slices.Concat(sent.parts...)
}

// Every length is completed, and a reader that follows JSON or the event stream format gets what
// an unpadded reply gives.
func TestPaddingCompletesSizesAndReadersSkipIt(t *testing.T) {
	lengths := []int{8_170, 20_000, 65_490, 65_500, 65_515, 70_000, 300_000, 5_000_000}
	for length := range 3 * responseBlockBytes {
		lengths = append(lengths, length)
	}
	for _, length := range lengths {
		// A JSON document of each length.
		text := strings.Repeat("a", length)
		document := []byte(`{"text":"` + text + `"}`)
		_, sent := sentWith(t, padJSON, document)
		var got map[string]string
		if len(sent) != stogas.PaddedSize(len(document), 512) || json.Unmarshal(sent, &got) != nil || got["text"] != text {
			t.Fatalf("JSON of %d bytes became %d", len(document), len(sent))
		}
		// An event of each length, whose padding is one comment before it. No comment is shorter than
		// three bytes.
		event := []byte("event: delta\ndata: " + text + "\n\n")
		_, sent = sentWith(t, padEvents, event)
		want := stogas.PaddedSize(len(event), 512)
		if missing := want - len(event); missing == 1 || missing == 2 {
			want = stogas.PaddedSize(want+1, 512)
		}
		comment, isPadded := bytes.CutSuffix(sent, event)
		if len(sent) != want || !isPadded {
			t.Fatalf("event of %d bytes became %d, want %d", len(event), len(sent), want)
		}
		if len(comment) != 0 && (!bytes.HasSuffix(comment, []byte("\n\n")) || bytes.Count(comment, []byte("\n\n")) != 1) {
			t.Fatalf("event of %d bytes got padding of %d bytes with another end", len(event), len(comment))
		}
		for line := range bytes.Lines(bytes.TrimSuffix(comment, []byte("\n"))) {
			if line[0] != ':' || len(bytes.Trim(line[1:], " \n")) != 0 || len(line) > commentLineBytes {
				t.Fatalf("event of %d bytes got a line of %d bytes", len(event), len(line))
			}
		}
		if events := streamEvents(t, bytes.NewReader(sent)); !slices.Equal(events, []string{"event: delta\ndata: " + text}) {
			t.Fatalf("event of %d bytes reads as %d events", len(event), len(events))
		}
	}
	// Nothing needs no padding, and a reply that is not padded leaves as it is.
	for _, padding := range []responsePadding{noPadding, padJSON, padEvents} {
		if _, sent := sentWith(t, padding, nil); len(sent) != 0 {
			t.Fatalf("nothing became %d bytes", len(sent))
		}
	}
	if _, sent := sentWith(t, noPadding, []byte("a catalog")); string(sent) != "a catalog" {
		t.Fatalf("sent %q", sent)
	}
}

// The parts of a write show only its padded size, wherever its data ends within them.
func TestThePartsOfAReplyShowOnlyItsPaddedSize(t *testing.T) {
	step := 128 << 10
	for _, padding := range []responsePadding{padJSON, padEvents} {
		parts := func(length int) []int {
			sent, _ := sentWith(t, padding, bytes.Repeat([]byte{'a'}, length))
			return sent.lengths()
		}
		smallest := parts(32*step + 1)
		total := 0
		for index, length := range smallest {
			if total += length; length != responsePartBytes && index != len(smallest)-1 {
				t.Fatalf("part %d has %d bytes", index, length)
			}
		}
		if total != 33*step {
			t.Fatalf("sent %d bytes", total)
		}
		for _, length := range []int{32*step + 40_000, 33*step - 3, 33 * step} {
			if got := parts(length); !slices.Equal(got, smallest) {
				t.Fatalf("%d bytes went out as %v", length, got)
			}
		}
	}
}

// The end of a long stream completes the size of all its events, so it does not show how many it
// had, and nothing follows the last one. An encrypted session does the same in its own records.
func TestTheEndOfAStreamCompletesItsSize(t *testing.T) {
	total := func(padding responsePadding, events int) int {
		sent := &sentParts{}
		writer := &responseWriter{writer: sent, control: http.NewResponseController(sent), idle: time.Minute, padding: padding, block: responseBlockBytes}
		event := []byte("data: a\n\n")
		for range events - 1 {
			if _, err := writer.Write(event); err != nil {
				t.Fatal(err)
			}
		}
		if err := writer.finish(event); err != nil {
			t.Fatal(err)
		}
		stream := slices.Concat(sent.parts...)
		if !bytes.HasSuffix(stream, event) {
			t.Fatal("something follows the last event")
		}
		// The end of the source finds nothing left to complete.
		if err := writer.finish(nil); err != nil || len(slices.Concat(sent.parts...)) != len(stream) {
			t.Fatalf("the end was completed twice, %v", err)
		}
		if got := streamEvents(t, bytes.NewReader(stream)); len(got) != events {
			t.Fatalf("%d events became %d", events, len(got))
		}
		return len(stream)
	}
	for events, blocks := range map[int]int{1: 1, 32: 32, 33: 34, 1_025: 1_056, 1_056: 1_056, 1_057: 1_088} {
		if got := total(padEvents, events); got != blocks*responseBlockBytes {
			t.Errorf("%d events took %d bytes, want %d blocks", events, got, blocks)
		}
	}
	if got := total(noPadding, 33); got != 33*len("data: a\n\n") {
		t.Errorf("an unpadded stream took %d bytes", got)
	}
}

// streamEvents reads an event stream as the WHATWG rules do: a block of lines ends at an empty
// line, lines that begin with a colon are comments, and a block without a field is no event.
func streamEvents(t *testing.T, stream io.Reader) []string {
	t.Helper()
	var events, fields []string
	lines := bufio.NewScanner(stream)
	lines.Buffer(nil, 8<<20)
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
			observed := func(padding responsePadding, tokens []string) (records []int, events []string) {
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
					writer := &responseWriter{writer: w, control: http.NewResponseController(w), idle: time.Minute, padding: padding, block: responseBlockBytes}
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
				records, events := observed(padEvents, tokens)
				padded = append(padded, records)
				// The padding changes no event.
				_, unpaddedEvents := observed(noPadding, tokens)
				if !slices.Equal(events, unpaddedEvents) || len(events) != len(tokens) {
					t.Fatalf("padded events %q, unpadded %q", events, unpaddedEvents)
				}
				records, _ = observed(noPadding, tokens)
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

// A tick sends what arrived before it together: three events that arrive at once leave in one write,
// a tick without an event passes too, and the last event waits for its tick like any other.
func TestPacedStreamCollectsEventsUntilItsTick(t *testing.T) {
	reader := newSSEStreamReader(nil, 0)
	tick := make(chan time.Time)
	type result struct {
		batch       string
		last, ended bool
	}
	collected := make(chan result)
	collect := func() {
		go func() {
			batch, last, ended := reader.collect(nil, streamBatchBytes, tick)
			collected <- result{string(batch), last, ended}
		}()
	}
	waits := func() {
		t.Helper()
		select {
		case got := <-collected:
			t.Fatalf("events left before their tick: %+v", got)
		case <-time.After(20 * time.Millisecond):
		}
		tick <- time.Now()
	}
	for _, want := range []result{
		{batch: "data: a\n\ndata: b\n\ndata: c\n\n"},
		{},
		{batch: "data: d\n\n"},
		{batch: "data: e\n\ndata: [DONE]\n\n", last: true},
	} {
		collect()
		events := strings.SplitAfter(want.batch, "\n\n")
		for _, event := range events[:len(events)-1] {
			if sent, _ := reader.sendEvent(t.Context(), sseStreamEvent{data: []byte(event), last: event == "data: [DONE]\n\n"}); !sent {
				t.Fatal("the reader refused an event")
			}
		}
		waits()
		if got := <-collected; got != want {
			t.Fatalf("a tick gave %+v, want %+v", got, want)
		}
	}
	collect()
	reader.done()
	if got := <-collected; got != (result{ended: true}) {
		t.Fatalf("the end gave %+v", got)
	}
	// A client that leaves ends the wait of the last event.
	left := newSSEStreamReader(nil, 0)
	left.sendDone(t.Context())
	ended := make(chan bool)
	go func() {
		_, last, _ := left.collect(nil, streamBatchBytes, tick)
		ended <- last
	}()
	close(left.closeCh)
	<-ended
	// A full batch leaves at once.
	full := newSSEStreamReader(nil, 0)
	go func() {
		for range 3 {
			full.send(t.Context(), bytes.Repeat([]byte{'x'}, streamBatchBytes/2))
		}
	}()
	if batch, last, ended := full.collect(nil, streamBatchBytes, nil); last || ended || len(batch) != streamBatchBytes {
		t.Fatalf("a full batch held %d bytes, %t, %t", len(batch), last, ended)
	}
}

// An observer of the network sees a paced stream write the same number of bytes at every tick,
// whether tokens arrive evenly, in bursts, or not at all for a while, in each connection mode. In an
// interval with more than a block, it sees another whole block.
func TestPacedStreamsLookAlikeOnTheNetwork(t *testing.T) {
	const interval = 50 * time.Millisecond
	event := func(size int) []byte {
		return []byte("data: " + strings.Repeat("x", size-len("data: \n\n")) + "\n\n")
	}
	streams := map[string]func(reader *sseStreamReader){
		"even": func(reader *sseStreamReader) {
			for range 20 {
				reader.send(t.Context(), event(250))
				time.Sleep(interval / 5)
			}
		},
		"bursts and a silence": func(reader *sseStreamReader) {
			for range 6 {
				reader.send(t.Context(), event(300))
			}
			time.Sleep(3 * interval)
			reader.send(t.Context(), event(20))
			time.Sleep(interval)
		},
		"nothing until its end": func(*sseStreamReader) { time.Sleep(4 * interval) },
	}
	for _, encrypted := range []bool{false, true} {
		for name, tokens := range streams {
			t.Run(fmt.Sprintf("%s, encrypted %t", name, encrypted), func(t *testing.T) {
				reader := newSSEStreamReader(nil, interval)
				sent := &sentParts{ResponseWriter: httptest.NewRecorder()}
				ctx := &requestContext{request: httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil), writer: sent}
				if encrypted {
					ctx.encrypted = &channel.ServerRequest{}
				}
				go func() {
					tokens(reader)
					reader.sendDone(t.Context())
					reader.done()
				}()
				(&Server{}).writeStream(ctx, reader)
				if len(sent.parts) < 4 {
					t.Fatalf("the stream had %d writes", len(sent.parts))
				}
				if sizes := slices.Compact(sent.lengths()); !slices.Equal(sizes, []int{pacedBlock(interval)}) {
					t.Fatalf("the writes have sizes of %v, and not all %d", sent.lengths(), pacedBlock(interval))
				}
			})
		}
	}
	reader := newSSEStreamReader(nil, interval)
	sent := &sentParts{ResponseWriter: httptest.NewRecorder()}
	ctx := &requestContext{request: httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil), writer: sent}
	go func() {
		reader.send(t.Context(), event(pacedBlock(interval)+1))
		reader.sendDone(t.Context())
		reader.done()
	}()
	(&Server{}).writeStream(ctx, reader)
	if total := len(bytes.Join(sent.parts, nil)); total != 2*pacedBlock(interval) {
		t.Fatalf("a block and a byte took %d bytes in %v", total, sent.lengths())
	}
	for milliseconds, want := range map[int]int{50: 2_048, 75: 3_072, 100: 4_096, 125: 5_120, 333: 13_824, 2_000: 81_920} {
		if got := pacedBlock(time.Duration(milliseconds) * time.Millisecond); got != want {
			t.Errorf("an interval of %d ms has blocks of %d bytes, want %d", milliseconds, got, want)
		}
	}
}

// Paced or not, a client gets every event in a stream of a padded size that ends
// with its last event, because clients take a stream to end there and some refuse what follows.
func TestStreamsReachTheClientPaddedAndEndWithTheirLastEvent(t *testing.T) {
	for name, end := range map[string]struct {
		send func(*sseStreamReader, context.Context)
		want string
	}{
		"done": {func(reader *sseStreamReader, ctx context.Context) { reader.sendDone(ctx) }, "data: [DONE]"},
		"terminal event": {func(reader *sseStreamReader, ctx context.Context) {
			reader.sendEvent(ctx, sseStreamEvent{data: []byte("event: message_stop\ndata: {}\n\n"), last: true})
		}, "event: message_stop\ndata: {}"},
		"error": {func(reader *sseStreamReader, ctx context.Context) {
			reader.sendError(ctx, []byte("event: error\ndata: {}\n\n"), nil)
		}, "event: error\ndata: {}"},
	} {
		for _, interval := range []int{0, 20} {
			t.Run(fmt.Sprintf("%s, interval of %d ms", name, interval), func(t *testing.T) {
				reader := newSSEStreamReader(nil, time.Duration(interval)*time.Millisecond)
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/event-stream")
					(&Server{}).writeStream(&requestContext{request: r, writer: w}, reader)
				}))
				defer server.Close()
				// So many events that the end completes the size of the whole stream too.
				var want []string
				for index := range 40 {
					want = append(want, fmt.Sprintf("data: %d", index))
				}
				go func() {
					for _, event := range want {
						reader.send(t.Context(), []byte(event+"\n\n"))
					}
					end.send(reader, t.Context())
					reader.done()
				}()
				response, err := server.Client().Get(server.URL)
				if err != nil {
					t.Fatal(err)
				}
				defer response.Body.Close()
				stream, err := io.ReadAll(response.Body)
				if err != nil {
					t.Fatal(err)
				}
				if got := streamEvents(t, bytes.NewReader(stream)); !slices.Equal(got, append(want, end.want)) {
					t.Fatalf("the client read %q", got)
				}
				if !bytes.HasSuffix(stream, []byte("\n\n"+end.want+"\n\n")) {
					t.Fatalf("the stream ends with %q", stream[len(stream)-100:])
				}
				block := responseBlockBytes
				if interval != 0 {
					block = pacedBlock(time.Duration(interval) * time.Millisecond)
				}
				if len(stream)%block != 0 {
					t.Fatalf("the stream took %d bytes", len(stream))
				}
			})
		}
	}
}

// A request without padding gets the same events and documents, and only those. Where it asks for a
// steady pace, all writes keep one size, and an encrypted session pads its own records.
func TestARequestMayGoWithoutPadding(t *testing.T) {
	const event, end = "data: {\"a\":1}\n\n", "data: [DONE]\n\n"
	stream := func(ctx *requestContext, interval time.Duration) *sentParts {
		reader, sent := newSSEStreamReader(nil, interval), &sentParts{ResponseWriter: httptest.NewRecorder()}
		ctx.request, ctx.writer = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil), sent
		go func() {
			reader.send(t.Context(), []byte(event))
			reader.send(t.Context(), []byte(event))
			reader.sendDone(t.Context())
			reader.done()
		}()
		(&Server{}).writeStream(ctx, reader)
		return sent
	}
	want := []string{strings.TrimSpace(event), strings.TrimSpace(event), strings.TrimSpace(end)}
	if sent := slices.Concat(stream(&requestContext{unpadded: true}, 0).parts...); string(sent) != event+event+end {
		t.Errorf("a stream without padding is %q", sent)
	}
	if sent := slices.Concat(stream(&requestContext{}, 0).parts...); len(sent)%responseBlockBytes != 0 || !slices.Equal(streamEvents(t, bytes.NewReader(sent)), want) {
		t.Errorf("a padded stream is %q", sent)
	}
	if sent := slices.Concat(stream(&requestContext{encrypted: &channel.ServerRequest{}}, 0).parts...); string(sent) != event+event+end {
		t.Errorf("a stream in a session is %q", sent)
	}
	sent := stream(&requestContext{unpadded: true}, 50*time.Millisecond)
	if sizes := slices.Compact(sent.lengths()); !slices.Equal(sizes, []int{pacedBlock(50 * time.Millisecond)}) || !slices.Equal(streamEvents(t, bytes.NewReader(slices.Concat(sent.parts...))), want) {
		t.Errorf("a paced stream without padding has writes of %v", sent.lengths())
	}
	for _, unpadded := range []bool{false, true} {
		recorder := httptest.NewRecorder()
		(&Server{}).writeResponse(&requestContext{writer: &testResponseWriter{recorder}, unpadded: unpadded}, http.StatusOK, []byte(`{"id":"1"}`))
		if body := recorder.Body.String(); strings.TrimRight(body, " ") != `{"id":"1"}` || (len(body) == responseBlockBytes) == unpadded {
			t.Errorf("a reply without padding, %t, has %d bytes", unpadded, len(body))
		}
	}
}

// A paced stream says when its first token, its first answer and its end go out: at the next tick while they wait for
// it, and then when their write ended. What fills a batch leaves before its tick, and a closed stream sends no more.
func TestPacedStreamSaysWhenItsPartsGoOut(t *testing.T) {
	const ms, interval = time.Millisecond, 200 * time.Millisecond
	synctest.Test(t, func(t *testing.T) {
		reader := newSSEStreamReader(nil, interval)
		start := time.Now()
		says := func(moment string, token, answer, end time.Duration) {
			t.Helper()
			// It accepts the token after 130 ms, the answer after 250 and the end after 310.
			tokenSent, answerSent, endSent := reader.paced(start.Add(130*ms), start.Add(250*ms), start.Add(310*ms))
			if got, want := [...]time.Duration{tokenSent.Sub(start), answerSent.Sub(start), endSent.Sub(start)}, [...]time.Duration{token, answer, end}; got != want {
				t.Errorf("%s the token, the answer and the end go out after %v, want %v", moment, got, want)
			}
		}
		written := make(chan struct{})
		go func() {
			defer close(written)
			request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)
			(&Server{}).writeStream(&requestContext{request: request, writer: &testResponseWriter{httptest.NewRecorder()}}, reader)
		}()
		if token, answer, end := reader.paced(time.Time{}, time.Time{}, time.Time{}); !token.IsZero() || !answer.IsZero() || !end.IsZero() {
			t.Fatalf("a stream without output sends it at %v, %v and %v", token, answer, end)
		}
		time.Sleep(130 * ms)
		reader.sendEvent(t.Context(), sseStreamEvent{data: []byte("data: thinking\n\n"), begins: [2]bool{true, false}})
		says("before their ticks", interval, 2*interval, 2*interval)
		time.Sleep(120 * ms)
		reader.sendEvent(t.Context(), sseStreamEvent{data: bytes.Repeat([]byte{'x'}, streamBatchBytes), begins: [2]bool{false, true}})
		synctest.Wait()
		says("after an answer that fills a batch", interval, 250*ms, 2*interval)
		time.Sleep(60 * ms)
		reader.sendDone(t.Context())
		// The writer holds the reader until the last event's tick, and a bubble's time stands still while done waits for that.
		time.Sleep(interval)
		says("after the last write", interval, 250*ms, 2*interval)
		reader.done()
		<-written
		says("after the stream closed", interval, 250*ms, 2*interval)

		// A client that leaves gets nothing more, so the next tick says nothing about it.
		reader, start = newSSEStreamReader(nil, interval), time.Now()
		_ = reader.Close()
		says("once the client has left", 130*ms, 250*ms, 310*ms)
	})
}
