package providerio

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/valyala/fasthttp"
)

// ledger is a budget of limit bytes that keeps what was charged. A value counts as one byte.
type ledger struct{ bytes, values, limit int64 }

func (l *ledger) ReserveResponse(bytes, values int64) bool {
	if bytes < 0 || values < 0 || l.bytes+l.values+bytes+values > l.limit {
		return false
	}
	l.bytes, l.values = l.bytes+bytes, l.values+values
	return true
}

func (l *ledger) ReserveTemporary(int64) (func(), bool) { return func() {}, true }

const lookahead = 16 << 10

func newLedger() *ledger { return &ledger{limit: 1 << 40} }

// A call sends the body that the gateway prepared and charged, and no copy of it stays in a buffer
// that other requests use later.
func TestACallTakesThePreparedBodyItself(t *testing.T) {
	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	prepared := []byte(`{"model":"m"}`)
	utils.SetPreparedRequestBody(ctx, prepared)
	request := fasthttp.AcquireRequest()
	defer fasthttp.ReleaseRequest(request)
	request.SetBody(prepared)
	for call := range 2 { // fasthttp can make a call again over a new connection.
		if body, sent := TakeBody(ctx, request), request.Body(); &body[0] != &prepared[0] || &sent[0] != &prepared[0] {
			t.Fatalf("call %d sends a copy", call)
		}
	}
	// Without the raw body, a request gives what its own buffer holds.
	request.ReleaseBody(math.MaxInt)
	if left := request.Body(); len(left) != 0 {
		t.Fatalf("fasthttp kept %q", left)
	}
	// Core can still change a body on the way.
	request.SetBody([]byte(`{"model":"other"}`))
	if body := TakeBody(ctx, request); string(body) != `{"model":"other"}` || string(request.Body()) != string(body) {
		t.Fatalf("took %q and sends %q", body, request.Body())
	}
	if body := TakeBody(t.Context(), request); string(body) != `{"model":"other"}` {
		t.Fatalf("took %q from a call that nothing was prepared for", body)
	}
}

// A whole body stays until the request ends, and so does all that is decoded of it.
func TestAWholeReplyCostsAllItsBytesAndValues(t *testing.T) {
	body := "{\n" + strings.Repeat(`"a":[1,"b",{}],`+"\n\n", 40_000) + `"end":null}`
	budget := newLedger()
	source := &reader{source: strings.NewReader(body), limit: 1 << 30, budget: budget}
	if read, err := io.ReadAll(source); err != nil || string(read) != body {
		t.Fatalf("read %d of %d bytes: %v", len(read), len(body), err)
	}
	// The object, each member's name, list, number, text and object, and the last name and value.
	if want := int64(1 + 5*40_000 + 2); budget.values != want {
		t.Errorf("%d values, want %d", budget.values, want)
	}
	if size := int64(len(body)); budget.bytes < size || budget.bytes > size+lookahead {
		t.Errorf("%d bytes for a body of %d", budget.bytes, size)
	}
}

// A stream costs a part of its bytes for its text, the most that its last events took together, as
// many as core queues, and the values of its largest event.
func TestAStreamCostsItsLastEventsAndItsText(t *testing.T) {
	event := func(size, values int) string {
		list := strings.Repeat("1,", values)
		return `data: {"a":[` + list + `1],"b":"` + strings.Repeat("x", max(0, size-26-len(list))) + "\"}\n\n"
	}
	small := event(300, 0)
	for _, test := range []struct {
		name   string
		stream string
		// window is the most bytes that 256 events in a row take, and values the largest event's.
		window, values int64
	}{
		{"a few events", strings.Repeat(small, 10), 10 * 300, 7},
		{"many events", strings.Repeat(small, 20_000), 256 * 300, 7},
		{"a large event among small ones", strings.Repeat(small, 1000) + event(100_000, 500) + strings.Repeat(small, 1000), 100_000 + 255*300, 507},
		{"large events apart", event(100_000, 0) + strings.Repeat(small, 300) + event(100_000, 0) + strings.Repeat(small, 300), 100_000 + 255*300, 7},
		{"large events together", strings.Repeat(small, 300) + event(100_000, 0) + event(90_000, 9) + strings.Repeat(small, 300), 190_000 + 254*300, 16},
		{"names and comments", strings.Repeat(": ping\n\nevent: delta\nid: 1\ndata: {}\n\n", 5000), 128 * 37, 6},
		{"a body without events", `{"error":"` + strings.Repeat("x", 50_000) + `"}`, 50_012, 3},
	} {
		for _, crlf := range []bool{false, true} {
			stream := test.stream
			if crlf {
				stream = strings.ReplaceAll(stream, "\n", "\r\n")
			}
			budget := newLedger()
			source := &reader{source: strings.NewReader(stream), limit: 1 << 30, budget: budget, events: new(eventWindow)}
			if read, err := io.ReadAll(source); err != nil || string(read) != stream {
				t.Fatalf("%s: read %d of %d bytes: %v", test.name, len(read), len(stream), err)
			}
			want := test.window
			if crlf {
				// Each line break has one more byte. The most of them are in small events.
				want += 4 * 256
			}
			text := int64(len(stream)) / streamTextShare
			if budget.bytes < test.window || budget.bytes > want+text+2*lookahead {
				t.Errorf("%s, CRLF %t: %d bytes for a window of %d and text of %d", test.name, crlf, budget.bytes, want, text)
			}
			if budget.values != test.values {
				t.Errorf("%s, CRLF %t: %d values, want %d", test.name, crlf, budget.values, test.values)
			}
		}
	}
}

// The window follows the events however their bytes arrive.
func TestTheEventWindowIsTheSameForEverySplitOfAStream(t *testing.T) {
	var stream []byte
	var sizes []int
	for index := range 700 {
		breaks := []string{"\n", "\r\n"}[index%2]
		one := fmt.Sprintf("event: e%d%sdata: %s%s", index, breaks, strings.Repeat("y", index%97), breaks)
		if index%5 == 0 {
			one = ": comment \"" + breaks + one
		}
		stream = append(append(stream, one...), breaks...)
		sizes = append(sizes, len(one)+len(breaks))
	}
	for _, step := range []int{1, 2, 3, 7, 64, 1000, len(stream)} {
		window, ends := new(eventWindow), 0
		for part := range slices.Chunk(stream, step) {
			for len(part) > 0 {
				size, ended := window.take(part)
				part = part[size:]
				if !ended {
					continue
				}
				want := int64(0)
				for _, size := range sizes[max(0, ends-255) : ends+1] {
					want += int64(size)
				}
				if window.bytes != want {
					t.Fatalf("step %d: %d bytes after event %d, want %d", step, window.bytes, ends, want)
				}
				window.next()
				ends++
			}
		}
		if ends != len(sizes) {
			t.Fatalf("step %d: %d events, want %d", step, ends, len(sizes))
		}
	}
	// Further blank lines make no events, which would push real ones out of the window.
	window, ends := new(eventWindow), 0
	for part := []byte("data: 1\n\n\n\n\r\n\ndata: 2\n\n"); len(part) > 0; {
		size, ended := window.take(part)
		if part = part[size:]; ended {
			window.next()
			ends++
		}
	}
	if ends != 2 || window.bytes != int64(len("data: 1\n\n")+len("\n\n\r\n\ndata: 2\n\n")) {
		t.Fatalf("%d events of %d bytes", ends, window.bytes)
	}
}

// Nothing reaches the consumer that the budget has no room for, and a failed read is no charge.
func TestAReplyEndsWhereItsBudgetDoes(t *testing.T) {
	event := `data: {"a":"` + strings.Repeat("x", 1000) + "\"}\n\n"
	for _, events := range []*eventWindow{nil, new(eventWindow)} {
		budget := &ledger{limit: 100_000}
		source := &reader{source: strings.NewReader(strings.Repeat(event, 500)), limit: 1 << 30, budget: budget, events: events}
		read, err := io.ReadAll(source)
		if !errors.Is(err, ErrCapacity) || int64(len(read)) > budget.bytes || budget.bytes+budget.values > budget.limit {
			t.Errorf("read %d bytes for %d, %v", len(read), budget.bytes, err)
		}
	}
	// A stream whose events fit goes on beyond the budget that a whole body of its size would need.
	budget := &ledger{limit: 400_000}
	source := &reader{source: strings.NewReader(strings.Repeat(event, 1500)), limit: 1 << 30, budget: budget, events: new(eventWindow)}
	if read, err := io.Copy(io.Discard, source); err != nil || read != int64(1500*len(event)) {
		t.Errorf("read %d bytes for %d, %v", read, budget.bytes, err)
	}
	failed := errors.New("connection lost")
	broken := &reader{source: iotest.ErrReader(failed), limit: 1 << 30, budget: newLedger(), events: new(eventWindow)}
	if _, err := broken.Read(make([]byte, 10)); !errors.Is(err, failed) || broken.chargedBytes != 10 {
		t.Errorf("a failed read: %v, %d bytes", err, broken.chargedBytes)
	}
}

// The values that an encryption hid are charged when they are decrypted: all of a whole reply's, and
// the most that one event of a stream holds.
func TestDecryptedRepliesAreCharged(t *testing.T) {
	budget := newLedger()
	ctx := WithBudget(t.Context(), budget)
	body := `{"a":[` + strings.Repeat("1,", 999) + "1]}"
	if read, err := io.ReadAll(Admitted(ctx, strings.NewReader(body), 1<<20)); err != nil || string(read) != body {
		t.Fatalf("read %d bytes: %v", len(read), err)
	}
	if budget.values != 1003 || budget.bytes < int64(len(body)) {
		t.Fatalf("charged %d bytes and %d values", budget.bytes, budget.values)
	}
	if _, err := io.ReadAll(Admitted(ctx, strings.NewReader(body), 100)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("a reply over its limit: %v", err)
	}
	if _, err := io.ReadAll(Admitted(WithBudget(t.Context(), &ledger{limit: 1000}), strings.NewReader(body), 1<<20)); !errors.Is(err, ErrCapacity) {
		t.Fatalf("a reply over the budget: %v", err)
	}
	// Without a budget, such as in a test, a reply is only limited.
	if read, err := io.ReadAll(Admitted(t.Context(), strings.NewReader(body), 1<<20)); err != nil || string(read) != body {
		t.Fatalf("read %d bytes without a budget: %v", len(read), err)
	}

	budget = &ledger{limit: 20}
	admit := AdmitEvents(WithBudget(t.Context(), budget))
	for _, event := range []struct {
		data string
		want int64
	}{{`{"a":1}`, 3}, {`{}`, 3}, {`{"a":[1,2]}`, 5}, {`{"b":[1,2]}`, 5}} {
		if err := admit([]byte(event.data)); err != nil || budget.values != event.want {
			t.Fatalf("%s: %v, %d values, want %d", event.data, err, budget.values, event.want)
		}
	}
	if err := admit(bytes.Repeat([]byte("[1],"), 20)); !errors.Is(err, ErrCapacity) || budget.values != 5 {
		t.Fatalf("an event over the budget: %v, %d values", err, budget.values)
	}
	if err := AdmitEvents(t.Context())([]byte(`{"a":1}`)); err != nil {
		t.Fatalf("without a budget: %v", err)
	}
}
