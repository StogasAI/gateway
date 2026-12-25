package channel

import (
	"bytes"
	"errors"
	"io"
	"testing"

	ref "github.com/StogasAI/stogas/go/reference"
	"github.com/maximhq/bifrost/transports/stogas/confidential/channel/channeltest"
	"github.com/maximhq/bifrost/transports/stogas/ingress"
)

func requestWire(client *channeltest.Client, number uint64, body []byte) []byte {
	return client.Wire(number, []byte(`{"method":"POST","path":"/v1/chat/completions"}`), body, MaxRecordPlaintext)
}

type fragmentReader struct {
	data []byte
	size int
}

func (r *fragmentReader) Read(output []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(output, r.data[:min(len(r.data), r.size)])
	r.data = r.data[n:]
	return n, nil
}

func TestStreamOwnershipFragmentationAndCompletion(t *testing.T) {
	store, retained := storeFixture(t, &setupReporter{})
	client := openStoredSession(t, store)
	body := bytes.Repeat([]byte("payload"), MaxRecordPlaintext/4)
	for index, fragment := range []int{1, 3, 4096, MaxRecordBytes * 2} {
		wire := requestWire(client, uint64(index), body)
		incoming, metadata, err := Accept(t.Context(), store, ingress.Client{}, &fragmentReader{data: wire, size: fragment})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(metadata, []byte("/v1/chat/completions")) {
			t.Fatal("lost authenticated metadata")
		}
		if store.Diagnostics().Active != 1 {
			t.Fatal("request does not own its session")
		}
		decoded, err := io.ReadAll(incoming)
		if err != nil || !bytes.Equal(decoded, body) {
			t.Fatalf("body fragmentation %d: %v", fragment, err)
		}
		var response bytes.Buffer
		outgoing := NewOutgoing(incoming.State, &response)
		if err := outgoing.Keepalive(); err != nil {
			t.Fatal(err)
		}
		if err := outgoing.Metadata([]byte(`{"status":200}`)); err != nil {
			t.Fatal(err)
		}
		if _, err := outgoing.Write(body); err != nil {
			t.Fatal(err)
		}
		if err := outgoing.Finish(); err != nil {
			t.Fatal(err)
		}
		decoder := client.Reply(uint64(index))
		var actual []byte
		for response.Len() > 0 {
			kind, content, err := decoder.Read(&response)
			if err != nil {
				t.Fatal(err)
			}
			if Kind(kind) == Data {
				actual = append(actual, content...)
			}
		}
		if !bytes.Equal(actual, body) || !decoder.Finished {
			t.Fatal("response is incomplete")
		}
		if err := outgoing.Finish(); !errors.Is(err, ErrClosed) {
			t.Fatal("reused completed writer")
		}
		incoming.Close()
		incoming.Close()
		if store.Diagnostics().Active != 0 || retained.Load() != 1 {
			t.Fatal("stream cleanup damaged session ownership")
		}
	}
}

func TestStreamRejectsTruncationTrailingDataAndRepeatedStarts(t *testing.T) {
	store, _ := storeFixture(t, &setupReporter{})
	client := openStoredSession(t, store)
	// Test transport framing boundaries; the core exhaustively tests all byte truncations.
	original := requestWire(client, 0, []byte("body"))
	ends := []int{0, 1, RequestPrefixBytes - 1, RequestPrefixBytes}
	for start := RequestPrefixBytes; start < len(original); {
		length, _ := RecordSize(original[start : start+4])
		ends = append(ends, start+1, start+3, start+4, start+length-17, start+length-1)
		if start == RequestPrefixBytes {
			ends = append(ends, start+5, start+6, start+6+ref.MLKEM1024.HeaderBytes()-1)
		}
		start += length
		if start < len(original) {
			ends = append(ends, start)
		}
	}
	for number, end := range ends {
		wire := requestWire(client, uint64(number), []byte("body"))
		incoming, _, err := Accept(t.Context(), store, ingress.Client{}, bytes.NewReader(wire[:end]))
		if err == nil {
			_, err = io.ReadAll(incoming)
			incoming.Close()
		}
		if err == nil {
			t.Fatalf("accepted truncation at %d", end)
		}
	}
	for index, mutation := range []func([]byte) []byte{
		func(wire []byte) []byte { return append(wire, 0) },
		func(wire []byte) []byte { wire[len(wire)-1] ^= 1; return wire },
	} {
		wire := mutation(requestWire(client, uint64(len(ends)+index), []byte("body")))
		incoming, _, err := Accept(t.Context(), store, ingress.Client{}, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadAll(incoming); err == nil {
			t.Fatal("accepted malformed completion")
		}
		incoming.Close()
	}
	wire := requestWire(client, uint64(len(ends)+2), nil)
	incoming, _, err := Accept(t.Context(), store, ingress.Client{}, bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	defer incoming.Close()
	if duplicate, _, err := Accept(t.Context(), store, ingress.Client{}, bytes.NewReader(wire)); !errors.Is(err, ErrReplay) || duplicate != nil {
		t.Fatalf("duplicate start created another response owner: %v", err)
	}
	store.Remove(client.ID)
	if _, err := io.ReadAll(incoming); err != nil {
		t.Fatal("removal interrupted an admitted request", err)
	}
	if store.Diagnostics().Retained != 1 {
		t.Fatal("removal released active state")
	}
	incoming.Close()
	if store.Diagnostics().Retained != 0 {
		t.Fatal("finished request retained retired state")
	}
}

type shortWriter struct{ calls int }

func (w *shortWriter) Write(data []byte) (int, error) { w.calls++; return len(data) - 1, nil }

func TestOutgoingDoesNotResumeAfterPartialWrite(t *testing.T) {
	store, _ := storeFixture(t, &setupReporter{})
	client := openStoredSession(t, store)
	incoming, _, err := Accept(t.Context(), store, ingress.Client{}, bytes.NewReader(requestWire(client, 0, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer incoming.Close()
	writer := &shortWriter{}
	outgoing := NewOutgoing(incoming.State, writer)
	if err := outgoing.Metadata([]byte(`{"status":200}`)); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal(err)
	}
	if _, err := outgoing.Write([]byte("body")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal(err)
	}
	if err := outgoing.Finish(); !errors.Is(err, io.ErrShortWrite) || writer.calls != 1 {
		t.Fatal("resumed failed writer")
	}
}
