package channel

import (
	"context"
	"errors"
	"io"

	"github.com/maximhq/bifrost/transports/stogas/ingress"
)

// Incoming owns one request's record states and one bounded receive buffer.
// The HTTP adapter reserves its memory before Accept and calls Close only after
// both the body reader and response producer have finished.
type Incoming struct {
	State *ServerRequest
	ID    [32]byte
	input io.Reader
	size  [4]byte
	// buffer holds one record, so it grows to the largest that the request sends. A whole record's
	// 64 KiB would cost a small request more than everything else that this package does for it.
	buffer   []byte
	content  []byte
	terminal error
}

// Accept reads and authenticates only the dispatch prefix and first credential
// record. Metadata borrows the receive buffer until the first Read or Close.
// A rejected start never creates a response cipher, including duplicate starts.
func Accept(ctx context.Context, store *Store, client ingress.Client, input io.Reader) (*Incoming, []byte, error) {
	var prefix [RequestPrefixBytes]byte
	if _, err := io.ReadFull(input, prefix[:]); err != nil {
		return nil, nil, err
	}
	id, number, err := ParseRequestPrefix(prefix[:])
	if err != nil {
		return nil, nil, err
	}
	r := &Incoming{ID: id, input: input}
	encoded, err := r.record()
	if err != nil {
		return nil, nil, err
	}
	state, metadata, err := store.AcceptStart(ctx, client, id, number, encoded)
	if err != nil {
		clear(r.buffer)
		return nil, nil, err
	}
	r.State = state
	return r, metadata, nil
}

// Read returns only authenticated body bytes. EOF is successful only after an
// authenticated Finished record AND outer EOF. The application must read through
// EOF before dispatching provider work; early authorization rejection may stop.
func (r *Incoming) Read(output []byte) (int, error) {
	if len(output) == 0 {
		return 0, nil
	}
	if r.terminal != nil {
		return 0, r.terminal
	}
	for len(r.content) == 0 {
		if err := r.next(); err != nil {
			return 0, r.fail(err)
		}
	}
	n := copy(output, r.content)
	clear(r.content[:n])
	r.content = r.content[n:]
	return n, nil
}

// next reads one record, which has no content when it only holds padding. It returns io.EOF once the
// request is complete.
func (r *Incoming) next() error {
	clear(r.buffer)
	encoded, err := r.record()
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return ErrTruncated
	}
	if err != nil {
		return err
	}
	kind, content, err := r.State.Open(encoded)
	if err != nil {
		return err
	}
	switch kind {
	case Data:
		r.content = content
		return nil
	case Padding:
		return nil
	case Finished:
		if err := r.State.Complete(); err != nil {
			return err
		}
		var extra [1]byte
		if count, err := io.ReadFull(r.input, extra[:]); count == 0 {
			return err
		}
	}
	return ErrRecord
}

// record reads one record over the last one, which the caller cleared.
func (r *Incoming) record() ([]byte, error) {
	if _, err := io.ReadFull(r.input, r.size[:]); err != nil {
		return nil, err
	}
	size, err := RecordSize(r.size[:])
	if err != nil {
		return nil, err
	}
	if size > cap(r.buffer) {
		r.buffer = make([]byte, size)
	}
	r.buffer = r.buffer[:size]
	if _, err := io.ReadFull(r.input, r.buffer[copy(r.buffer, r.size[:]):]); err != nil {
		return nil, err
	}
	return r.buffer, nil
}

func (r *Incoming) fail(err error) error {
	r.terminal = err
	clear(r.buffer)
	r.buffer, r.content = nil, nil
	return err
}

func (r *Incoming) Close() {
	r.fail(ErrClosed)
	r.State.Close()
}

// Consumed reports authenticated completion followed by outer EOF.
func (r *Incoming) Consumed() bool { return errors.Is(r.terminal, io.EOF) }

// Outgoing has one response owner. It writes bounded binary records directly to
// the outer response; no base64, entire-response buffer or response replay cache.
type Outgoing struct {
	state  *ServerRequest
	output io.Writer
	err    error
}

func NewOutgoing(state *ServerRequest, output io.Writer) *Outgoing {
	return &Outgoing{state: state, output: output}
}

func (w *Outgoing) Metadata(encoded []byte) error { return w.record(Metadata, encoded) }
func (w *Outgoing) Keepalive() error              { return w.record(Padding, nil) }
func (w *Outgoing) Finish() error                 { return w.record(Finished, nil) }

func (w *Outgoing) Write(data []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	written := 0
	for len(data) != 0 {
		size := min(len(data), MaxRecordPlaintext)
		if err := w.record(Data, data[:size]); err != nil {
			return written, err
		}
		written += size
		data = data[size:]
	}
	return written, nil
}

func (w *Outgoing) record(kind Kind, plaintext []byte) error {
	if w.err != nil {
		return w.err
	}
	encoded, err := w.state.Seal(kind, plaintext)
	if err == nil {
		var n int
		n, err = w.output.Write(encoded)
		if err == nil && n != len(encoded) {
			err = io.ErrShortWrite
		}
	}
	clear(encoded)
	w.err = err
	return err
}
