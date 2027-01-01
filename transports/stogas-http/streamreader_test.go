package stogashttp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

func TestSSEStreamReaderCloseEndsDelivery(t *testing.T) {
	reader := newSSEStreamReader(nil, 0)
	delivered := make(chan error, 1)
	go func() {
		delivered <- reader.writeTo(plainEvents{io.Discard})
	}()

	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-delivered:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("reader close did not end the delivery")
	}
}

func TestSSEStreamReaderAccountsOnlyUndeliveredBytes(t *testing.T) {
	admission := &requestMemoryAdmission{}
	delivery := admission.newLease(downstreamDeliveryMemory)
	reader := newSSEStreamReader(delivery, 0)
	event := []byte("data: hello\n\n")

	sent, capacityExceeded := reader.sendEvent(t.Context(), sseStreamEvent{data: event, last: true})
	if !sent || capacityExceeded {
		t.Fatalf("send = (%t, %t), want (true, false)", sent, capacityExceeded)
	}
	if got, want := admission.reserved.Load(), int64(len(event)); got != want {
		t.Fatalf("queued reservation = %d, want %d", got, want)
	}

	reader.done()
	if body := readResponseBodyStream(t, reader); body != "data: hello\n\n" {
		t.Fatalf("delivered %q", body)
	}
	if got := admission.reserved.Load(); got != 0 {
		t.Fatalf("delivery left %d bytes reserved", got)
	}
	if !bytes.Equal(event, make([]byte, len(event))) {
		t.Fatal("delivery retained plaintext")
	}
}

func TestSSEStreamReaderCloseReleasesQueuedBytes(t *testing.T) {
	admission := &requestMemoryAdmission{}
	delivery := admission.newLease(downstreamDeliveryMemory)
	reader := newSSEStreamReader(delivery, 0)

	queued := []byte("queued")
	if sent, capacityExceeded := reader.send(t.Context(), queued); !sent || capacityExceeded {
		t.Fatalf("send = (%t, %t), want (true, false)", sent, capacityExceeded)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if got := admission.reserved.Load(); got != 0 {
		t.Fatalf("close left %d queued bytes reserved", got)
	}
	if !bytes.Equal(queued, make([]byte, len(queued))) {
		t.Fatal("close retained queued plaintext")
	}
}

func TestSSEStreamReaderReportsDeliveryMemoryCapacity(t *testing.T) {
	admission := &requestMemoryAdmission{}
	admission.reserved.Store(requestMemoryBudgetBytes - 1)
	delivery := admission.newLease(downstreamDeliveryMemory)
	reader := newSSEStreamReader(delivery, 0)

	sent, capacityExceeded := reader.send(t.Context(), []byte("too large"))
	if sent || !capacityExceeded {
		t.Fatalf("send = (%t, %t), want (false, true)", sent, capacityExceeded)
	}
	// The end of a Chat Completions stream needs none.
	if !reader.sendDone(t.Context()) {
		t.Fatal("full memory held the end of the stream back")
	}
	if got, want := admission.reserved.Load(), requestMemoryBudgetBytes-1; got != want {
		t.Fatalf("the sends changed the reservation to %d, want %d", got, want)
	}
}

func TestSSEStreamRetainsLeaseDuringBlockedWriteAndClose(t *testing.T) {
	admission := newRequestMemoryAdmission()
	reader := newSSEStreamReader(admission.newLease(downstreamDeliveryMemory), 0)
	data := []byte("data: retained\n\n")
	if sent, _ := reader.send(t.Context(), data); !sent {
		t.Fatal("send failed")
	}
	writer := &blockedFrameWriter{started: make(chan struct{}), release: make(chan struct{})}
	copied := make(chan error, 1)
	go func() { copied <- reader.writeTo(plainEvents{writer}) }()
	<-writer.started
	closed := make(chan struct{})
	go func() { _ = reader.Close(); close(closed) }()
	<-reader.closed()
	if got := admission.reserved.Load(); got != int64(len(data)) {
		t.Fatalf("blocked write lost its lease: %d", got)
	}
	if string(data) != "data: retained\n\n" {
		t.Fatal("close cleared a frame still in use by Write")
	}
	select {
	case <-closed:
		t.Fatal("close released a frame still used by Write")
	default:
	}
	finished := make(chan struct{})
	go func() { reader.done(); close(finished) }()
	close(writer.release)
	if err := <-copied; err != nil {
		t.Fatal(err)
	}
	<-closed
	<-finished
	if got := admission.reserved.Load(); got != 0 {
		t.Fatalf("finished stream retained %d bytes", got)
	}
	if !bytes.Equal(data, make([]byte, len(data))) {
		t.Fatal("completed write retained plaintext")
	}
}

func TestSSERejectedFramesAndLateDeliveryAreCleared(t *testing.T) {
	for _, mode := range []string{"cancelled", "closed", "full", "unreserved-cancelled", "unreserved-full", "unreserved-closed"} {
		t.Run(mode, func(t *testing.T) {
			reader := newSSEStreamReader(nil, 0)
			data := []byte("private frame")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var sent bool
			switch mode {
			case "cancelled":
				cancel()
				sent, _ = reader.send(ctx, data)
			case "closed":
				_ = reader.Close()
				sent, _ = reader.send(ctx, data)
			case "full":
				reader.trySendUnreserved(sseStreamEvent{data: []byte("queued")})
				sent, _ = reader.sendReserved(sseStreamEvent{data: data}, reader.trySendUnreserved)
			case "unreserved-cancelled":
				reader.trySendUnreserved(sseStreamEvent{data: []byte("queued")})
				cancel()
				sent = reader.sendUnreserved(ctx, sseStreamEvent{data: data})
			case "unreserved-full":
				reader.trySendUnreserved(sseStreamEvent{data: []byte("queued")})
				sent = reader.trySendUnreserved(sseStreamEvent{data: data})
			case "unreserved-closed":
				_ = reader.Close()
				// Either select arm may win; producer completion must also clear
				// a frame queued after the consumer finished.
				sent = reader.trySendUnreserved(sseStreamEvent{data: data})
			}
			if sent && mode != "unreserved-closed" {
				t.Fatal("rejected frame was delivered")
			}
			reader.done()
			_ = reader.Close()
			if !bytes.Equal(data, make([]byte, len(data))) {
				t.Fatal("rejected frame retained plaintext")
			}
		})
	}
}

// A stream ends with its error even when no memory is left for it. What follows the error can be
// large, so only then it stays out.
func TestAnErrorReachesTheClientWithoutMemory(t *testing.T) {
	first, rest := "event: error\ndata: {}\n\n", "event: response.failed\ndata: {}\n\n"
	for budget, want := range map[int64]string{1: first, 1 << 20: first + rest} {
		for _, cancelled := range []bool{false, true} {
			admission := &requestMemoryAdmission{budget: budget}
			reader := newSSEStreamReader(admission.newLease(downstreamDeliveryMemory), 0)
			ctx, cancel := context.WithCancel(t.Context())
			if cancelled {
				cancel()
			}
			frames := [][]byte{[]byte(first), []byte(rest)}
			if !reader.sendError(ctx, frames[0], frames[1]) {
				t.Fatal("the error was not sent")
			}
			reader.done()
			got := readResponseBodyStream(t, reader)
			cancel()
			if got != want || admission.reserved.Load() != 0 {
				t.Fatalf("with a budget of %d the client read %q, and %d bytes stay reserved", budget, got, admission.reserved.Load())
			}
			if !bytes.Equal(frames[0], make([]byte, len(first))) || !bytes.Equal(frames[1], make([]byte, len(rest))) {
				t.Fatal("the error stays in memory")
			}
		}
	}
}

func TestSSEWriteFailureClearsRemainingFrame(t *testing.T) {
	for _, last := range []bool{false, true} {
		reader := newSSEStreamReader(nil, 0)
		frame := []byte("private response")
		reader.sendEvent(t.Context(), sseStreamEvent{data: frame, last: last})
		reader.done()
		writer := shortFrameWriter{}
		err := reader.writeTo(plainEvents{&writer})
		if !errors.Is(err, io.ErrClosedPipe) || writer.received != "pri" || !bytes.Equal(frame, make([]byte, len(frame))) {
			t.Fatal("failed write changed delivered bytes or retained its frame")
		}
	}
}

type shortFrameWriter struct{ received string }

func (w *shortFrameWriter) Write(data []byte) (int, error) {
	w.received = string(data[:3])
	return 3, io.ErrClosedPipe
}

type blockedFrameWriter struct{ started, release chan struct{} }

func (w *blockedFrameWriter) Write(data []byte) (int, error) {
	close(w.started)
	<-w.release
	return len(data), nil
}
