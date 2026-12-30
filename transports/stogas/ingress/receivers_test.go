package ingress

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// What the services of customers get takes a part of the network that has nothing to do with how much
// their customers ask for. A few large questions pass at once.
func TestReceiversGetASmallPartOfTheNetwork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns := newTurns(processors)
		send := func(organization string, step Step, bytes int64) time.Duration {
			started := time.Now()
			if err := turns.Send(t.Context(), organization, step, bytes); err != nil {
				t.Error(err)
			}
			return time.Since(started)
		}
		took := func(name string, took, want time.Duration) {
			t.Helper()
			if took > want+4*trafficSlice || took < want-4*trafficSlice {
				t.Errorf("%s took %v instead of %v", name, took, want)
			}
		}
		took("what is saved", send("customer", Question, 4e6), 0)
		took("a question that is alone", send("customer", Question, 6e6), time.Second)
		took("an export that is alone", send("customer", Export, 6e6), time.Second)

		// Both at once share the time, and neither gets less than its half.
		drainReceivers(turns)
		var both sync.WaitGroup
		both.Go(func() { took("a question beside an export", send("customer", Question, 3e6), time.Second) })
		both.Go(func() { took("an export beside a question", send("customer", Export, 6e6), 1500*time.Millisecond) })
		both.Wait()

		// Whoever has sent least comes first, however many of another organization wait already.
		drainReceivers(turns)
		ctx, stop := context.WithCancel(t.Context())
		for range 1000 {
			both.Go(func() { _ = turns.Send(ctx, "busy", Question, 1e6) })
			both.Go(func() { _ = turns.Send(ctx, "busy", Export, 1e6) })
		}
		synctest.Wait()
		took("another organization's question", send("new", Question, 10_000), 0)
		took("another organization's export", send("new", Export, 10_000), 0)
		stop()
		both.Wait()
		idleReceivers(t, turns)
	})
}

// drainReceivers takes what has been saved for receivers.
func drainReceivers(turns *Turns) {
	turns.mu.Lock()
	defer turns.mu.Unlock()
	for _, q := range []*queue{&turns.receivers.questions, &turns.receivers.exports, &turns.receivers.answers} {
		for _, budget := range q.budgets {
			budget.miss(0)
		}
	}
}

func idleReceivers(t *testing.T, turns *Turns) {
	t.Helper()
	idle(t, turns)
	turns.mu.Lock()
	defer turns.mu.Unlock()
	for _, q := range []*queue{&turns.receivers.questions, &turns.receivers.exports, &turns.receivers.answers} {
		if q.stats.Waiting != 0 || len(q.clients) != 0 || len(q.byName) != 0 {
			t.Fatalf("receivers remain in the queue: %+v", q.stats)
		}
	}
}

// records are TLS records that hold bytes together, each some.
func records(bytes, each int) []byte {
	var sent []byte
	for ; bytes > 0; bytes -= each {
		sent = append(sent, 23, 3, 3, byte(each>>8), byte(each))
		sent = append(sent, make([]byte, each)...)
	}
	return sent
}

// A service can send much or many small records. The gateway takes either only as fast as it does from
// all clients together, and reads the same as was sent.
func TestReceiversSendAsTheirTurnComes(t *testing.T) {
	for _, test := range []struct {
		name string
		sent []byte
		want time.Duration
	}{
		{"large records", records(7<<20, 16<<10), 1220 * time.Millisecond},
		// One of the four processors reads what connections send, and each record takes it 20 µs.
		{"small records", records(20_000, 1), 400 * time.Millisecond},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				turns := newTurns(processors)
				near, far := sockets(t)
				ended := 0
				conn := turns.Receiver(near, "customer", func() { ended++ })
				go func() {
					for sent := test.sent; len(sent) > 0; {
						part := min(len(sent), 32<<10)
						_, _ = far.Write(sent[:part])
						sent = sent[part:]
					}
				}()
				drainReceivers(turns)
				drain(turns, 0)
				started := time.Now()
				got := make([]byte, len(test.sent))
				if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, test.sent) {
					t.Fatalf("read something else: %v", err)
				}
				if took := time.Since(started); took < test.want*9/10 || took > test.want*12/10 {
					t.Fatalf("%d bytes took %v instead of %v", len(got), took, test.want)
				}
				_ = conn.Close()
				if ended != 1 {
					t.Fatalf("the end was told %d times", ended)
				}
				idleReceivers(t, turns)
			})
		})
	}
}

// A wait for the network ends with the call that waits, and one for what a service sent with its
// connection.
func TestReceiversWaitNoLongerThanTheirConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns := newTurns(processors)
		turns.mu.Lock()
		for _, q := range []*queue{&turns.receivers.questions, &turns.receivers.exports, &turns.receivers.answers} {
			for _, budget := range q.budgets {
				budget.miss(time.Hour)
			}
		}
		turns.mu.Unlock()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		started := time.Now()
		if err := turns.Send(ctx, "customer", Export, 1); !errors.Is(err, context.DeadlineExceeded) || time.Since(started) != time.Second {
			t.Fatalf("a call ended with %v after %v", err, time.Since(started))
		}
		near, far := sockets(t)
		conn := turns.Receiver(near, "customer", func() {})
		go func() { _, _ = far.Write(records(100, 100)) }()
		read := make(chan error)
		go func() { _, err := io.Copy(io.Discard, conn); read <- err }()
		synctest.Wait()
		if turns.Diagnostics().Receivers.Answers.Waiting != 1 {
			t.Fatal("the answer does not wait")
		}
		_ = conn.Close()
		if err := <-read; err == nil || time.Since(started) != time.Second {
			t.Fatalf("a closed connection was read until %v after %v", err, time.Since(started))
		}
		idleReceivers(t, turns)
	})
}
