package bifrost

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
)

func runningWorkers(pq *ProviderQueue) int {
	pq.workers.mu.Lock()
	defer pq.workers.mu.Unlock()
	return pq.workers.running
}

func onDemandClient(t *testing.T, concurrency, buffer int, handler http.HandlerFunc) (*Bifrost, *ProviderQueue) {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	account := NewMockAccount()
	account.AddProviderWithBaseURL(schemas.OpenAI, concurrency, buffer, server.URL)
	for i := range account.keys[schemas.OpenAI] {
		account.keys[schemas.OpenAI][i].Models = []string{testChatModel}
	}
	client, err := Init(context.Background(), schemas.BifrostConfig{Account: account, Logger: NewNoOpLogger()})
	if err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	t.Cleanup(client.Shutdown)
	pq, err := client.getProviderQueue(schemas.OpenAI)
	if err != nil {
		t.Fatalf("getProviderQueue: %v", err)
	}
	return client, pq
}

// sendChats sends n chat requests at once and reports every failure.
func sendChats(t *testing.T, client *Bifrost, n int) *sync.WaitGroup {
	t.Helper()
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
			if _, err := client.ChatCompletionRequest(ctx, chatRequest()); err != nil {
				t.Errorf("request failed: %+v", err.Error)
			}
		})
	}
	return &wg
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// A provider runs no workers until requests arrive, runs as many requests at
// once as arrive up to its concurrency while the rest wait in its queue, and
// runs none again once they finish.
func TestProviderWorkersStartOnDemandUpToConcurrency(t *testing.T) {
	const concurrency, requests = 4, 10
	release := make(chan struct{})
	free := sync.OnceFunc(func() { close(release) })
	var inFlight, peak atomic.Int32
	client, pq := onDemandClient(t, concurrency, requests, func(w http.ResponseWriter, _ *http.Request) {
		n := inFlight.Add(1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		<-release
		inFlight.Add(-1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, chatCompletionBody)
	})
	t.Cleanup(free) // runs before the server and client close
	if n := runningWorkers(pq); n != 0 {
		t.Fatalf("an idle provider runs %d workers", n)
	}

	sent := sendChats(t, client, requests)
	waitFor(t, "a call per worker", func() bool { return inFlight.Load() == concurrency })
	waitFor(t, "the other requests to queue", func() bool { return len(pq.queue) == requests-concurrency })
	if n := runningWorkers(pq); n != concurrency {
		t.Fatalf("%d workers run for %d requests, want %d", n, requests, concurrency)
	}
	free()
	sent.Wait()
	if p := peak.Load(); p != concurrency {
		t.Fatalf("%d calls ran at once, want %d", p, concurrency)
	}
	waitFor(t, "the workers to exit", func() bool { return runningWorkers(pq) == 0 })
}

// A request queued after its worker found the queue empty, while that worker
// still counted as running, goes to that worker; once the worker exits, the
// next request starts another.
func TestProviderWorkersRetireTakesARequestQueuedMeanwhile(t *testing.T) {
	pq := &ProviderQueue{queue: make(chan *ChannelMessage, 1), done: make(chan struct{})}
	started := 0
	pq.serveOnDemand(1, func() { started++ })
	pq.queue <- &ChannelMessage{}
	pq.wake()
	<-pq.queue // the worker runs the request and finds the queue empty
	queued := &ChannelMessage{}
	pq.queue <- queued
	pq.wake() // starts nothing while the worker counts as running
	if started != 1 {
		t.Fatalf("started %d workers, want 1", started)
	}
	if got := pq.retire(); got != queued {
		t.Fatal("the exiting worker left the queued request waiting")
	}
	if got := pq.retire(); got != nil || runningWorkers(pq) != 0 {
		t.Fatal("a worker with an empty queue did not exit")
	}
	pq.queue <- &ChannelMessage{}
	pq.wake()
	if started != 2 {
		t.Fatalf("started %d workers after the first exited, want 2", started)
	}
}
