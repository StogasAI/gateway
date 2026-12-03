package bifrost

import "sync"

// providerWorkers starts a provider's workers as requests arrive, up to the
// provider's concurrency, and each worker exits once the queue is empty, so a
// provider without requests holds no goroutines. Starting every worker when the
// provider is prepared costs one goroutine stack per unit of concurrency, for
// each provider, whether requests come or not.
type providerWorkers struct {
	mu      sync.Mutex
	running int
	max     int
	start   func()
}

// serveOnDemand lets the queue start up to max workers with start, and starts
// them for requests that producers queued before this call.
func (pq *ProviderQueue) serveOnDemand(max int, start func()) {
	pq.workers.mu.Lock()
	pq.workers.max, pq.workers.start = max, start
	pq.workers.mu.Unlock()
	for range len(pq.queue) {
		pq.wake()
	}
}

// wake starts a worker for a request that the caller has just queued, unless
// the provider runs its maximum or is closing. signalClosing takes the same
// lock, so every worker's wait group Add comes before the wait that follows it.
func (pq *ProviderQueue) wake() {
	pq.workers.mu.Lock()
	defer pq.workers.mu.Unlock()
	if pq.workers.running < pq.workers.max && !pq.isClosing() {
		pq.workers.running++
		pq.workers.start()
	}
}

// retire returns a request that arrived after the worker found the queue empty,
// or nil when the worker may exit. Producers queue before they wake, so this
// receive sees a request whose wake came first, and a later wake sees the lower
// count and starts a worker.
func (pq *ProviderQueue) retire() *ChannelMessage {
	pq.workers.mu.Lock()
	defer pq.workers.mu.Unlock()
	select {
	case req := <-pq.queue:
		return req
	default:
		pq.workers.running--
		return nil
	}
}
