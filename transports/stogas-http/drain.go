package stogashttp

import "sync"

// requestDrain counts the requests that the gateway works on, and stops taking new ones in two steps.
// While it leaves, the load balancer sends it no new connection, and each answer on an old one ends that
// connection. Once it has closed, it refuses whatever still comes.
type requestDrain struct {
	mu              sync.Mutex
	active          int
	leaving, closed bool
	idle            chan struct{}
}

type requestDrainDiagnostics struct {
	Active   int  `json:"active"`
	Draining bool `json:"draining"`
}

func newRequestDrain() *requestDrain {
	idle := make(chan struct{})
	close(idle)
	return &requestDrain{idle: idle}
}

func (d *requestDrain) begin() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return false
	}
	d.add()
	return true
}

func (d *requestDrain) add() {
	if d.active == 0 {
		d.idle = make(chan struct{})
	}
	d.active++
}

func (d *requestDrain) end() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.remove()
}

func (d *requestDrain) remove() {
	if d.active == 0 {
		return
	}
	d.active--
	if d.active == 0 {
		close(d.idle)
	}
}

// leave begins the drain. It counts as a request until the gateway closes, because the host stops a
// gateway without any.
func (d *requestDrain) leave() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.leaving && !d.closed {
		d.leaving = true
		d.add()
	}
}

// close refuses every further request. The channel closes once none is left.
func (d *requestDrain) close() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.leaving {
		d.leaving = false
		d.remove()
	}
	d.closed = true
	return d.idle
}

// serves reports whether a gateway that drains still takes requests over the connections that it has.
func (d *requestDrain) serves() bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.leaving
}

func (d *requestDrain) diagnostics() requestDrainDiagnostics {
	if d == nil {
		return requestDrainDiagnostics{}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return requestDrainDiagnostics{Active: d.active, Draining: d.leaving || d.closed}
}
