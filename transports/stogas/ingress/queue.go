package ingress

import (
	"cmp"
	"slices"
	"time"
)

// queues hold the clients that wait for the same thing: those that have paid for a request, and all
// others.
type queues struct{ customers, strangers queue }

func newQueues(most int) queues { return queues{newQueue(most), newQueue(most)} }

// of returns the queue of a client and the other one.
func (q *queues) of(client Client) (own, other *queue) {
	if client.Customer() {
		return &q.customers, &q.strangers
	}
	return &q.strangers, &q.customers
}

func (q *queues) diagnostics() QueuesDiagnostics {
	return QueuesDiagnostics{Customers: q.customers.stats, Strangers: q.strangers.stats}
}

type QueuesDiagnostics struct {
	// Customers have paid for a request, and Strangers are all others.
	Customers QueueDiagnostics `json:"customers"`
	Strangers QueueDiagnostics `json:"strangers"`
}

type QueueDiagnostics struct {
	Waiting int `json:"waiting"`
	// Completed counts the turns, and WorkMicros is the time that they took.
	Completed  uint64 `json:"completed"`
	WorkMicros uint64 `json:"workMicros"`
	// Waited counts those that had to wait, and Refused those of them that waited in vain.
	Waited        uint64     `json:"waited"`
	WaitMicros    uint64     `json:"waitMicros"`
	Refused       uint64     `json:"refused"`
	LastRefusedAt *time.Time `json:"lastRefusedAt,omitempty"`
}

// queue holds the clients that wait in their order. Once most wait, the last client gives up the last of
// the turns for which it waits.
type queue struct {
	most    int // or 0 if any number may wait
	clients []*waitingClient
	byName  map[waiter]*waitingClient
	arrived uint64
	stats   QueueDiagnostics

	// Only the queues for time that comes back have these: where they take it from, how much of it at
	// once, and a timer that gives it to those that wait.
	budgets   []*budget
	slice     time.Duration
	timer     *time.Timer
	scheduled bool
}

func newQueue(most int) queue {
	return queue{most: most, byName: make(map[waiter]*waitingClient)}
}

// waiter is a client that waits for one of its steps. Each connection of a stranger waits for its
// handshake on its own.
type waiter struct {
	clientStep
	conn *Conn
}

type waitingClient struct {
	waiter
	order   time.Time // see Turns.order; those with the same one come as they arrived
	since   uint64
	tickets []*ticket // in their order
}

// ticket is one turn for which a client waits. decided closes once the client gets it or is refused.
type ticket struct {
	queue             *queue
	client            *waitingClient
	among             [2]int64 // see Caller.among; those with the same one come as they arrived
	since             uint64
	needs             time.Duration // of a budget before its turn
	decided           chan struct{}
	admitted, refused bool // guarded by Turns.mu, like all of a queue
}

// join adds a client in its order, and its turn among the others that it waits for.
func (q *queue) join(name waiter, order time.Time, among [2]int64, needs time.Duration) *ticket {
	q.arrived++
	client := q.byName[name]
	if client == nil {
		client = &waitingClient{waiter: name, order: order, since: q.arrived}
	}
	t := &ticket{queue: q, client: client, among: among, since: q.arrived, needs: needs, decided: make(chan struct{})}
	q.stats.Waited++
	if q.most > 0 && q.stats.Waiting >= q.most {
		tickets := q.clients[len(q.clients)-1].tickets
		last := tickets[len(tickets)-1]
		if t.compare(last) >= 0 {
			t.refuse()
			return t
		}
		last.leave()
		last.refuse()
	}
	if len(client.tickets) == 0 {
		q.byName[name] = client
		q.clients = slices.Insert(q.clients, q.position(client), client)
	}
	client.tickets = slices.Insert(client.tickets, client.position(t), t)
	q.stats.Waiting++
	return t
}

// first is the turn that comes next, or nil if nobody waits.
func (q *queue) first() *ticket {
	if q.stats.Waiting == 0 {
		return nil
	}
	return q.clients[0].tickets[0]
}

// reorder moves a client that waits to where it now comes.
func (q *queue) reorder(name clientStep, order time.Time) {
	client := q.byName[waiter{clientStep: name}]
	if client == nil {
		return
	}
	at := q.position(client)
	q.clients = slices.Delete(q.clients, at, at+1)
	client.order = order
	q.clients = slices.Insert(q.clients, q.position(client), client)
}

func (q *queue) position(client *waitingClient) int {
	at, _ := slices.BinarySearchFunc(q.clients, client, (*waitingClient).compare)
	return at
}

func (c *waitingClient) compare(other *waitingClient) int {
	return cmp.Or(c.order.Compare(other.order), cmp.Compare(c.since, other.since))
}

func (c *waitingClient) position(t *ticket) int {
	at, _ := slices.BinarySearchFunc(c.tickets, t, (*ticket).compare)
	return at
}

func (t *ticket) compare(other *ticket) int {
	return cmp.Or(t.client.compare(other.client), slices.Compare(t.among[:], other.among[:]), cmp.Compare(t.since, other.since))
}

func (t *ticket) leave() {
	q, client := t.queue, t.client
	at := client.position(t)
	client.tickets = slices.Delete(client.tickets, at, at+1)
	q.stats.Waiting--
	if len(client.tickets) == 0 {
		at := q.position(client)
		q.clients = slices.Delete(q.clients, at, at+1)
		delete(q.byName, client.waiter)
	}
}

// serve gives a client some of the time that it needs, and its turn once it has all of it.
func (t *ticket) serve(given time.Duration) {
	if t.needs -= given; t.needs <= 0 {
		t.leave()
		t.admitted = true
		close(t.decided)
	}
}

func (t *ticket) refuse() {
	t.refused = true
	close(t.decided)
}
