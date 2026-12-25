package ingress

import (
	"cmp"
	"container/list"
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

// queue holds the clients that wait, the one with the least recent work in front. Once most wait,
// the client with the most work gives up the latest turn for which it waits.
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

// waiter is a client that waits for one of its steps, or one of its connections in a handshake.
type waiter struct {
	clientStep
	conn *Conn
}

type waitingClient struct {
	waiter
	// until orders the clients by their recent work, and since those with equal work by arrival.
	until   time.Time
	since   uint64
	tickets list.List // the oldest first
}

// ticket is one turn for which a client waits. decided closes once the client gets it or is refused.
type ticket struct {
	queue             *queue
	client            *waitingClient
	place             *list.Element
	needs             time.Duration // of a budget before its turn
	decided           chan struct{}
	admitted, refused bool // guarded by Turns.mu, like all of a queue
}

// join adds a client whose recent work counts until then.
func (q *queue) join(name waiter, until time.Time, needs time.Duration) *ticket {
	client := q.byName[name]
	if client == nil {
		q.arrived++
		client = &waitingClient{waiter: name, until: until, since: q.arrived}
	}
	t := &ticket{queue: q, client: client, needs: needs, decided: make(chan struct{})}
	q.stats.Waited++
	if q.most > 0 && q.stats.Waiting >= q.most {
		last := q.clients[len(q.clients)-1]
		if client.compare(last) >= 0 {
			t.refuse()
			return t
		}
		latest := last.tickets.Back().Value.(*ticket)
		latest.leave()
		latest.refuse()
	}
	if client.tickets.Len() == 0 {
		q.byName[name] = client
		q.clients = slices.Insert(q.clients, q.position(client), client)
	}
	t.place = client.tickets.PushBack(t)
	q.stats.Waiting++
	return t
}

// first is the turn that comes next, or nil if nobody waits.
func (q *queue) first() *ticket {
	if q.stats.Waiting == 0 {
		return nil
	}
	return q.clients[0].tickets.Front().Value.(*ticket)
}

// reorder moves a client that waits to where its recent work now puts it.
func (q *queue) reorder(name clientStep, until time.Time) {
	client := q.byName[waiter{clientStep: name}]
	if client == nil {
		return
	}
	at := q.position(client)
	q.clients = slices.Delete(q.clients, at, at+1)
	client.until = until
	q.clients = slices.Insert(q.clients, q.position(client), client)
}

func (q *queue) position(client *waitingClient) int {
	at, _ := slices.BinarySearchFunc(q.clients, client, (*waitingClient).compare)
	return at
}

func (c *waitingClient) compare(other *waitingClient) int {
	return cmp.Or(c.until.Compare(other.until), cmp.Compare(other.Step, c.Step), cmp.Compare(c.since, other.since))
}

func (t *ticket) leave() {
	q, client := t.queue, t.client
	client.tickets.Remove(t.place)
	q.stats.Waiting--
	if client.tickets.Len() == 0 {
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
