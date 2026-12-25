package stogashttp

import (
	"cmp"
	"context"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/ingress"
)

// A socket that is not running a request is the cheapest state to give up: it
// is in setup, reading its first request headers or idle between requests, and
// its client only connects again. A running request keeps its socket.
//
// Once maxIdleConnections are idle, each further one closes another, and so
// does memory pressure. Those of strangers go before those of customers, so a
// flood does not close these. A few of them stay even then, because new clients
// are opening those.
type idleConnections struct {
	mu                   sync.Mutex
	sockets              map[net.Conn]*clientSocket
	customers, strangers idleSockets
	closed               uint64
}

const (
	// maxIdleConnections take half a gigabyte of the memory budget, and a fifth
	// of the connections that our smallest load balancer holds for all gateways.
	// Anyone can open one and leave it idle for minutes.
	maxIdleConnections = 2048
	// protectedConnections of strangers stay while customers have idle ones.
	protectedConnections = 256
	// manyConnections is more than a client needs idle. One with more loses its
	// own before others lose theirs.
	manyConnections = 64
	// firstMessageTime is how long after its connection the first message of a
	// client may arrive. The load balancer connects only once the client has, so
	// it comes at the same time, but perhaps in several packets.
	firstMessageTime = 50 * time.Millisecond
	// answerTime is how long a client has to go on once the gateway has exchanged
	// keys with it: for the way to the other side of the world and back, and for
	// one packet that gets lost.
	answerTime = time.Second
)

// clientSocket is the connection of a client.
type clientSocket struct {
	conn *ingressTLSConn
	// While no request runs: among which others, for whom, how many of them that
	// client has, and since when.
	idle   *idleSockets
	place  int
	client ingress.Client
	count  *int
	since  time.Time
}

type idleSockets struct {
	all    []*clientSocket
	counts map[ingress.Client]*int
}

type httpConnectionKey struct{}

func withHTTPConnection(ctx context.Context, conn net.Conn) context.Context {
	return context.WithValue(ctx, httpConnectionKey{}, conn)
}

// ingressConn is the connection of a public request, or nil on a listener
// without TLS.
func ingressConn(ctx context.Context) *ingressTLSConn {
	conn, _ := ctx.Value(httpConnectionKey{}).(*ingressTLSConn)
	return conn
}

// track adds a connection of a client.
func (c *idleConnections) track(conn *ingressTLSConn, client ingress.Client) {
	socket := &clientSocket{conn: conn}
	c.mu.Lock()
	if c.sockets == nil {
		c.sockets = make(map[net.Conn]*clientSocket)
	}
	c.sockets[conn] = socket
	surplus := c.rest(socket, client)
	c.mu.Unlock()
	surplus.evict()
}

// busy protects the request's socket until net/http reports it idle again.
func (c *idleConnections) busy(ctx context.Context) {
	conn, _ := ctx.Value(httpConnectionKey{}).(net.Conn)
	c.mu.Lock()
	defer c.mu.Unlock()
	if socket := c.sockets[conn]; socket != nil {
		socket.wake()
	}
}

func (c *idleConnections) observe(conn net.Conn, state http.ConnState) {
	if state == http.StateNew || state == http.StateActive {
		return // which nothing here depends on, and a flood of connections must not wait
	}
	c.mu.Lock()
	socket := c.sockets[conn]
	var surplus *clientSocket
	switch {
	case socket == nil:
	case state != http.StateIdle:
		socket.wake()
		delete(c.sockets, conn)
	case socket.idle == nil:
		surplus = c.rest(socket, socket.conn.Client())
	}
	c.mu.Unlock()
	surplus.evict()
}

// reclaim closes an idle socket and returns the memory it released.
func (c *idleConnections) reclaim() int64 {
	c.mu.Lock()
	socket := c.remove()
	c.mu.Unlock()
	return socket.evict()
}

// evict closes a socket, if any, after the lock is free.
func (s *clientSocket) evict() int64 {
	if s == nil {
		return 0
	}
	s.conn.evict()
	return connectionRetainedBytes
}

// Callers of these hold mu.

// rest notes that a socket is idle, and returns the one that has to close for it, if any.
func (c *idleConnections) rest(socket *clientSocket, client ingress.Client) (surplus *clientSocket) {
	idle := &c.strangers
	if client.Customer() {
		idle = &c.customers
	}
	count := idle.counts[client]
	if count == nil {
		if idle.counts == nil {
			idle.counts = make(map[ingress.Client]*int)
		}
		count = new(int)
		idle.counts[client] = count
	}
	*count++
	socket.idle, socket.place, socket.client, socket.count, socket.since = idle, len(idle.all), client, count, time.Now()
	idle.all = append(idle.all, socket)
	if len(c.customers.all)+len(c.strangers.all) > maxIdleConnections {
		return c.remove()
	}
	return nil
}

func (s *clientSocket) wake() {
	idle := s.idle
	if idle == nil {
		return
	}
	last := len(idle.all) - 1
	idle.all[s.place], idle.all[last].place = idle.all[last], s.place
	idle.all[last] = nil
	idle.all = idle.all[:last]
	if *s.count--; *s.count == 0 {
		delete(idle.counts, s.client)
	}
	s.idle = nil
}

// remove takes the socket that closes first, or nil if none is idle.
func (c *idleConnections) remove() *clientSocket {
	idle := &c.strangers
	if len(idle.all) <= protectedConnections && len(c.customers.all) > 0 {
		idle = &c.customers
	}
	if len(idle.all) == 0 {
		return nil
	}
	now := time.Now()
	socket := chooseFrom(idle.all, func(s *clientSocket) closingRank { return s.closes(now) }, closingRank.compare)
	socket.wake()
	delete(c.sockets, socket.conn)
	c.closed++
	return socket
}

// closingRank orders the sockets by how little closing them costs, and those of
// a kind by order.
type closingRank struct {
	kind  idleKind
	order int64
}

func (r closingRank) compare(other closingRank) int {
	return cmp.Or(cmp.Compare(r.kind, other.kind), cmp.Compare(r.order, other.order))
}

type idleKind int

const (
	idleSilent       idleKind = iota // its client has not begun
	idleUnusedOfMany                 // waits for a client that has many
	idleUnused
	idleInLineOfMany // its client waits for the gateway, with many
	idleInLine
	idleServed // the gateway has just worked for the client, which goes on now
)

// closes is when the socket closes among others. While its client waits for the
// gateway, its place in line is all that it has, and as in the queues whoever has
// opened the most connections is the first to lose that, or else whoever came
// last. Of the other sockets it is the one that has waited longest.
func (s *clientSocket) closes(now time.Time) closingRank {
	began, waitsSince, many := s.conn.Began(), s.waitsSince(), *s.count > manyConnections
	inLine := waitsSince.IsZero() || began.IsZero() && now.Sub(waitsSince) < firstMessageTime
	place := s.conn.Order()
	if place.IsZero() {
		place = s.since // it has only just come
	}
	switch {
	case !began.IsZero() && now.Sub(began) < answerTime:
		return closingRank{idleServed, began.UnixNano()}
	case inLine && many:
		return closingRank{idleInLineOfMany, -place.UnixNano()}
	case inLine:
		return closingRank{idleInLine, -place.UnixNano()}
	case began.IsZero():
		return closingRank{idleSilent, waitsSince.UnixNano()}
	case many:
		return closingRank{idleUnusedOfMany, waitsSince.UnixNano()}
	default:
		return closingRank{idleUnused, waitsSince.UnixNano()}
	}
}

// waitsSince is when the socket began to wait for its client while no request
// runs, or zero while the client waits for the gateway.
func (s *clientSocket) waitsSince() time.Time {
	asked := s.conn.WaitsSince()
	if !asked.IsZero() && asked.Before(s.since) {
		return s.since // it listened for more while a request ran
	}
	return asked
}
