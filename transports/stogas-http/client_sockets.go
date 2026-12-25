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

// clientSockets are the connections of clients. Each takes one of the places that the load balancer
// has for all gateways, and memory here, and anyone can keep one for minutes without a payment. So of
// the idle ones only maxUnpaidSockets stay, and as many of those on which only requests run that
// nobody has paid for yet. Each further one closes another of its kind.
//
// An idle socket is the cheapest state to give up, so memory pressure closes those too. It is in
// setup, reading its first request headers or between requests, and its client only connects again.
type clientSockets struct {
	mu           sync.Mutex
	all          map[net.Conn]*clientSocket
	idle, unpaid socketKind
}

const (
	// maxUnpaidSockets of each kind take half a gigabyte of the memory budget. Both kinds of two
	// gateways take four fifths of the connections that our smallest load balancer holds.
	maxUnpaidSockets = 2048
	// protectedSockets of strangers stay while customers have some of the same kind.
	protectedSockets = 256
	// manySockets is more than a client needs idle. One with more loses its own
	// before others lose theirs.
	manySockets = 64
	// firstMessageTime is how long after its connection the first message of a
	// client may arrive. The load balancer connects only once the client has, so
	// it comes at the same time, but perhaps in several packets.
	firstMessageTime = 50 * time.Millisecond
	// answerTime is how long a client has to go on once the gateway has exchanged
	// keys with it: for the way to the other side of the world and back, and for
	// one packet that gets lost.
	answerTime = time.Second
)

// socketKind are the idle sockets, or those that run only unpaid requests. The
// ones of strangers close before those of customers, so a flood does not close
// these. A few of them stay even then, because new clients are opening those.
type socketKind struct {
	customers, strangers socketGroup
	closed               uint64
}

type socketGroup struct {
	all    []*clientSocket
	counts map[ingress.Client]*int
}

// clientSocket is the connection of a client.
type clientSocket struct {
	conn    *ingressTLSConn
	running bool // a request, from its handler's start until net/http reports the socket idle
	held    int  // how many of its requests keep it open
	// While none does: among which others it is, for whom, how many of them that
	// client has, since when, and how much it had received by then.
	kind     *socketKind
	group    *socketGroup
	place    int
	client   ingress.Client
	count    *int
	since    time.Time
	received int64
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
func (c *clientSockets) track(conn *ingressTLSConn, client ingress.Client) {
	socket := &clientSocket{conn: conn}
	c.mu.Lock()
	if c.all == nil {
		c.all = make(map[net.Conn]*clientSocket)
	}
	c.all[conn] = socket
	surplus := c.add(socket, &c.idle, client)
	c.mu.Unlock()
	surplus.evict()
}

// busy notes that a request runs, until net/http reports the socket idle again.
func (c *clientSockets) busy(conn net.Conn) {
	c.update(conn, func(socket *clientSocket) { socket.running = true })
}

// hold keeps a socket open until release: for a request that somebody pays for, or
// while another gateway works on one. That gateway has a connection for it, which
// counts there.
func (c *clientSockets) hold(conn net.Conn) {
	c.update(conn, func(socket *clientSocket) { socket.held++ })
}

func (c *clientSockets) release(conn net.Conn) {
	c.update(conn, func(socket *clientSocket) { socket.held-- })
}

func (c *clientSockets) observe(conn net.Conn, state http.ConnState) {
	switch state {
	case http.StateNew, http.StateActive:
		// Nothing here depends on these, and a flood of connections must not wait.
	case http.StateIdle:
		c.update(conn, func(socket *clientSocket) { socket.running = false })
	default:
		c.mu.Lock()
		defer c.mu.Unlock()
		if socket := c.all[conn]; socket != nil {
			c.forget(socket)
		}
	}
}

// update changes a socket and moves it to where it belongs then, which may close
// another one.
func (c *clientSockets) update(conn net.Conn, change func(*clientSocket)) {
	c.mu.Lock()
	var surplus *clientSocket
	if socket := c.all[conn]; socket != nil {
		change(socket)
		surplus = c.move(socket)
	}
	c.mu.Unlock()
	surplus.evict()
}

// reclaim closes an idle socket and returns the memory it released.
func (c *clientSockets) reclaim() int64 {
	c.mu.Lock()
	socket := c.remove(&c.idle)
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

// Callers of these hold mu. Those that return a surplus socket have it closed.

func (c *clientSockets) move(socket *clientSocket) (surplus *clientSocket) {
	kind := &c.idle
	switch {
	case socket.held > 0:
		socket.leave()
		return nil
	case socket.running:
		kind = &c.unpaid
	}
	if kind == socket.kind {
		return nil
	}
	socket.leave()
	return c.add(socket, kind, socket.conn.Client())
}

// add puts a socket among those of a kind.
func (c *clientSockets) add(socket *clientSocket, kind *socketKind, client ingress.Client) (surplus *clientSocket) {
	group := &kind.strangers
	if client.Customer() {
		group = &kind.customers
	}
	count := group.counts[client]
	if count == nil {
		if group.counts == nil {
			group.counts = make(map[ingress.Client]*int)
		}
		count = new(int)
		group.counts[client] = count
	}
	*count++
	socket.kind, socket.group, socket.place = kind, group, len(group.all)
	socket.client, socket.count = client, count
	socket.since, socket.received = time.Now(), socket.conn.Received()
	group.all = append(group.all, socket)
	if len(kind.customers.all)+len(kind.strangers.all) > maxUnpaidSockets {
		return c.remove(kind)
	}
	return nil
}

func (s *clientSocket) leave() {
	if s.kind == nil {
		return
	}
	group := s.group
	last := len(group.all) - 1
	group.all[s.place], group.all[last].place = group.all[last], s.place
	group.all[last] = nil
	group.all = group.all[:last]
	if *s.count--; *s.count == 0 {
		delete(group.counts, s.client)
	}
	s.kind = nil
}

func (c *clientSockets) forget(socket *clientSocket) {
	socket.leave()
	delete(c.all, socket.conn)
}

// remove takes the socket of a kind that closes first, or nil if there is none.
func (c *clientSockets) remove(kind *socketKind) *clientSocket {
	group := &kind.strangers
	if len(group.all) <= protectedSockets && len(kind.customers.all) > 0 {
		group = &kind.customers
	}
	if len(group.all) == 0 {
		return nil
	}
	now := time.Now()
	socket := chooseFrom(group.all, func(s *clientSocket) closingRank { return s.closes(now) }, closingRank.compare)
	c.forget(socket)
	kind.closed++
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

// closes is when the socket closes among others of its kind. With requests it is
// the one that has received the least per second since they run, as for uploads.
//
// While the client of an idle one waits for the gateway, its place in line is all
// that it has, and as in the queues whoever has opened the most connections is
// the first to lose that, or else whoever came last. Of the other idle sockets it
// is the one that has waited longest.
func (s *clientSocket) closes(now time.Time) closingRank {
	if s.running {
		received := s.conn.Received() - s.received + uploadCredit
		return closingRank{order: received * 1e6 / max(1, now.Sub(s.since).Microseconds())}
	}
	began, waitsSince, many := s.conn.Began(), s.waitsSince(), *s.count > manySockets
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
