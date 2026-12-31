package stogashttp

import (
	"cmp"
	"context"
	"math"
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
// Or the gateway is done with it, and it is the client's turn to close it.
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
	// manySockets is more than a client needs idle, or than share its address. Whoever has more loses
	// their own before others lose theirs.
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
	all     socketList
	clients map[ingress.Client]*socketList
}

// socketList is all sockets of a group, or those that one client has there. Each knows its places
// in both, so that it leaves at once.
type socketList []*clientSocket

const (
	inGroup = iota
	inOwn
)

func (l *socketList) add(socket *clientSocket, in int) {
	socket.places[in] = len(*l)
	*l = append(*l, socket)
}

func (l *socketList) drop(socket *clientSocket, in int) {
	place, last := socket.places[in], len(*l)-1
	(*l)[place], (*l)[last].places[in] = (*l)[last], place
	(*l)[last] = nil
	*l = (*l)[:last]
}

// clientSocket is the connection of a client.
type clientSocket struct {
	conn    *ingressTLSConn
	running bool // a request, from its handler's start until net/http reports the socket idle
	held    int  // how many of its requests keep it open
	parting bool // net/http is done with it, and its client has still to close it
	// While none does: among which others it is, for whom, which others that client
	// has there, since when, and how much it had received by then.
	kind     *socketKind
	group    *socketGroup
	client   ingress.Client
	own      *socketList
	places   [2]int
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

// regroup puts a socket among those of its client once that is a customer.
func (c *clientSockets) regroup(conn net.Conn) { c.update(conn, (*clientSocket).leave) }

func (c *clientSockets) observe(conn net.Conn, state http.ConnState) {
	switch state {
	case http.StateNew, http.StateActive:
		// Nothing here depends on these, and a flood of connections must not wait.
	case http.StateIdle:
		c.update(conn, func(socket *clientSocket) { socket.running = false })
	default:
		c.update(conn, func(socket *clientSocket) { socket.parting = true })
	}
}

// any reports whether a client could still send a request over a connection of its own. Those that
// other gateways open lead to encrypted sessions.
func (c *clientSockets) any() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, socket := range c.all {
		if !socket.parting && !socket.conn.relayed {
			return true
		}
	}
	return false
}

// ended forgets a socket that takes no place any more.
func (c *clientSockets) ended(conn net.Conn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if socket := c.all[conn]; socket != nil {
		c.forget(socket)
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
	case socket.parting:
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
	own := group.clients[client]
	if own == nil {
		if group.clients == nil {
			group.clients = make(map[ingress.Client]*socketList)
		}
		own = new(socketList)
		group.clients[client] = own
	}
	socket.kind, socket.group, socket.client, socket.own = kind, group, client, own
	socket.since, socket.received = time.Now(), socket.conn.Received()
	group.all.add(socket, inGroup)
	own.add(socket, inOwn)
	if len(kind.customers.all)+len(kind.strangers.all) > maxUnpaidSockets {
		return c.remove(kind)
	}
	return nil
}

func (s *clientSocket) leave() {
	if s.kind == nil {
		return
	}
	s.group.all.drop(s, inGroup)
	if s.own.drop(s, inOwn); len(*s.own) == 0 {
		delete(s.group.clients, s.client)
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
	first := func(sockets socketList) *clientSocket {
		return chooseFrom(sockets, func(s *clientSocket) closingRank { return s.closes(now) }, closingRank.compare)
	}
	socket := first(group.all)
	if own := first(*socket.own); own.closes(now).compare(socket.closes(now)) < 0 {
		socket = own
	}
	c.forget(socket)
	kind.closed++
	return socket
}

// closingRank orders the sockets of a kind, from the first that closes. Of the idle ones those of a
// client with too many come before those of all others, and then those that cost less to close.
type closingRank struct {
	spare int // how many more the client may have, or 0 while it has not too many
	state idleState
	order int64
}

func (r closingRank) compare(other closingRank) int {
	return cmp.Or(cmp.Compare(r.spare, other.spare), cmp.Compare(r.state, other.state), cmp.Compare(r.order, other.order))
}

type idleState int

const (
	idleParting idleState = iota // the gateway is done with it
	idleSilent                   // its client has not begun
	idleUnused
	idleInLine // its client waits for the gateway
	idleServed // the gateway has just worked for the client, which goes on now
	idlePaid   // it has had paid requests, unlike others of a customer that has too many
)

// closes is when the socket closes among others of its kind. With requests it is
// the one that has received the least per second since they run, as for uploads.
//
// While the client of an idle one waits for the gateway, its place in line is all
// that it has, and as in the queues whoever has opened the most connections lately
// is the first to lose that. Of the other idle sockets it is the one that has
// waited longest.
func (s *clientSocket) closes(now time.Time) closingRank {
	if s.running && !s.parting {
		received := s.conn.Received() - s.received + uploadCredit
		return closingRank{order: received * 1e6 / max(1, now.Sub(s.since).Microseconds())}
	}
	began, waitsSince := s.conn.Began(), s.waitsSince()
	inLine := waitsSince.IsZero() || began.IsZero() && now.Sub(waitsSince) < firstMessageTime
	place := s.conn.Order()
	if place.IsZero() {
		place = s.since // it has only just come
	}
	spare := min(0, manySockets-len(*s.own))
	switch {
	case s.parting:
		return closingRank{math.MinInt, idleParting, s.since.UnixNano()}
	case spare < 0 && s.conn.HasPaid():
		return closingRank{spare, idlePaid, cmp.Or(waitsSince, now).UnixNano()}
	case !began.IsZero() && now.Sub(began) < answerTime:
		return closingRank{spare, idleServed, began.UnixNano()}
	case inLine:
		return closingRank{spare, idleInLine, -place.UnixNano()}
	case began.IsZero():
		return closingRank{math.MinInt, idleSilent, waitsSince.UnixNano()}
	default:
		return closingRank{spare, idleUnused, waitsSince.UnixNano()}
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
