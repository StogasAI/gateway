package stogashttp

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	confidentialruntime "github.com/maximhq/bifrost/transports/stogas/confidential/runtime"
	"github.com/maximhq/bifrost/transports/stogas/ingress"
	proxyproto "github.com/pires/go-proxyproto"
	"golang.org/x/net/http2"
)

// testSocket is a connection from one of many addresses.
func testSocket(t *testing.T, turns *ingress.Turns, address int) (conn *ingressTLSConn, peer net.Conn, client ingress.Client) {
	peer, server := net.Pipe()
	t.Cleanup(func() { _ = peer.Close(); _ = server.Close() })
	return testConn(turns, server, &tls.Config{}), peer, ingress.At(testAddress(address))
}

func testConn(turns *ingress.Turns, socket net.Conn, config *tls.Config) *ingressTLSConn {
	conn := &ingressTLSConn{Conn: turns.Server(socket, ingress.ForClients(config))}
	conn.Ended = conn.releaseMemory
	return conn
}

// testAddress is one of a client in a network of its own.
func testAddress(number int) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(1 + number>>8), byte(number), 2, 1})
}

// listen has the gateway wait for what the client of a socket sends first. Until then the client
// waits for the gateway.
func listen(t *testing.T, conn *ingressTLSConn, address int) {
	go conn.Start(t.Context(), testAddress(address))
	for conn.WaitsSince().IsZero() {
		time.Sleep(time.Microsecond)
	}
}

func TestMemoryPressureClosesOldestSocketWithoutRequest(t *testing.T) {
	memory := &requestMemoryAdmission{budget: budgetToStart(3 * connectionRetainedBytes)}
	turns := ingress.NewTurns()
	var sockets clientSockets
	open := func(address int) (*ingressTLSConn, net.Conn) {
		conn, peer, client := testSocket(t, turns, address)
		release, ok := memory.confidentialReservation(connectionRetainedBytes)()
		if !ok || !conn.hold(release) {
			t.Fatal("socket admission failed")
		}
		sockets.track(conn, client)
		listen(t, conn, address)
		return conn, peer
	}
	closed := func(peer net.Conn) bool {
		_ = peer.SetReadDeadline(time.Now().Add(time.Second))
		_, err := peer.Read(make([]byte, 1))
		return errors.Is(err, io.EOF)
	}
	running, runningPeer := open(1)
	reading, readingPeer := open(2)
	waiting, waitingPeer := open(3)
	time.Sleep(firstMessageTime)
	sockets.busy(running)
	// Request headers still arriving do not protect a socket.
	sockets.observe(reading, http.StateActive)
	if sockets.reclaim() != connectionRetainedBytes || !closed(readingPeer) {
		t.Fatal("pressure did not close the oldest socket without a request")
	}
	if sockets.reclaim() != connectionRetainedBytes || !closed(waitingPeer) {
		t.Fatal("pressure skipped a socket without a request")
	}
	if sockets.reclaim() != 0 || memory.reserved.Load() != connectionRetainedBytes {
		t.Fatal("pressure closed a socket running a request")
	}
	sockets.observe(running, http.StateIdle)
	// A repeated idle report must not move the socket or add an entry.
	sockets.observe(running, http.StateIdle)
	if sockets.reclaim() != connectionRetainedBytes || !closed(runningPeer) || sockets.reclaim() != 0 {
		t.Fatal("finished request kept its socket from reclaim")
	}
	// net/http closes evicted sockets again later; memory returns only once.
	for _, conn := range []*ingressTLSConn{running, reading, waiting} {
		_ = conn.Close()
		sockets.observe(conn, http.StateClosed)
	}
	if memory.reserved.Load() != 0 || sockets.idle.closed != 3 || !untracked(&sockets) {
		t.Fatal("socket tracking or memory leaked")
	}
}

func untracked(sockets *clientSockets) bool {
	tracked := len(sockets.all)
	for _, kind := range []*socketKind{&sockets.idle, &sockets.unpaid} {
		for _, group := range []*socketGroup{&kind.customers, &kind.strangers} {
			tracked += len(group.all) + len(group.clients)
		}
	}
	return tracked == 0
}

// Opening sockets is free, so those of clients that never paid for a request close before those of
// customers. A few of them stay, because new clients are opening those.
func TestSocketsOfCustomersCloseLast(t *testing.T) {
	turns := ingress.NewTurns()
	var sockets clientSockets
	addresses := 0
	open := func(paid bool) *ingressTLSConn {
		addresses++
		conn, _, client := testSocket(t, turns, addresses)
		sockets.track(conn, client)
		sockets.busy(conn)
		if paid {
			conn.Serves("customer")
		}
		sockets.observe(conn, http.StateIdle)
		return conn
	}
	closed := func(conn *ingressTLSConn) bool { return sockets.all[conn] == nil }
	customers := []*ingressTLSConn{open(true), open(true)}
	strangers := make([]*ingressTLSConn, protectedSockets+2)
	for i := range strangers {
		strangers[i] = open(false)
	}
	sockets.busy(customers[0])
	for range 2 {
		if sockets.reclaim() != connectionRetainedBytes || closed(customers[1]) {
			t.Fatal("a customer's socket closed before those of strangers")
		}
	}
	if sockets.reclaim() != connectionRetainedBytes || !closed(customers[1]) || len(sockets.idle.strangers.all) != protectedSockets {
		t.Fatal("pressure closed the few sockets that new clients may be opening")
	}
	// No customer's socket is idle, so even those go.
	if sockets.reclaim() != connectionRetainedBytes || len(sockets.idle.strangers.all) != protectedSockets-1 || closed(customers[0]) {
		t.Fatal("pressure closed a socket that runs a request, or none")
	}
	// A customer's socket stays one after requests that cost nothing.
	sockets.observe(customers[0], http.StateIdle)
	sockets.busy(customers[0])
	sockets.observe(customers[0], http.StateIdle)
	if len(sockets.idle.customers.all) != 1 || len(sockets.idle.strangers.all) != protectedSockets-1 {
		t.Fatalf("%d sockets of customers and %d others", len(sockets.idle.customers.all), len(sockets.idle.strangers.all))
	}
	for conn := range sockets.all {
		sockets.observe(conn, http.StateClosed)
		sockets.ended(conn)
	}
	// What a request of a closed socket does later changes nothing.
	sockets.busy(customers[0])
	sockets.observe(customers[0], http.StateIdle)
	if sockets.idle.closed != 4 || !untracked(&sockets) {
		t.Fatal("socket tracking leaked")
	}
}

// idleLimit opens many sockets at once.
type idleLimit struct {
	t     *testing.T
	turns *ingress.Turns
	clientSockets
}

// everyone is a flood from so many addresses that none of them has many sockets.
func everyone() []int {
	addresses := make([]int, 10_000)
	for i := range addresses {
		addresses[i] = i
	}
	return addresses
}

// open tracks sockets of an organization or, without one, of its addresses in turn, as fast as the load
// balancer opens them. Those of clients that send nothing wait for them, and in the others the
// clients wait for the gateway.
func (l *idleLimit) open(count int, silent bool, organization string, addresses ...int) (conns []*ingressTLSConn) {
	for i := range count {
		address := addresses[i%len(addresses)]
		conn, _, client := testSocket(l.t, l.turns, address)
		if organization != "" {
			client = ingress.Payer(organization)
		}
		l.track(conn, client)
		if silent && l.all[conn] != nil {
			listen(l.t, conn, address)
		}
		conns = append(conns, conn)
		time.Sleep(time.Second / 8000)
	}
	return conns
}

// greet opens a socket and has the gateway answer the first message of its handshake. The client
// finishes that only if it is told to.
func (l *idleLimit) greet(address int, finish bool) *ingressTLSConn {
	peer, server := net.Pipe()
	l.t.Cleanup(func() { _ = peer.Close(); _ = server.Close() })
	conn := testConn(l.turns, server, &tls.Config{GetCertificate: testCertificateStore(l.t).Certificate})
	l.track(conn, ingress.At(testAddress(address)))
	go func() {
		if conn.Start(l.t.Context(), testAddress(address)) == nil {
			_, _ = conn.Read(make([]byte, 1))
		}
	}()
	config := &tls.Config{InsecureSkipVerify: true}
	if !finish {
		config.VerifyConnection = func(tls.ConnectionState) error {
			<-l.t.Context().Done()
			return l.t.Context().Err()
		}
	}
	go tls.Client(peer, config).HandshakeContext(l.t.Context())
	for conn.Began().IsZero() || conn.WaitsSince().IsZero() {
		if l.all[conn] == nil {
			l.t.Fatal("the new socket itself had to close")
		}
		time.Sleep(time.Microsecond)
	}
	return conn
}

func (l *idleLimit) count(conns ...*ingressTLSConn) (open int) {
	for _, conn := range conns {
		if l.all[conn] != nil {
			open++
		}
	}
	return open
}

func (l *idleLimit) stay(what string, conns ...*ingressTLSConn) {
	l.t.Helper()
	if got := l.count(conns...); got != len(conns) {
		l.t.Errorf("%d of %d %s stay open", got, len(conns), what)
	}
}

func (l *idleLimit) closeAll() {
	l.t.Helper()
	if len(l.all) != maxUnpaidSockets {
		l.t.Errorf("%d sockets stay", len(l.all))
	}
	for conn := range l.all {
		conn.(*ingressTLSConn).Reset()
		l.observe(conn, http.StateClosed)
		l.ended(conn)
	}
	if !untracked(&l.clientSockets) {
		l.t.Fatal("socket tracking leaked")
	}
}

func testIdleLimit(t *testing.T, test func(*testing.T, *idleLimit)) {
	synctest.Test(t, func(t *testing.T) {
		turns := ingress.NewTurns()
		test(t, &idleLimit{t: t, turns: turns})
	})
}

// takePlaces has others hold all places that strangers may have for key exchanges.
func (l *idleLimit) takePlaces() (leave func()) {
	var places []func()
	for {
		ctx, cancel := context.WithTimeout(l.t.Context(), time.Millisecond)
		place, err := l.turns.Enter(ctx, ingress.Caller{Client: ingress.At(netip.MustParseAddr("192.0.2.1"))}, ingress.Setup)
		if cancel(); err != nil {
			return func() {
				for _, leave := range places {
					leave()
				}
			}
		}
		places = append(places, place)
	}
}

// wait opens a socket whose client waits for its key exchange, or has done so in vain in the end.
func (l *idleLimit) wait(address int) (conn *ingressTLSConn, result <-chan error) {
	conn, peer, client := testSocket(l.t, l.turns, address)
	l.track(conn, client)
	ended := make(chan error, 1)
	go func() { ended <- conn.Start(l.t.Context(), testAddress(address)) }()
	go tls.Client(peer, &tls.Config{InsecureSkipVerify: true}).HandshakeContext(l.t.Context())
	time.Sleep(time.Millisecond)
	return conn, ended
}

func TestTheOrderInWhichIdleSocketsClose(t *testing.T) {
	testIdleLimit(t, func(t *testing.T, l *idleLimit) {
		silent := func(address int) *ingressTLSConn {
			defer time.Sleep(time.Millisecond)
			return l.open(1, true, "", address)[0]
		}
		greet := func(address int, finish bool) *ingressTLSConn {
			defer time.Sleep(time.Millisecond)
			return l.greet(address, finish)
		}
		const tried, busy, cameBefore = 1, 2, 11
		leave := l.takePlaces()
		if _, result := l.wait(tried); !errors.Is(<-result, ingress.ErrBusy) {
			t.Fatal("a handshake found a place")
		}
		leave()
		silent(cameBefore)
		partingOld, partingNew := greet(14, true), greet(busy, true)
		usedLately := greet(13, true) // which has asked for the next request since
		unusedOld, unusedNew, unusedOfMany := greet(3, true), greet(4, false), greet(busy, true)
		l.busy(usedLately)
		l.observe(usedLately, http.StateIdle)
		silentOld, silentNew := silent(7), silent(8)
		time.Sleep(answerTime)
		servedOld, servedNew := greet(9, false), greet(10, true)
		leave = l.takePlaces()
		inLineTried, _ := l.wait(tried)
		inLineCameBefore, _ := l.wait(cameBefore)
		inLineEarly, _ := l.wait(5)
		inLineLate, _ := l.wait(6)
		inLineOfMany := l.open(manySockets, false, "", busy)[0]
		justOpened := silent(12)
		l.busy(partingNew)
		for _, parting := range []*ingressTLSConn{partingNew, partingOld} {
			l.observe(parting, http.StateClosed)
		}
		order := []*ingressTLSConn{
			partingOld, partingNew, silentOld, silentNew, unusedOfMany, inLineOfMany, unusedOld, unusedNew, usedLately,
			inLineTried, inLineCameBefore, justOpened, inLineLate, inLineEarly, servedOld, servedNew,
		}
		now := time.Now()
		for i, first := range order {
			for j, second := range order {
				if got := l.all[first].closes(now).compare(l.all[second].closes(now)); got != cmp.Compare(i, j) {
					t.Errorf("socket %d compares to %d as %d", i, j, got)
				}
			}
		}
		leave()
	})
}

const idleFlood = 3 * maxUnpaidSockets

// Whoever opens sockets only to leave them idle displaces their own. Nobody loses a place in line,
// and nobody a handshake for which the gateway has just worked.
func TestIdleSocketsHaveALimit(t *testing.T) {
	testIdleLimit(t, func(t *testing.T, l *idleLimit) {
		customers := l.open(500, true, "customer", 0)
		inLine := l.open(100, false, "", everyone()[idleFlood:]...)
		silent := l.open(maxUnpaidSockets, true, "", everyone()...)
		served := []*ingressTLSConn{l.greet(1, true), l.greet(2, false)}
		silent = append(silent, l.open(idleFlood, true, "", everyone()...)...)
		l.stay("customers", customers...)
		l.stay("clients in line", inLine...)
		l.stay("clients that go on with their handshake", served...)
		l.stay("newest silent sockets", silent[len(silent)-500:]...)
		// So many wait for the gateway that all others have to go, and then those that came last.
		served = []*ingressTLSConn{l.greet(3, true), l.greet(4, false)}
		l.open(idleFlood, false, "", everyone()...)
		l.stay("customers", customers...)
		l.stay("clients at the front of the line", inLine...)
		l.stay("clients that go on with their handshake", served...)
		if open := l.count(silent...); open != 0 {
			t.Fatalf("%d silent sockets stay", open)
		}
		// A client that has not gone on by now is as good as silent.
		time.Sleep(answerTime)
		l.open(idleFlood, false, "", everyone()...)
		if l.count(served...) != 0 {
			t.Fatal("a handshake that stands still keeps its socket")
		}
		l.stay("clients at the front of the line", inLine...)
		l.closeAll()
	})
}

// One address or one customer with more sockets than all others together loses its own, whatever
// these wait for.
func TestWhoeverHasManySocketsLosesTheirOwn(t *testing.T) {
	testIdleLimit(t, func(t *testing.T, l *idleLimit) {
		quiet := l.greet(10_001, true)
		quiet.Serves("quiet")
		l.busy(quiet)
		l.observe(quiet, http.StateIdle)
		time.Sleep(answerTime)
		newcomers := l.open(protectedSockets, false, "", everyone()...)
		served := l.greet(10_000, true)
		l.open(idleFlood, false, "", 10_000)
		l.stay("clients in line beside an address with many", newcomers...)
		l.stay("handshakes for which the gateway has just worked", served)
		small := l.open(manySockets, false, "small", 0)
		used := l.greet(10_002, true)
		used.Serves("large")
		l.busy(used)
		l.observe(used, http.StateIdle)
		time.Sleep(answerTime)
		l.open(idleFlood, false, "large", 0)
		l.stay("sockets of a small customer", small...)
		l.stay("sockets that a customer has used", quiet)
		if len(l.idle.strangers.all) != protectedSockets {
			t.Fatalf("%d sockets of strangers stay", len(l.idle.strangers.all))
		}
		l.closeAll()
	})
}

// Many people may share an address. Of their sockets those close first that cost them the least, even
// if most sockets here are of others.
func TestOfManySocketsTheIdlestCloseFirst(t *testing.T) {
	testIdleLimit(t, func(t *testing.T, l *idleLimit) {
		const office = 10_000
		greet := func(count int) (conns []*ingressTLSConn) {
			for range count {
				conns = append(conns, l.greet(office, true))
			}
			return conns
		}
		unused := greet(80)
		time.Sleep(answerTime)
		served := greet(20)
		l.open(maxUnpaidSockets+200, false, "", everyone()...)
		l.stay("handshakes for which the gateway has just worked", served...)
		if left := l.count(unused...); left+len(served) > manySockets {
			t.Fatalf("%d unused sockets stay", left)
		}
		l.closeAll()
	})
}

// run opens sockets on which a request runs, of which some records of 16 KB have come.
func (l *idleLimit) run(count, records int, organization string) (conns []*ingressTLSConn) {
	upload := bytes.Repeat(append([]byte{23, 3, 3, 64, 0}, make([]byte, 16<<10)...), records)
	for range count {
		conn, peer, client := testSocket(l.t, l.turns, 0)
		if organization != "" {
			conn.Serves(organization)
		}
		l.track(conn, client)
		l.busy(conn)
		go peer.Write(upload)
		if _, err := io.ReadFull(conn.NetConn(), make([]byte, len(upload))); err != nil {
			l.t.Fatal(err)
		}
		conns = append(conns, conn)
		time.Sleep(time.Second / 8000)
	}
	return conns
}

// Whoever sends the least of a request that nobody has paid for loses the connection first, and
// customers last. Idle connections and paid requests have nothing to do with that.
func TestUnpaidRequestsHaveALimit(t *testing.T) {
	testIdleLimit(t, func(t *testing.T, l *idleLimit) {
		idle := l.open(100, true, "", everyone()[idleFlood:]...)
		customers := l.run(100, 0, "customer")
		uploads := l.run(20, 64, "")
		paid := l.run(1, 0, "")
		l.hold(paid[0])
		l.hold(paid[0])
		l.release(paid[0]) // another request on it still runs
		silent := l.run(idleFlood, 0, "")
		l.stay("idle sockets", idle...)
		l.stay("customers", customers...)
		l.stay("uploads", uploads...)
		l.stay("sockets with a paid request", paid...)
		l.stay("newest requests", silent[len(silent)-500:]...)
		if unpaid := len(l.unpaid.customers.all) + len(l.unpaid.strangers.all); unpaid != maxUnpaidSockets || len(l.all) != unpaid+len(idle)+len(paid) {
			t.Fatalf("%d sockets with unpaid requests stay, and %d in all", unpaid, len(l.all))
		}
		if l.unpaid.closed != idleFlood+100+20-maxUnpaidSockets || l.idle.closed != 0 {
			t.Fatalf("%d sockets with requests closed, and %d idle ones", l.unpaid.closed, l.idle.closed)
		}
		// Without a payment one counts as the others do, and what came with earlier requests for nothing.
		l.release(paid[0])
		for _, conn := range uploads {
			l.observe(conn, http.StateIdle)
			l.busy(conn)
		}
		again := l.run(idleFlood, 0, "")
		if old := l.count(slices.Concat(paid, uploads, silent)...); old != 0 {
			t.Fatalf("%d old requests stay before new ones", old)
		}
		// Customers have one place that strangers want, and lose their own beyond that.
		l.run(idleFlood, 0, "customer")
		if strangers := len(l.unpaid.strangers.all); strangers != protectedSockets {
			t.Fatalf("%d requests of strangers stay", strangers)
		}
		for _, conn := range again {
			l.observe(conn, http.StateIdle)
			l.observe(conn, http.StateIdle)
		}
		if len(l.unpaid.strangers.all) != 0 || len(l.idle.strangers.all) != len(idle)+protectedSockets {
			t.Fatalf("%d requests of strangers run, and %d of their sockets are idle", len(l.unpaid.strangers.all), len(l.idle.strangers.all))
		}
		for conn := range l.all {
			l.hold(conn)
			conn.(*ingressTLSConn).Reset()
			l.observe(conn, http.StateClosed)
			l.ended(conn)
			l.release(conn)
		}
		if !untracked(&l.clientSockets) {
			t.Fatal("socket tracking leaked")
		}
	})
}

// A client that stops in the middle of a request, or does not read an answer, holds a connection as
// long as one that says nothing. All of these make room for others, and nothing else does.
func TestStalledRequestsMakeRoom(t *testing.T) {
	answer := make(chan struct{})
	gateway, dial := handlingGateway(t, 8<<30, func(gateway *Server, ctx *requestContext) {
		switch ctx.request.URL.Path {
		case "/upload":
			if _, err := io.Copy(io.Discard, ctx.request.Body); err == nil {
				t.Error("an upload looks complete")
			}
		case "/refused":
			ctx.writer.WriteHeader(http.StatusUnauthorized)
		case "/unread":
			for range 1024 {
				if _, err := ctx.writer.Write(make([]byte, 64<<10)); err != nil {
					return
				}
			}
			t.Error("a client got what it did not read")
		case "/paid":
			gateway.markHeld(ctx, "customer")
			<-answer
			gateway.writeResponse(ctx, http.StatusOK, []byte("ok"))
			gateway.markPaid(ctx, "customer")
		}
	})
	connect := func(protocol, begin string) *tls.Conn {
		raw, err := dial(t.Context(), "192.0.2.50:1000")
		if err != nil {
			t.Fatal(err)
		}
		conn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{protocol}})
		t.Cleanup(func() { _ = conn.Close() })
		if _, err := io.WriteString(conn, begin); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	frames := bytes.NewBufferString(http2.ClientPreface)
	framer, fields := http2.NewFramer(frames, nil), floodFields("/upload")
	if err := errors.Join(framer.WriteSettings(), framer.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: fields, EndHeaders: true}), framer.WriteData(1, false, []byte("part"))); err != nil {
		t.Fatal(err)
	}
	paid := connect("http/1.1", "GET /free HTTP/1.1\r\nHost: a\r\n\r\nGET /paid HTTP/1.1\r\nHost: a\r\n\r\n")
	stalled := map[string]*tls.Conn{
		"an upload over HTTP/1.1": connect("http/1.1", "POST /upload HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\npart"),
		"an upload over HTTP/2":   connect("h2", frames.String()),
		"a refused upload":        connect("http/1.1", "POST /refused HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\npart"),
		"an answer":               connect("http/1.1", "GET /unread HTTP/1.1\r\nHost: a\r\n\r\n"),
	}
	sockets := &gateway.clientSockets
	unpaid := func() (count int) {
		sockets.mu.Lock()
		defer sockets.mu.Unlock()
		return len(sockets.unpaid.strangers.all) + len(sockets.unpaid.customers.all)
	}
	eventually(t, "each stalled request counts", func() bool { return unpaid() == len(stalled) })
	for range stalled {
		sockets.mu.Lock()
		socket := sockets.remove(&sockets.unpaid)
		sockets.mu.Unlock()
		if socket.evict() == 0 {
			t.Fatal("no socket closed")
		}
	}
	for name, conn := range stalled {
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		var timeout net.Error
		if _, err := io.Copy(io.Discard, conn.NetConn()); errors.As(err, &timeout) && timeout.Timeout() {
			t.Error(name, " keeps its connection")
		}
	}
	close(answer)
	answers := bufio.NewReader(paid)
	for _, request := range []string{"a free", "a paid"} {
		response, err := http.ReadResponse(answers, nil)
		if err != nil || response.StatusCode != http.StatusOK {
			t.Fatal(request, " request lost its connection: ", response, err)
		}
		_, _ = io.Copy(io.Discard, response.Body)
	}
	eventually(t, "the connection of the paid request rests", func() bool {
		sockets.mu.Lock()
		defer sockets.mu.Unlock()
		return len(sockets.all) == 1 && len(sockets.idle.customers.all) == 1
	})
}

// The load balancer has no place for others until a client has closed its connection too. So a socket
// that the gateway is done with counts until then, or until the gateway needs its place.
func TestASocketCountsUntilItsClientHasClosed(t *testing.T) {
	frames := bytes.NewBufferString(http2.ClientPreface)
	framer := http2.NewFramer(frames, nil)
	if err := errors.Join(framer.WriteSettings(), framer.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: floodFields("/"), EndStream: true, EndHeaders: true})); err != nil {
		t.Fatal(err)
	}
	request := "GET / HTTP/1.1\r\nHost: a\r\n\r\n"
	for name, test := range map[string]struct {
		protocol, request string
		drains, shutsDown bool
	}{
		"a last request over HTTP/1.1": {protocol: "http/1.1", request: "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n"},
		"a drain over HTTP/1.1":        {protocol: "http/1.1", request: request, drains: true},
		"a drain over HTTP/2":          {protocol: "h2", request: frames.String(), drains: true},
		"the end of a drain, HTTP/1.1": {protocol: "http/1.1", request: request, shutsDown: true},
		"the end of a drain, HTTP/2":   {protocol: "h2", request: frames.String(), shutsDown: true},
	} {
		for _, closes := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, closed by its client: %t", name, closes), func(t *testing.T) {
				gateway, dial := listeningGateway(t, 8<<30, []byte("ok"))
				if test.drains {
					gateway.requests.leave()
				}
				sockets := &gateway.clientSockets
				raw, err := dial(t.Context(), "192.0.2.50:1000")
				if err != nil {
					t.Fatal(err)
				}
				conn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{test.protocol}})
				defer conn.Close()
				if _, err := io.WriteString(conn, test.request); err != nil {
					t.Fatal(err)
				}
				for data, answer := make([]byte, 4<<10), []byte(nil); !bytes.Contains(answer, []byte("ok")); {
					n, err := conn.Read(data)
					if err != nil {
						t.Fatalf("the client got %q and %v", answer, err)
					}
					answer = append(answer, data[:n]...)
				}
				if test.shutsDown {
					go func() { _ = gateway.server.Shutdown(t.Context()) }()
				}
				if _, err := io.ReadAll(conn); err != nil {
					t.Fatal(err)
				}
				eventually(t, "the gateway is done with the socket", func() bool {
					sockets.mu.Lock()
					defer sockets.mu.Unlock()
					return len(sockets.idle.strangers.all) == 1 && sockets.idle.strangers.all[0].parting
				})
				time.Sleep(50 * time.Millisecond)
				if gateway.publicConnections.open.Load() != 1 || gateway.memory.reserved.Load() != connectionRetainedBytes {
					t.Fatalf("%d sockets and %d bytes count", gateway.publicConnections.open.Load(), gateway.memory.reserved.Load())
				}
				if closes {
					_ = conn.Close()
				} else {
					if sockets.reclaim() != connectionRetainedBytes {
						t.Fatal("the socket makes no room")
					}
					if _, err := raw.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
						t.Fatalf("the socket ended with %v", err)
					}
				}
				eventually(t, "the socket ends", func() bool {
					sockets.mu.Lock()
					defer sockets.mu.Unlock()
					return untracked(sockets) && gateway.publicConnections.open.Load() == 0 && gateway.memory.reserved.Load() == 0
				})
			})
		}
	}
}

// A hold makes nobody a customer, because it is free while the request fails. Whose first request
// settles is one from then on, and its next ones are a customer's from the hold on, wherever they come
// from.
func TestWhoeverPaysIsACustomer(t *testing.T) {
	asked, answer := make(chan *requestContext), make(chan struct{})
	gateway, dial := handlingGateway(t, 8<<30, func(gateway *Server, ctx *requestContext) {
		gateway.markHeld(ctx, ctx.request.URL.Path)
		asked <- ctx
		<-answer
	})
	sockets := &gateway.clientSockets
	customer := func(ctx *requestContext, source string) bool {
		client := ingressConn(ctx.request.Context()).Client()
		if known := gateway.turns.Known(ingress.At(netip.MustParseAddr(source))); known.Customer() != client.Customer() {
			t.Fatalf("the connection belongs to %v, and its address to %v", client, known)
		}
		return client.Customer()
	}
	resting := func(group *socketGroup, more int) func() bool {
		sockets.mu.Lock()
		defer sockets.mu.Unlock()
		want := len(group.all) + more
		return func() bool {
			sockets.mu.Lock()
			defer sockets.mu.Unlock()
			return len(group.all) == want
		}
	}
	for _, test := range []struct {
		source, organization string
		held, settles        bool
	}{
		{source: "192.0.2.10", organization: "/failing"},
		{source: "192.0.2.10", organization: "/failing"},
		{source: "192.0.2.11", organization: "/paying", settles: true},
		{source: "192.0.2.11", organization: "/paying", held: true, settles: true},
		{source: "192.0.2.12", organization: "/paying", held: true},
		{source: "192.0.2.10", organization: "/failing"},
	} {
		transport := &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx, test.source+":1000") },
		}
		t.Cleanup(transport.CloseIdleConnections)
		done := make(chan error, 1)
		go func() {
			response, err := (&http.Client{Transport: transport, Timeout: 20 * time.Second}).Get("https://gateway.test" + test.organization)
			if err == nil {
				err = response.Body.Close()
			}
			done <- err
		}()
		ctx := <-asked
		if customer(ctx, test.source) != test.held {
			t.Fatalf("a request of %s from %s is a customer's before it settles: %t", test.organization, test.source, !test.held)
		}
		group := &sockets.idle.strangers
		if test.held {
			group = &sockets.idle.customers
		}
		rests := resting(group, 1)
		answer <- struct{}{}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		eventually(t, "the socket rests", rests)
		if test.settles {
			moved := resting(&sockets.idle.customers, 1)
			if test.held {
				moved = resting(&sockets.idle.customers, 0)
			}
			gateway.markPaid(ctx, test.organization)
			if !moved() || !customer(ctx, test.source) {
				t.Fatalf("%s paid from %s and is no customer", test.organization, test.source)
			}
		}
	}
	if strangers, customers := len(sockets.idle.strangers.all), len(sockets.idle.customers.all); strangers != 3 || customers != 3 {
		t.Fatalf("sockets of %d strangers and %d customers rest", strangers, customers)
	}
}

// Of a customer's connections, the one whose requests are paid comes before one on which they end for
// nothing, because the gateway refused them or they failed after their hold.
func TestAConnectionThatPaysComesFirst(t *testing.T) {
	for _, ends := range []string{"/refused", "/failed"} {
		t.Run(ends, func(t *testing.T) {
			checked := make(chan string, 2)
			gateway, dial := handlingGateway(t, 8<<30, func(gateway *Server, ctx *requestContext) {
				switch path := ctx.request.URL.Path; path {
				case "/paid":
					gateway.markHeld(ctx, "customer")
					gateway.markPaid(ctx, "customer")
				case "/refused":
					ctx.writer.WriteHeader(http.StatusUnauthorized)
				case "/failed":
					gateway.markHeld(ctx, "customer")
					gateway.finalizeState(&providerRun{client: ctx, state: stogas.NewState(&catalog.ResolvedRequest{}, "")}, schemas.NewBifrostContext(t.Context(), schemas.NoDeadline), nil)
				default:
					if err := gateway.turns.Run(t.Context(), ingressConn(ctx.request.Context()).Caller(), ingress.FirstTurn, func() { checked <- path }); err != nil {
						t.Error(err)
					}
				}
			})
			connect := func(source string) (get func(paths ...string)) {
				transport := &http.Transport{
					TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true,
					DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx, source) },
				}
				t.Cleanup(transport.CloseIdleConnections)
				return func(paths ...string) {
					for _, path := range paths {
						response, err := (&http.Client{Transport: transport, Timeout: 20 * time.Second}).Get("https://gateway.test" + path)
						if err != nil {
							t.Error(err)
							return
						}
						_ = response.Body.Close()
					}
				}
			}
			vain, pays := connect("192.0.2.1:1000"), connect("192.0.2.2:1000")
			vain("/paid", ends)
			pays("/paid", ends, "/paid")
			exchanges := func() ingress.ExchangeDiagnostics { return gateway.turns.Diagnostics().KeyExchanges }
			var leave []func()
			for range exchanges().Places {
				left, err := gateway.turns.Enter(t.Context(), ingress.Caller{Client: ingress.Payer("other")}, ingress.Setup)
				if err != nil {
					t.Fatal(err)
				}
				leave = append(leave, left)
			}
			var answered sync.WaitGroup
			for waiting, get := range []func(...string){vain, pays} {
				answered.Go(func() { get([]string{"/vain", "/pays"}[waiting]) })
				eventually(t, "the check waits", func() bool { return exchanges().Customers.Waiting == waiting+1 })
			}
			// The one that comes first gives its place to the other.
			leave[0]()
			if first, second := <-checked, <-checked; first != "/pays" {
				t.Errorf("%s came before %s", first, second)
			}
			for _, leave := range leave[1:] {
				leave()
			}
			answered.Wait()
		})
	}
}

// slowSocket takes long to close, as many sockets that close at once do.
type slowSocket struct {
	net.Conn
	closing chan struct{}
}

func (s *slowSocket) Close() error {
	<-s.closing
	return s.Conn.Close()
}

func TestNobodyWaitsForASocketToClose(t *testing.T) {
	var sockets clientSockets
	peer, server := net.Pipe()
	slow := &slowSocket{Conn: server, closing: make(chan struct{})}
	conn := testConn(ingress.NewTurns(), slow, &tls.Config{})
	freed := make(chan struct{})
	conn.hold(func() { close(freed) })
	sockets.track(conn, ingress.Client{})
	if sockets.reclaim() != connectionRetainedBytes {
		t.Fatal("no socket closed")
	}
	<-freed
	close(slow.closing)
	_ = peer.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatal("the socket stayed open", err)
	}
}

// listeningGateway answers every request with some bytes.
func listeningGateway(t *testing.T, memory int64, answer []byte) (*Server, func(ctx context.Context, source string) (net.Conn, error)) {
	return handlingGateway(t, memory, func(gateway *Server, ctx *requestContext) {
		gateway.writeResponse(ctx, http.StatusOK, answer)
	})
}

// handlingGateway handles every request as the test wants, and returns how to open a socket from a
// source address.
func handlingGateway(t *testing.T, memory int64, handle func(*Server, *requestContext)) (*Server, func(ctx context.Context, source string) (net.Conn, error)) {
	gateway := &Server{
		config: stogas.Config{Confidential: stogas.ConfidentialConfig{Environment: "staging"}},
		secure: &confidentialruntime.Runtime{Certs: testCertificateStore(t)},
		memory: &requestMemoryAdmission{budget: budgetToStart(memory)}, requests: newRequestDrain(),
	}
	gateway.memory.reclaim = gateway.reclaimIdleMemory
	gateway.routes()
	gateway.server.Handler = requestHandler(gateway.publicRequests(func(ctx *requestContext) { handle(gateway, ctx) }))
	listener := testListener(t)
	t.Cleanup(func() { _ = gateway.server.Close() })
	go func() { _ = gateway.server.Serve(gateway.wrapListener(listener)) }()
	return gateway, func(ctx context.Context, source string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", listener.Addr().String())
		if err != nil {
			return nil, err
		}
		address, _ := net.ResolveTCPAddr("tcp", source)
		if _, err := proxyproto.HeaderProxyFromAddrs(2, address, conn.RemoteAddr()).WriteTo(conn); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return conn, nil
	}
}

// ask sends a request on a socket of its own and returns the answer without its padding.
func ask(http2 bool, dial func(ctx context.Context) (net.Conn, error)) (answer []byte, err error) {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: http2,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx) },
	}
	defer transport.CloseIdleConnections()
	response, err := (&http.Client{Transport: transport, Timeout: 20 * time.Second}).Get("https://gateway.test")
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	answer, err = io.ReadAll(response.Body)
	return bytes.TrimRight(answer, " "), err
}

func eventually(t *testing.T, what string, done func() bool) {
	t.Helper()
	for start := time.Now(); !done(); time.Sleep(time.Millisecond) {
		if time.Since(start) > 10*time.Second {
			t.Fatal("never happened: " + what)
		}
	}
}

func TestStalledSocketsCannotKeepClientsOut(t *testing.T) {
	// Room for two sockets and one request.
	gateway, dial := listeningGateway(t, 2*connectionRetainedBytes+requestRetainedBytes, []byte("ok"))
	// Sockets that send their PROXY header and never start TLS.
	stall := func(source string) net.Conn {
		conn, err := dial(t.Context(), source)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	open := func(conn net.Conn, wait time.Duration) bool {
		_ = conn.SetReadDeadline(time.Now().Add(wait))
		_, err := conn.Read(make([]byte, 1))
		var timeout net.Error
		return errors.As(err, &timeout) && timeout.Timeout()
	}
	// Each socket is charged and then ordered on its own goroutine, so wait until
	// a socket is ordered before opening the one that must be newer.
	ordered := func(sockets int) {
		eventually(t, "stalled sockets wait", func() bool {
			gateway.clientSockets.mu.Lock()
			defer gateway.clientSockets.mu.Unlock()
			return len(gateway.clientSockets.idle.strangers.all) == sockets
		})
	}
	oldest := stall("192.0.2.30:1000")
	ordered(1)
	newer := stall("192.0.2.31:1000")
	ordered(2)
	time.Sleep(firstMessageTime)
	if answer, err := ask(true, func(ctx context.Context) (net.Conn, error) { return dial(ctx, "192.0.2.50:1000") }); err != nil || string(answer) != "ok" {
		t.Fatalf("a client behind stalled sockets got %q: %v", answer, err)
	}
	if open(oldest, 2*time.Second) || !open(newer, 50*time.Millisecond) {
		t.Fatal("new client did not displace exactly the oldest stalled socket")
	}
}

// distantSocket is one whose client is far away: what the gateway sends arrives only once arrive closes.
type distantSocket struct {
	net.Conn
	arrive <-chan struct{}
}

func (s *distantSocket) Read(data []byte) (int, error) {
	<-s.arrive
	return s.Conn.Read(data)
}

// However many silent sockets come while a client's first message and the gateway's answer to it
// travel, they displace only each other.
func TestSilentSocketsCannotKeepDistantClientsOut(t *testing.T) {
	gateway, dial := listeningGateway(t, 8<<30, []byte("ok"))
	arrive, answered := make(chan struct{}), make(chan error, 1)
	go func() {
		answer, err := ask(true, func(ctx context.Context) (net.Conn, error) {
			conn, err := dial(ctx, "192.0.2.50:1000")
			if err != nil {
				return nil, err
			}
			return &distantSocket{Conn: conn, arrive: arrive}, nil
		})
		if err == nil && string(answer) != "ok" {
			err = fmt.Errorf("got %q", answer)
		}
		answered <- err
	}()
	sockets := &gateway.clientSockets
	eventually(t, "the client begins", func() bool {
		sockets.mu.Lock()
		defer sockets.mu.Unlock()
		for conn := range sockets.all {
			if !conn.(*ingressTLSConn).Began().IsZero() {
				return true
			}
		}
		return false
	})
	var flood sync.WaitGroup
	for worker := range 16 {
		flood.Go(func() {
			for i := range (maxUnpaidSockets + 1008) / 16 {
				conn, err := dial(t.Context(), fmt.Sprintf("10.%d.%d.%d:1000", worker, i>>8, i&255))
				if err != nil {
					t.Error(err)
					return
				}
				t.Cleanup(func() { _ = conn.Close() })
			}
		})
	}
	flood.Wait()
	eventually(t, "the silent sockets close each other", func() bool {
		sockets.mu.Lock()
		defer sockets.mu.Unlock()
		return sockets.idle.closed == 1009 && len(sockets.all) == maxUnpaidSockets
	})
	close(arrive)
	if err := <-answered; err != nil {
		t.Fatal(err)
	}
}
