package stogashttp

import (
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
	"sync"
	"testing"
	"testing/synctest"
	"time"

	stogas "github.com/maximhq/bifrost/transports/stogas"
	confidentialruntime "github.com/maximhq/bifrost/transports/stogas/confidential/runtime"
	"github.com/maximhq/bifrost/transports/stogas/ingress"
	proxyproto "github.com/pires/go-proxyproto"
)

// testSocket is a connection from one of many addresses.
func testSocket(t *testing.T, turns *ingress.Turns, address int) (conn *ingressTLSConn, peer net.Conn, client ingress.Client) {
	peer, server := net.Pipe()
	t.Cleanup(func() { _ = peer.Close(); _ = server.Close() })
	conn = &ingressTLSConn{Conn: turns.Server(server, ingress.ForClients(&tls.Config{}))}
	return conn, peer, ingress.At(testAddress(address))
}

func testAddress(number int) netip.Addr {
	return netip.AddrFrom4([4]byte{192, 0, byte(number >> 8), byte(number)})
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
	var idle idleConnections
	open := func(address int) (*ingressTLSConn, net.Conn) {
		conn, peer, client := testSocket(t, turns, address)
		release, ok := memory.confidentialReservation(connectionRetainedBytes)()
		if !ok || !conn.hold(release) {
			t.Fatal("socket admission failed")
		}
		idle.track(conn, client)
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
	idle.busy(withHTTPConnection(context.Background(), running))
	// Request headers still arriving do not protect a socket.
	idle.observe(reading, http.StateActive)
	if idle.reclaim() != connectionRetainedBytes || !closed(readingPeer) {
		t.Fatal("pressure did not close the oldest socket without a request")
	}
	if idle.reclaim() != connectionRetainedBytes || !closed(waitingPeer) {
		t.Fatal("pressure skipped a socket without a request")
	}
	if idle.reclaim() != 0 || memory.reserved.Load() != connectionRetainedBytes {
		t.Fatal("pressure closed a socket running a request")
	}
	idle.observe(running, http.StateIdle)
	// A repeated idle report must not move the socket or add an entry.
	idle.observe(running, http.StateIdle)
	if idle.reclaim() != connectionRetainedBytes || !closed(runningPeer) || idle.reclaim() != 0 {
		t.Fatal("finished request kept its socket from reclaim")
	}
	// net/http closes evicted sockets again later; memory returns only once.
	for _, conn := range []*ingressTLSConn{running, reading, waiting} {
		_ = conn.Close()
		idle.observe(conn, http.StateClosed)
	}
	if memory.reserved.Load() != 0 || idle.closed != 3 || !untracked(&idle) {
		t.Fatal("socket tracking or memory leaked")
	}
}

func untracked(idle *idleConnections) bool {
	return len(idle.sockets) == 0 && len(idle.customers.all) == 0 && len(idle.strangers.all) == 0 &&
		len(idle.customers.counts) == 0 && len(idle.strangers.counts) == 0
}

// Opening sockets is free, so those of clients that never paid for a request close before those of
// customers. A few of them stay, because new clients are opening those.
func TestSocketsOfCustomersCloseLast(t *testing.T) {
	turns := ingress.NewTurns()
	var idle idleConnections
	addresses := 0
	open := func(paid bool) *ingressTLSConn {
		addresses++
		conn, _, client := testSocket(t, turns, addresses)
		idle.track(conn, client)
		idle.busy(withHTTPConnection(t.Context(), conn))
		if paid {
			conn.Paid("customer")
		}
		idle.observe(conn, http.StateIdle)
		return conn
	}
	closed := func(conn *ingressTLSConn) bool { return idle.sockets[conn] == nil }
	customers := []*ingressTLSConn{open(true), open(true)}
	strangers := make([]*ingressTLSConn, protectedConnections+2)
	for i := range strangers {
		strangers[i] = open(false)
	}
	running := withHTTPConnection(t.Context(), customers[0])
	idle.busy(running)
	for range 2 {
		if idle.reclaim() != connectionRetainedBytes || closed(customers[1]) {
			t.Fatal("a customer's socket closed before those of strangers")
		}
	}
	if idle.reclaim() != connectionRetainedBytes || !closed(customers[1]) || len(idle.strangers.all) != protectedConnections {
		t.Fatal("pressure closed the few sockets that new clients may be opening")
	}
	// No customer's socket is idle, so even those go.
	if idle.reclaim() != connectionRetainedBytes || len(idle.strangers.all) != protectedConnections-1 || closed(customers[0]) {
		t.Fatal("pressure closed a socket that runs a request, or none")
	}
	// A customer's socket stays one after requests that cost nothing.
	idle.observe(customers[0], http.StateIdle)
	idle.busy(running)
	idle.observe(customers[0], http.StateIdle)
	if len(idle.customers.all) != 1 || len(idle.strangers.all) != protectedConnections-1 {
		t.Fatalf("%d sockets of customers and %d others", len(idle.customers.all), len(idle.strangers.all))
	}
	for conn := range idle.sockets {
		idle.observe(conn, http.StateClosed)
	}
	// What a request of a closed socket does later changes nothing.
	idle.busy(running)
	idle.observe(customers[0], http.StateIdle)
	if idle.closed != 4 || !untracked(&idle) {
		t.Fatal("socket tracking leaked")
	}
}

// idleLimit opens many sockets at once.
type idleLimit struct {
	t     *testing.T
	turns *ingress.Turns
	idleConnections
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
		if silent && l.sockets[conn] != nil {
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
	certificate, _ := testCertificateStore(l.t).ActiveTLSCertificate()
	conn := &ingressTLSConn{Conn: l.turns.Server(server, ingress.ForClients(&tls.Config{Certificates: []tls.Certificate{certificate}}))}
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
		time.Sleep(time.Microsecond)
	}
	return conn
}

func (l *idleLimit) count(conns ...*ingressTLSConn) (open int) {
	for _, conn := range conns {
		if l.sockets[conn] != nil {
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
	if len(l.sockets) != maxIdleConnections {
		l.t.Errorf("%d sockets stay", len(l.sockets))
	}
	for conn := range l.sockets {
		l.observe(conn, http.StateClosed)
	}
	if !untracked(&l.idleConnections) {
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
		place, err := l.turns.Enter(ctx, ingress.At(netip.MustParseAddr("192.0.2.1")), ingress.Setup)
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
		usedLately := greet(13, true) // which has asked for the next request since
		unusedOld, unusedNew, unusedOfMany := greet(3, true), greet(4, false), greet(busy, true)
		l.busy(withHTTPConnection(t.Context(), usedLately))
		l.observe(usedLately, http.StateIdle)
		silentOld, silentNew := silent(7), silent(8)
		time.Sleep(answerTime)
		servedOld, servedNew := greet(9, false), greet(10, true)
		leave = l.takePlaces()
		inLineTried, _ := l.wait(tried)
		inLineCameBefore, _ := l.wait(cameBefore)
		inLineEarly, _ := l.wait(5)
		inLineLate, _ := l.wait(6)
		inLineOfMany := l.open(manyConnections, false, "", busy)[0]
		justOpened := silent(12)
		order := []*ingressTLSConn{
			silentOld, silentNew, unusedOfMany, unusedOld, unusedNew, usedLately,
			inLineOfMany, inLineTried, inLineCameBefore, justOpened, inLineLate, inLineEarly, servedOld, servedNew,
		}
		now := time.Now()
		for i, first := range order {
			for j, second := range order {
				if got := l.sockets[first].closes(now).compare(l.sockets[second].closes(now)); got != cmp.Compare(i, j) {
					t.Errorf("socket %d compares to %d as %d", i, j, got)
				}
			}
		}
		leave()
	})
}

const idleFlood = 3 * maxIdleConnections

// Whoever opens sockets only to leave them idle displaces their own. Nobody loses a place in line,
// and nobody a handshake for which the gateway has just worked.
func TestIdleSocketsHaveALimit(t *testing.T) {
	testIdleLimit(t, func(t *testing.T, l *idleLimit) {
		customers := l.open(500, true, "customer", 0)
		inLine := l.open(100, false, "", everyone()[idleFlood:]...)
		silent := l.open(maxIdleConnections, true, "", everyone()...)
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

// One address or one customer with more sockets than all others together loses its own.
func TestWhoeverHasManySocketsLosesTheirOwn(t *testing.T) {
	testIdleLimit(t, func(t *testing.T, l *idleLimit) {
		newcomers := l.open(protectedConnections, false, "", everyone()...)
		l.open(idleFlood, false, "", 10_000)
		l.stay("clients in line beside an address with many", newcomers...)
		small := l.open(manyConnections, false, "small", 0)
		l.open(idleFlood, false, "large", 0)
		l.stay("sockets of a small customer", small...)
		if len(l.strangers.all) != protectedConnections {
			t.Fatalf("%d sockets of strangers stay", len(l.strangers.all))
		}
		l.closeAll()
	})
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
	var idle idleConnections
	peer, server := net.Pipe()
	slow := &slowSocket{Conn: server, closing: make(chan struct{})}
	conn := &ingressTLSConn{Conn: ingress.NewTurns().Server(slow, &tls.Config{})}
	freed := make(chan struct{})
	conn.hold(func() { close(freed) })
	idle.track(conn, ingress.Client{})
	if idle.reclaim() != connectionRetainedBytes {
		t.Fatal("no socket closed")
	}
	<-freed
	close(slow.closing)
	_ = peer.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatal("the socket stayed open", err)
	}
}

// listeningGateway answers every request with some bytes, and returns how to open a socket from a
// source address.
func listeningGateway(t *testing.T, memory int64, answer []byte) (*Server, func(ctx context.Context, source string) (net.Conn, error)) {
	gateway := &Server{
		config: stogas.Config{Confidential: stogas.ConfidentialConfig{Environment: "staging"}},
		secure: &confidentialruntime.Runtime{Certs: testCertificateStore(t)},
		memory: &requestMemoryAdmission{budget: budgetToStart(memory)},
	}
	gateway.memory.reclaim = gateway.reclaimIdleMemory
	if err := gateway.routes(); err != nil {
		t.Fatal(err)
	}
	gateway.server.Handler = requestHandler(gateway.publicRequests(func(ctx *requestContext) {
		gateway.writeResponse(ctx, http.StatusOK, answer)
	}))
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
			gateway.idleConnections.mu.Lock()
			defer gateway.idleConnections.mu.Unlock()
			return len(gateway.idleConnections.strangers.all) == sockets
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
	idle := &gateway.idleConnections
	eventually(t, "the client begins", func() bool {
		idle.mu.Lock()
		defer idle.mu.Unlock()
		for conn := range idle.sockets {
			if !conn.(*ingressTLSConn).Began().IsZero() {
				return true
			}
		}
		return false
	})
	var flood sync.WaitGroup
	for worker := range 16 {
		flood.Go(func() {
			for i := range (maxIdleConnections + 1008) / 16 {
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
		idle.mu.Lock()
		defer idle.mu.Unlock()
		return idle.closed == 1009 && len(idle.sockets) == maxIdleConnections
	})
	close(arrive)
	if err := <-answered; err != nil {
		t.Fatal(err)
	}
}
