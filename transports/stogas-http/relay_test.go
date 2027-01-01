package stogashttp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha512"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/confidential/channel"
	"github.com/maximhq/bifrost/transports/stogas/confidential/channel/channeltest"
	"github.com/maximhq/bifrost/transports/stogas/confidential/identity"
	"github.com/maximhq/bifrost/transports/stogas/ingress"
	proxyproto "github.com/pires/go-proxyproto"
)

// relayFleet are the gateways of one environment. Each answers on a loopback address of its own, all
// on the same port, and finds the others in the same directory.
type relayFleet struct {
	t        *testing.T
	port     string
	gateways []*relayGateway

	mu        sync.Mutex
	directory map[string]billing.Peer
	broken    error // why the directory cannot be read
	slow      time.Duration
	reads     int
}

type relayGateway struct {
	*Server
	fleet   *relayFleet
	address string
	config  *tls.Config
}

// newRelayFleet starts gateways that answer the requests of encrypted sessions with a handler of the
// test.
func newRelayFleet(t *testing.T, handle func(gateway *relayGateway, ctx *requestContext), nodeIDs ...string) *relayFleet {
	t.Helper()
	f := &relayFleet{t: t, port: "0", directory: make(map[string]billing.Peer)}
	network := fmt.Sprintf("127.%d.%d.", 1+rand.IntN(254), rand.IntN(256))
	for index, nodeID := range nodeIDs {
		certificates := testCertificateStore(t)
		gateway := &relayGateway{Server: newSessionGateway(t, nodeID, new(sessionTestAttester)), fleet: f, address: network + fmt.Sprint(index+1)}
		gateway.config = gateway.ordinaryTLSConfig()
		gateway.config.GetCertificate = certificates.Certificate
		gateway.peers.read = f.read
		gateway.routes()
		gateway.server.Handler = chain(func(ctx *requestContext) { handle(gateway, ctx) }, gateway.publicRequests, securityHeaders, gateway.admitLocation, cors, gateway.sessionTransport)
		f.gateways = append(f.gateways, gateway)
		f.directory[nodeID] = billing.Peer{Address: netip.MustParseAddr(gateway.address), TLSKeySHA512: certificateKey(t, certificates)}
		listener := gateway.listen()
		_, f.port, _ = net.SplitHostPort(listener.Addr().String())
		go func() {
			_ = gateway.server.Serve(gateway.ingressListener(listener, strongestKeyExchange(gateway.config)))
		}()
		t.Cleanup(func() { _ = gateway.server.Close() })
	}
	for _, gateway := range f.gateways {
		gateway.Server.config.Port = f.port
	}
	return f
}

func (g *relayGateway) listen() net.Listener {
	g.fleet.t.Helper()
	listener, err := net.Listen("tcp", net.JoinHostPort(g.address, g.fleet.port))
	if err != nil {
		g.fleet.t.Fatal(err)
	}
	return listener
}

// certificateKey returns the hash of the key that gateways pin among themselves.
func certificateKey(t *testing.T, certificates *identity.CertificateStore) [64]byte {
	t.Helper()
	certificate, err := certificates.Certificate(&tls.ClientHelloInfo{SupportedVersions: []uint16{tls.VersionTLS13}})
	if err != nil {
		t.Fatal(err)
	}
	return sha512.Sum512(certificate.Leaf.RawSubjectPublicKeyInfo)
}

func (f *relayFleet) read(context.Context) (map[string]billing.Peer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	time.Sleep(f.slow)
	return maps.Clone(f.directory), f.broken
}

// change edits what the directory answers from now on, and returns how often it was read before.
func (f *relayFleet) change(edit func()) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	edit()
	return f.reads
}

const relayURL = "https://api-staging.stogas.ai"

// connect opens a connection that the load balancer leads to this gateway. Only tests can add fields
// to its header.
func (g *relayGateway) connect(ctx context.Context, source string, fields ...proxyproto.TLV) (net.Conn, error) {
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", net.JoinHostPort(g.address, g.fleet.port))
	if err != nil {
		return nil, err
	}
	header := proxyproto.HeaderProxyFromAddrs(2, net.TCPAddrFromAddrPort(netip.MustParseAddrPort(source)), conn.RemoteAddr())
	if err := header.SetTLVs(fields); err != nil {
		return nil, err
	}
	_, err = header.WriteTo(conn)
	return conn, err
}

// client is one whose connections lead to this gateway.
func (g *relayGateway) client(source string, http2 bool, fields ...proxyproto.TLV) *http.Client {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: http2, DisableCompression: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return g.connect(ctx, source, fields...) },
	}
	g.fleet.t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport}
}

// relayedSession is a session that one gateway owns, and whose client uses it over connections to
// any gateway.
type relayedSession struct {
	sessionHTTPFixture
	owner string
}

func (g *relayGateway) open(source string) *relayedSession {
	g.fleet.t.Helper()
	client := g.client(source, true)
	defer client.CloseIdleConnections()
	session, _ := openTestSession(g.fleet.t, client, relayURL)
	return &relayedSession{sessionHTTPFixture{client: session}, g.sessionNodeID}
}

func (s *relayedSession) send(t *testing.T, client *http.Client, wire io.Reader) *http.Response {
	t.Helper()
	response, err := sendSession(t.Context(), client, relayURL, wire, s.owner)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

var relayedMetadata = []byte(`{"method":"POST","path":"/v1/chat/completions","headers":{"Authorization":"Bearer secret"}}`)

// ask sends a request without a body and returns the status inside of the session, or the one of the
// gateway that did not reach it.
func (s *relayedSession) ask(t *testing.T, client *http.Client) int {
	t.Helper()
	wire, reply := s.request(relayedMetadata, nil)
	response := s.send(t, client, bytes.NewReader(wire))
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		return response.StatusCode
	}
	metadata, _ := readSessionResponse(t, response, reply)
	return metadata.Status
}

// counts waits for what a gateway says of its relays. A connection closes a moment after its client's.
func (g *relayGateway) counts(t *testing.T, want relayDiagnostics) {
	t.Helper()
	for start := time.Now(); ; time.Sleep(time.Millisecond) {
		got := g.relayed.diagnostics()
		last := got.LastFailedAt
		if got.LastFailedAt = nil; got == want {
			if (last != nil) != (want.Failed != 0) || last != nil && (time.Since(*last) < 0 || time.Since(*last) > time.Minute) {
				t.Fatalf("%s counts %d failures, the last at %v", g.sessionNodeID, want.Failed, last)
			}
			return
		}
		if time.Since(start) > 5*time.Second {
			t.Fatalf("%s counts %+v and not %+v", g.sessionNodeID, got, want)
		}
	}
}

// rests waits until the gateways hold nothing but sessions once the client has left.
func (f *relayFleet) rests(t *testing.T, client *http.Client) {
	t.Helper()
	for _, gateway := range f.gateways {
		eventually(t, gateway.sessionNodeID+" gives everything back", func() bool {
			client.CloseIdleConnections()
			held := gateway.memory.reserved.Load() - int64(gateway.sessions.Diagnostics().Open)*encryptedSessionRetainedBytes
			return held == 0 && gateway.relayed.open.Load() == 0
		})
	}
}

func answerNoContent(_ *relayGateway, ctx *requestContext) {
	ctx.writer.WriteHeader(http.StatusNoContent)
}

// A client gets from another gateway what the owner of its session would have answered itself, and
// the owner sees the client and not the other gateway.
func TestAnotherGatewayAnswersAsTheOwner(t *testing.T) {
	const source = "192.0.2.10:40000"
	for _, http2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("HTTP2=%t", http2), func(t *testing.T) {
			t.Parallel()
			fleet := newRelayFleet(t, func(gateway *relayGateway, ctx *requestContext) {
				if gateway.sessionNodeID != "owner" || ctx.request.RemoteAddr != source || ctx.request.Header.Get("Authorization") != "Bearer secret" {
					t.Errorf("%s got a request of %s with %v", gateway.sessionNodeID, ctx.request.RemoteAddr, ctx.request.Header)
				}
				body, err := io.ReadAll(ctx.request.Body)
				if err != nil {
					ctx.writer.WriteHeader(http.StatusBadRequest)
					return
				}
				ctx.writer.Header().Set("Content-Type", "text/plain")
				ctx.writer.Header().Set("Retry-After", "7")
				ctx.writer.Header().Set("X-Internal", "for nobody")
				ctx.writer.WriteHeader(http.StatusTooManyRequests)
				_, _ = boundedResponse(ctx, noPadding).Write(body)
			}, "owner", "other")
			owner, other := fleet.gateways[0], fleet.gateways[1]
			ask := func(gateway *relayGateway) (answers []string) {
				session, client := owner.open(source), gateway.client(source, http2)
				answer := func(wire []byte, reply *channeltest.Reply) {
					response := session.send(t, client, bytes.NewReader(wire))
					if (response.ProtoMajor == 2) != http2 {
						t.Fatal("wrong protocol ", response.Proto)
					}
					response.Header.Del("Date")
					said := fmt.Sprint(response.StatusCode, response.Header, response.ContentLength)
					if response.StatusCode == http.StatusOK {
						metadata, body := readSessionResponse(t, response, reply)
						said += fmt.Sprintf(" %+v %x", metadata, sha512.Sum512(body))
					} else {
						content, err := io.ReadAll(response.Body)
						_ = response.Body.Close()
						said += fmt.Sprintf(" %q %v", content, err)
					}
					answers = append(answers, said)
				}
				var wire []byte
				for _, size := range []int{0, 1, 70_000, 3 << 20} {
					var reply *channeltest.Reply
					wire, reply = session.request(relayedMetadata, bytes.Repeat([]byte{byte(size)}, size))
					answer(wire, reply)
				}
				answer(wire, nil) // once more
				cut, reply := session.request(relayedMetadata, make([]byte, 100_000))
				answer(cut[:50_000], reply)
				forged, _ := session.request(relayedMetadata, nil)
				forged[60] ^= 1
				answer(forged, nil)
				answer(append([]byte("STGS\x01\x03"), make([]byte, 2000)...), nil) // of no session
				answer([]byte("STGS\x01\x03"), nil)
				answer(session.request([]byte(`{"method":"GET","path":"/diagnostics/v1","headers":{}}`), nil))
				answer(session.request([]byte(`{"method":"DELETE","path":"/v1/session","headers":{}}`), nil))
				answer(session.request(relayedMetadata, nil)) // of a session that has ended
				return answers
			}
			direct, passed := ask(owner), ask(other)
			if !slices.Equal(direct, passed) {
				t.Fatalf("the owner answered\n%s\nand another gateway\n%s", strings.Join(direct, "\n"), strings.Join(passed, "\n"))
			}
			for index, status := range []string{"200", "200", "200", "200", "400", "200", "400", "400", "400", "200", "200", "400"} {
				if !strings.HasPrefix(direct[index], status) {
					t.Errorf("answer %d is %s", index, direct[index])
				}
			}
			other.counts(t, relayDiagnostics{OpenConnections: 1, Requests: uint64(len(passed))})
			owner.counts(t, relayDiagnostics{})
		})
	}
}

// Neither direction waits for the end of the other, or for more than the owner has.
func TestAnotherGatewayPassesEachPartOnAtOnce(t *testing.T) {
	const parts = 100
	// work is what a gateway has counted for all that its clients made it do.
	work := func(gateway *relayGateway) time.Duration {
		reading := gateway.turns.Diagnostics().Reading
		return time.Duration(reading.Customers.WorkMicros+reading.Strangers.WorkMicros+reading.Arrivals.WorkMicros) * time.Microsecond
	}
	for _, http2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("HTTP2=%t", http2), func(t *testing.T) {
			t.Parallel()
			fleet := newRelayFleet(t, func(_ *relayGateway, ctx *requestContext) {
				writer, part := boundedResponse(ctx, noPadding), make([]byte, channel.MaxRecordPlaintext)
				for {
					if _, err := io.ReadFull(ctx.request.Body, part); err != nil {
						if err != io.EOF {
							t.Error(err)
						}
						return
					}
					if _, err := writer.Write(part[:1]); err != nil {
						t.Error(err)
					}
				}
			}, "owner", "other")
			session := fleet.gateways[0].open("192.0.2.10:1")
			input, output := io.Pipe()
			defer output.Close()
			records, reply := session.client.Request(0), session.client.Reply(0)
			start := append([]byte("STGS\x01\x03"), session.client.ID[:]...)
			start = append(append(start, make([]byte, 8)...), records.Seal(byte(channel.Metadata), relayedMetadata)...)
			seal := func(part byte) []byte {
				return records.Seal(byte(channel.Data), bytes.Repeat([]byte{part}, channel.MaxRecordPlaintext))
			}
			start = append(start, seal(0)...)
			go func() { _, _ = output.Write(start) }()
			response := session.send(t, fleet.gateways[1].client("192.0.2.10:1", http2), input)
			defer response.Body.Close()
			next := func() (channel.Kind, []byte) {
				t.Helper()
				for {
					kind, content, err := reply.Read(response.Body)
					if err != nil {
						t.Fatal(err)
					}
					if channel.Kind(kind) != channel.Padding && channel.Kind(kind) != channel.Metadata {
						return channel.Kind(kind), content
					}
				}
			}
			answered := func(part byte) {
				t.Helper()
				if kind, content := next(); kind != channel.Data || !bytes.Equal(content, []byte{part}) {
					t.Fatalf("part %d: %v %v", part, kind, content)
				}
			}
			answered(0)
			owner, other := work(fleet.gateways[0]), work(fleet.gateways[1])
			for part := range byte(parts) {
				if _, err := output.Write(seal(part)); err != nil {
					t.Fatal(err)
				}
				answered(part)
			}
			// The other gateway reads what the owner reads, and the client also waits for its turn to have
			// each piece passed on.
			owner, other = work(fleet.gateways[0])-owner, work(fleet.gateways[1])-other
			if other < owner+parts*20*time.Microsecond {
				t.Errorf("the owner counts %v of work, and the gateway in between %v", owner, other)
			}
			if _, err := output.Write(records.Seal(byte(channel.Finished), nil)); err != nil {
				t.Fatal(err)
			}
			_ = output.Close()
			if kind, _ := next(); kind != channel.Finished {
				t.Fatalf("the reply goes on with %v", kind)
			}
		})
	}
}

// nginx, as other proxies, passes no more of an upload on once its answer has begun, so a client gets
// nothing before. What a new client then gets before its hold waits among all that strangers get. So the
// answer begins with the hold, however long the model takes, and its status can still be any.
func TestAnAnswerBeginsWithTheHold(t *testing.T) {
	body := bytes.Repeat([]byte("encrypted upload"), 40_000)
	for _, http2 := range []bool{false, true} {
		for asked := range 2 {
			t.Run(fmt.Sprintf("HTTP2=%t, relayed=%t", http2, asked == 1), func(t *testing.T) {
				t.Parallel()
				hold, respond := make(chan struct{}, 2), make(chan struct{}, 2)
				fleet := newRelayFleet(t, func(gateway *relayGateway, ctx *requestContext) {
					if came, err := io.ReadAll(ctx.request.Body); err != nil || !bytes.Equal(came, body) {
						t.Errorf("the owner reads %d bytes of %d: %v", len(came), len(body), err)
					}
					<-hold
					gateway.markHeld(ctx, "customer")
					<-respond
					ctx.writer.Header().Set("Retry-After", "7")
					ctx.writer.WriteHeader(http.StatusTooManyRequests)
					_, _ = ctx.writer.Write([]byte("a later refusal"))
				}, "owner", "other")
				gateway := fleet.gateways[asked]
				session, client := fleet.gateways[0].open("192.0.2.10:1"), gateway.client("192.0.2.10:1", http2)
				before := gateway.publicConnections.accepted.Load()
				for range 2 {
					wire, reply := session.request(relayedMetadata, body)
					output, answer := session.upload(t, client)
					for _, part := range [][]byte{wire[:len(wire)-1], wire[len(wire)-1:]} {
						if _, err := output.Write(part); err != nil {
							t.Fatal(err)
						}
						if len(part) == 1 {
							_ = output.Close()
						}
						select {
						case <-answer:
							t.Fatalf("the answer began before the hold, after %d bytes", len(part))
						case <-time.After(100 * time.Millisecond):
						}
					}
					hold <- struct{}{}
					response := <-answer
					if response == nil {
						t.Fatal("the request got no answer")
					}
					if kind, content, err := reply.Read(response.Body); err != nil || channel.Kind(kind) != channel.Padding || len(content) != 0 {
						t.Fatalf("the answer began with %v of %d bytes: %v", kind, len(content), err)
					}
					respond <- struct{}{}
					metadata, content := readSessionResponse(t, response, reply)
					if metadata.Status != http.StatusTooManyRequests || metadata.Headers["Retry-After"] != "7" || string(content) != "a later refusal" {
						t.Fatalf("the answer became %+v %q", metadata, content)
					}
				}
				if opened := gateway.publicConnections.accepted.Load() - before; opened != 1 {
					t.Fatalf("the client needed %d connections", opened)
				}
				fleet.rests(t, client)
			})
		}
	}
}

// The requests of one client share a connection to the owner, whenever they begin. It counts as one
// of that client, and closes with the client's own.
func TestAClientHasOneConnectionToEachOwner(t *testing.T) {
	const source, together = "192.0.2.10:1", 100
	var running atomic.Int64
	all := make(chan struct{})
	fleet := newRelayFleet(t, func(_ *relayGateway, ctx *requestContext) {
		if running.Add(1) == 2*together {
			close(all)
		}
		<-all
		ctx.writer.WriteHeader(http.StatusNoContent)
	}, "first", "second", "other")
	first, second, other := fleet.gateways[0], fleet.gateways[1], fleet.gateways[2]
	client := other.client(source, true)
	if response, err := client.Get(relayURL + sessionPath); err != nil || response.StatusCode != http.StatusOK {
		t.Fatal(response, err) // which has opened the client's own connection
	}
	sessions := []*relayedSession{first.open(source), second.open(source)}
	opened := first.publicConnections.accepted.Load() + second.publicConnections.accepted.Load()
	var requests sync.WaitGroup
	for number := range 2 * together {
		wire, reply := sessions[number%2].request(relayedMetadata, nil)
		requests.Go(func() {
			response, err := sendSession(t.Context(), client, relayURL, bytes.NewReader(wire), sessions[number%2].owner)
			if err != nil {
				t.Error(err)
				return
			}
			if metadata, _ := readSessionResponse(t, response, reply); metadata.Status != http.StatusNoContent {
				t.Error(metadata.Status)
			}
		})
	}
	requests.Wait()
	other.counts(t, relayDiagnostics{OpenConnections: 2, Requests: 2 * together})
	if more := first.publicConnections.accepted.Load() + second.publicConnections.accepted.Load() - opened; more != 2 || other.publicConnections.accepted.Load() != 1 {
		t.Fatalf("one client opened %d connections to two owners", more)
	}
	for _, owner := range fleet.gateways[:2] {
		eventually(t, "the connection rests at the owner", func() bool {
			owner.clientSockets.mu.Lock()
			defer owner.clientSockets.mu.Unlock()
			idle := owner.clientSockets.idle.strangers
			return len(idle.all) == 1 && idle.all[0].client == ingress.At(netip.MustParseAddr("192.0.2.10"))
		})
	}
	fleet.rests(t, client)
}

// Only the owner of a session can be reached, whatever a client writes, and asking for others costs
// the database one read each second.
func TestAGatewayReachesOnlyOwners(t *testing.T) {
	fleet := newRelayFleet(t, answerNoContent, "owner", "other")
	owner, other := fleet.gateways[0], fleet.gateways[1]
	session, client := owner.open("192.0.2.10:1"), other.client("192.0.2.10:1", true)
	opened, wire := owner.publicConnections.accepted.Load(), []byte("STGS\x01\x03")
	started := time.Now()
	for _, names := range [][]string{
		nil, {""}, {"unknown"}, {"OWNER"}, {"owner:443"}, {"owner:5185"}, {"[owner]"}, {"owner."}, {"owner "}, {"owner, owner"}, {"owner", "owner"},
		{"user@owner"}, {"owner/"}, {"127.0.0.1"}, {"localhost"}, {strings.Repeat("a", 101)}, {"öwner"}, {"%6fwner"},
	} {
		request, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, relayURL+sessionPath, bytes.NewReader(wire))
		request.Header = http.Header{"Content-Type": {sessionContentType}, http.CanonicalHeaderKey(sessionNodeHeader): names}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(names, err)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusMisdirectedRequest {
			t.Errorf("a request for %q: %s", names, response.Status)
		}
	}
	for number := range 500 {
		session.owner = fmt.Sprintf("unknown-%d", number)
		if status := session.ask(t, client); status != http.StatusMisdirectedRequest {
			t.Fatal(status)
		}
	}
	if reads := fleet.change(func() {}); reads > 2+int(time.Since(started)/peersReadInterval) {
		t.Fatalf("read the gateways %d times in %v", reads, time.Since(started))
	}
	// Those who ask while a read takes its time wait for that one.
	time.Sleep(peersReadInterval)
	reads := fleet.change(func() { fleet.slow = 100 * time.Millisecond })
	var requests sync.WaitGroup
	for number := range 50 {
		wire, _ := session.request(relayedMetadata, nil)
		requests.Go(func() {
			response, err := sendSession(t.Context(), client, relayURL, bytes.NewReader(wire), fmt.Sprintf("unknown-%d", number))
			if err != nil {
				t.Error(err)
				return
			}
			_ = response.Body.Close()
			if response.StatusCode != http.StatusMisdirectedRequest {
				t.Error(response.Status)
			}
		})
	}
	requests.Wait()
	if more := fleet.change(func() {}) - reads; more != 1 {
		t.Fatalf("50 requests at once read the gateways %d times", more)
	}
	if more := owner.publicConnections.accepted.Load() - opened; more != 0 {
		t.Fatalf("%d connections to the owner", more)
	}
}

// A request takes one step at most, or two gateways with other views of the fleet could pass it on
// forever.
func TestARequestIsPassedOnOnce(t *testing.T) {
	fleet := newRelayFleet(t, answerNoContent, "owner", "other")
	owner, other := fleet.gateways[0], fleet.gateways[1]
	session := owner.open("192.0.2.10:1")
	if status := session.ask(t, other.client("192.0.2.10:1", true, proxyproto.TLV{Type: relayMark})); status != http.StatusMisdirectedRequest {
		t.Fatal(status)
	}
	other.counts(t, relayDiagnostics{})
	// Other fields are the load balancer's.
	if status := session.ask(t, other.client("192.0.2.10:1", true, proxyproto.TLV{Type: relayMark + 1, Value: []byte("value")})); status != http.StatusNoContent {
		t.Fatal(status)
	}
}

// One attempt answers all requests that wait for an owner that is gone. The next one looks where it
// is now.
func TestAnOwnerThatDoesNotAnswer(t *testing.T) {
	const together = 20
	for _, test := range []struct {
		name   string
		answer func(net.Conn)                                           // of what has the owner's address
		peer   func(fleet *relayFleet, owner billing.Peer) billing.Peer // that the directory names
	}{
		{name: "closes", answer: func(conn net.Conn) { _ = conn.Close() }},
		{name: "speaks no TLS", answer: func(conn net.Conn) { _, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\n\r\n") }},
		{name: "another gateway", peer: func(fleet *relayFleet, owner billing.Peer) billing.Peer {
			owner.Address = netip.MustParseAddr(fleet.gateways[2].address)
			return owner
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			fleet := newRelayFleet(t, answerNoContent, "owner", "other", "third")
			owner, other, third := fleet.gateways[0], fleet.gateways[1], fleet.gateways[2]
			session, client := owner.open("192.0.2.10:1"), other.client("192.0.2.10:1", true)
			real := fleet.directory["owner"]
			var attempts func() uint64
			if test.answer != nil {
				listener, accepted := testListener(t), new(atomic.Uint64)
				defer listener.Close()
				attempts = accepted.Load
				go func() {
					for {
						conn, err := listener.Accept()
						if err != nil {
							return
						}
						accepted.Add(1)
						test.answer(conn)
					}
				}()
				other.Server.config.Port = fmt.Sprint(listener.Addr().(*net.TCPAddr).Port)
				fleet.change(func() {
					fleet.directory["owner"] = billing.Peer{Address: netip.MustParseAddr("127.0.0.1"), TLSKeySHA512: real.TLSKeySHA512}
				})
			} else {
				before := third.publicConnections.accepted.Load()
				attempts = func() uint64 { return third.publicConnections.accepted.Load() - before }
				fleet.change(func() { fleet.directory["owner"] = test.peer(fleet, real) })
			}
			// In a fleet that runs, the gateways were read a while ago.
			if _, err := other.peers.find(t.Context(), "owner"); err != nil {
				t.Fatal(err)
			}
			time.Sleep(peersReadInterval)
			var requests sync.WaitGroup
			for range together {
				wire, _ := session.request(relayedMetadata, nil)
				requests.Go(func() {
					response, err := sendSession(t.Context(), client, relayURL, bytes.NewReader(wire), "owner")
					if err != nil {
						t.Error(err)
						return
					}
					_ = response.Body.Close()
					if response.StatusCode != http.StatusBadGateway {
						t.Error(response.Status)
					}
				})
			}
			requests.Wait()
			if made := attempts(); made != 1 {
				t.Errorf("%d requests made %d attempts", together, made)
			}
			other.counts(t, relayDiagnostics{Requests: together, Failed: together})
			reads := fleet.change(func() { fleet.directory["owner"] = real })
			other.Server.config.Port = fleet.port
			time.Sleep(relayFailureTime)
			if status := session.ask(t, client); status != http.StatusNoContent {
				t.Fatalf("the owner is back, and its client gets %d", status)
			}
			if again := fleet.change(func() {}); again != reads+1 {
				t.Errorf("read the gateways %d times since", again-reads)
			}
		})
	}
}

// begin starts a request whose body the test writes on, and returns the reply's reader.
func (s *relayedSession) begin(t *testing.T, client *http.Client) (response *http.Response, reply *channeltest.Reply, upload *io.PipeWriter) {
	t.Helper()
	number := s.sequence
	s.sequence++
	input, output := io.Pipe()
	t.Cleanup(func() { _ = output.Close() })
	wire := s.client.Wire(number, relayedMetadata, nil, 1)
	go func() { _, _ = output.Write(wire[:len(wire)-channel.RecordOverhead]) }()
	return s.send(t, client, input), s.client.Reply(number), output
}

// upload sends a request that the test writes itself. Its answer comes once that begins, or nil if
// the request fails.
func (s *relayedSession) upload(t *testing.T, client *http.Client) (*io.PipeWriter, <-chan *http.Response) {
	input, output := io.Pipe()
	t.Cleanup(func() { _ = output.Close() })
	answer := make(chan *http.Response, 1)
	go func() {
		response, _ := sendSession(t.Context(), client, relayURL, input, s.owner)
		answer <- response
	}()
	return output, answer
}

// An answer does not wait for an upload that nobody reads. The client's connection goes on if the rest
// of the upload comes soon.
func TestARelayedAnswerDoesNotWaitForTheUpload(t *testing.T) {
	refuse := func(_ *relayGateway, ctx *requestContext) { ctx.writer.WriteHeader(http.StatusTooManyRequests) }
	t.Run("HTTP/2", func(t *testing.T) {
		t.Parallel()
		fleet := newRelayFleet(t, refuse, "owner", "other")
		session, client := fleet.gateways[0].open("192.0.2.10:1"), fleet.gateways[1].client("192.0.2.10:1", true)
		for range 3 {
			response, reply, _ := session.begin(t, client)
			if metadata, _ := readSessionResponse(t, response, reply); metadata.Status != http.StatusTooManyRequests {
				t.Fatal(metadata.Status)
			}
		}
		fleet.gateways[1].counts(t, relayDiagnostics{OpenConnections: 1, Requests: 3})
		if opened := fleet.gateways[1].publicConnections.accepted.Load(); opened != 1 {
			t.Fatalf("the client needed %d connections", opened)
		}
		fleet.rests(t, client)
	})
	for _, test := range []struct {
		name  string
		asks  []string
		comes bool // the rest of each upload
	}{
		{"the rest comes", []string{"the session", "an unknown session", "an unknown owner", "the session"}, true},
		{"the rest never comes", []string{"the session"}, false},
		{"the owner refuses, and the rest never comes", []string{"an unknown session"}, false},
		{"nobody reads the upload, and the rest never comes", []string{"an unknown owner"}, false},
	} {
		t.Run("HTTP/1.1, "+test.name, func(t *testing.T) {
			t.Parallel()
			fleet := newRelayFleet(t, refuse, "owner", "other")
			session := fleet.gateways[0].open("192.0.2.10:1")
			conn, received := fleet.gateways[1].connectHTTP1(t, "192.0.2.10:1")
			for _, asked := range test.asks {
				wire, reply := session.request(relayedMetadata, make([]byte, 100_000))
				owner, status := session.owner, http.StatusOK
				switch asked {
				case "an unknown session":
					wire[len("STGS\x01\x03")] ^= 1
					status = http.StatusBadRequest
				case "an unknown owner":
					owner, status = "unknown", http.StatusMisdirectedRequest
				}
				started := time.Now()
				if _, err := conn.Write(append(headHTTP1(owner, fmt.Sprint("Content-Length: ", len(wire))), wire[:20_000]...)); err != nil {
					t.Fatal(err)
				}
				response, err := http.ReadResponse(received, nil)
				if err != nil || response.StatusCode != status || time.Since(started) > relayUploadEnd/2 {
					t.Fatalf("a request of %s got %v after %v: %v", asked, response, time.Since(started), err)
				}
				if status != http.StatusOK && response.ContentLength != 0 {
					t.Fatal("the client cannot see that this is all of the refusal: ", response.ContentLength)
				}
				if test.comes {
					time.Sleep(100 * time.Millisecond)
					if _, err := conn.Write(wire[20_000:]); err != nil {
						t.Fatal(err)
					}
				}
				if status == http.StatusOK {
					if metadata, _ := readSessionResponse(t, response, reply); metadata.Status != http.StatusTooManyRequests || time.Since(started) > 2*relayUploadEnd {
						t.Fatalf("status %d after %v", metadata.Status, time.Since(started))
					}
				}
				if !test.comes {
					if _, err := received.ReadByte(); err != io.EOF || time.Since(started) > unreadUploadTimeout+relayUploadEnd {
						t.Fatalf("the connection closed after %v: %v", time.Since(started), err)
					}
				}
			}
			_ = conn.Close()
			fleet.rests(t, new(http.Client))
		})
	}
}

// connectHTTP1 opens a connection on which the test writes HTTP/1.1 itself.
func (g *relayGateway) connectHTTP1(t *testing.T, source string) (net.Conn, *bufio.Reader) {
	t.Helper()
	raw, err := g.connect(t.Context(), source)
	if err != nil {
		t.Fatal(err)
	}
	conn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	t.Cleanup(func() { _ = conn.Close() })
	return conn, bufio.NewReader(conn)
}

func headHTTP1(owner, body string) []byte {
	return fmt.Appendf(nil, "POST %s HTTP/1.1\r\nHost: gateway.test\r\nContent-Type: %s\r\n%s: %s\r\n%s\r\n\r\n", sessionPath, sessionContentType, sessionNodeHeader, owner, body)
}

// A request that its own client breaks gets the answer that the owner would give, and is no failure
// of the way there.
func TestARequestThatItsClientBreaks(t *testing.T) {
	fleet := newRelayFleet(t, func(*relayGateway, *requestContext) { t.Error("the owner answers a part of a request") }, "owner", "other")
	session := fleet.gateways[0].open("192.0.2.10:1")
	for _, gateway := range fleet.gateways {
		conn, received := gateway.connectHTTP1(t, "192.0.2.10:1")
		wire, _ := session.request(relayedMetadata, nil)
		sent := fmt.Appendf(headHTTP1(session.owner, "Transfer-Encoding: chunked"), "14\r\n%s\r\nno length\r\n", wire[:20])
		if _, err := conn.Write(sent); err != nil {
			t.Fatal(err)
		}
		if response, err := http.ReadResponse(received, nil); err != nil || response.StatusCode != http.StatusBadRequest {
			t.Errorf("%s answers %v: %v", gateway.sessionNodeID, response, err)
		}
	}
	fleet.gateways[1].counts(t, relayDiagnostics{Requests: 1})
}

// What ends at one side of a relay soon ends at the other, and never looks complete.
func TestARelayEndsAtBothSides(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		for name, end := range map[string]func(fleet *relayFleet, response *http.Response, upload *io.PipeWriter){
			"the client leaves": func(_ *relayFleet, response *http.Response, _ *io.PipeWriter) { _ = response.Body.Close() },
			"the client breaks its upload": func(_ *relayFleet, _ *http.Response, upload *io.PipeWriter) {
				_ = upload.CloseWithError(errors.New("broken"))
			},
			"the owner stops":            func(fleet *relayFleet, _ *http.Response, _ *io.PipeWriter) { _ = fleet.gateways[0].server.Close() },
			"the other gateway stops":    func(fleet *relayFleet, _ *http.Response, _ *io.PipeWriter) { _ = fleet.gateways[1].server.Close() },
			"the owner breaks its reply": nil,
		} {
			t.Run(fmt.Sprintf("%s, HTTP2=%t", name, http2), func(t *testing.T) {
				t.Parallel()
				ended := make(chan struct{})
				fleet := newRelayFleet(t, func(_ *relayGateway, ctx *requestContext) {
					defer close(ended)
					_, _ = boundedResponse(ctx, noPadding).Write([]byte("part"))
					if end != nil {
						_, err := io.Copy(io.Discard, ctx.request.Body)
						if err == nil {
							t.Error("the request looks complete")
						}
					}
					panic(http.ErrAbortHandler)
				}, "owner", "other")
				session, client := fleet.gateways[0].open("192.0.2.10:1"), fleet.gateways[1].client("192.0.2.10:1", http2)
				response, reply, upload := session.begin(t, client)
				defer response.Body.Close()
				for received := channel.Kind(0); received != channel.Data; {
					kind, _, err := reply.Read(response.Body)
					if err != nil {
						t.Fatal(err)
					}
					received = channel.Kind(kind)
				}
				if end != nil {
					end(fleet, response, upload)
				}
				select {
				case <-ended:
				case <-time.After(5 * time.Second):
					t.Fatal("the owner goes on with the request")
				}
				if rest, err := io.ReadAll(response.Body); err == nil {
					t.Fatalf("the reply looks complete after %d bytes more", len(rest))
				}
				fleet.rests(t, client)
			})
		}
	}
}

// A gateway that stops takes no new clients, but finishes what it passes on.
func TestADrainFinishesWhatAGatewayPassesOn(t *testing.T) {
	proceed := make(chan struct{})
	fleet := newRelayFleet(t, func(_ *relayGateway, ctx *requestContext) {
		writer := boundedResponse(ctx, noPadding)
		_, _ = writer.Write([]byte("one"))
		<-proceed
		_, _ = writer.Write([]byte("two"))
	}, "owner", "other")
	other := fleet.gateways[1]
	session, client := fleet.gateways[0].open("192.0.2.10:1"), other.client("192.0.2.10:1", true)
	wire, reply := session.request(relayedMetadata, nil)
	response := session.send(t, client, bytes.NewReader(wire))
	drained := make(chan struct{})
	go func() { other.drainPublic(); close(drained) }()
	eventually(t, "the gateway drains", other.requests.serves)
	close(proceed)
	if metadata, body := readSessionResponse(t, response, reply); metadata.Status != http.StatusOK || string(body) != "onetwo" {
		t.Fatalf("%+v %q", metadata, body)
	}
	client.CloseIdleConnections()
	select {
	case <-drained:
	case <-time.After(5 * time.Second):
		t.Fatal("the drain waits for more")
	}
}

// A gateway that stops serves the plain requests that still come over its connections, because many
// clients repeat none, and ends each connection with its answer. The load balancer leads the next one
// to another gateway. An encrypted request goes there at once.
func TestADrainServesItsConnectionsUntilTheyEnd(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		t.Run(map[bool]string{false: "HTTP/1.1", true: "HTTP/2"}[http2], func(t *testing.T) {
			t.Parallel()
			fleet := newRelayFleet(t, func(gateway *relayGateway, ctx *requestContext) {
				if gateway.requireAdmission(ctx) {
					ctx.writer.WriteHeader(http.StatusOK)
				}
			}, "owner", "other")
			gateway := fleet.gateways[0]
			ask := func(client *http.Client) (response *http.Response, reused bool) {
				trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused }}
				request, err := http.NewRequestWithContext(httptrace.WithClientTrace(t.Context(), trace), http.MethodPost, relayURL+"/v1/chat/completions", strings.NewReader("{}"))
				if err != nil {
					t.Fatal(err)
				}
				response, err = client.Do(request)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = io.Copy(io.Discard, response.Body)
				_ = response.Body.Close()
				if response.StatusCode != http.StatusOK || response.Header.Get("Stogas-Refused") != "" {
					t.Fatalf("a plain request got %d", response.StatusCode)
				}
				return response, reused
			}
			busy, quiet := gateway.client("192.0.2.10:1", http2), gateway.client("192.0.2.11:1", http2)
			ask(busy)
			ask(quiet)
			session := gateway.open("192.0.2.12:1")
			drained := make(chan struct{})
			go func() { gateway.drainPublic(); close(drained) }()
			eventually(t, "the gateway drains", gateway.requests.serves)

			if response, reused := ask(busy); !reused || !http2 && !response.Close {
				t.Fatalf("answered over an open connection: %v, which ends: %v", reused, response.Close)
			}
			// The client learns of an HTTP/2 connection's end just after the answer.
			eventually(t, "the next request takes another connection", func() bool { _, reused := ask(busy); return !reused })
			client := gateway.client("192.0.2.12:1", http2)
			if status := session.ask(t, client); status != http.StatusServiceUnavailable {
				t.Fatalf("an encrypted request got %d", status)
			}
			busy.CloseIdleConnections()
			client.CloseIdleConnections()
			gateway.sessions.Close()
			time.Sleep(1500 * time.Millisecond)
			select {
			case <-drained:
				t.Fatal("the drain closed a connection that its client could still use")
			default:
			}
			if active := gateway.requests.diagnostics().Active; active != 1 {
				t.Fatalf("%d active, so the host would stop a gateway that still serves", active)
			}
			ask(quiet)
			quiet.CloseIdleConnections()
			select {
			case <-drained:
			case <-time.After(5 * time.Second):
				t.Fatal("the drain outlived the last connection")
			}
			if gateway.requests.diagnostics().Active != 0 || gateway.requests.begin() {
				t.Fatal("a gateway that has drained takes requests")
			}
		})
	}
}

// Another gateway keeps its connection here for minutes, and nobody waits for that.
func TestADrainWaitsForClientsAloneAndNotForever(t *testing.T) {
	for _, relayed := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			gateway := &Server{requests: newRequestDrain(), server: new(http.Server)}
			gateway.clientSockets.all = map[net.Conn]*clientSocket{}
			conn := &ingressTLSConn{relayed: relayed}
			gateway.clientSockets.all[conn] = &clientSocket{conn: conn}
			start := time.Now()
			gateway.drainPublic()
			if waited := time.Since(start); relayed && waited != 0 || !relayed && (waited < serverIdleTimeout || waited > serverIdleTimeout+2*time.Second) {
				t.Fatalf("relayed %v: waited %v", relayed, waited)
			}
		})
	}
}

// While the owner works on an answer, its own connection counts for the client. The other gateway
// counts the client's once more when that does not read the answer.
func TestARelayCountsWhereItWaits(t *testing.T) {
	work := make(chan struct{})
	fleet := newRelayFleet(t, func(_ *relayGateway, ctx *requestContext) {
		writer := boundedResponse(ctx, noPadding)
		_, _ = io.Copy(io.Discard, ctx.request.Body)
		<-work
		for range 1024 {
			if _, err := writer.Write(make([]byte, channel.MaxRecordPlaintext)); err != nil {
				return
			}
		}
	}, "owner", "other")
	owner, other := fleet.gateways[0], fleet.gateways[1]
	unpaid := func(gateway *relayGateway) int {
		gateway.clientSockets.mu.Lock()
		defer gateway.clientSockets.mu.Unlock()
		return len(gateway.clientSockets.unpaid.strangers.all)
	}
	for _, http2 := range []bool{false, true} {
		session, client := owner.open("192.0.2.10:1"), other.client("192.0.2.10:1", http2)
		wire, _ := session.request(relayedMetadata, nil)
		output, answer := session.upload(t, client)
		if _, err := output.Write(wire); err != nil {
			t.Fatal(err)
		}
		_ = output.Close()
		eventually(t, "only the owner counts a connection", func() bool { return unpaid(owner) == 1 && unpaid(other) == 0 })
		work <- struct{}{}
		response := <-answer
		waits := 0
		eventually(t, "the other gateway waits for the client, and counts it", func() bool {
			if waits++; unpaid(other) != 1 {
				waits = 0
			}
			return waits == 50
		})
		_ = response.Body.Close()
		fleet.rests(t, client)
	}
}

// Whoever pays at the owner is a customer of the gateway that passes the session on too, which only
// that one learns.
func TestTheOwnerNamesWhoPaysToOtherGatewaysOnly(t *testing.T) {
	const onionRelay = "192.0.2.9"
	fleet := newRelayFleet(t, func(gateway *relayGateway, ctx *requestContext) {
		gateway.markPaid(ctx, "customer")
		ctx.writer.WriteHeader(http.StatusNoContent)
	}, "owner", "other")
	owner, other := fleet.gateways[0], fleet.gateways[1]
	for _, gateway := range fleet.gateways {
		gateway.Server.config.OnionRelayAddress = netip.MustParseAddr(onionRelay)
	}
	customer := func(gateway *relayGateway, source string) bool {
		return gateway.turns.Known(ingress.At(netip.MustParseAddr(source))).Customer()
	}
	for _, source := range []string{"192.0.2.10", onionRelay} {
		session, relayed := owner.open(source+":1"), other.client(source+":1", true)
		payer := func(client *http.Client) string {
			t.Helper()
			wire, reply := session.request(relayedMetadata, nil)
			response := session.send(t, client, bytes.NewReader(wire))
			readSessionResponse(t, response, reply)
			return response.Header.Get(sessionPayerHeader)
		}
		if payer(relayed) != "" || customer(other, source) {
			t.Error(source, " is a customer before the owner knew it")
		}
		if payer(relayed) != "" || customer(other, source) != (source != onionRelay) || customer(owner, source) != (source != onionRelay) {
			t.Errorf("%s is a customer: %t at the owner, %t at the other gateway", source, customer(owner, source), customer(other, source))
		}
		if before := other.turns.Diagnostics().Reading.Customers.Completed; payer(relayed) != "" || other.turns.Diagnostics().Reading.Customers.Completed == before {
			t.Error("the other gateway reads the requests of ", source, " as those of a stranger")
		}
		if payer(owner.client(source+":1", true)) != "" || payer(owner.client(source+":1", true, proxyproto.TLV{Type: relayMark})) != "customer" {
			t.Error("the owner names who pays to a client, or not to a gateway")
		}
	}
}

// The gateway in between counts an upload as a customer's while it still comes, or a flood of
// strangers could end it.
func TestTheOwnerNamesWhoPaysBeforeTheUploadEnds(t *testing.T) {
	fleet := newRelayFleet(t, func(gateway *relayGateway, ctx *requestContext) {
		_, _ = io.Copy(io.Discard, ctx.request.Body)
		gateway.markPaid(ctx, "customer")
		ctx.writer.WriteHeader(http.StatusNoContent)
	}, "owner", "other")
	owner, other := fleet.gateways[0], fleet.gateways[1]
	session, client := owner.open("192.0.2.10:1"), owner.client("192.0.2.10:1", true)
	if status := session.ask(t, client); status != http.StatusNoContent {
		t.Fatal(status)
	}
	client.CloseIdleConnections()
	client = other.client("192.0.2.20:1", true)
	wire, reply := session.request(relayedMetadata, make([]byte, 100_000))
	output, answer := session.upload(t, client)
	if _, err := output.Write(wire[:len(wire)-1]); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the other gateway knows the customer", func() bool {
		return other.turns.Known(ingress.At(netip.MustParseAddr("192.0.2.20"))).Customer()
	})
	select {
	case <-answer:
		t.Fatal("the client learned of it before its upload had ended")
	case <-time.After(20 * time.Millisecond):
	}
	if _, err := output.Write(wire[len(wire)-1:]); err != nil {
		t.Fatal(err)
	}
	_ = output.Close()
	response := <-answer
	if response == nil {
		t.Fatal("the request got no answer")
	}
	if metadata, _ := readSessionResponse(t, response, reply); metadata.Status != http.StatusNoContent {
		t.Fatal(metadata.Status)
	}
	fleet.rests(t, client)
}

// Without memory for another connection, or without the database, the client may try again soon.
func TestAGatewayThatCannotPassARequestOnNow(t *testing.T) {
	t.Parallel()
	fleet := newRelayFleet(t, answerNoContent, "owner", "third", "other")
	owner, third, other := fleet.gateways[0], fleet.gateways[1], fleet.gateways[2]
	session, client := owner.open("192.0.2.10:1"), other.client("192.0.2.10:1", true)
	refused := func(session *relayedSession, client *http.Client) {
		t.Helper()
		wire, _ := session.request(relayedMetadata, nil)
		response := session.send(t, client, bytes.NewReader(wire))
		_ = response.Body.Close()
		if response.StatusCode != http.StatusServiceUnavailable || response.Header.Get("Retry-After") == "" {
			t.Fatal(response.Status, response.Header)
		}
	}
	fleet.change(func() { fleet.broken = errors.New("no database") })
	refused(session, client)
	fleet.change(func() { fleet.broken = nil })
	time.Sleep(peersReadInterval)
	if status := session.ask(t, client); status != http.StatusNoContent {
		t.Fatal(status)
	}
	// What the gateway knows does not depend on the database.
	fleet.change(func() { fleet.broken = errors.New("no database") })
	time.Sleep(peersReadInterval)
	unknown := owner.open("192.0.2.10:1")
	unknown.owner = "unknown"
	refused(unknown, client)
	if status := third.open("192.0.2.10:1").ask(t, client); status != http.StatusNoContent {
		t.Fatal(status)
	}
	fleet.rests(t, client)

	other.memory.confidentialHeadroom = 0
	other.memory.budget = budgetToStart(2*connectionRetainedBytes + requestRetainedBytes + minimumRequestWeightBytes - 1024)
	client = other.client("192.0.2.10:1", true)
	refused(session, client)
	other.memory.budget *= 2
	time.Sleep(relayFailureTime)
	if status := session.ask(t, client); status != http.StatusNoContent {
		t.Fatal(status)
	}
	other.counts(t, relayDiagnostics{OpenConnections: 1, Requests: 6})
	// The owner's own refusal says when to try again too.
	owner.memory.confidentialHeadroom, owner.memory.budget = 0, 1
	refused(session, client)
	other.counts(t, relayDiagnostics{OpenConnections: 1, Requests: 7})
}

// An owner may close a connection that rests, and the next request opens another.
func TestTheOwnerMayCloseAConnectionThatRests(t *testing.T) {
	fleet := newRelayFleet(t, answerNoContent, "owner", "other")
	owner, other := fleet.gateways[0], fleet.gateways[1]
	session, client := owner.open("192.0.2.10:1"), other.client("192.0.2.10:1", true)
	for range 3 {
		if status := session.ask(t, client); status != http.StatusNoContent {
			t.Fatal(status)
		}
		other.counts(t, relayDiagnostics{OpenConnections: 1, Requests: other.relayed.requests.Load()})
		eventually(t, "the owner closes the connection", func() bool { return owner.clientSockets.reclaim() != 0 })
		other.counts(t, relayDiagnostics{Requests: other.relayed.requests.Load()})
	}
}

// An owner's address has some thousand ports for one gateway, and a client can use up one with each
// connection of its own. None may stay in use for a minute after that, as it would after a client that
// leaves before the owner has said anything.
func TestAClosedRelayLeavesNoPortInUse(t *testing.T) {
	const list, waits = "/proc/net/tcp", "06"
	if _, err := os.ReadFile(list); err != nil {
		t.Skip("the system lists no sockets: ", err)
	}
	fleet := newRelayFleet(t, answerNoContent, "owner", "other")
	other := fleet.gateways[1]
	// No other test uses this address, so no port waits there for one of them.
	listener, err := net.Listen("tcp", "127.0.0.9:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	left := make(chan struct{})
	go func() {
		defer close(left)
		if conn, err := listener.Accept(); err != nil {
			t.Error(err)
		} else {
			_, _ = io.Copy(io.Discard, conn)
			_ = conn.Close()
		}
	}()
	port := listener.Addr().(*net.TCPAddr).Port
	other.Server.config.Port = fmt.Sprint(port)
	fleet.change(func() { fleet.directory["owner"] = billing.Peer{Address: netip.MustParseAddr("127.0.0.9")} })
	session, client := fleet.gateways[0].open("192.0.2.10:1"), other.client("192.0.2.10:1", true)
	ctx, leave := context.WithCancel(t.Context())
	wire, _ := session.request(relayedMetadata, nil)
	answered := make(chan error, 1)
	go func() {
		_, err := sendSession(ctx, client, relayURL, bytes.NewReader(wire), session.owner)
		answered <- err
	}()
	other.counts(t, relayDiagnostics{OpenConnections: 1, Requests: 1})
	leave()
	if err := <-answered; err == nil {
		t.Fatal("an owner that says nothing has answered")
	}
	fleet.rests(t, client)
	<-left
	sockets, err := os.ReadFile(list)
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(sockets)) {
		if fields := strings.Fields(line); fields[2] == fmt.Sprintf("0900007F:%04X", port) && fields[3] == waits {
			t.Fatal("a port stays in use: ", line)
		}
	}
}

// Requests that wait for an owner that says nothing leave with their client, or once too many wait.
func TestAnOwnerThatSaysNothing(t *testing.T) {
	fleet := newRelayFleet(t, answerNoContent, "owner", "other")
	owner, other := fleet.gateways[0], fleet.gateways[1]
	listener := testListener(t)
	defer listener.Close()
	other.Server.config.Port = fmt.Sprint(listener.Addr().(*net.TCPAddr).Port)
	fleet.change(func() { fleet.directory["owner"] = billing.Peer{Address: netip.MustParseAddr("127.0.0.1")} })
	session := owner.open("192.0.2.10:1")
	client := other.client("192.0.2.10:1", true)
	ask := func(ctx context.Context) <-chan string {
		answered := make(chan string, 1)
		wire, _ := session.request(relayedMetadata, nil)
		go func() {
			response, err := sendSession(ctx, client, relayURL, bytes.NewReader(wire), session.owner)
			if err != nil {
				answered <- "nothing"
				return
			}
			_ = response.Body.Close()
			answered <- fmt.Sprint(response.StatusCode, response.Header.Get("Retry-After") != "")
		}()
		return answered
	}
	started := time.Now()
	first := ask(t.Context())
	other.counts(t, relayDiagnostics{OpenConnections: 1, Requests: 1})
	for range 20 * maxSessionStarts {
		other.sessionStarts.begin(t.Context(), http.NewResponseController(new(endableWriter)))
	}
	if answer := <-first; answer != "503 true" {
		t.Error("the request that waited longest got ", answer)
	}
	ctx, leave := context.WithCancel(t.Context())
	second := ask(ctx)
	other.counts(t, relayDiagnostics{OpenConnections: 1, Requests: 2})
	leave()
	if answer := <-second; answer != "nothing" {
		t.Error("a client that left got ", answer)
	}
	fleet.rests(t, client)
	if time.Since(started) > sessionSetupBudget/2 {
		t.Errorf("waited %v for an owner that says nothing", time.Since(started))
	}
}

// A client that stops reading or sending holds memory at both gateways, and memory pressure at the
// one that passes the request on ends it at both.
func TestMemoryPressureEndsStalledRelays(t *testing.T) {
	for _, stalls := range []string{"reading", "sending"} {
		t.Run(stalls, func(t *testing.T) {
			t.Parallel()
			begun, ended := make(chan struct{}), make(chan error, 1)
			fleet := newRelayFleet(t, func(_ *relayGateway, ctx *requestContext) {
				close(begun)
				if stalls == "sending" {
					_, err := io.Copy(io.Discard, ctx.request.Body)
					ended <- err
					return
				}
				for writer := boundedResponse(ctx, noPadding); ; {
					if _, err := writer.Write(make([]byte, 1<<20)); err != nil {
						ended <- err
						return
					}
				}
			}, "owner", "other")
			owner, other := fleet.gateways[0], fleet.gateways[1]
			session, client := owner.open("192.0.2.10:1"), other.client("192.0.2.10:1", true)
			wire, _ := session.request(relayedMetadata, nil)
			output, answer := session.upload(t, client)
			if _, err := output.Write(wire[:len(wire)-1]); err != nil {
				t.Fatal(err)
			}
			<-begun
			reclaim := other.waitingClients.reclaimUpload
			if stalls == "reading" {
				response := <-answer
				defer response.Body.Close()
				reclaim = other.waitingClients.reclaimWrite
			}
			eventually(t, "memory pressure ends the request", func() bool { return reclaim() != 0 })
			if stalls == "sending" {
				if response := <-answer; response != nil && response.StatusCode != http.StatusServiceUnavailable {
					t.Error("a request that did not come gets ", response.Status)
				}
			}
			select {
			case err := <-ended:
				if err == nil {
					t.Fatal("the request looks complete")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the owner goes on with the request")
			}
			fleet.rests(t, client)
		})
	}
}

// Large requests and replies of one client pass side by side.
func TestLargeRequestsPassSideBySide(t *testing.T) {
	fleet := newRelayFleet(t, func(_ *relayGateway, ctx *requestContext) {
		body, err := io.ReadAll(ctx.request.Body)
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = boundedResponse(ctx, noPadding).Write(body)
	}, "owner", "other")
	session, client := fleet.gateways[0].open("192.0.2.10:1"), fleet.gateways[1].client("192.0.2.10:1", true)
	var requests sync.WaitGroup
	for number := range byte(8) {
		content := bytes.Repeat([]byte{number}, 1<<20)
		wire, reply := session.request(relayedMetadata, content)
		requests.Go(func() {
			response, err := sendSession(t.Context(), client, relayURL, bytes.NewReader(wire), session.owner)
			if err != nil {
				t.Error(err)
				return
			}
			if _, body := readSessionResponse(t, response, reply); !bytes.Equal(body, content) {
				t.Errorf("request %d got %d other bytes", number, len(body))
			}
		})
	}
	requests.Wait()
}
