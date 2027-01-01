package stogashttp

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"runtime/metrics"
	"runtime/pprof"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	ref "github.com/StogasAI/stogas/go/reference"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/confidential/attest"
	"github.com/maximhq/bifrost/transports/stogas/confidential/boottest"
	"github.com/maximhq/bifrost/transports/stogas/confidential/channel"
	"github.com/maximhq/bifrost/transports/stogas/confidential/channel/channeltest"
	"github.com/maximhq/bifrost/transports/stogas/ingress"
	"github.com/pires/go-proxyproto"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"golang.org/x/sys/unix"
)

// TestFloodProbe measures what customers and new clients notice while attackers from any number of
// addresses send what costs a gateway the most. One gateway owns the encrypted sessions, and another
// one passes requests on to it. The gateways, the attackers and the measured clients are processes of
// their own on processors of their own. Every connection comes through the real listener, with the
// load balancer's PROXY header, TLS, the scheduler of what comes before a payment and the admission of
// memory. The hardware's quotes, the accounts and the providers are stand-ins.
func TestFloodProbe(t *testing.T) {
	input := os.Getenv("STOGAS_FLOOD_PROBE")
	if input == "" {
		t.Skip("opt-in flood of the gateway's listener")
	}
	var config floodConfig
	if err := json.Unmarshal([]byte(input), &config); err != nil || config.Before < 1 || config.Seconds < 1 {
		t.Fatal("invalid flood configuration", err)
	}
	for _, attack := range config.Attacks {
		if name, _, _ := attack.kind(); floodAttacks[name] == nil || attack.Addresses < 1 || attack.Rate < 1 {
			t.Fatal("invalid attack", attack)
		}
	}
	start := func(cpus string, environment ...string) (gateway floodGateway) {
		process := startFloodProcess(t, cpus, "TestFloodGateway", append(environment, "GOMAXPROCS=4", "GOMEMLIMIT=8GiB")...)
		if err := json.Unmarshal(process.line(t), &gateway); err != nil {
			t.Fatal(err)
		}
		return gateway
	}
	owner := start(config.GatewayCPUs, "STOGAS_FLOOD_PROFILE="+config.Profile)
	encoded, _ := json.Marshal(owner)
	other := start(config.OtherCPUs, "STOGAS_FLOOD_OWNER="+string(encoded))
	config.Owner, config.Other = owner, other
	clients := newFloodClients(t, owner, other)
	if len(config.Attacks) > 0 {
		clients.attackers = config.Attacks[0].Addresses
	}
	encoded, _ = json.Marshal(config)
	attackers := startFloodProcess(t, config.AttackerCPUs, "TestFloodAttackers", "STOGAS_FLOOD_ATTACK="+string(encoded))
	attackers.line(t)
	attackers.say(t)
	attacked := time.Now()
	time.Sleep(time.Duration(config.Before) * time.Second)
	before, otherBefore := owner.stats(t), other.stats(t)
	started := time.Now()
	measured := clients.measure(attacked, time.Duration(config.Seconds)*time.Second)
	elapsed := time.Since(started).Seconds()
	after, otherAfter := owner.stats(t), other.stats(t)
	attackers.say(t)
	result, err := json.Marshal(map[string]any{
		"attacks": config.Attacks, "clients": measured, "attacked": json.RawMessage(attackers.line(t)),
		"processors_used": (after.CPUSeconds - before.CPUSeconds) / elapsed,
		"before":          before.Turns, "after": after.Turns, "sessions_open": after.Sessions.Open,
		"memory_reserved": after.MemoryReserved, "resident_bytes": after.ResidentBytes, "most_connections": after.MostConnections,
		"scheduling_ms": map[string]float64{"p50": after.waited(before, 50), "p95": after.waited(before, 95), "p99": after.waited(before, 99)},
		"other": map[string]any{
			"processors_used": (otherAfter.CPUSeconds - otherBefore.CPUSeconds) / elapsed, "relays": otherAfter.Relays,
			"memory_reserved": otherAfter.MemoryReserved, "resident_bytes": otherAfter.ResidentBytes, "most_connections": otherAfter.MostConnections,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("FLOOD_PROBE=%s\n", result)
}

type floodConfig struct {
	Attacks      []floodAttack `json:"attacks"`
	Before       int           `json:"before"` // seconds for which the attacks last before the measurement
	Seconds      int           `json:"seconds"`
	GatewayCPUs  string        `json:"gateway_cpus"`
	OtherCPUs    string        `json:"other_cpus"`
	AttackerCPUs string        `json:"attacker_cpus"`
	Profile      string        `json:"profile"` // a file for what the gateway's processors do during the measurement
	// The gateway that owns the sessions, and the one that passes requests on to it.
	Owner floodGateway `json:"owner"`
	Other floodGateway `json:"other"`
}

type floodAttack struct {
	Name      string `json:"name"` // one of floodAttacks, perhaps after one of floodAccounts and floodAtOther
	Addresses int    `json:"addresses"`
	Rate      int    `json:"rate"` // that the attackers offer in a second
}

// floodAccounts are attackers with an account: one whose requests settle, as those of a stolen key do,
// one whose requests never settle, and one with which that begins after a while.
var floodAccounts = map[string]string{"paid ": floodAttacker, "failing ": floodDebtor, "lapsed ": floodLapsed}

const (
	floodAttacker = "attacker"
	floodDebtor   = "debtor"
	floodLapsed   = "lapsed"
	// floodSettled is how many requests of the last one settle.
	floodSettled = 50
	floodAtOther = "other " // against the gateway that passes requests on
	// floodFleet is how many gateways the other one can pass requests on to. All are the owner.
	floodFleet = 100
)

func (a floodAttack) kind() (name, organization string, atOther bool) {
	name = a.Name
	for prefix, account := range floodAccounts {
		if rest, found := strings.CutPrefix(name, prefix); found {
			name, organization = rest, account
		}
	}
	name, atOther = strings.CutPrefix(name, floodAtOther)
	return name, organization, atOther
}

type floodGateway struct {
	Address string `json:"address"`
	Stats   string `json:"stats"`
	Key     []byte `json:"key"` // the SHA-512 of its TLS key
}

type floodStats struct {
	CPUSeconds     float64                    `json:"cpu_seconds"`
	ResidentBytes  int64                      `json:"resident_bytes"`
	MemoryReserved int64                      `json:"memory_reserved"`
	Sessions       channel.SessionDiagnostics `json:"sessions"`
	Turns          ingress.Diagnostics        `json:"turns"`
	Relays         relayDiagnostics           `json:"relays"`
	// MostConnections took a place at the load balancer at the same time since the gateway started.
	MostConnections int32 `json:"most_connections"`
	// Scheduling is how long goroutines that could run waited for a processor.
	Scheduling metrics.Float64Histogram `json:"scheduling"`
}

// waited is how long most goroutines waited for a processor between two stats, in milliseconds.
func (s floodStats) waited(before floodStats, percent int) float64 {
	var all uint64
	counts := slices.Clone(s.Scheduling.Counts)
	for i := range counts {
		counts[i] -= before.Scheduling.Counts[i]
		all += counts[i]
	}
	seen := uint64(0)
	for i, count := range counts {
		if seen += count; seen*100 >= all*uint64(percent) {
			return s.Scheduling.Buckets[i+1] * 1e3
		}
	}
	return 0
}

func (g floodGateway) stats(t *testing.T) (stats floodStats) {
	t.Helper()
	response, err := http.Get("http://" + g.Stats)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if err := json.NewDecoder(response.Body).Decode(&stats); err != nil {
		t.Fatal(err)
	}
	return stats
}

// floodProcess is this test binary once more, in another role. It writes lines to the probe, and
// the probe tells it when to go on.
type floodProcess struct {
	input  io.WriteCloser
	output *bufio.Reader
}

func startFloodProcess(t *testing.T, cpus, role string, environment ...string) *floodProcess {
	t.Helper()
	command := exec.Command("taskset", "-c", cpus, os.Args[0], "-test.run=^"+role+"$", "-test.timeout=10m")
	command.Env = append(append(os.Environ(), "STOGAS_FLOOD_ROLE="+role), environment...)
	command.Stderr = os.Stderr
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = input.Close()
		_ = command.Wait()
	})
	return &floodProcess{input: input, output: bufio.NewReader(output)}
}

const floodLine = "FLOOD="

func (p *floodProcess) line(t *testing.T) []byte {
	t.Helper()
	var said strings.Builder
	for {
		line, err := p.output.ReadString('\n')
		if err != nil {
			t.Fatal("a process of the flood ended: ", err, said.String())
		}
		if value, found := strings.CutPrefix(line, floodLine); found {
			return []byte(value)
		}
		said.WriteString(line)
	}
}

func (p *floodProcess) say(t *testing.T) {
	t.Helper()
	if _, err := io.WriteString(p.input, "go on\n"); err != nil {
		t.Fatal(err)
	}
}

// floodRole skips a test that is only a process of the probe, and returns what the probe says to it.
func floodRole(t *testing.T) *bufio.Reader {
	t.Helper()
	if os.Getenv("STOGAS_FLOOD_ROLE") != t.Name() {
		t.Skip("a process of TestFloodProbe")
	}
	return bufio.NewReader(os.Stdin)
}

const floodNode = "owner"

func floodFleetNode(index int) string { return fmt.Sprint(floodNode, "-", index%floodFleet) }

var floodBoot = sha512.Sum512([]byte("flood"))

func TestFloodGateway(t *testing.T) {
	probe := floodRole(t)
	nodeID, address, known := floodNode, "127.0.0.1:0", make(map[string]billing.Peer)
	if encoded := os.Getenv("STOGAS_FLOOD_OWNER"); encoded != "" {
		var owner floodGateway
		if err := json.Unmarshal([]byte(encoded), &owner); err != nil {
			t.Fatal(err)
		}
		host, port, _ := net.SplitHostPort(owner.Address)
		peer := billing.Peer{Address: netip.MustParseAddr(host), TLSKeySHA512: [64]byte(owner.Key)}
		known[floodNode] = peer
		for index := range floodFleet {
			known[floodFleetNode(index)] = peer
		}
		nodeID, address = "other", net.JoinHostPort("127.0.0.2", port)
	}
	memory := newRequestMemoryAdmission()
	if err := memory.protectRequestMemory(128 << 20); err != nil {
		t.Fatal(err)
	}
	batcher, err := attest.NewBatcher(&sessionTestAttester{delay: 5 * time.Millisecond}, boottest.Shared(t).Keys, memory.confidentialReservation(quoteRetainedBytes))
	if err != nil {
		t.Fatal(err)
	}
	turns := ingress.NewTurns()
	setup, err := channel.NewServerSetup(attest.Production, floodBoot, 5*time.Minute, batcher, turns)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := channel.NewStore(setup, memory.confidentialReservation(encryptedSessionRetainedBytes))
	if err != nil {
		t.Fatal(err)
	}
	connections, err := attest.NewConnectionProver(attest.Production, floodBoot, batcher)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{memory: memory, requests: newRequestDrain(), sessions: sessions, sessionNodeID: nodeID, connections: connections, turns: turns}
	server.peers.read = func(context.Context) (map[string]billing.Peer, error) { return known, nil }
	memory.reclaim = server.reclaimIdleMemory
	server.routes()
	catalog, refusal := make([]byte, 316<<10), make([]byte, 200)
	var lapsed atomic.Int64
	server.server.Handler = chain(func(ctx *requestContext) {
		if ctx.request.URL.Path == floodCatalogPath {
			_, _ = ctx.writer.Write(catalog)
			return
		}
		organization, found := strings.CutPrefix(ctx.request.Header.Get("Authorization"), "Bearer ")
		if !found {
			ctx.writer.WriteHeader(http.StatusUnauthorized)
			_, _ = ctx.writer.Write(refusal)
			return
		}
		if message, forged := strings.CutPrefix(organization, floodToken); forged {
			mac := hmac.New(sha512.New, refusal[:sha512.Size])
			_, _ = io.WriteString(mac, message)
			mac.Sum(nil)
			ctx.writer.WriteHeader(http.StatusUnauthorized)
			_, _ = ctx.writer.Write(refusal)
			return
		}
		if _, err := io.Copy(io.Discard, ctx.request.Body); err != nil {
			ctx.writer.WriteHeader(http.StatusBadRequest)
			return
		}
		server.markHeld(ctx, organization)
		_, _ = ctx.writer.Write(make([]byte, 4096))
		if organization != floodDebtor && (organization != floodLapsed || lapsed.Add(1) <= floodSettled) {
			server.markPaid(ctx, organization)
		} else {
			ingressConn(ctx.request.Context()).Unpaid()
		}
	}, server.publicRequests, securityHeaders, server.admitLocation, cors, server.sessionTransport)
	certificates := testCertificateStore(t)
	key := certificateKey(t, certificates)
	config := server.ordinaryTLSConfig()
	config.GetCertificate = certificates.Certificate
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	_, server.config.Port, _ = net.SplitHostPort(listener.Addr().String())
	stats := testListener(t)
	places := &floodPlaces{Listener: listener}
	go func() {
		_ = server.server.Serve(server.ingressListener(places, strongestKeyExchange(config)))
	}()
	var most atomic.Int32
	go func() {
		for range time.Tick(time.Millisecond) {
			most.Store(max(most.Load(), places.taken.Load()))
		}
	}()
	profile := floodProfile(t)
	go func() {
		_ = http.Serve(stats, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			profile()
			var usage syscall.Rusage
			_ = syscall.Getrusage(syscall.RUSAGE_SELF, &usage)
			scheduling := []metrics.Sample{{Name: "/sched/latencies:seconds"}}
			metrics.Read(scheduling)
			waits := *scheduling[0].Value.Float64Histogram()
			waits.Buckets = slices.Clone(waits.Buckets) // JSON has no infinity
			waits.Buckets[0], waits.Buckets[len(waits.Buckets)-1] = 0, 1e3
			_ = json.NewEncoder(writer).Encode(floodStats{
				CPUSeconds:    time.Duration(usage.Utime.Nano() + usage.Stime.Nano()).Seconds(),
				ResidentBytes: usage.Maxrss << 10, MemoryReserved: memory.reserved.Load(),
				Sessions: sessions.Diagnostics(), Turns: turns.Diagnostics(), Scheduling: waits, Relays: server.relayed.diagnostics(),
				MostConnections: most.Load(),
			})
		}))
	}()
	gateway, _ := json.Marshal(floodGateway{Address: listener.Addr().String(), Stats: stats.Addr().String(), Key: key[:]})
	fmt.Printf("%s%s\n", floodLine, gateway)
	_, _ = io.Copy(io.Discard, probe)
}

// floodPlaces counts the connections that take a place at the load balancer, which are those that the
// gateway has accepted and whose socket has not ended.
type floodPlaces struct {
	net.Listener
	taken atomic.Int32
}

type floodPlace struct {
	*net.TCPConn
	leave func()
}

func (p *floodPlaces) Accept() (net.Conn, error) {
	conn, err := p.Listener.Accept()
	if err != nil {
		return nil, err
	}
	p.taken.Add(1)
	return &floodPlace{TCPConn: conn.(*net.TCPConn), leave: sync.OnceFunc(func() { p.taken.Add(-1) })}, nil
}

func (p *floodPlace) Close() error {
	defer p.leave()
	return p.TCPConn.Close()
}

// floodProfile returns what starts the profile of the gateway's processors, if the probe wants one,
// and then ends it. The probe asks for the stats before and after its measurement.
func floodProfile(t *testing.T) func() {
	path := os.Getenv("STOGAS_FLOOD_PROFILE")
	if path == "" {
		return func() {}
	}
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	start := sync.OnceFunc(func() { _ = pprof.StartCPUProfile(file) })
	started := false
	return func() {
		if started {
			pprof.StopCPUProfile()
			_ = file.Close()
		}
		start()
		started = true
	}
}

// Blocks of addresses, so that no two kinds of client share one.
const (
	floodCustomers byte = 1 + iota
	floodNewcomers
	floodAttackers
)

const (
	// floodOffice is the address among the customers' from which a whole company comes.
	floodOffice = 3
	// floodRobbed is the first of floodMachines, the addresses of the customer whose key an attacker has.
	floodRobbed   = 10
	floodMachines = 10
)

func floodAddress(block byte, index int) netip.Addr {
	return netip.AddrFrom4([4]byte{100 + block, byte(index >> 16), byte(index >> 8), byte(index)})
}

// dial connects as the load balancer does for a client at the address. Its header comes with the
// connection, however much else the attackers have to do. Floods would run out of ports, so a
// closed connection leaves none in use, and each block of clients dials from many addresses of its own.
func (g floodGateway) dial(ctx context.Context, client netip.Addr) (net.Conn, error) {
	target := netip.MustParseAddrPort(g.Address)
	header, err := proxyproto.HeaderProxyFromAddrs(2, net.TCPAddrFromAddrPort(netip.AddrPortFrom(client, 40000)), net.TCPAddrFromAddrPort(target)).Format()
	if err != nil {
		return nil, err
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	socket := os.NewFile(uintptr(fd), "socket")
	defer socket.Close()
	from := client.As4()
	err = errors.Join(
		syscall.SetsockoptLinger(fd, syscall.SOL_SOCKET, syscall.SO_LINGER, &syscall.Linger{Onoff: 1}),
		syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, unix.IP_BIND_ADDRESS_NO_PORT, 1),
		syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, from[0], from[3] % 16, 1}}),
	)
	if err != nil {
		return nil, err
	}
	if err := syscall.Connect(fd, &syscall.SockaddrInet4{Addr: target.Addr().As4(), Port: int(target.Port())}); err != nil && err != syscall.EINPROGRESS {
		return nil, err
	}
	// On the way within this machine the connection stands by now, or else the header waits for it.
	sent, _ := syscall.Write(fd, header)
	conn, err := net.FileConn(socket)
	if err != nil {
		return nil, err
	}
	if sent < len(header) {
		deadline, _ := ctx.Deadline()
		if err := errors.Join(conn.SetWriteDeadline(deadline), second(conn.Write(header[max(0, sent):])), conn.SetWriteDeadline(time.Time{})); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	return conn, nil
}

func second[T any](_ T, err error) error { return err }

func floodTLS(groups ...tls.CurveID) *tls.Config {
	return &tls.Config{InsecureSkipVerify: true, ServerName: "api-staging.stogas.ai", MinVersion: tls.VersionTLS13, CurvePreferences: groups, NextProtos: []string{"h2"}}
}

// connect opens an HTTP/2 connection for a client at the address.
func (g floodGateway) connect(ctx context.Context, client netip.Addr, config *tls.Config) (*floodConnection, error) {
	raw, err := g.dial(ctx, client)
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, config)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	requests, err := new(http2.Transport).NewClientConn(conn)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return &floodConnection{ClientConn: requests, raw: raw}, nil
}

type floodConnection struct {
	*http2.ClientConn
	raw net.Conn
}

func (c *floodConnection) close() { _ = c.raw.Close() }

// post sends a request and returns its response, whose body the caller closes. The owner's sessions
// are those of floodNode, unless the request names another one. Without a body, a request for a session
// asks for the proof of the connection.
func (c *floodConnection) post(ctx context.Context, path, organization string, body []byte, node ...string) (*http.Response, error) {
	method := http.MethodPost
	if path == sessionPath && body == nil {
		method = http.MethodGet
	}
	request, err := http.NewRequestWithContext(ctx, method, "https://api-staging.stogas.ai"+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if path == sessionPath && body != nil {
		request.Header.Set("Content-Type", sessionContentType)
		if len(body) >= 6 && body[5] == 3 {
			request.Header.Set(sessionNodeHeader, append(node, floodNode)[0])
		}
	}
	if organization != "" {
		request.Header.Set("Authorization", "Bearer "+organization)
	}
	return c.RoundTrip(request)
}

const (
	floodRequestPath = "/v1/chat/completions"
	floodCatalogPath = "/v1/catalog"
	floodToken       = "stogas_dashboard_v1."
)

// ask sends an ordinary request that a hold pays for.
func (c *floodConnection) ask(ctx context.Context, organization string, body []byte) error {
	response, err := c.post(ctx, floodRequestPath, organization, body)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(response.Body)
	if err == nil && (response.StatusCode != http.StatusOK || len(answer) != 4096) {
		err = fmt.Errorf("status %d with %d bytes", response.StatusCode, len(answer))
	}
	return err
}

// prove checks that the connection ends in the gateway's boot, as a client of attested TLS does before
// it sends anything else.
func (c *floodConnection) prove(ctx context.Context) error {
	response, err := c.post(ctx, sessionPath, "", nil)
	if err != nil {
		return err
	}
	evidence, err := readConnectionProof(response)
	if err != nil {
		return err
	}
	return provesConnection(evidence, response.TLS, floodBoot)
}

// floodSession is the client of an encrypted session.
type floodSession struct {
	*channeltest.Client
	next atomic.Uint64
}

func (c *floodConnection) openSession(ctx context.Context, t *testing.T) (*floodSession, error) {
	setup := channeltest.NewSetup(ref.MLKEM1024P384)
	response, err := c.post(ctx, sessionPath, "", setup.Hello)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	reply, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("setup status %d", response.StatusCode)
	}
	return &floodSession{Client: channeltest.NewClient(channeltest.Complete(t, setup, reply, floodBoot))}, nil
}

// ask sends a request in the session. One that follows a reply opens the session's next turn.
func (s *floodSession) ask(ctx context.Context, conn *floodConnection, organization string) error {
	number := s.next.Add(1) - 1
	metadata := fmt.Appendf(nil, `{"method":"POST","path":%q,"headers":{"authorization":"Bearer %s"}}`, floodRequestPath, organization)
	response, err := conn.post(ctx, sessionPath, "", s.Wire(number, metadata, []byte(`{}`), channel.MaxRecordPlaintext))
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("session status %d", response.StatusCode)
	}
	reply, status := s.Reply(number), sessionResponseMetadata{}
	for {
		kind, content, err := reply.Read(response.Body)
		if errors.Is(err, io.EOF) && reply.Finished && status.Status == http.StatusOK {
			return nil
		}
		if err != nil {
			return fmt.Errorf("inner status %d: %w", status.Status, err)
		}
		if channel.Kind(kind) == channel.Metadata {
			if err := json.Unmarshal(content, &status); err != nil {
				return err
			}
		}
	}
}

// floodClients are the clients that the probe measures: a customer with open connections and one
// who opens new ones, a large one, and new clients from addresses that the gateway has never seen.
type floodClients struct {
	t                    *testing.T
	owner, other         floodGateway
	open, encrypted      *floodConnection                // to the owner of the session
	robbed               atomic.Pointer[floodConnection] // of the customer whose key an attacker has
	robbedEncrypted      *floodConnection
	robbedSession        *floodSession
	session              *floodSession
	otherOpen, otherWise *floodConnection // to the other gateway, for its own customer and for the session
	newcomers            atomic.Int64
	reconnected          atomic.Int64 // from the robbed customer's machines
	attackers            int          // the addresses of the first attack, if there is one
}

func newFloodClients(t *testing.T, owner, other floodGateway) *floodClients {
	t.Helper()
	c := &floodClients{t: t, owner: owner, other: other}
	connect := func(gateway floodGateway, index int) *floodConnection {
		conn, err := gateway.connect(t.Context(), floodAddress(floodCustomers, index), floodTLS())
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	c.open, c.encrypted, c.otherOpen, c.otherWise = connect(owner, 1), connect(owner, 2), connect(other, 1), connect(other, 2)
	c.robbed.Store(connect(owner, floodRobbed))
	c.robbedEncrypted = connect(owner, floodRobbed+1)
	known := map[int]string{floodOffice: "office"}
	for machine := range floodMachines {
		known[floodRobbed+machine] = floodAttacker
	}
	for address, organization := range known {
		conn := connect(owner, address)
		defer conn.close()
		if err := conn.ask(t.Context(), organization, nil); err != nil {
			t.Fatal(err)
		}
	}
	var err error
	if c.session, err = c.encrypted.openSession(t.Context(), t); err != nil {
		t.Fatal(err)
	}
	if c.robbedSession, err = c.robbedEncrypted.openSession(t.Context(), t); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := errors.Join(c.open.ask(t.Context(), "customer", nil), c.session.ask(t.Context(), c.encrypted, "customer"),
			c.otherOpen.ask(t.Context(), "customer", nil), c.session.ask(t.Context(), c.otherWise, "customer"),
			c.robbed.Load().ask(t.Context(), floodAttacker, nil), c.robbedSession.ask(t.Context(), c.robbedEncrypted, floodAttacker)); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

// askRobbed sends a request on the open connection of the customer whose key an attacker has. Like
// other clients, this one connects again once its connection has ended.
func (c *floodClients) askRobbed(ctx context.Context, body []byte) error {
	conn := c.robbed.Load()
	if !conn.CanTakeNewRequest() {
		again, err := c.owner.connect(ctx, floodAddress(floodCustomers, floodRobbed), floodTLS())
		if err != nil {
			return err
		}
		if !c.robbed.CompareAndSwap(conn, again) {
			defer again.close()
		}
		conn = again
	}
	return conn.ask(ctx, floodAttacker, body)
}

// floodOutcome is what the clients of one kind noticed.
type floodOutcome struct {
	Count    int            `json:"count"`
	Failures map[string]int `json:"failures,omitempty"`
	P50      float64        `json:"p50_ms"`
	P95      float64        `json:"p95_ms"`
	P99      float64        `json:"p99_ms"`
	Longest  float64        `json:"max_ms"`
	// LastFailure is when the last of those that failed began, since the attacks did.
	LastFailure float64 `json:"last_failure_s,omitempty"`
}

func (c *floodClients) measure(attacked time.Time, duration time.Duration) map[string]floodOutcome {
	reconnect := func(ctx context.Context, gateway floodGateway, address netip.Addr, config *tls.Config, use func(*floodConnection) error) error {
		conn, err := gateway.connect(ctx, address, config)
		if err != nil {
			return err
		}
		defer conn.close()
		return use(conn)
	}
	requestOf := func(ctx context.Context, organization string) func(*floodConnection) error {
		return func(conn *floodConnection) error { return conn.ask(ctx, organization, nil) }
	}
	request := func(ctx context.Context) func(*floodConnection) error { return requestOf(ctx, "customer") }
	attested := func(ctx context.Context) func(*floodConnection) error {
		return func(conn *floodConnection) error { return cmp.Or(conn.prove(ctx), conn.ask(ctx, "customer", nil)) }
	}
	session := func(ctx context.Context) func(*floodConnection) error {
		return func(conn *floodConnection) error {
			session, err := conn.openSession(ctx, c.t)
			if err != nil {
				return err
			}
			return session.ask(ctx, conn, "customer")
		}
	}
	// Each from a network of its own as far as there are enough, or from one in which attackers are too.
	newcomer := func() netip.Addr {
		index := int(c.newcomers.Add(1))
		return floodAddress(floodNewcomers, index%256<<16|index/256)
	}
	neighbor := func() netip.Addr {
		if c.attackers == 0 {
			return newcomer()
		}
		last := max(c.attackers, 1<<16) - 1
		return (&flooder{addresses: last + 1}).address(last - int(c.newcomers.Add(1)))
	}
	megabyte := make([]byte, 1<<20)
	kinds := map[string]func(context.Context) error{
		// On connections and in a session that are open.
		"request": func(ctx context.Context) error { return c.open.ask(ctx, "customer", nil) },
		"upload":  func(ctx context.Context) error { return c.open.ask(ctx, "customer", megabyte) },
		"turn":    func(ctx context.Context) error { return c.session.ask(ctx, c.encrypted, "customer") },
		// Of the organization that pays for the attack, because someone has stolen its key.
		"robbed request": func(ctx context.Context) error { return c.askRobbed(ctx, nil) },
		"robbed upload":  func(ctx context.Context) error { return c.askRobbed(ctx, megabyte) },
		"robbed turn":    func(ctx context.Context) error { return c.robbedSession.ask(ctx, c.robbedEncrypted, floodAttacker) },
		"robbed connection": func(ctx context.Context) error {
			machine := floodAddress(floodCustomers, floodRobbed+int(c.reconnected.Add(1))%floodMachines)
			return reconnect(ctx, c.owner, machine, floodTLS(), requestOf(ctx, floodAttacker))
		},
		// The same customer opens a new connection or session.
		"connection": func(ctx context.Context) error {
			return reconnect(ctx, c.owner, floodAddress(floodCustomers, 1), floodTLS(), request(ctx))
		},
		"attested": func(ctx context.Context) error {
			return reconnect(ctx, c.owner, floodAddress(floodCustomers, 1), floodTLS(tls.SecP384r1MLKEM1024), attested(ctx))
		},
		"session": func(ctx context.Context) error { return session(ctx)(c.encrypted) },
		// The machines of a large customer, behind the one address of its office, many at once.
		"office": func(ctx context.Context) error {
			return reconnect(ctx, c.owner, floodAddress(floodCustomers, floodOffice), floodTLS(), requestOf(ctx, "office"))
		},
		// Clients that the gateway does not know.
		"new connection": func(ctx context.Context) error {
			return reconnect(ctx, c.owner, newcomer(), floodTLS(), request(ctx))
		},
		"new attested": func(ctx context.Context) error {
			return reconnect(ctx, c.owner, newcomer(), floodTLS(tls.SecP384r1MLKEM1024), attested(ctx))
		},
		"new upload": func(ctx context.Context) error {
			return reconnect(ctx, c.owner, newcomer(), floodTLS(), func(conn *floodConnection) error {
				return conn.ask(ctx, "customer", megabyte)
			})
		},
		"new session": func(ctx context.Context) error {
			return reconnect(ctx, c.owner, newcomer(), floodTLS(), session(ctx))
		},
		"new neighbor": func(ctx context.Context) error {
			return reconnect(ctx, c.owner, neighbor(), floodTLS(), request(ctx))
		},
		// Requests that the other gateway passes on, over an open connection and over a new one.
		"relayed turn": func(ctx context.Context) error { return c.session.ask(ctx, c.otherWise, "customer") },
		"relayed connection": func(ctx context.Context) error {
			return reconnect(ctx, c.other, floodAddress(floodCustomers, 2), floodTLS(), func(conn *floodConnection) error {
				return c.session.ask(ctx, conn, "customer")
			})
		},
		// Customers of the other gateway itself.
		"other request": func(ctx context.Context) error { return c.otherOpen.ask(ctx, "customer", nil) },
		"other connection": func(ctx context.Context) error {
			return reconnect(ctx, c.other, floodAddress(floodCustomers, 1), floodTLS(), request(ctx))
		},
	}
	const perSecond, machines = 20, 10
	outcomes := make(map[string]floodOutcome, len(kinds))
	var mu sync.Mutex
	var measuring sync.WaitGroup
	start := time.Now()
	offset := time.Duration(0)
	for name, use := range kinds {
		offset += time.Second / perSecond / time.Duration(len(kinds))
		began := start.Add(offset)
		measuring.Go(func() {
			var latencies []float64
			var lastFailure float64
			failures := map[string]int{}
			var running sync.WaitGroup
			// Requests start on time however slow the ones before are, as those of many clients do.
			count := int(duration.Seconds() * perSecond)
			for index := range count {
				if name == "office" {
					index -= index % machines
				}
				time.Sleep(time.Until(began.Add(time.Duration(index) * time.Second / perSecond)))
				running.Go(func() {
					ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer cancel()
					sent := time.Now()
					err := use(ctx)
					latency := float64(time.Since(sent).Microseconds()) / 1e3
					mu.Lock()
					defer mu.Unlock()
					if err != nil {
						failures[floodFailure(err)]++
						lastFailure = max(lastFailure, float64(sent.Sub(attacked).Milliseconds())/1e3)
						return
					}
					latencies = append(latencies, latency)
				})
			}
			running.Wait()
			outcome := floodOutcome{Count: count, Failures: failures, LastFailure: lastFailure}
			if slices.Sort(latencies); len(latencies) > 0 {
				percentile := func(p int) float64 { return latencies[(len(latencies)*p+99)/100-1] }
				outcome.P50, outcome.P95, outcome.P99, outcome.Longest = percentile(50), percentile(95), percentile(99), percentile(100)
			}
			mu.Lock()
			defer mu.Unlock()
			outcomes[name] = outcome
		})
	}
	measuring.Wait()
	return outcomes
}

// floodFailure names a failure without the ports in it.
func floodFailure(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "no answer"
	}
	if network, ok := errors.AsType[*net.OpError](err); ok {
		return "connection: " + network.Err.Error()
	}
	return err.Error()
}

// floodPending is how many answers of one kind the attackers wait for.
const floodPending = 80_000

// flooder sends one kind of attack from addresses of its own.
type flooder struct {
	t            *testing.T
	target       floodGateway // which it floods
	owner        floodGateway // of the sessions that it sends requests on
	block        int
	addresses    int
	organization string // that sends a request on each connection first, if any
	answered     atomic.Int64
	failed       atomic.Int64
	sent         atomic.Int64
}

// address is one of a block, as those of a network that the attacker has, or with a million of them one
// anywhere on the Internet, as those of a botnet, of which none comes twice in a run.
func (f *flooder) address(index int) netip.Addr {
	index %= f.addresses
	if f.addresses < 1_000_000 {
		return floodAddress(floodAttackers+byte(f.block), index)
	}
	for number := uint32(index) + uint32(f.block)<<28; ; number += 1 << 27 {
		address := netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, number*2_654_435_761)))
		if first := address.As4()[0]; first != 100+floodCustomers && first != 100+floodNewcomers {
			return address
		}
	}
}

func (f *flooder) dial(index int) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(f.t.Context(), sessionSetupBudget)
	defer cancel()
	return f.target.dial(ctx, f.address(index))
}

// floodAttacks prepare an attack and return what sends its request number index.
var floodAttacks = map[string]func(*flooder) func(index int) error{
	// The first message of a TLS handshake makes the gateway do all of its work for it.
	"tls": func(f *flooder) func(int) error {
		if f.organization != "" {
			f.connections() // which pay for a request from each address
		}
		return f.handshake(floodTLS(tls.SecP384r1MLKEM1024))
	},
	// A connection with its proof, or with the setup of an encrypted session. Both take from what
	// handshakes and from what unpaid answers may send.
	"attested": func(f *flooder) func(int) error {
		return f.arrive(func(ctx context.Context, conn *floodConnection) error {
			if err := conn.prove(ctx); err != nil {
				return err
			}
			conn.rest()
			return nil
		})
	},
	"encrypted": func(f *flooder) func(int) error {
		hello := channeltest.NewSetup(ref.MLKEM1024X448SNTRUP1277).Hello
		return f.arrive(func(ctx context.Context, conn *floodConnection) error {
			if err := conn.send(ctx, sessionPath, hello, http.StatusOK); err != nil {
				return err
			}
			conn.rest()
			return nil
		})
	},
	// A connection that never starts its handshake.
	"silent": func(f *flooder) func(int) error {
		return func(index int) error {
			conn, err := f.dial(index)
			if err != nil {
				return err
			}
			defer conn.Close()
			_, _ = conn.Read(make([]byte, 1))
			return nil
		}
	},
	"hold": (*flooder).hold,
	// The setup of a session with the key exchange that costs the gateway the most.
	"setup": func(f *flooder) func(int) error {
		hello := channeltest.NewSetup(ref.MLKEM1024X448SNTRUP1277).Hello
		return f.requests(func(int, *floodConnection) ([]byte, error) { return hello, nil })
	},
	// Setups that their client gives up while the gateway works on them, or that never arrive in full.
	"abandoned": func(f *flooder) func(int) error {
		return f.setups(func(c *floodWriter, hello []byte) {
			if c.count > 0 {
				c.frame(http2.FrameRSTStream, 0, c.stream, []byte{0, 0, 0, 8})
			}
			c.request(0, floodSetupFields)
			c.frame(http2.FrameData, http2.FlagDataEndStream, c.stream, hello)
			c.count++
		})
	},
	"unfinished": func(f *flooder) func(int) error {
		return f.setups(func(c *floodWriter, hello []byte) {
			if c.count >= floodStreams {
				c.frame(http2.FrameRSTStream, 0, c.stream-2*(floodStreams-1), []byte{0, 0, 0, 8})
			}
			c.request(0, floodSetupFields)
			c.frame(http2.FrameData, 0, c.stream, hello[:len(hello)-1])
			c.count++
		})
	},
	// Only the client of a session can make each forged start cost the key exchange of its next turn.
	"turn": (*flooder).turns,
	// The other gateway passes the forged starts on.
	"relayed turn": (*flooder).turns,
	// For each new connection with a request for the owner, the other gateway opens one too. The owner
	// refuses the request, because it has no such session.
	"relay": func(f *flooder) func(int) error {
		return f.arrive(func(ctx context.Context, conn *floodConnection) error {
			return conn.send(ctx, sessionPath, floodStart, http.StatusBadRequest)
		})
	},
	// Anyone can ask for the session of a gateway that does not exist, by another name each time, or
	// have each connection ask all gateways of a fleet.
	"relay to none": func(f *flooder) func(int) error {
		return f.astray(func(index, _ int) string { return fmt.Sprint("none-", index) })
	},
	"relay to many": func(f *flooder) func(int) error {
		return f.astray(func(index, connections int) string { return floodFleetNode(index / connections) })
	},
	// Anyone can ask for the proof of an open connection over and over.
	"proof": func(f *flooder) func(int) error {
		connections := f.connections()
		return func(index int) error { return f.discard(connections[index%len(connections)], sessionPath, "", nil) }
	},
	// Anyone can send a request that holds nothing, and download the catalog.
	"request": func(f *flooder) func(int) error {
		connections := f.connections()
		return func(index int) error {
			return f.discard(connections[index%len(connections)], floodRequestPath, "", nil)
		}
	},
	// A forged token that looks like those of dashboard sessions costs the check of its MAC.
	"token": func(f *flooder) func(int) error {
		connections, token := f.connections(), floodToken+strings.Repeat("a", 7<<10)
		return func(index int) error {
			return f.discard(connections[index%len(connections)], floodRequestPath, token, nil)
		}
	},
	"download": func(f *flooder) func(int) error {
		connections := f.connections()
		return func(index int) error {
			return f.discard(connections[index%len(connections)], floodCatalogPath, "", nil)
		}
	},
	// Every connection sends many requests, all in the same moment of each second.
	"burst": func(f *flooder) func(int) error {
		send := f.write("h2", func(c *floodWriter) {
			for range 200 {
				c.request(http2.FlagHeadersEndStream, floodFields(floodRequestPath))
			}
		})
		return func(index int) error {
			time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
			return send(index)
		}
	},
	// Each request of the attacks below is as much as fits into a TLS record.
	"pipelined": func(f *flooder) func(int) error {
		return f.write("http/1.1", func(c *floodWriter) { c.fill([]byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n")) })
	},
	"reset": func(f *flooder) func(int) error {
		// GET, https and / from HPACK's static table, and an authority of one byte.
		fields := []byte{0x82, 0x87, 0x84, 0x01, 1, 'a'}
		return f.write("h2", func(c *floodWriter) {
			for len(c.data) < floodRecordBytes {
				c.request(http2.FlagHeadersEndStream, fields)
				c.frame(http2.FrameRSTStream, 0, c.stream, []byte{0, 0, 0, 8})
			}
		})
	},
	// Compressed as far as HPACK can.
	"headers": func(f *flooder) func(int) error {
		fields := append(floodFields(floodRequestPath), hpackField("a", strings.Repeat("a", 10_000))...)
		return f.write("h2", func(c *floodWriter) {
			c.request(http2.FlagHeadersEndStream, fields)
			c.request(http2.FlagHeadersEndStream, fields)
		})
	},
	"ping": func(f *flooder) func(int) error {
		return f.write("h2", func(c *floodWriter) { c.frames(http2.FramePing, 0, make([]byte, 8)) })
	},
	"window": func(f *flooder) func(int) error {
		return f.write("h2", func(c *floodWriter) { c.frames(http2.FrameWindowUpdate, 0, []byte{0, 0, 0, 1}) })
	},
	// Each change of the window that a stream begins with concerns all streams that are open.
	"settings": func(f *flooder) func(int) error {
		return f.blocked(func(c *floodWriter) {
			for len(c.data) < floodRecordBytes {
				c.count++
				c.frame(http2.FrameSettings, 0, 0, []byte{0, 4, 0, 0, 0, byte(c.count % 2)})
			}
		})
	},
	// The gateway may send one more byte of an answer at a time.
	"drip": func(f *flooder) func(int) error {
		return f.blocked(func(c *floodWriter) {
			for len(c.data) < floodRecordBytes {
				c.count++
				c.frame(http2.FrameWindowUpdate, 0, uint32(2*(c.count%floodStreams)+1), []byte{0, 0, 0, 1})
			}
		})
	},
	// Refusals that nobody reads, as many on each connection as it may have.
	"unread": func(f *flooder) func(int) error {
		return f.writeAfter("h2", (*floodWriter).shut, func(c *floodWriter) {
			if c.count >= floodStreams {
				c.frame(http2.FrameRSTStream, 0, c.stream-2*(floodStreams-1), []byte{0, 0, 0, 8})
			}
			c.request(http2.FlagHeadersEndStream, floodFields(floodRequestPath))
			c.count++
		})
	},
	// A body of single bytes, that of a session's setup, which anyone may send, or that of a request.
	"data": func(f *flooder) func(int) error {
		body, fields := channeltest.NewSetup(ref.MLKEM1024X448SNTRUP1277).Hello, floodSetupFields
		if f.organization != "" {
			body, fields = make([]byte, 1<<20), floodFields(floodRequestPath, "authorization", "Bearer "+f.organization)
		}
		return f.write("h2", func(c *floodWriter) {
			for len(c.data) < floodRecordBytes {
				if c.count%(len(body)-1) == 0 {
					if c.count > 0 {
						c.frame(http2.FrameRSTStream, 0, c.stream, []byte{0, 0, 0, 8})
					}
					c.request(0, fields)
				}
				c.frame(http2.FrameData, 0, c.stream, body[c.count%(len(body)-1):][:1])
				c.count++
			}
		})
	},
	// A TLS record for each byte.
	"bytes": func(f *flooder) func(int) error {
		return f.write("h2", func(c *floodWriter) {
			c.frame(http2.FrameWindowUpdate, 0, 0, []byte{0, 0, 0, 1})
			data := c.data
			for c.data = nil; len(c.data) < floodRecordBytes; {
				for i := range data {
					c.data = c.keys.seal(c.data, 23, data[i:i+1])
				}
			}
			c.sealed = true
		})
	},
	// TLS records that change the client's keys and ask the gateway to change its own. Go takes 16 of
	// them in a row.
	"keys": func(f *flooder) func(int) error {
		return f.write("h2", func(c *floodWriter) {
			c.frame(http2.FrameWindowUpdate, 0, 0, []byte{0, 0, 0, 1})
			data := c.data
			for c.data = nil; len(c.data) < floodRecordBytes; c.data = c.keys.seal(c.data, 23, data) {
				for range 16 {
					c.data = c.keys.seal(c.data, 22, []byte{24, 0, 0, 1, 1})
					c.keys.next()
				}
			}
			c.sealed = true
		})
	},
}

const (
	floodRecordBytes = 15 << 10
	// floodStreams is how many answers a blocked connection leaves open.
	floodStreams = 200
)

var floodSetupFields = floodFields(sessionPath, "content-type", sessionContentType)

// floodStart looks like the start of a request in an encrypted session.
var floodStart = append([]byte("STGS\x01\x03"), make([]byte, 4<<10)...)

// floodWriter is a connection over which an attacker writes what it likes.
type floodWriter struct {
	sync.Mutex
	socket net.Conn
	keys   *floodKeys
	data   []byte
	sealed bool // if data holds TLS records already
	stream uint32
	count  int
}

func (c *floodWriter) frame(kind http2.FrameType, flags http2.Flags, stream uint32, payload []byte) {
	size := len(payload)
	c.data = append(c.data, byte(size>>16), byte(size>>8), byte(size), byte(kind), byte(flags), byte(stream>>24), byte(stream>>16), byte(stream>>8), byte(stream))
	c.data = append(c.data, payload...)
}

// request begins one on a stream of its own.
func (c *floodWriter) request(flags http2.Flags, fields []byte) {
	c.stream += 2
	c.frame(http2.FrameHeaders, flags|http2.FlagHeadersEndHeaders, c.stream, fields)
}

// shut leaves the gateway no window for its answers.
func (c *floodWriter) shut() {
	c.frame(http2.FrameSettings, 0, 0, []byte{0, 4, 0, 0, 0, 0})
}

func (c *floodWriter) fill(message []byte) {
	for len(c.data) < floodRecordBytes {
		c.data = append(c.data, message...)
	}
}

func (c *floodWriter) frames(kind http2.FrameType, stream uint32, payload []byte) {
	for len(c.data) < floodRecordBytes {
		c.frame(kind, 0, stream, payload)
	}
}

func (c *floodWriter) send() error {
	if !c.sealed {
		var records []byte
		for part := range slices.Chunk(c.data, 16<<10) {
			records = c.keys.seal(records, 23, part)
		}
		c.data = records
	}
	_, err := c.socket.Write(c.data)
	c.data, c.sealed = c.data[:0], false
	return err
}

func hpackField(name, value string) []byte {
	var field bytes.Buffer
	_ = hpack.NewEncoder(&field).WriteField(hpack.HeaderField{Name: name, Value: value, Sensitive: true})
	return field.Bytes()
}

func floodFields(path string, more ...string) (fields []byte) {
	method := http.MethodPost
	if path == floodCatalogPath {
		method = http.MethodGet
	}
	for field := range slices.Chunk(append([]string{":method", method, ":scheme", "https", ":path", path, ":authority", "a"}, more...), 2) {
		fields = append(fields, hpackField(field[0], field[1])...)
	}
	return fields
}

// write opens a connection for each address and sends what fill makes, over and over.
func (f *flooder) write(protocol string, fill func(*floodWriter)) func(int) error {
	return f.writeAfter(protocol, func(*floodWriter) {}, fill)
}

// setups does the same with the hello of a session, whose key exchange costs the gateway the most.
func (f *flooder) setups(fill func(c *floodWriter, hello []byte)) func(int) error {
	hello := channeltest.NewSetup(ref.MLKEM1024X448SNTRUP1277).Hello
	return f.write("h2", func(c *floodWriter) { fill(c, hello) })
}

// blocked does the same over connections with answers for which the gateway has no window.
func (f *flooder) blocked(fill func(*floodWriter)) func(int) error {
	return f.writeAfter("h2", func(c *floodWriter) {
		c.shut()
		c.frame(http2.FrameWindowUpdate, 0, 0, []byte{0x7f, 0, 0, 0})
		for range floodStreams {
			c.request(http2.FlagHeadersEndStream, floodFields(floodCatalogPath))
		}
	}, fill)
}

func (f *flooder) writeAfter(protocol string, prepare, fill func(*floodWriter)) func(int) error {
	open := func(index int) (*floodWriter, error) {
		raw, err := f.dial(index)
		if err != nil {
			return nil, err
		}
		var secrets bytes.Buffer
		config := floodTLS()
		config.NextProtos, config.KeyLogWriter = []string{protocol}, &secrets
		conn := tls.Client(raw, config)
		if err := conn.Handshake(); err != nil {
			_ = raw.Close()
			return nil, err
		}
		go func() { _, _ = io.Copy(io.Discard, raw) }()
		c := &floodWriter{socket: raw, keys: newFloodKeys(conn.ConnectionState().CipherSuite, secrets.String())}
		if protocol == "h2" {
			c.data = append(c.data, http2.ClientPreface...)
			c.frame(http2.FrameSettings, 0, 0, nil)
			c.stream = ^uint32(0) // the first request takes stream 1
			if f.organization != "" {
				c.request(http2.FlagHeadersEndStream, floodFields(floodRequestPath, "authorization", "Bearer "+f.organization))
			}
		} else if f.organization != "" {
			c.data = append(c.data, "GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer "+f.organization+"\r\n\r\n"...)
		}
		prepare(c)
		if len(c.data) == 0 {
			return c, nil
		}
		return c, c.send()
	}
	connections := make([]*floodHeld[*floodWriter], f.addresses)
	f.each(func(index int) error {
		connections[index] = &floodHeld[*floodWriter]{open: func() (*floodWriter, error) { return open(index) }}
		return connections[index].use(func(*floodWriter) error { return nil })
	})
	time.Sleep(time.Second) // for the answers
	return func(index int) error {
		held := connections[index%len(connections)]
		return held.use(func(c *floodWriter) error {
			c.Lock()
			defer c.Unlock()
			fill(c)
			err := c.send()
			if err != nil {
				held.closed()
			}
			return err
		})
	}
}

// floodKeys encrypt the TLS records of a client, which may change its keys as often as it likes.
type floodKeys struct {
	hash     func() hash.Hash
	size     int
	secret   []byte
	aead     cipher.AEAD
	nonce    [12]byte
	sequence uint64
}

func newFloodKeys(suite uint16, log string) *floodKeys {
	k := &floodKeys{hash: sha256.New, size: 16}
	if suite == tls.TLS_AES_256_GCM_SHA384 {
		k.hash, k.size = sha512.New384, 32
	}
	for line := range strings.Lines(log) {
		if fields := strings.Fields(line); fields[0] == "CLIENT_TRAFFIC_SECRET_0" {
			k.secret, _ = hex.DecodeString(fields[2])
		}
	}
	k.derive()
	return k
}

func (k *floodKeys) expand(label string, size int) []byte {
	info := append([]byte{byte(size >> 8), byte(size), byte(6 + len(label))}, "tls13 "+label...)
	key, err := hkdf.Expand(k.hash, k.secret, string(append(info, 0)), size)
	if err != nil {
		panic(err)
	}
	return key
}

func (k *floodKeys) derive() {
	block, err := aes.NewCipher(k.expand("key", k.size))
	if err != nil {
		panic(err)
	}
	k.aead, _ = cipher.NewGCM(block)
	copy(k.nonce[:], k.expand("iv", len(k.nonce)))
	k.sequence = 0
}

func (k *floodKeys) next() {
	k.secret = k.expand("traffic upd", len(k.secret))
	k.derive()
}

func (k *floodKeys) seal(records []byte, kind byte, content []byte) []byte {
	nonce, size := k.nonce, len(content)+1+k.aead.Overhead()
	for i := range 8 {
		nonce[4+i] ^= byte(k.sequence >> (56 - 8*i))
	}
	k.sequence++
	header := []byte{23, 3, 3, byte(size >> 8), byte(size)}
	return k.aead.Seal(append(records, header...), nonce[:], append(slices.Clone(content), kind), header)
}

func (f *flooder) handshake(config *tls.Config) func(int) error {
	client, server := net.Pipe()
	go func() { _ = tls.Client(client, config).Handshake() }()
	hello := make([]byte, 16<<10)
	size, err := server.Read(hello)
	_ = server.Close()
	if err != nil {
		f.t.Fatal(err)
	}
	hello = hello[:size]
	return func(index int) error {
		conn, err := f.dial(index)
		if err != nil {
			return err
		}
		defer conn.Close()
		if _, err := conn.Write(hello); err != nil {
			return err
		}
		// It takes the answer and holds the connection for as long as the gateway lets it.
		if n, err := io.ReadFull(conn, make([]byte, 100)); err != nil {
			return fmt.Errorf("%d bytes: %w", n, err)
		}
		_, _ = io.Copy(io.Discard, conn)
		return nil
	}
}

// hold opens connections and keeps each for as long as the gateway lets it, in turn in every way that
// anyone has. Only some of them get as far as they could, because each handshake waits for its turn.
func (f *flooder) hold() func(int) error {
	post := func(path, fields, body string) string {
		return fmt.Sprintf("POST %s HTTP/1.1\r\nHost: a\r\nContent-Length: %d\r\n%s\r\n%s", path, 1<<20, fields, body)
	}
	const session, key = "Content-Type: " + sessionContentType + "\r\n", "Authorization: Bearer attacker\r\n"
	const silent, slow, unread = "silent", 0, 1
	ways := []string{
		slow:   post(floodRequestPath, key, "{"),
		unread: "GET " + floodCatalogPath + " HTTP/1.1\r\nHost: a\r\n\r\n",
		// Each of these stops where it is.
		2: silent, 3: "", 4: "GET / HTTP/1.1\r\n",
		5: post(floodRequestPath, key, "{"),
		6: post(floodRequestPath, "", "{"), // which the gateway refuses
		7: post(sessionPath, session, "STGS\x01\x01"),
		8: post(sessionPath, session+sessionNodeHeader+": "+floodNode+"\r\n", "STGS\x01\x03"),
	}
	config := floodTLS(tls.X25519MLKEM768)
	config.NextProtos = []string{"http/1.1"}
	return func(index int) error {
		raw, err := f.dial(index)
		if err != nil {
			return err
		}
		defer raw.Close()
		way, begin := index%len(ways), ways[index%len(ways)]
		if begin == silent {
			_, _ = raw.Read(make([]byte, 1))
			return nil
		}
		conn := tls.Client(raw, config)
		if f.organization != "" {
			if _, err := io.WriteString(conn, "POST "+floodRequestPath+" HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n"+key+"\r\n{}"); err != nil {
				return err
			}
			response, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				return err
			}
			if _, err := io.Copy(io.Discard, response.Body); err != nil {
				return err
			}
		}
		if _, err := io.WriteString(conn, begin); err != nil {
			return err
		}
		switch way {
		case slow:
			for err == nil {
				time.Sleep(100 * time.Millisecond)
				_, err = conn.Write(make([]byte, 1<<10))
			}
		case unread:
			<-f.t.Context().Done()
		default:
			_, _ = io.Copy(io.Discard, conn)
		}
		return nil
	}
}

// each prepares something for every address, and tries again what the gateway refuses. A few may
// fail for good, because attacks that are being prepared at once are a flood too.
func (f *flooder) each(prepare func(index int) error) {
	var preparing sync.WaitGroup
	var failed atomic.Int64
	limit := make(chan struct{}, 64)
	for index := range f.addresses {
		limit <- struct{}{}
		preparing.Go(func() {
			defer func() { <-limit }()
			err := prepare(index)
			for tries := 1; err != nil && tries < 20; tries++ {
				time.Sleep(100 * time.Millisecond)
				err = prepare(index)
			}
			if err != nil && failed.Add(1) > int64(f.addresses/20) {
				f.t.Error(err)
			}
		})
	}
	preparing.Wait()
	if f.t.Failed() {
		f.t.FailNow()
	}
}

// floodHeld is a connection that an attacker opens again whenever it has closed.
type floodHeld[C any] struct {
	sync.Mutex
	open func() (C, error)
	conn C
	held bool
}

// use calls do with the open connection.
func (h *floodHeld[C]) use(do func(C) error) error {
	h.Lock()
	if !h.held {
		conn, err := h.open()
		if err != nil {
			h.Unlock()
			return err
		}
		h.conn, h.held = conn, true
	}
	conn := h.conn
	h.Unlock()
	return do(conn)
}

// closed has the next use open another connection.
func (h *floodHeld[C]) closed() {
	h.Lock()
	h.held = false
	h.Unlock()
}

// connections opens one for each address.
func (f *flooder) connections() []*floodHeld[*floodConnection] {
	connections := make([]*floodHeld[*floodConnection], f.addresses)
	f.each(func(index int) error {
		held := &floodHeld[*floodConnection]{open: func() (*floodConnection, error) {
			conn, err := f.target.connect(f.t.Context(), f.address(index), floodTLS())
			if err == nil && f.organization != "" {
				err = conn.ask(f.t.Context(), f.organization, nil)
			}
			return conn, err
		}}
		connections[index] = held
		return held.use(func(*floodConnection) error { return nil })
	})
	return connections
}

func (f *flooder) discard(held *floodHeld[*floodConnection], path, credential string, body []byte, node ...string) error {
	return held.use(func(conn *floodConnection) error {
		ctx, cancel := context.WithTimeout(context.Background(), sessionSetupBudget)
		defer cancel()
		response, err := conn.post(ctx, path, credential, body, node...)
		if err != nil {
			if !conn.CanTakeNewRequest() {
				held.closed()
			}
			return err
		}
		defer response.Body.Close()
		_, err = io.Copy(io.Discard, response.Body)
		return err
	})
}

// arrive opens a connection each time and uses it.
func (f *flooder) arrive(use func(context.Context, *floodConnection) error) func(int) error {
	return func(index int) error {
		ctx, cancel := context.WithTimeout(f.t.Context(), sessionSetupBudget)
		defer cancel()
		conn, err := f.target.connect(ctx, f.address(index), floodTLS(tls.X25519MLKEM768))
		if err != nil {
			return err
		}
		defer conn.close()
		return use(ctx, conn)
	}
}

// send expects an answer with the status.
func (c *floodConnection) send(ctx context.Context, path string, body []byte, status int) error {
	response, err := c.post(ctx, path, "", body)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != status {
		return fmt.Errorf("status %d", response.StatusCode)
	}
	_, err = io.Copy(io.Discard, response.Body)
	return err
}

// rest keeps the connection for as long as the gateway lets it.
func (c *floodConnection) rest() {
	for c.CanTakeNewRequest() {
		time.Sleep(time.Second)
	}
}

// astray sends requests for sessions of the gateways that node names.
func (f *flooder) astray(node func(index, connections int) string) func(int) error {
	connections := f.connections()
	return func(index int) error {
		return f.discard(connections[index%len(connections)], sessionPath, "", floodStart, node(index, len(connections)))
	}
}

// requests sends the message that prepare makes for each address over and over.
func (f *flooder) requests(prepare func(index int, conn *floodConnection) ([]byte, error)) func(int) error {
	connections := f.connections()
	messages := make([][]byte, len(connections))
	f.each(func(index int) error {
		return connections[index].use(func(conn *floodConnection) (err error) {
			if messages[index], err = prepare(index, conn); err != nil {
				connections[index].closed()
			}
			return err
		})
	})
	return func(index int) error {
		return f.discard(connections[index%len(connections)], sessionPath, "", messages[index%len(messages)])
	}
}

// turns opens a session with the owner for each address and forges the start of its next turn.
func (f *flooder) turns() func(int) error {
	return f.requests(func(index int, conn *floodConnection) (_ []byte, err error) {
		if f.target.Address != f.owner.Address {
			if conn, err = f.owner.connect(f.t.Context(), f.address(index), floodTLS()); err != nil {
				return nil, err
			}
			defer conn.close()
		}
		session, err := conn.openSession(f.t.Context(), f.t)
		if err == nil && f.organization != "" {
			err = session.ask(f.t.Context(), conn, f.organization)
		}
		if err != nil {
			return nil, err
		}
		return forgeStart(session.Wire(session.next.Load(), []byte(`{}`), nil, channel.MaxRecordPlaintext)), nil
	})
}

// forgeStart changes the last byte of a request's first record, which only the keys of its turn show.
func forgeStart(wire []byte) []byte {
	records := wire[channel.RequestPrefixBytes:]
	size, err := channel.RecordSize(records[:4])
	if err != nil {
		panic(err)
	}
	start := slices.Clone(wire[:channel.RequestPrefixBytes+int(size)])
	start[len(start)-1] ^= 1
	return start
}

func TestFloodAttackers(t *testing.T) {
	probe := floodRole(t)
	var config floodConfig
	if err := json.Unmarshal([]byte(os.Getenv("STOGAS_FLOOD_ATTACK")), &config); err != nil {
		t.Fatal(err)
	}
	flooders := make([]*flooder, len(config.Attacks))
	attacks := make([]func(int) error, len(config.Attacks))
	for index, attack := range config.Attacks {
		f := &flooder{t: t, target: config.Owner, owner: config.Owner, block: index, addresses: attack.Addresses}
		name, organization, atOther := attack.kind()
		if f.organization = organization; atOther || strings.HasPrefix(name, "relay") {
			f.target = config.Other
		}
		flooders[index], attacks[index] = f, floodAttacks[name](f)
	}
	fmt.Println(floodLine)
	if _, err := probe.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	var stopped atomic.Bool
	for index, attack := range attacks {
		f, start, rate := flooders[index], time.Now(), time.Duration(config.Attacks[index].Rate)
		pending := make(chan struct{}, floodPending)
		go func() {
			for number := 0; !stopped.Load(); number++ {
				if wait := time.Until(start.Add(time.Duration(number) * time.Second / rate)); wait > 0 {
					time.Sleep(wait)
				}
				pending <- struct{}{}
				f.sent.Add(1)
				go func() {
					defer func() { <-pending }()
					if attack(number) != nil {
						f.failed.Add(1)
					} else {
						f.answered.Add(1)
					}
				}()
			}
		}()
	}
	started := time.Now()
	if _, err := probe.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	stopped.Store(true)
	seconds := time.Since(started).Seconds()
	result := map[string]map[string]float64{}
	for index, f := range flooders {
		result[config.Attacks[index].Name] = map[string]float64{"sent_per_second": float64(f.sent.Load()) / seconds,
			"answered_per_second": float64(f.answered.Load()) / seconds, "failed_per_second": float64(f.failed.Load()) / seconds}
	}
	encoded, _ := json.Marshal(result)
	fmt.Printf("%s%s\n", floodLine, encoded)
	_, _ = io.Copy(io.Discard, probe)
	os.Exit(0) // The answers that never come would keep the test open.
}
