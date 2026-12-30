package stogashttp

import (
	"context"
	"crypto/sha512"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/ingress"
	proxyproto "github.com/pires/go-proxyproto"
)

// Only the gateway that opened an encrypted session has its keys, so only that one, its owner, can
// answer the requests on it. But the next connection of a client may lead to any gateway. That one
// passes a request on to the owner as it is, encrypted, and the owner's answer back.
//
// It opens a connection of the client's own for that. Like those from the load balancer, this one
// begins with the client's address, so whatever comes on it counts for the client at the owner as if
// the client had reached the owner itself: its turns, its idle connections and its part of the
// network. A connection that several clients shared would make one of them pay for the others.

const (
	// relayMark is the field of a PROXY header that marks a connection from another gateway. A client
	// cannot send it, because the load balancer writes its own header before all that a client sends.
	relayMark = proxyproto.PP2_TYPE_MIN_CUSTOM
	// sessionPayerHeader names the organization that has paid for a request in the session before, in
	// an answer to another gateway. That one then counts the client's connection for it too.
	sessionPayerHeader = "Stogas-Payer"

	// relayConnectTimeout is for the network between gateways, where an answer takes about a
	// millisecond.
	relayConnectTimeout = 2 * time.Second
	// relayFailureTime is how long the failure to reach an owner also answers the client's other
	// requests for it. Those have waited for the same attempt, and each would make one of its own.
	relayFailureTime = time.Second
	// relayIdleTimeout is less than serverIdleTimeout, so that the owner never closes a connection
	// while a request is on its way.
	relayIdleTimeout = 5 * time.Minute
	// relayPingInterval is how long a connection is silent before it has to answer, and how long it
	// has for that. The requests of an owner that has stopped end after both.
	relayPingInterval = 15 * time.Second
	// relayUploadEnd is how long a client over HTTP/1.1 has for the next part of its request once the
	// owner has answered all of it. The end of the answer waits for that, because net/http sends it
	// only after nobody reads the request any more.
	relayUploadEnd    = time.Second
	relayStreamBuffer = 64 << 10
)

// nodeIDs is the form of all node IDs. Each other form of a name, such as one with a port, would get
// a client one more connection to the same owner.
var nodeIDs = regexp.MustCompile(`^[0-9a-z-]{1,100}$`)

// relays are one client's connections to the owners of its sessions, one to each.
type relays struct {
	http.Transport
	conn   *ingressTLSConn
	mu     sync.Mutex
	failed map[string]relayFailure // by node ID
}

type relayFailure struct {
	err error
	at  time.Time
}

type relayCounters struct {
	open             atomic.Int64
	requests, failed atomic.Uint64
	lastFailed       atomic.Pointer[time.Time]
}

// relayDiagnostics are about the encrypted requests that came to a gateway that does not own their
// session. Failed ones did not reach the owner, or got no answer.
type relayDiagnostics struct {
	OpenConnections int64      `json:"openConnections"`
	Requests        uint64     `json:"requests"`
	Failed          uint64     `json:"failed"`
	LastFailedAt    *time.Time `json:"lastFailedAt,omitempty"`
}

func (c *relayCounters) diagnostics() relayDiagnostics {
	return relayDiagnostics{OpenConnections: c.open.Load(), Requests: c.requests.Load(), Failed: c.failed.Load(), LastFailedAt: c.lastFailed.Load()}
}

func (c *ingressTLSConn) relays() *relays {
	c.relaying.Do(func() {
		r := &relays{conn: c, failed: make(map[string]relayFailure)}
		protocols := new(http.Protocols)
		protocols.SetHTTP2(true)
		r.Transport = http.Transport{
			DialTLSContext: r.dial, Protocols: protocols,
			// Requests that begin at the same moment wait for one connection. Go would otherwise open one
			// for each of them.
			MaxConnsPerHost: 1, IdleConnTimeout: relayIdleTimeout, DisableCompression: true,
			HTTP2: &http.HTTP2Config{
				StrictMaxConcurrentRequests: true,
				MaxReceiveBufferPerStream:   relayStreamBuffer, MaxReadFrameSize: 16 << 10,
				MaxDecoderHeaderTableSize: 4096, MaxEncoderHeaderTableSize: 4096,
				SendPingTimeout: relayPingInterval, PingTimeout: relayPingInterval, WriteByteTimeout: downstreamWriteIdleTimeout,
			},
		}
		c.owners = r
	})
	return c.owners
}

// dial connects to the owner of a session, whose node ID is the host of the request's URL.
func (r *relays) dial(ctx context.Context, _, address string) (net.Conn, error) {
	nodeID, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	// Before the owner is looked up, or a request that gets this answer could read the gateways while
	// they still name the owner's old address, and the next attempt would go there again.
	r.mu.Lock()
	last := r.failed[nodeID]
	r.mu.Unlock()
	if time.Since(last.at) < relayFailureTime {
		return nil, last.err
	}
	ctx, cancel := context.WithTimeout(ctx, sessionSetupBudget)
	defer cancel()
	owner, err := r.conn.server.peers.find(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	conn, err := r.connect(ctx, owner)
	if err != nil {
		r.conn.server.peers.doubt()
		r.mu.Lock()
		defer r.mu.Unlock()
		r.failed[nodeID] = relayFailure{err, time.Now()}
		return nil, err
	}
	return conn, nil
}

func (r *relays) connect(ctx context.Context, owner billing.Peer) (*tls.Conn, error) {
	server := r.conn.server
	header := *r.conn.socket.(*proxyproto.Conn).ProxyHeader()
	if err := header.SetTLVs([]proxyproto.TLV{{Type: relayMark}}); err != nil {
		return nil, err
	}
	free, ok := server.memory.confidentialReservation(connectionRetainedBytes)()
	if !ok {
		return nil, errRequestMemoryCapacity
	}
	server.relayed.open.Add(1)
	release := sync.OnceFunc(func() {
		server.relayed.open.Add(-1)
		free()
	})
	dialer := net.Dialer{Timeout: relayConnectTimeout, KeepAlive: serverTCPKeepalivePeriod}
	raw, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(owner.Address.String(), server.config.Port))
	if err != nil {
		release()
		return nil, err
	}
	// Nothing is on its way once the connection closes. After an ordinary end the port would stay in
	// use for a minute, and a flood could use up all ports to an owner.
	_ = raw.(*net.TCPConn).SetLinger(0)
	socket := &relaySocket{Conn: raw, release: release}
	if _, err := header.WriteTo(socket); err != nil {
		_ = socket.Close()
		return nil, err
	}
	return r.conn.Connect(ctx, socket, &tls.Config{
		MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024}, NextProtos: []string{"h2"},
		// The database names the owner's own key. That says more than a certificate for the host name,
		// which all gateways share.
		InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || sha512.Sum512(state.PeerCertificates[0].RawSubjectPublicKeyInfo) != owner.TLSKeySHA512 {
				return errors.New("another gateway has the owner's address")
			}
			return nil
		},
	})
}

// relaySocket gives the memory of a connection back once it closes.
type relaySocket struct {
	net.Conn
	release func()
}

func (s *relaySocket) Close() error {
	defer s.release()
	return s.Conn.Close()
}

// relayedUpload is a client's request on its way to the owner of its session. The connection to the
// owner reads it while the handler already passes the answer back.
type relayedUpload struct {
	begun []byte // of the body, which the handler has read
	body  io.ReadCloser
	conn  *ingress.Conn
	http1 *http.ResponseController // over HTTP/1.1, where closing the body waits for a read

	reading sync.Mutex // while it reads
	ended   bool       // guarded by reading

	mu   sync.Mutex
	over bool // once all of the request has come, or the handler has ended it; guarded by mu
}

// uploadError is a failure of the client's request itself, and not of the connection to the owner.
type uploadError struct{ error }

func (e uploadError) Unwrap() error { return e.error }

func (u *relayedUpload) Read(data []byte) (int, error) {
	n, err := u.read(data)
	if n > 0 {
		if closed := u.conn.Forward(); closed != nil {
			return 0, uploadError{closed}
		}
	}
	if err != nil && err != io.EOF {
		err = uploadError{err}
	}
	return n, err
}

func (u *relayedUpload) read(data []byte) (int, error) {
	u.reading.Lock()
	defer u.reading.Unlock()
	if u.ended {
		return 0, http.ErrBodyReadAfterClose
	}
	begun := copy(data, u.begun)
	u.begun = u.begun[begun:]
	n, err := u.body.Read(data[begun:])
	if err == io.EOF {
		u.finish()
	}
	return begun + n, err
}

func (u *relayedUpload) finish() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.over = true
}

// Close is for the connection to the owner, which has no use for the rest of the request. That
// connection waits for a read to end before anyone learns that it is broken, or that it has the whole
// answer.
func (u *relayedUpload) Close() error { return u.stop(relayUploadEnd) }

// stop ends a read that waits for the client, over HTTP/1.1 after a while.
func (u *relayedUpload) stop(wait time.Duration) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	switch {
	case u.over:
		return nil
	case u.http1 != nil:
		return u.http1.SetReadDeadline(time.Now().Add(wait))
	default:
		return u.body.Close()
	}
}

// end returns once nobody reads the request any more, which net/http allows only while its handler
// runs. What has come of a complete answer goes out before that.
func (u *relayedUpload) end(complete bool) {
	if !u.reading.TryLock() {
		var wait time.Duration
		if complete && u.http1 != nil {
			_ = u.http1.Flush()
			wait = relayUploadEnd
		}
		_ = u.stop(wait)
		u.reading.Lock()
		_ = u.body.Close() // or net/http would wait once more
	}
	defer u.reading.Unlock()
	u.finish()
	u.ended = true
}

// relay passes a request on to the owner of its session, and the answer back.
func (s *Server) relay(ctx *requestContext, start *sessionStart, owner string, begun []byte, body io.ReadCloser) {
	s.relayed.requests.Add(1)
	conn, control := ingressConn(ctx.request.Context()), http.NewResponseController(ctx.writer)
	upload := &relayedUpload{begun: begun, body: body, conn: conn.Conn}
	if ctx.request.ProtoMajor < 2 {
		upload.http1 = control
	}
	outer, cancel := context.WithCancelCause(ctx.request.Context())
	// The start waits for the owner to know its sender. Until then another one may take its place.
	waiting := context.AfterFunc(start.ctx, func() { cancel(context.Cause(start.ctx)) })
	request := (&http.Request{
		Method: http.MethodPost, URL: &url.URL{Scheme: "https", Host: owner, Path: sessionPath},
		Header: make(http.Header), Body: upload, ContentLength: ctx.request.ContentLength,
	}).WithContext(outer)
	request.Header.Set("Content-Type", sessionContentType)
	request.Header.Set(sessionNodeHeader, owner)
	reply, err := conn.relays().RoundTrip(request)
	if !waiting() || !start.done() {
		err = ingress.ErrBusy
	}
	complete := true
	if err != nil {
		s.refuseRelay(ctx, err)
	} else {
		// Over HTTP/1.1 the answer may begin before the request has ended.
		complete = control.EnableFullDuplex() == nil && s.passBack(ctx, reply) == nil
	}
	cancel(nil) // or closing the reply would wait for the upload
	if reply != nil {
		_ = reply.Body.Close()
	}
	upload.end(complete)
	if !complete {
		panic(http.ErrAbortHandler)
	}
}

// passBack sends the owner's answer to the client. This gateway has set its own headers for browsers.
func (s *Server) passBack(ctx *requestContext, reply *http.Response) error {
	if payer := reply.Header.Get(sessionPayerHeader); payer != "" {
		s.markCustomer(ctx, payer)
		s.markHeld(ctx, payer)
	}
	for _, name := range []string{"Content-Type", "Content-Length", "Cache-Control", "Retry-After"} {
		if values := reply.Header[name]; values != nil {
			ctx.writer.Header()[name] = values
		}
	}
	ctx.writer.WriteHeader(reply.StatusCode)
	_, err := io.Copy(boundedResponse(ctx, noPadding), &awaitedAnswer{reply.Body, &s.clientSockets, ingressConn(ctx.request.Context())})
	return err
}

// awaitedAnswer keeps the client's connection open while the owner works on the next part.
type awaitedAnswer struct {
	io.Reader
	sockets *clientSockets
	conn    *ingressTLSConn
}

func (a *awaitedAnswer) Read(data []byte) (int, error) {
	a.sockets.hold(a.conn)
	defer a.sockets.release(a.conn)
	return a.Reader.Read(data)
}

// refuseRelay answers a request that got no answer from its owner.
func (s *Server) refuseRelay(ctx *requestContext, err error) {
	var client uploadError
	switch {
	case errors.Is(err, errNoSuchPeer):
		ctx.writer.WriteHeader(http.StatusMisdirectedRequest)
	case errors.As(err, &client), temporary(err):
		writeSessionReadError(ctx, err)
	default:
		if ctx.request.Context().Err() == nil {
			now := time.Now().UTC()
			s.relayed.failed.Add(1)
			s.relayed.lastFailed.Store(&now)
		}
		ctx.writer.WriteHeader(http.StatusBadGateway)
	}
}

// relayedConnection is whether a connection with this PROXY header comes from another gateway.
func relayedConnection(header *proxyproto.Header) bool {
	fields, _ := header.TLVs()
	return slices.ContainsFunc(fields, func(field proxyproto.TLV) bool { return field.Type == relayMark })
}
