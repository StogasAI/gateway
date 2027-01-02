// Package webhookclient calls the receivers that policies name: services of customers outside the
// gateway.
package webhookclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	// AnswerLimit bounds the headers of a receiver's answer, and the part of its body that the
	// gateway reads.
	AnswerLimit = 64 << 10
	// connectTimeout is for connecting and the TLS handshake together. OpenTelemetry's exporters and
	// Kong's HTTP Log plugin wait as long by default.
	connectTimeout = 10 * time.Second
	// maxConnecting is how many connections to one address begin at once for an organization. A
	// receiver that is down then takes few of the connections that the network has room for, and one
	// that answers within 300 ms still gets 200 new ones a second.
	maxConnecting = 64
	// Idle connections stay charged until they close. This keeps enough of them for one receiver to
	// take an organization's requests as they come.
	maxIdlePerHost = 128
	// idleTimeout is that of connections to providers too. Each place of an idle connection is one that
	// another organization cannot have, and most organizations send a request only now and then.
	idleTimeout = 30 * time.Second
	// A receiver chooses the work of its handshake. Go tries up to a hundred signatures to build a
	// chain of the certificates that it sends, which take a processor a third of a second in 64 KiB.
	// Usual chains have less than 8 KiB.
	handshakeBytes = 64 << 10
)

var (
	// ErrCapacity is the gateway's own lack of room for a call. It says nothing about the receiver, and
	// wraps the refusal that a caller gets.
	ErrCapacity = errors.New("the gateway has no room to call a receiver")
	// ErrAddress is a URL that the gateway may not call.
	ErrAddress = errors.New("webhook address refused")
	// ErrHandshake is a receiver with which no TLS connection begins.
	ErrHandshake = errors.New("the receiver's TLS handshake failed")

	errHandshake = errors.New("the receiver's TLS handshake is too long")
)

// Why a receiver gave no answer. Whoever runs a receiver writes its answer and its certificate, and an
// error quotes them, so these words alone leave the gateway, with the status of an answer.
const (
	FailedTimeout     = "timeout"
	FailedDNS         = "dns"
	FailedAddress     = "address"
	FailedConnection  = "connection"
	FailedTLS         = "tls"
	FailedCertificate = "certificate"
	// FailedStatus is an answer whose status says that the receiver failed.
	FailedStatus = "status"
)

// FailureReason is why a call ended with an error of the receiver or of the way to it.
func FailureReason(err error) string {
	var certificate *tls.CertificateVerificationError
	var name *net.DNSError
	var wait net.Error
	switch {
	case errors.Is(err, ErrAddress):
		return FailedAddress
	case errors.As(err, &name):
		return FailedDNS
	case errors.As(err, &certificate):
		return FailedCertificate
	case errors.As(err, &wait) && wait.Timeout():
		return FailedTimeout
	case errors.Is(err, ErrHandshake):
		return FailedTLS
	}
	return FailedConnection
}

// Gateway is what the calls take of the gateway, each for the organization whose policy names the
// receiver. Its own refusals are ErrCapacity.
type Gateway interface {
	// Dial connects to an address, a host and a port. It refuses one that is not public with ErrAddress.
	Dial(ctx context.Context, organization, address string) (net.Conn, error)
	// Send returns once the network has time for some bytes that receivers get. It refuses them only when they are
	// refusable, because nothing has been paid for yet and whoever needs them can come back.
	Send(ctx context.Context, organization string, bytes int64, refusable bool) error
	// Unsent gives back the network's time for bytes that Send took it for and that did not leave.
	Unsent(organization string, bytes int64)
	// Work runs do, which works on something of a size, once the organization has a place among all
	// work that the processors do.
	Work(ctx context.Context, organization string, bytes int, do func(Place) error) error
}

// Place is a place among the work that the processors do.
type Place interface {
	// Pause lets others go first once the work has had its turn. Work calls it between its steps, and
	// ends with its error.
	Pause() error
	// Outside gives the place back while wait waits for something other than a processor.
	Outside(wait func() error) error
}

type Options struct {
	Gateway Gateway
	// Local permits plain HTTP, for receivers in local development.
	Local bool
	// UserAgent names the gateway to a receiver whose own headers name no other. Web application
	// firewalls often refuse the name that Go sends by itself.
	UserAgent string
	// AnswerTimeout bounds the wait for an answer once the request is sent, or is zero when the
	// context of each call bounds the whole of it.
	AnswerTimeout time.Duration
	// Roots are the authorities that receivers may have their certificates from, or nil for those of
	// the system.
	Roots *x509.CertPool
}

// Client calls receivers over HTTPS. It connects to public addresses alone, follows no redirect and
// keeps no cookie. It speaks HTTP/1.1, because each of the frames of HTTP/2 that a receiver may send
// costs the gateway a thousand times as much as the receiver.
type Client struct {
	Gateway
	options Options
	mu      sync.Mutex
	pools   map[string]*pool
	swept   time.Time
}

func New(options Options) *Client {
	if options.Gateway == nil {
		panic("webhooks take their share of the gateway")
	}
	return &Client{Gateway: options.Gateway, options: options, pools: make(map[string]*pool)}
}

// pool holds the connections of one organization. A receiver that mixes up the answers on a connection
// then mixes up only its own.
type pool struct {
	*http.Transport
	used time.Time // guarded by Client.mu

	mu         sync.Mutex
	connecting map[string]chan struct{} // the connections to an address that begin
}

// Do sends a request of an organization, for whose body the caller has taken the network's time (Send). It refuses
// plain HTTP outside local development with ErrAddress. A receiver can get the request twice, which its
// Idempotency-Key tells. A caller reads at most AnswerLimit bytes of the answer and closes it, and nothing of the
// request leaves after that.
func (c *Client) Do(organization string, request *http.Request) (*http.Response, error) {
	if request.Header.Get("User-Agent") == "" {
		request.Header.Set("User-Agent", c.options.UserAgent)
	}
	call := request.Context()
	request = request.WithContext(context.WithValue(call, callKey{}, call))
	sent := &upload{}
	sent.left.Store(request.ContentLength)
	again := request.GetBody
	request.Body = uploading{request.Body, sent}
	request.GetBody = func() (io.ReadCloser, error) {
		body, err := again()
		return uploading{body, sent}, err
	}
	// A receiver that is down takes none of the network's time from the others.
	end := sync.OnceFunc(func() { c.Unsent(organization, sent.end()) })
	if !c.options.Local && request.URL.Scheme != "https" {
		end()
		return nil, ErrAddress
	}
	response, err := c.pool(organization).send(request)
	if err != nil {
		end()
		return nil, err
	}
	response.Body = answer{response.Body, end}
	return response, nil
}

// upload is the body of a request on its way, over every connection that net/http tries.
type upload struct {
	left  atomic.Int64 // bytes of it that have not left
	ended atomic.Bool
}

// end stops the upload, which net/http would otherwise go on with after an early answer, and returns what
// is left of it.
func (u *upload) end() int64 {
	u.ended.Store(true)
	return u.left.Load()
}

type uploading struct {
	io.ReadCloser
	*upload
}

var errUploadEnded = errors.New("the receiver has answered")

func (u uploading) Read(data []byte) (int, error) {
	if u.ended.Load() {
		return 0, errUploadEnded
	}
	n, err := u.ReadCloser.Read(data)
	u.left.Add(-int64(n))
	return n, err
}

// answer ends the upload with the answer.
type answer struct {
	io.ReadCloser
	end func()
}

func (a answer) Close() error {
	a.end()
	return a.ReadCloser.Close()
}

func (c *Client) pool(organization string) *pool {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Sub(c.swept) > idleTimeout {
		// The connections of a pool that nobody uses have closed by then, or close within as long.
		maps.DeleteFunc(c.pools, func(_ string, p *pool) bool { return now.Sub(p.used) > idleTimeout })
		c.swept = now
	}
	p := c.pools[organization]
	if p == nil {
		p = &pool{connecting: make(map[string]chan struct{})}
		dial := func(secure bool) func(context.Context, string, string) (net.Conn, error) {
			return func(ctx context.Context, _, address string) (net.Conn, error) {
				return c.connect(ctx, p, organization, address, secure)
			}
		}
		protocols := new(http.Protocols)
		protocols.SetHTTP1(true)
		p.Transport = &http.Transport{
			DialContext: dial(false), DialTLSContext: dial(true), Protocols: protocols, DisableCompression: true,
			MaxIdleConnsPerHost: maxIdlePerHost, IdleConnTimeout: idleTimeout,
			ResponseHeaderTimeout: c.options.AnswerTimeout, MaxResponseHeaderBytes: AnswerLimit,
		}
		c.pools[organization] = p
	}
	p.used = now
	return p
}

// send sends a request, and sends it again when it went out on a connection that the receiver had closed
// while nobody used it. Many receivers do that after a few seconds. net/http repeats only what fails before a part of
// the body has left, or after all of it has.
func (p *pool) send(request *http.Request) (*http.Response, error) {
	var reused, answered atomic.Bool
	response, err := p.RoundTrip(request.WithContext(httptrace.WithClientTrace(request.Context(), &httptrace.ClientTrace{
		GotConn:              func(conn httptrace.GotConnInfo) { reused.Store(conn.Reused) },
		GotFirstResponseByte: func() { answered.Store(true) },
	})))
	closed := errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, net.ErrClosed)
	if !closed || !reused.Load() || answered.Load() {
		return response, err
	}
	body, err := request.GetBody()
	if err != nil {
		return nil, err
	}
	again := request.WithContext(request.Context())
	again.Body = body
	return p.RoundTrip(again)
}

// Close closes the connections that carry no call.
func (c *Client) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, p := range c.pools {
		p.CloseIdleConnections()
	}
}

// callKey holds the context of the call for which net/http wants a connection.
type callKey struct{}

// connect opens a connection for a call. net/http does not end this with the call, because a later
// call can use the connection. But one that has not begun yet ends then, as each call begins its own.
func (c *Client) connect(ctx context.Context, p *pool, organization, address string, secure bool) (net.Conn, error) {
	call := ctx.Value(callKey{}).(context.Context)
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	p.mu.Lock()
	places := p.connecting[address]
	if places == nil {
		places = make(chan struct{}, maxConnecting)
		p.connecting[address] = places
	}
	p.mu.Unlock()
	select {
	case places <- struct{}{}:
		defer func() { <-places }()
	case <-call.Done():
		return nil, context.Cause(call)
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
	conn, err := c.Dial(ctx, organization, address)
	if err != nil || !secure {
		return conn, err
	}
	host, _, _ := net.SplitHostPort(address)
	beneath := &handshake{Conn: conn, bytes: handshakeBytes}
	secured := tls.Client(beneath, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}, RootCAs: c.options.Roots})
	err = c.Work(ctx, organization, 0, func(place Place) error {
		beneath.place = place
		return secured.HandshakeContext(ctx)
	})
	beneath.place = nil
	if err != nil {
		_ = conn.Close()
		if !errors.Is(err, ErrCapacity) {
			err = fmt.Errorf("%w: %w", ErrHandshake, err)
		}
		return nil, err
	}
	return secured, nil
}

// handshake is the connection beneath TLS, which bounds what a receiver sends during the handshake. The
// organization's place is another's while the gateway waits for that.
type handshake struct {
	net.Conn
	place Place // or nil once the handshake is over
	bytes int
}

func (h *handshake) Read(data []byte) (n int, err error) {
	if h.place == nil {
		return h.Conn.Read(data)
	}
	if h.bytes == 0 {
		return 0, errHandshake
	}
	data = data[:min(len(data), h.bytes)]
	err = h.place.Outside(func() (err error) {
		n, err = h.Conn.Read(data)
		return err
	})
	h.bytes -= n
	return n, err
}
