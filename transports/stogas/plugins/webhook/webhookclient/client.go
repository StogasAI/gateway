// Package webhookclient calls the receivers that plugins name: services of customers outside the
// gateway.
package webhookclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/maximhq/bifrost/core/network"
	"github.com/maximhq/bifrost/transports/stogas/http2health"
	"github.com/maximhq/bifrost/transports/stogas/plugins/webhook"
)

const (
	// AnswerLimit bounds the headers of a receiver's answer, and the part of its body that the
	// gateway reads.
	AnswerLimit = 64 << 10
	// OpenTelemetry's default export timeout and Kong HTTP Log's default timeout, for connecting
	// and for the TLS handshake.
	connectTimeout = 10 * time.Second
	// Idle connections stay charged until they close. This keeps enough of them
	// for one host to take an organization's requests as they come, and for the
	// receivers of one policy, each on a host of its own.
	maxIdlePerHost = 128
	maxIdle        = webhook.MaxReceivers * maxIdlePerHost
	idleTimeout    = time.Minute
	// ConnectionBytes is the memory that an open connection spends. Go 1.27
	// measured about 40 KiB per idle HTTP/1.1 connection and 55 KiB per HTTP/2
	// connection, including TLS buffers and goroutine stacks.
	ConnectionBytes = 64 << 10
)

var (
	// ErrMemory is the gateway's shared memory refusing a connection or a message, as it refuses a
	// request.
	ErrMemory = errors.New("webhook memory unavailable")
	// ErrAddress is a URL that the gateway may not call.
	ErrAddress = errors.New("webhook address refused")
)

// Lease accounts memory in the gateway's shared budget. Grow never waits, and reports false when
// the budget has no room.
type Lease interface {
	Grow(int) bool
	Release()
}

type Options struct {
	// Local permits plain HTTP to loopback addresses, for receivers in local development.
	Local    bool
	NewLease func() Lease
	// UserAgent names the gateway to a receiver whose own headers name no other. Web application
	// firewalls often refuse the name that Go sends by itself.
	UserAgent string
	// AnswerTimeout bounds the wait for an answer once the request is sent, or is zero when the
	// context of each call bounds the whole of it.
	AnswerTimeout time.Duration
	// MaxConnsPerHost bounds the connections to one host, and further calls wait for one. Receivers
	// of several organizations can share a host, so it is zero, for no bound, where a call that
	// waits for another organization's would fail a request.
	MaxConnsPerHost int
}

// Client calls receivers over HTTPS. It connects to public addresses alone, follows no redirect and
// keeps no cookie.
type Client struct {
	http      *http.Client
	transport *http.Transport
	options   Options
}

// New returns a client whose open connections each spend the shared budget, so receivers cannot
// hold memory that admission does not see.
func New(options Options) *Client {
	if options.NewLease == nil {
		panic("webhooks require shared memory admission")
	}
	safeDial := network.SSRFSafeDialContext(connectTimeout)
	dial := func(ctx context.Context, networkName, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		lease := options.NewLease()
		if !lease.Grow(ConnectionBytes) {
			lease.Release()
			return nil, ErrMemory
		}
		var conn net.Conn
		if ip, parseErr := netip.ParseAddr(host); options.Local && parseErr == nil && ip.IsLoopback() {
			conn, err = (&net.Dialer{Timeout: connectTimeout}).DialContext(ctx, networkName, address)
		} else {
			conn, err = safeDial(ctx, networkName, address)
		}
		if err != nil {
			lease.Release()
			if blocked := (*network.PrivateTargetNotAllowedError)(nil); errors.As(err, &blocked) {
				err = fmt.Errorf("%w: %w", ErrAddress, err)
			}
			return nil, err
		}
		return &chargedConn{Conn: conn, release: sync.OnceFunc(lease.Release)}, nil
	}
	transport := &http.Transport{DialContext: dial, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, ForceAttemptHTTP2: true, MaxIdleConns: maxIdle, MaxIdleConnsPerHost: maxIdlePerHost, MaxConnsPerHost: options.MaxConnsPerHost, IdleConnTimeout: idleTimeout, TLSHandshakeTimeout: connectTimeout, ResponseHeaderTimeout: options.AnswerTimeout, MaxResponseHeaderBytes: AnswerLimit, DisableCompression: true, HTTP2: http2health.Config()}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Client{http: client, transport: transport, options: options}
}

// Transport is the client's transport, where a test adds the certificate of its receiver.
func (c *Client) Transport() *http.Transport { return c.transport }

// Close closes the connections that carry no call.
func (c *Client) Close() { c.transport.CloseIdleConnections() }

type chargedConn struct {
	net.Conn
	release func()
}

func (c *chargedConn) Close() error {
	c.release()
	return c.Conn.Close()
}

// Do sends a request. It refuses plain HTTP outside local development with ErrAddress, and returns
// ErrMemory when the gateway has no memory for a connection. A caller reads at most AnswerLimit
// bytes of the answer.
func (c *Client) Do(request *http.Request) (*http.Response, error) {
	if !c.options.Local && request.URL.Scheme != "https" {
		return nil, ErrAddress
	}
	if request.Header.Get("User-Agent") == "" {
		request.Header.Set("User-Agent", c.options.UserAgent)
	}
	return c.http.Do(request)
}
