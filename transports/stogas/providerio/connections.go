package providerio

import (
	"crypto/tls"
	"errors"
	"net"
	"time"

	"github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/transports/stogas/keyexchange"
	"github.com/valyala/fasthttp"
	"golang.org/x/sys/unix"
)

const (
	// connectTimeout bounds the name lookup and the TCP connection of a call, and then its TLS
	// handshake, which nothing else ends before the request's own deadline. It leaves time for three
	// repeats of a lost first packet.
	connectTimeout = 10 * time.Second
	// unreceivedTimeout ends a connection whose provider has taken nothing of what the gateway sent for
	// this long, which is also how long core's keepalives give a provider that is silent. The kernel
	// sends no keepalive while data waits to be received. So without this limit, a call that began just
	// after its provider vanished would wait for the kernel's last repeat, after more than 15 minutes,
	// and one to a server that stopped reading for the request's own deadline.
	unreceivedTimeout = 25 * time.Second
)

// Connections says how a gateway connects to its providers.
type Connections struct {
	// Confidential is set for a confidential gateway outside local development. Its connections take
	// only a key exchange that a route allows (SetKeyExchange), and the strongest hybrid of each host.
	Confidential bool
	// AllowPrivateNetwork also takes private addresses, which core's dialer refuses.
	AllowPrivateNetwork bool
	// TLS is nil, or holds more rules, such as the certificates of a test's server.
	TLS *tls.Config
}

// Clients builds the clients that send calls over such connections, each with the settings that
// newClient returns. A confidential gateway has one for each key exchange rule that a route can state,
// and another gateway has one client for both.
func (c Connections) Clients(newClient func() *fasthttp.Client) Clients {
	// Core's dialer takes its timeout from its client's read timeout, which for calls has to be a whole
	// reply's.
	dialer := utils.ConfigureDialer(&fasthttp.Client{ReadTimeout: connectTimeout}, c.AllowPrivateNetwork)
	client := func(rules *tls.Config) *fasthttp.Client {
		client := newClient()
		client.TLSConfig = rules
		client.Dial = func(address string) (net.Conn, error) {
			conn, err := dialer.Dial(address)
			if err != nil {
				return nil, err
			}
			return watched(conn), nil
		}
		return client
	}
	if !c.Confidential {
		both := client(keyexchange.RequireTLS13(c.TLS, nil))
		return Clients{PostQuantum: both, HybridOrP384: both}
	}
	return Clients{
		PostQuantum:  preferStrongestHybrid(client(keyexchange.RequirePostQuantum(c.TLS))),
		HybridOrP384: preferStrongestHybrid(client(keyexchange.RequireHybridOrP384(c.TLS))),
	}
}

// watched puts unreceivedTimeout on a new connection, which carries calls without it too.
func watched(conn net.Conn) net.Conn {
	socket, ok := conn.(*net.TCPConn)
	if !ok {
		return conn
	}
	if raw, err := socket.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) {
			_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, int(unreceivedTimeout.Milliseconds()))
		})
	}
	return connection{socket}
}

// connection is one to a provider. The kernel reports one that it gave up as a timeout, which would
// read as a provider that took too long to answer.
type connection struct{ *net.TCPConn }

var errVanished = errors.New("the other end of the connection stopped answering")

func (c connection) Read(p []byte) (int, error) {
	n, err := c.TCPConn.Read(p)
	return n, lost(err)
}

func (c connection) Write(p []byte) (int, error) {
	n, err := c.TCPConn.Write(p)
	return n, lost(err)
}

func lost(err error) error {
	if errors.Is(err, unix.ETIMEDOUT) {
		return errVanished
	}
	return err
}

// preferStrongestHybrid makes client open its TLS connections with the strongest hybrid that each
// host takes.
func preferStrongestHybrid(client *fasthttp.Client) *fasthttp.Client {
	dialer := keyexchange.NewDialer(client.Dial, client.TLSConfig, connectTimeout)
	client.ConfigureClient = func(host *fasthttp.HostClient) error {
		if host.IsTLS {
			host.Dial = dialer.Dial
		}
		return nil
	}
	return client
}
