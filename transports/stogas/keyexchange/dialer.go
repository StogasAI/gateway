package keyexchange

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// askInterval is how long a Dialer waits before it asks a host again for the strongest hybrid.
const askInterval = time.Hour

// Dialer opens TLS connections with the strongest hybrid to every host that takes it.
//
// A host without the strongest hybrid refuses an offer of it alone or never answers. No call waits
// to learn which: a first connection to a host offers every group of the configuration, and the
// Dialer then asks the host in the background.
type Dialer struct {
	dial    func(address string) (net.Conn, error)
	config  *tls.Config
	timeout time.Duration
	hosts   sync.Map // a *groupState for each address
}

// groupState is what a Dialer knows of one host.
type groupState struct {
	takesStrongest atomic.Bool
	// askAt is when to ask next, in Unix nanoseconds.
	askAt atomic.Int64
}

// NewDialer returns a Dialer that connects with dial and ends a handshake after timeout.
func NewDialer(dial func(address string) (net.Conn, error), config *tls.Config, timeout time.Duration) *Dialer {
	return &Dialer{dial: dial, config: config, timeout: timeout}
}

// Dial opens a connection to an address, a host with a port.
func (d *Dialer) Dial(address string) (net.Conn, error) {
	value, _ := d.hosts.LoadOrStore(address, new(groupState))
	host := value.(*groupState)
	if host.takesStrongest.Load() {
		conn, refused, err := d.connect(address, Strongest)
		if !refused {
			return conn, err
		}
		// The host took it before, so this is a server of it that does not.
		host.takesStrongest.Store(false)
	}
	conn, _, err := d.connect(address, d.config.CurvePreferences)
	if err != nil {
		return nil, err
	}
	now, askAt := time.Now(), host.askAt.Load()
	if now.UnixNano() >= askAt && host.askAt.CompareAndSwap(askAt, now.Add(askInterval).UnixNano()) {
		go func() {
			if conn, _, err := d.connect(address, Strongest); err == nil {
				_ = conn.Close()
				host.takesStrongest.Store(true)
			}
		}()
	}
	return conn, nil
}

// connect opens a connection that offers only groups. It reports a refused handshake apart from a
// host that nothing reaches, which another offer would not reach either.
func (d *Dialer) connect(address string, groups []tls.CurveID) (conn net.Conn, refused bool, err error) {
	raw, err := d.dial(address)
	if err != nil {
		return nil, false, err
	}
	config := d.config.Clone()
	config.CurvePreferences = groups
	if config.ServerName == "" {
		if config.ServerName, _, err = net.SplitHostPort(address); err != nil {
			_ = raw.Close()
			return nil, false, err
		}
	}
	secured := tls.Client(raw, config)
	ctx, cancel := context.WithTimeout(context.Background(), d.timeout)
	defer cancel()
	if err := secured.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, true, err
	}
	return secured, false, nil
}
