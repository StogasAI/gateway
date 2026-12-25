package ingress

import (
	"cmp"
	"context"
	"crypto/tls"
	"net"
)

// forwardWork is to encrypt a piece of a request for another gateway and to send it.
const forwardWork = messageWork + recordWork

// Forward waits until it is the client's turn to have a piece of its request passed on.
func (c *Conn) Forward() error { return c.take(forwardWork) }

// Connect does the TLS handshake of a connection that the gateway opens for the client of this one,
// with which it closes. It has a place for a key exchange while the gateway works on it, and none
// while it waits for the other side.
func (c *Conn) Connect(ctx context.Context, socket net.Conn, config *tls.Config) (*tls.Conn, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	below := &outward{Conn: socket, enter: func() (func(), error) { return c.turns.Enter(ctx, c.payerOrAddress(), Setup) }}
	below.stay = context.AfterFunc(c.open, func() {
		cancel(net.ErrClosed)
		_ = socket.Close()
	})
	conn := tls.Client(below, config)
	err := below.take()
	if err == nil {
		// TLS says only that ctx has ended, and not why.
		if err = conn.HandshakeContext(ctx); err != nil {
			err = cmp.Or(context.Cause(ctx), err)
		}
		below.free()
	}
	below.enter = nil
	if err != nil {
		_ = below.Close()
		return nil, err
	}
	return conn, nil
}

// outward is the socket beneath the TLS of a connection that the gateway opens.
type outward struct {
	net.Conn
	enter func() (leave func(), err error) // or nil once the handshake is over
	leave func()                           // while the handshake has a place
	stay  func() bool                      // no longer closes with the client's connection
}

func (o *outward) Read(data []byte) (int, error) {
	o.free()
	n, err := o.Conn.Read(data)
	if err == nil {
		err = o.take()
	}
	return n, err
}

func (o *outward) Write(data []byte) (int, error) {
	o.free()
	return o.Conn.Write(data)
}

func (o *outward) Close() error {
	o.stay()
	return o.Conn.Close()
}

func (o *outward) take() (err error) {
	if o.enter != nil {
		o.leave, err = o.enter()
	}
	return err
}

func (o *outward) free() {
	if o.leave != nil {
		o.leave()
		o.leave = nil
	}
}
