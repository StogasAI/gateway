package ingress

import (
	"math"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// The load balancer keeps a place for each connection until both sides have closed it, or one has
// reset it. A client that wants to take places never closes, and once the gateway has closed its
// side, the load balancer does not even notice a reset. So the gateway never closes its side alone.
// It ends the TLS session, upon which a client closes the connection, and resets that as soon as the
// client has done so, or has had its time.
const (
	// partingTime is how long a client may take nothing more of what the gateway has sent before it
	// loses the rest. The gateway sees only what the load balancer takes, and that may still hold
	// megabytes for a client with a slow line. Nobody else has to wait for it: such a connection is
	// the first to end when the gateway needs its place.
	partingTime = 5 * time.Minute
	// alertTime is how long a client has whose handshake failed, for the alert that tells it why.
	alertTime = time.Second
	// firstLook is how long after the gateway a client closes that is near. The gateway looks for it
	// then, and after twice as long each time, up to a second.
	firstLook = 20 * time.Millisecond
	// uploadBytes between two looks are from a client that still sends a request which was refused.
	// Many read why only once they have sent all of it, so the gateway takes the rest as fast as it
	// comes. It throws away at most mostBytes at a time.
	uploadBytes = 16 << 10
	mostBytes   = 1 << 20
)

// Resetting is a listener for connections that end with a reset whatever closes them, as the end of
// the gateway does.
type Resetting struct{ net.Listener }

func (l Resetting) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if socket, ok := conn.(interface{ SetLinger(seconds int) error }); ok {
		_ = socket.SetLinger(0)
	}
	return conn, err
}

// Close leaves the connection to the client, which gets what the gateway has sent and closes it then.
// The gateway writes nothing more, and throws away what still comes.
func (w *wire) Close() error {
	w.closed(net.ErrClosed)
	// This ends the reads and writes that wait here. The kernel goes on to send what it has.
	_ = w.Conn.SetDeadline(time.Unix(1, 0))
	go w.part()
	return nil
}

// part waits until the client has closed the connection, and then ends it. It does not wait for one
// that can receive nothing more, because a write was cut off or none was made.
func (w *wire) part() {
	// TLS does not tell the client that the session has ended if the gateway closed it during a
	// write, whether or not that went through.
	_ = w.above.CloseWrite()
	patience := alertTime
	if w.above.greeted.Load() {
		patience = partingTime
	}
	var until time.Time
	least := math.MaxInt
	for wait := firstLook; ; wait = min(2*wait, time.Second) {
		unsent, received, open := look(w.Conn)
		if unsent < least {
			least, until = unsent, time.Now().Add(patience)
		}
		if received >= uploadBytes {
			wait = firstLook
		}
		left := time.Until(until)
		if !open || left <= 0 || !w.sent.Load() || w.cut.Load() {
			break
		}
		time.Sleep(min(wait, left))
	}
	w.above.Reset()
}

// Reset ends the connection at once, and the client gets nothing more.
func (c *Conn) Reset() {
	w := c.NetConn().(*wire)
	w.closed(net.ErrClosed)
	if w.over.Swap(true) {
		return
	}
	_ = w.Conn.Close()
	if c.Ended != nil {
		c.Ended()
	}
}

// look is how much a client has still to receive, how much it has sent since the last look, and
// whether it has not closed the connection.
func look(conn net.Conn) (unsent, received int, open bool) {
	if proxied, ok := conn.(interface{ Raw() net.Conn }); ok {
		conn = proxied.Raw()
	}
	socket, ok := conn.(syscall.Conn)
	if !ok {
		return 0, 0, false
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return 0, 0, false
	}
	_ = raw.Control(func(fd uintptr) {
		for data := make([]byte, 4<<10); received < mostBytes; {
			n, err := unix.Read(int(fd), data)
			if err == unix.EAGAIN {
				break
			}
			if err != nil || n == 0 {
				return
			}
			received += n
		}
		unsent, err = unix.IoctlGetInt(int(fd), unix.SIOCOUTQ)
		open = err == nil
	})
	return unsent, received, open
}
