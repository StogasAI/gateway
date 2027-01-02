package ingress

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// What the gateway does for a client, by the most that it takes. A client can make it spend a
// thousand times as much on a byte as the byte costs to send, so what counts are the messages that
// the bytes hold.
const (
	// arrivalWork is to accept a connection, beside its handshake.
	arrivalWork = 100 * time.Microsecond
	// messageWork is to receive something, and to deal with an HTTP/2 frame. recordWork is to
	// decrypt a TLS record, which may change the client's keys and have the gateway change its own.
	// replyWork is to send what a frame asks for: that it has arrived, or as much of an answer as
	// the client now takes, if only a byte.
	messageWork = 10 * time.Microsecond
	recordWork  = 20 * time.Microsecond
	replyWork   = 30 * time.Microsecond
	// requestWork is to answer a request that nobody pays for, and headerByteWork is to read its
	// headers, which are compressed.
	requestWork    = 100 * time.Microsecond
	headerByteWork = 10 * time.Nanosecond
	// writtenByteWork is to encrypt and send a byte of an answer.
	writtenByteWork = time.Nanosecond
	// alertBytes is more than an alert takes, which tells the client why its handshake fails and does
	// not wait for the network.
	alertBytes = 64
)

const (
	// answerTime is how long a first answer waits for its end. It is more than a proof takes, also when
	// the report for other clients has to end first.
	answerTime = 50 * time.Millisecond
	// recordBytes is the most that a TLS record carries.
	recordBytes = 16 << 10
)

// Conn is a client's TLS connection with the gateway. It has a place for a key exchange while the
// gateway works on its handshake, and none while that waits for the client or for the socket. The
// gateway looks at what the client sends, and begins each of its requests, only once it is the
// client's turn.
type Conn struct {
	*tls.Conn
	// Ended is called once the connection takes no place any more, neither here nor at the load
	// balancer. That is some time after Close, which leaves the rest to the client.
	Ended   func()
	turns   *Turns
	open    context.Context // ends when the connection closes
	client  Client
	payer   atomic.Pointer[string]
	written atomic.Int64 // bytes of answers that no turn has counted yet
	greeted atomic.Bool  // once the TLS handshake is over
	first   firstAnswer
	// received is all bytes that have come from the client.
	received atomic.Int64
	// order is where the client came among others as the connection did. began is when the gateway
	// began to exchange keys with the client, and asked when the connection began to wait for it. All
	// are 0 before, and asked also while the client waits for the gateway.
	order, began, asked atomic.Int64
	// unpaid is the work on the connection since someone last paid for a request on it, and vain as much
	// of it as there was when a request ended for which nobody paid. A large upload is much work before
	// anyone has paid, and tells nothing about its client. But all of it has to count too, for connections
	// that send no requests or never end one.
	unpaid, vain atomic.Int64
	// Only whoever reads uses these. owes is the work on what the client has sent that no turn has
	// counted yet, and frames are nil on a connection that speaks HTTP/1.1.
	owes   time.Duration
	frames *messages
}

// Server returns the gateway's side of a client's connection on a socket. The configuration comes
// from ForClients.
func (t *Turns) Server(socket net.Conn, config *tls.Config) *Conn {
	c := &Conn{turns: t}
	below := &wire{Conn: socket, above: c, inflow: newInflow()}
	c.open, below.closed = context.WithCancelCause(context.Background())
	c.Conn = tls.Server(below, config)
	return c
}

// ForClients returns a configuration for connections of clients.
func ForClients(config *tls.Config) *tls.Config {
	config = config.Clone()
	choose := config.GetConfigForClient
	config.GetConfigForClient = func(hello *tls.ClientHelloInfo) (chosen *tls.Config, err error) {
		if choose != nil {
			if chosen, err = choose(hello); err != nil {
				return nil, err
			}
		}
		w := hello.Conn.(*wire)
		if err = w.take(); err == nil {
			w.above.began.Store(time.Now().UnixNano())
		}
		if WantsProof(hello) {
			w.above.first.begin()
		}
		return chosen, err
	}
	return config
}

// WantsProof tells a client of attested TLS by its hello, which offers one key exchange and nothing
// but HTTP/2. It asks for the proof of the connection with the last message of its handshake. Other
// gateways greet the same way.
func WantsProof(hello *tls.ClientHelloInfo) bool {
	return len(hello.SupportedCurves) == 1 && slices.Equal(hello.SupportedProtos, []string{"h2"})
}

// Start lets a client in once it is its turn, and does the TLS handshake. The address is invalid
// for a client that comes through a relay, which has one for all of its clients.
func (c *Conn) Start(ctx context.Context, address netip.Addr) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	defer context.AfterFunc(c.open, func() { cancel(net.ErrClosed) })()
	c.client = At(address)
	if err := c.turns.arrive(ctx, c); err != nil {
		return err
	}
	w := c.NetConn().(*wire)
	w.handshake = ctx
	defer func() {
		w.free()
		w.handshake = nil
	}()
	if err := c.HandshakeContext(w.handshake); err != nil {
		// TLS says only that ctx has ended, and not why.
		return cmp.Or(context.Cause(ctx), err)
	}
	c.greeted.Store(true)
	if c.ConnectionState().NegotiatedProtocol == "h2" {
		c.frames = &messages{header: make([]byte, 0, 9), length: frameLength, left: prefaceBytes}
	}
	return nil
}

// Client is whom the gateway works for on the connection: the organization that has paid for a request
// on it or from its address, or else the address.
func (c *Conn) Client() Client { return c.turns.Known(c.payerOrAddress()) }

// Caller is the same client on this connection.
func (c *Conn) Caller() Caller { return Caller{c.payerOrAddress(), c} }

func (c *Conn) payerOrAddress() Client {
	if payer := c.payer.Load(); payer != nil {
		return Payer(*payer)
	}
	return c.client
}

// HasPaid is whether the connection has had a request of an organization that has paid for some.
func (c *Conn) HasPaid() bool { return c.payer.Load() != nil }

// Order is the later the more connections had come from the client's address when this one did, and the
// more strangers from its network. The key exchanges of all handshakes wait in this order, those of a
// customer among each other. It is zero before the connection has got its place in it.
func (c *Conn) Order() time.Time { return moment(&c.order) }

// Began is when the gateway began to exchange keys with the client, or zero before. Until then the
// connection has cost neither of them much.
func (c *Conn) Began() time.Time { return moment(&c.began) }

// WaitsSince is when the connection began to wait for its client: for what that sends next, or, in the
// handshake, for room to send. It is zero while the client waits for the gateway.
func (c *Conn) WaitsSince() time.Time { return moment(&c.asked) }

// Received is how many bytes the client has sent on the connection.
func (c *Conn) Received() int64 { return c.received.Load() }

func moment(nanoseconds *atomic.Int64) time.Time {
	if n := nanoseconds.Load(); n != 0 {
		return time.Unix(0, n)
	}
	return time.Time{}
}

// Knows is whether an organization has paid for a request before, on any connection.
func (c *Conn) Knows(organization string) bool {
	c.turns.mu.Lock()
	defer c.turns.mu.Unlock()
	return c.turns.customers.Get(organization)
}

// Serves notes that the connection has requests of an organization that has paid for some, on this
// connection or before. What it sends from now on no longer counts with what others send from the same
// address.
func (c *Conn) Serves(organization string) {
	if payer := c.payer.Load(); payer == nil || *payer != organization {
		c.payer.Store(&organization)
	}
	c.turns.paid(c.client, organization)
}

// Paid notes that a request on the connection has ended for which someone paid.
func (c *Conn) Paid() {
	c.unpaid.Store(0)
	c.vain.Store(0)
}

// Unpaid notes that a request on the connection has ended for which nobody paid.
func (c *Conn) Unpaid() { c.vain.Store(c.unpaid.Load()) }

// Begin waits until it is the client's turn for a request. One over HTTP/2 has had its turn before
// the gateway read it, because a connection has many at once, which would all wait in its memory.
func (c *Conn) Begin() error {
	if c.frames != nil {
		return nil
	}
	return c.take(requestWork)
}

func (c *Conn) Read(data []byte) (int, error) {
	if c.owes >= slice {
		if err := c.pay(); err != nil {
			return 0, err
		}
	}
	n, err := c.Conn.Read(data)
	if c.frames != nil {
		for header, rest := c.frames.next(data[:n]); header != nil; header, rest = c.frames.next(rest) {
			c.owes += messageWork
			switch header[3] {
			case settingsFrame, pingFrame, windowUpdateFrame:
				c.owes += replyWork
			case headersFrame:
				c.owes += requestWork
				fallthrough
			case continuationFrame:
				c.owes += time.Duration(c.frames.left) * headerByteWork
			}
		}
	}
	return n, err
}

func (c *Conn) Write(data []byte) (int, error) {
	held, err := c.first.hold(data, c.write)
	switch {
	case !held:
		return c.write(data)
	case err != nil:
		return 0, err
	}
	return len(data), nil
}

// Close sends what Write holds.
func (c *Conn) Close() error {
	c.first.send(c.write)
	return c.Conn.Close()
}

func (c *Conn) write(data []byte) (int, error) {
	if c.written.Add(int64(len(data))) >= int64(slice/writtenByteWork) {
		if err := c.take(time.Duration(c.written.Swap(0)) * writtenByteWork); err != nil {
			return 0, err
		}
	}
	return c.Conn.Write(data)
}

// firstAnswer is what the gateway writes on a connection until its first answer ends. All of it leaves
// at once, because TCP sends ten packets before it hears from the client, and a short one counts as much
// as a full one. The proof that a client asks for with the last message of its handshake takes nine.
// Behind packets with only the settings of HTTP/2, its end would come a round trip later.
type firstAnswer struct {
	mu     sync.Mutex
	waits  bool // for its end
	frames messages
	held   []byte
}

func (f *firstAnswer) begin() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.waits, f.frames = true, messages{header: make([]byte, 0, 9), length: frameLength}
}

// hold keeps data until the answer ends or has waited for answerTime, and then writes all of it. It
// returns false for what comes later, or does not fit into a record with the rest.
func (f *firstAnswer) hold(data []byte, write func([]byte) (int, error)) (held bool, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.held)+len(data) > recordBytes {
		_ = f.leave(write)
	}
	if !f.waits {
		return false, nil
	}
	if f.held == nil {
		time.AfterFunc(answerTime, func() { f.send(write) })
	}
	f.held = append(f.held, data...)
	for header, rest := f.frames.next(data); header != nil; header, rest = f.frames.next(rest) {
		if (header[3] == dataFrame || header[3] == headersFrame) && header[4]&endStream != 0 {
			return true, f.leave(write)
		}
	}
	return true, nil
}

// send writes what has come of the answer. Its rest no longer waits.
func (f *firstAnswer) send(write func([]byte) (int, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_ = f.leave(write)
}

// leave writes under the lock, so that nothing overtakes the answer. A record does not wait for the
// client, because nothing else has filled the socket since the handshake.
func (f *firstAnswer) leave(write func([]byte) (int, error)) (err error) {
	if len(f.held) > 0 {
		_, err = write(f.held)
	}
	f.waits, f.held = false, nil
	return err
}

// pay waits for the turn of the work on what the client has sent.
func (c *Conn) pay() error {
	work := c.owes
	c.owes = 0
	return c.take(work)
}

func (c *Conn) take(work time.Duration) error {
	from, step := c.Caller(), message
	switch {
	case from.Customer():
		step = paidMessage
	case c.began.Load() == 0:
		step = connection
	}
	return c.turns.read(c.open, from, step, work)
}

// Answer waits until the network has time for some bytes of an answer that nobody has paid for.
func (c *Conn) Answer(ctx context.Context, bytes int) error {
	return c.turns.carry(ctx, c.Caller(), answer, bytes)
}

// messages finds the headers of the messages that a client sends, however it splits them. All have
// the same size, and say how many bytes follow them.
type messages struct {
	header []byte // what has arrived of the next one, with room for all of it
	length func(header []byte) int
	left   int // of what follows the last one
}

// next returns the next header that ends in data, and the data after it.
func (m *messages) next(data []byte) (header, rest []byte) {
	skipped := min(m.left, len(data))
	m.left, data = m.left-skipped, data[skipped:]
	n := min(cap(m.header)-len(m.header), len(data))
	m.header, data = append(m.header, data[:n]...), data[n:]
	if len(m.header) < cap(m.header) {
		return nil, nil
	}
	header, m.header = m.header, m.header[:0]
	m.left = m.length(header)
	return header, data
}

const (
	prefaceBytes      = 24 // that begin a connection over HTTP/2
	endStream         = 1  // flag of the last frame of a message
	dataFrame         = 0
	headersFrame      = 1
	settingsFrame     = 4
	pingFrame         = 6
	windowUpdateFrame = 8
	continuationFrame = 9
)

// frameLength is for HTTP/2, where the length comes before the type.
func frameLength(header []byte) int {
	return int(header[0])<<16 | int(header[1])<<8 | int(header[2])
}

// inflow is what arrives beneath TLS, which gets it a slice's worth of records at a time: TLS may deal
// with all that it has without a pause, and a few bytes make it change its keys.
type inflow struct {
	records messages
	later   []byte // has arrived, and TLS gets it with the next turns
}

func newInflow() inflow {
	return inflow{records: messages{header: make([]byte, 0, 5), length: recordLength}}
}

// recordLength is for TLS, where the length comes after the type and the version.
func recordLength(header []byte) int { return int(header[3])<<8 | int(header[4]) }

// read returns what TLS gets next, which receive waits for once nothing is left of what has arrived.
// It adds the work on it to owes.
func (i *inflow) read(data []byte, owes *time.Duration, receive func([]byte) (int, error)) (int, error) {
	arrived := i.later
	if len(arrived) == 0 {
		n, err := receive(data)
		if n == 0 {
			return n, err
		}
		*owes += messageWork
		arrived = data[:n]
	}
	now := arrived[:min(len(arrived), len(data))]
	for header, rest := i.records.next(now); header != nil; header, rest = i.records.next(rest) {
		if *owes += recordWork; *owes >= slice {
			now = now[:len(now)-len(rest)]
			break
		}
	}
	if later := arrived[len(now):]; len(i.later) > 0 {
		copy(data, now)
		i.later = later
	} else {
		i.later = bytes.Clone(later)
	}
	return len(now), nil
}

// wire is the connection beneath the TLS of a client's.
type wire struct {
	net.Conn
	inflow
	above     *Conn
	closed    context.CancelCauseFunc
	handshake context.Context // of the TLS handshake while it runs
	// leave frees the place that the handshake has. Whoever closes the connection writes an alert
	// from another goroutine, perhaps in the moment in which the handshake ends.
	leave atomic.Pointer[func()]
	// sent is whether a write went through, cut whether one was cut off, after which the client could
	// make nothing of another, and over whether the connection has ended.
	sent, cut, over atomic.Bool
}

func (w *wire) Read(data []byte) (int, error) {
	w.free()
	n, err := w.inflow.read(data, &w.above.owes, w.receive)
	if n == 0 {
		return n, err
	}
	if err := w.above.pay(); err != nil {
		return 0, err
	}
	if w.handshake != nil && w.above.began.Load() != 0 {
		if err := w.take(); err != nil {
			return 0, err
		}
	}
	return n, nil
}

// receive waits for what the client sends.
func (w *wire) receive(data []byte) (int, error) {
	w.above.asked.Store(time.Now().UnixNano())
	defer w.above.asked.Store(0)
	n, err := w.Conn.Read(data)
	w.above.received.Add(int64(n))
	return n, err
}

func (w *wire) Write(data []byte) (int, error) {
	w.free()
	if !w.above.greeted.Load() {
		if len(data) > alertBytes {
			if err := w.above.turns.carry(w.above.open, w.above.Caller(), greeting, len(data)); err != nil {
				return 0, err
			}
		}
		w.above.asked.Store(time.Now().UnixNano())
		defer w.above.asked.Store(0)
	}
	if w.cut.Load() {
		return 0, net.ErrClosed
	}
	n, err := w.Conn.Write(data)
	if err != nil {
		w.cut.Store(true)
	} else {
		w.sent.Store(true)
	}
	return n, err
}

func (w *wire) take() error {
	leave, err := w.above.turns.Enter(w.handshake, w.above.Caller(), connection)
	if err == nil {
		w.leave.Store(&leave)
	}
	return err
}

func (w *wire) free() {
	if leave := w.leave.Swap(nil); leave != nil {
		(*leave)()
	}
}
