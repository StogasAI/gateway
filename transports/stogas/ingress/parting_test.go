package ingress

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// distantClient connects a client over TCP, as the load balancer does. It never closes by itself.
func distantClient(t *testing.T) (gateway net.Conn, client *net.TCPConn) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if gateway, err = (Resetting{listener}).Accept(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(); _ = gateway.Close() })
	return gateway, conn.(*net.TCPConn)
}

// partingConn is a connection over TCP whose handshake is done, and tells when it has ended.
func partingConn(t *testing.T) (gateway *Conn, client *tls.Conn, ended chan time.Time) {
	t.Helper()
	near, far := distantClient(t)
	gateway, result := start(t, newTurns(processors), &tls.Config{Certificates: []tls.Certificate{*testCertificate(t)}}, near)
	ended = make(chan time.Time, 2)
	gateway.Ended = func() { ended <- time.Now() }
	client = tls.Client(far, &tls.Config{InsecureSkipVerify: true})
	if err := errors.Join(client.HandshakeContext(t.Context()), <-result); err != nil {
		t.Fatal(err)
	}
	return gateway, client, ended
}

// impatient has a connection wait for its client only as long as after a handshake that failed.
func impatient(gateway *Conn) { gateway.greeted.Store(false) }

// within fails the test unless a connection ended so long after a moment.
func within(t *testing.T, ended <-chan time.Time, since time.Time, least, most time.Duration) {
	t.Helper()
	select {
	case at := <-ended:
		if took := at.Sub(since); took < least || took > most {
			t.Fatalf("the connection ended after %v, not after %v to %v", took, least, most)
		}
	case <-time.After(time.Until(since.Add(most))):
		t.Fatalf("the connection is still open after %v", most)
	}
}

// The load balancer frees the place of a connection only with a reset, unless the client closes too.
// So the client never sees that the gateway has closed its side, but gets everything before the reset.
func TestTheGatewayNeverClosesAlone(t *testing.T) {
	alert := []byte{21, 3, 1, 0, 2, 2, 70} // that no version of TLS suits both sides
	for name, test := range map[string]struct {
		end   func(t *testing.T, near, far net.Conn) (since time.Time, ended <-chan time.Time)
		got   []byte
		after time.Duration
	}{
		"before a word": {end: func(t *testing.T, near, _ net.Conn) (time.Time, <-chan time.Time) {
			ended := make(chan time.Time, 1)
			gateway := newTurns(processors).Server(near, ForClients(&tls.Config{}))
			gateway.Ended = func() { ended <- time.Now() }
			since := time.Now()
			if err := gateway.Close(); err != nil {
				t.Fatal(err)
			}
			return since, ended
		}},
		"after a handshake that failed": {got: alert, after: alertTime, end: func(t *testing.T, near, far net.Conn) (time.Time, <-chan time.Time) {
			ended := make(chan time.Time, 1)
			gateway, result := start(t, newTurns(processors), &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{*testCertificate(t)}}, near)
			gateway.Ended = func() { ended <- time.Now() }
			go tls.Client(writeOnly{far}, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12}).HandshakeContext(t.Context())
			if err := <-result; err == nil {
				t.Fatal("the handshake went well")
			}
			since := time.Now()
			_ = gateway.Close()
			return since, ended
		}},
		"with the gateway itself": {end: func(_ *testing.T, near, _ net.Conn) (time.Time, <-chan time.Time) {
			ended := make(chan time.Time, 1)
			_ = near.Close()
			ended <- time.Now()
			return time.Now(), ended
		}},
	} {
		t.Run(name, func(t *testing.T) {
			near, far := distantClient(t)
			since, ended := test.end(t, near, far)
			got, err := io.ReadAll(far)
			if !errors.Is(err, syscall.ECONNRESET) || !bytes.Equal(got, test.got) {
				t.Fatalf("the client got %x and %v", got, err)
			}
			within(t, ended, since, test.after-10*time.Millisecond, test.after+500*time.Millisecond)
		})
	}
}

// writeOnly is a client's socket that leaves what the gateway sends to the test.
type writeOnly struct{ net.Conn }

func (writeOnly) Read([]byte) (int, error) { select {} }

// A client closes the connection once TLS tells it to, and only then is it over.
func TestAConnectionEndsOnceItsClientHasClosed(t *testing.T) {
	gateway, client, ended := partingConn(t)
	reading := make(chan error, 1)
	go func() { _, err := gateway.Read(make([]byte, 1)); reading <- err }()
	if _, err := gateway.Write([]byte("the end")); err != nil {
		t.Fatal(err)
	}
	if err := gateway.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-reading; err == nil {
		t.Fatal("the gateway reads on")
	}
	if err := gateway.Close(); err == nil {
		t.Fatal("a connection closed twice")
	}
	time.Sleep(alertTime + 200*time.Millisecond)
	if len(ended) != 0 {
		t.Fatal("the connection ended before its client had time")
	}
	if got, err := io.ReadAll(client); err != nil || string(got) != "the end" {
		t.Fatalf("the client got %q and %v", got, err)
	}
	closed := time.Now()
	_ = client.Close()
	// By now up to a second passes until the gateway looks again.
	within(t, ended, closed, 0, 1500*time.Millisecond)
	gateway.Reset()
	if len(ended) != 0 {
		t.Fatal("the connection ended twice")
	}
}

// Whoever still receives something gets all of it, however slowly, and whoever does not loses it.
func TestTheRestOfAnAnswerReachesAClientThatReads(t *testing.T) {
	answer := make([]byte, 3<<20)
	for name, stops := range map[string]bool{"reads slowly": false, "stops": true} {
		t.Run(name, func(t *testing.T) {
			gateway, client, ended := partingConn(t)
			impatient(gateway)
			socket := client.NetConn().(*net.TCPConn)
			_ = socket.SetReadBuffer(32 << 10)
			_ = gateway.NetConn().(*wire).Conn.(*net.TCPConn).SetWriteBuffer(4 << 20)
			if _, err := gateway.Write(answer); err != nil {
				t.Fatal(err)
			}
			began := time.Now()
			_ = gateway.Close()
			if stops {
				within(t, ended, began, alertTime-10*time.Millisecond, alertTime+500*time.Millisecond)
				return
			}
			// It takes three times as long as the gateway waits for a client that reads nothing.
			var got int
			for data := make([]byte, 16<<10); ; {
				n, err := client.Read(data)
				got += n
				if err != nil {
					break
				}
				time.Sleep(time.Until(began.Add(3 * alertTime * time.Duration(got) / time.Duration(len(answer)))))
			}
			if took := time.Since(began); got != len(answer) || took < 2*alertTime {
				t.Fatalf("the client got %d bytes in %v", got, took)
			}
			_ = client.Close()
			within(t, ended, time.Now(), 0, time.Second+500*time.Millisecond)
		})
	}
}

// slowSocket ends each write only once the gateway has closed the connection, although all of it
// went through.
type slowSocket struct {
	*net.TCPConn
	written chan struct{}
	closed  <-chan struct{}
}

func (s slowSocket) Write(data []byte) (int, error) {
	n, err := s.TCPConn.Write(data)
	s.written <- struct{}{}
	<-s.closed
	return n, err
}

// Something else than the writer closes a connection when the gateway stops.
func TestAClientLearnsOfAnEndDuringAWrite(t *testing.T) {
	gateway, client, ended := partingConn(t)
	impatient(gateway)
	w := gateway.NetConn().(*wire)
	socket := slowSocket{w.Conn.(*net.TCPConn), make(chan struct{}, 2), gateway.open.Done()}
	w.Conn = socket
	go gateway.Write([]byte("the end"))
	<-socket.written
	if err := gateway.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(client); err != nil || string(got) != "the end" {
		t.Fatalf("the client got %q and %v", got, err)
	}
	closed := time.Now()
	_ = client.Close()
	within(t, ended, closed, 0, 500*time.Millisecond)
}

// A client gets no more time for what it still sends, and none at all if the gateway closes the
// connection in the middle of a write.
func TestTheGatewayDoesNotWaitInVain(t *testing.T) {
	for name, test := range map[string]struct {
		client      func(client *tls.Conn)
		write       bool
		least, most time.Duration
	}{
		"sends a little":  {client: func(client *tls.Conn) { sendEvery(client, 100, 10*time.Millisecond) }, least: alertTime - 10*time.Millisecond, most: alertTime + 500*time.Millisecond},
		"sends a lot":     {client: func(client *tls.Conn) { sendEvery(client, 64<<10, 0) }, least: alertTime - 10*time.Millisecond, most: alertTime + 500*time.Millisecond},
		"takes no answer": {client: func(*tls.Conn) {}, write: true, most: alertTime / 2},
	} {
		t.Run(name, func(t *testing.T) {
			gateway, client, ended := partingConn(t)
			impatient(gateway)
			go test.client(client)
			if test.write {
				var written atomic.Int64
				_ = gateway.NetConn().(*wire).Conn.(*net.TCPConn).SetWriteBuffer(32 << 10)
				go func() {
					for data := make([]byte, 16<<10); ; {
						n, err := gateway.Write(data)
						if err != nil {
							return
						}
						written.Add(int64(n))
					}
				}()
				for before := int64(-1); before != written.Load(); time.Sleep(200 * time.Millisecond) {
					before = written.Load()
				}
			}
			time.Sleep(200 * time.Millisecond)
			closed := time.Now()
			_ = gateway.Close()
			within(t, ended, closed, test.least, test.most)
		})
	}
}

// Many clients read an answer only once they have sent their whole request.
func TestAClientMaySendEverythingBeforeItReads(t *testing.T) {
	gateway, client, ended := partingConn(t)
	if _, err := gateway.Write([]byte("refused")); err != nil {
		t.Fatal(err)
	}
	_ = gateway.Close()
	began := time.Now()
	if _, err := client.Write(make([]byte, 30<<20)); err != nil {
		t.Fatal(err)
	}
	if answer, err := io.ReadAll(client); err != nil || string(answer) != "refused" {
		t.Fatalf("the client got %q and %v", answer, err)
	}
	if took := time.Since(began); took > 5*time.Second {
		t.Fatalf("the upload took %v", took)
	}
	_ = client.Close()
	within(t, ended, time.Now(), 0, 500*time.Millisecond)
}

func sendEvery(client io.Writer, bytes int, pause time.Duration) {
	for data := make([]byte, bytes); ; time.Sleep(pause) {
		if _, err := client.Write(data); err != nil {
			return
		}
	}
}

// The gateway, the client and memory pressure may all end a connection in the same moment.
func TestAConnectionEndsOnce(t *testing.T) {
	var all, twice atomic.Int64
	var waits sync.WaitGroup
	const connections = 100
	for range connections {
		gateway, client, _ := partingConn(t)
		var ends atomic.Int32
		gateway.Ended = func() {
			if all.Add(1); ends.Add(1) > 1 {
				twice.Add(1)
			}
		}
		for _, end := range []func(){func() { _ = gateway.Close() }, gateway.Reset, func() { _ = client.Close() }} {
			waits.Go(func() {
				time.Sleep(rand.N(200 * time.Microsecond))
				end()
			})
		}
	}
	waits.Wait()
	time.Sleep(200 * time.Millisecond)
	if all.Load() != connections || twice.Load() != 0 {
		t.Fatalf("%d of %d connections ended, %d twice", all.Load(), connections, twice.Load())
	}
}

// What a connection holds for its first answer reaches the client also if that never comes.
func TestAConnectionEndsWithWhatItHolds(t *testing.T) {
	near, far := distantClient(t)
	gateway, result := start(t, newTurns(processors), &tls.Config{Certificates: []tls.Certificate{*testCertificate(t)}, NextProtos: []string{"h2"}}, near)
	client := tls.Client(far, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}, CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024}})
	if err := errors.Join(client.HandshakeContext(t.Context()), <-result); err != nil {
		t.Fatal(err)
	}
	var sent bytes.Buffer
	framer := http2.NewFramer(&sent, nil)
	if err := errors.Join(framer.WriteSettings(), framer.WriteGoAway(0, http2.ErrCodeProtocol, nil)); err != nil {
		t.Fatal(err)
	}
	for frame := range slices.Chunk(sent.Bytes(), 9) {
		if _, err := gateway.Write(frame); err != nil {
			t.Fatal(err)
		}
	}
	if err := gateway.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(client); err != nil || !bytes.Equal(got, sent.Bytes()) {
		t.Fatalf("read %x instead of %x: %v", got, sent.Bytes(), err)
	}
	if _, err := gateway.Write(sent.Bytes()); err == nil {
		t.Fatal("a closed connection still takes something")
	}
}
