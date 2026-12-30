package ingress

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

// answerConnection does the handshake of the gateway that a connection goes to.
func answerConnection(t *testing.T, certificate *tls.Certificate, socket net.Conn) *tls.Conn {
	conn := tls.Server(socket, &tls.Config{Certificates: []tls.Certificate{*certificate}})
	go func() { _ = conn.HandshakeContext(t.Context()) }()
	return conn
}

func TestAnOpenedConnectionHasAPlaceOnlyWhileItWorks(t *testing.T) {
	certificate := testCertificate(t)
	for _, payer := range []string{"", "customer"} {
		t.Run("for "+Payer(payer).payer, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				turns := newTurns(processors)
				client, _ := connect(t, turns, certificate)
				if payer != "" {
					client.Serves(payer)
				}
				completed := func() (customers, strangers uint64) {
					exchanges := turns.Diagnostics().KeyExchanges
					return exchanges.Customers.Completed, exchanges.Strangers.Completed
				}
				customers, strangers := completed()
				near, far := sockets(t)
				other := answerConnection(t, certificate, far)
				conn, err := client.Connect(t.Context(), waitingConn{near, t, turns}, &tls.Config{InsecureSkipVerify: true, VerifyConnection: func(tls.ConnectionState) error {
					if running := turns.Diagnostics().KeyExchanges.Running; running != 1 {
						t.Errorf("checks the other gateway with %d places", running)
					}
					return nil
				}})
				if err != nil {
					t.Fatal(err)
				}
				idle(t, turns)
				// One place is for the gateway's hello, and at least one for the answer.
				if c, s := completed(); payer != "" && (c < customers+2 || s != strangers) || payer == "" && (s < strangers+2 || c != customers) {
					t.Fatalf("customers took %d places and strangers %d", c-customers, s-strangers)
				}
				// What the connection carries afterwards needs none, whatever else fills them.
				conn.NetConn().(*outward).Conn = near
				for range turns.exchanges.places {
					enter(t, turns, Payer("another customer"))
				}
				go other.Write([]byte("answer"))
				data := make([]byte, 6)
				if _, err := io.ReadFull(conn, data); err != nil || string(data) != "answer" {
					t.Fatal(string(data), err)
				}
				go conn.Write([]byte("request"))
				data = make([]byte, 7)
				if _, err := io.ReadFull(other, data); err != nil || string(data) != "request" {
					t.Fatal(string(data), err)
				}
			})
		})
	}
}

func TestAnOpenedConnectionClosesWithItsClient(t *testing.T) {
	certificate := testCertificate(t)
	for _, moment := range []string{"without a place", "without an answer", "once it is open"} {
		t.Run(moment, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				turns := newTurns(processors)
				client, _ := connect(t, turns, certificate)
				var taken []func()
				if moment == "without a place" {
					for range turns.exchanges.places {
						taken = append(taken, enter(t, turns, Payer("customer")))
					}
				}
				near, far := sockets(t)
				if moment == "once it is open" {
					answerConnection(t, certificate, far)
				}
				type result struct {
					conn *tls.Conn
					err  error
				}
				opened := make(chan result, 1)
				go func() {
					conn, err := client.Connect(t.Context(), near, &tls.Config{InsecureSkipVerify: true})
					opened <- result{conn, err}
				}()
				synctest.Wait()
				started := time.Now()
				_ = client.Close()
				got := <-opened
				if open := moment == "once it is open"; open != (got.err == nil) || !open && !errors.Is(got.err, net.ErrClosed) {
					t.Fatal(got.err)
				}
				if got.conn != nil {
					if _, err := got.conn.Read(make([]byte, 1)); err == nil {
						t.Fatal("the connection outlives its client")
					}
				}
				if _, err := near.Read(make([]byte, 1)); !errors.Is(err, io.ErrClosedPipe) || time.Since(started) != 0 {
					t.Fatal("the socket is open", err, time.Since(started))
				}
				for _, free := range taken {
					free()
				}
				idle(t, turns)
			})
		})
	}
}

type countedClose struct {
	net.Conn
	closed int
}

func (c *countedClose) Close() error {
	c.closed++
	return c.Conn.Close()
}

// A client can stay for hours, so nothing of a connection that has closed may wait for its end.
func TestAClosedConnectionLeavesItsClient(t *testing.T) {
	certificate := testCertificate(t)
	synctest.Test(t, func(t *testing.T) {
		turns := newTurns(processors)
		client, _ := connect(t, turns, certificate)
		near, far := sockets(t)
		answerConnection(t, certificate, far)
		socket := &countedClose{Conn: near}
		conn, err := client.Connect(t.Context(), socket, &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.Close()
		_ = client.Close()
		synctest.Wait()
		if socket.closed != 1 {
			t.Fatalf("closed %d times", socket.closed)
		}
	})
}

// Without a place in time the connection fails, for its first message as for the check of the answer.
func TestAnOpenedConnectionEndsWithoutAPlace(t *testing.T) {
	certificate := testCertificate(t)
	for _, step := range []string{"hello", "answer"} {
		t.Run(step, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				turns := newTurns(processors)
				client, _ := connect(t, turns, certificate)
				var taken []func()
				occupy := func() {
					for range turns.exchanges.places {
						taken = append(taken, enter(t, turns, Payer("customer")))
					}
				}
				near, far := sockets(t)
				if step == "hello" {
					occupy()
				} else {
					other := tls.Server(far, &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
						occupy()
						return certificate, nil
					}})
					go func() { _ = other.HandshakeContext(t.Context()) }()
				}
				started := time.Now()
				if _, err := client.Connect(t.Context(), near, &tls.Config{InsecureSkipVerify: true}); !errors.Is(err, ErrBusy) || time.Since(started) != maxWait {
					t.Fatal(err, time.Since(started))
				}
				if _, err := near.Read(make([]byte, 1)); !errors.Is(err, io.ErrClosedPipe) {
					t.Fatal("the socket is open", err)
				}
				for _, free := range taken {
					free()
				}
				idle(t, turns)
			})
		})
	}
}

// A client may send its request in pieces of one byte, and each costs the gateway as much to pass on
// as a large one.
func TestAPieceIsPassedOnOnceItIsItsTurn(t *testing.T) {
	certificate := testCertificate(t)
	synctest.Test(t, func(t *testing.T) {
		turns := newTurns(processors)
		client, _ := connect(t, turns, certificate)
		time.Sleep(time.Minute)
		before, pieces := worked(turns), 40
		for range pieces {
			if err := client.Forward(); err != nil {
				t.Fatal(err)
			}
		}
		if counted := worked(turns) - before; counted != time.Duration(pieces)*forwardWork {
			t.Fatalf("%d pieces count %v", pieces, counted)
		}
		drain(turns, 10*time.Millisecond)
		started := time.Now()
		if err := client.Forward(); err != nil || time.Since(started) < 10*time.Millisecond || time.Since(started) > 11*time.Millisecond {
			t.Fatal(err, time.Since(started))
		}
		drain(turns, time.Hour)
		result := make(chan error, 1)
		go func() { result <- client.Forward() }()
		synctest.Wait()
		_ = client.Close()
		if err := <-result; !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
		idle(t, turns)
	})
}
