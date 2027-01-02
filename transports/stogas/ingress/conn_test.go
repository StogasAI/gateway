package ingress

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"math/rand/v2"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func testCertificate(t *testing.T) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	encoded, err := x509.CreateCertificate(cryptorand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{encoded}, PrivateKey: key}
}

// socket is an end of a pipe that, like a real socket, takes a write before the other end reads.
type socket struct {
	net.Conn
	written chan []byte
}

func (s socket) Write(data []byte) (int, error) {
	s.written <- bytes.Clone(data)
	return len(data), nil
}

func sockets(t *testing.T) (gateway, client net.Conn) {
	near, far := net.Pipe()
	open := func(conn net.Conn) net.Conn {
		s := socket{conn, make(chan []byte, 64)}
		go func() {
			for {
				select {
				case data := <-s.written:
					_, _ = conn.Write(data)
				case <-t.Context().Done():
					_ = conn.Close()
					return
				}
			}
		}()
		return s
	}
	return open(near), open(far)
}

// waitingConn is the gateway's end of a connection. It fails the test when it waits for the client
// while its handshake has a place.
type waitingConn struct {
	net.Conn
	t     *testing.T
	turns *Turns
}

func (c waitingConn) check() {
	if running := c.turns.Diagnostics().KeyExchanges.Running; running != 0 {
		c.t.Errorf("%d places wait for a client", running)
	}
}

func (c waitingConn) Read(data []byte) (int, error)  { c.check(); return c.Conn.Read(data) }
func (c waitingConn) Write(data []byte) (int, error) { c.check(); return c.Conn.Write(data) }

// start begins the handshake of a client on a socket, and returns the gateway's side of the
// connection.
func start(t *testing.T, turns *Turns, config *tls.Config, socket net.Conn) (*Conn, <-chan error) {
	conn := turns.Server(socket, ForClients(config))
	result := make(chan error, 1)
	go func() { result <- conn.Start(t.Context(), stranger(1).address) }()
	return conn, result
}

func TestAHandshakeHasAPlaceOnlyWhileItWorks(t *testing.T) {
	certificate := testCertificate(t)
	for _, test := range []struct {
		name                       string
		serverCurves, clientCurves []tls.CurveID
		maxVersion                 uint16
		// How many times, at least, the client sends what the gateway then works on. A message that
		// comes in several packets takes a place for each.
		steps uint64
	}{
		{name: "TLS 1.3", steps: 2},
		{name: "a hello without a usable key", steps: 3,
			serverCurves: []tls.CurveID{tls.CurveP384}, clientCurves: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384}},
		{name: "TLS 1.2", maxVersion: tls.VersionTLS12, steps: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				turns := newTurns(processors)
				near, far := sockets(t)
				config := &tls.Config{CurvePreferences: test.serverCurves}
				config.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
					if running := turns.Diagnostics().KeyExchanges.Running; running != 1 {
						t.Errorf("signs with %d places", running)
					}
					return certificate, nil
				}
				server, result := start(t, turns, config, waitingConn{near, t, turns})
				client := tls.Client(far, &tls.Config{InsecureSkipVerify: true, CurvePreferences: test.clientCurves, MaxVersion: test.maxVersion})
				finished := make(chan error, 1)
				go func() {
					finished <- client.HandshakeContext(t.Context())
					// The gateway sends session tickets at the end, which the client reads with its data.
					_, _ = io.Copy(io.Discard, client)
				}()
				if err := errors.Join(<-result, <-finished); err != nil {
					t.Fatal(err)
				}
				idle(t, turns)
				if got := turns.Diagnostics().KeyExchanges.Strangers.Completed; got < test.steps {
					t.Fatalf("took %d places", got)
				}
				// What the connection carries afterwards needs none, whatever else fills them.
				for range turns.exchanges.places {
					enter(t, turns, Payer("customer"))
				}
				go client.Write([]byte("request"))
				data := make([]byte, 7)
				server.NetConn().(*wire).Conn = near
				if _, err := io.ReadFull(server, data); err != nil || string(data) != "request" {
					t.Fatal(err)
				}
				if _, err := server.Write([]byte("reply")); err != nil {
					t.Fatal(err)
				}
				if waited := turns.Diagnostics().KeyExchanges.Strangers.Waited; waited != 0 {
					t.Fatal("a request waited for a key exchange")
				}
			})
		})
	}
}

// A handshake that needs several places gets each of them before clients that came later, although it
// has already had more work than they have.
func TestAHandshakeKeepsItsPlaceInLine(t *testing.T) {
	certificate := testCertificate(t)
	synctest.Test(t, func(t *testing.T) {
		turns := onePlace()
		near, far := sockets(t)
		// The client sends no key for the only curve, and the gateway asks for one.
		config := &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP384}, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			time.Sleep(time.Millisecond)
			return certificate, nil
		}}
		_, result := start(t, turns, config, near)
		time.Sleep(time.Microsecond)
		for i := range maxWaiting {
			client := stranger(1000 + i)
			go func() {
				turns.arrives(t, client)
				_ = turns.Run(t.Context(), Caller{Client: client}, connection, func() { time.Sleep(time.Millisecond) })
			}()
		}
		time.Sleep(100 * time.Millisecond)
		started := time.Now()
		client := tls.Client(far, &tls.Config{InsecureSkipVerify: true, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384}})
		go client.HandshakeContext(t.Context())
		if err := <-result; err != nil || time.Since(started) > 20*time.Millisecond {
			t.Fatal(err, time.Since(started))
		}
		if waiting := turns.Diagnostics().KeyExchanges.Strangers.Waiting; waiting < maxWaiting/2 {
			t.Fatalf("only %d others waited", waiting)
		}
		time.Sleep(10 * time.Second)
		idle(t, turns)
	})
}

// An address that has opened connections before comes after a new one, even if none of them got as far
// as its key exchange.
func TestConnectionsCountBeforeTheirKeyExchange(t *testing.T) {
	certificate := testCertificate(t)
	synctest.Test(t, func(t *testing.T) {
		turns := onePlace()
		free := enter(t, turns, stranger(9))
		var order []int
		for _, connections := range []int{3, 1, 2} {
			config := ForClients(&tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				order = append(order, connections)
				return certificate, nil
			}})
			var last net.Conn
			for range connections {
				near, far := sockets(t)
				go turns.Server(near, config).Start(t.Context(), stranger(connections).address)
				synctest.Wait()
				last = far
			}
			go tls.Client(last, &tls.Config{InsecureSkipVerify: true}).HandshakeContext(t.Context())
			synctest.Wait()
		}
		free()
		synctest.Wait()
		if want := []int{1, 2, 3}; !slices.Equal(order, want) {
			t.Fatalf("order %v", order)
		}
		idle(t, turns)
	})
}

// Closing a connection costs its client the least while the gateway has done nothing for it, or waits
// for it.
func TestAConnectionKnowsWhoWaits(t *testing.T) {
	certificate := testCertificate(t)
	synctest.Test(t, func(t *testing.T) {
		turns := onePlace()
		leave := enter(t, turns, Payer("customer"))
		near, far := sockets(t)
		conn, result := start(t, turns, &tls.Config{Certificates: []tls.Certificate{*certificate}}, near)
		expect := func(moment string, began, waits time.Time) {
			t.Helper()
			synctest.Wait()
			if !conn.Began().Equal(began) || !conn.WaitsSince().Equal(waits) {
				t.Fatalf("%s: began %v and waits since %v", moment, conn.Began(), conn.WaitsSince())
			}
		}
		expect("before the first message", time.Time{}, time.Now())
		time.Sleep(time.Second)
		client := tls.Client(far, &tls.Config{InsecureSkipVerify: true})
		go client.HandshakeContext(t.Context())
		expect("while the key exchange waits for its turn", time.Time{}, time.Time{})
		time.Sleep(time.Second)
		began := time.Now()
		leave()
		if err := <-result; err != nil {
			t.Fatal(err)
		}
		expect("after the handshake", began, time.Time{})
		time.Sleep(time.Second)
		go conn.Read(make([]byte, 1))
		expect("while it reads", began, time.Now())
		go client.Write(make([]byte, 1))
		expect("once it has read", began, time.Time{})
	})
}

// clientHello is what a client sends first.
func clientHello(t *testing.T) []byte {
	t.Helper()
	near, far := net.Pipe()
	defer near.Close()
	defer far.Close()
	go tls.Client(near, &tls.Config{InsecureSkipVerify: true}).HandshakeContext(t.Context())
	data := make([]byte, 1<<14)
	n, err := io.ReadAtLeast(far, data, 5)
	if err != nil {
		t.Fatal(err)
	}
	size := 5 + int(data[3])<<8 + int(data[4])
	if _, err := io.ReadFull(far, data[n:max(n, size)]); err != nil {
		t.Fatal(err)
	}
	return bytes.Clone(data[:size])
}

// A client that sends its first message slowly, or never in full, does not wait for a place, let
// alone have one.
func TestAnUnfinishedHelloNeedsNoPlace(t *testing.T) {
	certificate := testCertificate(t)
	synctest.Test(t, func(t *testing.T) {
		hello := clientHello(t)
		turns := newTurns(processors)
		near, far := sockets(t)
		_, result := start(t, turns, &tls.Config{Certificates: []tls.Certificate{*certificate}}, near)
		for _, part := range [][]byte{hello[:1], hello[1:9], hello[9 : len(hello)-1]} {
			if _, err := far.Write(part); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		if got := turns.Diagnostics().KeyExchanges; got.Running != 0 || got.Strangers != (QueueDiagnostics{}) {
			t.Fatalf("%+v", got)
		}
		if _, err := far.Write(hello[len(hello)-1:]); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if got := turns.Diagnostics().KeyExchanges.Strangers.Completed; got != 1 {
			t.Fatalf("a whole hello took %d places", got)
		}
		far.Close()
		if err := <-result; err == nil {
			t.Fatal("a client that left finished its handshake")
		}
		idle(t, turns)
	})
}

// A handshake that finds no place in time ends, at each step at which it needs one.
func TestAHandshakeEndsWithoutAPlace(t *testing.T) {
	certificate := testCertificate(t)
	for _, step := range []string{"hello", "finished"} {
		t.Run(step, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				turns := newTurns(processors)
				var taken []func()
				occupy := func() {
					for range turns.exchanges.places {
						taken = append(taken, enter(t, turns, Payer("customer")))
					}
				}
				near, far := sockets(t)
				config := &tls.Config{Certificates: []tls.Certificate{*certificate}}
				if step == "hello" {
					occupy()
				}
				started := time.Now()
				_, result := start(t, turns, config, near)
				finished := make(chan error, 1)
				go func() {
					client := tls.Client(far, &tls.Config{InsecureSkipVerify: true, VerifyConnection: func(tls.ConnectionState) error {
						if step == "finished" {
							occupy()
						}
						return nil
					}})
					_ = client.HandshakeContext(t.Context())
					_, err := client.Read(make([]byte, 1))
					finished <- err
				}()
				if err := <-result; !errors.Is(err, ErrBusy) || time.Since(started) != maxWait {
					t.Fatal(err, time.Since(started))
				}
				near.Close()
				if err := <-finished; err == nil {
					t.Fatal("the client has a connection")
				}
				if got := turns.Diagnostics().KeyExchanges.Strangers; got.Refused != 1 {
					t.Fatalf("%+v", got)
				}
				for _, free := range taken {
					free()
				}
				idle(t, turns)
			})
		})
	}
}

// The listener's own choice of a configuration comes first, and one that refuses a client needs no
// place.
func TestTheListenerChoosesBeforeAClientWaits(t *testing.T) {
	certificate := testCertificate(t)
	refused := errors.New("refused")
	for _, test := range []struct {
		name   string
		choose func(*tls.ClientHelloInfo) (*tls.Config, error)
		want   error
	}{
		{"another configuration", func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return &tls.Config{Certificates: []tls.Certificate{*certificate}}, nil
		}, nil},
		{"a refusal", func(*tls.ClientHelloInfo) (*tls.Config, error) { return nil, refused }, refused},
	} {
		t.Run(test.name, func(t *testing.T) {
			turns := newTurns(processors)
			near, far := sockets(t)
			_, result := start(t, turns, &tls.Config{GetConfigForClient: test.choose}, near)
			go func() {
				client := tls.Client(far, &tls.Config{InsecureSkipVerify: true})
				_ = client.HandshakeContext(t.Context())
				_, _ = io.Copy(io.Discard, client)
			}()
			if err := <-result; !errors.Is(err, test.want) {
				t.Fatal(err)
			}
			if got := turns.Diagnostics().KeyExchanges.Strangers.Completed; (got == 0) != (test.want != nil) {
				t.Fatalf("took %d places", got)
			}
			idle(t, turns)
		})
	}
}

// Shutdown and memory pressure close connections at any moment. None may free a place twice, or
// keep it.
func TestClosingAConnectionFreesItsPlaceOnce(t *testing.T) {
	certificate := testCertificate(t)
	config := &tls.Config{Certificates: []tls.Certificate{*certificate}}
	turns := newTurns(processors)
	for i := range 300 {
		near, far := sockets(t)
		server, result := start(t, turns, config, near)
		closed := make(chan struct{})
		go func() {
			client := tls.Client(far, &tls.Config{InsecureSkipVerify: true})
			_ = client.HandshakeContext(context.Background())
			_, _ = io.Copy(io.Discard, client)
			close(closed)
		}()
		time.Sleep(time.Duration(i) * 10 * time.Microsecond)
		_ = server.Close()
		<-result
		near.Close()
		<-closed
	}
	idle(t, turns)
}

// Nothing waits for a connection that has closed, neither for its turn to begin nor for a place.
func TestClosingAConnectionEndsItsWaits(t *testing.T) {
	certificate := testCertificate(t)
	for _, waits := range []string{"a turn", "a place"} {
		t.Run(waits, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				turns := newTurns(processors)
				var free []func()
				if waits == "a turn" {
					drain(turns, time.Hour)
				} else {
					for range turns.exchanges.places {
						free = append(free, enter(t, turns, Payer("customer")))
					}
				}
				near, far := sockets(t)
				gateway, result := start(t, turns, &tls.Config{Certificates: []tls.Certificate{*certificate}}, near)
				go tls.Client(far, &tls.Config{InsecureSkipVerify: true}).HandshakeContext(t.Context())
				synctest.Wait()
				if got := turns.Diagnostics(); got.Reading.Arrivals.Waiting+got.KeyExchanges.Strangers.Waiting != 1 {
					t.Fatalf("%+v", got)
				}
				started := time.Now()
				_ = gateway.NetConn().Close()
				if err := <-result; err == nil || time.Since(started) != 0 {
					t.Fatal(err, time.Since(started))
				}
				for _, leave := range free {
					leave()
				}
				idle(t, turns)
			})
		})
	}
}

// connect gives a client a connection with the gateway over a pipe. It speaks the first of the
// protocols that the client names, or HTTP/1.1.
func connect(t *testing.T, turns *Turns, certificate *tls.Certificate, protocols ...string) (gateway *Conn, client *tls.Conn) {
	t.Helper()
	near, far := sockets(t)
	gateway, result := start(t, turns, &tls.Config{Certificates: []tls.Certificate{*certificate}, NextProtos: protocols}, near)
	client = tls.Client(far, &tls.Config{InsecureSkipVerify: true, NextProtos: protocols})
	if err := errors.Join(client.HandshakeContext(t.Context()), <-result); err != nil {
		t.Fatal(err)
	}
	return gateway, client
}

func TestAConnectionReadsOnceItIsItsTurn(t *testing.T) {
	certificate := testCertificate(t)
	synctest.Test(t, func(t *testing.T) {
		turns := newTurns(processors)
		gateway, client := connect(t, turns, certificate)
		read := func() <-chan error {
			result := make(chan error, 1)
			go func() {
				data := make([]byte, 100)
				n, err := gateway.Read(data)
				if err == nil && string(data[:n]) != "message" {
					err = errors.New("read " + string(data[:n]))
				}
				result <- err
			}()
			return result
		}
		for range 3 {
			result := read()
			time.Sleep(time.Minute)
			drain(turns, 10*time.Millisecond)
			started := time.Now()
			if _, err := client.Write([]byte("message")); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if got := turns.Diagnostics().Reading.Strangers.Waiting; got != 1 {
				t.Fatalf("%d wait", got)
			}
			if err := <-result; err != nil || time.Since(started) < 10*time.Millisecond || time.Since(started) > 11*time.Millisecond {
				t.Fatal(err, time.Since(started))
			}
		}
		// Whoever closes the connection ends its wait.
		result := read()
		drain(turns, time.Hour)
		if _, err := client.Write([]byte("message")); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		_ = gateway.Close()
		if err := <-result; !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
		idle(t, turns)
	})
}

// An answer waits like everything else, but the gateway sends its first bytes at once, and small
// parts of it until they make a slice of work.
func TestAnAnswerIsSentOnceItIsItsTurn(t *testing.T) {
	certificate := testCertificate(t)
	synctest.Test(t, func(t *testing.T) {
		for _, payer := range []string{"", "customer"} {
			turns := newTurns(processors)
			gateway, client := connect(t, turns, certificate)
			go io.Copy(io.Discard, client)
			if payer != "" {
				gateway.Serves(payer)
			}
			write := func(size int) (time.Duration, error) {
				started := time.Now()
				_, err := gateway.Write(make([]byte, size))
				return time.Since(started), err
			}
			const whole = int(slice / writtenByteWork)
			time.Sleep(time.Second)
			drain(turns, 10*time.Millisecond)
			for range 4 {
				if waited, err := write(whole/4 - 1); err != nil || waited != 0 {
					t.Fatalf("a small part waited %v: %v", waited, err)
				}
			}
			if waited, err := write(whole); err != nil || waited < 10*time.Millisecond || waited > 11*time.Millisecond {
				t.Fatalf("a slice waited %v: %v", waited, err)
			}
			drain(turns, time.Hour)
			result := make(chan error, 1)
			go func() {
				_, err := write(whole)
				result <- err
			}()
			synctest.Wait()
			_ = gateway.NetConn().Close()
			if err := <-result; !errors.Is(err, net.ErrClosed) {
				t.Fatal(err)
			}
			_ = client.Close()
			idle(t, turns)
		}
	})
}

// Whatever strangers ask for, they get it only as fast as their part of the network allows. Customers
// never wait, whether their connection is known or their address.
func TestStrangersGetASmallPartOfTheNetwork(t *testing.T) {
	certificate := testCertificate(t)
	for _, test := range []struct {
		name string
		pays func(*Turns, *Conn)
		want time.Duration
	}{
		{name: "a stranger", pays: func(*Turns, *Conn) {}, want: 1500 * time.Millisecond},
		{name: "a connection that has paid", pays: func(_ *Turns, gateway *Conn) { gateway.Serves("customer") }},
		{name: "an address that has paid", pays: func(turns *Turns, gateway *Conn) { turns.paid(gateway.client, "customer") }},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				turns := newTurns(processors)
				gateway, _ := connect(t, turns, certificate)
				test.pays(turns, gateway)
				time.Sleep(time.Second)
				started := time.Now()
				for range 100 {
					if err := gateway.Answer(t.Context(), 100_000); err != nil {
						t.Fatal(err)
					}
				}
				if took := time.Since(started); took > test.want || took < test.want-100_000*byteTime {
					t.Fatalf("10 MB took %v instead of %v", took, test.want)
				}
				idle(t, turns)
			})
		})
	}
}

// Each answer that waits holds memory. Once too many do, whoever has had the most gives up theirs.
func TestAnswersThatWaitHaveALimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns := newTurns(processors)
		drainNetwork(turns, time.Hour)
		ctx, stop := context.WithCancel(t.Context())
		var large, small [2]int // how many are refused, and how many wait
		carry := func(counts *[2]int, client Client, bytes int) {
			go func() {
				err := turns.carry(ctx, Caller{Client: client}, answer, bytes)
				turns.mu.Lock()
				defer turns.mu.Unlock()
				if errors.Is(err, ErrBusy) {
					counts[0]++
				} else {
					counts[1]++
				}
			}()
			synctest.Wait()
		}
		for i := range 10 * maxAnswers {
			carry(&large, stranger(i%8), 1e6)
		}
		for i := range 100 {
			carry(&small, stranger(1000+i), 1000)
		}
		stop()
		synctest.Wait()
		if large != [2]int{9*maxAnswers + 100, maxAnswers - 100} || small != [2]int{0, 100} {
			t.Fatalf("large answers: %d refused and %d waited; small ones: %d and %d", large[0], large[1], small[0], small[1])
		}
		idle(t, turns)
	})
}

func TestAHandshakeWaitsForTheNetworkWithoutAPlace(t *testing.T) {
	certificate := testCertificate(t)
	synctest.Test(t, func(t *testing.T) {
		turns := newTurns(processors)
		begin := func(missing time.Duration) (gateway *Conn, result <-chan error) {
			drainNetwork(turns, missing)
			near, far := sockets(t)
			gateway, result = start(t, turns, &tls.Config{Certificates: []tls.Certificate{*certificate}}, near)
			go tls.Client(far, &tls.Config{InsecureSkipVerify: true}).HandshakeContext(t.Context())
			synctest.Wait()
			if got := turns.Diagnostics(); got.Traffic.Greetings.Waiting != 1 || got.KeyExchanges.Running != 0 {
				t.Fatalf("%+v", got)
			}
			return gateway, result
		}
		started := time.Now()
		if _, result := begin(time.Second); <-result != nil || time.Since(started) < time.Second || time.Since(started) > 1100*time.Millisecond {
			t.Fatal(time.Since(started))
		}
		// Closing the socket ends the wait.
		gateway, result := begin(time.Hour)
		_ = gateway.NetConn().Close()
		if err := <-result; !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
		// A client whose handshake fails reads why, however long others wait for the network.
		near, far := sockets(t)
		_, result = start(t, turns, &tls.Config{Certificates: []tls.Certificate{*certificate}, MinVersion: tls.VersionTLS13}, near)
		started = time.Now()
		var alert *net.OpError
		if err := tls.Client(far, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12}).HandshakeContext(t.Context()); !errors.As(err, &alert) || alert.Err.Error() != "tls: protocol version not supported" || time.Since(started) > time.Millisecond {
			t.Fatal(err, time.Since(started))
		}
		if <-result == nil {
			t.Fatal("a client without TLS 1.3 got in")
		}
		idle(t, turns)
	})
}

func TestAHandshakeSaysWhyItEnded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		turns, gone := newTurns(processors), errors.New("gone")
		near, _ := sockets(t)
		ctx, end := context.WithCancelCause(t.Context())
		time.AfterFunc(time.Second, func() { end(gone) })
		if err := turns.Server(near, ForClients(&tls.Config{})).Start(ctx, stranger(1).address); err != gone {
			t.Fatal(err)
		}
		idle(t, turns)
	})
}

// worked is the time for reading that clients have got so far.
func worked(turns *Turns) time.Duration {
	reading := turns.Diagnostics().Reading
	return time.Duration(reading.Customers.WorkMicros+reading.Strangers.WorkMicros+reading.Arrivals.WorkMicros) * time.Microsecond
}

// What a client sends counts by the messages in it, however few bytes they have.
func TestWhatCountsForAConnection(t *testing.T) {
	certificate := testCertificate(t)
	synctest.Test(t, func(t *testing.T) {
		turns := newTurns(processors)
		near, far := sockets(t)
		gateway, result := start(t, turns, &tls.Config{Certificates: []tls.Certificate{*certificate}, NextProtos: []string{"h2"}}, near)
		held := &heldConn{Conn: far}
		client := tls.Client(held, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}, DynamicRecordSizingDisabled: true})
		if err := errors.Join(client.HandshakeContext(t.Context()), <-result); err != nil {
			t.Fatal(err)
		}
		go io.Copy(io.Discard, client)
		held.set(true)
		// The client sends its hello, which TLS receives in two parts while its buffer grows, and then a
		// change of ciphers and the end together. Only the hello counts with the new connections.
		const hello, end = 2*messageWork + recordWork, messageWork + 2*recordWork
		arrivals := time.Duration(turns.Diagnostics().Reading.Arrivals.WorkMicros) * time.Microsecond
		if all := worked(turns); arrivals != arrivalWork+hello || all != arrivals+end {
			t.Fatalf("a new connection counts %v, %v of it for its beginning", all, arrivals)
		}
		greeted := turns.Diagnostics().Traffic.Greetings
		frame := func(kind byte, payload int) []byte {
			return append([]byte{0, byte(payload >> 8), byte(payload), kind, 0, 0, 0, 0, 1}, make([]byte, payload)...)
		}
		preface := []byte(http2.ClientPreface)
		for _, test := range []struct {
			name    string
			records [][]byte
			before  func()
			want    time.Duration
		}{
			{name: "the preface", records: [][]byte{preface}, want: messageWork + recordWork},
			{name: "a frame", records: [][]byte{frame(0, 1000)}, want: 2*messageWork + recordWork},
			{name: "a frame after an hour", before: func() { time.Sleep(time.Hour) }, records: [][]byte{frame(0, 1000)}, want: 2*messageWork + recordWork},
			{name: "empty frames", records: [][]byte{bytes.Repeat(frame(0, 0), 1000)}, want: 1001*messageWork + recordWork},
			{name: "frames that ask for a reply", records: [][]byte{slices.Concat(frame(settingsFrame, 6), frame(pingFrame, 8), frame(windowUpdateFrame, 4))}, want: 4*messageWork + recordWork + 3*replyWork},
			{name: "a frame in records of one byte", records: slices.Collect(slices.Chunk(frame(3, 4), 1)), want: 2*messageWork + 13*recordWork},
			{name: "a request", records: [][]byte{append(frame(headersFrame, 5000), frame(continuationFrame, 1000)...)}, want: 3*messageWork + recordWork + requestWork + 6000*headerByteWork},
			{name: "a frame after an answer", before: func() { _, _ = gateway.Write(make([]byte, 1<<20)) }, records: [][]byte{frame(0, 0)}, want: 2*messageWork + recordWork + 1<<20*writtenByteWork},
			{name: "a frame after an answer in small parts", before: func() {
				for range 1000 {
					_, _ = gateway.Write(make([]byte, 100))
				}
			}, records: [][]byte{frame(0, 0)}, want: 2*messageWork + recordWork + 100_000*writtenByteWork},
		} {
			before := worked(turns)
			if test.before != nil {
				test.before()
			}
			size := 0
			for _, record := range test.records {
				_, _ = client.Write(record)
				size += len(record)
			}
			held.send()
			if _, err := io.ReadFull(gateway, make([]byte, size)); err != nil {
				t.Fatal(err)
			}
			// What a connection has not paid yet counts with what comes next. A large record may come
			// in two parts here too.
			_ = gateway.pay()
			if got := worked(turns) - before; got < test.want.Truncate(time.Microsecond) || got > test.want+messageWork {
				t.Errorf("%s counts %v instead of %v", test.name, got, test.want)
			}
		}
		if got := turns.Diagnostics().Traffic.Greetings; got != greeted {
			t.Errorf("what follows the handshake counts with it: %+v", got)
		}
	})
}

// TLS deals with all records that it has in one go, so it gets each only once there is time for it.
func TestRecordsAreReadOneAfterTheOther(t *testing.T) {
	certificate := testCertificate(t)
	synctest.Test(t, func(t *testing.T) {
		turns := newTurns(processors)
		near, far := sockets(t)
		gateway, result := start(t, turns, &tls.Config{Certificates: []tls.Certificate{*certificate}}, near)
		held := &heldConn{Conn: far}
		client := tls.Client(held, &tls.Config{InsecureSkipVerify: true})
		if err := errors.Join(client.HandshakeContext(t.Context()), <-result); err != nil {
			t.Fatal(err)
		}
		go io.Copy(io.Discard, client)
		held.set(true)
		sent := make([]byte, 1000)
		for i := range sent {
			sent[i] = byte(i * i)
			_, _ = client.Write(sent[i : i+1])
		}
		drain(turns, 0)
		started := time.Now()
		received := make(chan []byte, len(sent))
		go func() {
			for data := make([]byte, 100); ; data = make([]byte, 100) {
				n, err := gateway.Read(data)
				if err != nil {
					close(received)
					return
				}
				received <- data[:n]
			}
		}()
		go held.send()
		var got []byte
		for len(got) < len(sent) {
			time.Sleep(time.Millisecond)
			synctest.Wait()
			for len(received) > 0 {
				got = append(got, <-received...)
			}
			if paid := int(time.Since(started) / recordWork); len(got) > paid+1 || len(got) < min(len(sent), paid*9/10) {
				t.Fatalf("read %d records in %v", len(got), time.Since(started))
			}
		}
		if !bytes.Equal(got, sent) {
			t.Fatal("the records arrived in another order")
		}
		_ = client.Close()
		_ = near.Close()
		for range received {
		}
	})
}

// heldConn holds what TLS writes after the handshake until a test sends it all at once.
type heldConn struct {
	net.Conn
	mu   sync.Mutex
	data []byte
	hold bool
}

func (c *heldConn) set(hold bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hold = hold
}

func (c *heldConn) Write(data []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.hold {
		return c.Conn.Write(data)
	}
	c.data = append(c.data, data...)
	return len(data), nil
}

func (c *heldConn) send() {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, _ = c.Conn.Write(c.data)
	c.data = nil
}

// A client may split its messages at any byte.
func TestMessagesAreFoundHoweverTheyAreSplit(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	for range 200 {
		var sent []byte
		for range prefaceBytes {
			sent = append(sent, byte(random.IntN(256)))
		}
		var want []byte
		for range random.IntN(50) {
			payload := random.IntN(3) * random.IntN(1<<random.IntN(17))
			kind := byte(random.IntN(256))
			sent = append(sent, byte(payload>>16), byte(payload>>8), byte(payload), kind, 0, 0, 0, 0, 1)
			for range payload {
				sent = append(sent, byte(random.IntN(256)))
			}
			want = append(want, kind)
		}
		frames := messages{header: make([]byte, 0, 9), length: frameLength, left: prefaceBytes}
		var found []byte
		for len(sent) > 0 {
			size := min(len(sent), 1+random.IntN(1<<random.IntN(17)))
			for header, rest := frames.next(sent[:size]); header != nil; header, rest = frames.next(rest) {
				found = append(found, header[3])
			}
			sent = sent[size:]
		}
		if !bytes.Equal(found, want) {
			t.Fatalf("found %d of %d messages", len(found), len(want))
		}
	}
}

// servedConn is what the gateway's listener gives to net/http.
type servedConn struct{ *Conn }

func (c servedConn) HandshakeContext(ctx context.Context) error {
	return c.Start(ctx, stranger(1).address)
}

type servedConns chan net.Conn

func (c servedConns) Accept() (net.Conn, error) {
	if conn, open := <-c; open {
		return conn, nil
	}
	return nil, net.ErrClosed
}
func (c servedConns) Close() error   { close(c); return nil }
func (c servedConns) Addr() net.Addr { return &net.TCPAddr{} }

// However many requests clients send in the same moment, and however they send them, the gateway
// begins each once there is time for it, and keeps none waiting that it has read, beyond one for
// each connection.
func TestRequestsBeginOneAfterTheOther(t *testing.T) {
	certificate := testCertificate(t)
	var http2Requests, http1Requests bytes.Buffer
	const each = 200
	framer := http2.NewFramer(&http2Requests, nil)
	http2Requests.WriteString(http2.ClientPreface)
	_ = framer.WriteSettings()
	for i := range each {
		var fields bytes.Buffer
		encoder := hpack.NewEncoder(&fields)
		for _, field := range [][2]string{{":method", "GET"}, {":scheme", "https"}, {":path", "/"}, {":authority", "gateway"}} {
			_ = encoder.WriteField(hpack.HeaderField{Name: field[0], Value: field[1], Sensitive: true})
		}
		_ = framer.WriteHeaders(http2.HeadersFrameParam{StreamID: uint32(2*i + 1), BlockFragment: fields.Bytes(), EndStream: true, EndHeaders: true})
		http1Requests.WriteString("GET / HTTP/1.1\r\nHost: gateway\r\n\r\n")
	}
	for protocol, requests := range map[string][]byte{"h2": http2Requests.Bytes(), "http/1.1": http1Requests.Bytes()} {
		t.Run(protocol, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				turns := newTurns(processors)
				var begun, answered atomic.Int64
				protocols := new(http.Protocols)
				protocols.SetHTTP1(true)
				protocols.SetHTTP2(true)
				server := &http.Server{
					Protocols: protocols, HTTP2: &http.HTTP2Config{MaxConcurrentStreams: 250},
					ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
						return context.WithValue(ctx, servedConn{}, conn)
					},
					Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						begun.Add(1)
						if err := r.Context().Value(servedConn{}).(servedConn).Begin(); err != nil {
							panic(http.ErrAbortHandler)
						}
						answered.Add(1)
					}),
				}
				listener := make(servedConns)
				go server.Serve(listener)
				const clients = 5
				var connections []*tls.Conn
				for range clients {
					near, far := sockets(t)
					conn := servedConn{turns.Server(near, ForClients(&tls.Config{Certificates: []tls.Certificate{*certificate}, NextProtos: []string{protocol}}))}
					listener <- conn
					client := tls.Client(far, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{protocol}})
					if err := client.HandshakeContext(t.Context()); err != nil {
						t.Fatal(err)
					}
					go io.Copy(io.Discard, client)
					connections = append(connections, client)
				}
				time.Sleep(time.Second)
				drain(turns, time.Millisecond)
				started := time.Now()
				for _, client := range connections {
					go client.Write(requests)
				}
				synctest.Wait()
				if begun.Load() != 0 {
					t.Fatalf("%d requests began before there was time for any", begun.Load())
				}
				for answered.Load() < clients*each {
					time.Sleep(time.Millisecond)
					synctest.Wait()
					// One processor reads, from the moment at which there is time again.
					if most := int64((time.Since(started)-time.Millisecond)/requestWork) + 1; answered.Load() > most {
						t.Fatalf("answered %d requests in %v", answered.Load(), time.Since(started))
					}
					if waiting := begun.Load() - answered.Load(); waiting > clients {
						t.Fatalf("%d requests wait in memory", waiting)
					}
					if time.Since(started) > time.Second {
						t.Fatalf("answered %d requests in a second", answered.Load())
					}
				}
				_ = server.Close()
				synctest.Wait()
				idle(t, turns)
			})
		})
	}
}

// timedConn is the gateway's end of a connection that notes when each write after the handshake leaves.
type timedConn struct {
	net.Conn
	gateway *Conn
	mu      sync.Mutex
	left    []time.Time
}

func (c *timedConn) Write(data []byte) (int, error) {
	if c.gateway.greeted.Load() {
		c.mu.Lock()
		c.left = append(c.left, time.Now())
		c.mu.Unlock()
	}
	return c.Conn.Write(data)
}

// The proof of a connection fits into the packets that TCP sends before it hears from the client, if
// nothing leaves before it. Whoever asks for no proof waits for nothing.
func TestTheFirstAnswerLeavesInOnePiece(t *testing.T) {
	certificate := testCertificate(t)
	hybrid, alone := []tls.CurveID{tls.SecP384r1MLKEM1024}, []tls.CurveID{tls.MLKEM1024}
	body := make([]byte, 200_000)
	_, _ = cryptorand.Read(body)
	after := func(wait time.Duration, size int) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			time.Sleep(wait)
			_, _ = w.Write(body[:size])
		}
	}
	events := func(w http.ResponseWriter) {
		for i := range 5 {
			_, _ = w.Write(body[100*i : 100*(i+1)])
			_ = http.NewResponseController(w).Flush()
			time.Sleep(20 * time.Millisecond)
		}
	}
	const ms = time.Millisecond
	for _, test := range []struct {
		name           string
		client, server []tls.CurveID
		protocol       string
		answer         func(http.ResponseWriter)
		size           int
		// left is when something leaves, and whole whether that is one write.
		left  []time.Duration
		whole bool
	}{
		{name: "a proof", client: hybrid, answer: after(8*ms, 12_000), size: 12_000, left: []time.Duration{8 * ms}, whole: true},
		{name: "a proof with ML-KEM-1024 alone", client: alone, server: alone, answer: after(8*ms, 12_000), size: 12_000, left: []time.Duration{8 * ms}, whole: true},
		{name: "a short answer", client: hybrid, answer: after(0, 10), size: 10, left: []time.Duration{0}, whole: true},
		{name: "an answer without content", client: hybrid, answer: func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) }, left: []time.Duration{0}, whole: true},
		{name: "a slow proof", client: hybrid, answer: after(time.Second, 12_000), size: 12_000, left: []time.Duration{answerTime, time.Second}},
		{name: "events", client: hybrid, answer: events, size: 500, left: []time.Duration{answerTime, 60 * ms, 80 * ms, 100 * ms}},
		{name: "an answer larger than a record", client: hybrid, answer: after(8*ms, len(body)), size: len(body), left: []time.Duration{8 * ms}},
		{name: "a client with a choice", answer: after(8*ms, 12_000), size: 12_000, left: []time.Duration{0, 8 * ms}},
		{name: "HTTP/1.1", client: hybrid, protocol: "http/1.1", answer: events, size: 500, left: []time.Duration{0, 20 * ms, 40 * ms, 60 * ms, 80 * ms, 100 * ms}},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				protocol := cmp.Or(test.protocol, "h2")
				protocols := new(http.Protocols)
				protocols.SetHTTP1(true)
				protocols.SetHTTP2(true)
				server := &http.Server{Protocols: protocols, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { test.answer(w) })}
				defer server.Close()
				listener := make(servedConns)
				go server.Serve(listener)
				near, far := sockets(t)
				timed := &timedConn{Conn: near}
				timed.gateway = newTurns(processors).Server(timed, ForClients(&tls.Config{
					Certificates: []tls.Certificate{*certificate}, NextProtos: []string{protocol}, CurvePreferences: test.server, DynamicRecordSizingDisabled: true,
				}))
				transport := &http.Transport{Protocols: protocols, DisableCompression: true, DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					listener <- servedConn{timed.gateway}
					client := tls.Client(far, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{protocol}, CurvePreferences: test.client})
					return client, client.HandshakeContext(ctx)
				}}
				defer transport.CloseIdleConnections()
				started := time.Now()
				response, err := (&http.Client{Transport: transport}).Get("https://gateway")
				if err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(response.Body)
				if err != nil || !bytes.Equal(got, body[:test.size]) {
					t.Fatalf("read %d of %d bytes: %v", len(got), test.size, err)
				}
				synctest.Wait()
				timed.mu.Lock()
				var left []time.Duration
				for _, at := range timed.left {
					left = append(left, at.Sub(started).Round(ms))
				}
				timed.mu.Unlock()
				if count := len(left); test.whole && count != 1 {
					t.Errorf("the answer left in %d writes", count)
				}
				if left = slices.Compact(left); !slices.Equal(left, test.left) {
					t.Errorf("something left after %v instead of %v", left, test.left)
				}
			})
		})
	}
}
