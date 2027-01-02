package webhookclient_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient/webhooktest"
)

// receiver serves over TLS with every protocol that Go speaks, and returns a client that trusts it.
func receiver(t *testing.T, gateway webhookclient.Gateway, handler http.HandlerFunc) (*httptest.Server, *webhookclient.Client) {
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client := webhookclient.New(webhookclient.Options{Gateway: gateway, UserAgent: "gateway/1", Roots: roots})
	t.Cleanup(client.Close)
	return server, client
}

func call(ctx context.Context, client *webhookclient.Client, organization, url string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader("question"))
	if err != nil {
		return nil, err
	}
	response, err := client.Do(organization, request)
	if err == nil {
		_, _ = io.Copy(io.Discard, response.Body)
		response.Body.Close()
	}
	return response, err
}

// A receiver that offers HTTP/2 gets HTTP/1.1, whose connection carries one call at a time. The calls of
// an organization share its connections, and never those of another.
func TestEachOrganizationHasItsOwnConnections(t *testing.T) {
	type connection struct{}
	var mu sync.Mutex
	used := map[string]map[net.Conn]bool{}
	var dialed atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 1 || r.UserAgent() != "gateway/1" {
			t.Errorf("%s from %q", r.Proto, r.UserAgent())
		}
		mu.Lock()
		defer mu.Unlock()
		organization := r.URL.Query().Get("organization")
		if used[organization] == nil {
			used[organization] = map[net.Conn]bool{}
		}
		used[organization][r.Context().Value(connection{}).(net.Conn)] = true
	}))
	server.EnableHTTP2 = true
	server.Config.ConnContext = func(ctx context.Context, conn net.Conn) context.Context {
		dialed.Add(1)
		return context.WithValue(ctx, connection{}, conn)
	}
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client := webhookclient.New(webhookclient.Options{Gateway: webhooktest.Gateway{}, UserAgent: "gateway/1", Roots: roots})
	defer client.Close()
	for i := range 12 {
		organization := fmt.Sprint(i % 3)
		if _, err := call(t.Context(), client, organization, server.URL+"/?organization="+organization); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	all := map[net.Conn]bool{}
	for organization, connections := range used {
		if len(connections) != 1 {
			t.Errorf("organization %s used %d connections one after the other", organization, len(connections))
		}
		for conn := range connections {
			all[conn] = true
		}
	}
	if len(all) != 3 || dialed.Load() != 3 {
		t.Errorf("%d connections of %d dialed", len(all), dialed.Load())
	}
}

// Plain HTTP and redirects would send what a receiver gets to somebody else.
func TestACallReachesTheReceiverAlone(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	server, client := receiver(t, webhooktest.Gateway{}, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	})
	if response, err := call(t.Context(), client, "organization", server.URL); err != nil || response.StatusCode != http.StatusTemporaryRedirect {
		t.Fatalf("a redirect ended with %v, %v", response, err)
	}
	if _, err := call(t.Context(), client, "organization", other.URL); !errors.Is(err, webhookclient.ErrAddress) {
		t.Fatalf("plain HTTP ended with %v", err)
	}
	if elsewhere.Load() != 0 {
		t.Fatal("a call reached another receiver")
	}
}

// unsent counts the bytes that a client gives back.
type unsent struct {
	webhooktest.Gateway
	bytes atomic.Int64
}

func (g *unsent) Unsent(organization string, bytes int64) {
	if organization == "organization" {
		g.bytes.Add(bytes)
	}
}

// The network's time for what does not leave comes back, once for each call. An answer ends the upload, also one that
// comes before the receiver has read all of it.
func TestACallGivesBackWhatDoesNotLeave(t *testing.T) {
	const size = 16 << 20
	release := make(chan struct{})
	gateway := &unsent{}
	server, client := receiver(t, gateway, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/early":
			_, _ = io.CopyN(io.Discard, r.Body, size/16)
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			_ = http.NewResponseController(w).Flush()
			<-release // the connection stays open
		case "/silent":
			_, _ = io.CopyN(io.Discard, r.Body, size/16)
			<-release
		default:
			_, _ = io.Copy(io.Discard, r.Body)
		}
	})
	defer close(release)
	for _, test := range []struct {
		name, url string
		status    int
		// low and high bound the part of the body that comes back, in sixteenths. Buffers on the way hold some.
		low, high int64
	}{
		{"all of it read", server.URL, http.StatusOK, 0, 0},
		{"an early answer", server.URL + "/early", http.StatusRequestEntityTooLarge, 4, 15},
		{"no answer", server.URL + "/silent", 0, 4, 15},
		{"no connection", "https://127.0.0.1:1", 0, 16, 16},
		{"an address that is refused", "http://receiver.example", 0, 16, 16},
	} {
		t.Run(test.name, func(t *testing.T) {
			gateway.bytes.Store(0)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			request, err := http.NewRequestWithContext(ctx, http.MethodPost, test.url, bytes.NewReader(make([]byte, size)))
			if err != nil {
				t.Fatal(err)
			}
			response, err := client.Do("organization", request)
			status := 0
			if err == nil {
				status = response.StatusCode
				if early := gateway.bytes.Load(); early != 0 {
					t.Errorf("%d bytes came back before the answer was read", early)
				}
				response.Body.Close()
				response.Body.Close()
			}
			if status != test.status || (err != nil) != (test.status == 0) {
				t.Fatalf("status %d, %v", status, err)
			}
			if got := gateway.bytes.Load(); got < test.low*size/16 || got > test.high*size/16 {
				t.Errorf("%d of %d bytes came back", got, size)
			}
		})
	}
}

// A receiver may close a connection in the moment in which a call begins on it, as many do after a few seconds
// without one. The call then goes out again, whatever the size of its body. What left of both counts as sent, so
// nothing comes back.
func TestACallSurvivesAConnectionThatClosed(t *testing.T) {
	for name, size := range map[string]int{"a few bytes": 7, "a megabyte": 1 << 20} {
		t.Run(name, func(t *testing.T) {
			gateway := &unsent{}
			var got atomic.Int64
			server, client := receiver(t, gateway, func(_ http.ResponseWriter, r *http.Request) {
				n, _ := io.Copy(io.Discard, r.Body)
				got.Add(n)
			})
			for range 50 {
				request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL, bytes.NewReader(make([]byte, size)))
				if err != nil {
					t.Fatal(err)
				}
				request.Header.Set("Idempotency-Key", "id")
				got.Store(0)
				response, err := client.Do("organization", request)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = io.Copy(io.Discard, response.Body)
				response.Body.Close()
				if got.Load() != int64(size) {
					t.Fatalf("the receiver got %d bytes of %d", got.Load(), size)
				}
				server.CloseClientConnections()
			}
			if got := gateway.bytes.Load(); got > 0 {
				t.Errorf("%d bytes came back", got)
			}
		})
	}
}

// A receiver that answers and ends the connection before it has read everything gets a call at most twice.
func TestACallIsRepeatedOnce(t *testing.T) {
	var calls atomic.Int32
	server, client := receiver(t, webhooktest.Gateway{}, func(_ http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/abort" {
			_, _ = io.Copy(io.Discard, r.Body)
			return
		}
		calls.Add(1)
		panic(http.ErrAbortHandler)
	})
	for range 20 {
		// Several connections that are free, so that a call that goes on with the next one would go on for long.
		var busy sync.WaitGroup
		for range 8 {
			busy.Go(func() { _, _ = call(t.Context(), client, "organization", server.URL) })
		}
		busy.Wait()
		calls.Store(0)
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/abort", bytes.NewReader(make([]byte, 1<<20)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Do("organization", request); err == nil || calls.Load() < 1 || calls.Load() > 2 {
			t.Fatalf("%d calls ended with %v", calls.Load(), err)
		}
	}
}

// The work of a handshake is done in the organization's place, which others have while the gateway
// waits for the receiver.
func TestHandshakesTakePlaces(t *testing.T) {
	gateway := &watched{}
	server, client := receiver(t, gateway, func(http.ResponseWriter, *http.Request) {})
	gateway.server = server.Listener.Addr().String()
	if _, err := call(t.Context(), client, "organization", server.URL); err != nil {
		t.Fatal(err)
	}
	if gateway.worked != 1 || gateway.waited < 1 || gateway.read != 0 {
		t.Fatalf("%d handshakes in a place, %d waits outside it, %d reads in it", gateway.worked, gateway.waited, gateway.read)
	}
	gateway.refuse = fmt.Errorf("%w: busy", webhookclient.ErrCapacity)
	if _, err := call(t.Context(), client, "another", server.URL); !errors.Is(err, webhookclient.ErrCapacity) {
		t.Fatalf("a handshake without a place ended with %v", err)
	}
	if gateway.open.Load() != 1 {
		t.Fatalf("%d connections are open", gateway.open.Load())
	}
}

// watched counts what a handshake does in its place.
type watched struct {
	webhooktest.Gateway
	server               string
	refuse               error
	worked, waited, read int
	inside               bool
	open                 atomic.Int32
}

func (g *watched) Dial(ctx context.Context, organization, address string) (net.Conn, error) {
	conn, err := g.Gateway.Dial(ctx, organization, address)
	if err == nil {
		g.open.Add(1)
		conn = watchedConn{conn, g}
	}
	return conn, err
}

func (g *watched) Work(_ context.Context, _ string, _ int, do func(webhookclient.Place) error) error {
	if g.refuse != nil {
		return g.refuse
	}
	g.worked++
	g.inside = true
	defer func() { g.inside = false }()
	return do(g)
}

func (g *watched) Pause() error { return nil }
func (g *watched) Outside(wait func() error) error {
	g.waited++
	g.inside = false
	defer func() { g.inside = true }()
	return wait()
}

type watchedConn struct {
	net.Conn
	gateway *watched
}

func (c watchedConn) Read(data []byte) (int, error) {
	if c.gateway.inside {
		c.gateway.read++
	}
	return c.Conn.Read(data)
}

func (c watchedConn) Close() error {
	c.gateway.open.Add(-1)
	return c.Conn.Close()
}

// A receiver chooses how much the gateway has to verify, so that has a bound. Certificates of a usual size
// pass.
func TestHandshakesAreBounded(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := func() []byte {
		template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "receiver", Organization: []string{strings.Repeat("x", 2<<10)}},
			NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"receiver.example"}, IsCA: true, BasicConstraintsValid: true}
		der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	for name, tc := range map[string]struct {
		chain int
		want  string
	}{
		"a usual chain": {4, ""},
		"a long chain":  {40, "too long"},
	} {
		t.Run(name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			leaf := certificate()
			chain := [][]byte{leaf}
			for len(chain) < tc.chain {
				chain = append(chain, certificate())
			}
			go http.Serve(tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: key}}}),
				http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			root, err := x509.ParseCertificate(leaf)
			if err != nil {
				t.Fatal(err)
			}
			roots := x509.NewCertPool()
			roots.AddCert(root)
			client := webhookclient.New(webhookclient.Options{Roots: roots, Gateway: webhooktest.Gateway{
				Connect: func(ctx context.Context, _ string) (net.Conn, error) {
					return new(net.Dialer).DialContext(ctx, "tcp", listener.Addr().String())
				},
			}})
			defer client.Close()
			_, err = call(t.Context(), client, "organization", "https://receiver.example/")
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("the handshake ended with %v", err)
			}
		})
	}
}

// A receiver that answers no connection has at most 64 attempts of an organization at once. The calls
// that wait for one of those begin nothing after they have ended, and the calls to another receiver and
// of another organization wait for none of them.
func TestConnectionsBeginAFewAtATime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		began, connecting, most := map[string]int{}, 0, 0
		counts := func() (int, int, int) {
			mu.Lock()
			defer mu.Unlock()
			return began["silent.example:80"], connecting, most
		}
		client := webhookclient.New(webhookclient.Options{Local: true, Gateway: webhooktest.Gateway{
			Connect: func(ctx context.Context, address string) (net.Conn, error) {
				mu.Lock()
				began[address]++
				connecting++
				most = max(most, connecting)
				mu.Unlock()
				defer func() {
					mu.Lock()
					defer mu.Unlock()
					connecting--
				}()
				if address == "answers.example:80" {
					return nil, io.ErrUnexpectedEOF
				}
				<-ctx.Done()
				return nil, ctx.Err()
			},
		}})
		defer client.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		var calls sync.WaitGroup
		for range 200 {
			calls.Go(func() {
				if _, err := call(ctx, client, "organization", "http://silent.example/"); err == nil {
					t.Error("a call without a connection was answered")
				}
			})
		}
		synctest.Wait()
		if began, _, most := counts(); began != 64 || most != 64 {
			t.Fatalf("%d connections begin at once", most)
		}
		started := time.Now()
		for _, other := range []struct{ organization, url string }{{"organization", "http://answers.example/"}, {"another", "http://answers.example/"}} {
			if _, err := call(t.Context(), client, other.organization, other.url); !errors.Is(err, io.ErrUnexpectedEOF) || time.Since(started) != 0 {
				t.Fatalf("a call elsewhere ended with %v after %v", err, time.Since(started))
			}
		}
		calls.Wait()
		// The attempts that began last their own ten seconds, and the calls that waited are over.
		time.Sleep(time.Minute)
		if began, connecting, _ := counts(); began != 64 || connecting != 0 {
			t.Fatalf("%d connections began for calls that had ended, %d still begin", began-64, connecting)
		}
	})
}

// A receiver that answers gets as many connections as calls run at once.
func TestCallsRunAtOnce(t *testing.T) {
	const calls = 200
	var running sync.WaitGroup
	running.Add(calls)
	server, client := receiver(t, webhooktest.Gateway{}, func(http.ResponseWriter, *http.Request) {
		running.Done()
		running.Wait()
	})
	var done sync.WaitGroup
	for range calls {
		done.Go(func() {
			if _, err := call(t.Context(), client, "organization", server.URL); err != nil {
				t.Error(err)
			}
		})
	}
	done.Wait()
}
