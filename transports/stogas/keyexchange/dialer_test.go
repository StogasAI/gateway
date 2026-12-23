package keyexchange

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// groupHost is a server that takes only the given groups. Go selects X25519MLKEM768 whenever a
// client offers it, as AWS does.
type groupHost struct {
	*httptest.Server
	config *tls.Config
	// alone answers a client that offers only the strongest hybrid, and offers counts all clients.
	alone  atomic.Pointer[func() error]
	asked  atomic.Int64
	offers atomic.Int64
}

func newGroupHost(t *testing.T, groups ...tls.CurveID) *groupHost {
	t.Helper()
	h := &groupHost{Server: httptest.NewUnstartedServer(http.NotFoundHandler())}
	h.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: groups, GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		h.offers.Add(1)
		if slices.Equal(hello.SupportedCurves, Strongest) {
			h.asked.Add(1)
			if alone := h.alone.Load(); alone != nil {
				return nil, (*alone)()
			}
		}
		return nil, nil
	}}
	h.StartTLS()
	t.Cleanup(h.Close)
	h.config = h.Client().Transport.(*http.Transport).TLSClientConfig
	return h
}

func (h *groupHost) address() string { return h.Listener.Addr().String() }

// group is the key exchange of a new connection, which must work.
func group(t *testing.T, dialer *Dialer, address string) tls.CurveID {
	t.Helper()
	conn, err := dialer.Dial(address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	return conn.(*tls.Conn).ConnectionState().CurveID
}

func eventually(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !done(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("never: " + what)
		}
	}
}

func dialTCP(address string) (net.Conn, error) { return net.Dial("tcp", address) }

func TestDialerMovesToTheStrongestHybridThatAHostTakes(t *testing.T) {
	host := newGroupHost(t, tls.X25519MLKEM768, tls.SecP384r1MLKEM1024)
	dialer := NewDialer(dialTCP, RequirePostQuantum(host.config), 10*time.Second)
	if first := group(t, dialer, host.address()); first != tls.X25519MLKEM768 {
		t.Fatalf("the first connection uses %v, so this host shows nothing", first)
	}
	eventually(t, "a connection with the strongest hybrid", func() bool {
		return group(t, dialer, host.address()) == tls.SecP384r1MLKEM1024
	})
	before := host.offers.Load()
	for range 5 {
		if later := group(t, dialer, host.address()); later != tls.SecP384r1MLKEM1024 {
			t.Fatalf("a later connection uses %v", later)
		}
	}
	if offers := host.offers.Load() - before; offers != 5 {
		t.Fatalf("5 connections took %d handshakes", offers)
	}
}

// A host without the strongest hybrid keeps what it has, and is asked again after an hour.
func TestDialerAsksAHostOnceAnHour(t *testing.T) {
	host := newGroupHost(t, tls.X25519MLKEM768)
	dialer := NewDialer(dialTCP, RequirePostQuantum(host.config), 10*time.Second)
	for asked := int64(1); asked <= 2; asked++ {
		var calls sync.WaitGroup
		for range 8 {
			calls.Go(func() {
				if used := group(t, dialer, host.address()); used != tls.X25519MLKEM768 {
					t.Errorf("a connection uses %v", used)
				}
			})
		}
		calls.Wait()
		eventually(t, "the question", func() bool { return host.asked.Load() == asked })
		if offers := host.offers.Load(); offers != 9*asked {
			t.Fatalf("%d connections and %d questions took %d handshakes", 8*asked, asked, offers)
		}
		known, _ := dialer.hosts.Load(host.address())
		if next := time.Until(time.Unix(0, known.(*groupState).askAt.Load())); next < 59*time.Minute || next > time.Hour {
			t.Fatalf("the next question comes in %v", next)
		}
		known.(*groupState).askAt.Store(time.Now().UnixNano())
	}
}

// Some hosts never answer an offer of the strongest hybrid alone.
func TestNoConnectionWaitsForAHostsAnswer(t *testing.T) {
	host := newGroupHost(t, tls.X25519MLKEM768)
	released := make(chan struct{})
	silent := func() error { <-released; return io.EOF }
	host.alone.Store(&silent)
	defer close(released)
	dialer := NewDialer(dialTCP, RequirePostQuantum(host.config), 10*time.Second)
	started := time.Now()
	for range 3 {
		group(t, dialer, host.address())
		eventually(t, "the question", func() bool { return host.asked.Load() == 1 })
	}
	if took := time.Since(started); took > 5*time.Second {
		t.Fatalf("connections took %v beside a question without an answer", took)
	}
}

func TestDialerSurvivesAHostThatStopsTakingTheStrongestHybrid(t *testing.T) {
	host := newGroupHost(t, tls.X25519MLKEM768, tls.SecP384r1MLKEM1024)
	var dials atomic.Int64
	dialer := NewDialer(func(address string) (net.Conn, error) {
		dials.Add(1)
		return dialTCP(address)
	}, RequirePostQuantum(host.config), 10*time.Second)
	learned := func() bool { return group(t, dialer, host.address()) == tls.SecP384r1MLKEM1024 }
	eventually(t, "a connection with the strongest hybrid", learned)

	refuse := func() error { return errors.New("no longer") }
	host.alone.Store(&refuse)
	before := dials.Load()
	for range 3 {
		if used := group(t, dialer, host.address()); used != tls.X25519MLKEM768 {
			t.Fatalf("a connection uses %v", used)
		}
	}
	if tried := dials.Load() - before; tried != 4 {
		t.Fatalf("3 connections took %d attempts", tried)
	}
	host.alone.Store(nil)
	known, _ := dialer.hosts.Load(host.address())
	known.(*groupState).askAt.Store(0)
	eventually(t, "the strongest hybrid again", learned)

	// Another offer would not reach a host that is gone either.
	host.Close()
	before = dials.Load()
	if _, err := dialer.Dial(host.address()); err == nil || dials.Load()-before != 1 {
		t.Fatalf("%d attempts for a host that is gone: %v", dials.Load()-before, err)
	}
}

// Every connection obeys the configuration: its certificates, its names and its groups.
func TestDialerKeepsTheConfigurationsRules(t *testing.T) {
	host := newGroupHost(t, tls.CurveP384)
	if _, err := NewDialer(dialTCP, RequirePostQuantum(host.config), 10*time.Second).Dial(host.address()); err == nil {
		t.Fatal("a host without a hybrid was accepted")
	}
	if used := group(t, NewDialer(dialTCP, RequireHybridOrP384(host.config), 10*time.Second), host.address()); used != tls.CurveP384 {
		t.Fatalf("a host with P-384 alone uses %v", used)
	}
	for name, config := range map[string]*tls.Config{"an unknown certificate": nil, "another name": {RootCAs: host.config.RootCAs, ServerName: "other.example"}} {
		if _, err := NewDialer(dialTCP, RequireHybridOrP384(config), 10*time.Second).Dial(host.address()); err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
	// A host that takes the connection and never answers the handshake.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if _, err := NewDialer(dialTCP, RequirePostQuantum(nil), 50*time.Millisecond).Dial(listener.Addr().String()); err == nil {
		t.Fatal("a handshake without an answer ended well")
	}
}
