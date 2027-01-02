package stogashttp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/ingress"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient"
)

// localReceivers are the receivers of a gateway that also calls services on this computer.
func localReceivers(memory *requestMemoryAdmission) *receivers {
	return newReceivers(memory, newCPUShare(), ingress.NewTurns(), true)
}

// names answers lookups from a list, and counts them.
type names struct {
	addresses map[string][]string
	asked     atomic.Int32
	wait      chan struct{} // or nil to answer at once
}

func (n *names) LookupIP(ctx context.Context, network, host string) (found []net.IP, err error) {
	if n.asked.Add(1); network != "ip4" {
		return nil, errors.New("guests have no IPv6")
	}
	if n.wait != nil {
		select {
		case <-n.wait:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	addresses, known := n.addresses[host]
	if !known {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	for _, address := range addresses {
		found = append(found, net.ParseIP(address))
	}
	return found, nil
}

// service listens on an address and keeps every connection open.
func service(t *testing.T, address string) string {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { conn.Close() })
		}
	}()
	return listener.Addr().String()
}

func dial(ctx context.Context, calls receiverCalls, organization, address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return calls.Dial(ctx, organization, address)
}

// A policy can name any host. The gateway connects to none that is not on the public internet, whatever
// form its address has and whether a name leads there alone or among others.
func TestReceiversArePublic(t *testing.T) {
	r := newReceivers(newRequestMemoryAdmission(), nil, ingress.NewTurns(), false)
	r.resolver = &names{addresses: map[string][]string{
		"private.example":  {"10.0.0.7"},
		"mixed.example":    {"8.8.8.8", "169.254.169.254"},
		"loopback.example": {"127.0.0.1"},
		"mapped.example":   {"::ffff:192.168.1.1"},
		"nothing.example":  {},
	}}
	for _, host := range []string{"private.example", "mixed.example", "loopback.example", "mapped.example",
		"127.0.0.1", "10.1.2.3", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "::", "fe80::1%eth0", "fd00::1", "::ffff:10.0.0.1", "64:ff9b::a00:1"} {
		if conn, err := dial(t.Context(), r.questions(), "organization", net.JoinHostPort(host, "443")); !errors.Is(err, webhookclient.ErrAddress) {
			t.Errorf("%s: %v, %v", host, conn, err)
		}
	}
	for _, host := range []string{"unknown.example", "nothing.example", "127.1", "0x7f000001"} {
		if _, err := dial(t.Context(), r.questions(), "organization", net.JoinHostPort(host, "443")); err == nil || errors.Is(err, webhookclient.ErrAddress) || errors.Is(err, webhookclient.ErrCapacity) {
			t.Errorf("%s: %v", host, err)
		}
	}
	if r.connections.taken != 0 || r.memory.reserved.Load() != 0 {
		t.Errorf("refused calls keep %d places and %d bytes", r.connections.taken, r.memory.reserved.Load())
	}
}

// A service with several addresses is reached at the next one when the first refuses or does not answer.
func TestReceiversAreReachedAtAnyAddress(t *testing.T) {
	_, port, _ := net.SplitHostPort(service(t, "127.0.0.2:0"))
	silent(t, "127.0.0.3:"+port)
	for name, addresses := range map[string][]string{
		"the first one":           {"127.0.0.2", "127.0.0.3"},
		"one that refuses before": {"127.0.0.6", "127.0.0.2"},
		"one that is silent":      {"127.0.0.3", "127.0.0.2"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := localReceivers(newRequestMemoryAdmission())
			r.resolver = &names{addresses: map[string][]string{"service.example": addresses}}
			ctx, cancel := context.WithTimeout(t.Context(), 2*receiverAttempt)
			defer cancel()
			conn, err := r.exports().Dial(ctx, "organization", "service.example:"+port)
			if err != nil {
				t.Fatal(err)
			}
			if got := conn.RemoteAddr().String(); got != "127.0.0.2:"+port {
				t.Fatalf("connected to %s", got)
			}
			conn.Close()
			if held := r.memory.reserved.Load(); held != 0 {
				t.Fatalf("a closed connection holds %d bytes", held)
			}
		})
	}
}

// silent listens on an address whose queue is full, so that a connection gets no answer.
func silent(t *testing.T, address string) {
	at := netip.MustParseAddrPort(address)
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(fd) })
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Port: int(at.Port()), Addr: at.Addr().As4()}); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Listen(fd, 0); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if conn, err := net.DialTimeout("tcp", address, 200*time.Millisecond); err == nil {
			t.Cleanup(func() { conn.Close() })
		}
	}
}

// One lookup answers every call that needs the name within a few seconds, a failed one too. No
// organization sees from it what another one looks up.
func TestNamesAreRemembered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := localReceivers(newRequestMemoryAdmission())
		resolver := &names{addresses: map[string][]string{"service.example": {"127.0.0.1"}}, wait: make(chan struct{})}
		r.resolver = resolver
		look := func(organization, host string) error {
			_, err := r.questions().lookup(t.Context(), organization, host)
			return err
		}
		var calls sync.WaitGroup
		for range 50 {
			calls.Go(func() {
				if err := look("first", "service.example"); err != nil {
					t.Error(err)
				}
			})
		}
		synctest.Wait()
		// A call that ends leaves the lookup to the others.
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := r.questions().lookup(ctx, "first", "service.example"); !errors.Is(err, context.Canceled) {
			t.Fatalf("a call that ended got %v", err)
		}
		close(resolver.wait)
		calls.Wait()
		for _, step := range []struct {
			organization, host string
			after              time.Duration
			asked              int32
		}{
			{"first", "service.example", 0, 1},
			{"second", "service.example", 0, 2},
			{"first", "service.example", nameTime - time.Millisecond, 2},
			{"first", "service.example", time.Millisecond, 3},
			{"first", "unknown.example", 0, 4},
			{"first", "unknown.example", time.Second, 4},
			{"first", "unknown.example", nameTime, 5},
		} {
			time.Sleep(step.after)
			err := look(step.organization, step.host)
			if (err != nil) != (step.host == "unknown.example") || resolver.asked.Load() != step.asked {
				t.Fatalf("%+v: %v after %d lookups", step, err, resolver.asked.Load())
			}
		}
	})
}

// The network remembers lookups and connections for a while, so what one organization makes of them
// leaves room for the others, and comes back once the network has forgotten it.
func TestReceiversShareTheNetwork(t *testing.T) {
	address, other := service(t, "127.0.0.1:0"), service(t, "127.0.0.1:0")
	synctest.Test(t, func(t *testing.T) {
		r := localReceivers(newRequestMemoryAdmission())
		r.connections, r.lookups = newPlaces(16), newPlaces(8)
		r.addresses[netip.MustParseAddrPort(address)] = newPlaces(8)
		open := func(organization, address string) []net.Conn { return openAll(t, r.exports(), organization, address) }
		// Each may have as many as are free: of eight to one address the first gets four and the next
		// two, and of the sixteen for all addresses the first then has half.
		first := open("first", address)
		second := open("second", address)
		elsewhere := open("first", other)
		if len(first) != 4 || len(second) != 2 || len(elsewhere) != 3 {
			t.Fatalf("%d, %d and %d connections", len(first), len(second), len(elsewhere))
		}
		if d := r.diagnostics().Connections; d.Taken != 9 || d.TopOrganization != "first" || d.TopTaken != 7 || d.Refused != 3 || d.LastRefusedAt == nil {
			t.Fatalf("diagnostics %+v", d)
		}
		for _, conn := range append(first, elsewhere...) {
			conn.Close()
			conn.Close() // ends once
		}
		synctest.Wait()
		if d := r.diagnostics().Connections; d.Taken != 9 {
			t.Fatalf("%d places right after the end of the connections", d.Taken)
		}
		time.Sleep(resetRemembered)
		synctest.Wait()
		if d := r.diagnostics().Connections; d.Taken != 2 || d.TopOrganization != "second" {
			t.Fatalf("diagnostics once the network has forgotten them: %+v", d)
		}
		for _, conn := range second {
			conn.Close()
		}
		time.Sleep(resetRemembered)
		synctest.Wait()
		if r.connections.taken != 0 || len(r.connections.organizations) != 0 || len(r.addresses) != 0 || r.memory.reserved.Load() != 0 {
			t.Fatalf("closed connections keep %d places and %d bytes", r.connections.taken, r.memory.reserved.Load())
		}

		resolver := &names{addresses: map[string][]string{}}
		r.resolver = resolver
		look := func(organization string) int { return lookAll(t, r.exports(), organization) }
		if first, second := look("first"), look("second"); first != 4 || second != 2 {
			t.Fatalf("%d and %d lookups", first, second)
		}
		// What is remembered needs no lookup.
		if _, err := r.exports().lookup(t.Context(), "first", "0.example"); errors.Is(err, webhookclient.ErrCapacity) {
			t.Fatal(err)
		}
		time.Sleep(lookupRemembered)
		synctest.Wait()
		if r.lookups.taken != 0 || look("second") != 4 {
			t.Fatalf("%d lookups after the network has forgotten them", r.lookups.taken)
		}
	})
}

// openAll opens connections for an organization until it has its part.
func openAll(t *testing.T, calls receiverCalls, organization, address string) (conns []net.Conn) {
	t.Helper()
	for {
		conn, err := dial(t.Context(), calls, organization, address)
		if errors.Is(err, webhookclient.ErrCapacity) && localErrorResponse(err).status == http.StatusTooManyRequests {
			return conns
		}
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, conn)
	}
}

// lookAll looks names up for an organization until it has its part, and returns how many.
func lookAll(t *testing.T, calls receiverCalls, organization string) (names int) {
	t.Helper()
	for {
		_, err := calls.lookup(t.Context(), organization, fmt.Sprint(names, ".example"))
		if errors.Is(err, webhookclient.ErrCapacity) {
			return names
		}
		names++
	}
}

// However many organizations have services that are down, three quarters of the connections and lookups stay for
// requests and for exports that arrive. And what those leave, an export to a new service gets.
func TestServicesThatAreDownLeaveMostOfTheNetwork(t *testing.T) {
	address, other := service(t, "127.0.0.1:0"), service(t, "127.0.0.1:0")
	synctest.Test(t, func(t *testing.T) {
		r := localReceivers(newRequestMemoryAdmission())
		r.resolver = &names{addresses: map[string][]string{}}
		end := func(conns []net.Conn) {
			for _, conn := range conns {
				conn.Close()
			}
			time.Sleep(lookupRemembered)
			synctest.Wait()
			if r.connections.taken != 0 || r.connections.trials != 0 || r.lookups.taken != 0 || r.lookups.trials != 0 {
				t.Fatalf("connections %+v and lookups %+v once all have ended", r.connections, r.lookups)
			}
		}
		for _, calls := range []receiverCalls{r.questions(), r.exports()} {
			for _, most := range [][2]int{{16, 64}, {64, 16}} { // connections in all and to one address
				r.connections, r.lookups = newPlaces(most[0]), newPlaces(16)
				r.addresses[netip.MustParseAddrPort(address)] = newPlaces(most[1])
				var conns []net.Conn
				var names int
				for down := range 20 {
					organization := fmt.Sprint("down", down)
					conns = append(conns, openAll(t, r.trials(), organization, address)...)
					names += lookAll(t, r.trials(), organization)
				}
				if len(conns) != 4 || names != 4 {
					t.Fatalf("services that are down took %d connections and %d lookups of 16", len(conns), names)
				}
				alive := openAll(t, calls, "alive", address)
				if names := lookAll(t, calls, "alive"); len(alive) != 6 || names != 6 {
					t.Fatalf("beside them another organization got %d connections and %d lookups of 12", len(alive), names)
				}
				end(append(conns, alive...))
			}
			// Connections that carry something can take all but the last.
			r.connections, r.lookups = newPlaces(16), newPlaces(16)
			var conns []net.Conn
			for _, organization := range []string{"first", "second", "third"} {
				conns = append(conns, openAll(t, calls, organization, other)...)
				lookAll(t, calls, organization)
			}
			last := openAll(t, r.trials(), "new", address)
			if names := lookAll(t, r.trials(), "new"); len(conns) != 14 || len(last) != 1 || names != 1 {
				t.Fatalf("beside %d connections a new service got %d and %d lookups", len(conns), len(last), names)
			}
			end(append(conns, last...))
		}
	})
}

// A connection that nothing answers stays in the network's memory much longer than one that ended.
func TestUnansweredConnectionsKeepTheirPlace(t *testing.T) {
	address := service(t, "127.0.0.4:0")
	_, port, _ := net.SplitHostPort(address)
	silent(t, "127.0.0.5:"+port)
	r := localReceivers(newRequestMemoryAdmission())
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if _, err := r.questions().Dial(ctx, "organization", "127.0.0.5:"+port); err == nil || errors.Is(err, webhookclient.ErrCapacity) {
		t.Fatalf("a connection without an answer ended with %v", err)
	}
	if r.diagnostics().Connections.Taken != 1 || r.memory.reserved.Load() != 0 {
		t.Fatalf("it keeps %d places and %d bytes", r.diagnostics().Connections.Taken, r.memory.reserved.Load())
	}
}

// Connections for questions cost memory of the organization that causes them. One that has its part of a
// busy guest comes back later, and a full guest refuses everybody.
func TestReceiversSpendTheMemoryOfTheirOrganization(t *testing.T) {
	address := service(t, "127.0.0.1:0")
	r := localReceivers(&requestMemoryAdmission{budget: 64 << 20})
	conn, err := dial(t.Context(), r.questions(), "organization", address)
	if err != nil {
		t.Fatal(err)
	}
	if d := r.memory.shareDiagnostics(); d.TopOrganization != "organization" || d.TopOrganizationBytes != receiverConnectionBytes {
		t.Fatalf("shares %+v", d)
	}
	conn.Close()
	if d := r.memory.shareDiagnostics(); d.Organizations != 0 || r.memory.reserved.Load() != 0 {
		t.Fatalf("a closed connection counts: %+v", d)
	}
	hold := func(organization string, bytes int64) *requestMemoryLease {
		lease := r.memory.newLeaseFor(organization, requestLifetimeMemory)
		if !lease.grow(int(bytes)) {
			t.Fatal("no memory")
		}
		return lease
	}
	most := hold("organization", 49<<20)
	if _, err := dial(t.Context(), r.questions(), "organization", address); !errors.Is(err, webhookclient.ErrCapacity) || localErrorResponse(err).status != http.StatusTooManyRequests {
		t.Fatalf("an organization with its part got %v", err)
	}
	if conn, err := dial(t.Context(), r.questions(), "other", address); err != nil {
		t.Fatalf("another organization got %v", err)
	} else {
		conn.Close()
	}
	rest := hold("", r.memory.startBudgetBytes()-most.weight)
	if _, err := dial(t.Context(), r.questions(), "other", address); !errors.Is(err, webhookclient.ErrCapacity) || localErrorResponse(err).status != http.StatusServiceUnavailable {
		t.Fatalf("a full guest answered %v", err)
	}
	if r.diagnostics().Connections.Taken != 2 {
		t.Fatalf("refused calls took places: %+v", r.diagnostics().Connections)
	}
	// A connection for exports costs as much, but nobody's part, and nothing refuses it.
	held := r.memory.reserved.Load()
	for _, organization := range []string{"organization", "other"} {
		conn, err := dial(t.Context(), r.exports(), organization, address)
		if err != nil {
			t.Fatalf("an export of %s got %v", organization, err)
		}
		if d := r.memory.shareDiagnostics(); r.memory.reserved.Load() != held+receiverConnectionBytes || d.Organizations != 1 || d.TopOrganizationBytes != most.weight {
			t.Fatalf("a connection for exports: %d bytes more, shares %+v", r.memory.reserved.Load()-held, d)
		}
		conn.Close()
	}
	if got := r.memory.reserved.Load(); got != held {
		t.Fatalf("closed connections for exports keep %d bytes", got-held)
	}
	most.release()
	rest.release()
}

// Work for a service waits for the organization's place, and the refusal of one that waits too long says
// when to come back.
func TestWorkForReceiversTakesTurns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := localReceivers(newRequestMemoryAdmission())
		r.share.places, r.share.beside = 1, 0
		busy := make(chan struct{})
		go func() {
			_ = r.exports().Work(t.Context(), "organization", 0, func(webhookclient.Place) error { <-busy; return nil })
		}()
		synctest.Wait()
		started, ran := time.Now(), false
		err := r.questions().Work(t.Context(), "organization", 0, func(webhookclient.Place) error { ran = true; return nil })
		if ran || time.Since(started) != shareMaxWait || !errors.Is(err, webhookclient.ErrCapacity) || localErrorResponse(err).status != http.StatusTooManyRequests {
			t.Fatalf("work without a place ended with %v after %v", err, time.Since(started))
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if err := r.questions().Work(ctx, "organization", 0, func(webhookclient.Place) error { return nil }); err == nil || errors.Is(err, webhookclient.ErrCapacity) {
			t.Fatalf("work whose call ended got %v", err)
		}
		// Nobody waits for an export, so its work waits for a place for as long as it may.
		later, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		started = time.Now()
		err = r.exports().Work(later, "organization", 0, func(webhookclient.Place) error { ran = true; return nil })
		if ran || time.Since(started) != time.Minute || !errors.Is(err, webhookclient.ErrCapacity) {
			t.Fatalf("the work of an export without a place ended with %v after %v", err, time.Since(started))
		}
		close(busy)
		// While it waits for something else, work leaves its place to others.
		if err := r.exports().Work(t.Context(), "organization", 0, func(place webhookclient.Place) error {
			return place.Outside(func() error {
				return r.questions().Work(t.Context(), "other", 0, func(webhookclient.Place) error { return errors.New("done") })
			})
		}); err == nil || err.Error() != "done" {
			t.Fatalf("the work of another organization ended with %v", err)
		}
		if d := r.share.diagnostics(); d.Working != 0 || d.Waiting != 0 {
			t.Fatalf("the share has %+v", d)
		}
	})
}

// A request whose questions find no room on the network learns when to come back. An organization that sends
// less goes first meanwhile, and everything that costs something already waits on.
func TestQuestionsWaitForTheNetwork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := localReceivers(newRequestMemoryAdmission())
		busy, stop := context.WithCancel(t.Context())
		waiting := make(chan error, 2)
		for _, calls := range []receiverCalls{r.questions(), r.exports()} {
			go func() { waiting <- calls.Send(busy, "organization", 1<<40, false) }()
		}
		synctest.Wait()
		started := time.Now()
		err := r.questions().Send(t.Context(), "organization", 1, true)
		refused := localErrorResponse(err)
		if time.Since(started) != shareMaxWait || !errors.Is(err, webhookclient.ErrCapacity) || refused.status != http.StatusTooManyRequests || refused.code() != "rate_limit_exceeded" || refused.retryAfter == "" || refused.final {
			t.Fatalf("a question without the network ended with %+v after %v", refused, time.Since(started))
		}
		if err := r.questions().Send(t.Context(), "other", 1, true); err != nil || time.Since(started) != shareMaxWait {
			t.Fatalf("the question of another organization: %v after %v", err, time.Since(started))
		}
		if d := r.turns.Diagnostics().Receivers; d.Questions.Refused != 1 || d.Exports.Refused != 0 || d.Questions.Waiting != 1 || d.Exports.Waiting != 1 {
			t.Fatalf("the network has %+v", d)
		}
		stop()
		for range 2 {
			if err := <-waiting; err != context.Canceled {
				t.Fatalf("a call that waited ended with %v", err)
			}
		}
	})
}

// What a service writes counts for its organization like what a client writes, and closing the
// connection ends every wait.
func TestReceiversConnectionsCarryData(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buffer := make([]byte, 64)
		n, _ := conn.Read(buffer)
		_, _ = conn.Write([]byte(strings.ToUpper(string(buffer[:n]))))
		_, _ = conn.Read(buffer) // until the gateway ends the connection
	}()
	r := localReceivers(newRequestMemoryAdmission())
	conn, err := dial(t.Context(), r.questions(), "organization", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("question")); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, len("question"))
	if _, err := io.ReadFull(conn, buffer); err != nil || string(buffer) != "QUESTION" {
		t.Fatalf("read %q, %v", buffer, err)
	}
	waiting := make(chan error)
	go func() { _, err := conn.Read(buffer); waiting <- err }()
	conn.Close()
	if err := <-waiting; err == nil {
		t.Fatal("a closed connection still reads")
	}
	if d := r.turns.Diagnostics().Receivers.Answers; d.Completed == 0 {
		t.Fatalf("the answer took no time of the network: %+v", d)
	}
}
