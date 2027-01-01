package stogashttp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/maximhq/bifrost/core/network"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/ingress"
	"github.com/maximhq/bifrost/transports/stogas/processing/webhook/webhookclient"
	"github.com/maximhq/bifrost/transports/stogas/recent"
)

const (
	// receiverConnections is how many connections to services of customers a gateway has, with those that
	// the network still remembers. The networks that many gateways share remember a few hundred thousand
	// for all of them together.
	receiverConnections = 16 << 10
	// receiverAddressConnections is how many of them go to one address. A router that gives gateways one
	// public address has 64,000 ports for all connections to the same place, and it may be a provider.
	receiverAddressConnections = 8 << 10
	// receiverLookups is how many names a gateway looks up within lookupRemembered. A public resolver
	// answers a caller only so often, and every request to a provider needs it.
	receiverLookups = 4 << 10

	// Routers and firewalls remember a connection for 10 seconds after a reset, for two minutes while
	// nothing answers, and the packets of a lookup for 30 seconds.
	resetRemembered      = 10 * time.Second
	unansweredRemembered = 2 * time.Minute
	lookupRemembered     = 30 * time.Second

	// receiverNames is how many names are remembered at least, each for nameTime. A service that moves
	// gets its calls at the new address after that, and one that closes each connection takes a lookup
	// only that often. A failed lookup answers for as long.
	receiverNames = 4 << 10
	nameTime      = 5 * time.Second
	// receiverAttempt is the least time that one of several addresses has to answer, as in Go's dialer.
	receiverAttempt = 2 * time.Second

	// receiverBuffer bounds what the system keeps of what a service sends before the gateway takes it.
	receiverBuffer = 16 << 10
	// A connection measured 40 KiB with its buffers and goroutines.
	receiverConnectionBytes = heldByteCost * 40 << 10
)

// receivers is what the calls to services of customers take of the gateway. The policies of one request
// can name hundreds of services, and whoever names one decides what it does. So each connection, lookup,
// byte and handshake counts for the organization whose policy names the service.
type receivers struct {
	memory *requestMemoryAdmission
	share  *cpuShare
	turns  *ingress.Turns
	// local permits services on this computer.
	local    bool
	resolver network.IPLookuper

	mu          sync.Mutex
	connections *places
	addresses   map[netip.AddrPort]*places
	lookups     *places
	names       *recent.Map[nameKey, *receiverName]
}

func newReceivers(memory *requestMemoryAdmission, share *cpuShare, turns *ingress.Turns, local bool) *receivers {
	return &receivers{memory: memory, share: share, turns: turns, local: local, resolver: net.DefaultResolver,
		connections: newPlaces(receiverConnections), addresses: make(map[netip.AddrPort]*places),
		lookups: newPlaces(receiverLookups), names: recent.NewMap[nameKey, *receiverName](receiverNames)}
}

func (r *receivers) questions() receiverCalls {
	return receiverCalls{r, ingress.Question, requestLifetimeMemory}
}

func (r *receivers) exports() receiverCalls {
	return receiverCalls{r, ingress.Export, exportMemory}
}

// receiverCalls are the calls for one purpose. Its refusals say how the client of a request that needs
// the call comes back.
type receiverCalls struct {
	*receivers
	step  ingress.Step
	class memoryReservationClass
}

func (c receiverCalls) Send(ctx context.Context, organization string, bytes int64, refusable bool) error {
	err := c.turns.Send(ctx, organization, c.step, bytes, refusable)
	if errors.Is(err, ingress.ErrBusy) {
		return noRoom(billingFailure{billing.RateLimited(shareMaxWait)})
	}
	return err
}

func (c receiverCalls) Work(ctx context.Context, organization string, bytes int, do func(webhookclient.Place) error) error {
	err := c.share.run(ctx, organization, bytes, func(ticket *shareTicket) error { return do(receiverPlace{ticket}) })
	if refusal := (billingFailure{}); errors.As(err, &refusal) {
		return noRoom(err)
	}
	return err
}

type receiverPlace struct{ *shareTicket }

func (p receiverPlace) Pause() error                    { return p.pause() }
func (p receiverPlace) Outside(wait func() error) error { return p.outside(wait) }

// Dial connects to a service at one of its addresses, all of which are public. Each address is the one
// that was checked, so no later answer to the same lookup can lead elsewhere.
func (c receiverCalls) Dial(ctx context.Context, organization, address string) (net.Conn, error) {
	host, service, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(service, 10, 16)
	if err != nil {
		return nil, err
	}
	addresses, err := c.lookup(ctx, organization, host)
	if err != nil {
		return nil, err
	}
	lease := c.memory.newLeaseFor(organization, c.class)
	if err := lease.charge(receiverConnectionBytes); err != nil {
		lease.release()
		return nil, noRoom(err)
	}
	for index, ip := range addresses {
		attempt, cancel := context.WithTimeout(ctx, receiverTime(ctx, len(addresses)-index))
		conn, free, refused := c.connect(attempt, organization, netip.AddrPortFrom(ip, uint16(port)))
		cancel()
		if err = refused; err == nil {
			return c.turns.Receiver(conn, organization, sync.OnceFunc(func() {
				lease.release()
				time.AfterFunc(resetRemembered, free)
			})), nil
		}
	}
	lease.release()
	return nil, err
}

// receiverTime is the time for the next of some addresses, an equal part of what is left.
func receiverTime(ctx context.Context, addresses int) time.Duration {
	end, _ := ctx.Deadline()
	return max(receiverAttempt, time.Until(end)/time.Duration(addresses))
}

// connect opens a connection to an address, and returns with it the function that frees its place.
func (r *receivers) connect(ctx context.Context, organization string, address netip.AddrPort) (net.Conn, func(), error) {
	free := r.place(organization, address)
	if free == nil {
		return nil, nil, noRoom(billingFailure{billing.RateLimited(resetRemembered)})
	}
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", address.String())
	if err != nil {
		remembered := resetRemembered
		if ctx.Err() != nil {
			remembered = unansweredRemembered
		}
		time.AfterFunc(remembered, free)
		return nil, nil, err
	}
	// The gateway ends a connection only once it needs nothing more of it. A reset then takes the
	// places of the connection for ten seconds, and a normal end for two minutes.
	socket := conn.(*net.TCPConn)
	_ = socket.SetLinger(0)
	_ = socket.SetReadBuffer(receiverBuffer)
	return conn, free, nil
}

// place takes the place of a connection, or returns nil when the organization has its part.
func (r *receivers) place(organization string, address netip.AddrPort) (free func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	at := r.addresses[address]
	if at == nil {
		at = newPlaces(receiverAddressConnections)
	}
	if !at.fits(organization) || !r.connections.fits(organization) {
		r.connections.refuse()
		return nil
	}
	r.addresses[address] = at
	at.add(organization, 1)
	r.connections.add(organization, 1)
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.connections.add(organization, -1)
		if at.add(organization, -1); at.taken == 0 {
			delete(r.addresses, address)
		}
	}
}

// nameKey names a lookup of an organization. How long one took would tell another whether somebody has
// just looked up the same name.
type nameKey struct{ organization, host string }

// receiverName is what a name led to. The addresses are complete once done is closed.
type receiverName struct {
	at        time.Time
	done      chan struct{}
	addresses []netip.Addr
	err       error
}

// lookup returns the addresses of a service. Calls that need the same name at once share one lookup.
func (r *receivers) lookup(ctx context.Context, organization, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return r.permitted(host, ip.AsSlice())
	}
	now, key := time.Now(), nameKey{organization, host}
	r.mu.Lock()
	name := r.names.Get(key)
	if name == nil || now.Sub(name.at) >= nameTime {
		if !r.lookups.fits(organization) {
			r.lookups.refuse()
			r.mu.Unlock()
			return nil, noRoom(billingFailure{billing.RateLimited(lookupRemembered)})
		}
		name = &receiverName{at: now, done: make(chan struct{})}
		r.names.Put(key, name)
		r.lookups.add(organization, 1)
		time.AfterFunc(lookupRemembered, func() {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.lookups.add(organization, -1)
		})
		go func() {
			defer close(name.done)
			name.addresses, name.err = r.resolve(host)
		}()
	}
	r.mu.Unlock()
	select {
	case <-name.done:
		return name.addresses, name.err
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
}

// resolve asks for the addresses of a name.
func (r *receivers) resolve(host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), nameTime)
	defer cancel()
	found, err := r.resolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(found) == 0 {
		return nil, fmt.Errorf("%s has no address", host)
	}
	return r.permitted(host, found...)
}

// permitted returns the addresses of a host that a policy names, or an error when one of them is not
// public.
func (r *receivers) permitted(host string, found ...net.IP) ([]netip.Addr, error) {
	addresses := make([]netip.Addr, len(found))
	for index, ip := range found {
		if !network.IsPublicIP(ip) && !(r.local && ip.IsLoopback()) {
			return nil, fmt.Errorf("%w: %s is at %s", webhookclient.ErrAddress, host, ip)
		}
		address, _ := netip.AddrFromSlice(ip)
		addresses[index] = address.Unmap()
	}
	return addresses, nil
}

// noRoom marks a refusal of the gateway's own, which says nothing about the service.
func noRoom(refusal error) error {
	return fmt.Errorf("%w: %w", webhookclient.ErrCapacity, refusal)
}

// places shares a number of something among organizations. Each may have as many as are still free, so
// one that is alone gets half of them, and another one always finds some.
type places struct {
	maximum, taken int
	organizations  map[string]int
	refused        uint64
	lastRefused    time.Time
}

func newPlaces(maximum int) *places {
	return &places{maximum: maximum, organizations: make(map[string]int)}
}

func (p *places) fits(organization string) bool {
	return p.organizations[organization] < p.maximum-p.taken
}

func (p *places) add(organization string, count int) {
	p.taken += count
	if p.organizations[organization] += count; p.organizations[organization] == 0 {
		delete(p.organizations, organization)
	}
}

func (p *places) refuse() {
	p.refused++
	p.lastRefused = time.Now()
}

type receiverDiagnostics struct {
	Connections placesDiagnostics `json:"connections"`
	Lookups     placesDiagnostics `json:"lookups"`
}

type placesDiagnostics struct {
	Maximum int `json:"maximum"`
	Taken   int `json:"taken"`
	// TopOrganization has the most of them.
	TopOrganization string `json:"topOrganization,omitempty"`
	TopTaken        int    `json:"topTaken,omitempty"`
	// Refused counts what an organization that had its part could not have.
	Refused       uint64     `json:"refused"`
	LastRefusedAt *time.Time `json:"lastRefusedAt,omitempty"`
}

func (r *receivers) diagnostics() receiverDiagnostics {
	if r == nil {
		return receiverDiagnostics{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return receiverDiagnostics{Connections: r.connections.diagnostics(), Lookups: r.lookups.diagnostics()}
}

func (p *places) diagnostics() placesDiagnostics {
	out := placesDiagnostics{Maximum: p.maximum, Taken: p.taken, Refused: p.refused}
	for organization, taken := range p.organizations {
		if taken > out.TopTaken || taken == out.TopTaken && organization < out.TopOrganization {
			out.TopOrganization, out.TopTaken = organization, taken
		}
	}
	if !p.lastRefused.IsZero() {
		refused := p.lastRefused.UTC()
		out.LastRefusedAt = &refused
	}
	return out
}
