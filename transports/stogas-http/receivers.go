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
	// answers a caller only so often, Google's 1,500 times a second, and every request to a provider needs
	// it. All gateways of a network are one caller, so at this rate there is enough for five.
	receiverLookups = 8 << 10

	// Routers and firewalls remember a connection for 10 seconds after a reset, for two minutes while
	// nothing answers, and the packets of a lookup for 30 seconds.
	resetRemembered      = 10 * time.Second
	unansweredRemembered = 2 * time.Minute
	lookupRemembered     = 30 * time.Second

	// nameTime is how long a name is remembered. A service that moves gets its calls at the new address
	// after that, and one that closes each connection takes a lookup only that often. A failed lookup
	// answers for as long.
	nameTime = 5 * time.Second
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
		lookups: newPlaces(receiverLookups), names: recent.NewMap[nameKey, *receiverName](receiverLookups)}
}

func (r *receivers) questions() receiverCalls { return receiverCalls{r, ingress.Question} }

func (r *receivers) exports() receiverCalls { return receiverCalls{r, ingress.Export} }

// trials are exports to services that have not answered.
func (r *receivers) trials() receiverCalls { return receiverCalls{r, ingress.Trial} }

// receiverCalls are the calls for one purpose. Its refusals say how the client of a request that needs
// the call comes back.
type receiverCalls struct {
	*receivers
	step ingress.Step
}

// awaited is whether a request waits for the calls. Nobody waits for an export.
func (c receiverCalls) awaited() bool { return c.step == ingress.Question }

func (c receiverCalls) Send(ctx context.Context, organization string, bytes int64, refusable bool) error {
	err := c.turns.Send(ctx, organization, c.step, bytes, refusable)
	if errors.Is(err, ingress.ErrBusy) {
		return noRoom(billingFailure{billing.RateLimited(shareMaxWait)})
	}
	return err
}

func (c receiverCalls) Unsent(organization string, bytes int64) {
	c.turns.Unsent(organization, c.step, bytes)
}

// Work waits for its place as long as a request does, or for as long as it can when nobody waits for it.
func (c receiverCalls) Work(ctx context.Context, organization string, bytes int, do func(webhookclient.Place) error) error {
	limit, began := shareMaxWait, false
	if !c.awaited() {
		limit = 0
	}
	err := c.share.run(ctx, organization, bytes, limit, func(ticket *shareTicket) error {
		began = true
		return do(receiverPlace{ticket})
	})
	if refusal := (billingFailure{}); errors.As(err, &refusal) || err != nil && !began && !c.awaited() {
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
	lease, err := c.hold(organization)
	if err != nil {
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

// hold counts the memory of a connection. One that carries exports counts for no organization and is never refused,
// so that receivers which are down keep nothing from the organization's requests.
func (c receiverCalls) hold(organization string) (*requestMemoryLease, error) {
	if !c.awaited() {
		lease := c.memory.newLease(exportMemory)
		lease.count(receiverConnectionBytes)
		return lease, nil
	}
	lease := c.memory.newLeaseFor(organization, requestLifetimeMemory)
	err := lease.charge(receiverConnectionBytes)
	if err != nil {
		lease.release()
	}
	return lease, err
}

// receiverTime is the time for the next of some addresses, an equal part of what is left.
func receiverTime(ctx context.Context, addresses int) time.Duration {
	end, _ := ctx.Deadline()
	return max(receiverAttempt, time.Until(end)/time.Duration(addresses))
}

// connect opens a connection to an address, and returns with it the function that frees its place.
func (c receiverCalls) connect(ctx context.Context, organization string, address netip.AddrPort) (net.Conn, func(), error) {
	free := c.place(organization, address)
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
func (c receiverCalls) place(organization string, address netip.AddrPort) (free func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	at, trial := c.addresses[address], c.step == ingress.Trial
	if at == nil {
		at = newPlaces(receiverAddressConnections)
	}
	if !at.fits(organization, trial) || !c.connections.fits(organization, trial) {
		c.connections.refuse()
		return nil
	}
	c.addresses[address] = at
	at.add(organization, 1, trial)
	c.connections.add(organization, 1, trial)
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.connections.add(organization, -1, trial)
		if at.add(organization, -1, trial); at.taken == 0 {
			delete(c.addresses, address)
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
func (c receiverCalls) lookup(ctx context.Context, organization, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return c.permitted(host, ip.AsSlice())
	}
	now, key, trial := time.Now(), nameKey{organization, host}, c.step == ingress.Trial
	c.mu.Lock()
	name := c.names.Get(key)
	if name == nil || now.Sub(name.at) >= nameTime {
		if !c.lookups.fits(organization, trial) {
			c.lookups.refuse()
			c.mu.Unlock()
			return nil, noRoom(billingFailure{billing.RateLimited(lookupRemembered)})
		}
		name = &receiverName{at: now, done: make(chan struct{})}
		c.names.Put(key, name)
		c.lookups.add(organization, 1, trial)
		time.AfterFunc(lookupRemembered, func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.lookups.add(organization, -1, trial)
		})
		go func() {
			defer close(name.done)
			name.addresses, name.err = c.resolve(host)
		}()
	}
	c.mu.Unlock()
	select {
	case <-name.done:
		return name.addresses, name.err
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
}

// resolve asks for the addresses of a name. Guests have no IPv6, so asking for both kinds would only take twice the
// queries.
func (r *receivers) resolve(host string) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(context.Background(), nameTime)
	defer cancel()
	found, err := r.resolver.LookupIP(ctx, "ip4", host)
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
// one that is alone gets half of them, and another one always finds some. Trials take a quarter of them at most, so
// that services that are down leave the rest to requests and to exports that arrive.
type places struct {
	maximum, taken, trials int
	organizations          map[string]int
	refused                uint64
	lastRefused            time.Time
}

func newPlaces(maximum int) *places {
	return &places{maximum: maximum, organizations: make(map[string]int)}
}

func (p *places) fits(organization string, trial bool) bool {
	free := p.maximum - p.taken
	if trial {
		free = min(free, p.maximum/4-p.trials)
	}
	return p.organizations[organization] < free
}

func (p *places) add(organization string, count int, trial bool) {
	p.taken += count
	if trial {
		p.trials += count
	}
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
