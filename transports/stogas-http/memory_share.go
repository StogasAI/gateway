package stogashttp

import (
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
)

// memoryShare keeps one organization from holding the request memory that the
// others need. Memory admission refuses any request that does not fit the
// guest's budget, whoever sends it, and a request holds its memory for as long
// as its stream runs. An organization's rate bounds how many requests it starts
// each second, not how many run at once, so one organization with long streams
// could otherwise fill the budget and refuse every other organization until its
// streams end.
//
// While the guest holds at most three quarters of its budget, the share refuses
// nothing, so an organization alone keeps three quarters of the guest. Beyond
// that, an organization adds nothing while it holds more than its max-min fair
// part of a quarter of the budget, as Kubernetes API Priority and Fairness
// shares seats between flows. If the parts added up to three quarters, the
// largest organizations would keep the guest beyond them for as long as their
// streams run, and every organization above its part would be refused meanwhile.
// The share counts a request from its first byte and refuses only what a request
// needs before its provider call: its body, what the body decompresses and
// decodes to, and its preparation. It never ends a request whose provider call
// started.
type memoryShare struct {
	mu     sync.Mutex
	owners map[string]*memoryOwner
	// level is the most that an organization may hold while the guest holds
	// more than the shared part, as computed at levelAt. held is the scratch of
	// its computation.
	level   int64
	levelAt time.Time
	held    []int64
	refused uint64
	// lastRefusedAt is the latest refusal. Refusals that keep coming mean one
	// organization holds more than its part for longer than its streams last.
	lastRefusedAt time.Time
}

const (
	// memoryShareLevelEvery is how long a computed level holds. An organization
	// at the default local rate of 480 requests a second starts 24 MiB of minimum
	// requests in that time.
	memoryShareLevelEvery = 100 * time.Millisecond
	// memoryShareFloor is what an organization may always hold while the guest
	// has room, however many others hold memory. It prepares an agent's request
	// of 600 KB. With a higher one, organizations with several agents fill the
	// guest and leave those with one agent as little room as any other.
	memoryShareFloor = int64(8 << 20)
)

// memoryOwner is an organization whose requests hold request memory.
type memoryOwner struct {
	id   string
	held atomic.Int64
	// leases counts the leases that count for the owner, under memoryShare.mu.
	leases int
	// parts are what the saved policies of its requests keep in memory, by the part that they point to.
	partsMu sync.Mutex
	parts   map[any]*heldPart
}

// heldPart is a part of an organization's policies that some of its requests hold.
type heldPart struct {
	cost     int64
	requests int
}

// holdPolicies charges the lease's organization for what the policies of its request keep in memory, until the
// request ends. All requests of an organization share one dictionary, so each part costs once, however many of
// them hold it. The cache can let go of a part that they still need, so its own budget does not cover them.
func (l *requestMemoryLease) holdPolicies(parts []billing.PolicyPart) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released.Load() {
		return errRequestMemoryCapacity
	}
	// A request asks again after each step that can load more of its policies.
	o := l.owner
	if o == nil || len(parts) == len(l.parts) && (len(parts) == 0 || &parts[0] == &l.parts[0]) {
		return nil
	}
	o.partsMu.Lock()
	if missing := o.missing(parts); missing > 0 {
		if err := l.admit(missing, l.holding.prepared); err != nil {
			o.partsMu.Unlock()
			return err
		}
	}
	for _, part := range parts {
		held := o.parts[part.Of]
		if held == nil {
			if o.parts == nil {
				o.parts = make(map[any]*heldPart)
			}
			held = &heldPart{}
			o.parts[part.Of] = held
		}
		held.cost = max(held.cost, heldByteCost*part.Bytes)
		held.requests++
	}
	o.partsMu.Unlock()
	l.dropPolicies()
	l.parts = parts
	return nil
}

// missing is what parts cost beyond those that the organization's requests hold. Callers hold o.partsMu.
func (o *memoryOwner) missing(parts []billing.PolicyPart) (cost int64) {
	for _, part := range parts {
		needs := heldByteCost * part.Bytes
		if held := o.parts[part.Of]; held != nil {
			needs = max(0, needs-held.cost)
		}
		cost += needs
	}
	return cost
}

// dropPolicies gives back the parts that no other request of the organization holds. Callers hold l.mu.
func (l *requestMemoryLease) dropPolicies() {
	if len(l.parts) == 0 {
		return
	}
	o, freed := l.owner, int64(0)
	o.partsMu.Lock()
	for _, part := range l.parts {
		held := o.parts[part.Of]
		if held.requests--; held.requests == 0 {
			freed += held.cost
			delete(o.parts, part.Of)
		}
	}
	o.partsMu.Unlock()
	l.parts = nil
	l.give(l.class, freed)
}

func (o *memoryOwner) add(bytes int64) {
	if o != nil {
		o.held.Add(bytes)
	}
}

// sharedBytes is the part of the budget that organizations hold before the
// share refuses any of them.
func (a *requestMemoryAdmission) sharedBytes() int64 { return a.budgetBytes() / 4 * 3 }

// admitOrganization counts a request's lease for its organization from now on,
// until the lease holds nothing more, and reports whether the organization may
// hold it. A lease that counts for the organization already is not checked
// again, and a request without an organization, such as Control's own checks, is
// never refused or counted.
func (a *requestMemoryAdmission) admitOrganization(org string, lease *requestMemoryLease) bool {
	if a == nil || org == "" || lease == nil || lease.admission != a || lease.countsFor(org) {
		return true
	}
	return a.fitsPart(a.count(org, lease), 0)
}

// newLeaseFor returns a lease that counts for an organization until it is released, for what is no
// request's own.
func (a *requestMemoryAdmission) newLeaseFor(org string, class memoryReservationClass) *requestMemoryLease {
	lease := a.newLease(class)
	if lease != nil && org != "" {
		a.count(org, lease)
	}
	return lease
}

func (a *requestMemoryAdmission) count(org string, lease *requestMemoryLease) *memoryOwner {
	s := &a.share
	s.mu.Lock()
	o := s.owners[org]
	if o == nil {
		if s.owners == nil {
			s.owners = make(map[string]*memoryOwner)
		}
		o = &memoryOwner{id: org}
		s.owners[org] = o
	}
	o.leases++
	s.mu.Unlock()
	lease.attach(o)
	return o
}

// fitsPart reports whether an organization may hold bytes more than it does.
func (a *requestMemoryAdmission) fitsPart(o *memoryOwner, bytes int64) bool {
	if o == nil || a.reserved.Load()+bytes <= a.sharedBytes() {
		return true
	}
	s := &a.share
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if o.held.Load()+bytes <= a.shareLevel(now) {
		return true
	}
	s.refused++
	s.lastRefusedAt = now
	return false
}

// detach ends one lease's count for o, and forgets o once no lease counts for
// it.
func (a *requestMemoryAdmission) detach(o *memoryOwner) {
	s := &a.share
	s.mu.Lock()
	defer s.mu.Unlock()
	if o.leases--; o.leases == 0 {
		delete(s.owners, o.id)
	}
}

// shareLevel is the most that an organization may hold while the guest holds
// more than the shared part. Callers hold share.mu.
func (a *requestMemoryAdmission) shareLevel(now time.Time) int64 {
	s := &a.share
	if now.Sub(s.levelAt) < memoryShareLevelEvery {
		return s.level
	}
	held := s.held[:0]
	for _, o := range s.owners {
		if bytes := o.held.Load(); bytes > 0 {
			held = append(held, bytes)
		}
	}
	s.level = max(memoryShareFloor, fairLevel(held, a.budgetBytes()-a.sharedBytes()))
	s.levelAt, s.held = now, held
	return s.level
}

// fairLevel is the max-min fair level of the holdings over capacity: the most
// that each may hold while those that hold less keep all they hold. Where all of
// them fit, it is what the largest may grow to.
func fairLevel(held []int64, capacity int64) int64 {
	slices.Sort(held)
	for index, bytes := range held {
		if part := capacity / int64(len(held)-index); bytes >= part || index == len(held)-1 {
			return part
		}
		capacity -= bytes
	}
	return capacity
}

type memoryShareDiagnostics struct {
	// Organizations is how many organizations hold request memory, and
	// TopOrganization the one that holds the most.
	Organizations        int    `json:"organizations"`
	TopOrganization      string `json:"topOrganization,omitempty"`
	TopOrganizationBytes int64  `json:"topOrganizationBytes,omitempty"`
	// LevelBytes is the most that an organization may hold, while the guest
	// holds more than the shared part.
	LevelBytes    int64      `json:"levelBytes,omitempty"`
	Refused       uint64     `json:"refused"`
	LastRefusedAt *time.Time `json:"lastRefusedAt,omitempty"`
}

func (a *requestMemoryAdmission) shareDiagnostics() memoryShareDiagnostics {
	s := &a.share
	s.mu.Lock()
	defer s.mu.Unlock()
	out := memoryShareDiagnostics{Organizations: len(s.owners), Refused: s.refused}
	for id, o := range s.owners {
		if bytes := o.held.Load(); bytes > out.TopOrganizationBytes || bytes == out.TopOrganizationBytes && id < out.TopOrganization {
			out.TopOrganization, out.TopOrganizationBytes = id, bytes
		}
	}
	if a.reserved.Load() > a.sharedBytes() {
		out.LevelBytes = a.shareLevel(time.Now())
	}
	if !s.lastRefusedAt.IsZero() {
		refused := s.lastRefusedAt.UTC()
		out.LastRefusedAt = &refused
	}
	return out
}
