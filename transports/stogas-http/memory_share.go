package stogashttp

import (
	"slices"
	"sync"
	"sync/atomic"
	"time"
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
// that, an organization may hold no more than its max-min fair part of those
// three quarters, as Kubernetes API Priority and Fairness shares seats between
// flows, so the last quarter stays for the organizations that arrive. The share
// counts a request from its first byte and refuses only what a request needs
// before its provider call: its body, what the body decompresses and decodes
// to, and its preparation. It never ends a request whose provider call started.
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

// fitsPart reports whether an organization may hold bytes more than it does. Its exports give way to
// its requests.
func (a *requestMemoryAdmission) fitsPart(o *memoryOwner, bytes int64) bool {
	if o == nil || a.reserved.Load()+bytes <= a.sharedBytes() {
		return true
	}
	s := &a.share
	now := time.Now()
	s.mu.Lock()
	over := o.held.Load() + bytes - a.shareLevel(now)
	s.mu.Unlock()
	if over <= 0 || a.endExports(o.id, over) {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refused++
	s.lastRefusedAt = now
	return false
}

// replaceExports makes room for bytes of an export. An export gets only what nobody else needs: while
// the guest holds more than the shared part, a new one takes the place of older ones.
func (a *requestMemoryAdmission) replaceExports(bytes int64) bool {
	over := min(bytes, a.reserved.Load()+bytes-a.sharedBytes())
	return over <= 0 || a.endExports("", over)
}

func (a *requestMemoryAdmission) endExports(org string, bytes int64) bool {
	return a.reclaimExports != nil && a.reclaimExports(org, bytes) >= bytes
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
	var total int64
	for _, o := range s.owners {
		if bytes := o.held.Load(); bytes > 0 {
			held = append(held, bytes)
			total += bytes
		}
	}
	// What no organization holds, such as the state of idle connections, comes
	// off the shared part first and leaves at least a quarter of the budget.
	shared := a.sharedBytes()
	capacity := max(a.budgetBytes()-shared, shared-max(0, a.reserved.Load()-total))
	s.level = max(memoryShareFloor, fairLevel(held, capacity))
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
