package stogashttp

import (
	"math"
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
// that, an organization that holds more than its max-min fair part of those
// three quarters starts no request until it holds less, as Kubernetes API
// Priority and Fairness shares seats between flows. An organization that holds
// nothing is never refused by the share, so the last quarter stays for the
// organizations that arrive. The share never ends a running request.
type memoryShare struct {
	mu     sync.Mutex
	owners map[string]*memoryOwner
	// level is the most that an organization may hold and still start a
	// request, as computed at levelAt. held is the scratch of its computation.
	level   int64
	levelAt time.Time
	held    []int64
	refused uint64
	// lastRefusedAt is the latest refusal. Refusals that keep coming mean one
	// organization holds more than its part for longer than its streams last.
	lastRefusedAt time.Time
}

// memoryShareLevelEvery is how long a computed level holds. An organization at
// the default local rate of 480 requests a second starts 24 MiB of minimum
// requests in that time.
const memoryShareLevelEvery = 100 * time.Millisecond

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

// admitOrganization refuses a request of an organization that holds more than
// its part while the guest holds more than the shared part. Otherwise it counts
// lease, the request's own lease, for the organization until the lease holds
// nothing more. A request without an organization, such as Control's own
// checks, is never refused or counted.
func (a *requestMemoryAdmission) admitOrganization(lease *requestMemoryLease, org string) bool {
	if a == nil || org == "" {
		return true
	}
	s := &a.share
	s.mu.Lock()
	now := time.Now()
	o := s.owners[org]
	if o != nil && o.held.Load() > a.shareLevel(now) {
		s.refused++
		s.lastRefusedAt = now
		s.mu.Unlock()
		return false
	}
	if lease == nil || lease.admission != a {
		s.mu.Unlock()
		return true
	}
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
	return true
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

// shareLevel is the most that an organization may hold and still start a
// request, or MaxInt64 while the guest holds no more than the shared part.
// Callers hold share.mu.
func (a *requestMemoryAdmission) shareLevel(now time.Time) int64 {
	shared := a.sharedBytes()
	reserved := a.reserved.Load()
	if reserved <= shared {
		return math.MaxInt64
	}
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
	// What no organization holds yet, such as uploads before their key is
	// known and the state of idle connections, comes off the shared part first.
	s.level, s.levelAt, s.held = fairLevel(held, max(0, shared-max(0, reserved-total))), now, held
	return s.level
}

// fairLevel is the max-min fair level of the holdings over capacity: the most
// that each may hold while those that hold less keep all they hold, or MaxInt64
// when all of them fit.
func fairLevel(held []int64, capacity int64) int64 {
	slices.Sort(held)
	for index, bytes := range held {
		if part := capacity / int64(len(held)-index); bytes >= part {
			return part
		}
		capacity -= bytes
	}
	return math.MaxInt64
}

type memoryShareDiagnostics struct {
	// Organizations is how many organizations hold request memory, and
	// TopOrganization the one that holds the most.
	Organizations        int    `json:"organizations"`
	TopOrganization      string `json:"topOrganization,omitempty"`
	TopOrganizationBytes int64  `json:"topOrganizationBytes,omitempty"`
	// LevelBytes is the most that an organization may hold and still start a
	// request, while the guest holds more than the shared part.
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
	if level := a.shareLevel(time.Now()); level != math.MaxInt64 {
		out.LevelBytes = level
	}
	if !s.lastRefusedAt.IsZero() {
		refused := s.lastRefusedAt.UTC()
		out.LastRefusedAt = &refused
	}
	return out
}
