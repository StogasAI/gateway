package channel

import (
	"container/list"
	"context"
	"errors"
	"sync"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/ingress"
)

var ErrSessionCapacity = errors.New("encrypted session capacity exhausted")

// The SDK stops sending on a session once the idle hint has passed since it
// sent the session's last request. The store keeps the session this much
// longer, the SDK's ceiling for opening a connection, so that a request sent
// just before then still finds it.
const deliveryAllowance = 15 * time.Second

// SessionReservation charges the listener's aggregate memory budget before
// setup. It covers setup and the retained session, including replay state and
// its store entry. Release must be nonblocking and must not call back into Store.
type SessionReservation func() (release func(), ok bool)

type storedSession struct {
	session  *ServerSession
	release  func()
	lastUsed time.Time
	pins     int           // Includes starts that are still authenticating.
	active   int           // Authenticated requests only; rejected starts never extend idle time.
	opening  chan struct{} // Holds the one start that opens the session's next turn.
	payer    string        // The organization that last paid for one of its requests.
	retired  bool
	// Its places in Store.idle and Store.payers, while no request is active.
	idle, ofPayer *list.Element
}

// Store owns this VM's encryption sessions. It has no routing or conversation
// state. The listener supplies admission and calls ExpireIdle from its existing
// maintenance loop; no timer or goroutine is allocated per session.
type Store struct {
	mu       sync.Mutex
	setup    *ServerSetup
	reserve  SessionReservation
	sessions map[[32]byte]*storedSession
	// The sessions without an active request, the oldest completed use first: all of them, those of
	// each organization that paid for one, with an empty name for those that nobody paid for, and
	// again those of whoever has more than protectedSessions.
	idle          list.List
	payers, large map[string]*list.List
	closed        bool // No new sessions; existing ones remain until they expire.
	stats         SessionDiagnostics
}

type SessionDiagnostics struct {
	Open int `json:"open"`
	// Unpaid counts the open sessions without a request that anyone paid for.
	Unpaid      int    `json:"unpaid"`
	Retained    int    `json:"retained"`
	Active      int    `json:"activeRequests"`
	Created     uint64 `json:"created"`
	Expired     uint64 `json:"expired"`
	Evicted     uint64 `json:"evicted"`
	Rejected    uint64 `json:"rejected"`
	IdleSeconds uint32 `json:"idleSeconds"`
}

func NewStore(setup *ServerSetup, reserve SessionReservation) (*Store, error) {
	if setup == nil || reserve == nil {
		return nil, errors.New("encrypted sessions require setup and memory admission")
	}
	return &Store{setup: setup, reserve: reserve, sessions: make(map[[32]byte]*storedSession), payers: make(map[string]*list.List), large: make(map[string]*list.List), stats: SessionDiagnostics{IdleSeconds: setup.idleSeconds}}, nil
}

// Open installs a session before returning its handshake bytes. The listener
// must Remove it if writing those bytes fails. A sealed store never reopens.
func (s *Store) Open(ctx context.Context, caller ingress.Caller, hello []byte) ([32]byte, []byte, error) {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return [32]byte{}, nil, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return [32]byte{}, nil, err
	}
	var release func()
	keep := false
	defer func() {
		if !keep && release != nil {
			release()
		}
	}()
	session, response, err := s.setup.Accept(ctx, caller, func() error {
		var ok bool
		if release, ok = s.reserve(); !ok || release == nil {
			s.mu.Lock()
			s.stats.Rejected++
			s.mu.Unlock()
			return ErrSessionCapacity
		}
		return nil
	}, hello)
	if err != nil {
		return [32]byte{}, nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err = ctx.Err(); err == nil && (s.closed || s.sessions[session.ID()] != nil) {
		err = ErrClosed
	}
	if err != nil {
		session.Close()
		return [32]byte{}, nil, err
	}
	entry := &storedSession{session: session, release: release, lastUsed: time.Now(), opening: make(chan struct{}, 1)}
	s.rest(entry)
	s.sessions[session.ID()] = entry
	s.stats.Open++
	s.stats.Unpaid++
	s.stats.Retained++
	s.stats.Created++
	keep = true
	return session.ID(), response, nil
}

// AcceptStart pins the session while authenticating, without holding the store
// mutex during cryptographic work. The returned request owns that pin until
// Close, even if the session is removed in the meantime. Its key exchange counts
// for the organization that pays for the session, or for the client until one does.
func (s *Store) AcceptStart(ctx context.Context, caller ingress.Caller, id [32]byte, number uint64, encoded []byte) (*ServerRequest, []byte, error) {
	s.mu.Lock()
	entry := s.sessions[id]
	if entry != nil && s.expired(entry, time.Now()) {
		s.stats.Expired++
		s.retire(id, entry)
		s.mu.Unlock()
		s.finishRetirement(entry)
		return nil, nil, ErrClosed
	}
	if entry == nil {
		s.mu.Unlock()
		return nil, nil, ErrClosed
	}
	entry.pins++
	// A drain refuses every request it authenticates. Those refusals must not
	// keep a session, and with it the draining gateway, alive.
	refused := s.closed
	step := ingress.FirstTurn
	if entry.payer != "" {
		caller.Client, step = ingress.Payer(entry.payer), ingress.Turn
	}
	s.mu.Unlock()

	request, metadata, err := s.authenticate(ctx, caller, step, entry, number, encoded)
	s.mu.Lock()
	if err == nil && entry.retired {
		clear(metadata)
		request.Close()
		err = ErrClosed
	}
	if err != nil {
		retire := errors.Is(err, ErrClosed) && !entry.retired
		if retire {
			s.retire(id, entry)
		}
		s.unpin(entry)
		s.mu.Unlock()
		if retire {
			s.finishRetirement(entry)
		}
		return nil, nil, err
	}
	defer s.mu.Unlock()
	entry.active++
	s.wake(entry)
	s.stats.Active++
	request.Payer = entry.payer
	request.pay = func(organization string) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if entry.retired || entry.payer == organization {
			return
		}
		if entry.payer == "" {
			s.stats.Unpaid--
		}
		resting := entry.ofPayer != nil
		if resting {
			s.unlist(entry)
		}
		if entry.payer = organization; resting {
			s.list(entry)
		}
	}
	request.release = func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		entry.active--
		s.stats.Active--
		if !refused {
			entry.lastUsed = time.Now()
		}
		if entry.active == 0 && !entry.retired {
			s.rest(entry)
		}
		s.unpin(entry)
	}
	return request, metadata, nil
}

// authenticate accepts a start. One that opens the session's next turn needs a
// place for its key exchange. Others that arrive meanwhile wait for that one
// start, and need no key exchange of their own once it has opened the turn.
func (s *Store) authenticate(ctx context.Context, caller ingress.Caller, step ingress.Step, entry *storedSession, number uint64, encoded []byte) (request *ServerRequest, metadata []byte, err error) {
	if !entry.session.core.OpensTurn(number, encoded) {
		return entry.session.AcceptStart(number, encoded)
	}
	ctx, cancel := ingress.WithWait(ctx)
	defer cancel()
	select {
	case entry.opening <- struct{}{}:
		defer func() { <-entry.opening }()
	case <-ctx.Done():
		return nil, nil, context.Cause(ctx)
	}
	if !entry.session.core.OpensTurn(number, encoded) {
		return entry.session.AcceptStart(number, encoded)
	}
	if waited := s.setup.turns.Run(ctx, caller, step, func() {
		request, metadata, err = entry.session.AcceptStart(number, encoded)
	}); waited != nil {
		return nil, nil, waited
	}
	return request, metadata, err
}

// Remove is for failed handshake delivery or an authenticated session-close
// operation. A routing header or unauthenticated request must never call it.
// Admitted requests keep their own ciphers and may finish after removal.
func (s *Store) Remove(id [32]byte) {
	s.mu.Lock()
	entry := s.sessions[id]
	if entry != nil {
		s.retire(id, entry)
	}
	s.mu.Unlock()
	if entry != nil {
		s.finishRetirement(entry)
	}
}

// ExpireIdle returns the number of sessions that remain open.
func (s *Store) ExpireIdle() int {
	s.mu.Lock()
	var retired, retained []*storedSession
	now := time.Now()
	for id, entry := range s.sessions {
		if s.expired(entry, now) {
			s.stats.Expired++
			s.retire(id, entry)
			retired = append(retired, entry)
		} else {
			entry.pins++
			retained = append(retained, entry)
		}
	}
	s.mu.Unlock()
	for _, entry := range retired {
		s.finishRetirement(entry)
	}
	for _, entry := range retained {
		entry.session.expire(now)
		s.mu.Lock()
		s.unpin(entry)
		s.mu.Unlock()
	}
	return len(retained)
}

// Under memory pressure, this many of the newest sessions of each organization
// stay, and as many that nobody has paid to use, because the first request of
// their client may be on its way.
const protectedSessions = 256

// ReclaimUnpaid releases the oldest sessions that nobody has paid to use, under
// memory pressure. Anyone can open sessions, and each is charged for minutes, so
// a few addresses could otherwise fill the memory and keep every new client
// out.
func (s *Store) ReclaimUnpaid(maximum int) int {
	return s.reclaim(maximum, func(time.Time) *storedSession { return oldestIdle(s.large[""]) })
}

// ReclaimIdle releases unused sessions under memory pressure. It never ends one
// within its idle hint, so it ends no session the SDK still sends new requests
// on.
func (s *Store) ReclaimIdle(maximum int) int {
	return s.reclaim(maximum, func(now time.Time) *storedSession {
		entry := oldestIdle(&s.idle)
		if entry == nil || now.Sub(entry.lastUsed) < time.Duration(s.setup.idleSeconds)*time.Second {
			return nil
		}
		return entry
	})
}

// ReclaimLargest releases the oldest sessions of whichever organization has the
// most, under memory pressure that nothing else relieves. A cheap request makes
// a session a customer's, so one organization could otherwise fill the memory
// too. Its next request on such a session fails, and the SDK opens another.
func (s *Store) ReclaimLargest(maximum int) int {
	return s.reclaim(maximum, func(time.Time) *storedSession {
		var most *list.List
		for payer, sessions := range s.large {
			if payer != "" && (most == nil || sessions.Len() > most.Len()) {
				most = sessions
			}
		}
		return oldestIdle(most)
	})
}

// reclaim ends the sessions that next chooses, until it chooses none. The caller
// enforces shared byte admission, and the store reserves no memory while it
// holds its lock.
func (s *Store) reclaim(maximum int, next func(time.Time) *storedSession) int {
	s.mu.Lock()
	now := time.Now()
	var retired []*storedSession
	for len(retired) < maximum {
		entry := next(now)
		if entry == nil {
			break
		}
		if s.expired(entry, now) {
			s.stats.Expired++
		} else {
			s.stats.Evicted++
		}
		s.retire(entry.session.ID(), entry)
		retired = append(retired, entry)
	}
	s.mu.Unlock()
	for _, entry := range retired {
		s.finishRetirement(entry)
	}
	return len(retired)
}

// oldestIdle is the first session of a list that may go, if any. Pins protect
// starts that are authenticating, as well as admitted exchanges. A forged start
// never changes recency.
func oldestIdle(sessions *list.List) *storedSession {
	if sessions == nil {
		return nil
	}
	for item := sessions.Front(); item != nil; item = item.Next() {
		if entry := item.Value.(*storedSession); entry.pins == 0 {
			return entry
		}
	}
	return nil
}

// Seal stops new sessions. Each existing session stays until it expires, so
// the SDK learns about a drain from an authenticated refusal of its next
// request, which it sends again on a new session.
func (s *Store) Seal() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
}

func (s *Store) Close() {
	s.mu.Lock()
	s.closed = true
	var retired []*storedSession
	for id, entry := range s.sessions {
		s.retire(id, entry)
		retired = append(retired, entry)
	}
	s.mu.Unlock()
	for _, entry := range retired {
		s.finishRetirement(entry)
	}
}

func (s *Store) Diagnostics() SessionDiagnostics {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// Index helpers run under mu.

// rest lists a session as the last one that ran a request.
func (s *Store) rest(entry *storedSession) {
	entry.idle = s.idle.PushBack(entry)
	s.list(entry)
}

// wake takes a session out of its lists.
func (s *Store) wake(entry *storedSession) {
	if entry.idle == nil {
		return
	}
	s.idle.Remove(entry.idle)
	entry.idle = nil
	s.unlist(entry)
}

// list adds an idle session to those of its payer, and unlist takes it out.
func (s *Store) list(entry *storedSession) {
	sessions := s.payers[entry.payer]
	if sessions == nil {
		sessions = list.New()
		s.payers[entry.payer] = sessions
	}
	entry.ofPayer = sessions.PushBack(entry)
	if sessions.Len() > protectedSessions {
		s.large[entry.payer] = sessions
	}
}

func (s *Store) unlist(entry *storedSession) {
	sessions := s.payers[entry.payer]
	sessions.Remove(entry.ofPayer)
	entry.ofPayer = nil
	if sessions.Len() <= protectedSessions {
		delete(s.large, entry.payer)
	}
	if sessions.Len() == 0 {
		delete(s.payers, entry.payer)
	}
}

// A retired entry remains charged until cleanup and its last authentication
// attempt or admitted request have finished.
func (s *Store) expired(entry *storedSession, now time.Time) bool {
	return entry.active == 0 && now.Sub(entry.lastUsed) >= time.Duration(s.setup.idleSeconds)*time.Second+deliveryAllowance
}

func (s *Store) retire(id [32]byte, entry *storedSession) {
	delete(s.sessions, id)
	s.wake(entry)
	s.stats.Open--
	if entry.payer == "" {
		s.stats.Unpaid--
	}
	entry.retired = true
	// Cleanup owns a pin until the core has actually erased its session state.
	entry.pins++
}

// Never wait for a session's cryptographic lock while holding the store index.
// An expensive invalid start must not stall admission for unrelated sessions.
func (s *Store) finishRetirement(entry *storedSession) {
	entry.session.Close()
	s.mu.Lock()
	s.unpin(entry)
	s.mu.Unlock()
}

func (s *Store) unpin(entry *storedSession) {
	entry.pins--
	if entry.retired && entry.pins == 0 {
		s.stats.Retained--
		entry.release()
	}
}
