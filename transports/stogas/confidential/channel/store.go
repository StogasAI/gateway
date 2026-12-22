package channel

import (
	"container/list"
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"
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
	paid     bool          // A hold paid for one of its requests.
	retired  bool
	idle     *list.Element
}

// Store owns this VM's encryption sessions. It has no routing or conversation
// state. The listener supplies admission and calls ExpireIdle from its existing
// maintenance loop; no timer or goroutine is allocated per session.
type Store struct {
	mu       sync.Mutex
	setup    *ServerSetup
	reserve  SessionReservation
	sessions map[[32]byte]*storedSession
	// The sessions without an active request, the oldest completed use first: those that a
	// customer has paid to use, and the others.
	idle, unpaid list.List
	closed       bool // No new sessions; existing ones remain until they expire.
	stats        SessionDiagnostics
}

type SessionDiagnostics struct {
	Open int `json:"open"`
	// Unpaid counts the open sessions without a request that a hold paid for.
	Unpaid      int    `json:"unpaid"`
	Retained    int    `json:"retained"`
	Active      int    `json:"activeRequests"`
	Created     uint64 `json:"created"`
	Expired     uint64 `json:"expired"`
	Evicted     uint64 `json:"evicted"`
	Rejected    uint64 `json:"rejected"`
	IdleSeconds uint32 `json:"idleSeconds"`
	// Exchanges are the key exchanges of setups and of the sessions' turns.
	Exchanges ExchangeDiagnostics `json:"exchanges"`
}

func NewStore(setup *ServerSetup, reserve SessionReservation) (*Store, error) {
	if setup == nil || reserve == nil {
		return nil, errors.New("encrypted sessions require setup and memory admission")
	}
	return &Store{setup: setup, reserve: reserve, sessions: make(map[[32]byte]*storedSession), stats: SessionDiagnostics{IdleSeconds: setup.idleSeconds}}, nil
}

// Open installs a session before returning its handshake bytes. The listener
// must Remove it if writing those bytes fails. A sealed store never reopens.
// The client is the address that its key exchanges count for.
func (s *Store) Open(ctx context.Context, client netip.Addr, hello []byte) ([32]byte, []byte, error) {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return [32]byte{}, nil, ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return [32]byte{}, nil, err
	}
	release, ok := s.reserve()
	if !ok || release == nil {
		s.mu.Lock()
		s.stats.Rejected++
		s.mu.Unlock()
		return [32]byte{}, nil, ErrSessionCapacity
	}
	keep := false
	defer func() {
		if !keep {
			release()
		}
	}()
	session, response, err := s.setup.Accept(ctx, client, hello)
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
// Close, even if the session is removed in the meantime.
func (s *Store) AcceptStart(ctx context.Context, client netip.Addr, id [32]byte, number uint64, encoded []byte) (*ServerRequest, []byte, error) {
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
	s.mu.Unlock()

	request, metadata, err := s.authenticate(ctx, client, entry, number, encoded)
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
	request.pay = func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if !entry.paid && !entry.retired {
			s.stats.Unpaid--
		}
		entry.paid = true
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
func (s *Store) authenticate(ctx context.Context, client netip.Addr, entry *storedSession, number uint64, encoded []byte) (request *ServerRequest, metadata []byte, err error) {
	if !entry.session.core.OpensTurn(number, encoded) {
		return entry.session.AcceptStart(number, encoded)
	}
	ctx, cancel := waitForExchange(ctx)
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
	if waited := s.setup.exchanges.run(ctx, client, func() {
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

// The newest sessions that nobody has paid to use stay under memory pressure,
// because the client's first request may be on its way.
const protectedUnpaidSessions = 256

// ReclaimUnpaid releases the oldest sessions that nobody has paid to use, under
// memory pressure. Anyone can open sessions, and each is charged for minutes, so
// a few addresses could otherwise fill the memory and keep every new client
// out.
func (s *Store) ReclaimUnpaid(maximum int) int {
	return s.reclaim(&s.unpaid, maximum, func(*storedSession, time.Time) bool { return s.unpaid.Len() > protectedUnpaidSessions })
}

// ReclaimIdle releases the oldest unused sessions under memory pressure. It
// never ends one within its idle hint, so it ends no session the SDK still
// sends new requests on.
func (s *Store) ReclaimIdle(maximum int) int {
	past := func(entry *storedSession, now time.Time) bool {
		return now.Sub(entry.lastUsed) >= time.Duration(s.setup.idleSeconds)*time.Second
	}
	reclaimed := s.reclaim(&s.unpaid, maximum, past)
	return reclaimed + s.reclaim(&s.idle, maximum-reclaimed, past)
}

// reclaim ends the first sessions of a list for as long as they may go. Pins
// protect starts that are authenticating, as well as admitted exchanges. A
// forged start never changes recency. The caller enforces shared byte
// admission, and the store reserves no memory while it holds its lock.
func (s *Store) reclaim(sessions *list.List, maximum int, may func(*storedSession, time.Time) bool) int {
	if maximum <= 0 {
		return 0
	}
	s.mu.Lock()
	now := time.Now()
	var retired []*storedSession
	for item := sessions.Front(); item != nil && len(retired) < maximum; {
		entry := item.Value.(*storedSession)
		item = item.Next()
		if !may(entry, now) {
			break
		}
		if entry.pins != 0 {
			continue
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
	stats := s.stats
	stats.Exchanges = s.setup.exchanges.diagnostics()
	return stats
}

// Index helpers run under mu.

// rest lists a session as the last one that ran a request.
func (s *Store) rest(entry *storedSession) {
	if entry.paid {
		entry.idle = s.idle.PushBack(entry)
	} else {
		entry.idle = s.unpaid.PushBack(entry)
	}
}

// wake takes a session out of its list. A list ignores the elements of another.
func (s *Store) wake(entry *storedSession) {
	if entry.idle != nil {
		s.idle.Remove(entry.idle)
		s.unpaid.Remove(entry.idle)
		entry.idle = nil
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
	if !entry.paid {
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
