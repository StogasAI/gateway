package chutese2ee

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"sync"
	"time"

	"crypto/mlkem"
	"github.com/maximhq/bifrost/transports/stogas/retry"
	"golang.org/x/sync/singleflight"
)

const maximumSynchronousRefillFailures = 2
const maximumTrackedTicketTakes = 512
const maximumPoolTargets = 4096
const maximumPooledTicketsPerTarget = 512
const maximumSynchronousRefillBackoffWait = 2 * time.Second

type poolState struct {
	managed        bool
	mu             sync.Mutex
	ctx            context.Context
	cancel         context.CancelFunc
	wg             sync.WaitGroup
	pools          map[string]*ticketPool
	verified       map[string]map[string]verifiedInstance
	cooldowns      map[string]map[string]time.Time
	activity       map[string]*ticketActivity
	warming        map[string]bool
	refillState    map[string]*ticketRefillState
	trackedTargets map[string]struct{}
	closing        bool
	refills        singleflight.Group
	api            *apiClient
	attestor       *attestor
	diagnostics    *diagnostics
}

func newPoolState(api *apiClient, attestor *attestor, diagnostics *diagnostics) *poolState {
	ctx, cancel := context.WithCancel(context.Background())
	state := &poolState{
		ctx:            ctx,
		cancel:         cancel,
		pools:          make(map[string]*ticketPool),
		verified:       make(map[string]map[string]verifiedInstance),
		cooldowns:      make(map[string]map[string]time.Time),
		activity:       make(map[string]*ticketActivity),
		warming:        make(map[string]bool),
		refillState:    make(map[string]*ticketRefillState),
		trackedTargets: make(map[string]struct{}),
		api:            api,
		attestor:       attestor,
		diagnostics:    diagnostics,
	}
	return state
}

func (s *poolState) reserve(ctx context.Context, target ModelTarget) (_ reservedTicket, resultErr error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, attestationTimeout)
	defer cancel()
	if !validModelTarget(target) {
		return reservedTicket{}, ErrMeasurementPolicy
	}
	if err := s.rememberTarget(target); err != nil {
		return reservedTicket{}, err
	}
	chuteID := target.ChuteID
	var waitingSince time.Time
	defer func() {
		if !waitingSince.IsZero() {
			s.diagnostics.chute(chuteID).ticketWait.record(0, time.Since(waitingSince), resultErr)
		}
	}()
	failures := 0
	for {
		if err := ctx.Err(); err != nil {
			return reservedTicket{}, err
		}
		if ticket, ok := s.take(target, time.Now()); ok {
			s.diagnostics.recordTicketAvailable(chuteID)
			s.maybeWarm(target)
			return ticket, nil
		}
		if waitingSince.IsZero() {
			waitingSince = time.Now()
		}
		resultChannel := s.refills.DoChan(modelTargetKey(target), func() (any, error) {
			if s.hasUsable(target, time.Now()) {
				return nil, nil
			}
			return nil, s.refill(target)
		})
		var err error
		select {
		case result := <-resultChannel:
			err = result.Err
		case <-ctx.Done():
			return reservedTicket{}, ctx.Err()
		}
		if err != nil {
			failures++
			if failures < maximumSynchronousRefillFailures && retry.ReadRetryable(err, true) {
				if delay, ok := s.shortRefillBackoff(chuteID, time.Now()); ok &&
					retry.Wait(ctx, delay) {
					continue
				}
			}
			s.diagnostics.recordTicketStarvation(chuteID)
			return reservedTicket{}, errors.Join(ErrNoUsableTicket, err)
		}
		// Other admitted callers may consume a successful refill first. Contention
		// is not an upstream failure; keep sharing refills within this deadline.
	}
}

func (s *poolState) rememberTarget(target ModelTarget) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return errCredentialUnavailable
	}
	if _, tracked := s.trackedTargets[target.ChuteID]; !tracked {
		// The managed pool serves only the catalog's chutes, so customers' credentials alone can
		// fill the cap, and they never shut the managed pool out.
		if s.diagnostics.poolTargets.Add(1) > maximumPoolTargets && !s.managed {
			s.diagnostics.poolTargets.Add(-1)
			s.diagnostics.refuse(&s.diagnostics.targetRejections)
			return errCredentialCapacity
		}
		s.trackedTargets[target.ChuteID] = struct{}{}
	}
	activity := s.activity[target.ChuteID]
	if activity == nil {
		activity = &ticketActivity{}
		s.activity[target.ChuteID] = activity
	}
	if validModelTarget(activity.Target) && activity.Target != target {
		// A new catalog can give the chute another GPU count, which the tickets and
		// verifications of the old count do not serve.
		s.discardPoolLocked(target.ChuteID, time.Now())
		delete(s.verified, target.ChuteID)
		delete(s.cooldowns, target.ChuteID)
		delete(s.refillState, target.ChuteID)
		activity.Takes = nil
	}
	activity.Target = target
	activity.LastDemandAt = time.Now()
	return nil
}

func (s *poolState) shortRefillBackoff(chuteID string, now time.Time) (time.Duration, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.refillState[chuteID]
	if state == nil || !now.Before(state.NotBefore) {
		return 0, false
	}
	delay := state.NotBefore.Sub(now)
	return delay, delay <= maximumSynchronousRefillBackoffWait
}

func (s *poolState) close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return
	}
	s.closing = true
	s.mu.Unlock()
	s.cancel()
	s.wg.Wait()
	s.mu.Lock()
	s.diagnostics.poolTargets.Add(-int64(len(s.trackedTargets)))
	clear(s.trackedTargets)
	for chuteID := range s.pools {
		s.discardPoolLocked(chuteID, time.Now())
	}
	clear(s.verified)
	clear(s.cooldowns)
	clear(s.activity)
	clear(s.refillState)
	s.mu.Unlock()
}

func (s *poolState) maybeWarm(target ModelTarget) {
	if s == nil || s.api == nil {
		return
	}
	chuteID := target.ChuteID
	now := time.Now()
	s.mu.Lock()
	s.syncVerifiedLocked(target, now)
	s.pruneLocked(chuteID, now)
	needsWarm := !s.closing && s.shouldWarmLocked(chuteID, now) && s.canRefillLocked(chuteID, now) &&
		!s.warming[chuteID] && s.ctx.Err() == nil
	if !needsWarm {
		s.mu.Unlock()
		return
	}
	s.warming[chuteID] = true
	s.wg.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.wg.Done()
		defer func() {
			s.mu.Lock()
			delete(s.warming, chuteID)
			s.mu.Unlock()
		}()
		_, _, _ = s.refills.Do(modelTargetKey(target), func() (any, error) {
			return nil, s.refill(target)
		})
	}()
}

func (s *poolState) maintain(now time.Time) {
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return
	}
	targets := make([]ModelTarget, 0, len(s.activity))
	for chuteID, activity := range s.activity {
		if activity == nil || !validModelTarget(activity.Target) || now.Sub(activity.LastDemandAt) >= credentialIdleLifetime {
			delete(s.activity, chuteID)
			delete(s.refillState, chuteID)
			s.discardPoolLocked(chuteID, now)
			delete(s.verified, chuteID)
			delete(s.cooldowns, chuteID)
			if _, tracked := s.trackedTargets[chuteID]; tracked {
				delete(s.trackedTargets, chuteID)
				s.diagnostics.poolTargets.Add(-1)
			}
			continue
		}
		targets = append(targets, activity.Target)
	}
	s.mu.Unlock()
	for _, target := range targets {
		s.maybeWarm(target)
	}
}

func (s *poolState) shouldWarmLocked(chuteID string, now time.Time) bool {
	activity := s.activity[chuteID]
	pool := s.pools[chuteID]
	if activity == nil || pool == nil || !activity.LastDemandAt.After(activity.LastRefillAt) {
		return false
	}
	remaining, nearestExpiry := s.usablePoolStateLocked(activity.Target, now)
	if remaining == 0 || (!nearestExpiry.IsZero() && nearestExpiry.Sub(now) <= warmExpiryThreshold) {
		return true
	}
	cutoff := now.Add(-ticketDemandWindow)
	first := 0
	for first < len(activity.Takes) && activity.Takes[first].Before(cutoff) {
		first++
	}
	if first > 0 {
		activity.Takes = append(activity.Takes[:0], activity.Takes[first:]...)
	}
	if len(activity.Takes) == 0 {
		return false
	}
	elapsed := now.Sub(activity.Takes[0])
	if elapsed < time.Second {
		elapsed = time.Second
	}
	headroom := int(
		(int64(len(activity.Takes))*int64(ticketRefillRunway)+int64(elapsed)-1)/
			int64(elapsed),
	) + 1
	if headroom < 2 {
		headroom = 2
	}
	if headroom > 50 {
		headroom = 50
	}
	return remaining <= headroom
}

func (s *poolState) canRefillLocked(chuteID string, now time.Time) bool {
	state := s.refillState[chuteID]
	return state == nil || !now.Before(state.NotBefore)
}

// usableLocked returns an instance's verification when the instance can serve now: the
// verification matches its key and the target's GPU count, has not expired, and the instance is
// not cooling down. The attestor must still hold a verification of the instance, which it drops
// when the measurement leaves the list or the instance fails a later check.
func (s *poolState) usableLocked(target ModelTarget, instanceID string, tickets *instanceTickets, now time.Time) (verifiedInstance, bool) {
	verification, ok := s.verified[target.ChuteID][instanceID]
	if tickets == nil || !ok || verification.PublicKey != tickets.PublicKey || verification.GPUCount != target.GPUCount ||
		!now.Before(verification.ValidUntil) || now.Before(s.cooldowns[target.ChuteID][instanceID]) {
		return verifiedInstance{}, false
	}
	if s.attestor != nil {
		return s.attestor.cachedInstance(target, discoveredInstance{ID: instanceID, PublicKey: tickets.PublicKey}, now)
	}
	return verification, true
}

func (s *poolState) usablePoolStateLocked(target ModelTarget, now time.Time) (int, time.Time) {
	pool := s.pools[target.ChuteID]
	remaining := 0
	var nearestExpiry time.Time
	for instanceID, tickets := range poolInstances(pool) {
		if _, ok := s.usableLocked(target, instanceID, tickets, now); !ok {
			continue
		}
		remaining += len(tickets.Values)
		for _, ticket := range tickets.Values {
			if nearestExpiry.IsZero() || ticket.ExpiresAt.Before(nearestExpiry) {
				nearestExpiry = ticket.ExpiresAt
			}
		}
	}
	return remaining, nearestExpiry
}

func (s *poolState) hasUsable(target ModelTarget, now time.Time) bool {
	chuteID := target.ChuteID
	s.mu.Lock()
	defer s.mu.Unlock()
	s.syncVerifiedLocked(target, now)
	s.pruneLocked(chuteID, now)
	pool := s.pools[chuteID]
	for instanceID, tickets := range poolInstances(pool) {
		if _, ok := s.usableLocked(target, instanceID, tickets, now); ok && len(tickets.Values) > 0 {
			return true
		}
	}
	return false
}

func poolInstances(pool *ticketPool) map[string]*instanceTickets {
	if pool == nil {
		return nil
	}
	return pool.Instances
}

func (s *poolState) take(target ModelTarget, now time.Time) (reservedTicket, bool) {
	chuteID := target.ChuteID
	s.mu.Lock()
	defer s.mu.Unlock()
	s.syncVerifiedLocked(target, now)
	s.pruneLocked(chuteID, now)
	pool := s.pools[chuteID]
	if pool == nil || len(pool.Order) == 0 {
		return reservedTicket{}, false
	}
	for offset := 0; offset < len(pool.Order); offset++ {
		index := (pool.Cursor + offset) % len(pool.Order)
		instanceID := pool.Order[index]
		instanceTickets := pool.Instances[instanceID]
		verification, ok := s.usableLocked(target, instanceID, instanceTickets, now)
		if !ok || len(instanceTickets.Values) == 0 {
			continue
		}
		value := instanceTickets.Values[0]
		instanceTickets.Values = instanceTickets.Values[1:]
		pool.Cursor = (index + 1) % len(pool.Order)
		s.recordDemandLocked(target, now)
		metrics := s.diagnostics.chute(chuteID)
		metrics.ticketsReserved.Add(1)
		if s.managed {
			metrics.managedTicketsReserved.Add(1)
		}
		return reservedTicket{
			ChuteID:            chuteID,
			InstanceID:         instanceID,
			PublicKey:          instanceTickets.PublicKey,
			Value:              value.Value,
			MeasurementName:    verification.MeasurementName,
			MeasurementVersion: verification.MeasurementVersion,
			MeasurementSHA512:  verification.MeasurementSHA512,
		}, true
	}
	return reservedTicket{}, false
}

func (s *poolState) recordDemandLocked(target ModelTarget, now time.Time) {
	chuteID := target.ChuteID
	activity := s.activity[chuteID]
	if activity == nil {
		activity = &ticketActivity{Target: target}
		s.activity[chuteID] = activity
	}
	activity.Target = target
	activity.LastDemandAt = now
	if len(activity.Takes) >= maximumTrackedTicketTakes {
		kept := len(activity.Takes) / 2
		copy(activity.Takes, activity.Takes[len(activity.Takes)-kept:])
		activity.Takes = activity.Takes[:kept]
	}
	activity.Takes = append(activity.Takes, now)
}

func (s *poolState) refill(target ModelTarget) (resultErr error) {
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return errCredentialUnavailable
	}
	s.wg.Add(1)
	s.mu.Unlock()
	defer s.wg.Done()
	if !validModelTarget(target) {
		return ErrMeasurementPolicy
	}
	if err := s.rememberTarget(target); err != nil {
		return err
	}
	chuteID := target.ChuteID
	now := time.Now()
	s.mu.Lock()
	if !s.canRefillLocked(chuteID, now) {
		state := s.refillState[chuteID]
		resultErr = &ticketRefillBackoffError{
			Cause:      state.LastError,
			RetryAfter: max(time.Millisecond, time.Until(state.NotBefore)),
		}
		s.mu.Unlock()
		return resultErr
	}
	s.mu.Unlock()
	defer func() { s.recordRefillResult(chuteID, resultErr) }()

	discovered, expiresAt, err := s.discover(target)
	if err != nil {
		return err
	}
	if len(s.servingVerified(target, discovered, time.Now())) == 0 {
		if verifyErr := s.attest(target, discovered, true); verifyErr != nil {
			return verifyErr
		}
		if len(s.servingVerified(target, discovered, time.Now())) == 0 {
			return ErrAttestationFailed
		}
	}
	// A verification can take most of the tickets' lifetime. Tickets that still last serve the
	// caller at once, and the pool fetches the next ones while they run out.
	if time.Until(expiresAt) <= time.Second {
		discovered, expiresAt, err = s.discover(target)
		if err != nil {
			return err
		}
		if len(s.servingVerified(target, discovered, time.Now())) == 0 {
			if verifyErr := s.attest(target, discovered, true); verifyErr != nil {
				return verifyErr
			}
			if len(s.servingVerified(target, discovered, time.Now())) == 0 {
				return ErrNoUsableTicket
			}
		}
	}
	if !s.install(target, discovered, expiresAt) {
		return ErrNoUsableTicket
	}
	return nil
}

func (s *poolState) recordRefillResult(chuteID string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		delete(s.refillState, chuteID)
		return
	}
	if errors.Is(err, context.Canceled) && s.ctx.Err() != nil {
		return
	}
	state := s.refillState[chuteID]
	if state == nil {
		state = &ticketRefillState{}
		s.refillState[chuteID] = state
	}
	state.Failures++
	state.LastError = err
	delay := ticketRefillRetryMinimum
	for attempt := 1; attempt < state.Failures && delay < ticketRefillRetryMaximum; attempt++ {
		delay *= 2
	}
	if delay > ticketRefillRetryMaximum {
		delay = ticketRefillRetryMaximum
	}
	var statusErr *retry.StatusError
	if errors.As(err, &statusErr) {
		switch {
		case statusErr.StatusCode == http.StatusTooManyRequests && statusErr.RetryAfter > delay:
			delay = statusErr.RetryAfter
		case statusErr.StatusCode >= 400 && statusErr.StatusCode < 500 &&
			statusErr.StatusCode != http.StatusRequestTimeout && statusErr.StatusCode != http.StatusTooEarly:
			delay = ticketRefillRetryMaximum
		}
	}
	state.NotBefore = time.Now().Add(delay)
}

func (s *poolState) attest(target ModelTarget, discovered []discoveredInstance, coldPath bool) error {
	if s.attestor == nil {
		return ErrAttestationFailed
	}
	chuteID := target.ChuteID
	started := time.Now()
	ctx, cancel := context.WithTimeout(s.ctx, attestationTimeout)
	verification, verifyErr := s.attestor.verifyFirst(ctx, target, discovered)
	cancel()
	if coldPath {
		s.diagnostics.recordColdPath(chuteID, time.Since(started), verifyErr)
	}
	if verifyErr == nil {
		s.mu.Lock()
		if s.verified[chuteID] == nil {
			s.verified[chuteID] = make(map[string]verifiedInstance)
		}
		s.storeVerifiedLocked(chuteID, verification.InstanceID, verification)
		s.mu.Unlock()
		return nil
	}
	return verifyErr
}

func (s *poolState) discover(target ModelTarget) ([]discoveredInstance, time.Time, error) {
	chuteID := target.ChuteID
	var instances []discoveredInstance
	var expiresAt time.Time
	err := retry.Read(s.ctx, true, 2*time.Second, func() error {
		var response discoveryResponse
		path := discoveryPathPrefix + url.PathEscape(chuteID)
		requestedAt := time.Now()
		status, latency, requestErr := s.api.requestJSON(
			s.ctx,
			transportTimeout,
			http.MethodGet,
			path,
			nil,
			maxDiscoveryBody,
			&response,
		)
		var unusable error
		if requestErr == nil {
			instances, expiresAt, unusable = usableDiscovery(response, requestedAt)
			if len(instances) == 0 {
				requestErr = unusable
			}
		}
		if !s.managed && credentialRefused(requestErr) {
			s.diagnostics.chute(chuteID).discoveryCredentialRefusals.Add(1)
		} else {
			s.diagnostics.recordDiscovery(chuteID, status, latency, cmpError(requestErr, unusable))
		}
		if s.managed {
			s.diagnostics.chute(chuteID).managedDiscoveryCalls.Add(1)
		}
		if requestErr == nil {
			var received uint64
			for _, instance := range instances {
				received += uint64(len(instance.Tickets))
			}
			s.diagnostics.chute(chuteID).ticketsReceived.Add(received)
		}
		return requestErr
	})
	if err != nil {
		return nil, time.Time{}, err
	}
	if s.attestor != nil {
		s.attestor.observe(target, instances)
	}
	return instances, expiresAt, nil
}

// credentialRefused reports whether Chutes refused the credential of a call, as discovery's 401
// and 403 do. A verification that failed is never one, since the gateway's own credential reads
// the evidence and the measurement list.
func credentialRefused(err error) bool {
	var statusErr *retry.StatusError
	return !errors.Is(err, ErrVerifierUnavailable) && errors.As(err, &statusErr) &&
		(statusErr.StatusCode == http.StatusUnauthorized || statusErr.StatusCode == http.StatusForbidden)
}

// usableDiscovery returns the instances of a discovery answer that the gateway can call, when their
// tickets end, and why it left out an instance or the whole answer. One instance that it cannot use
// leaves the others usable, because Chutes upgrades its instances one at a time. A ticket is
// Chutes' own value and goes back in a header, so the gateway asks only that a header can carry it.
// Its lifetime counts from the request, because Chutes made it after that.
func usableDiscovery(response discoveryResponse, requestedAt time.Time) ([]discoveredInstance, time.Time, error) {
	if len(response.Instances) == 0 {
		return nil, time.Time{}, fmt.Errorf("%w: Chutes lists no instance", ErrNoUsableTicket)
	}
	if response.ExpiresIn <= int(ticketExpiryMargin/time.Second) {
		return nil, time.Time{}, fmt.Errorf("%w: its tickets end within %s", ErrInvalidE2EEResponse, ticketExpiryMargin)
	}
	expiresAt := requestedAt.Add(time.Duration(min(response.ExpiresIn, maximumTicketSeconds))*time.Second - ticketExpiryMargin)
	usable := make([]discoveredInstance, 0, min(len(response.Instances), maximumInstancesPerChute))
	seen := make(map[string]struct{}, cap(usable))
	var unusable error
	for _, instance := range response.Instances {
		if len(usable) == maximumInstancesPerChute {
			break
		}
		instance.Tickets = slices.DeleteFunc(instance.Tickets, func(ticket string) bool {
			return !headerValue(ticket, maximumTicketLength)
		})
		_, duplicate := seen[instance.ID]
		var reason string
		switch publicKey, err := base64.StdEncoding.Strict().DecodeString(instance.PublicKey); {
		case !canonicalUUID(instance.ID):
			reason = "an instance ID is not a UUID"
		case duplicate:
			reason = "an instance is listed twice"
		case err != nil || len(publicKey) != mlkem.EncapsulationKeySize768:
			reason = "an instance has no ML-KEM-768 key"
		case len(instance.Tickets) == 0:
			reason = "an instance has no usable ticket"
		}
		if reason != "" {
			unusable = cmpError(unusable, fmt.Errorf("%w: %s", ErrInvalidE2EEResponse, reason))
			continue
		}
		seen[instance.ID] = struct{}{}
		usable = append(usable, instance)
	}
	return usable, expiresAt, unusable
}

// servingVerified returns the discovered instances that have a verification and can serve now,
// which an instance that cools down after a failed call cannot.
func (s *poolState) servingVerified(target ModelTarget, discovered []discoveredInstance, now time.Time) map[string]verifiedInstance {
	result := s.cachedVerified(target, discovered, now)
	s.mu.Lock()
	defer s.mu.Unlock()
	for instanceID := range result {
		if now.Before(s.cooldowns[target.ChuteID][instanceID]) {
			delete(result, instanceID)
		}
	}
	return result
}

func (s *poolState) cachedVerified(target ModelTarget, discovered []discoveredInstance, now time.Time) map[string]verifiedInstance {
	chuteID := target.ChuteID
	s.mu.Lock()
	defer s.mu.Unlock()
	result := make(map[string]verifiedInstance)
	verified := s.verified[chuteID]
	for _, instance := range discovered {
		verification, ok := verified[instance.ID]
		if s.attestor != nil {
			verification, ok = s.attestor.cachedInstance(target, instance, now)
			if ok {
				if verified == nil {
					verified = make(map[string]verifiedInstance)
					s.verified[chuteID] = verified
				}
				s.storeVerifiedLocked(chuteID, instance.ID, verification)
			} else {
				delete(verified, instance.ID)
			}
		}
		if ok && verification.PublicKey == instance.PublicKey && verification.GPUCount == target.GPUCount && now.Before(verification.ValidUntil) {
			result[instance.ID] = verification
		}
	}
	return result
}

func (s *poolState) syncVerifiedLocked(target ModelTarget, now time.Time) {
	if s == nil || s.attestor == nil {
		return
	}
	chuteID := target.ChuteID
	pool := s.pools[chuteID]
	if pool == nil {
		return
	}
	verified := s.verified[chuteID]
	for instanceID, tickets := range pool.Instances {
		if tickets == nil {
			continue
		}
		verification, ok := s.attestor.cachedInstance(target, discoveredInstance{
			ID:        instanceID,
			PublicKey: tickets.PublicKey,
		}, now)
		if !ok {
			delete(verified, instanceID)
			continue
		}
		if verified == nil {
			verified = make(map[string]verifiedInstance)
			s.verified[chuteID] = verified
		}
		s.storeVerifiedLocked(chuteID, instanceID, verification)
	}
}

func (s *poolState) storeVerifiedLocked(chuteID, instanceID string, verification verifiedInstance) {
	verified := s.verified[chuteID]
	if _, exists := verified[instanceID]; !exists && len(verified) >= maximumInstancesPerChute {
		var oldestID string
		var oldest time.Time
		for id, entry := range verified {
			if oldestID == "" || entry.ValidUntil.Before(oldest) {
				oldestID, oldest = id, entry.ValidUntil
			}
		}
		delete(verified, oldestID)
	}
	verified[instanceID] = verification
}

func (s *poolState) install(target ModelTarget, discovered []discoveredInstance, expiresAt time.Time) bool {
	if err := s.rememberTarget(target); err != nil {
		return false
	}
	chuteID := target.ChuteID
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(chuteID, now)
	pool := s.pools[chuteID]
	if pool == nil {
		pool = &ticketPool{Instances: make(map[string]*instanceTickets)}
		s.pools[chuteID] = pool
	}
	existingValues := make(map[string]struct{})
	for _, tickets := range pool.Instances {
		for _, ticket := range tickets.Values {
			existingValues[ticket.Value] = struct{}{}
		}
	}
	var installed, discarded uint64
	for _, instance := range discovered {
		tickets := pool.Instances[instance.ID]
		if tickets == nil && len(pool.Instances) >= maximumInstancesPerChute {
			continue
		}
		if tickets == nil || tickets.PublicKey != instance.PublicKey {
			if tickets != nil {
				discarded += uint64(len(tickets.Values))
			}
			tickets = &instanceTickets{PublicKey: instance.PublicKey}
			pool.Instances[instance.ID] = tickets
		}
		for _, value := range instance.Tickets {
			if len(existingValues) >= maximumPooledTicketsPerTarget {
				break
			}
			if _, exists := existingValues[value]; exists {
				continue
			}
			tickets.Values = append(tickets.Values, pooledTicket{Value: value, ExpiresAt: expiresAt})
			installed++
			existingValues[value] = struct{}{}
		}
	}
	if installed > 0 || discarded > 0 {
		metrics := s.diagnostics.chute(chuteID)
		metrics.ticketsInstalled.Add(installed)
		metrics.ticketsDiscarded.Add(discarded)
	}
	s.rebuildOrderLocked(pool)
	activity := s.activity[chuteID]
	if activity == nil {
		activity = &ticketActivity{Target: target}
		s.activity[chuteID] = activity
	}
	activity.Target = target
	activity.LastRefillAt = now
	// Check before releasing ownership: consumers may immediately take these
	// tickets. A batch with no eligible tickets must not trigger a refill loop.
	usable, _ := s.usablePoolStateLocked(target, now)
	return usable > 0
}

// observeInvoke records a call's outcome. A call that failed cools its instance down, and a
// ticket that Chutes rejected discards the pool, whose other tickets came with it.
func (s *poolState) observeInvoke(ticket reservedTicket, status int, retryAfter time.Duration, err error, ticketRejected bool) {
	s.diagnostics.recordInvoke(ticket.ChuteID, status, err)
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing || s.activity[ticket.ChuteID] == nil {
		return
	}
	s.pruneLocked(ticket.ChuteID, now)
	switch {
	case err != nil:
		s.clearInstanceTicketsLocked(ticket.ChuteID, ticket.InstanceID)
		s.coolDownLocked(ticket.ChuteID, ticket.InstanceID, now.Add(instanceCooldown))
	case status == 404 || status == 410:
		s.clearInstanceTicketsLocked(ticket.ChuteID, ticket.InstanceID)
		delete(s.verified[ticket.ChuteID], ticket.InstanceID)
		s.coolDownLocked(ticket.ChuteID, ticket.InstanceID, now.Add(30*time.Second))
	case status == 403 && ticketRejected:
		s.discardPoolLocked(ticket.ChuteID, now)
	case status == 429 || status == 500 || status == 502 || status == 503 || status == 504:
		if retryAfter <= 0 {
			retryAfter = instanceCooldown
		}
		s.coolDownLocked(ticket.ChuteID, ticket.InstanceID, now.Add(retryAfter))
	}
}

func (s *poolState) coolDownLocked(chuteID, instanceID string, until time.Time) {
	cooldowns := s.cooldowns[chuteID]
	if cooldowns == nil {
		cooldowns = make(map[string]time.Time)
		s.cooldowns[chuteID] = cooldowns
	}
	if _, exists := cooldowns[instanceID]; !exists && len(cooldowns) >= maximumInstancesPerChute {
		var oldestID string
		var oldest time.Time
		for id, candidate := range cooldowns {
			if oldestID == "" || candidate.Before(oldest) {
				oldestID, oldest = id, candidate
			}
		}
		delete(cooldowns, oldestID)
	}
	cooldowns[instanceID] = until
}

func (s *poolState) clearInstanceTicketsLocked(chuteID, instanceID string) {
	if pool := s.pools[chuteID]; pool != nil {
		if tickets := pool.Instances[instanceID]; tickets != nil {
			s.diagnostics.chute(chuteID).ticketsDiscarded.Add(uint64(len(tickets.Values)))
		}
		delete(pool.Instances, instanceID)
		s.rebuildOrderLocked(pool)
	}
}

// Account for expiry before classifying the remaining unused tickets as discarded.
func (s *poolState) discardPoolLocked(chuteID string, now time.Time) {
	s.pruneLocked(chuteID, now)
	var discarded uint64
	for _, tickets := range poolInstances(s.pools[chuteID]) {
		discarded += uint64(len(tickets.Values))
	}
	if discarded > 0 {
		s.diagnostics.chute(chuteID).ticketsDiscarded.Add(discarded)
	}
	delete(s.pools, chuteID)
}

func (s *poolState) pruneLocked(chuteID string, now time.Time) {
	var expired uint64
	if pool := s.pools[chuteID]; pool != nil {
		for instanceID, tickets := range pool.Instances {
			if tickets == nil {
				delete(pool.Instances, instanceID)
				continue
			}
			kept := tickets.Values[:0]
			for _, ticket := range tickets.Values {
				if now.Before(ticket.ExpiresAt) {
					kept = append(kept, ticket)
				} else {
					expired++
				}
			}
			tickets.Values = kept
			if len(tickets.Values) == 0 {
				delete(pool.Instances, instanceID)
			}
		}
		if len(pool.Instances) == 0 {
			delete(s.pools, chuteID)
		} else {
			s.rebuildOrderLocked(pool)
		}
	}
	if expired > 0 {
		s.diagnostics.chute(chuteID).ticketsExpired.Add(expired)
	}
	for instanceID, verification := range s.verified[chuteID] {
		if !now.Before(verification.ValidUntil) {
			delete(s.verified[chuteID], instanceID)
		}
	}
	for instanceID, until := range s.cooldowns[chuteID] {
		if !now.Before(until) {
			delete(s.cooldowns[chuteID], instanceID)
		}
	}
}

func (s *poolState) rebuildOrderLocked(pool *ticketPool) {
	if pool == nil {
		return
	}
	pool.Order = pool.Order[:0]
	for instanceID := range pool.Instances {
		pool.Order = append(pool.Order, instanceID)
	}
	sort.Strings(pool.Order)
	if len(pool.Order) == 0 {
		pool.Cursor = 0
	} else {
		pool.Cursor %= len(pool.Order)
	}
}

func (s *poolState) health() map[string]poolHealth {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	chuteIDs := make(map[string]struct{})
	for chuteID := range s.pools {
		chuteIDs[chuteID] = struct{}{}
	}
	for chuteID := range s.verified {
		chuteIDs[chuteID] = struct{}{}
	}
	for chuteID := range s.refillState {
		chuteIDs[chuteID] = struct{}{}
	}
	result := make(map[string]poolHealth, len(chuteIDs))
	for chuteID := range chuteIDs {
		activity := s.activity[chuteID]
		target := ModelTarget{}
		if activity != nil {
			target = activity.Target
		}
		if validModelTarget(target) {
			s.syncVerifiedLocked(target, now)
		}
		s.pruneLocked(chuteID, now)
		state := poolHealth{
			CredentialPools:     1,
			cooldownInstanceIDs: make(map[string]struct{}),
		}
		// A customer's credential that Chutes refused is the customer's to fix, not a fault of
		// the chute.
		if refill := s.refillState[chuteID]; refill != nil && now.Before(refill.NotBefore) &&
			(s.managed || !credentialRefused(refill.LastError)) {
			state.CredentialPoolsInRefillBackoff = 1
			if s.managed {
				remaining := refill.NotBefore.Sub(now)
				state.ManagedRefillBackoffSeconds = max(1, int64((remaining+time.Second-1)/time.Second))
			}
		}
		if s.pools[chuteID] != nil {
			for _, tickets := range s.pools[chuteID].Instances {
				state.PooledTickets += len(tickets.Values)
			}
			var nearestExpiry time.Time
			if validModelTarget(target) {
				state.UsableTickets, nearestExpiry = s.usablePoolStateLocked(target, now)
			}
			if state.UsableTickets > 0 && !nearestExpiry.IsZero() {
				state.NearestTicketExpirySeconds = max(0, int64(nearestExpiry.Sub(now).Seconds()))
			}
			if s.managed {
				state.ManagedUsableTickets = state.UsableTickets
			}
		}
		for instanceID, until := range s.cooldowns[chuteID] {
			if now.Before(until) {
				state.cooldownInstanceIDs[instanceID] = struct{}{}
			}
		}
		state.CooldownInstances = len(state.cooldownInstanceIDs)
		result[chuteID] = state
	}
	return result
}

func aggregatePoolHealth(states []*poolState) map[string]poolHealth {
	result := make(map[string]poolHealth)
	for _, pools := range states {
		if pools == nil {
			continue
		}
		for chuteID, source := range pools.health() {
			target := result[chuteID]
			target.CredentialPools += source.CredentialPools
			target.CredentialPoolsInRefillBackoff += source.CredentialPoolsInRefillBackoff
			target.UsableTickets += source.UsableTickets
			target.PooledTickets += source.PooledTickets
			// One pool is the managed one, so these two are its values.
			target.ManagedUsableTickets += source.ManagedUsableTickets
			target.ManagedRefillBackoffSeconds += source.ManagedRefillBackoffSeconds
			if source.NearestTicketExpirySeconds > 0 &&
				(target.NearestTicketExpirySeconds == 0 || source.NearestTicketExpirySeconds < target.NearestTicketExpirySeconds) {
				target.NearestTicketExpirySeconds = source.NearestTicketExpirySeconds
			}
			if target.cooldownInstanceIDs == nil {
				target.cooldownInstanceIDs = make(map[string]struct{})
			}
			for instanceID := range source.cooldownInstanceIDs {
				target.cooldownInstanceIDs[instanceID] = struct{}{}
			}
			target.CooldownInstances = len(target.cooldownInstanceIDs)
			result[chuteID] = target
		}
	}
	return result
}
