package billing

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// retryAfterError tells the caller when a refusal ends. RetryAfter survives
// public error wrapping and encrypted HTTP responses.
type retryAfterError struct {
	error
	delay time.Duration
}

// RateLimited refuses a request for wait with the answer of the local buckets.
func RateLimited(wait time.Duration) error { return &retryAfterError{ErrRateLimit, wait} }

func (e *retryAfterError) Unwrap() error             { return e.error }
func (e *retryAfterError) RetryAfter() time.Duration { return e.delay }

const (
	// After PostgreSQL refuses a credential's request, this gateway refuses the
	// credential's next requests from memory for this long. The pause stays the
	// same however often PostgreSQL refuses, so a client that retries keeps the
	// full rate that its limits allow.
	refusalHoldBack = 25 * time.Millisecond
	// A secret that PostgreSQL refused, because its key was deleted, left its
	// folder or got a new secret, keeps its valid signature. This gateway refuses
	// the secret for a minute without asking PostgreSQL, so its holder cannot
	// spend the organization's local request allowance.
	refusedAPIKeyDuration = time.Minute
)

// keyRefusals are the database refusals that every request of an API key gets,
// whatever it asks: its organization's restriction, an oversized configuration,
// and a disabled or expired scope other than a credential's, which every pair
// shares (PairRefused). Memory repeats them during the hold-back, so a client
// never reads one as a rate limit to retry. A balance, a limit or a credential
// can refuse one request and pass another.
var keyRefusals = func() map[string]*RequestError {
	refusals := map[string]*RequestError{
		ErrOrganizationRestricted.Code: ErrOrganizationRestricted,
		ErrAPIKeyConfigSize.Code:       ErrAPIKeyConfigSize,
	}
	for code, refusal := range policyResultErrors {
		if !strings.HasPrefix(code, "credential_") && (strings.HasSuffix(code, "_disabled") || strings.HasSuffix(code, "_expired")) {
			refusals[code] = refusal
		}
	}
	return refusals
}()

// callerAdmissionKey names the credential that refusals apply to: the verified
// API key secret, or the dashboard actor's session. Sibling keys, a key's
// replaced secret and other sessions never share it; aggregate organization
// admission is separate.
func callerAdmissionKey(claims *APIKeyClaims, token *TokenCredential) string {
	if token != nil {
		return tokenAdmissionKey(token)
	}
	if claims != nil {
		return claims.admissionKey
	}
	return ""
}

// RecordRefusal remembers a verified credential's request that PostgreSQL
// refused. The transport reports a request once, after its last pair, and
// only if no pair was admitted, so a refusal that another pair passes holds
// nothing back. Other rejections cost no database call and hold nothing back.
func (s *Service) RecordRefusal(claims *APIKeyClaims, token *TokenCredential, code string) {
	if s == nil || !refusalCodes[code] {
		return
	}
	key := callerAdmissionKey(claims, token)
	// An API key or a workload's token names one key, so that key's refusals repeat. A dashboard
	// session can select other keys, so its hold-back stays generic.
	if key != "" && (token == nil || token.WorkloadIdentityID != "") {
		for _, refusal := range []*RequestError{ErrInvalidAPIKey, ErrAPIKeyOldSecret} {
			if code == refusal.Code {
				s.refusals.record(key, refusal, refusedAPIKeyDuration, time.Now())
				return
			}
		}
		if refusal := keyRefusals[code]; refusal != nil {
			s.refusals.record(key, refusal, refusalHoldBack, time.Now())
			return
		}
	}
	s.refusals.record(key, nil, refusalHoldBack, time.Now())
}

// unknownKeyResult is PostgreSQL's answer for a key ID that it does not hold,
// such as a deleted key's.
const unknownKeyResult = "unknown_key"

// noteUnknownKey remembers a key ID that PostgreSQL does not hold for as long
// as memory repeats the refusal of its secret. No account can read a rejection
// of such a key and settlement stores none, so its rejections take no place in
// the signed log, where each would add a signed head and a stored batch.
func (s *Service) noteUnknownKey(result, keyID string) {
	if result == unknownKeyResult {
		s.unknownKeys.record(keyID, ErrInvalidAPIKey, refusedAPIKeyDuration, time.Now())
	}
}

type refusal struct {
	until time.Time
	// err is the refusal that memory repeats, or nil for the generic hold-back,
	// since other refusals can depend on the request.
	err *RequestError
}

type refusalShard struct {
	mu      sync.Mutex
	entries map[string]refusal
}

type refusalCache struct {
	hits    atomic.Uint64
	lookups atomic.Uint64
	shards  [localAdmissionShards]refusalShard
}

func (c *refusalCache) get(key string, now time.Time) error {
	if key == "" {
		return nil
	}
	c.lookups.Add(1)
	shard := &c.shards[localAdmissionShard(key)]
	shard.mu.Lock()
	entry := shard.entries[key]
	shard.mu.Unlock()
	if !now.Before(entry.until) {
		return nil
	}
	c.hits.Add(1)
	if entry.err != nil {
		return entry.err
	}
	return &retryAfterError{ErrRateLimit, entry.until.Sub(now)}
}

// record keeps a current refusal until it ends, so requests that memory or a
// concurrent statement refused cannot extend it.
func (c *refusalCache) record(key string, err *RequestError, duration time.Duration, now time.Time) {
	if key == "" {
		return
	}
	shard := &c.shards[localAdmissionShard(key)]
	shard.mu.Lock()
	defer shard.mu.Unlock()
	entry, exists := shard.entries[key]
	if exists && now.Before(entry.until) {
		return
	}
	if shard.entries == nil {
		shard.entries = make(map[string]refusal)
	}
	if !exists && len(shard.entries) >= localAdmissionEntriesPerShard {
		for other := range shard.entries {
			delete(shard.entries, other)
			break
		}
	}
	shard.entries[key] = refusal{now.Add(duration), err}
}
