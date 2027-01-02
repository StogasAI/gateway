package billing

import (
	"crypto/sha512"
	"encoding/json"
	"errors"
	"math/big"
	"sync"
	"sync/atomic"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/money"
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
	// This gateway repeats a refusal of PostgreSQL for this long to the requests
	// that PostgreSQL would refuse as well. The pause stays the same however
	// often PostgreSQL refuses, so a client that retries keeps the full rate that
	// its limits allow.
	refusalHoldBack = 25 * time.Millisecond
	// A secret that PostgreSQL refused, because its key was deleted, left its
	// folder or got a new secret, keeps its valid signature. This gateway refuses
	// the secret for a minute without asking PostgreSQL, so its holder cannot
	// spend the organization's local request allowance.
	refusedAPIKeyDuration = time.Minute
)

// callerKey names who sends a request and the API key that it uses, as the
// cache of the key's settings does. Sibling keys, a key's replaced secret, other
// sessions and a session's other keys never share it.
func callerKey(claims *APIKeyClaims, token *TokenCredential) string {
	if token != nil {
		return tokenConfigCacheKey(token)
	}
	if claims != nil {
		return claims.admissionKey
	}
	return ""
}

// rememberCaller repeats PostgreSQL's refusal to every request of a caller, as
// PostgreSQL does. The organization is restricted or over its request rate, the
// key or a resource that it belongs to is disabled or expired, or the secret is
// no longer the key's.
func (s *Service) rememberCaller(caller string, err error) {
	duration := refusalHoldBack
	if errors.Is(err, ErrInvalidAPIKey) || errors.Is(err, ErrAPIKeyOldSecret) {
		duration = refusedAPIKeyDuration
	}
	s.refusals.record(caller, nil, err, duration, time.Now())
}

// judged is PostgreSQL's answer to an authorization. A refusal that another
// deployment and credential pair can pass, such as a limit's or the balance's,
// is repeated only to requests like the refused one that ask for as much. So is
// the platform rate's to a request of the gateway's own, which gets only what
// clients leave.
func (s *Service) judged(p *pendingAuthorization, row authorizeRow) authorizationOutcome {
	err := authorizationResultError(row.Result, row.WaitMS, refusedBy(row.Result, row.RefusingID, row.LimitName, row.LimitEach),
		limitUse{derefString(row.LimitUsed), derefString(row.LimitMaximum)})
	if databaseRefusals[row.Result] != nil {
		if PairRefused(err) || p.arguments.ActiveUntil == nil && errors.Is(err, ErrPlatformRateLimit) {
			s.refusals.record(p.kind, p.asks, err, refusalHoldBack, time.Now())
		} else {
			s.rememberCaller(p.caller, err)
		}
	}
	return authorizationOutcome{row: row, refusal: err, sent: true}
}

// kind names the requests that PostgreSQL judges alike when they ask for the
// same amounts: those with the same caller, settings, credential, target and
// limits.
func (a *authorizationArguments) kind() (string, error) {
	alike := *a
	alike.RequestID, alike.HoldID, alike.ProductKey, alike.HoldParamsHash = "", "", "", ""
	alike.ExpiresAt, alike.AuthorizeBefore = time.Time{}, time.Time{}
	if alike.ActiveUntil != nil {
		alike.ActiveUntil = &time.Time{}
	}
	alike.EstimatedUpstreamCostUSD, alike.EstimatedInputCostUSD, alike.InputTextBytes = "", "", 0
	alike.ReservedInputTokens, alike.ReservedOutputTokens, alike.ReservedReasoningTokens = 0, 0, 0
	encoded, err := json.Marshal(&alike)
	digest := sha512.Sum512(encoded)
	return string(digest[:]), err
}

// amounts are what a request asks for, in a fixed order. Where a limit or the
// balance has no room for some amounts, it has none for larger ones.
type amounts [7]*big.Int

func (a *authorizationArguments) amounts() (*amounts, error) {
	cost, err := ParseUSD(a.EstimatedUpstreamCostUSD)
	if err != nil {
		return nil, err
	}
	inputCost, err := ParseUSD(a.EstimatedInputCostUSD)
	if err != nil {
		return nil, err
	}
	return &amounts{
		cost.ScaledInt(), inputCost.ScaledInt(), new(money.USD).Sub(cost, inputCost).ScaledInt(),
		big.NewInt(a.ReservedInputTokens), big.NewInt(a.ReservedOutputTokens), big.NewInt(a.ReservedReasoningTokens),
		big.NewInt(a.InputTextBytes),
	}, nil
}

// within reports whether other is at least as much in every amount.
func (a *amounts) within(other *amounts) bool {
	for i := range a {
		if a[i].Cmp(other[i]) > 0 {
			return false
		}
	}
	return true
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
		s.unknownKeys.record(keyID, nil, ErrInvalidAPIKey, refusedAPIKeyDuration, time.Now())
	}
}

type refusal struct {
	until time.Time
	err   error
	// asked is what the refused request asked for, or nil when no request passes.
	asked *amounts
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

// get returns the current refusal under key of a request that asked for no more
// than asks, which is nil where refusals hold for every request.
func (c *refusalCache) get(key string, asks *amounts, now time.Time) error {
	if key == "" {
		return nil
	}
	c.lookups.Add(1)
	shard := &c.shards[localAdmissionShard(key)]
	shard.mu.Lock()
	entry := shard.entries[key]
	shard.mu.Unlock()
	if !entry.answers(asks, now) {
		return nil
	}
	c.hits.Add(1)
	return entry.err
}

func (r refusal) answers(asks *amounts, now time.Time) bool {
	return now.Before(r.until) && (r.asked == nil || r.asked.within(asks))
}

// record keeps a current refusal that already answers the request until it ends,
// so requests that a concurrent statement refused cannot extend it.
func (c *refusalCache) record(key string, asked *amounts, err error, duration time.Duration, now time.Time) {
	if key == "" {
		return
	}
	shard := &c.shards[localAdmissionShard(key)]
	shard.mu.Lock()
	defer shard.mu.Unlock()
	entry, exists := shard.entries[key]
	if exists && entry.answers(asked, now) {
		return
	}
	if shard.entries == nil {
		shard.entries = make(map[string]refusal)
	}
	if !exists {
		evictLocalAdmissionEntry(shard.entries)
	}
	shard.entries[key] = refusal{now.Add(duration), err, asked}
}
