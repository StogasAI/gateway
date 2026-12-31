package billing

import (
	"context"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// KeyLimit is a limit that counts a key's requests, with the usage now. It names the scope of the
// policy that sets it but not whose policy that is, because a key may not read which it has.
type KeyLimit struct {
	Scope policy.Scope `json:"scope"`
	Name  string       `json:"name"`
	// Each is set for a limit for each folder, member or key, and the usage is that of the key's.
	Each string `json:"each,omitempty"`
	// Conditional limits count only the requests that match their condition.
	Conditional bool   `json:"conditional"`
	Measure     string `json:"measure"`
	// Per is empty for a lifetime limit and for concurrent requests.
	Per             *KeyLimitPeriod `json:"per"`
	Maximum         string          `json:"maximum"`
	Used            string          `json:"used"`
	Held            string          `json:"held"`
	Available       string          `json:"available"`
	RefillPerSecond *string         `json:"refillPerSecond"`
	WindowStart     *time.Time      `json:"windowStart"`
	ResetAt         *time.Time      `json:"resetAt"`
}

type KeyLimitPeriod struct {
	Count    int        `json:"count"`
	Unit     string     `json:"unit"`
	Refill   string     `json:"refill"`
	Anchor   *time.Time `json:"anchor"`
	TimeZone *string    `json:"timeZone"`
}

// KeyLimits reads the limits that count the key's requests. PostgreSQL does not check the key again,
// so the caller has just read its settings, and claims come from them.
func (s *Service) KeyLimits(ctx context.Context, claims *APIKeyClaims) ([]KeyLimit, error) {
	if s == nil || s.db == nil || claims == nil {
		return nil, ErrGatewayUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, keyConfigFetchTimeout)
	defer cancel()
	var limits []KeyLimit
	err := s.queryForTool(ctx, s.keyLimitsQuery, []any{claims.KeyID, claims.OrganizationID}, &limits)
	return limits, err
}
