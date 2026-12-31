package stogashttp

import (
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
)

const (
	keyLimitsPath   = "/v1/key/limits"
	claudeUsagePath = "/api/oauth/usage"
)

// keyLimits lists the limits that count the requests of the key that asks, with what each has left,
// so that an application can slow down or warn before a request is refused.
func (s *Server) keyLimits(ctx *requestContext) {
	if limits, ok := s.readKeyLimits(ctx); ok {
		s.writeJSON(ctx, http.StatusOK, struct {
			Limits []billing.KeyLimit `json:"limits"`
		}{limits})
	}
}

// claudeUsage answers Claude Desktop, which asks its gateway for the limits of a user who signed in
// (https://claude.com/docs/third-party/claude-desktop/gateway-spend-limits).
func (s *Server) claudeUsage(ctx *requestContext) {
	if limits, ok := s.readKeyLimits(ctx); ok {
		s.writeJSON(ctx, http.StatusOK, claudeUsageOf(limits))
	}
}

// readKeyLimits reads the limits of a key that may send requests now and from there. So a stranger
// with the secret of a key that only works in one network learns nothing.
func (s *Server) readKeyLimits(ctx *requestContext) ([]billing.KeyLimit, bool) {
	if !s.requireAdmission(ctx) {
		return nil, false
	}
	credential, ok := s.requireAPIKey(ctx)
	if !ok {
		return nil, false
	}
	config, err := s.keyConfigForCredential(credential, true, ctx.share.outside)
	if err != nil {
		s.writeBillingError(ctx, err)
		return nil, false
	}
	if err := refuseArrival(config, s.arrival(ctx, credential), time.Now()); err != nil {
		s.writeLocalError(ctx, err)
		return nil, false
	}
	limits, err := s.runtime.Billing().KeyLimits(ctx.request.Context(), config.Claims)
	if err != nil {
		s.writeBillingError(ctx, err)
		return nil, false
	}
	ctx.writer.Header().Set("Cache-Control", "no-store")
	return limits, true
}

type claudeUsage struct {
	Limits     []claudeLimit     `json:"limits"`
	ExtraUsage *claudeExtraUsage `json:"extra_usage,omitempty"`
}

type claudeLimit struct {
	Kind     string     `json:"kind"`
	Group    string     `json:"group"`
	Percent  int64      `json:"percent"`
	ResetsAt *time.Time `json:"resets_at,omitempty"`
	IsActive bool       `json:"is_active"`
}

// claudeExtraUsage holds the amounts of the spend limit in cents, whatever its period.
type claudeExtraUsage struct {
	IsEnabled    bool   `json:"is_enabled"`
	MonthlyLimit int64  `json:"monthly_limit"`
	UsedCredits  int64  `json:"used_credits"`
	Utilization  int64  `json:"utilization"`
	Currency     string `json:"currency"`
}

var claudeGroups = map[string]string{"day": "daily", "week": "weekly", "month": "monthly"}

// claudeUsageOf picks the one spend limit that Claude Desktop shows, which is for a day, a week or a
// month: the one with the smallest share left, and of equal ones the broadest, which comes first. A
// limit that counts only some requests would look like the whole budget, so it stays out.
func claudeUsageOf(limits []billing.KeyLimit) claudeUsage {
	usage := claudeUsage{Limits: []claudeLimit{}}
	fullest := -1.0
	for _, limit := range limits {
		if limit.Measure != "usd" || limit.Conditional || limit.Per == nil || limit.Per.Count != 1 {
			continue
		}
		group := claudeGroups[limit.Per.Unit]
		maximum, spent := dollars(limit.Maximum), dollars(limit.Used)+dollars(limit.Held)
		percent := 100.0
		if spent < maximum {
			percent = spent * 100 / maximum
		}
		if group == "" || percent <= fullest {
			continue
		}
		fullest = percent
		usage.Limits = []claudeLimit{{Kind: "spend", Group: group, Percent: int64(percent), ResetsAt: limit.ResetAt, IsActive: true}}
		usage.ExtraUsage = &claudeExtraUsage{IsEnabled: true, MonthlyLimit: cents(maximum), UsedCredits: cents(spent), Utilization: int64(percent), Currency: "USD"}
	}
	return usage
}

// dollars reads an amount for display. PostgreSQL writes nothing but decimals.
func dollars(amount string) float64 {
	value, _ := strconv.ParseFloat(amount, 64)
	return value
}

func cents(dollars float64) int64 { return int64(math.Round(dollars * 100)) }
