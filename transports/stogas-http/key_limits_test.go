package stogashttp

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
)

// Claude Desktop shows one spend limit, so it gets the one that stops its user first. The answers
// are those of its documentation (https://claude.com/docs/third-party/claude-desktop/gateway-spend-limits).
func TestClaudeUsageShowsTheFullestSpendLimit(t *testing.T) {
	reset := time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)
	limit := func(unit, maximum, used, held string) billing.KeyLimit {
		return billing.KeyLimit{Measure: "usd", Maximum: maximum, Used: used, Held: held, ResetAt: &reset, Per: &billing.KeyLimitPeriod{Count: 1, Unit: unit}}
	}
	monthly := func(changes ...func(*billing.KeyLimit)) billing.KeyLimit {
		limit := limit("month", "500", "271.4", "0")
		for _, change := range changes {
			change(&limit)
		}
		return limit
	}
	const none = `{"limits":[]}`
	const documented = `{"limits":[{"kind":"spend","group":"monthly","percent":54,"resets_at":"2027-02-01T00:00:00Z","is_active":true}],` +
		`"extra_usage":{"is_enabled":true,"monthly_limit":50000,"used_credits":27140,"utilization":54,"currency":"USD"}}`
	for name, test := range map[string]struct {
		limits []billing.KeyLimit
		want   string
	}{
		"no limit":                   {nil, none},
		"one a month":                {[]billing.KeyLimit{monthly()}, documented},
		"the fullest of three":       {[]billing.KeyLimit{limit("week", "100", "10", "0"), monthly(), limit("day", "20", "1", "0")}, documented},
		"the broadest of equal ones": {[]billing.KeyLimit{monthly(), limit("day", "5", "2.714", "0")}, documented},
		"what running requests hold": {[]billing.KeyLimit{limit("day", "0.5", "0.014", "0.125")},
			`{"limits":[{"kind":"spend","group":"daily","percent":27,"resets_at":"2027-02-01T00:00:00Z","is_active":true}],` +
				`"extra_usage":{"is_enabled":true,"monthly_limit":50,"used_credits":14,"utilization":27,"currency":"USD"}}`},
		"almost full": {[]billing.KeyLimit{limit("week", "1000", "999.999", "0")},
			`{"limits":[{"kind":"spend","group":"weekly","percent":99,"resets_at":"2027-02-01T00:00:00Z","is_active":true}],` +
				`"extra_usage":{"is_enabled":true,"monthly_limit":100000,"used_credits":100000,"utilization":99,"currency":"USD"}}`},
		"overrun": {[]billing.KeyLimit{limit("day", "1", "1.25", "0")},
			`{"limits":[{"kind":"spend","group":"daily","percent":100,"resets_at":"2027-02-01T00:00:00Z","is_active":true}],` +
				`"extra_usage":{"is_enabled":true,"monthly_limit":100,"used_credits":125,"utilization":100,"currency":"USD"}}`},
		"no spending allowed": {[]billing.KeyLimit{limit("day", "0", "0", "0")},
			`{"limits":[{"kind":"spend","group":"daily","percent":100,"resets_at":"2027-02-01T00:00:00Z","is_active":true}],` +
				`"extra_usage":{"is_enabled":true,"monthly_limit":0,"used_credits":0,"utilization":100,"currency":"USD"}}`},
		// An allowance that comes back steadily has no time at which it resets.
		"a steady refill": {[]billing.KeyLimit{monthly(func(l *billing.KeyLimit) { l.ResetAt = nil })},
			`{"limits":[{"kind":"spend","group":"monthly","percent":54,"is_active":true}],` +
				`"extra_usage":{"is_enabled":true,"monthly_limit":50000,"used_credits":27140,"utilization":54,"currency":"USD"}}`},
		"limits without a place": {[]billing.KeyLimit{
			monthly(func(l *billing.KeyLimit) { l.Per = nil }),
			monthly(func(l *billing.KeyLimit) { l.Per.Count = 3 }),
			monthly(func(l *billing.KeyLimit) { l.Conditional = true }),
			monthly(func(l *billing.KeyLimit) { l.Measure = "inputUsd" }),
			monthly(func(l *billing.KeyLimit) { l.Measure = "tokens" }),
			limit("hour", "1", "0.5", "0"), limit("year", "1", "0.5", "0"),
		}, none},
	} {
		got, err := json.Marshal(claudeUsageOf(test.limits))
		if err != nil || string(got) != test.want {
			t.Errorf("%s: %s, %v, want %s", name, got, err, test.want)
		}
	}
}

// Both answers need a key that works, and say why it does not in the words of every request.
func TestKeyLimitsNeedAKey(t *testing.T) {
	for _, path := range []string{keyLimitsPath, claudeUsagePath} {
		for _, test := range []struct {
			name    string
			headers map[string]string
			status  int
			code    string
		}{
			{"no key", nil, http.StatusUnauthorized, "invalid_api_key"},
			{"two keys", map[string]string{"Authorization": "Bearer a", "X-Api-Key": "b"}, http.StatusBadRequest, "invalid_request"},
			// Without a runtime, a valid request stops when it needs the key's settings.
			{"a key", map[string]string{"Authorization": "Bearer a"}, http.StatusServiceUnavailable, "gateway_unavailable"},
		} {
			ctx := newTestRequest(t)
			testRequestURI(ctx, path)
			ctx.request.Method = http.MethodGet
			for name, value := range test.headers {
				ctx.request.Header.Set(name, value)
			}
			server := &Server{memory: newRequestMemoryAdmission()}
			server.dispatch(ctx)
			var body struct{ Error struct{ Code string } }
			response := testResponse(ctx)
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || response.Code != test.status || body.Error.Code != test.code {
				t.Errorf("%s with %s: %d %s, want %d %s", path, test.name, response.Code, body.Error.Code, test.status, test.code)
			}
		}
	}
}
