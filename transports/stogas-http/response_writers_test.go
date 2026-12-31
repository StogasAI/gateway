package stogashttp

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

func TestBillingRefusalsTellClientsWhenToRetry(t *testing.T) {
	for _, tc := range []struct {
		name, retry string
		err         error
		want        []string
	}{
		{"short wait", "", waitRefusal{billing.ErrRateLimit, 25 * time.Millisecond}, []string{"1", "2"}},
		{"one second", "", waitRefusal{billing.ErrRateLimit, time.Second}, []string{"1", "2"}},
		{"just over a second", "", waitRefusal{billing.ErrRateLimit, time.Second + time.Nanosecond}, []string{"2", "3"}},
		{"under a minute", "", waitRefusal{billing.ErrRateLimit, 59 * time.Second}, []string{"59", "60"}},
		{"a minute", "", waitRefusal{billing.ErrRateLimit, 59*time.Second + time.Millisecond}, []string{"60"}},
		{"over a minute", "false", waitRefusal{billing.ErrRateLimit, 90 * time.Second}, []string{"90"}},
		{"no wait", "false", billing.ErrRateLimit, []string{""}},
		// SDKs repeat a 402 only when they are told to.
		{"payment, short wait", "true", waitRefusal{billing.ErrBalanceHeld, 0}, []string{"1", "2"}},
		{"payment, a minute", "true", waitRefusal{billing.ErrBalanceHeld, time.Minute}, []string{"60"}},
		{"payment, over a minute", "false", waitRefusal{billing.ErrBalanceHeld, time.Hour}, []string{"3600"}},
		{"payment, no wait", "false", billing.ErrInsufficientBalance, []string{""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen := map[string]bool{}
			refusal, _ := errors.AsType[*billing.RequestError](tc.err)
			kind := map[int]string{402: "billing_error", 429: "rate_limit_error"}[refusal.StatusCode()]
			// Each wait of a spread is missed by all 64 draws with chance 2⁻⁶⁴.
			for range 64 {
				ctx := newTestRequest(t)
				s := &Server{}
				s.writeBillingError(ctx, fmt.Errorf("internal detail: %w", tc.err))
				header := ctx.writer.Header()
				if testResponse(ctx).Code != refusal.StatusCode() || header.Get("X-Should-Retry") != tc.retry {
					t.Fatalf("response = %d %s, X-Should-Retry = %q", testResponse(ctx).Code, testResponse(ctx).Body.Bytes(), header.Get("X-Should-Retry"))
				}
				seen[header.Get("Retry-After")] = true
				var body struct {
					Error struct{ Code, Type, Message string }
				}
				if err := json.Unmarshal(testResponse(ctx).Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if body.Error.Code != refusal.Code || body.Error.Type != kind || body.Error.Message != refusal.Message {
					t.Fatalf("wrong public error: %s", testResponse(ctx).Body.Bytes())
				}
			}
			want := map[string]bool{}
			for _, value := range tc.want {
				want[value] = true
			}
			if !maps.Equal(seen, want) {
				t.Fatalf("Retry-After values = %v, want %v", seen, tc.want)
			}
		})
	}
}

// A pair that the plan refused can carry its credential's wait, which its
// answer passes on as the gateway's own refusals do.
func TestCatalogRefusalPassesOnItsWait(t *testing.T) {
	refusal := func(wait time.Duration) error {
		public := stogas.PublicBillingErrorFor(billing.ErrRateLimit)
		apiErr := catalog.APIError{Code: public.Code, StatusCode: public.StatusCode, Type: public.Type, Message: public.Message}
		if wait == 0 {
			return errors.Join(billing.ErrRateLimit, apiErr)
		}
		return errors.Join(waitRefusal{billing.ErrRateLimit, wait}, apiErr)
	}
	for _, tc := range []struct {
		name       string
		err        error
		retryAfter []string
		final      bool
	}{
		{"a short wait", refusal(5 * time.Second), []string{"5", "6"}, false},
		{"a wait over a minute", refusal(2 * time.Minute), []string{"120"}, true},
		{"no wait", refusal(0), []string{""}, true},
		{"not a refusal", catalog.ErrModelUnavailable, []string{""}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := catalogErrorResponse(tc.err)
			if !slices.Contains(tc.retryAfter, response.retryAfter) || response.final != tc.final {
				t.Fatalf("Retry-After %q, final %v", response.retryAfter, response.final)
			}
		})
	}
}
