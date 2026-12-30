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

type retryableBillingTestError struct{ delay time.Duration }

func (e retryableBillingTestError) Error() string             { return billing.ErrRateLimit.Error() }
func (e retryableBillingTestError) Unwrap() error             { return billing.ErrRateLimit }
func (e retryableBillingTestError) RetryAfter() time.Duration { return e.delay }

func TestBillingRefusalsTellClientsWhenToRetry(t *testing.T) {
	for _, tc := range []struct {
		name, retry string
		err         error
		want        []string
	}{
		{"short wait", "", retryableBillingTestError{25 * time.Millisecond}, []string{"1", "2"}},
		{"one second", "", retryableBillingTestError{time.Second}, []string{"1", "2"}},
		{"just over a second", "", retryableBillingTestError{time.Second + time.Nanosecond}, []string{"2", "3"}},
		{"under a minute", "", retryableBillingTestError{59 * time.Second}, []string{"59", "60"}},
		{"a minute", "", retryableBillingTestError{59*time.Second + time.Millisecond}, []string{"60"}},
		{"over a minute", "false", retryableBillingTestError{90 * time.Second}, []string{"90"}},
		{"no wait", "false", billing.ErrRateLimit, []string{""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen := map[string]bool{}
			// Each wait of a spread is missed by all 64 draws with chance 2⁻⁶⁴.
			for range 64 {
				ctx := newTestRequest(t)
				s := &Server{}
				s.writeBillingError(ctx, fmt.Errorf("internal detail: %w", tc.err))
				header := ctx.writer.Header()
				if testResponse(ctx).Code != 429 || header.Get("X-Should-Retry") != tc.retry {
					t.Fatalf("response = %d %s, X-Should-Retry = %q", testResponse(ctx).Code, testResponse(ctx).Body.Bytes(), header.Get("X-Should-Retry"))
				}
				seen[header.Get("Retry-After")] = true
				var body struct {
					Error struct{ Code, Type, Message string }
				}
				if err := json.Unmarshal(testResponse(ctx).Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if body.Error.Code != "rate_limit_exceeded" || body.Error.Type != "rate_limit_error" || body.Error.Message != billing.ErrRateLimit.Message {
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
