package billing

import (
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/policy"
)

func TestPolicyDenialsKeepTheirScopeAndHTTPMeaning(t *testing.T) {
	for _, test := range []struct {
		code   string
		status int
	}{
		{"folder_spend_limit", 402},
		{"role_rate_limited", 429},
		{"member_token_limit", 429},
		{"credential_concurrency_limit", 429},
		{"organization_expired", 403},
		{"folder_disabled", 403},
		{"key_token_limit", 429},
		{"key_configuration_too_large", 400},
		{"key_secret_rotated", 401},
	} {
		t.Run(test.code, func(t *testing.T) {
			var public *RequestError
			if !errors.As(authorizationResultError(test.code, nil, RefusedBy{}, limitUse{}), &public) || public.Code != test.code || public.StatusCode() != test.status {
				t.Fatalf("policy denial lost its public meaning: %#v", public)
			}
			if got := NormalizeStogasErrorCode(public.Code, public.StatusCode()); got != test.code {
				t.Fatalf("history code = %s", got)
			}
		})
	}
	if authorizationResultError("private_scope_spend_limit", nil, RefusedBy{}, limitUse{}) != nil || NormalizeStogasErrorCode("private_scope_spend_limit", 500) != "internal_error" {
		t.Fatal("an unrecognized scope entered the public error vocabulary")
	}
	// Another pair can serve a request whose Azure deployment is out of service.
	if !PairRefused(authorizationResultError("byok_target_unavailable", nil, RefusedBy{}, limitUse{})) {
		t.Fatal("an Azure target out of service stopped the request")
	}
}

// A refusal names its limit, because a scope can have several limits of one kind, and the policy of
// that limit, because a request can have several policies of one scope. The message leaves the
// policy to the record.
func TestRefusalsNameTheirPolicyAndLimit(t *testing.T) {
	id, name := "01a2a036-6561-77c1-98e0-c7bf45db905e", func(text string) *string { return &text }
	for _, test := range []struct {
		result      string
		limit, each *string
		scope       policy.Scope
		message     string
	}{
		{"role_token_limit", name("daily"), nil, policy.RoleScope, `Role token limit "daily" exceeded: 9 of 9 tokens used.`},
		{"key_rate_limited", name("rpm"), nil, policy.KeyScope, `API key request rate limit "rpm" exceeded: 9 of 9 requests used.`},
		{"member_concurrency_limit", name("parallel"), nil, policy.MemberScope, `Member concurrent request limit "parallel" exceeded: 9 of 9 requests running.`},
		{"credential_token_limit", name("daily"), nil, policy.CredentialScope, `Credential token limit "daily" exceeded: 9 of 9 tokens used.`},
		{"folder_spend_limit", name("monthly"), nil, policy.FolderScope, `Folder spend limit "monthly" exceeded: $9.00 of $9.00 used.`},
		{"role_spend_limit", name("monthly"), name("member"), policy.RoleScope, `Role spend limit "monthly" exceeded for this member: $9.00 of $9.00 used.`},
		{"organization_token_limit", name("daily"), name("folder"), policy.OrganizationScope, `Organization token limit "daily" exceeded for this folder: 9 of 9 tokens used.`},
		{"organization_rate_limited", name("rpm"), name("key"), policy.OrganizationScope, `Organization request rate limit "rpm" exceeded for this API key: 9 of 9 requests used.`},
		{"folder_disabled", nil, nil, policy.FolderScope, "The folder of this API key is disabled."},
		{"folder_expired", nil, nil, policy.FolderScope, "The folder of this API key has expired."},
		{"key_disabled", nil, nil, policy.KeyScope, "This API key is disabled."},
	} {
		wait := int64(1000)
		err := authorizationResultError(test.result, &wait, refusedBy(test.result, &id, test.limit, test.each), limitUse{"9", "9"})
		want := RefusedBy{Policy: PolicyName{test.scope, id}, Limit: derefString(test.limit), Each: derefString(test.each)}
		var refusal *PolicyRefusal
		var public *RequestError
		if !errors.As(err, &refusal) || refusal.By != want || !errors.As(err, &public) ||
			public.Message != test.message || public.Code != test.result {
			t.Fatalf("%s = %v", test.result, err)
		}
		if test.limit == nil {
			continue
		}
		if !PairRefused(err) {
			t.Fatalf("%s is not a refusal of its pair", test.result)
		}
		// The shared refusal keeps its message for the requests of other limits.
		if policyResultErrors[test.result].Message == test.message {
			t.Fatalf("%s changed the shared refusal", test.result)
		}
	}
}

// A coding agent shows its user only the message, so it says how much is used and what a retry can
// expect, except a wait that clients sit out by themselves. In a bubble, time starts at midnight UTC
// on January 1, 2000.
func TestLimitRefusalsSayWhatIsUsedAndWhatARetryCanExpect(t *testing.T) {
	const minute, day = int64(60_000), int64(86_400_000)
	id, wait := "01a2a036-6561-77c1-98e0-c7bf45db905e", func(ms int64) *int64 { return &ms }
	for _, test := range []struct {
		result, limit, each, used, maximum string
		wait                               *int64
		message                            string
	}{
		{"key_spend_limit", "total", "", "50.0213", "50", nil,
			`API key spend limit "total" exceeded: $50.02 of $50.00 used. This limit does not reset.`},
		{"key_spend_limit", "monthly", "", "50", "50", wait(31 * day),
			`API key spend limit "monthly" exceeded: $50.00 of $50.00 used. Try again after Feb 1, 2000, 00:00 UTC.`},
		{"folder_token_limit", "monthly", "member", "1000000", "1000000", wait(31 * day),
			`Folder token limit "monthly" exceeded for this member: 1,000,000 of 1,000,000 tokens used. Try again after Feb 1, 2000, 00:00 UTC.`},
		{"organization_rate_limited", "rpm", "key", "60", "60", wait(minute),
			`Organization request rate limit "rpm" exceeded for this API key: 60 of 60 requests used.`},
		{"role_concurrency_limit", "parallel", "", "10", "10", wait(0),
			`Role concurrent request limit "parallel" exceeded: 10 of 10 requests running.`},

		// Some of the limit is left, which a smaller request can use.
		{"key_spend_limit", "total", "", "49.8", "50", nil,
			`This request could exceed the API key spend limit "total": $49.80 of $50.00 used. Send a smaller request or raise the limit.`},
		{"key_spend_limit", "total", "", "49.999999999", "50", nil,
			`This request could exceed the API key spend limit "total": $49.99 of $50.00 used. Send a smaller request or raise the limit.`},
		{"organization_spend_limit", "monthly", "folder", "1234567.899", "2000000", wait(31 * day),
			`This request could exceed the organization spend limit "monthly" for this folder: $1,234,567.89 of $2,000,000.00 used. Send a smaller request, or try again after Feb 1, 2000, 00:00 UTC.`},
		{"member_token_limit", "tpm", "", "9501", "10000", wait(12_000),
			`This request could exceed the member token limit "tpm": 9,501 of 10,000 tokens used.`},

		// A request above the whole limit does not pass after a reset either, and nothing passes a limit
		// of zero.
		{"key_spend_limit", "monthly", "", "50", "50", wait(neverFits),
			`API key spend limit "monthly" exceeded: $50.00 of $50.00 used. Raise the limit.`},
		{"credential_spend_limit", "total", "", "0", "0", wait(neverFits),
			`Credential spend limit "total" exceeded: $0.00 of $0.00 used. Raise the limit.`},

		// No use of the limit matters here.
		{"key_spend_limit", "daily", "", "0", "0.000001", wait(neverFits),
			`This request alone could exceed the API key spend limit "daily" of $0.000001. Send a smaller request or raise the limit.`},
		{"folder_token_limit", "daily", "member", "200", "10000", wait(neverFits),
			`This request alone could exceed the folder token limit "daily" of 10,000 for this member. Send a smaller request or raise the limit.`},
		{"credential_spend_limit", "monthly", "", "12.3", "50", wait(0),
			`Requests that are still running could use up the rest of the credential spend limit "monthly". Try again when they finish.`},

		// The time does not depend on whose clock is ahead, this gateway's or PostgreSQL's.
		{"key_spend_limit", "monthly", "", "50", "50", wait(31*day - 40),
			`API key spend limit "monthly" exceeded: $50.00 of $50.00 used. Try again after Feb 1, 2000, 00:00 UTC.`},
		{"key_spend_limit", "monthly", "", "50", "50", wait(31*day + 40),
			`API key spend limit "monthly" exceeded: $50.00 of $50.00 used. Try again after Feb 1, 2000, 00:00 UTC.`},
		{"key_spend_limit", "gradual", "", "0.1259", "0.125", wait(minute + 1000),
			`API key spend limit "gradual" exceeded: $0.125 of $0.125 used. Try again after Jan 1, 2000, 00:02 UTC.`},
		{"key_spend_limit", "long", "", "1", "1", wait(365_243 * day),
			`API key spend limit "long" exceeded: $1.00 of $1.00 used. Try again after Jan 1, 3000, 00:00 UTC.`},

		// Only a limit's refusal says any of it.
		{"platform_rate_limited", "", "", "", "", wait(31 * day), ErrPlatformRateLimit.Message},
	} {
		synctest.Test(t, func(t *testing.T) {
			var by RefusedBy
			if test.limit != "" {
				by = refusedBy(test.result, &id, &test.limit, &test.each)
			}
			err := authorizationResultError(test.result, test.wait, by, limitUse{test.used, test.maximum})
			var public *RequestError
			if !errors.As(err, &public) || public.Message != test.message {
				t.Fatalf("message = %q, want %q", public.Message, test.message)
			}
			// Whatever its status, a refusal has Retry-After when its wait ends.
			var retry interface{ RetryAfter() time.Duration }
			ends := test.wait != nil && *test.wait != neverFits
			if errors.As(err, &retry) != ends || ends && retry.RetryAfter() < 0 {
				t.Fatalf("%s has Retry-After: %t", test.message, !ends)
			}
		})
	}
}

// Credit that running requests hold comes back, so that refusal asks for a retry instead of funds
// alone. Another pair can cost less in both cases.
func TestBalanceRefusalsSayWhetherRunningRequestsHoldTheRest(t *testing.T) {
	held := int64(0)
	for _, test := range []struct {
		wait *int64
		want *RequestError
	}{{nil, ErrInsufficientBalance}, {&held, ErrBalanceHeld}} {
		err := authorizationResultError("insufficient_balance", test.wait, RefusedBy{}, limitUse{})
		var retry interface{ RetryAfter() time.Duration }
		if !errors.Is(err, test.want) || errors.As(err, &retry) != (test.wait != nil) || !PairRefused(err) {
			t.Fatalf("refusal = %v, want %v", err, test.want)
		}
	}
}
