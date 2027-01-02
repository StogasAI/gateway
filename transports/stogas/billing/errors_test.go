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
			if !errors.As(authorizationResultError(test.code, nil, RefusedBy{}), &public) || public.Code != test.code || public.StatusCode() != test.status {
				t.Fatalf("policy denial lost its public meaning: %#v", public)
			}
			if got := NormalizeStogasErrorCode(public.Code, public.StatusCode()); got != test.code {
				t.Fatalf("history code = %s", got)
			}
		})
	}
	if authorizationResultError("private_scope_spend_limit", nil, RefusedBy{}) != nil || NormalizeStogasErrorCode("private_scope_spend_limit", 500) != "internal_error" {
		t.Fatal("an unrecognized scope entered the public error vocabulary")
	}
	// Another pair can serve a request whose Azure deployment is out of service.
	if !PairRefused(authorizationResultError("byok_target_unavailable", nil, RefusedBy{})) {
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
		{"role_token_limit", name("daily"), nil, policy.RoleScope, `Role token limit "daily" exceeded.`},
		{"key_rate_limited", name("rpm"), nil, policy.KeyScope, `API key request rate limit "rpm" exceeded.`},
		{"member_concurrency_limit", name("parallel"), nil, policy.MemberScope, `Member concurrent request limit "parallel" exceeded.`},
		{"credential_token_limit", name("daily"), nil, policy.CredentialScope, `Credential token limit "daily" exceeded.`},
		{"folder_spend_limit", name("monthly"), nil, policy.FolderScope, `Folder spend limit "monthly" exceeded.`},
		{"role_spend_limit", name("monthly"), name("member"), policy.RoleScope, `Role spend limit "monthly" exceeded for this member.`},
		{"organization_token_limit", name("daily"), name("folder"), policy.OrganizationScope, `Organization token limit "daily" exceeded for this folder.`},
		{"organization_rate_limited", name("rpm"), name("key"), policy.OrganizationScope, `Organization request rate limit "rpm" exceeded for this API key.`},
		{"folder_disabled", nil, nil, policy.FolderScope, "The folder of this API key is disabled."},
		{"folder_expired", nil, nil, policy.FolderScope, "The folder of this API key has expired."},
		{"key_disabled", nil, nil, policy.KeyScope, "This API key is disabled."},
	} {
		wait := int64(1000)
		err := authorizationResultError(test.result, &wait, refusedBy(test.result, &id, test.limit, test.each))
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

// A coding agent shows its user only the message, so it says what a retry can expect, except a wait
// that clients sit out by themselves. In a bubble, time starts at midnight UTC on January 1, 2000.
func TestLimitRefusalsSayWhatARetryCanExpect(t *testing.T) {
	const minute, day = int64(60_000), int64(86_400_000)
	id, limit, wait := "01a2a036-6561-77c1-98e0-c7bf45db905e", "monthly", func(ms int64) *int64 { return &ms }
	for name, refused := range map[string]struct {
		wait  *int64
		retry string
	}{
		"a limit that never resets":          {nil, " It does not reset."},
		"a request above the whole limit":    {wait(neverFits), " This request alone could exceed it. Send a smaller request or raise the limit."},
		"running requests hold the rest":     {wait(0), " Running requests hold the rest of it. Retry when they finish."},
		"clients wait a minute themselves":   {wait(minute), ""},
		"a reset at midnight":                {wait(31 * day), " Retry after Feb 1, 2000, 00:00 UTC."},
		"a clock behind PostgreSQL's":        {wait(31*day - 40), " Retry after Feb 1, 2000, 00:00 UTC."},
		"a clock ahead of PostgreSQL's":      {wait(31*day + 40), " Retry after Feb 1, 2000, 00:00 UTC."},
		"an amount that comes back steadily": {wait(minute + 1000), " Retry after Jan 1, 2000, 00:02 UTC."},
		"the longest period":                 {wait(365_243 * day), " Retry after Jan 1, 3000, 00:00 UTC."},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// Only a limit's refusal says so.
				for result, test := range map[string]struct {
					by      RefusedBy
					message string
				}{
					"member_spend_limit":    {refusedBy("member_spend_limit", &id, &limit, nil), `Member spend limit "monthly" exceeded.` + refused.retry},
					"folder_token_limit":    {refusedBy("folder_token_limit", &id, &limit, nil), `Folder token limit "monthly" exceeded.` + refused.retry},
					"platform_rate_limited": {RefusedBy{}, ErrPlatformRateLimit.Message},
				} {
					err := authorizationResultError(result, refused.wait, test.by)
					var public *RequestError
					if !errors.As(err, &public) || public.Message != test.message {
						t.Fatalf("message = %q, want %q", public.Message, test.message)
					}
					// Whatever its status, a refusal has Retry-After when its wait ends.
					var retry interface{ RetryAfter() time.Duration }
					ends := refused.wait != nil && *refused.wait != neverFits
					if errors.As(err, &retry) != ends || ends && retry.RetryAfter() < 0 {
						t.Fatalf("%s has Retry-After: %t", result, !ends)
					}
				}
			})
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
		err := authorizationResultError("insufficient_balance", test.wait, RefusedBy{})
		var retry interface{ RetryAfter() time.Duration }
		if !errors.Is(err, test.want) || errors.As(err, &retry) != (test.wait != nil) || !PairRefused(err) {
			t.Fatalf("refusal = %v, want %v", err, test.want)
		}
	}
}
