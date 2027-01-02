package billing

import (
	"encoding/json"
	"maps"
	"strconv"
	"strings"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/customerkey"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// RequestError holds only reviewed public text. Wrapped errors can retain private
// details, so HTTP responses must read Message instead of calling err.Error().
type RequestError struct {
	Code       string
	Message    string
	statusCode int
}

func (e *RequestError) Error() string   { return e.Message }
func (e *RequestError) StatusCode() int { return e.statusCode }

// RefusedBy names what refused a request: the resource whose policy, state or expiry did, and the
// rule or the limit in that policy. An error code names only a scope, and a request can have several
// policies of one scope: the folder of its key with those above it, and each role of its member. The
// fields are empty when no single policy decided. Each is what the limit counts on its own.
type RefusedBy struct {
	Policy PolicyName `json:"policy,omitzero"`
	Rule   string     `json:"rule,omitempty"`
	Limit  string     `json:"limit,omitempty"`
	Each   string     `json:"each,omitempty"`
}

// Error lets a failure of the gateway's own keep the policy behind it as its cause (outcome.Error).
func (RefusedBy) Error() string { return "a policy blocked the request" }

// PolicyName is the scope of a policy and the ID of the resource that holds it. As in
// LoggedPolicyVersion, the request's own policy has a null ID.
type PolicyName struct {
	Scope policy.Scope
	ID    string
}

func (n PolicyName) MarshalJSON() ([]byte, error) {
	var id *string
	if n.Scope != policy.RequestScope {
		id = &n.ID
	}
	return json.Marshal(struct {
		Scope policy.Scope `json:"scope"`
		ID    *string      `json:"id"`
	}{n.Scope, id})
}

// PolicyRefusal is a refusal that one resource decided.
type PolicyRefusal struct {
	*RequestError
	By RefusedBy
}

func (e *PolicyRefusal) Unwrap() error { return e.RequestError }

// limitUse is what a limit had used when it refused a request, and its maximum, as decimals.
type limitUse struct{ used, maximum string }

// policyRefusal says who refused. Its message names the limit, which the error code cannot, because
// a scope can have several limits of one kind. The policy's ID is for the request record alone,
// because a caller may not read which policies its key has.
func policyRefusal(refusal *RequestError, by RefusedBy, use limitUse, waitMS *int64) *PolicyRefusal {
	if by.Limit != "" {
		named := *refusal
		named.Message = limitMessage(refusal, by, use, waitMS)
		refusal = &named
	}
	return &PolicyRefusal{refusal, by}
}

// neverFits is PostgreSQL's wait for a request that alone needs more than the whole limit.
const neverFits = -1

// limitMessage says why a limit refused a request and what a retry can expect, because a coding
// agent shows its user nothing else. Clients sit out a wait of up to a minute by themselves.
func limitMessage(refusal *RequestError, by RefusedBy, use limitUse, waitMS *int64) string {
	kind := refusal.Code[len(by.Policy.Scope)+1:]
	limit := strings.TrimSuffix(refusal.Message, " exceeded.") + ` "` + by.Limit + `"`
	each := ""
	if by.Each != "" {
		each = " for this " + scopeNames[by.Each]
	}
	used, maximum, full := use.written(kind)
	message := limit + " exceeded" + each + ": " + used + "."
	// Inside a sentence, the scope's name has no capital.
	scope := scopeNames[string(by.Policy.Scope)]
	limit = "the " + scope + limit[len(scope):]
	if !full {
		message = "This request could exceed " + limit + each + ": " + used + "."
	}
	switch {
	case waitMS == nil && full:
		return message + " This limit does not reset."
	case waitMS == nil:
		return message + " Send a smaller request or raise the limit."
	case *waitMS == neverFits && full:
		return message + " Raise the limit."
	case *waitMS == neverFits:
		return "This request alone could exceed " + limit + " of " + maximum + each + ". Send a smaller request or raise the limit."
	case *waitMS == 0 && kind != "concurrency_limit":
		return "Requests that are still running could use up the rest of " + limit + each + ". Try again when they finish."
	case *waitMS <= time.Minute.Milliseconds():
		return message
	case full:
		return message + " Try again after " + minuteAfter(time.Now(), *waitMS) + "."
	}
	return message + " Send a smaller request, or try again after " + minuteAfter(time.Now(), *waitMS) + "."
}

// written says what a limit of one kind has used, such as "$49.80 of $50.00 used", with its maximum
// alone and whether nothing of it is left. Dollars have as many decimals as the maximum, and at least
// two. They are cut off there instead of rounded, so that an amount that is left shows.
func (u limitUse) written(kind string) (used, maximum string, full bool) {
	sign, unit, state := "", " requests", " used"
	decimals := ""
	switch kind {
	case "spend_limit":
		_, fraction, _ := strings.Cut(u.maximum, ".")
		sign, unit, decimals = "$", "", strings.Repeat("0", max(2, len(fraction)))
	case "token_limit":
		unit = " tokens"
	case "concurrency_limit":
		state = " running"
	}
	write := func(amount string) string {
		whole, fraction, _ := strings.Cut(amount, ".")
		for at := len(whole) - 3; at > 0; at -= 3 {
			whole = whole[:at] + "," + whole[at:]
		}
		if decimals != "" {
			whole += "." + (fraction + decimals)[:len(decimals)]
		}
		return sign + whole
	}
	spent, _ := strconv.ParseFloat(u.used, 64)
	most, _ := strconv.ParseFloat(u.maximum, 64)
	maximum = write(u.maximum)
	return write(u.used) + " of " + maximum + unit + state, maximum, spent >= most
}

// minuteAfter names the first whole minute at which a wait from now is over. PostgreSQL's clock
// counted the wait, so a reset at midnight can seem to come some milliseconds before or after it.
func minuteAfter(now time.Time, waitMS int64) string {
	at := time.UnixMilli(now.UnixMilli() + waitMS).UTC().Round(time.Second)
	return at.Add(59 * time.Second).Truncate(time.Minute).Format("Jan 2, 2006, 15:04 MST")
}

// credentialRefusal refuses a request on a credential for its state, which result names.
func credentialRefusal(result, id string) error {
	return policyRefusal(policyResultErrors[result], refusedBy(result, &id, nil, nil), limitUse{}, nil)
}

var (
	ErrAPIKeyDisabled = &RequestError{"key_disabled", "This API key is disabled.", 403}
	ErrAPIKeyExpired  = &RequestError{"key_expired", "This API key has expired.", 403}
	// A coding agent shows only the message, and a folder alone would be one on the reader's computer.
	errFolderDisabled      = &RequestError{"folder_disabled", "The folder of this API key is disabled.", 403}
	errFolderExpired       = &RequestError{"folder_expired", "The folder of this API key has expired.", 403}
	ErrInvalidAPIKey       = &RequestError{"invalid_api_key", "Invalid API key.", 401}
	ErrAPIKeyOldSecret     = &RequestError{"key_secret_rotated", "The secret of this API key was rotated. Copy the current one from the dashboard.", 401}
	ErrInsufficientBalance = &RequestError{"insufficient_balance", "Insufficient credit. Add funds to your organization.", 402}
	// ErrBalanceHeld is the same refusal while running requests hold the rest of the balance.
	ErrBalanceHeld         = &RequestError{"insufficient_balance", "Requests that are still running could use up the rest of your balance. Try again when they finish, or add funds to your organization.", 402}
	ErrRateLimit           = &RequestError{"rate_limit_exceeded", "Too many requests at once. Try again later.", 429}
	ErrPlatformRateLimit   = &RequestError{"platform_rate_limited", "Your organization exceeded the platform rate limit. Try again later.", 429}
	ErrAPIKeyConfigStale   = &RequestError{"key_configuration_changed", "The settings of this API key changed during the request. Retry it.", 503}
	ErrAPIKeyConfigSize    = &RequestError{"key_configuration_too_large", "The policies and credentials of this API key are too large together. Shorten the policies or remove credentials.", 400}
	ErrRequestKeys         = &RequestError{"key_configuration_too_large", "This request needs too many encryption keys. Encrypt its credentials and policies with at most " + strconv.Itoa(customerkey.MaxRequestKeys) + " different keys.", 400}
	ErrByok                = &RequestError{"byok_unavailable", "The provider credential is unavailable. Try again later.", 503}
	ErrByokRequired        = &RequestError{"byok_required", "This provider requires your own credential. Add one and assign it to this API key.", 400}
	ErrByokTarget          = &RequestError{"byok_target_unavailable", "The provider credential does not cover this deployment.", 400}
	ErrByokKeyUnregistered = &RequestError{"byok_key_unregistered", "The encryption key of this credential is not registered. Register it as an organization encryption key. Until then, requests skip the credential.", 400}
	ErrDashboardKeyDenied  = &RequestError{"dashboard_key_denied", "Your dashboard session cannot use this API key.", 403}
	ErrGatewayUnavailable  = &RequestError{"gateway_unavailable", "The gateway is temporarily unavailable. Try again later.", 503}
	// A saved policy compiled when it was saved, so only a gateway release that lost part of the
	// language refuses it. Another gateway can still run the release before.
	ErrPolicyUnsupported = &RequestError{"policy_unsupported", "This gateway cannot read a saved policy of the API key. Try again later.", 503}

	// The dashboard shows members their organization's restriction, but never why.
	ErrOrganizationRestricted = &RequestError{"organization_restricted", "Your organization is restricted. Its API requests are blocked until the restriction is lifted.", 403}

	errByokNotAllowed = &RequestError{"byok_not_allowed", "This API key cannot use the provider credential.", 400}
)

// scopeNames names each scope inside a sentence.
var scopeNames = map[string]string{
	"organization": "organization", "folder": "folder",
	"role": "role", "member": "member", "credential": "credential", "key": "API key",
}

// Keep authorization and public history on one closed set of policy errors.
var policyResultErrors = func() map[string]*RequestError {
	errors := make(map[string]*RequestError, 36)
	for scope, name := range scopeNames {
		for _, reason := range []struct {
			code, message string
			status        int
		}{
			{"disabled", "is disabled.", 403},
			{"expired", "has expired.", 403},
			{"spend_limit", "spend limit exceeded.", 402},
			{"rate_limited", "request rate limit exceeded.", 429},
			{"token_limit", "token limit exceeded.", 429},
			{"concurrency_limit", "concurrent request limit exceeded.", 429},
		} {
			code := scope + "_" + reason.code
			errors[code] = &RequestError{code, strings.ToUpper(name[:1]) + name[1:] + " " + reason.message, reason.status}
		}
	}
	for _, err := range []*RequestError{ErrAPIKeyDisabled, ErrAPIKeyExpired, errFolderDisabled, errFolderExpired} {
		errors[err.Code] = err
	}
	return errors
}()

// databaseRefusals maps PostgreSQL's refusals of a caller's request to their
// public errors.
var databaseRefusals = func() map[string]*RequestError {
	refusals := map[string]*RequestError{
		"invalid_key": ErrInvalidAPIKey, unknownKeyResult: ErrInvalidAPIKey, "key_secret_rotated": ErrAPIKeyOldSecret,
		"insufficient_balance": ErrInsufficientBalance, "organization_restricted": ErrOrganizationRestricted,
		"byok_disabled": ErrByok,
		"byok_required": ErrByokRequired, "byok_target_unavailable": ErrByokTarget,
		"byok_not_allowed": errByokNotAllowed, "dashboard_forbidden": ErrDashboardKeyDenied,
		"key_configuration_too_large": ErrAPIKeyConfigSize, "platform_rate_limited": ErrPlatformRateLimit,
	}
	maps.Copy(refusals, policyResultErrors)
	return refusals
}()

// NormalizeStogasErrorCode bounds public history to identifiers owned by the
// gateway. Unknown details remain private and fall back to the HTTP category.
func NormalizeStogasErrorCode(code string, status int) string {
	if policyResultErrors[code] != nil {
		return code
	}
	switch code {
	case "attachment_unsupported", "billing_price_invalid", "encryption_key_required", "encrypted_content_invalid",
		"byok_not_allowed", "byok_required", "byok_target_unavailable", "byok_unavailable",
		"catalog_unavailable", "country_denied", "dashboard_key_denied", "deployment_ambiguous", "gateway_capacity_exceeded", "gateway_draining",
		"gateway_unavailable", "input_ascii_required", "insufficient_balance", "internal_error",
		"invalid_api_key", "invalid_json", "invalid_request", "key_configuration_changed", "key_configuration_too_large", "key_secret_rotated", "policy_too_complex",
		"method_not_allowed", "network_denied", "organization_restricted", "platform_rate_limited", "transport_denied", "key_exchange_denied",
		"authentication_denied", "workload_issuer_denied",
		"policy_chain_mismatch",
		"policy_not_accepted",
		"policy_unsupported",
		"model_ambiguous", "model_retired", "model_unavailable", "output_timeout", "parameter_limit_exceeded", "permission_denied",
		"provider_not_allowed", "provider_state_unsupported", "rate_limit_exceeded", "redaction_blocked",
		"reasoning_mode_unavailable", "request_body_timeout", "request_timeout", "request_too_large", "response_encoding_failed",
		"stogas_response_proof_failed", "route_not_found", "schedule_denied", "screening_blocked", "screening_unavailable", "service_tier_unavailable",
		"unsupported_media_type", "unsupported_parameter", "unsupported_request", "unsupported_tool",
		// A provider call that never reached the provider can fail with these: the transport
		// proves so itself, and the provider account errors keep the code that the reply shows.
		"upstream_access_denied", "upstream_authentication_failed", "upstream_capacity_unavailable",
		"upstream_configuration_error", "upstream_protocol_error", "upstream_quota_exceeded",
		"upstream_rate_limit_error", "upstream_unreachable", "upstream_verification_failed",
		// A pair that earlier calls rule out is refused with their failure.
		"model_not_found", "upstream_connection_lost", "upstream_response_invalid", "upstream_server_error", "upstream_timeout",
		// A reply with more text than its policies' redactions may scan.
		"upstream_response_too_large":
		return code
	}

	switch status {
	case 401:
		return "invalid_api_key"
	case 402:
		return "insufficient_balance"
	case 403:
		return "permission_denied"
	case 404:
		return "route_not_found"
	case 405:
		return "method_not_allowed"
	case 413:
		return "request_too_large"
	case 415:
		return "unsupported_media_type"
	case 429:
		return "rate_limit_exceeded"
	case 503:
		return "gateway_unavailable"
	default:
		if status < 500 {
			return "invalid_request"
		}
		return "internal_error"
	}
}
