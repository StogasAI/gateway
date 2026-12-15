package billing

import (
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/core/providers/anthropic"
	"github.com/maximhq/bifrost/core/providers/openai"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/valyala/fasthttp"
)

var stableUpstreamStatuses = map[string]bool{
	"authentication_error":    true,
	"cancelled":               true,
	"content_filter":          true,
	"invalid_request":         true,
	"timeout":                 true,
	"connection_error":        true,
	"context_length_exceeded": true,
	"request_too_large":       true,
	"invalid_image":           true,
	"provider_unavailable":    true,
	"provider_overloaded":     true,
	"model_unavailable":       true,
	"model_retired":           true,
	"invalid_response":        true,
	"over_budget":             true,
	"permission_error":        true,
	"provider_error":          true,
	"rate_limited":            true,
	"success":                 true,
}

func TestNormalizeUpstreamStatus(t *testing.T) {
	tests := []struct {
		name       string
		statusCode *int
		message    string
		outerType  string
		errorType  string
		code       string
		wantStatus string
	}{
		{name: "nil success", wantStatus: "success"},
		{name: "provider auth failure", statusCode: intPtr(401), message: "invalid provider key", wantStatus: "authentication_error"},
		{name: "provider permission failure", statusCode: intPtr(403), message: "permission denied", wantStatus: "permission_error"},
		{name: "provider permission policy failure", statusCode: intPtr(403), message: "organization policy disabled provider access", wantStatus: "permission_error"},
		{name: "provider quota failure", statusCode: intPtr(402), message: "insufficient_quota", wantStatus: "over_budget"},
		{name: "provider rate limit", statusCode: intPtr(429), message: "rate_limit exceeded", wantStatus: "rate_limited"},
		{name: "client cancellation", statusCode: intPtr(499), errorType: schemas.RequestCancelled, wantStatus: "cancelled"},
		{name: "canonical cancellation without status", errorType: schemas.RequestCancelled, wantStatus: "cancelled"},
		{name: "provider timeout", statusCode: intPtr(504), message: "upstream timed out", wantStatus: "timeout"},
		{name: "canonical timeout without status", errorType: schemas.RequestTimedOut, wantStatus: "timeout"},
		{name: "canonical connection failure keeps network meaning through 502", statusCode: intPtr(502), errorType: schemas.ProviderConnectionFailed, wantStatus: "connection_error"},
		{name: "ordinary bad gateway remains provider error", statusCode: intPtr(502), errorType: "upstream_error", wantStatus: "provider_error"},
		{name: "canonical authentication type without status", errorType: "authentication_error", wantStatus: "authentication_error"},
		{name: "canonical permission type without status", outerType: "permission_denied", wantStatus: "permission_error"},
		{name: "canonical billing code without status", code: "insufficient_quota", wantStatus: "over_budget"},
		{name: "OpenAI insufficient quota overrides HTTP 429", statusCode: intPtr(429), code: "insufficient_quota", wantStatus: "over_budget"},
		{name: "Chutes authentication code overrides HTTP 503", statusCode: intPtr(503), code: "upstream_authentication_failed", wantStatus: "authentication_error"},
		{name: "Chutes access code overrides HTTP 503", statusCode: intPtr(503), code: "upstream_access_denied", wantStatus: "permission_error"},
		{name: "Chutes quota code overrides HTTP 429", statusCode: intPtr(429), code: "upstream_quota_exceeded", wantStatus: "over_budget"},
		{name: "Chutes rate code overrides HTTP 503", statusCode: intPtr(503), code: "upstream_rate_limit_error", wantStatus: "rate_limited"},
		{name: "Anthropic rate limit type", statusCode: intPtr(429), errorType: "rate_limit_error", wantStatus: "rate_limited"},
		{name: "Anthropic overloaded error", statusCode: intPtr(529), errorType: "overloaded_error", wantStatus: "provider_overloaded"},
		{name: "canonical invalid request type without status", errorType: "invalid_request_error", wantStatus: "invalid_request"},
		{name: "generic invalid request type does not hide rate limit status", statusCode: intPtr(429), errorType: "invalid_request_error", wantStatus: "rate_limited"},
		{name: "generic invalid request type does not hide provider status", statusCode: intPtr(500), errorType: "invalid_request_error", wantStatus: "provider_error"},
		{name: "canonical content filter code without status", code: "content_filter", wantStatus: "content_filter"},
		{name: "canonical content filter code overrides generic permission status", statusCode: intPtr(403), code: "content_filter", wantStatus: "content_filter"},
		{name: "provider server error", statusCode: intPtr(500), message: "provider failed", wantStatus: "provider_error"},
		{name: "provider server invalid request wording", statusCode: intPtr(500), message: "provider invalid request processor failed", wantStatus: "provider_error"},
		{name: "provider safety backend error", statusCode: intPtr(500), message: "provider safety service unavailable", wantStatus: "provider_error"},
		{name: "untyped network wording is not guessed", message: "dial tcp: connection refused", wantStatus: "provider_error"},
		{name: "untyped quota wording is not guessed", message: "quota exhausted", wantStatus: "provider_error"},
		{name: "bad request", statusCode: intPtr(400), message: "messages.0.content is required", wantStatus: "invalid_request"},
		{name: "Anthropic spend cap", statusCode: intPtr(429), errorType: "rate_limit_error", code: "enforced_spend_limit_reached", message: "You have reached your API usage limits: your organization has crossed its monthly API usage threshold, set based on your organization's API tier. You will regain access on 2026-12-01 at 00:00 UTC.", wantStatus: "over_budget"},
		{name: "Anthropic spend cap without its code", statusCode: intPtr(429), errorType: "rate_limit_error", message: "You have reached your API usage limits: your organization has crossed its monthly API usage threshold.", wantStatus: "over_budget"},
		{name: "Anthropic organization spend limit", statusCode: intPtr(400), errorType: "invalid_request_error", message: "You have reached your specified API usage limits. You will regain access on 2026-12-01 at 00:00 UTC.", wantStatus: "over_budget"},
		{name: "Anthropic workspace spend limit", statusCode: intPtr(400), errorType: "invalid_request_error", message: "You have reached your specified workspace API usage limits. You will regain access on 2026-12-01 at 00:00 UTC.", wantStatus: "over_budget"},
		{name: "Anthropic credit balance", statusCode: intPtr(400), errorType: "invalid_request_error", message: "Your credit balance is too low to access the Anthropic API. Please go to Plans & Billing to upgrade or purchase credits.", wantStatus: "over_budget"},
		{name: "Anthropic workspace inference geo", statusCode: intPtr(400), errorType: "invalid_request_error", message: "inference_geo 'global' is not allowed for this workspace. Allowed values: ['us']", wantStatus: "permission_error"},
		{name: "AWS account that AWS blocked from Bedrock, on its Messages API", statusCode: intPtr(400), errorType: "invalid_request_error", message: "Error 002: Access to Bedrock models is not allowed for this account", wantStatus: "permission_error"},
		{name: "AWS account that AWS blocked from Bedrock, on its Chat Completions API", statusCode: intPtr(400), errorType: "invalid_request_error", code: "validation_error", message: "Error 002: Access to Bedrock models is not allowed for this account", wantStatus: "permission_error"},
		{name: "AWS access key that no longer exists", statusCode: intPtr(403), outerType: "UnrecognizedClientException", errorType: "UnrecognizedClientException", message: "The security token included in the request is invalid.", wantStatus: "authentication_error"},
		{name: "AWS access key quarantined after a leak", statusCode: intPtr(403), outerType: "AccessDeniedException", errorType: "AccessDeniedException", message: "User: arn:aws:iam::123456789012:user/stogas is not authorized to perform: bedrock:InvokeModel on resource: arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-sonnet-4-5-20250929-v1:0 with an explicit deny in an identity-based policy: arn:aws:iam::aws:policy/AWSCompromisedKeyQuarantineV3", wantStatus: "permission_error"},
		{name: "AWS denial by another policy", statusCode: intPtr(403), outerType: "AccessDeniedException", errorType: "AccessDeniedException", message: "User: arn:aws:iam::123456789012:user/stogas is not authorized to perform: bedrock:InvokeModel with an explicit deny in a service control policy", wantStatus: "permission_error"},
		{name: "OpenAI restricted key without a scope", statusCode: intPtr(401), errorType: "invalid_request_error", code: "missing_scope", message: "You have insufficient permissions for this operation. Missing scopes: model.request.", wantStatus: "permission_error"},
		{name: "Azure identity without a data-plane role", statusCode: intPtr(401), code: "PermissionDenied", message: "Principal does not have access to API/Operation.", wantStatus: "permission_error"},
		{name: "OpenAI restricted key without a scope or its code", statusCode: intPtr(401), errorType: "invalid_request_error", message: "You have insufficient permissions for this operation. Missing scopes: api.responses.write.", wantStatus: "permission_error"},
		{name: "a request's own inference geo error stays the request's", statusCode: intPtr(400), errorType: "invalid_request_error", message: "inference_geo: Input should be 'global' or 'us'", wantStatus: "invalid_request"},
		{name: "usage wording elsewhere in a message is not an account refusal", statusCode: intPtr(400), errorType: "invalid_request_error", message: "max_tokens: you have reached your API usage limits is not a valid value", wantStatus: "invalid_request"},
		{name: "cataloged provider model not found", statusCode: intPtr(404), message: "model not found", errorType: "invalid_request_error", code: "model_not_found", wantStatus: "model_unavailable"},
		{name: "OpenAI container that the account does not hold", statusCode: intPtr(404), errorType: "invalid_request_error", message: "Container with id 'cntr_000000000000000000000000' not found.", wantStatus: "invalid_request"},
		{name: "OpenAI vector store that the account does not hold", statusCode: intPtr(404), errorType: "invalid_request_error", message: "Vector store with id ['vs_000000000000000000000000'] not found.", wantStatus: "invalid_request"},
		{name: "OpenAI item that it did not store", statusCode: intPtr(404), errorType: "invalid_request_error", message: "Item with id 'fs_09ec32e5332f10c8016b025bcdb1b487d1a96c414712980ce6' not found. Items are not persisted when `store` is set to false. Try again with `store` set to true, or remove this item from your input.", wantStatus: "invalid_request"},
		{name: "Google URL whose page is missing", statusCode: intPtr(404), errorType: "NOT_FOUND", code: "404", message: "Cannot fetch content from the provided URL. The URL could not be found. Please double-check the URL for any errors.", wantStatus: "invalid_request"},
		{name: "Google URL whose site does not answer", statusCode: intPtr(400), errorType: "FAILED_PRECONDITION", code: "400", message: "Cannot fetch content from the provided URL. The website is unavailable or did not respond. Please try again later or use a different URL.", wantStatus: "invalid_request"},
		{name: "Google URL that it cannot read", statusCode: intPtr(400), errorType: "INVALID_ARGUMENT", code: "400", message: "Cannot fetch content from the provided URL. Please ensure the URL is valid and accessible. Status: URL_ERROR-ERROR_OTHER", wantStatus: "invalid_request"},
		{name: "Chutes server that timed out under 400", statusCode: intPtr(400), errorType: "invalid_request_error", code: "invalid_parameter_error", message: "An error occurred in model serving, error message is: [grammar validation or compilation failed: sandbox grammar compile timed out]", wantStatus: "provider_unavailable"},
		{name: "Chutes server that refuses the request's grammar", statusCode: intPtr(400), errorType: "invalid_request_error", code: "invalid_parameter_error", message: "An error occurred in model serving, error message is: [grammar validation or compilation failed: unsupported keyword]", wantStatus: "invalid_request"},
		{name: "serving wording elsewhere in a message is a request's own error", statusCode: intPtr(400), errorType: "invalid_request_error", message: "tools: an error occurred in model serving: timed out is not a valid value", wantStatus: "invalid_request"},
		{name: "Groq retired model under 400", statusCode: intPtr(400), message: "The model `mixtral-8x7b-32768` has been decommissioned and is no longer supported.", errorType: "invalid_request_error", code: "model_decommissioned", wantStatus: "model_retired"},
		{name: "Azure retiring model under 400", statusCode: intPtr(400), message: "The model 'Format:OpenAI,Name:gpt-4o,Version:2024-11-20' is in deprecation.", code: "ServiceModelDeprecating", wantStatus: "model_retired"},
		{name: "Azure retired model under 410", statusCode: intPtr(410), message: "The model associated with the deployment is deprecated and no longer available.", wantStatus: "model_retired"},
		{name: "OpenAI region refusal", statusCode: intPtr(403), message: "Country, region, or territory not supported", errorType: "request_forbidden", code: "unsupported_country_region_territory", wantStatus: "model_unavailable"},
		{name: "retirement wording alone is not trusted", statusCode: intPtr(400), message: "This model version has reached the end of its life", errorType: "ValidationException", wantStatus: "invalid_request"},
		{name: "conflict", statusCode: intPtr(409), message: "conflicting request state", wantStatus: "invalid_request"},
		{name: "request too large", statusCode: intPtr(413), message: "request exceeds maximum size", wantStatus: "request_too_large"},
		{name: "Anthropic prompt longer than the window", statusCode: intPtr(400), errorType: "invalid_request_error", message: "prompt is too long: 215000 tokens > 200000 maximum", wantStatus: "context_length_exceeded"},
		{name: "Bedrock input longer than the window", statusCode: intPtr(400), errorType: "ValidationException", message: "Input is too long for requested model.", wantStatus: "context_length_exceeded"},
		{name: "vLLM context length", statusCode: intPtr(400), errorType: "BadRequestError", message: "This model's maximum context length is 32768 tokens. However, you requested 40000 tokens (35000 in the messages, 5000 in the completion).", wantStatus: "context_length_exceeded"},
		{name: "SGLang context length", statusCode: intPtr(400), message: "The input (40000 tokens) is longer than the model's context length (32768 tokens).", wantStatus: "context_length_exceeded"},
		{name: "context wording elsewhere in a message is a request's own error", statusCode: intPtr(400), errorType: "invalid_request_error", message: "max_tokens: prompt is too long: is not a valid value", wantStatus: "invalid_request"},
		{name: "request-too-large type without status", errorType: "request_too_large", wantStatus: "request_too_large"},
		{name: "unsupported media", statusCode: intPtr(415), message: "unsupported media type", wantStatus: "invalid_request"},
		{name: "unprocessable", statusCode: intPtr(422), message: "invalid tool schema", wantStatus: "invalid_request"},
		{name: "bad request budget parameter", statusCode: intPtr(400), message: "task_budget.total is below the provider minimum", wantStatus: "invalid_request"},
		{name: "bad request rate limit parameter", statusCode: intPtr(400), message: "rate_limit field is not valid for this model", wantStatus: "invalid_request"},
		{name: "bad request timeout parameter", statusCode: intPtr(400), message: "timeout parameter is not supported", wantStatus: "invalid_request"},
		{name: "bad request network option", statusCode: intPtr(400), message: "network setting is invalid", wantStatus: "invalid_request"},
		{name: "Azure content filter code", statusCode: intPtr(400), message: "content_filter", code: "content_filter", wantStatus: "content_filter"},
		{name: "provider safety type", statusCode: intPtr(400), message: "blocked by safety filter", errorType: "safety_error", wantStatus: "content_filter"},
		{name: "OpenAI prompt flagged by its usage policy", statusCode: intPtr(400), errorType: "invalid_request_error", code: "invalid_prompt", message: "Invalid prompt: your prompt was flagged as potentially violating our usage policy. Please try again with a different prompt: https://platform.openai.com/docs/guides/reasoning#advice-on-prompting", wantStatus: "content_filter"},
		{name: "OpenAI prompt limited for safety reasons", statusCode: intPtr(400), errorType: "invalid_request_error", code: "invalid_prompt", message: "Invalid prompt: we've limited access to this content for safety reasons. This type of information may be used to benefit or to harm people.", wantStatus: "content_filter"},
		{name: "OpenAI prompt with repetitive patterns", statusCode: intPtr(400), errorType: "invalid_request_error", code: "invalid_prompt", message: "Sorry! We've encountered an issue with repetitive patterns in your prompt. Please try again with a different prompt.", wantStatus: "invalid_request"},
		{name: "safety wording without invalid_prompt is a request's own error", statusCode: intPtr(400), errorType: "invalid_request_error", message: "Invalid prompt: your prompt was flagged as potentially violating our usage policy.", wantStatus: "invalid_request"},
		{name: "Claude output blocked by its filter", statusCode: intPtr(400), errorType: "invalid_request_error", message: "Output blocked by content filtering policy", wantStatus: "content_filter"},
		{name: "filter wording elsewhere in a message is a request's own error", statusCode: intPtr(400), errorType: "invalid_request_error", message: "system: Output blocked by content filtering policy is not a valid value", wantStatus: "invalid_request"},
		{name: "untyped conversion wording is not guessed", message: "failed to marshal request: missing required field messages", wantStatus: "provider_error"},
		{name: "untyped required-field wording is not guessed", message: "missing required 'type' field in ResponsesTool", wantStatus: "provider_error"},
		{name: "untyped nil-request wording is not guessed", message: "bifrost request cannot be nil", wantStatus: "provider_error"},
		{name: "untyped unsupported-request wording is not guessed", message: "unsupported request type: responses_stream", wantStatus: "provider_error"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var bifrostErr *schemas.BifrostError
			if tt.name != "nil success" {
				bifrostErr = &schemas.BifrostError{
					StatusCode: tt.statusCode,
					Error: &schemas.ErrorField{
						Message: tt.message,
					},
				}
				if tt.outerType != "" {
					bifrostErr.Type = stringPtr(tt.outerType)
				}
				if tt.errorType != "" {
					bifrostErr.Error.Type = stringPtr(tt.errorType)
				}
				if tt.code != "" {
					bifrostErr.Error.Code = stringPtr(tt.code)
				}
			}
			if got := NormalizeUpstreamStatus(bifrostErr); got != tt.wantStatus {
				t.Fatalf("NormalizeUpstreamStatus = %s, want %s", got, tt.wantStatus)
			}
		})
	}
}

func TestNormalizeUpstreamStatusCoversCanonicalBifrostTransportTypes(t *testing.T) {
	tests := []struct {
		errorType string
		want      string
	}{
		{errorType: schemas.RequestCancelled, want: "cancelled"},
		{errorType: schemas.RequestTimedOut, want: "timeout"},
		{errorType: schemas.ProviderConnectionFailed, want: "connection_error"},
		{errorType: schemas.RequestDropped, want: "provider_error"},
	}
	for _, test := range tests {
		t.Run(test.errorType, func(t *testing.T) {
			for _, location := range []string{"outer", "type", "code"} {
				t.Run(location, func(t *testing.T) {
					bifrostErr := &schemas.BifrostError{Error: &schemas.ErrorField{}}
					switch location {
					case "outer":
						bifrostErr.Type = stringPtr("  " + test.errorType + "  ")
					case "type":
						bifrostErr.Error.Type = stringPtr("  " + test.errorType + "  ")
					case "code":
						bifrostErr.Error.Code = stringPtr("  " + test.errorType + "  ")
					}
					if got := NormalizeUpstreamStatus(bifrostErr); got != test.want {
						t.Fatalf("NormalizeUpstreamStatus = %s, want %s", got, test.want)
					}
				})
			}
		})
	}
}

func TestNormalizeUpstreamStatusAlwaysReturnsAStableCategory(t *testing.T) {
	for statusCode := 100; statusCode <= 599; statusCode++ {
		got := NormalizeUpstreamStatus(&schemas.BifrostError{
			StatusCode: &statusCode,
			Error: &schemas.ErrorField{
				Type:    stringPtr("provider_type_added_in_the_future"),
				Code:    stringPtr("provider_code_added_in_the_future"),
				Message: "unrecognized provider rejection",
			},
		})
		if !stableUpstreamStatuses[got] {
			t.Fatalf("HTTP %d returned unsupported category %q", statusCode, got)
		}
	}
}

func TestNormalizeUpstreamStatusExhaustiveStructuredIdentifierMatrix(t *testing.T) {
	type identifierCase struct {
		identifier string
		want       string
		generic    bool
	}
	identifiers := []identifierCase{
		{identifier: schemas.RequestCancelled, want: "cancelled"},
		{identifier: schemas.RequestTimedOut, want: "timeout"},
		{identifier: schemas.ProviderConnectionFailed, want: "connection_error"},
		{identifier: "authentication_error", want: "authentication_error"},
		{identifier: "invalid_api_key", want: "authentication_error"},
		{identifier: "unauthorized", want: "authentication_error"},
		{identifier: "upstream_authentication_failed", want: "authentication_error"},
		{identifier: "permission_error", want: "permission_error"},
		{identifier: "permission_denied", want: "permission_error"},
		{identifier: "forbidden", want: "permission_error"},
		{identifier: "upstream_access_denied", want: "permission_error"},
		{identifier: "billing_error", want: "over_budget"},
		{identifier: "insufficient_quota", want: "over_budget"},
		{identifier: "over_budget", want: "over_budget"},
		{identifier: "upstream_quota_exceeded", want: "over_budget"},
		{identifier: "rate_limit_error", want: "rate_limited"},
		{identifier: "rate_limited", want: "rate_limited"},
		{identifier: "too_many_requests", want: "rate_limited"},
		{identifier: "upstream_rate_limit_error", want: "rate_limited"},
		{identifier: "content_filter", want: "content_filter"},
		{identifier: "content_filter_error", want: "content_filter"},
		{identifier: "safety_error", want: "content_filter"},
		{identifier: "cyber_policy", want: "content_filter"},
		{identifier: "invalid_prompt", want: "invalid_request", generic: true},
		{identifier: "invalid_request", want: "invalid_request", generic: true},
		{identifier: "invalid_request_error", want: "invalid_request", generic: true},
		{identifier: "bad_request_error", want: "invalid_request", generic: true},
		{identifier: "request_too_large", want: "request_too_large"},
		{identifier: "context_length_exceeded", want: "context_length_exceeded"},
		{identifier: "invalid_image", want: "invalid_image"},
		{identifier: "overloaded_error", want: "provider_overloaded"},
		{identifier: "upstream_response_invalid", want: "invalid_response"},
		{identifier: "model_decommissioned", want: "model_retired"},
		{identifier: "ServiceModelDeprecating", want: "model_retired"},
		{identifier: "unsupported_country_region_territory", want: "model_unavailable"},
		{identifier: "data_residency_mismatch", want: "model_unavailable"},
		{identifier: "vector_store_timeout", want: "timeout"},
		{identifier: "invalid_image_url", want: "invalid_image"},
		{identifier: "image_parse_error", want: "invalid_image"},
		{identifier: "failed_to_download_image", want: "invalid_image"},
		{identifier: "image_content_policy_violation", want: "content_filter"},
		{identifier: "bio_policy", want: "content_filter"},
		{identifier: "misalignment_policy_violation", want: "content_filter"},
		{identifier: "billing_not_active", want: "over_budget"},
		{identifier: "organization_spend_limit_exceeded", want: "over_budget"},
		{identifier: "server_overloaded", want: "provider_overloaded"},
		{identifier: "ExpiredTokenException", want: "authentication_error"},
		{identifier: "ServiceQuotaExceededException", want: "rate_limited"},
		{identifier: "FAILED_PRECONDITION", want: "permission_error"},
	}
	statuses := []*int{
		nil,
		intPtr(200),
		intPtr(400),
		intPtr(401),
		intPtr(402),
		intPtr(403),
		intPtr(404),
		intPtr(408),
		intPtr(409),
		intPtr(413),
		intPtr(415),
		intPtr(418),
		intPtr(422),
		intPtr(429),
		intPtr(499),
		intPtr(500),
		intPtr(502),
		intPtr(504),
		intPtr(529),
	}
	locations := []string{"outer", "type", "code"}

	for _, identifier := range identifiers {
		for _, status := range statuses {
			for _, location := range locations {
				bifrostErr := &schemas.BifrostError{StatusCode: status, Error: &schemas.ErrorField{}}
				value := "  " + mixedCase(identifier.identifier) + "  "
				switch location {
				case "outer":
					bifrostErr.Type = stringPtr(value)
				case "type":
					bifrostErr.Error.Type = stringPtr(value)
				case "code":
					bifrostErr.Error.Code = stringPtr(value)
				}

				want := identifier.want
				if status != nil && *status == 499 {
					want = "cancelled"
				} else if identifier.generic {
					want = expectedStatusFallback(status, "invalid_request")
				}
				if got := NormalizeUpstreamStatus(bifrostErr); got != want {
					t.Fatalf("identifier=%q location=%s status=%v: got %q, want %q", identifier.identifier, location, pointerValue(status), got, want)
				}
			}
		}
	}
}

func TestNormalizeUpstreamStatusIgnoresUntrustedMessagesAndUnknownIdentifiers(t *testing.T) {
	messages := []string{
		"insufficient_quota authentication_error rate_limit_error",
		"content_filter request_cancelled request_timed_out",
		"EOF connection reset by peer broken pipe",
		"messages.0.content is required",
		"\x00\n\t arbitrary future provider text ",
	}
	for statusCode := -100; statusCode <= 700; statusCode++ {
		status := statusCode
		want := expectedStatusFallback(&status, "provider_error")
		for _, message := range messages {
			bifrostErr := &schemas.BifrostError{
				StatusCode: &status,
				Type:       stringPtr("future_outer_type"),
				Error: &schemas.ErrorField{
					Type:    stringPtr("future_nested_type"),
					Code:    stringPtr("future_nested_code"),
					Message: message,
				},
			}
			if got := NormalizeUpstreamStatus(bifrostErr); got != want {
				t.Fatalf("status=%d message=%q: got %q, want %q", statusCode, message, got, want)
			}
		}
	}

	if got := NormalizeUpstreamStatus(&schemas.BifrostError{Error: nil}); got != "provider_error" {
		t.Fatalf("nil nested error = %q, want provider_error", got)
	}
}

func FuzzNormalizeUpstreamStatus(f *testing.F) {
	seeds := []struct {
		status               int
		hasStatus, hasNested bool
		outer, nested, code  string
	}{
		{status: 429, hasStatus: true, hasNested: true, nested: "rate_limit_error"},
		{status: 429, hasStatus: true, hasNested: true, code: "insufficient_quota"},
		{status: 502, hasStatus: true, hasNested: true, nested: schemas.ProviderConnectionFailed},
		{status: 400, hasStatus: true, hasNested: true, outer: "future", nested: "invalid_request_error"},
		{hasNested: false, outer: "future"},
		{status: 1 << 60, hasStatus: true, hasNested: true, code: "server_error"},
	}
	for _, seed := range seeds {
		f.Add(seed.status, seed.hasStatus, seed.hasNested, seed.outer, seed.nested, seed.code, "provider message")
	}

	f.Fuzz(func(t *testing.T, status int, hasStatus bool, hasNested bool, outer string, nested string, code string, message string) {
		bifrostErr := &schemas.BifrostError{}
		if hasStatus {
			bifrostErr.StatusCode = &status
		}
		if outer != "" {
			bifrostErr.Type = &outer
		}
		if hasNested {
			bifrostErr.Error = &schemas.ErrorField{Message: message}
			if nested != "" {
				bifrostErr.Error.Type = &nested
			}
			if code != "" {
				bifrostErr.Error.Code = &code
			}
		}

		got := NormalizeUpstreamStatus(bifrostErr)
		if !stableUpstreamStatuses[got] {
			t.Fatalf("unsupported category %q", got)
		}
		if hasStatus {
			preserved := providerStatusCode(bifrostErr)
			if valid := status >= 100 && status <= 999; valid != (preserved != nil) || valid && *preserved != status {
				t.Fatalf("HTTP status %d was recorded as %v", status, pointerValue(preserved))
			}
		}
		if bifrostErr.Error != nil {
			bifrostErr.Error.Message = "different untrusted message: quota auth EOF safety"
		}
		if afterMessageChange := NormalizeUpstreamStatus(bifrostErr); afterMessageChange != got {
			t.Fatalf("message changed category from %q to %q", got, afterMessageChange)
		}
	})
}

func TestNormalizeUpstreamStatusFromSupportedProviderErrorEnvelopes(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		parse  func(*fasthttp.Response) *schemas.BifrostError
		want   string
	}{
		{
			name:   "OpenAI quota code disambiguates 429",
			status: 429,
			body:   `{"error":{"type":"insufficient_quota","code":"insufficient_quota","message":"quota exhausted"}}`,
			parse:  openai.ParseOpenAIError,
			want:   "over_budget",
		},
		{
			name:   "Azure OpenAI content-filter shape",
			status: 400,
			body:   `{"error":{"type":"invalid_request_error","code":"content_filter","message":"blocked"}}`,
			parse:  openai.ParseOpenAIError,
			want:   "content_filter",
		},
		{
			name:   "Anthropic rate limit type",
			status: 429,
			body:   `{"type":"error","error":{"type":"rate_limit_error","message":"slow down"}}`,
			parse:  anthropic.ParseAnthropicError,
			want:   "rate_limited",
		},
		{
			name:   "Anthropic overload remains distinct",
			status: 529,
			body:   `{"type":"error","error":{"type":"overloaded_error","message":"busy"}}`,
			parse:  anthropic.ParseAnthropicError,
			want:   "provider_overloaded",
		},
		{
			name:   "Chutes synthetic access code",
			status: 503,
			body:   `{"error":{"type":"upstream_access_denied","code":"upstream_access_denied","message":"denied"}}`,
			parse:  openai.ParseOpenAIError,
			want:   "permission_error",
		},
		{
			name:   "future provider code safely uses HTTP fallback",
			status: 418,
			body:   `{"error":{"type":"new_error_type","code":"new_error_code","message":"new rejection"}}`,
			parse:  openai.ParseOpenAIError,
			want:   "provider_error",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := fasthttp.AcquireResponse()
			defer fasthttp.ReleaseResponse(response)
			response.SetStatusCode(test.status)
			response.Header.SetContentType("application/json")
			response.SetBodyString(test.body)
			bifrostErr := test.parse(response)
			if got := NormalizeUpstreamStatus(bifrostErr); got != test.want {
				t.Fatalf("NormalizeUpstreamStatus(%s) = %s, want %s; error=%s", test.body, got, test.want, bifrostErr)
			}
			if bifrostErr.StatusCode == nil || *bifrostErr.StatusCode != test.status {
				t.Fatalf("provider HTTP status was not preserved: %#v", bifrostErr.StatusCode)
			}
		})
	}
}

func TestProviderAttemptStatusUsesCanonicalResponseTerminal(t *testing.T) {
	refusal := "refusal"
	contentFilter := string(schemas.ResponsesResponseIncompleteReasonContentFilter)
	tests := []struct {
		name     string
		response *schemas.BifrostResponse
		want     string
	}{
		{
			name: "ordinary success",
			response: &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
				FinishReason: schemas.Ptr("stop"),
			}}}},
			want: "success",
		},
		{
			name: "classifier refusal",
			response: &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{Choices: []schemas.BifrostResponseChoice{{
				FinishReason: &refusal,
			}}}},
			want: "content_filter",
		},
		{
			name: "responses content filter",
			response: &schemas.BifrostResponse{ResponsesResponse: &schemas.BifrostResponsesResponse{
				IncompleteDetails: &schemas.ResponsesResponseIncompleteDetails{Reason: contentFilter},
			}},
			want: "content_filter",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := providerAttemptStatus(nil, tt.response, false); got != tt.want {
				t.Fatalf("providerAttemptStatus = %s, want %s", got, tt.want)
			}
		})
	}

	// OpenAI ends a reply that carries a refusal with the finish reason stop.
	if got := providerAttemptStatus(nil, tests[0].response, true); got != "content_filter" {
		t.Fatalf("refusal content must count as a refusal, got %s", got)
	}
	status := 502
	err := &schemas.BifrostError{StatusCode: &status}
	if got := providerAttemptStatus(err, tests[1].response, true); got != "provider_error" {
		t.Fatalf("terminal error must take precedence over response metadata, got %s", got)
	}
}

func TestFinishReasonReadsResponsesIncompleteDetails(t *testing.T) {
	truncated := &schemas.BifrostResponsesResponse{
		IncompleteDetails: &schemas.ResponsesResponseIncompleteDetails{Reason: schemas.ResponsesResponseIncompleteReasonMaxOutputTokens},
	}
	for name, response := range map[string]*schemas.BifrostResponse{
		"response": {ResponsesResponse: truncated},
		"stream":   {ResponsesStreamResponse: &schemas.BifrostResponsesStreamResponse{Response: truncated}},
	} {
		if got := finishReason(response); got != "max_output_tokens" {
			t.Fatalf("%s: finishReason = %q, want max_output_tokens", name, got)
		}
	}
	stopped := &schemas.BifrostResponse{ResponsesResponse: &schemas.BifrostResponsesResponse{
		StopReason:        schemas.Ptr("max_tokens"),
		IncompleteDetails: truncated.IncompleteDetails,
	}}
	if got := finishReason(stopped); got != "max_tokens" {
		t.Fatalf("a provider's stop reason must win over incomplete details, got %q", got)
	}
	if got := finishReason(&schemas.BifrostResponse{ResponsesResponse: &schemas.BifrostResponsesResponse{}}); got != "" {
		t.Fatalf("a complete OpenAI response names no reason, got %q", got)
	}
}

func TestProviderTelemetryCannotExpandTheRequestLog(t *testing.T) {
	requestID := strings.Repeat("r", maxProviderResponseIDBytes+1)
	finishReason := strings.Repeat("f", maxProviderReasonBytes+1)
	response := &schemas.BifrostResponse{ChatResponse: &schemas.BifrostChatResponse{
		ID: requestID,
		Choices: []schemas.BifrostResponseChoice{{
			FinishReason: &finishReason,
		}},
	}}
	attempts := requestProviderAttempts(EventInput{ProviderAttempts: []ProviderAttemptInput{{
		Provider: strings.Repeat("p", maxProviderNameBytes+1),
		Response: response,
		Upstream: UpstreamRecord{
			RequestID: strings.Repeat("q", maxProviderRequestIDBytes+1),
			Model:     "gpt-5\n2026",
		},
	}}}, time.Unix(1, 0), 1)
	if len(attempts) != 1 || attempts[0].Provider != "" || attempts[0].ProviderResponseID != "" || attempts[0].FinishReason != "" ||
		attempts[0].ProviderRequestID != "" || attempts[0].ProviderModel != "" {
		t.Fatalf("oversized provider telemetry was retained: %#v", attempts)
	}

	oversizedType := strings.Repeat("x", maxProviderReasonBytes+1)
	if status := NormalizeUpstreamStatus(&schemas.BifrostError{Type: &oversizedType}); status != "provider_error" {
		t.Fatalf("oversized provider error type changed status to %q", status)
	}
}

func intPtr(value int) *int {
	return &value
}

func stringPtr(value string) *string {
	return &value
}

func mixedCase(value string) string {
	return strings.ToUpper(value)
}

func expectedStatusFallback(statusCode *int, defaultStatus string) string {
	if statusCode == nil {
		return defaultStatus
	}
	switch {
	case *statusCode == 499:
		return "cancelled"
	case *statusCode == 401:
		return "authentication_error"
	case *statusCode == 403:
		return "permission_error"
	case *statusCode == 402:
		return "over_budget"
	case *statusCode == 429:
		return "rate_limited"
	case *statusCode == 408 || *statusCode == 504:
		return "timeout"
	case *statusCode == 404:
		return "model_unavailable"
	case *statusCode == 410:
		return "model_retired"
	case *statusCode == 503:
		return "provider_unavailable"
	case *statusCode == 529:
		return "provider_overloaded"
	case *statusCode == 413:
		return "request_too_large"
	case *statusCode >= 500:
		return "provider_error"
	case *statusCode == 400 || *statusCode == 409 || *statusCode == 413 || *statusCode == 415 || *statusCode == 422:
		return "invalid_request"
	default:
		return defaultStatus
	}
}

func pointerValue(value *int) any {
	if value == nil {
		return nil
	}
	return *value
}

func TestUnavailableProviderHasNoInventedFinishReason(t *testing.T) {
	status := 503
	upstreamError := &schemas.BifrostError{StatusCode: &status}
	at := time.Unix(1, 0)
	attempts := requestProviderAttempts(EventInput{ProviderAttempts: []ProviderAttemptInput{{Provider: "openai", StartedAt: at, CompletedAt: at, Error: upstreamError}}}, at, 0)
	if len(attempts) != 1 || attempts[0].Status != "provider_unavailable" || attempts[0].FinishReason != "" {
		t.Fatalf("provider failure invented a terminal: %+v", attempts)
	}
}

func TestProviderErrorCode(t *testing.T) {
	tests := []struct {
		name string
		err  *schemas.BifrostError
		want string
	}{
		{name: "no error", err: nil, want: ""},
		{name: "OpenAI code before its type", err: &schemas.BifrostError{Error: &schemas.ErrorField{Type: stringPtr("invalid_request_error"), Code: stringPtr("invalid_prompt")}}, want: "invalid_prompt"},
		{name: "Anthropic type without a code", err: &schemas.BifrostError{Error: &schemas.ErrorField{Type: stringPtr("overloaded_error")}}, want: "overloaded_error"},
		{name: "Bedrock exception as the outer type", err: &schemas.BifrostError{Type: stringPtr("ValidationException"), Error: &schemas.ErrorField{}}, want: "ValidationException"},
		{name: "a numeric code repeats the HTTP status", err: &schemas.BifrostError{Error: &schemas.ErrorField{Type: stringPtr("BadRequestError"), Code: stringPtr("400")}}, want: "BadRequestError"},
		{name: "text that is not an identifier", err: &schemas.BifrostError{Error: &schemas.ErrorField{Code: stringPtr("see https://example.com"), Type: stringPtr("server_error")}}, want: "server_error"},
		{name: "a code longer than the limit", err: &schemas.BifrostError{Error: &schemas.ErrorField{Code: stringPtr(strings.Repeat("c", maxErrorCodeBytes+1))}}, want: ""},
		{name: "an error that the gateway raised", err: &schemas.BifrostError{IsBifrostError: true, Error: &schemas.ErrorField{Type: stringPtr(schemas.RequestCancelled)}}, want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := providerErrorCode(tt.err); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}
