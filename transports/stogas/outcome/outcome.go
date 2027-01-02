// Package outcome says how a provider call ended, in one vocabulary for every provider. The gateway's
// next step, its answer to the client, the request record and the operator's alerts all read a
// failure here, so none of them can judge it differently.
//
// A failure is a schemas.BifrostError, the type of core's providers. Read brings it into one form,
// whichever API the provider speaks, and Of, Code and MayHaveRun read that form.
package outcome

import (
	"net/http"
	"strings"

	"github.com/maximhq/bifrost/core/schemas"
)

// Outcome is how a provider call ended. The request record keeps it as the attempt's status.
type Outcome string

const (
	Success Outcome = "success"

	// The provider refused the request, which another provider can still read differently.
	InvalidRequest        Outcome = "invalid_request"
	ContextLengthExceeded Outcome = "context_length_exceeded"
	RequestTooLarge       Outcome = "request_too_large"
	InvalidImage          Outcome = "invalid_image"
	ContentFilter         Outcome = "content_filter"

	// The provider refused the account behind the credential.
	AuthenticationError Outcome = "authentication_error"
	PermissionError     Outcome = "permission_error"
	QuotaExceeded       Outcome = "quota_exceeded"
	RateLimited         Outcome = "rate_limited"

	// The provider does not serve the model here, or to nobody any more.
	ModelUnavailable Outcome = "model_unavailable"
	ModelRetired     Outcome = "model_retired"

	// The provider failed, or the way to it.
	ProviderUnavailable Outcome = "provider_unavailable"
	ProviderOverloaded  Outcome = "provider_overloaded"
	ProviderError       Outcome = "provider_error"
	Timeout             Outcome = "timeout"
	ConnectionError     Outcome = "connection_error"
	InvalidResponse     Outcome = "invalid_response"

	// The gateway ended the call because its client left, or for a failure of its own, which leaves
	// open how the call would have ended.
	Cancelled Outcome = "cancelled"
	Unknown   Outcome = "unknown"
)

// Account reports an outcome of the provider account rather than of its deployment: its key, its
// access, its credit or its rate limit, which another account of the deployment can pass.
func (o Outcome) Account() bool {
	switch o {
	case AuthenticationError, PermissionError, QuotaExceeded, RateLimited:
		return true
	}
	return false
}

// Fault reports an outcome that says nothing about the request: the provider failed, or the way to
// it. The same call can pass later.
func (o Outcome) Fault() bool {
	switch o {
	case ProviderUnavailable, ProviderOverloaded, ProviderError, Timeout, ConnectionError, InvalidResponse:
		return true
	}
	return false
}

// Of says how the call that failed with failure ended, or that a call without one succeeded.
//
// The provider's words decide in this order: a refusal that only its message tells apart, the code,
// the type, and then the HTTP status. A code outranks the status because providers send quota,
// credential and capacity errors under each other's status. Only a rate limit under a 402 is an
// empty account: Google names both RESOURCE_EXHAUSTED.
func Of(failure *schemas.BifrostError) Outcome {
	if failure == nil {
		return Success
	}
	if failure.IsBifrostError {
		if own := Raised(failure); own != nil {
			return own.Outcome
		}
		return Unknown
	}
	var message, code, kind, param string
	if field := failure.Error; field != nil {
		message, code, kind = field.Message, text(field.Code), text(field.Type)
		param, _ = field.Param.(string)
	}
	if outcome, ok := ofMessage(message); ok {
		return outcome
	}
	for _, name := range [...]string{code, kind} {
		outcome, ok := names[fold(name)]
		if !ok {
			continue
		}
		if outcome == RateLimited && failure.StatusCode != nil && *failure.StatusCode == http.StatusPaymentRequired {
			return QuotaExceeded
		}
		return outcome
	}
	if failure.StatusCode != nil {
		return ofStatus(*failure.StatusCode, param)
	}
	if refusals[fold(code)] || refusals[fold(kind)] {
		return InvalidRequest
	}
	return ProviderError
}

// Code is the provider's own name for a failure: its code, such as OpenAI's invalid_prompt, or else
// its type, such as Anthropic's overloaded_error. It is empty when the provider named none, and for
// a failure that the gateway raised.
func Code(failure *schemas.BifrostError) string {
	if failure == nil || failure.IsBifrostError || failure.Error == nil {
		return ""
	}
	if code := text(failure.Error.Code); code != "" {
		return code
	}
	return text(failure.Error.Type)
}

// MayHaveRun reports a failure that leaves open whether the provider ran the request, so that a
// second call can run it twice: a lost connection, a timeout, an answer that the gateway cannot
// read, a call that the gateway broke off itself, and every 5xx, because no provider documents one
// as proof that nothing ran. Any other 4xx refuses the request. A provider that the gateway's own
// transport calls unavailable got no request.
func MayHaveRun(failure *schemas.BifrostError) bool {
	outcome := Of(failure)
	switch {
	case failure.IsBifrostError:
		return outcome == Unknown || outcome.Fault() && outcome != ProviderUnavailable
	case failure.StatusCode != nil:
		return *failure.StatusCode == http.StatusRequestTimeout || *failure.StatusCode >= http.StatusInternalServerError
	}
	return outcome.Fault()
}

// ofStatus reads the HTTP status of a failure that says nothing more specific.
func ofStatus(status int, param string) Outcome {
	switch status {
	case http.StatusUnauthorized:
		return AuthenticationError
	case http.StatusPaymentRequired:
		return QuotaExceeded
	case http.StatusForbidden:
		return PermissionError
	case http.StatusNotFound:
		// The catalog names the model, so a provider that finds nothing does not serve it, unless it
		// says that something else in the request is missing.
		if param != "" && param != "model" {
			return InvalidRequest
		}
		return ModelUnavailable
	case http.StatusGone:
		return ModelRetired // Azure, for a retired deployment.
	case http.StatusRequestTimeout, http.StatusGatewayTimeout:
		return Timeout
	case http.StatusRequestEntityTooLarge:
		return RequestTooLarge
	case http.StatusTooManyRequests:
		return RateLimited
	case 499:
		return ProviderError // Google's CANCELLED. The gateway's own cancellations have no status.
	case http.StatusServiceUnavailable:
		return ProviderUnavailable
	case 529:
		return ProviderOverloaded
	}
	if status >= http.StatusBadRequest && status < http.StatusInternalServerError {
		return InvalidRequest
	}
	return ProviderError
}

// names are the codes and types that say more than the HTTP status that they come with, or that a
// provider sends after its answer began as a success. fold lets one entry stand for
// PERMISSION_DENIED, permission-denied and PermissionDenied.
//
// The names of a provider's own failure, such as server_error, api_error and INTERNAL, stay out,
// because they must not hide a 503.
var names = index(map[Outcome][]string{
	AuthenticationError: {
		"authentication_error", "invalid_api_key", "unauthorized",
		"unauthenticated", "api_key_invalid", // Google sends the second as a 400.
		// AWS, as a 403 or a 400: https://docs.aws.amazon.com/bedrock/latest/userguide/troubleshooting-api-error-codes.html
		"UnrecognizedClientException", "ExpiredTokenException", "InvalidClientTokenId", "InvalidSignatureException",
		"IncompleteSignature", "RequestExpired",
	},
	PermissionError: {
		// Azure sends PermissionDenied, as a 401, for an identity without a data-plane role.
		"permission_error", "permission_denied", "forbidden",
		// OpenAI, as a 401, for a restricted key that lacks a permission.
		"missing_scope",
		// Google, as a 400, for a model that needs allowlisting or that an organization policy
		// disallows: https://docs.cloud.google.com/vertex-ai/generative-ai/docs/model-reference/api-errors
		"failed_precondition",
		// AWS, as a 400, a 403 and a 404.
		"NotAuthorized", "AccessDeniedException", "FTUFormNotFilled",
	},
	QuotaExceeded: {
		"billing_error", "insufficient_quota", "billing_disabled",
		// Anthropic's monthly spend cap, a 429 that no wait passes before the next month.
		"enforced_spend_limit_reached",
		// OpenAI's account limits: https://developers.openai.com/api/docs/guides/error-codes
		"billing_not_active", "credit_balance_exhausted", "usage_limit_exceeded", "project_spend_limit_exceeded",
		"organization_spend_limit_exceeded", "organization_usage_limit_exceeded", "api_key_spend_limit_exceeded",
	},
	RateLimited: {
		"rate_limit_error", "rate_limited", "rate_limit_exceeded", "too_many_requests", "resource_exhausted",
		"ThrottlingException",
		// Bedrock, as a 400, for an account quota that a later request can pass.
		"ServiceQuotaExceededException",
		// OpenAI, as a 503, for an account whose requests grew too fast.
		"slow_down",
		// Anthropic, for output schemas that are new to it.
		"schema_compilation_rate_limit_exceeded",
	},
	ContextLengthExceeded: {"context_length_exceeded"},
	RequestTooLarge:       {"request_too_large"},
	// OpenAI's Responses API names each problem of an image.
	InvalidImage: {
		"invalid_image", "invalid_image_format", "invalid_image_mode", "invalid_image_url", "invalid_base64_image",
		"image_too_large", "image_too_small", "image_parse_error", "image_file_too_large", "image_file_not_found",
		"unsupported_image_media_type", "empty_image_file", "failed_to_download_image",
	},
	ContentFilter: {
		"content_filter", "content_policy_violation", "image_content_policy_violation", "safety_error", "refusal",
		"cyber_policy", "bio_policy", "misalignment_policy_violation",
		"data_inspection_failed", // Alibaba, which serves some of the models on Chutes.
	},
	// The provider does not serve the gateway's region, or the project's.
	ModelUnavailable: {"unsupported_country_region_territory", "data_residency_mismatch"},
	ModelRetired:     {"ServiceModelDeprecating"}, // Azure, as a 400.
	ProviderUnavailable: {
		"unavailable", "service_unavailable_error", "ServiceUnavailable", "ServiceUnavailableException",
		"ModelNotReadyException", // Bedrock, as a 429.
	},
	ProviderOverloaded: {
		"overloaded_error", "server_overloaded", "server_is_overloaded",
		// OpenAI, as a 429, when its Flex tier has no capacity:
		// https://developers.openai.com/api/docs/guides/flex-processing
		"flex_unavailable",
	},
	Timeout:       {"timeout", "timeout_error", "deadline_exceeded", "vector_store_timeout", "ModelTimeoutException"},
	ProviderError: {"ModelErrorException"}, // Bedrock, as a 424.
})

// refusals are the names of a refused request that say no more than a 400 does. They count only for
// an error without a status, because OpenAI sends invalid_request_error with a 404 too.
var refusals = map[string]bool{
	"invalidrequest": true, "invalidrequesterror": true, "badrequest": true, "badrequesterror": true,
	"invalidargument": true, "invalidprompt": true, "validationerror": true, "validationexception": true,
}

func index(names map[Outcome][]string) map[string]Outcome {
	byName := map[string]Outcome{}
	for outcome, list := range names {
		for _, name := range list {
			byName[fold(name)] = outcome
		}
	}
	return byName
}

// fold drops the case of a name and what separates its words.
func fold(name string) string {
	return strings.Map(func(character rune) rune {
		switch character {
		case '_', '-', '.':
			return -1
		}
		return character
	}, strings.ToLower(name))
}

// sayings are the failures that only their message tells apart from others with the same code and
// status. A message counts by how it starts, because a provider can quote the request further on,
// and then says what else it holds. Both are in lower case.
var sayings = []struct {
	start, then string
	outcome     Outcome
}{
	// The account refuses rather than the request. Anthropic's spend limits, of its own or of the
	// account's owner: https://platform.claude.com/docs/en/api/rate-limits#setting-your-own-spend-limit
	{"you have reached your ", "api usage limits", QuotaExceeded},
	{"your credit balance is too low", "", QuotaExceeded},
	// Google AI Studio, as the 429 of a rate limit, for the cap that a project or its billing account
	// has for a month: https://aistudio.google.com/docs/billing#spend-caps
	{"your project has exceeded its monthly spending cap", "", QuotaExceeded},
	{"your billing account has exceeded its monthly spending cap", "", QuotaExceeded},
	// The same, for a model that the project's plan leaves out, which no wait brings back.
	{"you exceeded your current quota", "limit: 0,", QuotaExceeded},
	{"inference_geo ", " is not allowed for this workspace", PermissionError},
	// Bedrock, as a 400, for an account that AWS blocked from every model.
	{"error 002: access to bedrock models is not allowed for this account", "", PermissionError},
	// OpenAI, for a restricted key, sometimes without missing_scope, and for an organization or a
	// project that may not use what the request asks for.
	{"you have insufficient permissions for this operation", "", PermissionError},
	{"your organization must be verified to ", "", PermissionError},
	{"invalid `service_tier` argument: ", " is not allowed for this project", PermissionError},

	// The prompt is longer than the deployment's context window, which another deployment of the
	// model can have larger.
	{"prompt is too long: ", "", ContextLengthExceeded},                                                 // Claude, on every hosting
	{"input is too long for requested model", "", ContextLengthExceeded},                                // Bedrock
	{"the input token count ", "exceeds the maximum number of tokens allowed", ContextLengthExceeded},   // Gemini, with the count or without
	{"unable to submit request because the input token count is ", "", ContextLengthExceeded},           // Gemini
	{"this model's maximum prompt length is ", "", ContextLengthExceeded},                               // Grok
	{"prompt contains ", " maximum context length", ContextLengthExceeded},                              // Mistral
	{"this model's maximum context length is ", "", ContextLengthExceeded},                              // vLLM
	{"the input (", " is longer than the model's context length", ContextLengthExceeded},                // SGLang
	{"prompt tokens (", ") exceed model maximum (", ContextLengthExceeded},                              // OpenAI's models on Bedrock
	{"requested token count exceeds the model's maximum context length of ", "", ContextLengthExceeded}, // Google's open models
	{"range of input length should be ", "", ContextLengthExceeded},                                     // Alibaba, behind Chutes

	// Claude's filter of its own output answers with a 400 like any other, and OpenAI's safety checks
	// share invalid_prompt with other refusals, such as "Sorry! We've encountered an issue with
	// repetitive patterns in your prompt."
	{"output blocked by content filtering policy", "", ContentFilter},
	{"invalid prompt: ", "usage polic", ContentFilter},
	{"invalid prompt: ", "safety reasons", ContentFilter},

	// The request names something that the account does not hold, a page that Google cannot fetch or an
	// object that Cloud Storage lacks. Their 404 would read as a model that the provider does not serve,
	// and the 403 for a file of the Gemini Developer API as an account that may not use the model.
	{"container with id ", " not found", InvalidRequest},
	{"file `", "` not found", InvalidRequest}, // Anthropic
	{"vector store with id ", " not found", InvalidRequest},
	{"datastore ", " not found", InvalidRequest},
	{"cannot fetch content from the provided url", "", InvalidRequest},
	{"no such object: ", "", InvalidRequest},
	{"failed to read input file: bucket ", " not found", InvalidRequest},
	{"you do not have permission to access the file ", "", InvalidRequest},

	// The provider lacks capacity, under the 429 of an account's own limit:
	// https://learn.microsoft.com/azure/foundry/openai/how-to/quota
	{"the system is currently experiencing high demand", "", ProviderOverloaded},
	{"system is experiencing high demand", "", ProviderOverloaded},
	{"the service is temporarily unable to process your request", "", ProviderOverloaded},
	{"infrastructure is at maximum capacity", "", ProviderOverloaded},
	{"an error occurred in model serving", "too many requests", ProviderOverloaded},
	// A model server of Alibaba took too long to prepare a forced tool, as a 400.
	{"an error occurred in model serving", "timed out", ProviderUnavailable},
}

// maxSaying bounds how much of a message ofMessage reads. What it looks for ends well before.
const maxSaying = 1024

func ofMessage(message string) (Outcome, bool) {
	message = strings.ToLower(message[:min(len(message), maxSaying)])
	for _, saying := range sayings {
		if rest, ok := strings.CutPrefix(message, saying.start); ok && strings.Contains(rest, saying.then) {
			return saying.outcome, true
		}
	}
	return "", false
}

func text(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}
