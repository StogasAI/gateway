package outcome

import (
	"errors"
	"net/http"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
)

// Answer is what a client gets for a failure: the HTTP status, and the type, code and message of its
// error.
type Answer struct {
	Status              int
	Type, Code, Message string
}

// Answer is what a client gets for a call that ended this way. The answer to a refused request can
// keep the provider's own status, names and words, which say more.
func (o Outcome) Answer() Answer { return answers[o] }

// Every outcome has a code, so that a client never has to read a message. No client repeats a 424 by
// itself, and only a change to the provider account passes one.
var answers = map[Outcome]Answer{
	InvalidRequest:        {http.StatusBadRequest, "invalid_request_error", "invalid_request", "The provider refused the request as invalid."},
	ContextLengthExceeded: {http.StatusBadRequest, "invalid_request_error", "context_length_exceeded", "The request is longer than the model's context window."},
	RequestTooLarge:       {http.StatusRequestEntityTooLarge, "request_too_large", "request_too_large", "The request is too large for the provider."},
	InvalidImage:          {http.StatusBadRequest, "invalid_request_error", "invalid_image", "The provider could not read an image in the request."},
	ContentFilter:         {http.StatusBadRequest, "invalid_request_error", "content_filter", "The provider's content filter refused the request."},

	AuthenticationError: {http.StatusFailedDependency, "upstream_error", "upstream_authentication_failed", "The provider rejected the credential."},
	PermissionError:     {http.StatusFailedDependency, "upstream_error", "upstream_access_denied", "The provider does not let this credential use the model."},
	OverBudget:          {http.StatusFailedDependency, "upstream_error", "upstream_quota_exceeded", "The provider account has no quota left."},
	RateLimited:         {http.StatusTooManyRequests, "rate_limit_error", "upstream_rate_limit_error", "The provider's rate limit is reached."},

	ModelUnavailable: {http.StatusNotFound, "not_found_error", "model_not_found", "The provider does not serve the requested model."},
	ModelRetired:     {http.StatusBadRequest, "invalid_request_error", "model_retired", "The provider retired the requested model. Choose another model."},

	ProviderUnavailable: {http.StatusServiceUnavailable, "upstream_error", "upstream_capacity_unavailable", "The provider is temporarily unavailable."},
	ProviderOverloaded:  {http.StatusServiceUnavailable, "upstream_error", "upstream_capacity_unavailable", "The provider is overloaded."},
	ProviderError:       {http.StatusBadGateway, "upstream_error", "upstream_server_error", "The provider failed to process the request."},
	Timeout:             {http.StatusGatewayTimeout, schemas.RequestTimedOut, "upstream_timeout", "The provider took too long to answer."},
	ConnectionError:     {http.StatusBadGateway, "upstream_error", "upstream_connection_lost", "The connection to the provider was lost."},
	InvalidResponse:     {http.StatusBadGateway, "upstream_error", "upstream_response_invalid", "The provider's response broke the format of its API."},

	Cancelled: {499, schemas.RequestCancelled, "request_cancelled", "The request was cancelled."},
	Unknown:   {http.StatusInternalServerError, "internal_error", "internal_error", "We could not complete the response. Retry the request later."},
}

// Error is a failure that the gateway raised rather than a provider: in its transport, in its checks
// of an answer, or in its own work on a request. A client gets Answer as it is.
type Error struct {
	Outcome Outcome
	Answer  Answer
	// RetryAfter is how long the next call should wait, or 0.
	RetryAfter time.Duration
	cause      error
}

// New returns an error of outcome, with the outcome's own answer.
func New(outcome Outcome) *Error { return &Error{Outcome: outcome, Answer: outcome.Answer()} }

// Internal returns a failure of the gateway's own work on a request, which code names.
func Internal(code string) *Error { return New(Unknown).Saying(code, Unknown.Answer().Message) }

// Saying gives the error a code and a message that say more than its outcome's own.
func (e Error) Saying(code, message string) *Error {
	e.Answer.Code, e.Answer.Message = code, message
	return &e
}

// After gives the error the wait that its next call should keep.
func (e Error) After(wait time.Duration) *Error {
	e.RetryAfter = wait
	return &e
}

// Because gives the error the cause that errors.As finds.
func (e Error) Because(cause error) *Error {
	e.cause = cause
	return &e
}

// Error names the failure for operators. A client reads Answer.
func (e *Error) Error() string { return e.Answer.Code }

func (e *Error) Unwrap() error { return e.cause }

// What the gateway finds in an answer that it cannot use.
var (
	ErrInvalidAnswer = New(InvalidResponse)
	ErrLargeAnswer   = New(InvalidResponse).Saying("upstream_response_too_large", "The provider's response exceeded the gateway's response size limit.")
)

// Raise returns the failure that err states, for the callers of core's providers.
func Raise(err *Error) *schemas.BifrostError {
	failure := &schemas.BifrostError{Error: &schemas.ErrorField{Error: err}}
	raise(failure, err)
	return failure
}

// Raised returns the gateway's own error behind a failure, or nil when a provider stated it.
func Raised(failure *schemas.BifrostError) *Error {
	var own *Error
	if failure != nil && failure.IsBifrostError && failure.Error != nil {
		errors.As(failure.Error.Error, &own)
	}
	return own
}

// raise makes failure one that the gateway raised, which its Go error already holds.
func raise(failure *schemas.BifrostError, own *Error) {
	answer := own.Answer
	failure.IsBifrostError, failure.StatusCode = true, &answer.Status
	failure.ExtraFields.RetryAfter = own.RetryAfter.Milliseconds()
	field := failure.Error
	field.Type, field.Code, field.Param, field.Message = &answer.Type, &answer.Code, nil, answer.Message
}
