package stogashttp

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/bytedance/sonic"
	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	stogasbilling "github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

// writeFailure answers with a failure of the state's request, or of a request that has no state yet.
func (s *Server) writeFailure(ctx *requestContext, state *stogas.State, failure *schemas.BifrostError) {
	s.writeErrorResponse(ctx, failureResponse(state, failure))
}

// writeJSON sends an answer of the gateway's own, which holds nothing of a prompt or a reply. An
// encrypted session carries it compressed to a client that accepts gzip, because a list can name
// thousands of deployments, and its records hide the exact size. Elsewhere only spaces after the
// JSON do, which compression would undo.
func (s *Server) writeJSON(ctx *requestContext, statusCode int, payload any) {
	data, err := marshalPayload(payload)
	if err != nil {
		s.writeFailure(ctx, nil, responseEncodingFailure())
		return
	}
	if _, borrowed := payload.([]byte); !borrowed {
		defer clear(data)
	}
	if ctx.encrypted != nil && acceptsGzip(ctx.request.Header.Values("Accept-Encoding")) {
		ctx.writer.Header().Set("Content-Encoding", "gzip")
		data = catalog.Compress(data)
	}
	s.writeResponse(ctx, statusCode, data)
}

// Byte-slice payloads are borrowed; all other variants return an owned encoding.
func marshalPayload(payload any) ([]byte, error) {
	switch typed := payload.(type) {
	case []byte:
		return typed, nil
	case string:
		return []byte(typed), nil
	default:
		return sonic.Marshal(payload)
	}
}

func (s *Server) writeError(ctx *requestContext, statusCode int, payload any) {
	s.writeRefusal(ctx, statusCode, payload, stogasbilling.RefusedBy{})
}

// writeRefusal writes an error that the policy in by decided, if one did. Only the request record
// names it.
func (s *Server) writeRefusal(ctx *requestContext, statusCode int, payload any, by stogasbilling.RefusedBy) {
	code := ""
	if body, ok := payload.(map[string]any); ok {
		if detail, ok := body["error"].(map[string]any); ok {
			rawCode, hasCode := detail["code"]
			code, _ = rawCode.(string)
			if !hasCode || rawCode == "" {
				code = stogasbilling.NormalizeStogasErrorCode("", statusCode)
				detail["code"] = code
			}
			if _, ok := detail["param"]; !ok {
				detail["param"] = nil
			}
		}
	}
	if ctx.providerRan.Load() || ctx.writer.Header().Get("X-Should-Retry") == "" && !retriedBySDKs(code, statusCode) {
		// A retry of a request that a provider may have run could run it twice. One that a retry
		// cannot pass says so to clients with rules of their own: Claude Code repeats a 401 for
		// minutes.
		ctx.writer.Header().Set("X-Should-Retry", "false")
	}
	if len(ctx.writer.Header().Get("X-Request-ID")) == 0 {
		_, _ = inferenceRequestID(ctx)
	}
	s.recordAdmissionRejection(ctx, statusCode, stogasbilling.NormalizeStogasErrorCode(code, statusCode), by, nil)
	messages := isMessagesRequest(ctx.request)
	if body, ok := payload.(map[string]any); ok && messages {
		payload = anthropicError(statusCode, body, ctx.requestID)
	}
	data, err := sonic.Marshal(payload)
	switch {
	case err == nil:
	case messages:
		data = []byte(`{"type":"error","error":{"type":"api_error","message":"We could not complete the response.","code":"internal_error","details":{"error_code":"internal_error"}}}`)
	default:
		data = []byte(`{"error":{"message":"We could not complete the response.","type":"internal_error","code":"internal_error","param":null}}`)
	}
	defer clear(data)
	s.writeResponse(ctx, statusCode, data)
}

func (s *Server) writeCatalogError(ctx *requestContext, err error) {
	s.writeErrorResponse(ctx, catalogErrorResponse(err))
}

func (s *Server) writeBillingError(ctx *requestContext, err error) {
	s.writeErrorResponse(ctx, billingErrorResponse(err))
}

// writeLocalError answers a failure before a provider call. Nobody waits for the answer of a
// caller that left, and no refusal is recorded.
func (s *Server) writeLocalError(ctx *requestContext, err error) {
	if cancelledLocally(err) {
		return
	}
	if errors.Is(err, errRequestMemoryCapacity) && !errors.Is(err, errRequestMemoryShare) {
		s.memory.refusedCapacity()
	}
	s.writeErrorResponse(ctx, localErrorResponse(err))
}

type errorResponse struct {
	status     int
	payload    map[string]any
	retryAfter string
	// refusedBy names the policy that refused the request, if one did.
	refusedBy stogasbilling.RefusedBy
	// final tells SDK clients not to retry, and retry to retry a status that
	// they do not retry by themselves.
	final, retry bool
}

// code is the error code that writeError reports for the response.
func (r errorResponse) code() string {
	code := ""
	if detail, ok := r.payload["error"].(map[string]any); ok {
		code, _ = detail["code"].(string)
	}
	return stogasbilling.NormalizeStogasErrorCode(code, r.status)
}

// retried reports whether clients retry the response by themselves: X-Should-Retry decides where
// the response has one, and the status elsewhere.
func (r errorResponse) retried() bool {
	return !r.final && (r.retry || retriedBySDKs(r.code(), r.status))
}

// retriedBySDKs reports an error that the OpenAI and Anthropic SDKs retry without X-Should-Retry,
// by its status, and that a retry can pass: only a change to a provider account passes its failure.
func retriedBySDKs(code string, status int) bool {
	return !providerAccountFailure(code) && (status == http.StatusRequestTimeout || status == http.StatusConflict ||
		status == http.StatusTooManyRequests || status >= http.StatusInternalServerError)
}

// gone reports a response that says the requested model is gone. Another pair
// can still serve the model.
func (r errorResponse) gone() bool {
	switch r.code() {
	case "model_retired", "model_unavailable":
		return true
	}
	return r.status == http.StatusNotFound || r.status == http.StatusGone
}

// providerAccountFailure reports a code that only a change to the provider
// credential or account fixes.
func providerAccountFailure(code string) bool {
	switch code {
	case "upstream_authentication_failed", "upstream_quota_exceeded", "upstream_access_denied":
		return true
	}
	return false
}

func (s *Server) writeErrorResponse(ctx *requestContext, response errorResponse) {
	if response.retryAfter != "" {
		ctx.writer.Header().Set("Retry-After", response.retryAfter)
	}
	switch {
	case response.final:
		ctx.writer.Header().Set("X-Should-Retry", "false")
	case response.retry:
		ctx.writer.Header().Set("X-Should-Retry", "true")
	}
	s.writeRefusal(ctx, response.status, response.payload, response.refusedBy)
}

// localErrorResponse answers a request that ended before any provider call
// reached a provider.
func localErrorResponse(err error) errorResponse {
	var unsent *unsentCall
	var refusal billingFailure
	switch {
	case errors.As(err, &unsent) && failedUnsent(unsent.failure):
		return unsentResponse(0, unsent.deployment, unsent.provider)
	case errors.As(err, &unsent):
		response := failureResponse(nil, unsent.failure)
		response.payload["error"].(map[string]any)["provider"] = unsent.provider
		return response
	case errors.Is(err, errRequestMemoryShare):
		return billingErrorResponse(stogasbilling.RateLimited(fullGuestWait()))
	case errors.Is(err, errRequestMemoryCapacity):
		return failureResponse(nil, streamMemoryCapacityError())
	case errors.As(err, &refusal), errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return billingErrorResponse(err)
	default:
		return catalogErrorResponse(err)
	}
}

func catalogErrorResponse(err error) errorResponse {
	apiErr := catalog.PublicError(err)
	var param any
	if apiErr.Param != "" {
		param = apiErr.Param
	}
	response := errorResponse{status: apiErr.StatusCode, refusedBy: apiErr.RefusedBy, payload: map[string]any{
		"error": map[string]any{"message": apiErr.Message, "type": apiErr.Type, "code": stogasbilling.NormalizeStogasErrorCode(apiErr.Code, apiErr.StatusCode), "param": param},
	}}
	// A pair's refusal can carry its credential's wait, which billingErrorResponse's rule passes on.
	var retry interface{ RetryAfter() time.Duration }
	if errors.As(err, &retry) && retry.RetryAfter() > 0 {
		response.retryAfter = spreadRetryAfter(retry.RetryAfter())
		response.final = retry.RetryAfter() > time.Minute
	} else {
		response.final = apiErr.StatusCode == http.StatusTooManyRequests
	}
	return response
}

// refusedBy returns the policy that decided a billing refusal, if one did.
func refusedBy(err error) stogasbilling.RefusedBy {
	if refusal := (*stogasbilling.PolicyRefusal)(nil); errors.As(err, &refusal) {
		return refusal.By
	}
	return stogasbilling.RefusedBy{}
}

func billingErrorResponse(err error) errorResponse {
	apiErr := stogas.PublicBillingErrorFor(err)
	response := errorResponse{status: apiErr.StatusCode, refusedBy: refusedBy(err), payload: map[string]any{
		"error": map[string]any{"message": apiErr.Message, "type": apiErr.Type, "code": apiErr.Code, "param": nil},
	}}
	var retry interface{ RetryAfter() time.Duration }
	if errors.As(err, &retry) {
		response.retryAfter = spreadRetryAfter(retry.RetryAfter())
	}
	// SDKs retry a 429 within seconds unless told not to, and a 402, which a
	// spend limit or the balance answers, only when told to. openai-node honors
	// Retry-After only up to a minute and otherwise retries sooner, and
	// Anthropic's SDKs honor any length, so a longer wait would be retried in
	// vain or hold the caller. A per-minute window never waits longer.
	soon := retry != nil && retry.RetryAfter() <= time.Minute
	response.final = apiErr.StatusCode == http.StatusTooManyRequests && !soon
	response.retry = apiErr.StatusCode == http.StatusPaymentRequired && soon
	return response
}
