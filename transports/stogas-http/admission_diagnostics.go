package stogashttp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
)

type requestAdmissionCounters struct {
	admitted, authentication, billing, permission, rateLimit, invalidRequest, unavailable, internal atomic.Uint64
}

type requestAdmissionDiagnostics struct {
	Admitted       uint64 `json:"admitted"`
	Authentication uint64 `json:"authenticationRejected"`
	Billing        uint64 `json:"billingRejected"`
	Permission     uint64 `json:"permissionRejected"`
	RateLimit      uint64 `json:"rateLimitRejected"`
	InvalidRequest uint64 `json:"invalidRequestRejected"`
	Unavailable    uint64 `json:"unavailableRejected"`
	Internal       uint64 `json:"internalRejected"`
}

func (counters *requestAdmissionCounters) diagnostics() requestAdmissionDiagnostics {
	return requestAdmissionDiagnostics{
		Admitted: counters.admitted.Load(), Authentication: counters.authentication.Load(),
		Billing: counters.billing.Load(), Permission: counters.permission.Load(),
		RateLimit: counters.rateLimit.Load(), InvalidRequest: counters.invalidRequest.Load(),
		Unavailable: counters.unavailable.Load(), Internal: counters.internal.Load(),
	}
}

func (s *Server) recordAdmission(ctx *requestContext) {
	if ctx.admissionCounted {
		return
	}
	ctx.admissionCounted = true
	s.admission.admitted.Add(1)
}

// Capture the inner status before E2EE wraps it in an HTTP 200 response.
// Fixed counters retain neither identities nor client/provider-controlled labels.
// The request log sends the export with the row that holds the rejection, and
// discards it when no row does.
func (s *Server) recordAdmissionRejection(ctx *requestContext, status int, code string, by billing.RefusedBy, export billing.RejectionExport) {
	defer func() {
		if export != nil {
			export.Discard()
		}
	}()
	if !(ctx.request.Method == http.MethodPost) || !isInferencePath(ctx.request.URL.Path) || status < 400 || ctx.admissionCounted {
		return
	}
	ctx.admissionCounted = true
	var counter *atomic.Uint64
	switch status {
	case http.StatusUnauthorized:
		counter = &s.admission.authentication
	case http.StatusPaymentRequired:
		counter = &s.admission.billing
	case http.StatusForbidden:
		counter = &s.admission.permission
	case http.StatusTooManyRequests:
		counter = &s.admission.rateLimit
	case http.StatusServiceUnavailable:
		counter = &s.admission.unavailable
	case http.StatusFailedDependency:
		// The provider account failed, not the caller's request.
		counter = &s.admission.internal
	default:
		if status < 500 {
			counter = &s.admission.invalidRequest
		} else {
			counter = &s.admission.internal
		}
	}
	counter.Add(1)
	claims := ctx.claims
	if claims == nil || ctx.dryRun || s.runtime == nil || s.runtime.Billing() == nil {
		return
	}
	requestType := ctx.requestType
	if requestType == "" {
		requestType = requestTypeOf(ctx.request.URL.Path, nil)
	}
	requestID, err := inferenceRequestID(ctx)
	if err != nil {
		return
	}
	startedAt := ctx.startedAt
	if startedAt.IsZero() {
		startedAt = time.Now()
	}
	route, _ := catalog.RouteForPath(ctx.request.URL.Path)
	s.runtime.Billing().RecordRejection(billing.RejectionInput{
		PolicyVersions: ctx.policyVersions, Claims: claims, RequestID: requestID, RequestType: requestType,
		Interface: route.Interface(), Code: code,
		StatusCode: status, RefusedBy: by, CreatedAt: startedAt, NodeID: s.nodeID(), GatewayVersion: stogas.GatewayVersion,
		Transport: ctx.transport(), KeyExchange: ctx.keyExchange(), ClientCountry: s.client(ctx).RecordedCountry(),
		Token:            ctx.tokenCredential,
		EncryptionKeyIDs: ctx.encryptionKeyIDs, MissingEncryptionKeyIDs: ctx.missingEncryptionKeyIDs,
		RequestedModels: ctx.requestedModels, UserAgent: stogas.RequestUserAgent(ctx.request.Header),
		TraceID: stogas.RequestTrace(ctx.request.Header).TraceID, SkippedCandidates: ctx.skippedCandidates,
	}, export)
	export = nil
}

// requestTypeOf names the type that a request on path asks for, as resolution
// derives it: a stream only for a literal true. A body that was not decoded
// counts as unary.
func requestTypeOf(path string, fields map[string]json.RawMessage) string {
	stream := bytes.Equal(bytes.TrimSpace(fields["stream"]), []byte("true"))
	switch {
	case path == "/v1/chat/completions" && stream:
		return string(schemas.ChatCompletionStreamRequest)
	case path == "/v1/chat/completions":
		return string(schemas.ChatCompletionRequest)
	case stream:
		return string(schemas.ResponsesStreamRequest)
	}
	return string(schemas.ResponsesRequest)
}
